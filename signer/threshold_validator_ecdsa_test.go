package signer

import (
	"context"
	"net"
	"testing"
	"time"

	cometlog "github.com/cometbft/cometbft/libs/log"
	cometproto "github.com/cometbft/cometbft/proto/tendermint/types"
	comet "github.com/cometbft/cometbft/types"
	gethcrypto "github.com/ethereum/go-ethereum/crypto"
	"github.com/strangelove-ventures/horcrux/v3/signer/mpcproto"
	"github.com/stretchr/testify/require"
	"github.com/taurusgroup/multi-party-sig/pkg/party"
	"github.com/taurusgroup/multi-party-sig/protocols/cmp"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/test/bufconn"
)

// TestECDSAThresholdValidatorSign exercises the full priv-validator path that heimdalld would
// drive: a CometBFT vote is turned into canonical sign bytes, the leader cosigner's
// ECDSAThresholdValidator coordinates a threshold signature over the gRPC relay, and the
// resulting 65-byte [R||S||V] signature is verified with Heimdall's secp256k1eth verifier (keccak256,
// the exact check Heimdall uses for validator votes).
func TestECDSAThresholdValidatorSign(t *testing.T) {
	t.Parallel()

	const (
		total     = 3
		threshold = 2
	)
	const chainID = "heimdall-137"

	// Distributed key generation (in-process for setup speed; the relay keygen path is covered
	// by TestMPCRelayDistributed).
	configs, err := KeygenECDSA(threshold, total)
	require.NoError(t, err)

	cluster := newValidatorCluster(t, total, threshold, chainID, configs)
	defer cluster.close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	pubKeyBytes := mustMarshalPoint(t, configs[1].PublicPoint())

	// GetPubKey over the validator returns the shared compressed pubkey.
	gotPub, err := cluster.validators[0].GetPubKey(ctx, chainID)
	require.NoError(t, err)
	require.Equal(t, pubKeyBytes, gotPub)

	// Sign a prevote and a precommit, exactly as a node would request over the socket.
	for _, voteType := range []cometproto.SignedMsgType{cometproto.PrevoteType, cometproto.PrecommitType} {
		vote := cometproto.Vote{
			Height: 1,
			Round:  0,
			Type:   voteType,
		}
		block := VoteToBlock(chainID, &vote)

		// The leader cosigner (ID 1) receives the request and drives the threshold signature.
		sig, voteExtSig, ts, err := cluster.validators[0].Sign(ctx, chainID, block)
		require.NoErrorf(t, err, "vote type %v", voteType)
		require.Nil(t, voteExtSig)
		require.Equal(t, block.Timestamp, ts)

		requireHeimdallSig(t, pubKeyBytes, comet.VoteSignBytes(chainID, &vote), sig)
	}
}

// requireHeimdallSig asserts that sig is a valid Heimdall validator signature over signBytes: a
// 65-byte [R||S||V] secp256k1 signature that verifies against the compressed pubkey using Keccak256.
// This is exactly the check Polygon's cometbft fork performs in PubKeySecp256k1eth.VerifySignature
// (len == 65; VerifySignature(pubKey, Keccak256(msg), sig[:64])).
func requireHeimdallSig(t *testing.T, compressedPubKey, signBytes, sig []byte) {
	t.Helper()
	require.Len(t, sig, 65, "Heimdall secp256k1eth signature must be 65 bytes [R||S||V]")
	hash := gethcrypto.Keccak256(signBytes)
	require.True(t, gethcrypto.VerifySignature(compressedPubKey, hash, sig[:64]),
		"Heimdall secp256k1eth verifier rejected the signature")
}

// TestECDSAValidatorDoubleSignProtection verifies the high-watermark guard: an identical
// re-request reuses the prior signature (no new MPC round), while conflicting data for the same
// HRS or a regression to an earlier HRS is refused.
func TestECDSAValidatorDoubleSignProtection(t *testing.T) {
	t.Parallel()

	const (
		total     = 3
		threshold = 2
	)
	const chainID = "heimdall-137"

	configs, err := KeygenECDSA(threshold, total)
	require.NoError(t, err)

	cluster := newValidatorCluster(t, total, threshold, chainID, configs)
	defer cluster.close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	leader := cluster.validators[0]

	// First precommit at height 2.
	vote := cometproto.Vote{Height: 2, Round: 0, Type: cometproto.PrecommitType}
	sig1, _, _, err := leader.Sign(ctx, chainID, VoteToBlock(chainID, &vote))
	require.NoError(t, err)
	require.Len(t, sig1, 65)

	// Identical re-request returns the same signature without re-signing.
	sig2, _, _, err := leader.Sign(ctx, chainID, VoteToBlock(chainID, &vote))
	require.NoError(t, err)
	require.Equal(t, sig1, sig2)

	// Conflicting data (different BlockID) at the same HRS is refused.
	conflicting := cometproto.Vote{
		Height:  2,
		Round:   0,
		Type:    cometproto.PrecommitType,
		BlockID: cometproto.BlockID{Hash: make([]byte, 32)},
	}
	conflicting.BlockID.Hash[0] = 0x01
	_, _, _, err = leader.Sign(ctx, chainID, VoteToBlock(chainID, &conflicting))
	require.Error(t, err, "conflicting data for the same HRS must be refused")

	// Regression to an earlier step at the same height/round is refused.
	regression := cometproto.Vote{Height: 2, Round: 0, Type: cometproto.PrevoteType}
	_, _, _, err = leader.Sign(ctx, chainID, VoteToBlock(chainID, &regression))
	require.Error(t, err, "HRS regression must be refused")
}

// TestECDSAValidatorPresign verifies the presignature fast path: a background presignature is
// generated, then a signature consumes it in a single online round and verifies, and the
// presignature is single-use (removed from the pool after signing).
func TestECDSAValidatorPresign(t *testing.T) {
	t.Parallel()

	const (
		total     = 3
		threshold = 2
	)
	const chainID = "heimdall-137"

	configs, err := KeygenECDSA(threshold, total)
	require.NoError(t, err)

	cluster := newValidatorCluster(t, total, threshold, chainID, configs)
	defer cluster.close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	leader := cluster.validators[0]

	// Precompute one presignature across the signer set.
	require.NoError(t, leader.GeneratePresignature(ctx, chainID))
	require.Equal(t, 1, leader.presignatureCount(chainID), "leader should have one cached presignature")

	// Single-use: taking a presignature removes it from the pool; a second take finds nothing.
	_, _, ok := leader.takePresignature(chainID, nil)
	require.True(t, ok)
	require.Equal(t, 0, leader.presignatureCount(chainID))
	_, _, ok = leader.takePresignature(chainID, nil)
	require.False(t, ok, "presignature must be single-use")

	// Regenerate and sign via the fast path; the result must verify like any other.
	require.NoError(t, leader.GeneratePresignature(ctx, chainID))
	pubKeyBytes := mustMarshalPoint(t, configs[1].PublicPoint())
	vote := cometproto.Vote{Height: 3, Round: 0, Type: cometproto.PrecommitType}
	sig, _, _, err := leader.Sign(ctx, chainID, VoteToBlock(chainID, &vote))
	require.NoError(t, err)
	requireHeimdallSig(t, pubKeyBytes, comet.VoteSignBytes(chainID, &vote), sig)
}

// validatorCluster is a set of in-process cosigners, each an ECDSAThresholdValidator served over
// its own bufconn gRPC server and connected to the others via the relay.
type validatorCluster struct {
	servers    []*grpc.Server
	conns      []*grpc.ClientConn
	validators []*ECDSAThresholdValidator
	listeners  []*bufconn.Listener
}

func newValidatorCluster(
	t *testing.T,
	total, threshold int,
	chainID string,
	configs map[int]*cmp.Config,
) *validatorCluster {
	t.Helper()

	c := &validatorCluster{
		servers:    make([]*grpc.Server, total),
		validators: make([]*ECDSAThresholdValidator, total),
		listeners:  make([]*bufconn.Listener, total),
	}

	for i := 0; i < total; i++ {
		c.listeners[i] = bufconn.Listen(1024 * 1024)
		c.servers[i] = grpc.NewServer()
	}

	for i := 0; i < total; i++ {
		transportPeers := make(map[party.ID]mpcproto.MPCClient, total-1)
		cohort := make(map[string]mpcproto.MPCClient, total-1)
		for j := 0; j < total; j++ {
			if i == j {
				continue
			}
			lis := c.listeners[j]
			conn, err := grpc.Dial("passthrough:///bufnet",
				grpc.WithContextDialer(func(context.Context, string) (net.Conn, error) {
					return lis.Dial()
				}),
				grpc.WithTransportCredentials(insecure.NewCredentials()),
			)
			require.NoError(t, err)
			c.conns = append(c.conns, conn)
			client := mpcproto.NewMPCClient(conn)
			pid := ecdsaPartyID(j + 1)
			transportPeers[pid] = client
			cohort[string(pid)] = client
		}

		mgr := NewMPCSessionManager(i+1, NewGRPCMPCTransport(transportPeers, nil, i+1))
		// Generous per-signature timeout: the CMP arithmetic is heavy and slows ~10x under the
		// race detector, so a tight timeout would spuriously trip there.
		v := NewECDSAThresholdValidator(cometlog.NewNopLogger(), i+1, threshold, mgr, cohort, nil).
			WithSignTimeout(4 * time.Minute)
		v.SetConfig(chainID, configs[i+1])
		c.validators[i] = v
		mpcproto.RegisterMPCServer(c.servers[i], v)
	}

	for i := 0; i < total; i++ {
		lis := c.listeners[i]
		srv := c.servers[i]
		go func() { _ = srv.Serve(lis) }()
	}

	return c
}

func (c *validatorCluster) close() {
	for _, conn := range c.conns {
		_ = conn.Close()
	}
	for _, srv := range c.servers {
		srv.Stop()
	}
	for _, v := range c.validators {
		v.Stop()
	}
}
