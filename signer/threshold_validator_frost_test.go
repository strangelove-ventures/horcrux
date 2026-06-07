package signer

import (
	"context"
	"net"
	"testing"
	"time"

	cometed25519 "github.com/cometbft/cometbft/crypto/ed25519"
	cometlog "github.com/cometbft/cometbft/libs/log"
	cometproto "github.com/cometbft/cometbft/proto/tendermint/types"
	comet "github.com/cometbft/cometbft/types"
	"github.com/strangelove-ventures/horcrux/v3/signer/frostproto"
	"github.com/stretchr/testify/require"
	"github.com/taurusgroup/frost-ed25519/pkg/frost/party"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/test/bufconn"
)

// TestFrostThresholdValidatorSign exercises the full priv-validator path that a CometBFT node would
// drive: a vote is turned into canonical sign bytes, the leader cosigner's FrostThresholdValidator
// coordinates a threshold signature over the gRPC relay, and the resulting 64-byte Ed25519
// signature is verified with CometBFT's own ed25519 verifier (the standard validator verifier).
func TestFrostThresholdValidatorSign(t *testing.T) {
	t.Parallel()

	const (
		total     = 3
		threshold = 2
	)
	const chainID = "cosmoshub-4"

	keys, err := KeygenFROST(threshold, total)
	require.NoError(t, err)

	cluster := newFrostValidatorCluster(t, total, threshold, chainID, keys)
	defer cluster.close()

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	pubKey := cometed25519.PubKey(keys[1].GroupPublicKey())

	// GetPubKey returns the shared group Ed25519 key.
	gotPub, err := cluster.validators[0].GetPubKey(ctx, chainID)
	require.NoError(t, err)
	require.Equal(t, []byte(pubKey), gotPub)

	// Sign a prevote and a precommit, as a node would over the socket.
	for _, voteType := range []cometproto.SignedMsgType{cometproto.PrevoteType, cometproto.PrecommitType} {
		vote := cometproto.Vote{Height: 1, Round: 0, Type: voteType}
		block := VoteToBlock(chainID, &vote)

		sig, voteExtSig, ts, err := cluster.validators[0].Sign(ctx, chainID, block)
		require.NoErrorf(t, err, "vote type %v", voteType)
		require.Nil(t, voteExtSig)
		require.Equal(t, block.Timestamp, ts)

		signBytes := comet.VoteSignBytes(chainID, &vote)
		require.Truef(t, pubKey.VerifySignature(signBytes, sig),
			"cometbft ed25519 verifier rejected the FROST threshold signature for vote type %v", voteType)
	}
}

// TestFrostValidatorDoubleSignProtection verifies the high-watermark guard reuses an identical
// re-request and refuses conflicting data / regressions.
func TestFrostValidatorDoubleSignProtection(t *testing.T) {
	t.Parallel()

	const (
		total     = 2
		threshold = 2
	)
	const chainID = "cosmoshub-4"

	keys, err := KeygenFROST(threshold, total)
	require.NoError(t, err)

	cluster := newFrostValidatorCluster(t, total, threshold, chainID, keys)
	defer cluster.close()

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	leader := cluster.validators[0]

	vote := cometproto.Vote{Height: 2, Round: 0, Type: cometproto.PrecommitType}
	sig1, _, _, err := leader.Sign(ctx, chainID, VoteToBlock(chainID, &vote))
	require.NoError(t, err)

	sig2, _, _, err := leader.Sign(ctx, chainID, VoteToBlock(chainID, &vote))
	require.NoError(t, err)
	require.Equal(t, sig1, sig2)

	conflicting := cometproto.Vote{Height: 2, Round: 0, Type: cometproto.PrecommitType, BlockID: cometproto.BlockID{Hash: make([]byte, 32)}}
	conflicting.BlockID.Hash[0] = 0x01
	_, _, _, err = leader.Sign(ctx, chainID, VoteToBlock(chainID, &conflicting))
	require.Error(t, err, "conflicting data for the same HRS must be refused")

	regression := cometproto.Vote{Height: 2, Round: 0, Type: cometproto.PrevoteType}
	_, _, _, err = leader.Sign(ctx, chainID, VoteToBlock(chainID, &regression))
	require.Error(t, err, "HRS regression must be refused")
}

// frostValidatorCluster is a set of in-process cosigners, each a FrostThresholdValidator served
// over its own bufconn gRPC server and connected to the others via the relay.
type frostValidatorCluster struct {
	servers    []*grpc.Server
	conns      []*grpc.ClientConn
	validators []*FrostThresholdValidator
	listeners  []*bufconn.Listener
}

func newFrostValidatorCluster(
	t *testing.T,
	total, threshold int,
	chainID string,
	keys map[int]*FrostCosignerKey,
) *frostValidatorCluster {
	t.Helper()

	c := &frostValidatorCluster{
		servers:    make([]*grpc.Server, total),
		validators: make([]*FrostThresholdValidator, total),
		listeners:  make([]*bufconn.Listener, total),
	}

	for i := 0; i < total; i++ {
		c.listeners[i] = bufconn.Listen(1024 * 1024)
		c.servers[i] = grpc.NewServer()
	}

	for i := 0; i < total; i++ {
		peers := make(map[party.ID]frostproto.FrostClient, total-1)
		cohort := make(map[int]frostproto.FrostClient, total-1)
		for j := 0; j < total; j++ {
			if i == j {
				continue
			}
			lis := c.listeners[j]
			conn, err := grpc.Dial("passthrough:///bufnet",
				grpc.WithContextDialer(func(context.Context, string) (net.Conn, error) { return lis.Dial() }),
				grpc.WithTransportCredentials(insecure.NewCredentials()),
			)
			require.NoError(t, err)
			c.conns = append(c.conns, conn)
			client := frostproto.NewFrostClient(conn)
			peers[party.ID(j+1)] = client
			cohort[j+1] = client
		}

		mgr := NewFrostSessionManager(i+1, NewGRPCFrostTransport(peers, i+1))
		v := NewFrostThresholdValidator(cometlog.NewNopLogger(), i+1, threshold, mgr, cohort).
			WithSignTimeout(time.Minute)
		v.SetKey(chainID, keys[i+1])
		c.validators[i] = v
		frostproto.RegisterFrostServer(c.servers[i], v)
	}

	for i := 0; i < total; i++ {
		lis := c.listeners[i]
		srv := c.servers[i]
		go func() { _ = srv.Serve(lis) }()
	}

	return c
}

func (c *frostValidatorCluster) close() {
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
