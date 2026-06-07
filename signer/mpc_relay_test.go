package signer

import (
	"context"
	"net"
	"testing"
	"time"

	gethcrypto "github.com/ethereum/go-ethereum/crypto"
	"github.com/strangelove-ventures/horcrux/v3/signer/mpcproto"
	"github.com/stretchr/testify/require"
	"github.com/taurusgroup/multi-party-sig/pkg/ecdsa"
	"github.com/taurusgroup/multi-party-sig/pkg/party"
	"github.com/taurusgroup/multi-party-sig/protocols/cmp"
	"golang.org/x/sync/errgroup"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/test/bufconn"
)

// TestMPCRelayDistributed proves the networked path: each cosigner is an independent gRPC
// server with its own MPCSessionManager, connected to the others only through the relay
// (over in-memory bufconn connections that exercise the real generated gRPC stubs and the
// CBOR wire encoding). It runs a distributed key generation and then a threshold signature,
// verifying the result against the shared pubkey with go-ethereum (Heimdall's verifier).
func TestMPCRelayDistributed(t *testing.T) {
	t.Parallel()

	const (
		total     = 3
		threshold = 2
	)

	cluster := newRelayCluster(t, total)
	defer cluster.close()

	parties := ecdsaPartyIDs(total)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	// 1. Distributed key generation across all cosigners over the relay.
	keygenSession := []byte("heimdall-keygen-session-1")
	configs := make(map[int]*cmp.Config, total)
	var keygenMu errgroup.Group
	results := make([]*cmp.Config, total)
	for i := 0; i < total; i++ {
		i := i
		keygenMu.Go(func() error {
			cfg, err := cluster.managers[i].Keygen(ctx, keygenSession, parties, threshold)
			if err != nil {
				return err
			}
			results[i] = cfg
			return nil
		})
	}
	require.NoError(t, keygenMu.Wait())
	for i := 0; i < total; i++ {
		configs[i+1] = results[i]
	}

	// All cosigners must agree on the shared public key.
	pubKey := configs[1].PublicPoint()
	pubKeyBytes := mustMarshalPoint(t, pubKey)
	for id, cfg := range configs {
		require.Truef(t, pubKey.Equal(cfg.PublicPoint()), "cosigner %d disagrees on pubkey", id)
	}

	// 2. Threshold signature with cosigners {1,2} over the relay.
	signers := party.NewIDSlice([]party.ID{ecdsaPartyID(1), ecdsaPartyID(2)})
	hash := ECDSADigestSHA256.Hash([]byte("heimdall vote over the relay"))
	signSession := []byte("heimdall-sign-session-1")

	var signGrp errgroup.Group
	sigs := make([]*ecdsa.Signature, 2)
	for idx, id := range []int{1, 2} {
		idx, id := idx, id
		signGrp.Go(func() error {
			sig, err := cluster.managers[id-1].Sign(ctx, signSession, configs[id], signers, hash)
			if err != nil {
				return err
			}
			sigs[idx] = sig
			return nil
		})
	}
	require.NoError(t, signGrp.Wait())

	// Both signers produced the same valid signature; verify with go-ethereum against the pubkey.
	require.True(t, sigs[0].Verify(pubKey, hash))
	ethSig, err := sigs[0].SigEthereum()
	require.NoError(t, err)
	require.True(t, gethcrypto.VerifySignature(pubKeyBytes, hash, ethSig[:64]),
		"go-ethereum rejected the relay-produced threshold signature")
}

// relayCluster is a set of in-process cosigners wired together over bufconn gRPC connections.
type relayCluster struct {
	servers   []*grpc.Server
	conns     []*grpc.ClientConn
	managers  []*MPCSessionManager
	listeners []*bufconn.Listener
}

func newRelayCluster(t *testing.T, total int) *relayCluster {
	t.Helper()

	c := &relayCluster{
		servers:   make([]*grpc.Server, total),
		managers:  make([]*MPCSessionManager, total),
		listeners: make([]*bufconn.Listener, total),
	}

	// Listeners + servers first so peers have something to dial.
	for i := 0; i < total; i++ {
		c.listeners[i] = bufconn.Listen(1024 * 1024)
		c.servers[i] = grpc.NewServer()
	}

	// Each cosigner dials every peer (lazy connections; RPCs connect once servers are serving),
	// builds a transport over those peer clients, and registers its relay on its own server.
	for i := 0; i < total; i++ {
		peers := make(map[party.ID]mpcproto.MPCClient, total-1)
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
			peers[ecdsaPartyID(j+1)] = mpcproto.NewMPCClient(conn)
		}

		mgr := NewMPCSessionManager(i+1, NewGRPCMPCTransport(peers, nil, i+1))
		c.managers[i] = mgr
		mpcproto.RegisterMPCServer(c.servers[i], NewMPCRelayServer(mgr))
	}

	// Start serving.
	for i := 0; i < total; i++ {
		lis := c.listeners[i]
		srv := c.servers[i]
		go func() { _ = srv.Serve(lis) }()
	}

	return c
}

func (c *relayCluster) close() {
	for _, conn := range c.conns {
		_ = conn.Close()
	}
	for _, srv := range c.servers {
		srv.Stop()
	}
	for _, mgr := range c.managers {
		mgr.Close()
	}
}
