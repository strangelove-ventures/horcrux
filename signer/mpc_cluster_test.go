package signer

import (
	"context"
	"fmt"
	"net"
	"testing"
	"time"

	cometlog "github.com/cometbft/cometbft/libs/log"
	cometservice "github.com/cometbft/cometbft/libs/service"
	cometproto "github.com/cometbft/cometbft/proto/tendermint/types"
	comet "github.com/cometbft/cometbft/types"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
)

// TestECDSAClusterRealTCP exercises the same config-driven wiring that `horcrux start` uses
// (BuildECDSAThresholdValidator), but over real localhost TCP sockets rather than bufconn: each
// cosigner runs its MPC relay on a real port, dials its peers, and the leader produces a
// threshold signature for a canonical CometBFT vote that CometBFT's secp256k1 verifier accepts.
func TestECDSAClusterRealTCP(t *testing.T) {
	t.Parallel()

	const (
		total     = 3
		threshold = 2
	)
	const chainID = "heimdall-137"

	configs, err := KeygenECDSA(threshold, total)
	require.NoError(t, err)

	// Real cosigner-to-cosigner ECIES security so the relay traffic is encrypted + authenticated.
	eciesKeys, err := CreateCosignerECIESShards(total)
	require.NoError(t, err)

	// Assign a real, free localhost port to each cosigner.
	cosigners := make(map[int]string, total)
	for i := 1; i <= total; i++ {
		cosigners[i] = fmt.Sprintf("tcp://127.0.0.1:%d", freePort(t))
	}

	logger := cometlog.NewNopLogger()

	var (
		services   []cometservice.Service
		conns      []*grpc.ClientConn
		validators = make(map[int]*ECDSAThresholdValidator, total)
	)
	for i := 1; i <= total; i++ {
		security := NewCosignerSecurityECIES(eciesKeys[i-1])
		// rc=nil: shares are preloaded with SetConfig below, so no disk loading is needed.
		v, svcs, cs, err := BuildECDSAThresholdValidator(logger, nil, security, i, threshold, cosigners)
		require.NoError(t, err)
		v.SetConfig(chainID, configs[i])
		v.WithSignTimeout(4 * time.Minute) // heavy CMP arithmetic; generous under -race
		validators[i] = v
		services = append(services, svcs...)
		conns = append(conns, cs...)
	}

	for _, s := range services {
		require.NoError(t, s.Start())
	}
	t.Cleanup(func() {
		for _, s := range services {
			_ = s.Stop()
		}
		for _, c := range conns {
			_ = c.Close()
		}
	})

	// Servers start serving asynchronously; wait until every cosigner's port accepts connections
	// before driving a signature.
	for id, addr := range cosigners {
		require.Truef(t, waitForListening(grpcAddress(addr), 5*time.Second),
			"cosigner %d relay never started listening on %s", id, addr)
	}

	pubKeyBytes := mustMarshalPoint(t, configs[1].PublicPoint())

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	// The leader (cosigner 1) receives the node's request and drives the threshold signature
	// over the real-TCP relay.
	vote := cometproto.Vote{Height: 1, Round: 0, Type: cometproto.PrecommitType}
	block := VoteToBlock(chainID, &vote)

	sig, _, _, err := validators[1].Sign(ctx, chainID, block)
	require.NoError(t, err)

	requireHeimdallSig(t, pubKeyBytes, comet.VoteSignBytes(chainID, &vote), sig)
}

// freePort returns an available localhost TCP port.
func freePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

// waitForListening returns true once a TCP connection to addr succeeds, or false after timeout.
func waitForListening(addr string, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		conn, err := net.DialTimeout("tcp", addr, 200*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			return true
		}
		time.Sleep(50 * time.Millisecond)
	}
	return false
}
