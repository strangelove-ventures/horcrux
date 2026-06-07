package signer

import (
	"context"
	"fmt"
	"net"
	"testing"
	"time"

	cometlog "github.com/cometbft/cometbft/libs/log"
	cometproto "github.com/cometbft/cometbft/proto/tendermint/types"
	comet "github.com/cometbft/cometbft/types"
	"github.com/strangelove-ventures/horcrux/v3/signer/mpcproto"
	"github.com/stretchr/testify/require"
	"github.com/taurusgroup/multi-party-sig/protocols/cmp"
	"google.golang.org/grpc"
)

// TestECDSARaftCluster runs the full HA path on a real Raft cluster: three cosigners elect a
// leader, the leader orchestrates a threshold signature, a non-leader's request is transparently
// proxied to the leader, and after the leader is stopped a new leader is elected and signing
// continues — all verified with Heimdall's secp256k1eth verifier (keccak256, 65-byte).
func TestECDSARaftCluster(t *testing.T) {
	const (
		total     = 3
		threshold = 2
	)
	const chainID = "heimdall-137"

	configs, err := KeygenECDSA(threshold, total)
	require.NoError(t, err)

	cluster := newRaftCluster(t, total, threshold, chainID, configs)
	defer cluster.close()

	pubKeyBytes := mustMarshalPoint(t, configs[1].PublicPoint())

	// 1. Wait for a leader to be elected.
	leaderID := cluster.waitForLeader(t, 30*time.Second)
	t.Logf("elected leader: cosigner %d", leaderID)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	// 2. Sign via the leader.
	signAndVerify(t, ctx, cluster.byID(leaderID), chainID, pubKeyBytes, 10)

	// 3. Sign via a non-leader: the request is proxied to the leader and still produces a valid
	//    signature for the shared pubkey.
	follower := cluster.anyFollower(leaderID)
	signAndVerify(t, ctx, follower, chainID, pubKeyBytes, 11)

	// 4. Failover: stop the leader, wait for re-election, and keep signing.
	t.Logf("stopping leader cosigner %d to force failover", leaderID)
	cluster.stop(leaderID)

	newLeaderID := cluster.waitForLeaderExcluding(t, leaderID, 60*time.Second)
	t.Logf("new leader after failover: cosigner %d", newLeaderID)

	// All surviving cosigners must still be serving (diagnostic for relay reachability).
	for _, id := range cluster.ids {
		if cluster.stopped[id] {
			continue
		}
		require.Truef(t, waitForListening(grpcAddress(cluster.addrs[id]), 5*time.Second),
			"surviving cosigner %d not listening after failover (addr %s)", id, cluster.addrs[id])
	}

	signAndVerify(t, ctx, cluster.byID(newLeaderID), chainID, pubKeyBytes, 12)
}

func signAndVerify(
	t *testing.T,
	ctx context.Context,
	v *ECDSAThresholdValidator,
	chainID string,
	pubKeyBytes []byte,
	height int64,
) {
	t.Helper()
	vote := cometproto.Vote{Height: height, Round: 0, Type: cometproto.PrecommitType}
	sig, _, _, err := v.Sign(ctx, chainID, VoteToBlock(chainID, &vote))
	require.NoError(t, err)
	requireHeimdallSig(t, pubKeyBytes, comet.VoteSignBytes(chainID, &vote), sig)
}

// raftCluster is a set of in-process cosigners, each an ECDSAThresholdValidator served on its own
// real Raft gRPC node.
type raftCluster struct {
	ids        []int
	addrs      map[int]string
	validators map[int]*ECDSAThresholdValidator
	stores     map[int]*RaftStore
	stopped    map[int]bool
}

func newRaftCluster(
	t *testing.T,
	total, threshold int,
	chainID string,
	configs map[int]*cmp.Config,
) *raftCluster {
	t.Helper()

	c := &raftCluster{
		addrs:      make(map[int]string, total),
		validators: make(map[int]*ECDSAThresholdValidator, total),
		stores:     make(map[int]*RaftStore, total),
		stopped:    make(map[int]bool, total),
	}
	ports := freePortsUnique(t, total)
	for i := 1; i <= total; i++ {
		c.ids = append(c.ids, i)
		c.addrs[i] = fmt.Sprintf("tcp://127.0.0.1:%d", ports[i-1])
	}

	eciesKeys, err := CreateCosignerECIESShards(total)
	require.NoError(t, err)

	logger := cometlog.NewNopLogger()
	raftTimeout := 600 * time.Millisecond

	for i := 1; i <= total; i++ {
		security := NewCosignerSecurityECIES(eciesKeys[i-1])
		validator, _, err := BuildECDSAValidatorCore(logger, nil, security, i, threshold, c.addrs)
		require.NoError(t, err)
		validator.SetConfig(chainID, configs[i])
		validator.WithSignTimeout(4 * time.Minute)
		validator.WithPresignTarget(0) // isolate the Raft path: full online sign only

		remotes := make([]Cosigner, 0, total-1)
		for j := 1; j <= total; j++ {
			if j == i {
				continue
			}
			rc, err := NewRemoteCosigner(j, c.addrs[j])
			require.NoError(t, err)
			remotes = append(remotes, rc)
		}

		store := NewRaftStore(fmt.Sprint(i), t.TempDir(), c.addrs[i], raftTimeout, logger, nil, remotes)
		v := validator
		store.SetServiceRegistrar(func(s *grpc.Server) { mpcproto.RegisterMPCServer(s, v) })
		store.SetLSSHandler(v.ApplyReplicatedSignState)
		v.SetLeader(store)

		c.validators[i] = validator
		c.stores[i] = store
	}

	for _, id := range c.ids {
		require.NoError(t, c.stores[id].Start())
	}
	// Wait until every node's Raft gRPC server is actually accepting connections.
	for _, id := range c.ids {
		require.Truef(t, waitForListening(grpcAddress(c.addrs[id]), 10*time.Second),
			"cosigner %d raft server never started listening on %s", id, c.addrs[id])
	}
	return c
}

// freePortsUnique returns n distinct free localhost ports by holding all listeners open at once
// before releasing them (sequential freePort calls can return the same port).
func freePortsUnique(t *testing.T, n int) []int {
	t.Helper()
	listeners := make([]net.Listener, 0, n)
	ports := make([]int, 0, n)
	for i := 0; i < n; i++ {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		listeners = append(listeners, l)
		ports = append(ports, l.Addr().(*net.TCPAddr).Port)
	}
	for _, l := range listeners {
		_ = l.Close()
	}
	return ports
}

func (c *raftCluster) byID(id int) *ECDSAThresholdValidator { return c.validators[id] }

func (c *raftCluster) waitForLeader(t *testing.T, timeout time.Duration) int {
	return c.waitForLeaderExcluding(t, 0, timeout)
}

// waitForLeaderExcluding waits until a leader other than `exclude` is elected and agreed upon by a
// majority of the live stores.
func (c *raftCluster) waitForLeaderExcluding(t *testing.T, exclude int, timeout time.Duration) int {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		counts := make(map[int]int)
		for _, id := range c.ids {
			if c.stopped[id] {
				continue
			}
			l := c.stores[id].GetLeader()
			if l > 0 && l != exclude && !c.stopped[l] {
				counts[l]++
			}
		}
		for leader, n := range counts {
			if n >= c.liveMajority() {
				return leader
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("no leader elected within %s (excluding %d)", timeout, exclude)
	return -1
}

func (c *raftCluster) liveMajority() int {
	live := 0
	for _, id := range c.ids {
		if !c.stopped[id] {
			live++
		}
	}
	return live/2 + 1
}

func (c *raftCluster) anyFollower(leaderID int) *ECDSAThresholdValidator {
	for _, id := range c.ids {
		if id != leaderID && !c.stopped[id] {
			return c.validators[id]
		}
	}
	return nil
}

func (c *raftCluster) stop(id int) {
	if c.stopped[id] {
		return
	}
	_ = c.stores[id].Stop()
	c.stopped[id] = true
}

func (c *raftCluster) close() {
	for _, id := range c.ids {
		c.stop(id)
	}
}
