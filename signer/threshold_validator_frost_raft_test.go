package signer

import (
	"context"
	"fmt"
	"net"
	"testing"
	"time"

	cometed25519 "github.com/cometbft/cometbft/crypto/ed25519"
	cometlog "github.com/cometbft/cometbft/libs/log"
	cometproto "github.com/cometbft/cometbft/proto/tendermint/types"
	comet "github.com/cometbft/cometbft/types"
	"github.com/strangelove-ventures/horcrux/v3/signer/frostproto"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
)

// TestFrostRaftCluster runs the full HA path on a real Raft cluster: three cosigners elect a
// leader, the leader orchestrates a threshold signature, a non-leader's request is proxied to the
// leader, and after the leader is stopped a new leader is elected and signing continues — with the
// high watermark replicated via Raft so no cross-cosigner double-sign is possible. Verified with
// cometbft ed25519.
func TestFrostRaftCluster(t *testing.T) {
	const (
		total     = 3
		threshold = 2
	)
	const chainID = "cosmoshub-4"

	keys, err := KeygenFROST(threshold, total)
	require.NoError(t, err)

	cluster := newFrostRaftCluster(t, total, threshold, chainID, keys)
	defer cluster.close()

	pubKey := cometed25519.PubKey(keys[1].GroupPublicKey())

	leaderID := cluster.waitForLeader(t, 0, 30*time.Second)
	t.Logf("elected leader: cosigner %d", leaderID)

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	// Sign via the leader, then via a follower (proxied), then after a failover.
	frostSignAndVerify(t, ctx, cluster.byID(leaderID), chainID, pubKey, 10)
	frostSignAndVerify(t, ctx, cluster.anyFollower(leaderID), chainID, pubKey, 11)

	t.Logf("stopping leader cosigner %d to force failover", leaderID)
	cluster.stop(leaderID)

	newLeaderID := cluster.waitForLeader(t, leaderID, 60*time.Second)
	t.Logf("new leader after failover: cosigner %d", newLeaderID)

	frostSignAndVerify(t, ctx, cluster.byID(newLeaderID), chainID, pubKey, 12)
}

func frostSignAndVerify(
	t *testing.T,
	ctx context.Context,
	v *FrostThresholdValidator,
	chainID string,
	pubKey cometed25519.PubKey,
	height int64,
) {
	t.Helper()
	vote := cometproto.Vote{Height: height, Round: 0, Type: cometproto.PrecommitType}
	sig, _, _, err := v.Sign(ctx, chainID, VoteToBlock(chainID, &vote))
	require.NoError(t, err)
	require.True(t, pubKey.VerifySignature(comet.VoteSignBytes(chainID, &vote), sig),
		"signature at height %d must verify", height)
}

type frostRaftCluster struct {
	ids        []int
	addrs      map[int]string
	validators map[int]*FrostThresholdValidator
	stores     map[int]*RaftStore
	stopped    map[int]bool
}

func newFrostRaftCluster(t *testing.T, total, threshold int, chainID string, keys map[int]*FrostCosignerKey) *frostRaftCluster {
	t.Helper()
	c := &frostRaftCluster{
		addrs:      make(map[int]string, total),
		validators: make(map[int]*FrostThresholdValidator, total),
		stores:     make(map[int]*RaftStore, total),
		stopped:    make(map[int]bool, total),
	}
	ports := frostFreePorts(t, total)
	for i := 1; i <= total; i++ {
		c.ids = append(c.ids, i)
		c.addrs[i] = fmt.Sprintf("tcp://127.0.0.1:%d", ports[i-1])
	}

	logger := cometlog.NewNopLogger()
	raftTimeout := 600 * time.Millisecond

	for i := 1; i <= total; i++ {
		validator, _, err := BuildFrostValidatorCore(logger, nil, i, threshold, c.addrs)
		require.NoError(t, err)
		validator.SetKey(chainID, keys[i])
		validator.WithSignTimeout(time.Minute)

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
		store.SetServiceRegistrar(func(s *grpc.Server) { frostproto.RegisterFrostServer(s, v) })
		store.SetLSSHandler(v.ApplyReplicatedSignState)
		v.SetLeader(store)

		c.validators[i] = validator
		c.stores[i] = store
	}

	for _, id := range c.ids {
		require.NoError(t, c.stores[id].Start())
	}
	for _, id := range c.ids {
		require.Truef(t, frostWaitForListening(frostGRPCAddress(c.addrs[id]), 10*time.Second),
			"cosigner %d raft server never started listening on %s", id, c.addrs[id])
	}
	return c
}

func (c *frostRaftCluster) byID(id int) *FrostThresholdValidator { return c.validators[id] }

func (c *frostRaftCluster) waitForLeader(t *testing.T, exclude int, timeout time.Duration) int {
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
		live := 0
		for _, id := range c.ids {
			if !c.stopped[id] {
				live++
			}
		}
		for leader, n := range counts {
			if n >= live/2+1 {
				return leader
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("no leader elected within %s (excluding %d)", timeout, exclude)
	return -1
}

func (c *frostRaftCluster) anyFollower(leaderID int) *FrostThresholdValidator {
	for _, id := range c.ids {
		if id != leaderID && !c.stopped[id] {
			return c.validators[id]
		}
	}
	return nil
}

func (c *frostRaftCluster) stop(id int) {
	if c.stopped[id] {
		return
	}
	_ = c.stores[id].Stop()
	c.stopped[id] = true
}

func (c *frostRaftCluster) close() {
	for _, id := range c.ids {
		c.stop(id)
	}
}

func frostFreePorts(t *testing.T, n int) []int {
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

func frostWaitForListening(addr string, timeout time.Duration) bool {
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
