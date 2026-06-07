// Provides a simple distributed key-value store. The keys and
// associated values are changed via distributed consensus, meaning that the
// values are changed only when a majority of nodes in the cluster agree on
// the new value.
//
// Distributed consensus is provided via the Raft algorithm, specifically the
// Hashicorp implementation.
package signer

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"github.com/Jille/raft-grpc-leader-rpc/leaderhealth"
	raftgrpctransport "github.com/Jille/raft-grpc-transport"
	"github.com/Jille/raftadmin"
	"github.com/cometbft/cometbft/libs/log"
	"github.com/cometbft/cometbft/libs/service"
	"github.com/hashicorp/raft"
	boltdb "github.com/hashicorp/raft-boltdb/v2"
	"github.com/strangelove-ventures/horcrux/v3/signer/proto"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/reflection"
)

var _ Leader = (*RaftStore)(nil)

const (
	retainSnapshotCount = 2
)

type command struct {
	Op    string `json:"op,omitempty"`
	Key   string `json:"key,omitempty"`
	Value string `json:"value,omitempty"`
}

// Store is a simple key-value store, where all changes are made via Raft consensus.
type RaftStore struct {
	service.BaseService

	NodeID      string
	RaftDir     string
	RaftBind    string
	RaftTimeout time.Duration
	Cosigners   []Cosigner

	mu sync.Mutex
	m  map[string]string // The key-value store for the system.

	raftMu sync.RWMutex
	raft   *raft.Raft // The consensus mechanism, guarded by raftMu

	logger             log.Logger
	cosigner           *LocalCosigner
	thresholdValidator *ThresholdValidator

	grpcServer *grpc.Server

	// registerServices, when set, registers gRPC services on the Raft gRPC server instead of the
	// default Ed25519 Cosigner service. Used by the threshold-ECDSA path to serve its MPC relay on
	// the same Raft transport.
	registerServices func(*grpc.Server)
	// onLSS, when set, handles a replicated last-sign-state instead of the default Ed25519 handler.
	onLSS func(ChainSignStateConsensus)
}

// SetServiceRegistrar overrides which gRPC services are registered on the Raft server (used by the
// threshold-ECDSA path). Must be called before Start.
func (s *RaftStore) SetServiceRegistrar(f func(*grpc.Server)) {
	s.registerServices = f
}

// SetLSSHandler overrides how a replicated last-sign-state is applied (used by the threshold-ECDSA
// path to update its own SignState). Must be called before Start.
func (s *RaftStore) SetLSSHandler(f func(ChainSignStateConsensus)) {
	s.onLSS = f
}

// New returns a new Store.
func NewRaftStore(
	nodeID string, directory string, bindAddress string, timeout time.Duration,
	logger log.Logger, cosigner *LocalCosigner, cosigners []Cosigner) *RaftStore {
	cosignerRaftStore := &RaftStore{
		NodeID:      nodeID,
		RaftDir:     directory,
		RaftBind:    bindAddress,
		RaftTimeout: timeout,
		m:           make(map[string]string),
		logger:      logger,
		cosigner:    cosigner,
		Cosigners:   cosigners,
	}

	cosignerRaftStore.BaseService = *service.NewBaseService(logger, "CosignerRaftStore", cosignerRaftStore)
	return cosignerRaftStore
}

func (s *RaftStore) SetThresholdValidator(thresholdValidator *ThresholdValidator) {
	s.thresholdValidator = thresholdValidator
}

func (s *RaftStore) setRaft(r *raft.Raft) {
	s.raftMu.Lock()
	s.raft = r
	s.raftMu.Unlock()
}

func (s *RaftStore) getRaft() *raft.Raft {
	s.raftMu.RLock()
	defer s.raftMu.RUnlock()
	return s.raft
}

func (s *RaftStore) init() error {
	host := p2pURLToRaftAddress(s.RaftBind)
	_, port, err := net.SplitHostPort(host)
	if err != nil {
		return fmt.Errorf("failed to parse local address: %s, %v", host, err)
	}
	s.logger.Info("Local Raft Listening", "port", port)
	sock, err := net.Listen("tcp", fmt.Sprintf(":%s", port))
	if err != nil {
		return err
	}
	transportManager, err := s.Open()
	if err != nil {
		return err
	}
	grpcServer := grpc.NewServer()
	s.grpcServer = grpcServer
	if s.registerServices != nil {
		s.registerServices(grpcServer)
	} else {
		proto.RegisterCosignerServer(grpcServer, NewCosignerGRPCServer(s.cosigner, s.thresholdValidator, s))
	}
	transportManager.Register(grpcServer)
	leaderhealth.Setup(s.getRaft(), grpcServer, []string{"Leader"})
	raftadmin.Register(grpcServer, s.getRaft())
	reflection.Register(grpcServer)
	return grpcServer.Serve(sock)
}

// OnStart starts the raft server
func (s *RaftStore) OnStart() error {
	go func() {
		err := s.init()
		if err != nil {
			panic(err)
		}
	}()

	return nil
}

// OnStop shuts down Raft and the gRPC server so the node leaves the cluster (the remaining
// cosigners then re-elect a leader). Required for leader failover.
func (s *RaftStore) OnStop() {
	if s.getRaft() != nil {
		_ = s.getRaft().Shutdown().Error()
	}
	if s.grpcServer != nil {
		s.grpcServer.Stop()
	}
}

func p2pURLToRaftAddress(p2pURL string) string {
	url, err := url.Parse(p2pURL)
	if err != nil {
		return p2pURL
	}
	return url.Host
}

// Open opens the store. If enableSingle is set, and there are no existing peers,
// then this node becomes the first node, and therefore leader, of the cluster.
// localID should be the server identifier for this node.
func (s *RaftStore) Open() (*raftgrpctransport.Manager, error) {
	// Setup Raft configuration.
	config := raft.DefaultConfig()
	config.LocalID = raft.ServerID(s.NodeID)
	config.LogLevel = "ERROR"
	config.ElectionTimeout = s.RaftTimeout
	config.HeartbeatTimeout = s.RaftTimeout
	config.LeaderLeaseTimeout = s.RaftTimeout / 2

	// Create the snapshot store. This allows the Raft to truncate the log.
	snapshots, err := raft.NewFileSnapshotStore(s.RaftDir, retainSnapshotCount, os.Stderr)
	if err != nil {
		return nil, fmt.Errorf("file snapshot store: %s", err)
	}

	// Create the log store and stable store.
	logStoreFile := filepath.Join(s.RaftDir, "logs.dat")
	logStore, err := boltdb.NewBoltStore(logStoreFile)
	if err != nil {
		return nil, fmt.Errorf(`boltdb.NewBoltStore(%q): %v`, logStoreFile, err)
	}

	stableStoreFile := filepath.Join(s.RaftDir, "stable.dat")
	stableStore, err := boltdb.NewBoltStore(stableStoreFile)
	if err != nil {
		return nil, fmt.Errorf(`boltdb.NewBoltStore(%q): %v`, stableStoreFile, err)
	}

	raftAddress := raft.ServerAddress(p2pURLToRaftAddress(s.RaftBind))

	// Setup Raft communication.
	transportManager := raftgrpctransport.New(raftAddress, []grpc.DialOption{
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	})

	// Instantiate the Raft systems.
	ra, err := raft.NewRaft(config, (*fsm)(s), logStore, stableStore, snapshots, transportManager.Transport())
	if err != nil {
		return nil, fmt.Errorf("new raft: %s", err)
	}
	s.setRaft(ra)

	configuration := raft.Configuration{
		Servers: []raft.Server{
			{
				ID:      raft.ServerID(s.NodeID),
				Address: raftAddress,
			},
		},
	}
	for _, c := range s.Cosigners {
		configuration.Servers = append(configuration.Servers, raft.Server{
			ID:      raft.ServerID(fmt.Sprint(c.GetID())),
			Address: raft.ServerAddress(p2pURLToRaftAddress(c.GetAddress())),
		})
	}
	s.getRaft().BootstrapCluster(configuration)

	return transportManager, nil
}

// Get returns the value for the given key.
func (s *RaftStore) Get(key string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.m[key], nil
}

func (s *RaftStore) Emit(key string, value interface{}) error {
	valueJSON, err := json.Marshal(value)
	if err != nil {
		return err
	}
	return s.Set(key, string(valueJSON))
}

// Set sets the value for the given key.
func (s *RaftStore) Set(key, value string) error {
	if !s.IsLeader() {
		return fmt.Errorf("not leader")
	}

	c := &command{
		Op:    "set",
		Key:   key,
		Value: value,
	}
	b, err := json.Marshal(c)
	if err != nil {
		return err
	}

	f := s.getRaft().Apply(b, s.RaftTimeout)
	return f.Error()
}

// Delete deletes the given key.
func (s *RaftStore) Delete(key string) error {
	if s.getRaft().State() != raft.Leader {
		return fmt.Errorf("not leader")
	}

	c := &command{
		Op:  "delete",
		Key: key,
	}
	b, err := json.Marshal(c)
	if err != nil {
		return err
	}

	f := s.getRaft().Apply(b, s.RaftTimeout)
	return f.Error()
}

// Join joins a node, identified by nodeID and located at addr, to this store.
// The node must be ready to respond to Raft communications at that address.
func (s *RaftStore) Join(nodeID, addr string) error {
	configFuture := s.getRaft().GetConfiguration()
	if err := configFuture.Error(); err != nil {
		s.logger.Error("failed to get raft configuration", err)
		return err
	}

	for _, srv := range configFuture.Configuration().Servers {
		// If a node already exists with either the joining node's ID or address,
		// that node may need to be removed from the config first.
		if srv.ID == raft.ServerID(nodeID) || srv.Address == raft.ServerAddress(addr) {
			// However if *both* the ID and the address are the same, then nothing -- not even
			// a join operation -- is needed.
			if srv.Address == raft.ServerAddress(addr) && srv.ID == raft.ServerID(nodeID) {
				s.logger.Error("node already member of cluster, ignoring join request", nodeID, addr)
				return nil
			}

			future := s.getRaft().RemoveServer(srv.ID, 0, 0)
			if err := future.Error(); err != nil {
				return fmt.Errorf("error removing existing node %s at %s: %s", nodeID, addr, err)
			}
		}
	}

	f := s.getRaft().AddVoter(raft.ServerID(nodeID), raft.ServerAddress(addr), 0, 0)
	if f.Error() != nil {
		return f.Error()
	}
	s.logger.Info("node joined successfully", nodeID, addr)
	return nil
}

func (s *RaftStore) IsLeader() bool {
	if s == nil || s.getRaft() == nil {
		return false
	}
	return s.getRaft().State() == raft.Leader
}

func (s *RaftStore) GetLeader() int {
	if s == nil || s.getRaft() == nil {
		return -1
	}
	_, leaderID := s.getRaft().LeaderWithID()
	if leaderID == "" {
		return -1
	}
	id, err := strconv.Atoi(string(leaderID))
	if err != nil {
		return -1
	}
	return id
}

func (s *RaftStore) ShareSigned(lss ChainSignStateConsensus) error {
	return s.Emit(raftEventLSS, lss)
}

type fsm RaftStore

// Apply applies a Raft log entry to the key-value store.
func (f *fsm) Apply(l *raft.Log) interface{} {
	var c command
	if err := json.Unmarshal(l.Data, &c); err != nil {
		f.logger.Error("failed to unmarshal command", err.Error())
		return nil
	}

	switch c.Op {
	case "set":
		return f.applySet(c.Key, c.Value)
	case "delete":
		return f.applyDelete(c.Key)
	default:
		f.logger.Error("unrecognized command op", c.Op)
		return nil
	}
}

// Snapshot returns a snapshot of the key-value store.
func (f *fsm) Snapshot() (raft.FSMSnapshot, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	// Clone the map.
	o := make(map[string]string)
	for k, v := range f.m {
		o[k] = v
	}
	return &fsmSnapshot{store: o, logger: f.logger}, nil
}

// Restore stores the key-value store to a previous state.
func (f *fsm) Restore(rc io.ReadCloser) error {
	o := make(map[string]string)
	if err := json.NewDecoder(rc).Decode(&o); err != nil {
		return err
	}

	// Set the state from the snapshot, no lock required according to
	// Hashicorp docs.
	f.m = o
	return nil
}

func (f *fsm) applySet(key, value string) interface{} {
	eventHandler := f.getEventHandler(key)
	if eventHandler != nil {
		eventHandler(value)
	}
	if !f.shouldRetain(key) {
		return nil
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.m[key] = value
	return nil
}

func (f *fsm) applyDelete(key string) interface{} {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.m, key)
	return nil
}

type fsmSnapshot struct {
	store  map[string]string
	logger log.Logger
}

func (f *fsmSnapshot) Persist(sink raft.SnapshotSink) error {
	err := func() error {
		// Encode data.
		b, err := json.Marshal(f.store)
		if err != nil {
			return err
		}

		// Write data to sink.
		if _, err := sink.Write(b); err != nil {
			return err
		}

		// Close the sink.
		return sink.Close()
	}()

	if err != nil {
		f.logger.Error("Snapshot persist error", err.Error())
		sinkErr := sink.Cancel()
		if sinkErr != nil {
			f.logger.Error("Error cancelling sink", sinkErr.Error())
		}
	}

	return err
}

func (f *fsmSnapshot) Release() {}
