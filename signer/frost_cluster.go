package signer

import (
	"fmt"
	"net"
	"net/url"
	"time"

	cometlog "github.com/cometbft/cometbft/libs/log"
	cometservice "github.com/cometbft/cometbft/libs/service"
	"github.com/strangelove-ventures/horcrux/v3/signer/frostproto"
	"github.com/taurusgroup/frost-ed25519/pkg/frost/party"
	"google.golang.org/grpc"
	"google.golang.org/grpc/backoff"
	"google.golang.org/grpc/credentials/insecure"
)

// FrostRelayGRPCServer serves a FrostThresholdValidator's relay interface (Send + StartSign) to
// peer cosigners over gRPC, plugging into the same cometservice lifecycle as the rest of horcrux.
//
// NOTE: the relay channel is currently plaintext gRPC (see grpcFrostTransport). Per-peer encryption
// via the cosigner ECIES/RSA security key is a follow-up.
type FrostRelayGRPCServer struct {
	cometservice.BaseService

	validator  *FrostThresholdValidator
	logger     cometlog.Logger
	listenAddr string
	server     *grpc.Server
}

// NewFrostRelayGRPCServer builds the relay server for a validator listening on listenAddr.
func NewFrostRelayGRPCServer(logger cometlog.Logger, validator *FrostThresholdValidator, listenAddr string) *FrostRelayGRPCServer {
	s := &FrostRelayGRPCServer{validator: validator, logger: logger, listenAddr: listenAddr}
	s.BaseService = *cometservice.NewBaseService(logger, "FrostRelayGRPCServer", s)
	return s
}

func (s *FrostRelayGRPCServer) OnStart() error {
	s.logger.Info("FROST Relay GRPC Listening", "address", s.listenAddr)
	sock, err := net.Listen("tcp", s.listenAddr)
	if err != nil {
		return err
	}
	s.server = grpc.NewServer()
	frostproto.RegisterFrostServer(s.server, s.validator)
	go func() {
		if err := s.server.Serve(sock); err != nil {
			panic(fmt.Errorf("frost relay grpc server: %w", err))
		}
	}()
	return nil
}

func (s *FrostRelayGRPCServer) OnStop() {
	if s.server != nil {
		s.server.GracefulStop()
	}
}

// frostGRPCAddress extracts a dial/listen host:port from a P2P URL such as "tcp://127.0.0.1:5001".
func frostGRPCAddress(p2pAddr string) string {
	if u, err := url.Parse(p2pAddr); err == nil && u.Host != "" {
		return u.Host
	}
	return p2pAddr
}

func dialFrostClient(p2pAddr string) (frostproto.FrostClient, *grpc.ClientConn, error) {
	conn, err := grpc.Dial(
		frostGRPCAddress(p2pAddr),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithConnectParams(grpc.ConnectParams{
			Backoff:           backoff.Config{BaseDelay: 200 * time.Millisecond, Multiplier: 1.6, MaxDelay: 3 * time.Second},
			MinConnectTimeout: time.Second,
		}),
	)
	if err != nil {
		return nil, nil, err
	}
	return frostproto.NewFrostClient(conn), conn, nil
}

// BuildFrostValidatorCore assembles a cosigner's FROST validator + peer clients from the cosigner
// topology, WITHOUT standing up a gRPC server. The caller serves the validator on its own
// FrostRelayGRPCServer and closes the returned connections on shutdown.
func BuildFrostValidatorCore(
	logger cometlog.Logger,
	rc *RuntimeConfig,
	selfID, threshold int,
	cosigners map[int]string,
) (*FrostThresholdValidator, []*grpc.ClientConn, error) {
	if _, ok := cosigners[selfID]; !ok {
		return nil, nil, fmt.Errorf("no cosigner config for our shard ID %d", selfID)
	}

	peers := make(map[party.ID]frostproto.FrostClient, len(cosigners)-1)
	cohort := make(map[int]frostproto.FrostClient, len(cosigners)-1)
	peerConns := make(map[int]*grpc.ClientConn, len(cosigners)-1)
	var conns []*grpc.ClientConn

	for id, addr := range cosigners {
		if id == selfID {
			continue
		}
		client, conn, err := dialFrostClient(addr)
		if err != nil {
			for _, c := range conns {
				_ = c.Close()
			}
			return nil, nil, fmt.Errorf("failed to dial cosigner %d at %s: %w", id, addr, err)
		}
		conns = append(conns, conn)
		peers[party.ID(id)] = client
		cohort[id] = client
		peerConns[id] = conn
	}

	mgr := NewFrostSessionManager(selfID, NewGRPCFrostTransport(peers, selfID))
	validator := NewFrostThresholdValidator(logger, selfID, threshold, mgr, cohort).WithRuntimeConfig(rc)
	validator.SetPeerConns(peerConns)
	return validator, conns, nil
}

// BuildFrostThresholdValidator assembles the validator and the relay server to run it as a
// cometservice, from the cosigner topology in `cosigners` (id -> P2P address, including selfID).
func BuildFrostThresholdValidator(
	logger cometlog.Logger,
	rc *RuntimeConfig,
	selfID, threshold int,
	cosigners map[int]string,
) (*FrostThresholdValidator, []cometservice.Service, []*grpc.ClientConn, error) {
	selfAddr := cosigners[selfID]
	validator, conns, err := BuildFrostValidatorCore(logger, rc, selfID, threshold, cosigners)
	if err != nil {
		return nil, nil, nil, err
	}
	relayServer := NewFrostRelayGRPCServer(logger, validator, frostGRPCAddress(selfAddr))
	return validator, []cometservice.Service{relayServer}, conns, nil
}
