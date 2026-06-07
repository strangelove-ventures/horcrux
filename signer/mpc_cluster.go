package signer

import (
	"fmt"
	"net"
	"net/url"
	"time"

	cometlog "github.com/cometbft/cometbft/libs/log"
	cometservice "github.com/cometbft/cometbft/libs/service"
	"github.com/strangelove-ventures/horcrux/v3/signer/mpcproto"
	"github.com/taurusgroup/multi-party-sig/pkg/party"
	"google.golang.org/grpc"
	"google.golang.org/grpc/backoff"
	"google.golang.org/grpc/credentials/insecure"
)

// MPCRelayGRPCServer serves an ECDSAThresholdValidator's MPC interface (relay Send + StartSign)
// to peer cosigners over gRPC. It mirrors RemoteSignerGRPCServer and plugs into the same
// cometservice lifecycle used by the rest of horcrux.
//
// SECURITY: when the validator is built with a CosignerSecurity (the production path), every CMP
// relay message is encrypted for its recipient and signed by its sender (EncryptForPeer /
// DecryptFromPeer), so the Paillier ciphertexts and ZK proofs are confidential and authenticated
// at the application layer — the same model the Ed25519 path uses for nonce shares. The gRPC
// transport itself is plaintext, matching the rest of horcrux; mTLS could be layered on as
// defense-in-depth.
type MPCRelayGRPCServer struct {
	cometservice.BaseService

	validator  *ECDSAThresholdValidator
	logger     cometlog.Logger
	listenAddr string

	server *grpc.Server
}

// NewMPCRelayGRPCServer builds the relay server for a validator listening on listenAddr (host:port).
func NewMPCRelayGRPCServer(
	logger cometlog.Logger,
	validator *ECDSAThresholdValidator,
	listenAddr string,
) *MPCRelayGRPCServer {
	s := &MPCRelayGRPCServer{
		validator:  validator,
		logger:     logger,
		listenAddr: listenAddr,
	}
	s.BaseService = *cometservice.NewBaseService(logger, "MPCRelayGRPCServer", s)
	return s
}

func (s *MPCRelayGRPCServer) OnStart() error {
	s.logger.Info("MPC Relay GRPC Listening", "address", s.listenAddr)
	sock, err := net.Listen("tcp", s.listenAddr)
	if err != nil {
		return err
	}
	s.server = grpc.NewServer()
	mpcproto.RegisterMPCServer(s.server, s.validator)
	go s.serve(sock)
	return nil
}

func (s *MPCRelayGRPCServer) serve(sock net.Listener) {
	if err := s.server.Serve(sock); err != nil {
		panic(fmt.Errorf("mpc relay grpc server: %w", err))
	}
}

func (s *MPCRelayGRPCServer) OnStop() {
	if s.server != nil {
		s.server.GracefulStop()
	}
}

// grpcAddress extracts a dial/listen host:port from a P2P URL such as "tcp://127.0.0.1:5001".
// Falls back to the raw string if it does not parse as a URL.
func grpcAddress(p2pAddr string) string {
	if u, err := url.Parse(p2pAddr); err == nil && u.Host != "" {
		return u.Host
	}
	return p2pAddr
}

// dialMPCClient opens a (lazy) gRPC connection to a peer cosigner's MPC relay. A short reconnect
// backoff is used so that a peer which is still starting up (cold start) is reconnected to quickly
// rather than sitting in gRPC's default multi-second backoff.
func dialMPCClient(p2pAddr string) (mpcproto.MPCClient, *grpc.ClientConn, error) {
	conn, err := grpc.Dial(
		grpcAddress(p2pAddr),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithConnectParams(grpc.ConnectParams{
			Backoff: backoff.Config{
				BaseDelay:  200 * time.Millisecond,
				Multiplier: 1.6,
				MaxDelay:   3 * time.Second,
			},
			MinConnectTimeout: time.Second,
		}),
	)
	if err != nil {
		return nil, nil, err
	}
	return mpcproto.NewMPCClient(conn), conn, nil
}

// BuildECDSAThresholdValidator assembles a cosigner's threshold-ECDSA validator from the cosigner
// topology: it dials every peer's MPC relay, builds the session manager + StartSign cohort, and
// returns the validator together with the relay server to run (as a cometservice) and the peer
// connections to close on shutdown.
//
//   - selfID:    this cosigner's 1-indexed ID.
//   - threshold: number of cosigners required to sign (k in k-of-n).
//   - cosigners: every cosigner ID -> its P2P address (including selfID).
//
// The returned validator lazily loads ECDSA shards from rc by chain ID; callers may also preload
// shares with SetConfig (e.g. in tests).
func BuildECDSAThresholdValidator(
	logger cometlog.Logger,
	rc *RuntimeConfig,
	security CosignerSecurity,
	selfID, threshold int,
	cosigners map[int]string,
) (*ECDSAThresholdValidator, []cometservice.Service, []*grpc.ClientConn, error) {
	selfAddr, ok := cosigners[selfID]
	if !ok {
		return nil, nil, nil, fmt.Errorf("no cosigner config for our shard ID %d", selfID)
	}

	validator, conns, err := BuildECDSAValidatorCore(logger, rc, security, selfID, threshold, cosigners)
	if err != nil {
		return nil, nil, nil, err
	}

	relayServer := NewMPCRelayGRPCServer(logger, validator, grpcAddress(selfAddr))
	return validator, []cometservice.Service{relayServer}, conns, nil
}

// BuildECDSAValidatorCore builds the validator and its peer clients (the StartSign/relay cohort)
// from the cosigner topology, WITHOUT standing up a gRPC server for it. The caller serves the
// validator either on its own MPCRelayGRPCServer (BuildECDSAThresholdValidator) or on the shared
// Raft gRPC server (the HA path), and is responsible for closing the returned connections.
func BuildECDSAValidatorCore(
	logger cometlog.Logger,
	rc *RuntimeConfig,
	security CosignerSecurity,
	selfID, threshold int,
	cosigners map[int]string,
) (*ECDSAThresholdValidator, []*grpc.ClientConn, error) {
	if _, ok := cosigners[selfID]; !ok {
		return nil, nil, fmt.Errorf("no cosigner config for our shard ID %d", selfID)
	}

	cohort := make(map[string]mpcproto.MPCClient, len(cosigners)-1)
	transportPeers := make(map[party.ID]mpcproto.MPCClient, len(cosigners)-1)
	peerConns := make(map[int]*grpc.ClientConn, len(cosigners)-1)
	var conns []*grpc.ClientConn

	for id, addr := range cosigners {
		if id == selfID {
			continue
		}
		client, conn, err := dialMPCClient(addr)
		if err != nil {
			for _, c := range conns {
				_ = c.Close()
			}
			return nil, nil, fmt.Errorf("failed to dial cosigner %d at %s: %w", id, addr, err)
		}
		conns = append(conns, conn)
		pid := ecdsaPartyID(id)
		cohort[string(pid)] = client
		transportPeers[pid] = client
		peerConns[id] = conn
	}

	mgr := NewMPCSessionManager(selfID, NewGRPCMPCTransport(transportPeers, security, selfID))
	validator := NewECDSAThresholdValidator(logger, selfID, threshold, mgr, cohort, security).WithRuntimeConfig(rc)
	validator.SetPeerConns(peerConns)

	return validator, conns, nil
}
