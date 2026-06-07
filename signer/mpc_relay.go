package signer

import (
	"context"
	"encoding/hex"
	"fmt"
	"strconv"
	"sync"

	"github.com/strangelove-ventures/horcrux/v3/signer/mpcproto"
	"github.com/taurusgroup/multi-party-sig/pkg/ecdsa"
	"github.com/taurusgroup/multi-party-sig/pkg/math/curve"
	"github.com/taurusgroup/multi-party-sig/pkg/party"
	"github.com/taurusgroup/multi-party-sig/pkg/pool"
	"github.com/taurusgroup/multi-party-sig/pkg/protocol"
	"github.com/taurusgroup/multi-party-sig/protocols/cmp"
)

// Protocol kinds carried on the wire for routing/observability.
const (
	mpcKindKeygen  = "keygen"
	mpcKindPresign = "presign"
	mpcKindSign    = "sign"
)

// MPCTransport delivers a single multi-party-sig protocol message to the peers it is destined
// for. The local party is never sent to. There are two implementations:
//   - grpcMPCTransport: production, over the existing cosigner gRPC connections.
//   - chanMPCTransport: in-memory, for tests.
//
// Broadcast vs point-to-point is encoded in msg.To ("" means broadcast); implementations
// consult msg.IsFor(peer) so the same routing rule the in-process driver uses also applies
// across the network.
type MPCTransport interface {
	// Send delivers msg to the session participants it is destined for. participants bounds the
	// recipients: a broadcast (msg.To == "") goes only to participants of this session, never to
	// cosigners outside it (which may be down and would otherwise fail the round).
	Send(ctx context.Context, sessionID []byte, kind string, msg *protocol.Message, participants party.IDSlice) error
}

// mpcSession drives one protocol execution (keygen/presign/sign) for the local party: it pumps
// outgoing handler messages to the transport and feeds inbound peer messages into the handler.
type mpcSession struct {
	id           []byte
	kind         string
	handler      *protocol.MultiHandler
	transport    MPCTransport
	participants party.IDSlice
	inbox        chan *protocol.Message
}

func (s *mpcSession) run(ctx context.Context) (interface{}, error) {
	for {
		select {
		case <-ctx.Done():
			stopHandlerSafely(s.handler)
			return nil, ctx.Err()
		case out, ok := <-s.handler.Listen():
			if !ok {
				// Channel closed: the protocol has finished (successfully or with an abort).
				return s.handler.Result()
			}
			if err := s.transport.Send(ctx, s.id, s.kind, out, s.participants); err != nil {
				stopHandlerSafely(s.handler)
				return nil, fmt.Errorf("mpc transport send failed: %w", err)
			}
		case in := <-s.inbox:
			s.handler.Accept(in)
		}
	}
}

// stopHandlerSafely calls MultiHandler.Stop, recovering from the "send on closed channel" panic it
// raises if the protocol has already finished (its Stop is not safe to call after completion). We
// only Stop to abort an unfinished session, so swallowing that race is correct.
func stopHandlerSafely(h *protocol.MultiHandler) {
	defer func() { _ = recover() }()
	h.Stop()
}

// MPCSessionManager runs and routes multi-party-sig sessions for one cosigner. It owns the
// local party's worker pool and a registry of in-flight sessions, buffering any peer messages
// that arrive before the matching local session has been started (a benign race when one
// cosigner begins a round slightly ahead of another).
type MPCSessionManager struct {
	selfID    party.ID
	transport MPCTransport
	pool      *pool.Pool

	mu       sync.Mutex
	sessions map[string]*mpcSession
	buffered map[string][]*protocol.Message
	cancels  map[string]context.CancelFunc
	closed   bool
	inflight sync.WaitGroup
}

// NewMPCSessionManager creates a session manager for a cosigner with the given 1-indexed ID.
//
// The CMP arithmetic runs single-threaded (nil pool): multi-party-sig parallelizes message
// verification with the worker pool, but that path concurrently mutates shared saferith.Nat
// values (the Paillier modulus from the config), which is a data race. Running serially is correct
// and keeps each cosigner's own work single-threaded; cross-cosigner concurrency is unaffected.
func NewMPCSessionManager(selfID int, transport MPCTransport) *MPCSessionManager {
	return &MPCSessionManager{
		selfID:    ecdsaPartyID(selfID),
		transport: transport,
		pool:      nil,
		sessions:  make(map[string]*mpcSession),
		buffered:  make(map[string][]*protocol.Message),
		cancels:   make(map[string]context.CancelFunc),
	}
}

// Close stops accepting new sessions, cancels any in-flight ones, waits for them to finish, and
// only then tears down the worker pool. Tearing the pool down while a session goroutine is still
// using it (e.g. a background presign) would panic with "send on closed channel".
func (m *MPCSessionManager) Close() {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return
	}
	m.closed = true
	cancels := make([]context.CancelFunc, 0, len(m.cancels))
	for _, c := range m.cancels {
		cancels = append(cancels, c)
	}
	m.mu.Unlock()

	for _, c := range cancels {
		c()
	}
	m.inflight.Wait()

	if m.pool != nil {
		m.pool.TearDown()
	}
}

// Deliver routes an inbound, CBOR-serialized protocol message (received over the wire) into the
// matching local session, buffering it if that session has not started yet. It is safe for
// concurrent use and never blocks on protocol progress.
func (m *MPCSessionManager) Deliver(sessionID []byte, data []byte) error {
	msg := &protocol.Message{}
	if err := msg.UnmarshalBinary(data); err != nil {
		return fmt.Errorf("failed to unmarshal protocol message: %w", err)
	}

	key := hex.EncodeToString(sessionID)
	m.mu.Lock()
	s, ok := m.sessions[key]
	if !ok {
		m.buffered[key] = append(m.buffered[key], msg)
		m.mu.Unlock()
		return nil
	}
	m.mu.Unlock()

	s.inbox <- msg
	return nil
}

// run starts a session for the given StartFunc, drains any buffered early messages into it, and
// blocks until the protocol completes, returning the handler result.
func (m *MPCSessionManager) run(
	ctx context.Context,
	sessionID []byte,
	kind string,
	participants party.IDSlice,
	start protocol.StartFunc,
) (interface{}, error) {
	key := hex.EncodeToString(sessionID)

	// Reserve a slot under the lock so Close (which waits on inflight before tearing down the pool)
	// cannot race with the pool use inside NewMultiHandler/s.run below.
	ctx, cancel := context.WithCancel(ctx)
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		cancel()
		return nil, fmt.Errorf("session manager is closed")
	}
	m.inflight.Add(1)
	m.cancels[key] = cancel
	m.mu.Unlock()

	defer func() {
		cancel()
		m.mu.Lock()
		delete(m.cancels, key)
		delete(m.sessions, key)
		m.mu.Unlock()
		m.inflight.Done()
	}()

	handler, err := protocol.NewMultiHandler(start, sessionID)
	if err != nil {
		return nil, fmt.Errorf("failed to create %s handler: %w", kind, err)
	}

	s := &mpcSession{
		id:           sessionID,
		kind:         kind,
		handler:      handler,
		transport:    m.transport,
		participants: participants,
		// Generously buffered so the gRPC receive path never blocks on protocol progress.
		inbox: make(chan *protocol.Message, 4096),
	}

	m.mu.Lock()
	m.sessions[key] = s
	early := m.buffered[key]
	delete(m.buffered, key)
	m.mu.Unlock()

	for _, msg := range early {
		s.inbox <- msg
	}

	return s.run(ctx)
}

// Keygen runs distributed key generation for this cosigner as part of `parties`, returning this
// cosigner's share. `signersRequired` is the k in k-of-n. All cosigners must invoke this with
// the same sessionID and party set.
func (m *MPCSessionManager) Keygen(
	ctx context.Context,
	sessionID []byte,
	parties party.IDSlice,
	signersRequired int,
) (*cmp.Config, error) {
	start := cmp.Keygen(curve.Secp256k1{}, m.selfID, parties, cmpThreshold(signersRequired), m.pool)
	res, err := m.run(ctx, sessionID, mpcKindKeygen, parties, start)
	if err != nil {
		return nil, err
	}
	cfg, ok := res.(*cmp.Config)
	if !ok {
		return nil, fmt.Errorf("unexpected keygen result type %T", res)
	}
	return cfg, nil
}

// Presign runs the message-independent presign phase among `signers`, returning this cosigner's
// presignature (secret, single-use).
func (m *MPCSessionManager) Presign(
	ctx context.Context,
	sessionID []byte,
	config *cmp.Config,
	signers party.IDSlice,
) (*ecdsa.PreSignature, error) {
	cfg, err := cloneConfig(config)
	if err != nil {
		return nil, err
	}
	start := cmp.Presign(cfg, signers, m.pool)
	res, err := m.run(ctx, sessionID, mpcKindPresign, signers, start)
	if err != nil {
		return nil, err
	}
	ps, ok := res.(*ecdsa.PreSignature)
	if !ok {
		return nil, fmt.Errorf("unexpected presign result type %T", res)
	}
	return ps, nil
}

// Sign runs the full online signing protocol among `signers` over messageHash.
func (m *MPCSessionManager) Sign(
	ctx context.Context,
	sessionID []byte,
	config *cmp.Config,
	signers party.IDSlice,
	messageHash []byte,
) (*ecdsa.Signature, error) {
	cfg, err := cloneConfig(config)
	if err != nil {
		return nil, err
	}
	start := cmp.Sign(cfg, signers, messageHash, m.pool)
	res, err := m.run(ctx, sessionID, mpcKindSign, signers, start)
	if err != nil {
		return nil, err
	}
	return asSignature(res)
}

// SignOnline combines a pre-generated presignature with messageHash in a single online round.
func (m *MPCSessionManager) SignOnline(
	ctx context.Context,
	sessionID []byte,
	config *cmp.Config,
	presignature *ecdsa.PreSignature,
	signers party.IDSlice,
	messageHash []byte,
) (*ecdsa.Signature, error) {
	cfg, err := cloneConfig(config)
	if err != nil {
		return nil, err
	}
	start := cmp.PresignOnline(cfg, presignature, messageHash, m.pool)
	res, err := m.run(ctx, sessionID, mpcKindSign, signers, start)
	if err != nil {
		return nil, err
	}
	return asSignature(res)
}

// cloneConfig deep-copies a cmp.Config so a session never mutates a config shared with another
// concurrent session on the same cosigner (e.g. a signature and a background presign). CMP message
// verification mutates saferith.Nat values inside the config in place (resizing limbs), which is a
// data race when two sessions share one config; each session works on its own copy instead.
func cloneConfig(config *cmp.Config) (*cmp.Config, error) {
	b, err := config.MarshalBinary()
	if err != nil {
		return nil, fmt.Errorf("failed to clone config: %w", err)
	}
	clone := cmp.EmptyConfig(config.Group)
	if err := clone.UnmarshalBinary(b); err != nil {
		return nil, fmt.Errorf("failed to clone config: %w", err)
	}
	return clone, nil
}

func asSignature(res interface{}) (*ecdsa.Signature, error) {
	sig, ok := res.(*ecdsa.Signature)
	if !ok {
		return nil, fmt.Errorf("unexpected signature result type %T", res)
	}
	return sig, nil
}

// ----------------------------------------------------------------------------------------
// gRPC transport + server.
// ----------------------------------------------------------------------------------------

// grpcMPCTransport sends protocol messages to peers using one MPCClient per peer party.
//
// When security is non-nil, each message is encrypted for its specific recipient and signed,
// so CMP protocol material (Paillier ciphertexts, ZK proofs) is confidential and authenticated
// on the wire; when nil, messages are sent in plaintext (used by lower-level relay tests).
type grpcMPCTransport struct {
	peers    map[party.ID]mpcproto.MPCClient
	security CosignerSecurity
	selfID   int
}

// NewGRPCMPCTransport builds a transport from a map of peer party ID -> MPC client. The local
// party must not be present in the map (a party never sends to itself). security may be nil to
// disable per-message encryption; selfID is the sender's 1-indexed cosigner ID.
func NewGRPCMPCTransport(peers map[party.ID]mpcproto.MPCClient, security CosignerSecurity, selfID int) MPCTransport {
	return &grpcMPCTransport{peers: peers, security: security, selfID: selfID}
}

func (t *grpcMPCTransport) Send(ctx context.Context, sessionID []byte, kind string, msg *protocol.Message, participants party.IDSlice) error {
	data, err := msg.MarshalBinary()
	if err != nil {
		return fmt.Errorf("failed to marshal protocol message: %w", err)
	}

	for pid, client := range t.peers {
		if !msg.IsFor(pid) {
			continue
		}
		// Only deliver to cosigners participating in this session — never to peers outside it,
		// which may be offline and would otherwise fail an otherwise-valid round.
		if len(participants) > 0 && !participants.Contains(pid) {
			continue
		}

		req := &mpcproto.MPCMessage{SessionId: sessionID, Kind: kind, From: int32(t.selfID), Data: data}
		if t.security != nil {
			peerID, err := strconv.Atoi(string(pid))
			if err != nil {
				return fmt.Errorf("invalid peer party ID %q: %w", pid, err)
			}
			ciphertext, signature, err := t.security.EncryptForPeer(peerID, data)
			if err != nil {
				return fmt.Errorf("failed to encrypt %s message for %s: %w", kind, pid, err)
			}
			req.Data = ciphertext
			req.Signature = signature
		}

		if _, err := client.Send(ctx, req); err != nil {
			peerID, _ := strconv.Atoi(string(pid))
			return &PeerSendError{PeerID: peerID, Kind: kind, err: err}
		}
	}
	return nil
}

// PeerSendError reports that a relay message could not be delivered to a specific peer cosigner.
// The validator uses PeerID to drop that cosigner from the signer set and retry.
type PeerSendError struct {
	PeerID int
	Kind   string
	err    error
}

func (e *PeerSendError) Error() string {
	return fmt.Sprintf("failed to send %s message to cosigner %d: %v", e.Kind, e.PeerID, e.err)
}

func (e *PeerSendError) Unwrap() error { return e.err }

// MPCRelayServer adapts an MPCSessionManager to the generated gRPC MPCServer interface, routing
// inbound peer messages into the manager. Register it on the cosigner's gRPC server alongside
// the existing Cosigner service.
type MPCRelayServer struct {
	mpcproto.UnimplementedMPCServer
	mgr *MPCSessionManager
}

// NewMPCRelayServer wraps a session manager as a gRPC MPC service.
func NewMPCRelayServer(mgr *MPCSessionManager) *MPCRelayServer {
	return &MPCRelayServer{mgr: mgr}
}

func (s *MPCRelayServer) Send(_ context.Context, req *mpcproto.MPCMessage) (*mpcproto.MPCAck, error) {
	if err := s.mgr.Deliver(req.SessionId, req.Data); err != nil {
		return nil, err
	}
	return &mpcproto.MPCAck{}, nil
}
