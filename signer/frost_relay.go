package signer

import (
	"context"
	"encoding/hex"
	"fmt"
	"sync"

	"github.com/strangelove-ventures/horcrux/v3/signer/frostproto"
	"github.com/taurusgroup/frost-ed25519/pkg/eddsa"
	"github.com/taurusgroup/frost-ed25519/pkg/frost"
	"github.com/taurusgroup/frost-ed25519/pkg/frost/party"
	"github.com/taurusgroup/frost-ed25519/pkg/messages"
	"github.com/taurusgroup/frost-ed25519/pkg/state"
)

const (
	frostKindKeygen = "keygen"
	frostKindSign   = "sign"
)

// FrostTransport delivers a FROST protocol message to the session participants it is destined for.
// Broadcast (To==0) goes only to the session's participants, never to cosigners outside it.
type FrostTransport interface {
	Send(ctx context.Context, sessionID []byte, kind string, msg *messages.Message, participants party.IDSlice) error
}

// frostSession drives one FROST protocol execution (keygen or sign) for the local cosigner: it
// pumps the state machine (ProcessAll after each handled message) and feeds inbound peer messages
// into it, mirroring frost-ed25519's own Handler loop.
type frostSession struct {
	id           []byte
	kind         string
	state        *state.State
	output       interface{}
	transport    FrostTransport
	participants party.IDSlice
	inbox        chan *messages.Message
}

func (s *frostSession) processAll(ctx context.Context) error {
	for _, out := range s.state.ProcessAll() {
		if err := s.transport.Send(ctx, s.id, s.kind, out, s.participants); err != nil {
			return err
		}
	}
	return nil
}

func (s *frostSession) run(ctx context.Context) (interface{}, error) {
	if err := s.processAll(ctx); err != nil { // first round
		return nil, err
	}
	for {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case msg := <-s.inbox:
			_ = s.state.HandleMessage(msg) // a rejected message is not necessarily fatal
			if err := s.processAll(ctx); err != nil {
				return nil, err
			}
		case <-s.state.Done():
			if err := s.state.WaitForError(); err != nil {
				return nil, err
			}
			return s.output, nil
		}
	}
}

// FrostSessionManager runs and routes FROST sessions for one cosigner, buffering peer messages that
// arrive before the matching local session is started. It is the FROST analogue of
// MPCSessionManager.
type FrostSessionManager struct {
	selfID    int
	transport FrostTransport

	mu       sync.Mutex
	sessions map[string]*frostSession
	buffered map[string][]*messages.Message
	cancels  map[string]context.CancelFunc
	closed   bool
	inflight sync.WaitGroup
}

// NewFrostSessionManager creates a session manager for a cosigner with the given 1-indexed ID.
func NewFrostSessionManager(selfID int, transport FrostTransport) *FrostSessionManager {
	return &FrostSessionManager{
		selfID:    selfID,
		transport: transport,
		sessions:  make(map[string]*frostSession),
		buffered:  make(map[string][]*messages.Message),
		cancels:   make(map[string]context.CancelFunc),
	}
}

// Close stops accepting new sessions and cancels in-flight ones.
func (m *FrostSessionManager) Close() {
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
}

// Deliver routes an inbound, marshaled FROST message into the matching local session, buffering it
// if that session has not started yet.
func (m *FrostSessionManager) Deliver(sessionID []byte, data []byte) error {
	msg := &messages.Message{}
	if err := msg.UnmarshalBinary(data); err != nil {
		return fmt.Errorf("failed to unmarshal FROST message: %w", err)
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

func (m *FrostSessionManager) run(
	ctx context.Context,
	sessionID []byte,
	kind string,
	st *state.State,
	output interface{},
	participants party.IDSlice,
) (interface{}, error) {
	key := hex.EncodeToString(sessionID)

	ctx, cancel := context.WithCancel(ctx)
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		cancel()
		return nil, fmt.Errorf("frost session manager is closed")
	}
	m.inflight.Add(1)
	m.cancels[key] = cancel
	s := &frostSession{
		id:           sessionID,
		kind:         kind,
		state:        st,
		output:       output,
		transport:    m.transport,
		participants: participants,
		inbox:        make(chan *messages.Message, 4096),
	}
	m.sessions[key] = s
	early := m.buffered[key]
	delete(m.buffered, key)
	m.mu.Unlock()

	for _, msg := range early {
		s.inbox <- msg
	}

	defer func() {
		cancel()
		m.mu.Lock()
		delete(m.cancels, key)
		delete(m.sessions, key)
		m.mu.Unlock()
		m.inflight.Done()
	}()

	return s.run(ctx)
}

// Keygen runs distributed key generation for this cosigner as part of `parties`.
func (m *FrostSessionManager) Keygen(
	ctx context.Context,
	sessionID []byte,
	parties party.IDSlice,
	signersRequired int,
) (*FrostCosignerKey, error) {
	st, out, err := frost.NewKeygenState(party.ID(m.selfID), parties, frostThreshold(signersRequired), frostProtocolTimeout)
	if err != nil {
		return nil, err
	}
	if _, err := m.run(ctx, sessionID, frostKindKeygen, st, out, parties); err != nil {
		return nil, err
	}
	return &FrostCosignerKey{ID: m.selfID, Secret: out.SecretKey, Public: out.Public}, nil
}

// Sign runs the FROST signing protocol among `signers` over message and returns the Ed25519
// signature. `signers` are 1-indexed cosigner IDs.
func (m *FrostSessionManager) Sign(
	ctx context.Context,
	sessionID []byte,
	key *FrostCosignerKey,
	signers []int,
	message []byte,
) (*eddsa.Signature, error) {
	signerParties := frostPartyIDsFrom(signers)
	st, out, err := frost.NewSignState(signerParties, key.Secret, key.Public, message, frostProtocolTimeout)
	if err != nil {
		return nil, err
	}
	if _, err := m.run(ctx, sessionID, frostKindSign, st, out, signerParties); err != nil {
		return nil, err
	}
	if out.Signature == nil {
		return nil, fmt.Errorf("FROST sign produced no signature")
	}
	return out.Signature, nil
}

// ----------------------------------------------------------------------------------------
// gRPC transport.
// ----------------------------------------------------------------------------------------

// grpcFrostTransport sends FROST messages to peers using one FrostClient per peer cosigner.
//
// NOTE: the relay channel is currently plaintext gRPC. Per-peer encryption/authentication of FROST
// messages via the cosigner ECIES/RSA security key (as the ECDSA path does) is a follow-up; the
// FrostMessage.from/signature fields are already reserved for it.
type grpcFrostTransport struct {
	peers  map[party.ID]frostproto.FrostClient
	selfID int
}

// NewGRPCFrostTransport builds a transport from a map of peer party ID -> Frost client. selfID is
// the sender's 1-indexed cosigner ID.
func NewGRPCFrostTransport(peers map[party.ID]frostproto.FrostClient, selfID int) FrostTransport {
	return &grpcFrostTransport{peers: peers, selfID: selfID}
}

func (t *grpcFrostTransport) Send(ctx context.Context, sessionID []byte, kind string, msg *messages.Message, participants party.IDSlice) error {
	data, err := msg.MarshalBinary()
	if err != nil {
		return fmt.Errorf("failed to marshal FROST message: %w", err)
	}

	for pid, client := range t.peers {
		if pid == msg.From {
			continue
		}
		if !msg.IsBroadcast() && msg.To != pid {
			continue
		}
		if len(participants) > 0 && !participants.Contains(pid) {
			continue
		}

		req := &frostproto.FrostMessage{SessionId: sessionID, Kind: kind, From: int32(t.selfID), Data: data}
		if _, err := client.Send(ctx, req); err != nil {
			return &FrostPeerSendError{PeerID: int(pid), Kind: kind, err: err}
		}
	}
	return nil
}

// FrostPeerSendError reports that a relay message could not be delivered to a specific peer
// cosigner. The validator uses PeerID to drop that cosigner from the signer set and retry.
type FrostPeerSendError struct {
	PeerID int
	Kind   string
	err    error
}

func (e *FrostPeerSendError) Error() string {
	return fmt.Sprintf("failed to send %s message to cosigner %d: %v", e.Kind, e.PeerID, e.err)
}

func (e *FrostPeerSendError) Unwrap() error { return e.err }
