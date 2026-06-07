package signer

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"sync"
	"time"

	cometlog "github.com/cometbft/cometbft/libs/log"
	"github.com/google/uuid"
	"github.com/strangelove-ventures/horcrux/v3/signer/frostproto"
	"google.golang.org/grpc"
	"google.golang.org/grpc/connectivity"
)

// FrostThresholdValidator is the FROST-Ed25519 threshold signer. It plugs into the same
// priv-validator socket path (ReconnRemoteSigner -> PrivValidator) as the Ed25519 and ECDSA paths,
// so a CometBFT node can request vote/proposal signatures over its normal socket and receive a
// standard Ed25519 threshold signature.
//
// Each cosigner runs one FrostThresholdValidator playing two roles:
//   - PrivValidator (leader): the cosigner whose socket received the request tells the signer set
//     to join the session (StartSign), runs its own share of the FROST signing protocol, and
//     returns the assembled signature.
//   - frostproto.FrostServer (participant): serves inbound relay messages (Send) and StartSign
//     requests, joining signing sessions started by whichever cosigner is leading.
type FrostThresholdValidator struct {
	frostproto.UnimplementedFrostServer

	logger    cometlog.Logger
	selfID    int
	threshold int

	mgr    *FrostSessionManager
	cohort map[int]frostproto.FrostClient
	// peerConns holds the gRPC connection to each peer cosigner, used to gauge liveness.
	peerConns map[int]*grpc.ClientConn

	// leader, when non-nil, is the Raft leadership oracle: a non-leader proxies sign requests to the
	// leader and the leader replicates its high watermark via ShareSigned. When nil, this validator
	// always leads (standalone / test).
	leader Leader

	runtimeConfig *RuntimeConfig
	signTimeout   time.Duration

	mu   sync.Mutex
	keys map[string]*FrostCosignerKey // chainID -> this cosigner's shard

	signMu     sync.Mutex
	signStates sync.Map

	failMu          sync.Mutex
	recentFailures  map[int]time.Time
	failureCooldown time.Duration
}

var (
	_ PrivValidator          = (*FrostThresholdValidator)(nil)
	_ frostproto.FrostServer = (*FrostThresholdValidator)(nil)
)

// NewFrostThresholdValidator constructs a validator for cosigner selfID (1-indexed). `threshold` is
// the number of cosigners required to sign (k in k-of-n). mgr relays FROST messages to peers and
// cohort maps each peer's cosigner ID to a relay client for StartSign.
func NewFrostThresholdValidator(
	logger cometlog.Logger,
	selfID, threshold int,
	mgr *FrostSessionManager,
	cohort map[int]frostproto.FrostClient,
) *FrostThresholdValidator {
	return &FrostThresholdValidator{
		logger:          logger,
		selfID:          selfID,
		threshold:       threshold,
		mgr:             mgr,
		cohort:          cohort,
		signTimeout:     30 * time.Second,
		keys:            make(map[string]*FrostCosignerKey),
		recentFailures:  make(map[int]time.Time),
		failureCooldown: 10 * time.Second,
	}
}

// WithRuntimeConfig enables lazy loading of FROST shards from disk by chain ID.
func (v *FrostThresholdValidator) WithRuntimeConfig(rc *RuntimeConfig) *FrostThresholdValidator {
	v.runtimeConfig = rc
	return v
}

// SetLeader installs the Raft leadership oracle. Call before serving requests.
func (v *FrostThresholdValidator) SetLeader(l Leader) { v.leader = l }

// SetPeerConns provides the gRPC connections used to gauge peer liveness for signer-set selection.
func (v *FrostThresholdValidator) SetPeerConns(conns map[int]*grpc.ClientConn) { v.peerConns = conns }

func (v *FrostThresholdValidator) peerLikelyLive(id int) bool {
	if v.recentlyFailed(id) {
		return false
	}
	conn, ok := v.peerConns[id]
	if !ok || conn == nil {
		return true
	}
	switch conn.GetState() {
	case connectivity.TransientFailure, connectivity.Shutdown:
		return false
	default:
		return true
	}
}

// WithSignTimeout overrides the per-signature session timeout (default 30s).
func (v *FrostThresholdValidator) WithSignTimeout(d time.Duration) *FrostThresholdValidator {
	v.signTimeout = d
	return v
}

// SetKey preloads this cosigner's shard for a chain (used at setup/test time).
func (v *FrostThresholdValidator) SetKey(chainID string, key *FrostCosignerKey) {
	v.mu.Lock()
	v.keys[chainID] = key
	v.mu.Unlock()
}

func (v *FrostThresholdValidator) keyFor(chainID string) (*FrostCosignerKey, error) {
	v.mu.Lock()
	key, ok := v.keys[chainID]
	v.mu.Unlock()
	if ok {
		return key, nil
	}
	if v.runtimeConfig == nil {
		return nil, fmt.Errorf("no FROST shard loaded for chain %s", chainID)
	}
	keyFile, err := v.runtimeConfig.KeyFileExistsCosignerFROST(chainID)
	if err != nil {
		return nil, err
	}
	loaded, err := LoadFrostCosignerKey(keyFile)
	if err != nil {
		return nil, fmt.Errorf("error reading cosigner FROST key: %w", err)
	}
	if loaded.ID != v.selfID {
		return nil, fmt.Errorf("shard ID (%d) in %s does not match cosigner ID (%d)", loaded.ID, keyFile, v.selfID)
	}
	v.mu.Lock()
	v.keys[chainID] = &loaded
	v.mu.Unlock()
	return &loaded, nil
}

func (v *FrostThresholdValidator) signStateFor(chainID string) (*SignState, error) {
	if s, ok := v.signStates.Load(chainID); ok {
		return s.(*SignState), nil
	}
	var (
		ss  *SignState
		err error
	)
	if v.runtimeConfig != nil {
		ss, err = LoadOrCreateSignState(v.runtimeConfig.FrostStateFile(chainID))
		if err != nil {
			return nil, err
		}
	} else {
		ss = NewInMemorySignState()
	}
	actual, _ := v.signStates.LoadOrStore(chainID, ss)
	return actual.(*SignState), nil
}

func (v *FrostThresholdValidator) recordFailure(id int) {
	v.failMu.Lock()
	v.recentFailures[id] = time.Now()
	v.failMu.Unlock()
}

func (v *FrostThresholdValidator) recentlyFailed(id int) bool {
	v.failMu.Lock()
	defer v.failMu.Unlock()
	at, ok := v.recentFailures[id]
	if !ok {
		return false
	}
	if time.Since(at) > v.failureCooldown {
		delete(v.recentFailures, id)
		return false
	}
	return true
}

// signerSet returns this cosigner plus the lowest-ID other cosigners (skipping recently-failed
// ones) up to `threshold` signers.
func (v *FrostThresholdValidator) signerSet() []int {
	peerIDs := make([]int, 0, len(v.cohort))
	for id := range v.cohort {
		peerIDs = append(peerIDs, id)
	}
	sort.Ints(peerIDs)

	signers := []int{v.selfID}
	for _, id := range peerIDs {
		if len(signers) >= v.threshold {
			break
		}
		if v.peerLikelyLive(id) {
			signers = append(signers, id)
		}
	}
	for _, id := range peerIDs { // fill if not enough live peers
		if len(signers) >= v.threshold {
			break
		}
		if !containsInt(signers, id) {
			signers = append(signers, id)
		}
	}
	sort.Ints(signers)
	return signers
}

// Sign implements PrivValidator. With Raft enabled a non-leader proxies the request to the current
// leader; the leader (or a standalone validator) orchestrates the threshold signature locally,
// returning the 64-byte Ed25519 signature. Vote extensions are not supported (nil).
func (v *FrostThresholdValidator) Sign(
	ctx context.Context,
	chainID string,
	block Block,
) ([]byte, []byte, time.Time, error) {
	if handled, sig, ts, err := v.proxyIfNecessary(ctx, chainID, block); handled {
		return sig, nil, ts, err
	}
	return v.signLocally(ctx, chainID, block)
}

// signLocally orchestrates the threshold signature on this cosigner — the Raft leader, or a
// standalone validator. It is also the handler the SignBlock proxy RPC invokes.
func (v *FrostThresholdValidator) signLocally(
	ctx context.Context,
	chainID string,
	block Block,
) ([]byte, []byte, time.Time, error) {
	v.signMu.Lock()
	defer v.signMu.Unlock()

	if len(block.SignBytes) == 0 {
		return nil, nil, block.Timestamp, fmt.Errorf("no sign bytes provided")
	}

	key, err := v.keyFor(chainID)
	if err != nil {
		return nil, nil, block.Timestamp, err
	}

	// Double-sign protection.
	signState, err := v.signStateFor(chainID)
	if err != nil {
		return nil, nil, block.Timestamp, err
	}
	hrst := HRSTKey{Height: block.Height, Round: block.Round, Step: block.Step, Timestamp: block.Timestamp.UnixNano()}
	if existing, err := signState.existingSignatureOrErrorIfRegression(hrst, block.SignBytes); err != nil {
		return nil, nil, block.Timestamp, err
	} else if existing != nil {
		return existing, nil, block.Timestamp, nil
	}

	ctx, cancel := context.WithTimeout(ctx, v.signTimeout)
	defer cancel()

	// FROST signs the canonical bytes directly — Ed25519 hashes internally, no external digest.
	var sigBytes []byte
	maxAttempts := len(v.cohort) + 1
	for attempt := 0; attempt < maxAttempts; attempt++ {
		signers := v.signerSet()
		if !containsInt(signers, v.selfID) {
			return nil, nil, block.Timestamp,
				fmt.Errorf("cosigner %d is not in the signer set %v", v.selfID, signers)
		}
		sigBytes, err = v.leadSign(ctx, chainID, key, signers, block.SignBytes)
		if err == nil {
			break
		}
		if ctx.Err() != nil {
			break
		}
		var pse *FrostPeerSendError
		if errors.As(err, &pse) {
			v.recordFailure(pse.PeerID)
		}
		v.logger.Error("frost sign attempt failed, retrying", "chain_id", chainID, "attempt", attempt, "error", err)
	}
	if err != nil {
		return nil, nil, block.Timestamp, err
	}

	ssc := SignStateConsensus{
		Height:    block.Height,
		Round:     block.Round,
		Step:      block.Step,
		Signature: sigBytes,
		SignBytes: block.SignBytes,
	}
	if err := signState.Save(ssc, nil); err != nil {
		return nil, nil, block.Timestamp, err
	}

	// Replicate the high watermark to the other cosigners so no other cosigner can be tricked into
	// re-signing this HRS with conflicting data (the cross-cosigner double-sign guard).
	if v.leader != nil {
		if err := v.leader.ShareSigned(ChainSignStateConsensus{ChainID: chainID, SignStateConsensus: ssc}); err != nil {
			v.logger.Error("failed to replicate frost sign state via raft", "chain_id", chainID, "error", err)
		}
	}

	return sigBytes, nil, block.Timestamp, nil
}

// proxyIfNecessary forwards the request to the Raft leader when this cosigner is not the leader.
func (v *FrostThresholdValidator) proxyIfNecessary(
	ctx context.Context,
	chainID string,
	block Block,
) (bool, []byte, time.Time, error) {
	if v.leader == nil || v.leader.IsLeader() {
		return false, nil, time.Time{}, nil
	}

	leaderID := v.leader.GetLeader()
	for i := 0; i < 500 && leaderID == -1; i++ {
		time.Sleep(10 * time.Millisecond)
		leaderID = v.leader.GetLeader()
	}
	if leaderID == -1 {
		return true, nil, block.Timestamp, fmt.Errorf("timed out waiting for raft leader")
	}
	if leaderID == v.selfID {
		return false, nil, time.Time{}, nil
	}

	client, ok := v.cohort[leaderID]
	if !ok {
		return true, nil, block.Timestamp, fmt.Errorf("no relay client for leader cosigner %d", leaderID)
	}
	resp, err := client.SignBlock(ctx, &frostproto.FrostSignBlockRequest{
		ChainId:   chainID,
		Height:    block.Height,
		Round:     block.Round,
		Step:      int32(block.Step),
		SignBytes: block.SignBytes,
		Timestamp: block.Timestamp.UnixNano(),
	})
	if err != nil {
		return true, nil, block.Timestamp, fmt.Errorf("failed to proxy sign to leader %d: %w", leaderID, err)
	}
	return true, resp.Signature, time.Unix(0, resp.Timestamp), nil
}

// SignBlock implements frostproto.FrostServer: the leader's proxy entry point.
func (v *FrostThresholdValidator) SignBlock(
	ctx context.Context,
	req *frostproto.FrostSignBlockRequest,
) (*frostproto.FrostSignBlockResponse, error) {
	block := Block{
		Height:    req.Height,
		Round:     req.Round,
		Step:      int8(req.Step),
		SignBytes: req.SignBytes,
		Timestamp: time.Unix(0, req.Timestamp),
	}
	sig, _, ts, err := v.signLocally(ctx, req.ChainId, block)
	if err != nil {
		return nil, err
	}
	return &frostproto.FrostSignBlockResponse{Signature: sig, Timestamp: ts.UnixNano()}, nil
}

// ApplyReplicatedSignState updates this cosigner's high watermark from a Raft-replicated last-sign
// state, so a follower's watermark tracks the leader's.
func (v *FrostThresholdValidator) ApplyReplicatedSignState(lss ChainSignStateConsensus) {
	ss, err := v.signStateFor(lss.ChainID)
	if err != nil {
		v.logger.Error("failed to load frost sign state for replication", "chain_id", lss.ChainID, "error", err)
		return
	}
	_ = ss.Save(lss.SignStateConsensus, nil)
}

// leadSign tells the other signers to join the session, runs this cosigner's share, and returns the
// resulting 64-byte Ed25519 signature.
func (v *FrostThresholdValidator) leadSign(
	ctx context.Context,
	chainID string,
	key *FrostCosignerKey,
	signers []int,
	message []byte,
) ([]byte, error) {
	sessionUUID := uuid.New()
	sessionID := sessionUUID[:]

	req := &frostproto.FrostStartSignRequest{
		SessionId: sessionID,
		ChainId:   chainID,
		Signers:   toInt32s(signers),
		Message:   message,
	}
	for _, id := range signers {
		if id == v.selfID {
			continue
		}
		client, ok := v.cohort[id]
		if !ok {
			return nil, fmt.Errorf("no relay client for cosigner %d", id)
		}
		if err := frostStartSignWithRetry(ctx, client, req); err != nil {
			v.recordFailure(id)
			return nil, fmt.Errorf("failed to start sign on cosigner %d: %w", id, err)
		}
	}

	sig, err := v.mgr.Sign(ctx, sessionID, key, signers, message)
	if err != nil {
		return nil, fmt.Errorf("FROST sign failed: %w", err)
	}
	return sig.ToEd25519(), nil
}

// GetPubKey implements PrivValidator: the shared 32-byte Ed25519 group public key.
func (v *FrostThresholdValidator) GetPubKey(_ context.Context, chainID string) ([]byte, error) {
	key, err := v.keyFor(chainID)
	if err != nil {
		return nil, err
	}
	return key.GroupPublicKey(), nil
}

// Stop implements PrivValidator.
func (v *FrostThresholdValidator) Stop() {
	if v.mgr != nil {
		v.mgr.Close()
	}
}

// Send implements frostproto.FrostServer: route an inbound relay message into the session manager.
func (v *FrostThresholdValidator) Send(_ context.Context, req *frostproto.FrostMessage) (*frostproto.FrostAck, error) {
	if err := v.mgr.Deliver(req.SessionId, req.Data); err != nil {
		return nil, err
	}
	return &frostproto.FrostAck{}, nil
}

// StartSign implements frostproto.FrostServer: join a signing session started by the leader. The
// session runs in the background (its result is consumed by the leader's own session).
func (v *FrostThresholdValidator) StartSign(
	_ context.Context,
	req *frostproto.FrostStartSignRequest,
) (*frostproto.FrostStartSignAck, error) {
	key, err := v.keyFor(req.ChainId)
	if err != nil {
		return nil, err
	}
	signers := int32sToInts(req.Signers)
	sessionID := req.SessionId
	message := req.Message

	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), v.signTimeout)
		defer cancel()
		if _, err := v.mgr.Sign(ctx, sessionID, key, signers, message); err != nil {
			v.logger.Error("participant frost sign failed", "chain_id", req.ChainId, "cosigner", v.selfID, "error", err)
		}
	}()

	return &frostproto.FrostStartSignAck{}, nil
}

func frostStartSignWithRetry(ctx context.Context, client frostproto.FrostClient, req *frostproto.FrostStartSignRequest) error {
	const baseDelay = 150 * time.Millisecond
	var lastErr error
	for attempt := 0; attempt < 20; attempt++ {
		if _, err := client.StartSign(ctx, req); err != nil {
			lastErr = err
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(baseDelay):
			}
			continue
		}
		return nil
	}
	return lastErr
}
