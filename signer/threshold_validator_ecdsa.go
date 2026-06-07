package signer

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"sync"
	"time"

	cometlog "github.com/cometbft/cometbft/libs/log"
	"github.com/google/uuid"
	"github.com/strangelove-ventures/horcrux/v3/signer/mpcproto"
	"github.com/taurusgroup/multi-party-sig/pkg/ecdsa"
	"github.com/taurusgroup/multi-party-sig/protocols/cmp"
	"google.golang.org/grpc"
	"google.golang.org/grpc/connectivity"
)

// ECDSAThresholdValidator is the secp256k1 / threshold-ECDSA counterpart of ThresholdValidator.
// It plugs into the exact same priv-validator socket path (ReconnRemoteSigner -> PrivValidator),
// so a CometBFT node such as heimdalld can request vote/proposal signatures over its normal
// socket and receive a real threshold ECDSA signature.
//
// Each cosigner runs one ECDSAThresholdValidator. It plays two roles:
//   - PrivValidator (leader): the cosigner whose socket received the request hashes the canonical
//     sign bytes, tells the other members of the signer set to join the session (StartSign), runs
//     its own share of the CMP online signing protocol, and returns the assembled signature.
//   - mpcproto.MPCServer (participant): serves inbound relay messages (Send -> session manager)
//     and StartSign requests, joining signing sessions started by whichever cosigner is leading.
//
// Signing prefers a presignature (cmp.Presign) precomputed in the background, so the hot path is a
// single online round; if none is available it falls back to the full four-round online protocol.
// Presignatures are STRICTLY single-use.
type ECDSAThresholdValidator struct {
	mpcproto.UnimplementedMPCServer

	logger    cometlog.Logger
	selfID    int
	threshold int

	// mgr drives this cosigner's CMP sessions and relays their messages to peers.
	mgr *MPCSessionManager
	// cohort holds an RPC client to every other cosigner, used to issue StartSign.
	cohort map[partyClientID]mpcproto.MPCClient
	// peerConns holds the gRPC connection to each peer cosigner (id -> conn), used to pick a live
	// signer set so a signature can still be formed after a cosigner fails.
	peerConns map[int]*grpc.ClientConn

	// recentFailures records cosigners that recently failed a signing round so signerSet skips them
	// (a just-killed peer's gRPC connection hasn't transitioned to TransientFailure yet).
	failMu          sync.Mutex
	recentFailures  map[int]time.Time
	failureCooldown time.Duration
	// security, when non-nil, authenticates and decrypts inbound relay messages.
	security CosignerSecurity

	// leader, when non-nil, is the Raft leadership oracle: a non-leader proxies sign requests to
	// the current leader and the leader replicates its high watermark via ShareSigned. When nil,
	// this validator always leads (standalone / test).
	leader Leader

	// signStates holds the per-chain high-watermark double-sign protection (chainID -> *SignState).
	signStates sync.Map

	// presignatures is a per-chain pool of message-independent presignatures (chainID ->
	// presignID(hex) -> presignature), precomputed in the background so the online signing path is
	// a single round. Each presignature is STRICTLY single-use (reuse leaks the ECDSA key in
	// CGGMP), enforced by removing it from the pool on take.
	presignMu       sync.Mutex
	presignatures   map[string]map[string]*ecdsa.PreSignature
	presignInflight map[string]bool
	// presignTarget is how many presignatures to keep cached per chain (0 disables presigning).
	presignTarget int

	// runtimeConfig, when set, lazily loads the ECDSA shard for a chain from disk.
	runtimeConfig *RuntimeConfig

	// signTimeout bounds a single signing session.
	signTimeout time.Duration

	// digest is how block sign bytes are hashed before signing. Heimdall validators use the
	// Polygon cometbft fork's secp256k1 ("secp256k1eth"), which signs Keccak256(msg) and returns a
	// 65-byte [R||S||V] recoverable signature — so Keccak256 is the default.
	digest ECDSADigest

	mu      sync.Mutex
	configs map[string]*cmp.Config // chainID -> this cosigner's shard

	// signMu serializes signing operations as a basic double-sign guard. Full high-watermark
	// protection should reuse the SignState machinery the Ed25519 path uses (see sign_state.go).
	signMu sync.Mutex
}

// partyClientID is the cohort map key; it mirrors a multi-party-sig party.ID (cosigner ID as a
// decimal string) so the cohort and the relay transport agree on peer identity.
type partyClientID = string

var (
	_ PrivValidator      = (*ECDSAThresholdValidator)(nil)
	_ mpcproto.MPCServer = (*ECDSAThresholdValidator)(nil)
)

// NewECDSAThresholdValidator constructs a validator for cosigner selfID (1-indexed). `threshold`
// is the number of cosigners required to sign (k in k-of-n). mgr relays CMP messages to peers and
// cohort maps each peer's party ID to an RPC client for StartSign.
func NewECDSAThresholdValidator(
	logger cometlog.Logger,
	selfID, threshold int,
	mgr *MPCSessionManager,
	cohort map[partyClientID]mpcproto.MPCClient,
	security CosignerSecurity,
) *ECDSAThresholdValidator {
	return &ECDSAThresholdValidator{
		logger:          logger,
		selfID:          selfID,
		threshold:       threshold,
		mgr:             mgr,
		cohort:          cohort,
		security:        security,
		signTimeout:     30 * time.Second,
		digest:          ECDSADigestKeccak256,
		configs:         make(map[string]*cmp.Config),
		presignatures:   make(map[string]map[string]*ecdsa.PreSignature),
		presignTarget:   1,
		recentFailures:  make(map[int]time.Time),
		failureCooldown: 10 * time.Second,
	}
}

// WithDigest overrides how block sign bytes are hashed before signing (default Keccak256, as
// Heimdall's secp256k1eth uses). Use ECDSADigestSHA256 for a standard tendermint secp256k1 chain.
func (v *ECDSAThresholdValidator) WithDigest(d ECDSADigest) *ECDSAThresholdValidator {
	v.digest = d
	return v
}

// recordFailure marks a cosigner as recently failed so the next signerSet skips it.
func (v *ECDSAThresholdValidator) recordFailure(id int) {
	v.failMu.Lock()
	v.recentFailures[id] = time.Now()
	v.failMu.Unlock()
}

// recentlyFailed reports whether a cosigner failed within the cooldown window.
func (v *ECDSAThresholdValidator) recentlyFailed(id int) bool {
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

// WithPresignTarget sets how many presignatures to keep cached per chain (0 disables the presign
// fast path, falling back to full online signing for every signature).
func (v *ECDSAThresholdValidator) WithPresignTarget(n int) *ECDSAThresholdValidator {
	v.presignTarget = n
	return v
}

// WithRuntimeConfig enables lazy loading of ECDSA shards from disk by chain ID.
func (v *ECDSAThresholdValidator) WithRuntimeConfig(rc *RuntimeConfig) *ECDSAThresholdValidator {
	v.runtimeConfig = rc
	return v
}

// WithSignTimeout overrides the per-signature session timeout (default 30s).
func (v *ECDSAThresholdValidator) WithSignTimeout(d time.Duration) *ECDSAThresholdValidator {
	v.signTimeout = d
	return v
}

// SetConfig preloads this cosigner's shard for a chain (used at setup/test time).
func (v *ECDSAThresholdValidator) SetConfig(chainID string, cfg *cmp.Config) {
	v.mu.Lock()
	v.configs[chainID] = cfg
	v.mu.Unlock()
}

func (v *ECDSAThresholdValidator) configFor(chainID string) (*cmp.Config, error) {
	v.mu.Lock()
	cfg, ok := v.configs[chainID]
	v.mu.Unlock()
	if ok {
		return cfg, nil
	}

	if v.runtimeConfig == nil {
		return nil, fmt.Errorf("no ECDSA shard loaded for chain %s", chainID)
	}
	keyFile, err := v.runtimeConfig.KeyFileExistsCosignerECDSA(chainID)
	if err != nil {
		return nil, err
	}
	key, err := LoadCosignerECDSAKey(keyFile)
	if err != nil {
		return nil, fmt.Errorf("error reading cosigner ECDSA key: %w", err)
	}
	if key.ID != v.selfID {
		return nil, fmt.Errorf("shard ID (%d) in %s does not match cosigner ID (%d)", key.ID, keyFile, v.selfID)
	}
	v.mu.Lock()
	v.configs[chainID] = key.Config
	v.mu.Unlock()
	return key.Config, nil
}

// signStateFor lazily loads (or creates) the double-sign-protection state for a chain. When a
// runtime config is set the state is persisted to disk; otherwise it is tracked in memory.
func (v *ECDSAThresholdValidator) signStateFor(chainID string) (*SignState, error) {
	if s, ok := v.signStates.Load(chainID); ok {
		return s.(*SignState), nil
	}
	var (
		ss  *SignState
		err error
	)
	if v.runtimeConfig != nil {
		ss, err = LoadOrCreateSignState(v.runtimeConfig.ECDSAStateFile(chainID))
		if err != nil {
			return nil, err
		}
	} else {
		ss = NewInMemorySignState()
	}
	actual, _ := v.signStates.LoadOrStore(chainID, ss)
	return actual.(*SignState), nil
}

// signerSet returns the cosigners that participate in a signature: the first `threshold` IDs.
// A fixed, deterministic set keeps every cosigner in agreement on the signing group without extra
// coordination; rotating the set for liveness/load-balancing is a future refinement.
//
// Double-sign safety: SignState guards against a single validator signing conflicting data for one
// HRS. Preventing two *different* cosigners from each leading a signature for the same HRS (which
// would yield two valid signatures) still relies on the node connecting to a single leader; Raft
// leader election, as in the Ed25519 path, is the follow-up for HA.
func (v *ECDSAThresholdValidator) signerSet() []int {
	// Peer IDs in ascending order.
	peerIDs := make([]int, 0, len(v.cohort))
	for k := range v.cohort {
		if id, err := strconv.Atoi(k); err == nil {
			peerIDs = append(peerIDs, id)
		}
	}
	sort.Ints(peerIDs)

	signers := []int{v.selfID}
	// Prefer peers whose connection looks live, so a failed cosigner is skipped.
	for _, id := range peerIDs {
		if len(signers) >= v.threshold {
			break
		}
		if v.peerLikelyLive(id) {
			signers = append(signers, id)
		}
	}
	// If not enough live peers were found, fall back to filling with any remaining peers (the
	// liveness check is best-effort; the signing round will surface a genuinely dead peer).
	for _, id := range peerIDs {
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

// peerLikelyLive reports whether a peer's gRPC connection is not in a failed/closed state. With no
// connection info (e.g. bufconn tests) it optimistically returns true.
func (v *ECDSAThresholdValidator) peerLikelyLive(id int) bool {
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

// Sign implements PrivValidator. With Raft enabled a non-leader proxies the request to the current
// leader; the leader (or a standalone validator) orchestrates the threshold signature locally. The
// returned signature is the 65-byte [R||S||V] recoverable signature Heimdall's secp256k1eth
// verifier expects. Vote extensions are not supported (nil) — Heimdall validator votes lack them.
func (v *ECDSAThresholdValidator) Sign(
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
// standalone validator with no Raft. It is also the handler the SignBlock proxy RPC invokes.
func (v *ECDSAThresholdValidator) signLocally(
	ctx context.Context,
	chainID string,
	block Block,
) ([]byte, []byte, time.Time, error) {
	v.signMu.Lock()
	defer v.signMu.Unlock()

	if len(block.SignBytes) == 0 {
		return nil, nil, block.Timestamp, fmt.Errorf("no sign bytes provided")
	}

	cfg, err := v.configFor(chainID)
	if err != nil {
		return nil, nil, block.Timestamp, err
	}

	// Double-sign protection: refuse HRS regressions / conflicting re-signs, and reuse the prior
	// signature if this exact HRS+sign-bytes was already signed (e.g. a retried request).
	signState, err := v.signStateFor(chainID)
	if err != nil {
		return nil, nil, block.Timestamp, err
	}
	hrst := HRSTKey{
		Height:    block.Height,
		Round:     block.Round,
		Step:      block.Step,
		Timestamp: block.Timestamp.UnixNano(),
	}
	if existing, err := signState.existingSignatureOrErrorIfRegression(hrst, block.SignBytes); err != nil {
		return nil, nil, block.Timestamp, err
	} else if existing != nil {
		return existing, nil, block.Timestamp, nil
	}

	// Heimdall's secp256k1eth signs Keccak256 of the canonical sign bytes (configurable via digest).
	hash := v.digest.Hash(block.SignBytes)

	ctx, cancel := context.WithTimeout(ctx, v.signTimeout)
	defer cancel()

	// Retry with a recomputed signer set: a failed cosigner is recorded inside leadSign, so the
	// next signerSet skips it and picks another live cosigner (important right after a failover,
	// when a just-killed peer is still in the set).
	var sig *ecdsa.Signature
	maxAttempts := len(v.cohort) + 1
	for attempt := 0; attempt < maxAttempts; attempt++ {
		signers := v.signerSet()
		if !containsInt(signers, v.selfID) {
			return nil, nil, block.Timestamp,
				fmt.Errorf("cosigner %d is not in the signer set %v and cannot lead signing", v.selfID, signers)
		}
		sig, err = v.leadSign(ctx, chainID, cfg, signers, hash)
		if err == nil {
			break
		}
		if ctx.Err() != nil {
			break
		}
		// If a specific peer failed to receive relay traffic, drop it so the next attempt picks a
		// different cosigner.
		var pse *PeerSendError
		if errors.As(err, &pse) {
			v.recordFailure(pse.PeerID)
		}
		v.logger.Error("sign attempt failed, retrying with recomputed signer set",
			"chain_id", chainID, "attempt", attempt, "error", err)
	}
	if err != nil {
		return nil, nil, block.Timestamp, err
	}

	// Heimdall's secp256k1eth.VerifySignature requires the full 65-byte [R||S||V] recoverable
	// signature (it rejects any other length), so return all 65 bytes, not just [R||S].
	consensusSig, err := sig.SigEthereum()
	if err != nil {
		return nil, nil, block.Timestamp, err
	}

	// Record the high watermark so this HRS cannot be signed again with conflicting data.
	if err := signState.Save(SignStateConsensus{
		Height:    block.Height,
		Round:     block.Round,
		Step:      block.Step,
		Signature: consensusSig,
		SignBytes: block.SignBytes,
	}, nil); err != nil {
		return nil, nil, block.Timestamp, err
	}

	// Replicate the high watermark to the other cosigners so it survives leader failover and no
	// new leader can be tricked into re-signing this HRS with conflicting data.
	if v.leader != nil {
		if err := v.leader.ShareSigned(ChainSignStateConsensus{
			ChainID: chainID,
			SignStateConsensus: SignStateConsensus{
				Height:    block.Height,
				Round:     block.Round,
				Step:      block.Step,
				Signature: consensusSig,
				SignBytes: block.SignBytes,
			},
		}); err != nil {
			v.logger.Error("failed to replicate sign state via raft", "chain_id", chainID, "error", err)
		}
	}

	// Keep the presignature pool topped up for the next signature's fast path.
	v.scheduleReplenish(chainID)

	return consensusSig, nil, block.Timestamp, nil
}

// SetLeader installs the Raft leadership oracle. Must be called before serving requests.
func (v *ECDSAThresholdValidator) SetLeader(l Leader) {
	v.leader = l
}

// SetPeerConns provides the gRPC connections used to gauge peer liveness for signer-set selection.
func (v *ECDSAThresholdValidator) SetPeerConns(conns map[int]*grpc.ClientConn) {
	v.peerConns = conns
}

// proxyIfNecessary forwards the sign request to the Raft leader when this cosigner is not the
// leader. It returns handled=true (with the leader's result, or an error) in that case; handled=
// false means this cosigner should sign locally.
func (v *ECDSAThresholdValidator) proxyIfNecessary(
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
		// We became leader during the wait; sign locally.
		return false, nil, time.Time{}, nil
	}

	client, ok := v.cohort[string(ecdsaPartyID(leaderID))]
	if !ok {
		return true, nil, block.Timestamp, fmt.Errorf("no relay client for leader cosigner %d", leaderID)
	}

	resp, err := client.SignBlock(ctx, &mpcproto.SignBlockRequest{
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

// SignBlock implements mpcproto.MPCServer: the leader's proxy entry point. It orchestrates the
// threshold signature for a request forwarded by a non-leader cosigner.
func (v *ECDSAThresholdValidator) SignBlock(
	ctx context.Context,
	req *mpcproto.SignBlockRequest,
) (*mpcproto.SignBlockResponse, error) {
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
	return &mpcproto.SignBlockResponse{Signature: sig, Timestamp: ts.UnixNano()}, nil
}

// ApplyReplicatedSignState updates this cosigner's high watermark from a Raft-replicated last-sign
// state (so a follower's watermark tracks the leader's). Called by the Raft LSS handler.
func (v *ECDSAThresholdValidator) ApplyReplicatedSignState(lss ChainSignStateConsensus) {
	ss, err := v.signStateFor(lss.ChainID)
	if err != nil {
		v.logger.Error("failed to load sign state for replication", "chain_id", lss.ChainID, "error", err)
		return
	}
	// Best-effort: a regression (older than what we have) is simply ignored.
	_ = ss.Save(lss.SignStateConsensus, nil)
}

// leadSign produces a threshold signature, preferring a cached presignature (single online round)
// and falling back to the full online protocol (four rounds) if no usable presignature is
// available — so the fast path is best-effort and never compromises correctness.
func (v *ECDSAThresholdValidator) leadSign(
	ctx context.Context,
	chainID string,
	cfg *cmp.Config,
	signers []int,
	hash []byte,
) (*ecdsa.Signature, error) {
	if v.presignTarget > 0 {
		if presignID, presig, ok := v.takePresignature(chainID, nil); ok {
			sig, err := v.onlineSignWithPresig(ctx, chainID, cfg, signers, presignID, presig, hash)
			if err == nil {
				return sig, nil
			}
			// The presignature was consumed (single-use); fall back to a fresh full sign.
			v.logger.Error("presigned sign failed, falling back to full online sign",
				"chain_id", chainID, "error", err)
		}
	}

	return v.fullOnlineSign(ctx, chainID, cfg, signers, hash)
}

// onlineSignWithPresig runs the single-round online sign using a cached presignature. If any peer
// lacks the matching presignature it returns an error so the caller can fall back.
func (v *ECDSAThresholdValidator) onlineSignWithPresig(
	ctx context.Context,
	chainID string,
	cfg *cmp.Config,
	signers []int,
	presignID []byte,
	presig *ecdsa.PreSignature,
	hash []byte,
) (*ecdsa.Signature, error) {
	sessionID := newSessionID()
	req := &mpcproto.StartSignRequest{
		SessionId:   sessionID,
		ChainId:     chainID,
		Signers:     toInt32s(signers),
		MessageHash: hash,
		PresignId:   presignID,
	}
	for _, id := range signers {
		if id == v.selfID {
			continue
		}
		client, ok := v.cohort[string(ecdsaPartyID(id))]
		if !ok {
			return nil, fmt.Errorf("no relay client for cosigner %d", id)
		}
		// No retry: a missing presignature means fall back to a full sign immediately.
		if _, err := client.StartSign(ctx, req); err != nil {
			v.recordFailure(id)
			return nil, fmt.Errorf("cosigner %d cannot use presignature: %w", id, err)
		}
	}
	return v.mgr.SignOnline(ctx, sessionID, cfg, presig, ecdsaPartyIDsFromInts(signers), hash)
}

// fullOnlineSign runs the full (four-round) online signing protocol with the signer set.
func (v *ECDSAThresholdValidator) fullOnlineSign(
	ctx context.Context,
	chainID string,
	cfg *cmp.Config,
	signers []int,
	hash []byte,
) (*ecdsa.Signature, error) {
	signerParties := ecdsaPartyIDsFromInts(signers)
	sessionID := newSessionID()
	req := &mpcproto.StartSignRequest{
		SessionId:   sessionID,
		ChainId:     chainID,
		Signers:     toInt32s(signers),
		MessageHash: hash,
	}
	for _, id := range signers {
		if id == v.selfID {
			continue
		}
		client, ok := v.cohort[string(ecdsaPartyID(id))]
		if !ok {
			return nil, fmt.Errorf("no relay client for cosigner %d", id)
		}
		if err := startSignWithRetry(ctx, client, req); err != nil {
			v.recordFailure(id)
			return nil, fmt.Errorf("failed to start sign on cosigner %d: %w", id, err)
		}
	}
	sig, err := v.mgr.Sign(ctx, sessionID, cfg, signerParties, hash)
	if err != nil {
		return nil, fmt.Errorf("threshold ECDSA sign failed: %w", err)
	}
	return sig, nil
}

// GetPubKey implements PrivValidator: the shared compressed secp256k1 public key.
func (v *ECDSAThresholdValidator) GetPubKey(_ context.Context, chainID string) ([]byte, error) {
	cfg, err := v.configFor(chainID)
	if err != nil {
		return nil, err
	}
	return cfg.PublicPoint().MarshalBinary()
}

// Stop implements PrivValidator.
func (v *ECDSAThresholdValidator) Stop() {
	if v.mgr != nil {
		v.mgr.Close()
	}
}

// Send implements mpcproto.MPCServer: authenticate/decrypt an inbound relay message (when
// security is enabled) and route it into the session manager.
func (v *ECDSAThresholdValidator) Send(_ context.Context, req *mpcproto.MPCMessage) (*mpcproto.MPCAck, error) {
	data := req.Data
	if v.security != nil {
		plaintext, err := v.security.DecryptFromPeer(int(req.From), req.Data, req.Signature)
		if err != nil {
			return nil, fmt.Errorf("failed to authenticate relay message from cosigner %d: %w", req.From, err)
		}
		data = plaintext
	}
	if err := v.mgr.Deliver(req.SessionId, data); err != nil {
		return nil, err
	}
	return &mpcproto.MPCAck{}, nil
}

// StartSign implements mpcproto.MPCServer: join a signing session started by the leader. The
// session runs in the background (its result is consumed by the leader's own session, not
// returned here); the ack just confirms the participant has joined.
func (v *ECDSAThresholdValidator) StartSign(
	_ context.Context,
	req *mpcproto.StartSignRequest,
) (*mpcproto.StartSignAck, error) {
	cfg, err := v.configFor(req.ChainId)
	if err != nil {
		return nil, err
	}
	sessionID := req.SessionId
	hash := req.MessageHash

	// Fast path: combine a cached presignature in a single round. Take it synchronously so that a
	// miss is reported to the leader (which then falls back to a full sign) before we ack.
	if len(req.PresignId) > 0 {
		_, presig, ok := v.takePresignature(req.ChainId, req.PresignId)
		if !ok {
			return nil, fmt.Errorf("presignature %x not available on cosigner %d", req.PresignId, v.selfID)
		}
		presignSigners := ecdsaPartyIDsFromInts(int32sToInts(req.Signers))
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), v.signTimeout)
			defer cancel()
			if _, err := v.mgr.SignOnline(ctx, sessionID, cfg, presig, presignSigners, hash); err != nil {
				v.logger.Error("participant online sign failed",
					"chain_id", req.ChainId, "cosigner", v.selfID, "error", err)
			}
		}()
		return &mpcproto.StartSignAck{}, nil
	}

	signerParties := ecdsaPartyIDsFromInts(int32sToInts(req.Signers))
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), v.signTimeout)
		defer cancel()
		if _, err := v.mgr.Sign(ctx, sessionID, cfg, signerParties, hash); err != nil {
			v.logger.Error("participant signing session failed",
				"chain_id", req.ChainId, "cosigner", v.selfID, "error", err)
		}
	}()

	return &mpcproto.StartSignAck{}, nil
}

// StartPresign implements mpcproto.MPCServer: join a background presignature session started by
// the leader, caching the resulting presignature under its session ID for later single-round use.
func (v *ECDSAThresholdValidator) StartPresign(
	_ context.Context,
	req *mpcproto.StartPresignRequest,
) (*mpcproto.StartPresignAck, error) {
	cfg, err := v.configFor(req.ChainId)
	if err != nil {
		return nil, err
	}
	signerParties := ecdsaPartyIDsFromInts(int32sToInts(req.Signers))
	sessionID := req.SessionId

	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), v.signTimeout)
		defer cancel()
		ps, err := v.mgr.Presign(ctx, sessionID, cfg, signerParties)
		if err != nil {
			v.logger.Error("participant presign session failed",
				"chain_id", req.ChainId, "cosigner", v.selfID, "error", err)
			return
		}
		v.storePresignature(req.ChainId, sessionID, ps)
	}()

	return &mpcproto.StartPresignAck{}, nil
}

// startSignWithRetry issues StartSign to a peer, retrying transient unavailability so a peer that
// is still establishing its connection at the moment of the first signature does not fail the
// signing round. It gives up when ctx is done.
func startSignWithRetry(ctx context.Context, client mpcproto.MPCClient, req *mpcproto.StartSignRequest) error {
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

func newSessionID() []byte {
	u := uuid.New()
	return u[:]
}

// storePresignature caches a single-use presignature for a chain under its presign ID.
func (v *ECDSAThresholdValidator) storePresignature(chainID string, presignID []byte, ps *ecdsa.PreSignature) {
	key := hex.EncodeToString(presignID)
	v.presignMu.Lock()
	defer v.presignMu.Unlock()
	m := v.presignatures[chainID]
	if m == nil {
		m = make(map[string]*ecdsa.PreSignature)
		v.presignatures[chainID] = m
	}
	m[key] = ps
}

// takePresignature atomically removes and returns a presignature (STRICTLY single-use — removal on
// take is what enforces it). With an empty presignID the leader takes any available one;
// otherwise the named one is taken. ok is false when none is available.
func (v *ECDSAThresholdValidator) takePresignature(chainID string, presignID []byte) ([]byte, *ecdsa.PreSignature, bool) {
	v.presignMu.Lock()
	defer v.presignMu.Unlock()
	m := v.presignatures[chainID]
	if len(m) == 0 {
		return nil, nil, false
	}
	if len(presignID) == 0 {
		chosen := ""
		for k := range m {
			if chosen == "" || k < chosen {
				chosen = k
			}
		}
		ps := m[chosen]
		delete(m, chosen)
		id, _ := hex.DecodeString(chosen)
		return id, ps, true
	}
	key := hex.EncodeToString(presignID)
	ps, exists := m[key]
	if !exists {
		return nil, nil, false
	}
	delete(m, key)
	return presignID, ps, true
}

// presignatureCount returns how many presignatures are cached for a chain.
func (v *ECDSAThresholdValidator) presignatureCount(chainID string) int {
	v.presignMu.Lock()
	defer v.presignMu.Unlock()
	return len(v.presignatures[chainID])
}

// GeneratePresignature leads one presignature session and caches the resulting presignature on
// every participant (including this leader). Safe to call in the background to keep the pool full.
func (v *ECDSAThresholdValidator) GeneratePresignature(ctx context.Context, chainID string) error {
	cfg, err := v.configFor(chainID)
	if err != nil {
		return err
	}
	signers := v.signerSet()
	if !containsInt(signers, v.selfID) {
		return fmt.Errorf("cosigner %d is not in the signer set %v", v.selfID, signers)
	}
	signerParties := ecdsaPartyIDsFromInts(signers)
	presignID := newSessionID()

	req := &mpcproto.StartPresignRequest{
		SessionId: presignID,
		ChainId:   chainID,
		Signers:   toInt32s(signers),
	}
	for _, id := range signers {
		if id == v.selfID {
			continue
		}
		client, ok := v.cohort[string(ecdsaPartyID(id))]
		if !ok {
			return fmt.Errorf("no relay client for cosigner %d", id)
		}
		if _, err := client.StartPresign(ctx, req); err != nil {
			return fmt.Errorf("failed to start presign on cosigner %d: %w", id, err)
		}
	}

	ps, err := v.mgr.Presign(ctx, presignID, cfg, signerParties)
	if err != nil {
		return err
	}
	v.storePresignature(chainID, presignID, ps)
	return nil
}

// scheduleReplenish asynchronously tops the presignature pool up to presignTarget, with an
// in-flight guard so only one replenishment per chain runs at a time.
func (v *ECDSAThresholdValidator) scheduleReplenish(chainID string) {
	if v.presignTarget <= 0 {
		return
	}
	v.presignMu.Lock()
	if v.presignInflight == nil {
		v.presignInflight = make(map[string]bool)
	}
	if len(v.presignatures[chainID]) >= v.presignTarget || v.presignInflight[chainID] {
		v.presignMu.Unlock()
		return
	}
	v.presignInflight[chainID] = true
	v.presignMu.Unlock()

	go func() {
		defer func() {
			v.presignMu.Lock()
			v.presignInflight[chainID] = false
			v.presignMu.Unlock()
		}()
		ctx, cancel := context.WithTimeout(context.Background(), v.signTimeout)
		defer cancel()
		if err := v.GeneratePresignature(ctx, chainID); err != nil {
			v.logger.Error("failed to replenish presignature", "chain_id", chainID, "error", err)
		}
	}()
}

func toInt32s(ids []int) []int32 {
	out := make([]int32, len(ids))
	for i, id := range ids {
		out[i] = int32(id)
	}
	return out
}

func int32sToInts(ids []int32) []int {
	out := make([]int, len(ids))
	for i, id := range ids {
		out[i] = int(id)
	}
	return out
}

func containsInt(s []int, x int) bool {
	for _, v := range s {
		if v == x {
			return true
		}
	}
	return false
}
