package signer

import (
	"crypto/sha256"
	"fmt"
	"strconv"
	"sync"

	gethcrypto "github.com/ethereum/go-ethereum/crypto"
	"github.com/taurusgroup/multi-party-sig/pkg/ecdsa"
	"github.com/taurusgroup/multi-party-sig/pkg/math/curve"
	"github.com/taurusgroup/multi-party-sig/pkg/party"
	"github.com/taurusgroup/multi-party-sig/pkg/pool"
	"github.com/taurusgroup/multi-party-sig/pkg/protocol"
	"github.com/taurusgroup/multi-party-sig/protocols/cmp"
)

// ECDSADigest selects how the message to be signed is hashed before threshold ECDSA signing.
//
// Heimdall validators use secp256k1 keys (not Ed25519) so their signatures are Ethereum
// compatible. Heimdall's consensus client is a fork of CometBFT whose validator key type
// ("PrivKeySecp256k1eth") signs and verifies in Ethereum form — confirmed in
// 0xPolygon/cometbft@v0.3.7-polygon crypto/secp256k1/secp256k1.go:
//
//	func (privKey PrivKey) Sign(msg []byte) ([]byte, error) {
//	    return ethCrypto.Sign(ethCrypto.Keccak256(msg), privateObject) // 65-byte [R||S||V]
//	}
//	func (pubKey PubKey) VerifySignature(msg, sigStr []byte) bool {
//	    if len(sigStr) != SigSize /*65*/ { return false }
//	    return ethCrypto.VerifySignature(pubKey, ethCrypto.Keccak256(msg), sigStr[:64])
//	}
//
// So a Heimdall consensus vote is signed as Keccak-256 of the canonical vote bytes and returned
// as the full 65-byte [R‖S‖V] recoverable signature (the verifier rejects any other length).
// ECDSAThresholdValidator therefore defaults to ECDSADigestKeccak256. ECDSADigestSHA256 is kept
// for a standard tendermint/cosmos-sdk secp256k1 chain (Sign(crypto.Sha256(msg)), 64-byte [R‖S]).
type ECDSADigest string

const (
	// ECDSADigestSHA256 hashes the message with SHA-256 (CometBFT consensus votes).
	ECDSADigestSHA256 ECDSADigest = "sha256"
	// ECDSADigestKeccak256 hashes the message with Keccak-256 (Ethereum/checkpoint payloads).
	ECDSADigestKeccak256 ECDSADigest = "keccak256"
)

// Hash returns the 32-byte digest of msg according to the digest type. cmp signing operates
// on this digest (the "messageHash"), never on the raw message. SHA-256 is the default.
func (d ECDSADigest) Hash(msg []byte) []byte {
	if d == ECDSADigestKeccak256 {
		return gethcrypto.Keccak256(msg)
	}
	sum := sha256.Sum256(msg)
	return sum[:]
}

// ecdsaPartyID maps a horcrux cosigner ID (1-indexed integer) to a multi-party-sig party.ID.
// The party.ID doubles as a polynomial interpolation point, so it must be non-empty and
// distinct across parties; the decimal string encoding of the cosigner ID satisfies both and
// keeps a stable, human-readable correspondence with horcrux cosigner IDs.
func ecdsaPartyID(id int) party.ID {
	return party.ID(strconv.Itoa(id))
}

// ecdsaPartyIDs returns the party IDs for cosigners 1..total.
func ecdsaPartyIDs(total int) party.IDSlice {
	ids := make(party.IDSlice, total)
	for i := 0; i < total; i++ {
		ids[i] = ecdsaPartyID(i + 1)
	}
	return party.NewIDSlice(ids)
}

// ecdsaPartyIDsFromInts maps a set of 1-indexed cosigner IDs to a sorted party.IDSlice.
func ecdsaPartyIDsFromInts(ids []int) party.IDSlice {
	pids := make([]party.ID, len(ids))
	for i, id := range ids {
		pids[i] = ecdsaPartyID(id)
	}
	return party.NewIDSlice(pids)
}

// cmpThreshold converts horcrux's "number of cosigners required to sign" (k in k-of-n) into
// the cmp threshold t, where t+1 parties are required to produce a signature.
func cmpThreshold(signersRequired int) int {
	return signersRequired - 1
}

// ThresholdSignerECDSA holds a single cosigner's share of a threshold-ECDSA (CMP) key.
//
// It is the secp256k1 analogue of ThresholdSignerSoft. Producing a signature is an
// interactive, multi-round protocol between cosigners; the message passing for that protocol
// is handled by the relay transport (see mpc_relay.go), while this type owns the local key
// material and the worker pool used for the heavy CMP arithmetic.
type ThresholdSignerECDSA struct {
	config *cmp.Config
	pool   *pool.Pool
}

// NewThresholdSignerECDSA loads this cosigner's ECDSA shard for a chain.
func NewThresholdSignerECDSA(config *RuntimeConfig, id int, chainID string) (*ThresholdSignerECDSA, error) {
	keyFile, err := config.KeyFileExistsCosignerECDSA(chainID)
	if err != nil {
		return nil, err
	}

	key, err := LoadCosignerECDSAKey(keyFile)
	if err != nil {
		return nil, fmt.Errorf("error reading cosigner ECDSA key: %w", err)
	}

	if key.ID != id {
		return nil, fmt.Errorf("key shard ID (%d) in (%s) does not match cosigner ID (%d)", key.ID, keyFile, id)
	}

	return NewThresholdSignerECDSAFromConfig(key.Config), nil
}

// NewThresholdSignerECDSAFromConfig wraps an in-memory cmp.Config (used at setup/test time).
func NewThresholdSignerECDSAFromConfig(cfg *cmp.Config) *ThresholdSignerECDSA {
	return &ThresholdSignerECDSA{
		config: cfg,
		pool:   pool.NewPool(0),
	}
}

// Close releases the worker pool.
func (s *ThresholdSignerECDSA) Close() {
	if s.pool != nil {
		s.pool.TearDown()
	}
}

// PubKey returns the shared compressed (33-byte) secp256k1 public key.
func (s *ThresholdSignerECDSA) PubKey() []byte {
	b, err := s.config.PublicPoint().MarshalBinary()
	if err != nil {
		return nil
	}
	return b
}

// EthereumAddress returns the 20-byte Ethereum-style address (0x-prefixed hex) for a
// compressed secp256k1 public key. Heimdall validator addresses use this Ethereum derivation
// (keccak256 of the uncompressed public key, last 20 bytes).
func EthereumAddress(compressedPubKey []byte) (string, error) {
	pub, err := gethcrypto.DecompressPubkey(compressedPubKey)
	if err != nil {
		return "", fmt.Errorf("failed to decompress secp256k1 pubkey: %w", err)
	}
	return gethcrypto.PubkeyToAddress(*pub).Hex(), nil
}

// ----------------------------------------------------------------------------------------
// In-process multi-party driver.
//
// The CMP keygen and presign protocols are genuinely interactive (many rounds). At setup
// time (distributed key generation) and in tests we co-locate all parties in a single
// process and route their protocol messages over in-memory channels. This mirrors the
// internal/test.{Network,HandlerLoop} helpers of multi-party-sig, which are not importable
// (internal package). The networked transport used between separate cosigner processes is
// implemented separately in mpc_relay.go and reuses the same handler-pump loop.
// ----------------------------------------------------------------------------------------

// mpcNetwork is an in-memory point-to-point network between co-located parties.
type mpcNetwork struct {
	parties        party.IDSlice
	listenChannels map[party.ID]chan *protocol.Message
	done           chan struct{}
	mtx            sync.Mutex
}

func newMPCNetwork(parties party.IDSlice) *mpcNetwork {
	n := &mpcNetwork{
		parties:        parties,
		listenChannels: make(map[party.ID]chan *protocol.Message, 2*len(parties)),
		done:           make(chan struct{}),
	}
	size := len(parties) * len(parties)
	for _, id := range parties {
		n.listenChannels[id] = make(chan *protocol.Message, size)
	}
	return n
}

func (n *mpcNetwork) next(id party.ID) <-chan *protocol.Message {
	n.mtx.Lock()
	defer n.mtx.Unlock()
	return n.listenChannels[id]
}

func (n *mpcNetwork) send(msg *protocol.Message) {
	n.mtx.Lock()
	defer n.mtx.Unlock()
	for id, c := range n.listenChannels {
		if c != nil && msg.IsFor(id) {
			c <- msg
		}
	}
}

func (n *mpcNetwork) finished(id party.ID) chan struct{} {
	n.mtx.Lock()
	defer n.mtx.Unlock()
	if c, ok := n.listenChannels[id]; ok {
		close(c)
		delete(n.listenChannels, id)
	}
	if len(n.listenChannels) == 0 {
		close(n.done)
	}
	return n.done
}

// mpcHandlerLoop pumps a single party's handler: outgoing messages go to the network, and
// incoming messages are fed back into the handler, until the handler closes its channel.
func mpcHandlerLoop(id party.ID, h protocol.Handler, net *mpcNetwork) {
	for {
		select {
		case msg, ok := <-h.Listen():
			if !ok {
				<-net.finished(id)
				return
			}
			go net.send(msg)
		case msg := <-net.next(id):
			h.Accept(msg)
		}
	}
}

// runMPCProtocol runs one StartFunc per party to completion over an in-memory network and
// returns each party's result. All parties must use the same sessionID.
func runMPCProtocol(
	parties party.IDSlice,
	starts map[party.ID]protocol.StartFunc,
	sessionID []byte,
) (map[party.ID]interface{}, error) {
	net := newMPCNetwork(parties)

	var (
		wg      sync.WaitGroup
		mu      sync.Mutex
		results = make(map[party.ID]interface{}, len(parties))
		errs    = make(map[party.ID]error, len(parties))
	)

	for _, id := range parties {
		h, err := protocol.NewMultiHandler(starts[id], sessionID)
		if err != nil {
			return nil, fmt.Errorf("failed to create handler for party %s: %w", id, err)
		}
		wg.Add(1)
		go func(id party.ID, h *protocol.MultiHandler) {
			defer wg.Done()
			mpcHandlerLoop(id, h, net)
			r, err := h.Result()
			mu.Lock()
			results[id] = r
			errs[id] = err
			mu.Unlock()
		}(id, h)
	}
	wg.Wait()

	for _, id := range parties {
		if errs[id] != nil {
			return nil, fmt.Errorf("party %s: %w", id, errs[id])
		}
	}
	return results, nil
}

// withPartyPools creates one worker pool per party (mirroring multi-party-sig's own example,
// where each concurrently-running party owns its pool), builds the per-party StartFunc via
// makeStart, runs the protocol, and tears the pools down afterwards.
func withPartyPools(
	parties party.IDSlice,
	sessionID []byte,
	makeStart func(id party.ID, pl *pool.Pool) protocol.StartFunc,
) (map[party.ID]interface{}, error) {
	starts := make(map[party.ID]protocol.StartFunc, len(parties))
	pools := make([]*pool.Pool, 0, len(parties))
	defer func() {
		for _, pl := range pools {
			pl.TearDown()
		}
	}()
	for _, id := range parties {
		pl := pool.NewPool(0)
		pools = append(pools, pl)
		starts[id] = makeStart(id, pl)
	}
	return runMPCProtocol(parties, starts, sessionID)
}

// ----------------------------------------------------------------------------------------
// High-level operations used at setup time and in tests.
// ----------------------------------------------------------------------------------------

// KeygenECDSA runs an in-process CMP distributed key generation among `total` cosigners.
// `signersRequired` is the k in k-of-n (the number of cosigners that must cooperate to sign).
// It returns one cmp.Config per cosigner, keyed by 1-indexed cosigner ID. No party (and no
// dealer) ever learns the full private key.
func KeygenECDSA(signersRequired, total int) (map[int]*cmp.Config, error) {
	if signersRequired < 2 || signersRequired > total {
		return nil, fmt.Errorf("invalid threshold %d for %d cosigners", signersRequired, total)
	}
	parties := ecdsaPartyIDs(total)
	t := cmpThreshold(signersRequired)

	results, err := withPartyPools(parties, nil, func(id party.ID, pl *pool.Pool) protocol.StartFunc {
		return cmp.Keygen(curve.Secp256k1{}, id, parties, t, pl)
	})
	if err != nil {
		return nil, fmt.Errorf("ECDSA keygen failed: %w", err)
	}

	configs := make(map[int]*cmp.Config, total)
	for i := 0; i < total; i++ {
		cfg, ok := results[parties[i]].(*cmp.Config)
		if !ok {
			return nil, fmt.Errorf("unexpected keygen result type for party %s", parties[i])
		}
		configs[i+1] = cfg
	}
	return configs, nil
}

// SignECDSA runs the full online CMP signing protocol among the given signers over
// messageHash (a 32-byte digest) and returns the combined ECDSA signature. `signers` are
// 1-indexed cosigner IDs; `configs` maps cosigner ID to that cosigner's share.
func SignECDSA(configs map[int]*cmp.Config, signers []int, messageHash []byte) (*ecdsa.Signature, error) {
	signerParties, signerConfigs, err := selectSigners(configs, signers)
	if err != nil {
		return nil, err
	}

	results, err := withPartyPools(signerParties, nil, func(id party.ID, pl *pool.Pool) protocol.StartFunc {
		return cmp.Sign(signerConfigs[id], signerParties, messageHash, pl)
	})
	if err != nil {
		return nil, fmt.Errorf("ECDSA sign failed: %w", err)
	}

	return extractSignature(results, signerParties[0])
}

// PresignECDSA runs the message-independent CMP presign protocol among the given signers and
// returns one PreSignature per signer. Presignatures are secret key material and must be used
// exactly once. This is the analogue of horcrux's pre-generated Ed25519 nonces.
func PresignECDSA(configs map[int]*cmp.Config, signers []int) (map[int]*ecdsa.PreSignature, error) {
	signerParties, signerConfigs, err := selectSigners(configs, signers)
	if err != nil {
		return nil, err
	}

	results, err := withPartyPools(signerParties, nil, func(id party.ID, pl *pool.Pool) protocol.StartFunc {
		return cmp.Presign(signerConfigs[id], signerParties, pl)
	})
	if err != nil {
		return nil, fmt.Errorf("ECDSA presign failed: %w", err)
	}

	out := make(map[int]*ecdsa.PreSignature, len(signers))
	for _, id := range signers {
		ps, ok := results[ecdsaPartyID(id)].(*ecdsa.PreSignature)
		if !ok {
			return nil, fmt.Errorf("unexpected presign result type for cosigner %d", id)
		}
		out[id] = ps
	}
	return out, nil
}

// SignOnlineECDSA combines pre-generated presignatures with messageHash in a single online
// round to produce the ECDSA signature. This is the hot-path decomposition: only this step
// depends on the message, mirroring horcrux's "set nonces and sign".
func SignOnlineECDSA(
	configs map[int]*cmp.Config,
	presignatures map[int]*ecdsa.PreSignature,
	signers []int,
	messageHash []byte,
) (*ecdsa.Signature, error) {
	signerParties, signerConfigs, err := selectSigners(configs, signers)
	if err != nil {
		return nil, err
	}

	results, err := withPartyPools(signerParties, nil, func(id party.ID, pl *pool.Pool) protocol.StartFunc {
		intID, _ := strconv.Atoi(string(id))
		return cmp.PresignOnline(signerConfigs[id], presignatures[intID], messageHash, pl)
	})
	if err != nil {
		return nil, fmt.Errorf("ECDSA online sign failed: %w", err)
	}

	return extractSignature(results, signerParties[0])
}

// selectSigners validates the requested signer set and returns the corresponding party IDs
// (sorted) and a lookup from party ID to config.
func selectSigners(configs map[int]*cmp.Config, signers []int) (party.IDSlice, map[party.ID]*cmp.Config, error) {
	if len(signers) == 0 {
		return nil, nil, fmt.Errorf("no signers provided")
	}
	parties := make(party.IDSlice, 0, len(signers))
	lookup := make(map[party.ID]*cmp.Config, len(signers))
	for _, id := range signers {
		cfg, ok := configs[id]
		if !ok {
			return nil, nil, fmt.Errorf("missing config for cosigner %d", id)
		}
		pid := ecdsaPartyID(id)
		parties = append(parties, pid)
		lookup[pid] = cfg
	}
	parties = party.NewIDSlice(parties)
	return parties, lookup, nil
}

// extractSignature pulls a single ecdsa.Signature out of the per-party results (every party
// computes the same signature in the online protocol).
func extractSignature(results map[party.ID]interface{}, anyParty party.ID) (*ecdsa.Signature, error) {
	sig, ok := results[anyParty].(*ecdsa.Signature)
	if !ok {
		return nil, fmt.Errorf("unexpected signature result type for party %s", anyParty)
	}
	return sig, nil
}
