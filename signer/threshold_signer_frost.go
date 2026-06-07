package signer

import (
	"fmt"
	"sync"
	"time"

	"github.com/taurusgroup/frost-ed25519/pkg/eddsa"
	"github.com/taurusgroup/frost-ed25519/pkg/frost"
	"github.com/taurusgroup/frost-ed25519/pkg/frost/keygen"
	"github.com/taurusgroup/frost-ed25519/pkg/frost/party"
	"github.com/taurusgroup/frost-ed25519/pkg/frost/sign"
	"github.com/taurusgroup/frost-ed25519/pkg/messages"
	"github.com/taurusgroup/frost-ed25519/pkg/state"
)

// frostProtocolTimeout bounds a single in-process FROST protocol execution (keygen or sign).
const frostProtocolTimeout = 2 * time.Minute

// frostPartyID maps a horcrux cosigner ID (1-indexed) to a FROST party.ID (a uint16; 0 is invalid
// and reserved for broadcast, so cosigner IDs start at 1).
func frostPartyID(id int) party.ID {
	return party.ID(id)
}

// frostPartyIDs returns the FROST party IDs for cosigners 1..total.
func frostPartyIDs(total int) party.IDSlice {
	ids := make([]party.ID, total)
	for i := 0; i < total; i++ {
		ids[i] = party.ID(i + 1)
	}
	return party.NewIDSlice(ids)
}

// frostPartyIDsFrom maps a set of 1-indexed cosigner IDs to a FROST party.IDSlice.
func frostPartyIDsFrom(ids []int) party.IDSlice {
	pids := make([]party.ID, len(ids))
	for i, id := range ids {
		pids[i] = party.ID(id)
	}
	return party.NewIDSlice(pids)
}

// frostThreshold converts horcrux's "cosigners required to sign" (k in k-of-n) into the FROST
// threshold t, where t+1 parties are required to produce a signature.
func frostThreshold(signersRequired int) party.Size {
	return party.Size(signersRequired - 1)
}

func containsInt(s []int, x int) bool {
	for _, v := range s {
		if v == x {
			return true
		}
	}
	return false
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

// ----------------------------------------------------------------------------------------
// In-process multi-party driver.
//
// Like the CMP path, FROST keygen and signing are interactive. At setup time (DKG) and in tests
// we co-locate all parties in one process and route their messages.Message values over in-memory
// channels. The networked transport between separate cosigner processes is implemented separately
// (frost relay) and reuses the same state.State driving loop.
// ----------------------------------------------------------------------------------------

// runFrostStates drives a set of co-located FROST states to completion, mirroring the library's own
// Handler loop: each party runs a goroutine that processes its first round, then handles inbound
// messages and processes the next round after each — until every state finishes (or one aborts).
// Messages are marshaled/unmarshaled when routed so a broadcast is never a pointer shared across
// recipients (matching real network behavior and avoiding shared-state hazards).
func runFrostStates(parties party.IDSlice, states map[party.ID]*state.State) error {
	inboxes := make(map[party.ID]chan *messages.Message, len(parties))
	bufSize := (len(parties) + 1) * (len(parties) + 1) * 4
	for _, id := range parties {
		inboxes[id] = make(chan *messages.Message, bufSize)
	}

	// route delivers a copy of msg to every recipient party (broadcast = To==0; otherwise the
	// single addressed party), never back to the sender.
	route := func(msg *messages.Message) error {
		b, err := msg.MarshalBinary()
		if err != nil {
			return err
		}
		for _, id := range parties {
			if id == msg.From {
				continue
			}
			if msg.IsBroadcast() || msg.To == id {
				cp := &messages.Message{}
				if err := cp.UnmarshalBinary(b); err != nil {
					return err
				}
				inboxes[id] <- cp
			}
		}
		return nil
	}

	var (
		wg   sync.WaitGroup
		mu   sync.Mutex
		errs = make(map[party.ID]error, len(parties))
	)
	for _, id := range parties {
		wg.Add(1)
		go func(id party.ID) {
			defer wg.Done()
			s := states[id]
			processAll := func() {
				for _, out := range s.ProcessAll() {
					if err := route(out); err != nil {
						mu.Lock()
						if errs[id] == nil {
							errs[id] = err
						}
						mu.Unlock()
					}
				}
			}

			processAll() // first round
			for {
				select {
				case msg := <-inboxes[id]:
					_ = s.HandleMessage(msg) // a rejected message is not necessarily fatal
					processAll()
				case <-s.Done():
					mu.Lock()
					if errs[id] == nil {
						errs[id] = s.WaitForError()
					}
					mu.Unlock()
					return
				}
			}
		}(id)
	}
	wg.Wait()

	for _, id := range parties {
		if errs[id] != nil {
			return fmt.Errorf("party %d: %w", id, errs[id])
		}
	}
	return nil
}

// KeygenFROST runs an in-process FROST distributed key generation among `total` cosigners.
// `signersRequired` is the k in k-of-n. It returns one FrostCosignerKey per cosigner (keyed by
// 1-indexed ID); no party ever learns the full private key.
func KeygenFROST(signersRequired, total int) (map[int]*FrostCosignerKey, error) {
	if signersRequired < 2 || signersRequired > total {
		return nil, fmt.Errorf("invalid threshold %d for %d cosigners", signersRequired, total)
	}
	parties := frostPartyIDs(total)
	t := frostThreshold(signersRequired)

	states := make(map[party.ID]*state.State, total)
	outputs := make(map[party.ID]*keygen.Output, total)
	for _, id := range parties {
		s, out, err := frost.NewKeygenState(id, parties, t, frostProtocolTimeout)
		if err != nil {
			return nil, fmt.Errorf("failed to create keygen state for party %d: %w", id, err)
		}
		states[id] = s
		outputs[id] = out
	}

	if err := runFrostStates(parties, states); err != nil {
		return nil, fmt.Errorf("FROST keygen failed: %w", err)
	}

	keys := make(map[int]*FrostCosignerKey, total)
	for _, id := range parties {
		out := outputs[id]
		keys[int(id)] = &FrostCosignerKey{
			ID:     int(id),
			Secret: out.SecretKey,
			Public: out.Public,
		}
	}
	return keys, nil
}

// SignFROST runs the FROST signing protocol among the given signers over message and returns the
// combined Ed25519 signature. `signers` are 1-indexed cosigner IDs; `keys` maps cosigner ID to its
// shard. message is signed as-is (Ed25519 hashes internally — no external digest).
func SignFROST(keys map[int]*FrostCosignerKey, signers []int, message []byte) (*eddsa.Signature, error) {
	if len(signers) == 0 {
		return nil, fmt.Errorf("no signers provided")
	}
	signerParties := frostPartyIDsFrom(signers)

	states := make(map[party.ID]*state.State, len(signers))
	outputs := make(map[party.ID]*sign.Output, len(signers))
	for _, id := range signers {
		key, ok := keys[id]
		if !ok {
			return nil, fmt.Errorf("missing shard for cosigner %d", id)
		}
		s, out, err := frost.NewSignState(signerParties, key.Secret, key.Public, message, frostProtocolTimeout)
		if err != nil {
			return nil, fmt.Errorf("failed to create sign state for cosigner %d: %w", id, err)
		}
		states[frostPartyID(id)] = s
		outputs[frostPartyID(id)] = out
	}

	if err := runFrostStates(signerParties, states); err != nil {
		return nil, fmt.Errorf("FROST sign failed: %w", err)
	}

	sig := outputs[frostPartyID(signers[0])].Signature
	if sig == nil {
		return nil, fmt.Errorf("FROST sign produced no signature")
	}
	return sig, nil
}
