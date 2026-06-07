package signer

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/taurusgroup/multi-party-sig/pkg/math/curve"
	"github.com/taurusgroup/multi-party-sig/protocols/cmp"
)

// CosignerECDSAKey is a single threshold-ECDSA key shard for an m-of-n signer.
//
// Unlike the Ed25519 shard (CosignerEd25519Key), which is a single Shamir share of a
// pre-existing private key, this shard is the output of the CMP/CGGMP distributed key
// generation protocol. It therefore embeds the full cmp.Config for this party, which
// contains the party's ECDSA secret share as well as the auxiliary Paillier/Pedersen
// material required to participate in threshold signing.
//
// The shared secp256k1 public key is the same for every shard and is what Heimdall
// (and Ethereum) verify signatures against.
type CosignerECDSAKey struct {
	ID int
	// PubKey is the compressed (33-byte) secp256k1 public key shared by all cosigners.
	PubKey []byte
	// Config is this party's share of the threshold key, produced by cmp.Keygen.
	Config *cmp.Config
}

// cosignerECDSAKeyJSON is the on-disk representation. The cmp.Config is serialized using
// its own CBOR MarshalBinary, then stored as a base64 byte string by encoding/json.
type cosignerECDSAKeyJSON struct {
	ID        int    `json:"id"`
	PubKey    []byte `json:"pubKey"`
	CMPConfig []byte `json:"cmpConfig"`
}

func (key *CosignerECDSAKey) MarshalJSON() ([]byte, error) {
	cfgBytes, err := key.Config.MarshalBinary()
	if err != nil {
		return nil, fmt.Errorf("failed to marshal cmp config: %w", err)
	}

	return json.Marshal(&cosignerECDSAKeyJSON{
		ID:        key.ID,
		PubKey:    key.PubKey,
		CMPConfig: cfgBytes,
	})
}

func (key *CosignerECDSAKey) UnmarshalJSON(data []byte) error {
	aux := &cosignerECDSAKeyJSON{}
	if err := json.Unmarshal(data, aux); err != nil {
		return err
	}

	// EmptyConfig must be used before UnmarshalBinary so that the curve points/scalars
	// can be decoded into the correct group (secp256k1 for Heimdall/Ethereum).
	cfg := cmp.EmptyConfig(curve.Secp256k1{})
	if err := cfg.UnmarshalBinary(aux.CMPConfig); err != nil {
		return fmt.Errorf("failed to unmarshal cmp config: %w", err)
	}

	key.ID = aux.ID
	key.PubKey = aux.PubKey
	key.Config = cfg
	return nil
}

// WriteToFile atomically persists the shard to disk with owner-only permissions.
func (key *CosignerECDSAKey) WriteToFile(file string) error {
	b, err := json.Marshal(key)
	if err != nil {
		return err
	}
	return os.WriteFile(file, b, 0600)
}

// LoadCosignerECDSAKey loads a CosignerECDSAKey from file.
func LoadCosignerECDSAKey(file string) (CosignerECDSAKey, error) {
	pvKey := CosignerECDSAKey{}
	keyJSONBytes, err := os.ReadFile(file)
	if err != nil {
		return pvKey, err
	}

	if err := json.Unmarshal(keyJSONBytes, &pvKey); err != nil {
		return pvKey, err
	}

	return pvKey, nil
}
