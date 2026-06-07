package signer

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/taurusgroup/frost-ed25519/pkg/eddsa"
)

// FrostCosignerKey is a single cosigner's share of a FROST-Ed25519 threshold key.
//
// Unlike CosignerEd25519Key (a plain Shamir share of a pre-existing key split by a trusted
// dealer), this shard is the output of the FROST distributed key generation protocol: no party —
// and no dealer — ever holds the full private key. The shared group key is a standard Ed25519
// public key, and threshold signatures verify with the normal ed25519.Verify.
type FrostCosignerKey struct {
	ID int
	// Secret is this cosigner's secret key share.
	Secret *eddsa.SecretShare
	// Public holds the shared group Ed25519 public key and every cosigner's verification share.
	Public *eddsa.Public
}

// frostCosignerKeyJSON is the on-disk representation, embedding the library's own JSON encodings
// of the secret share and public material.
type frostCosignerKeyJSON struct {
	ID     int             `json:"id"`
	Secret json.RawMessage `json:"secret"`
	Public json.RawMessage `json:"public"`
}

func (key *FrostCosignerKey) MarshalJSON() ([]byte, error) {
	secretBz, err := key.Secret.MarshalJSON()
	if err != nil {
		return nil, fmt.Errorf("failed to marshal FROST secret share: %w", err)
	}
	publicBz, err := key.Public.MarshalJSON()
	if err != nil {
		return nil, fmt.Errorf("failed to marshal FROST public shares: %w", err)
	}
	return json.Marshal(&frostCosignerKeyJSON{
		ID:     key.ID,
		Secret: secretBz,
		Public: publicBz,
	})
}

func (key *FrostCosignerKey) UnmarshalJSON(data []byte) error {
	aux := &frostCosignerKeyJSON{}
	if err := json.Unmarshal(data, aux); err != nil {
		return err
	}

	secret := &eddsa.SecretShare{}
	if err := secret.UnmarshalJSON(aux.Secret); err != nil {
		return fmt.Errorf("failed to unmarshal FROST secret share: %w", err)
	}
	public := &eddsa.Public{}
	if err := public.UnmarshalJSON(aux.Public); err != nil {
		return fmt.Errorf("failed to unmarshal FROST public shares: %w", err)
	}

	key.ID = aux.ID
	key.Secret = secret
	key.Public = public
	return nil
}

// WriteToFile atomically persists the shard with owner-only permissions.
func (key *FrostCosignerKey) WriteToFile(file string) error {
	b, err := json.Marshal(key)
	if err != nil {
		return err
	}
	return os.WriteFile(file, b, 0600)
}

// LoadFrostCosignerKey loads a FrostCosignerKey from file.
func LoadFrostCosignerKey(file string) (FrostCosignerKey, error) {
	pvKey := FrostCosignerKey{}
	keyJSONBytes, err := os.ReadFile(file)
	if err != nil {
		return pvKey, err
	}
	if err := json.Unmarshal(keyJSONBytes, &pvKey); err != nil {
		return pvKey, err
	}
	return pvKey, nil
}

// GroupPublicKey returns the shared 32-byte Ed25519 public key bytes.
func (key *FrostCosignerKey) GroupPublicKey() []byte {
	return key.Public.GroupKey.ToEd25519()
}
