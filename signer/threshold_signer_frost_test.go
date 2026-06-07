package signer

import (
	"crypto/ed25519"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestThresholdFROST is the correctness gate for the FROST-Ed25519 path: it runs a real FROST
// distributed key generation among n cosigners, produces a threshold signature with k of them, and
// proves the signature verifies with the standard library's ed25519.Verify against the shared group
// key — i.e. a plain Ed25519 signature indistinguishable from a single-signer one.
func TestThresholdFROST(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name      string
		threshold int // k in k-of-n
		total     int // n
	}{
		{"2of2", 2, 2},
		{"2of3", 2, 3},
		{"3of4", 3, 4},
	} {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			testThresholdFROST(t, tc.threshold, tc.total)
		})
	}
}

func testThresholdFROST(t *testing.T, threshold, total int) {
	t.Helper()

	// 1. Distributed key generation — every cosigner ends up with a share; no party learns the key.
	keys, err := KeygenFROST(threshold, total)
	require.NoError(t, err)
	require.Len(t, keys, total)

	// 2. All shards must agree on the same group Ed25519 public key.
	groupKey := keys[1].GroupPublicKey()
	require.Len(t, groupKey, ed25519.PublicKeySize)
	for id, key := range keys {
		require.Equalf(t, groupKey, key.GroupPublicKey(), "cosigner %d disagrees on the group key", id)
	}

	// 3. Sign with the first `threshold` cosigners and verify with stdlib ed25519.
	signers := make([]int, threshold)
	for i := 0; i < threshold; i++ {
		signers[i] = i + 1
	}

	message := []byte("frost validator: height=1000 round=0 vote")
	sig, err := SignFROST(keys, signers, message)
	require.NoError(t, err)

	sigBytes := sig.ToEd25519()
	require.Len(t, sigBytes, ed25519.SignatureSize)
	require.True(t, ed25519.Verify(groupKey, message, sigBytes),
		"stdlib ed25519.Verify rejected the FROST threshold signature")

	// 4. A different signer subset of the same size produces an equally valid signature.
	if total > threshold {
		altSigners := make([]int, threshold)
		for i := 0; i < threshold; i++ {
			altSigners[i] = total - i // e.g. {n, n-1, ...}
		}
		sig2, err := SignFROST(keys, altSigners, message)
		require.NoError(t, err)
		require.True(t, ed25519.Verify(groupKey, message, sig2.ToEd25519()),
			"signature from an alternate signer subset must also verify")
	}
}

// TestFrostKeyPersistence proves a shard survives a JSON round-trip and can still sign.
func TestFrostKeyPersistence(t *testing.T) {
	t.Parallel()

	keys, err := KeygenFROST(2, 2)
	require.NoError(t, err)

	b, err := keys[1].MarshalJSON()
	require.NoError(t, err)

	loaded := &FrostCosignerKey{}
	require.NoError(t, loaded.UnmarshalJSON(b))
	require.Equal(t, keys[1].ID, loaded.ID)
	require.Equal(t, keys[1].GroupPublicKey(), loaded.GroupPublicKey())

	// The reloaded share must still sign together with the other cosigner.
	roundTripped := map[int]*FrostCosignerKey{1: loaded, 2: keys[2]}
	message := []byte("persisted frost share can still sign")
	sig, err := SignFROST(roundTripped, []int{1, 2}, message)
	require.NoError(t, err)
	require.True(t, ed25519.Verify(loaded.GroupPublicKey(), message, sig.ToEd25519()))
}
