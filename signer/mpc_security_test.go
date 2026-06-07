package signer

import (
	"crypto/rand"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestMPCRelayMessageSecurity verifies the general-purpose EncryptForPeer/DecryptFromPeer
// primitives used to protect MPC relay traffic: a large payload (bigger than an RSA modulus, to
// exercise the RSA hybrid path) round-trips, and tampering with the claimed sender or the
// ciphertext is rejected. Covers both cosigner security backends.
func TestMPCRelayMessageSecurity(t *testing.T) {
	t.Parallel()

	// 5 KiB payload: larger than RSA-OAEP's per-message limit, so RSA must use hybrid encryption.
	payload := make([]byte, 5000)
	_, err := rand.Read(payload)
	require.NoError(t, err)

	for _, tc := range []struct {
		name  string
		build func(t *testing.T) (sender CosignerSecurity, recipient CosignerSecurity)
	}{
		{
			name: "ecies",
			build: func(t *testing.T) (CosignerSecurity, CosignerSecurity) {
				keys, err := CreateCosignerECIESShards(2)
				require.NoError(t, err)
				return NewCosignerSecurityECIES(keys[0]), NewCosignerSecurityECIES(keys[1])
			},
		},
		{
			name: "rsa",
			build: func(t *testing.T) (CosignerSecurity, CosignerSecurity) {
				keys, err := CreateCosignerRSAShards(2)
				require.NoError(t, err)
				return NewCosignerSecurityRSA(keys[0]), NewCosignerSecurityRSA(keys[1])
			},
		},
	} {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			sender, recipient := tc.build(t) // cosigner 1 -> cosigner 2

			ciphertext, signature, err := sender.EncryptForPeer(2, payload)
			require.NoError(t, err)
			require.NotEqual(t, payload, ciphertext, "payload must be encrypted on the wire")

			got, err := recipient.DecryptFromPeer(1, ciphertext, signature)
			require.NoError(t, err)
			require.Equal(t, payload, got)

			// Authentication: claiming a different sender than the one that signed must fail.
			_, err = recipient.DecryptFromPeer(2, ciphertext, signature)
			require.Error(t, err, "wrong claimed sender should fail authentication")

			// Integrity: a flipped ciphertext byte must fail.
			tampered := append([]byte(nil), ciphertext...)
			tampered[0] ^= 0xff
			_, err = recipient.DecryptFromPeer(1, tampered, signature)
			require.Error(t, err, "tampered ciphertext should fail")
		})
	}
}
