package signer

import (
	"testing"

	gethcrypto "github.com/ethereum/go-ethereum/crypto"
	"github.com/stretchr/testify/require"
	"github.com/taurusgroup/multi-party-sig/pkg/ecdsa"
	"github.com/taurusgroup/multi-party-sig/pkg/math/curve"
	"github.com/taurusgroup/multi-party-sig/protocols/cmp"
)

// TestThresholdECDSA is the correctness gate for the Heimdall distributed signer: it runs a
// real CMP distributed key generation among n cosigners, then produces a threshold secp256k1
// ECDSA signature with k of them and proves the signature verifies against the shared public
// key — both with the multi-party-sig verifier and, crucially, with go-ethereum (the same
// secp256k1 library Heimdall/Ethereum use to verify validator signatures).
func TestThresholdECDSA(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name      string
		threshold int // k in k-of-n (cosigners required to sign)
		total     int // n
	}{
		{"2of2", 2, 2},
		{"2of3", 2, 3},
		{"3of4", 3, 4},
	} {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			testThresholdECDSA(t, tc.threshold, tc.total)
		})
	}
}

func testThresholdECDSA(t *testing.T, threshold, total int) {
	t.Helper()

	// 1. Distributed key generation: every cosigner ends up with a share; no party learns
	//    the full key.
	configs, err := KeygenECDSA(threshold, total)
	require.NoError(t, err)
	require.Len(t, configs, total)

	// 2. All shares must agree on the same shared public key.
	pubKey := configs[1].PublicPoint()
	pubKeyBytes := mustMarshalPoint(t, pubKey)
	require.Len(t, pubKeyBytes, 33, "expected 33-byte compressed secp256k1 pubkey")
	for id, cfg := range configs {
		require.Truef(t, pubKey.Equal(cfg.PublicPoint()),
			"cosigner %d disagrees on the shared public key", id)
	}

	// 3. Pick the first `threshold` cosigners as the signing set.
	signers := make([]int, threshold)
	for i := 0; i < threshold; i++ {
		signers[i] = i + 1
	}

	// 4. Sign a Heimdall-style payload under both digest contexts (consensus vote = sha256,
	//    Ethereum checkpoint = keccak256).
	for _, digest := range []ECDSADigest{ECDSADigestSHA256, ECDSADigestKeccak256} {
		msg := []byte("heimdall validator: height=1000 round=0 checkpoint=0xabc")
		hash := digest.Hash(msg)
		require.Len(t, hash, 32)

		// 4a. Full online signing protocol.
		sig, err := SignECDSA(configs, signers, hash)
		require.NoErrorf(t, err, "digest %s", digest)
		requireValidECDSA(t, pubKey, pubKeyBytes, hash, sig)

		// 4b. Presign (message-independent) + online sign decomposition — the hot-path model.
		presigs, err := PresignECDSA(configs, signers)
		require.NoErrorf(t, err, "presign digest %s", digest)
		require.Len(t, presigs, threshold)

		sig2, err := SignOnlineECDSA(configs, presigs, signers, hash)
		require.NoErrorf(t, err, "online sign digest %s", digest)
		requireValidECDSA(t, pubKey, pubKeyBytes, hash, sig2)
	}
}

// requireValidECDSA asserts the signature is valid both via the multi-party-sig verifier and
// via go-ethereum (proving Heimdall/Ethereum will accept it against the shared pubkey).
func requireValidECDSA(t *testing.T, pubKey curve.Point, pubKeyBytes, hash []byte, sig *ecdsa.Signature) {
	t.Helper()

	// Library verifier (authoritative for "this is a valid threshold ECDSA signature").
	require.True(t, sig.Verify(pubKey, hash), "multi-party-sig verifier rejected the signature")

	// Ethereum-recoverable 65-byte form, as Heimdall checkpoints use.
	ethSig, err := sig.SigEthereum()
	require.NoError(t, err)
	require.Len(t, ethSig, 65, "expected 65-byte [R||S||V] ethereum signature")

	// go-ethereum's standard secp256k1 verifier (64-byte [R||S], no recovery id) must accept it.
	require.True(t, gethcrypto.VerifySignature(pubKeyBytes, hash, ethSig[:64]),
		"go-ethereum rejected the signature against the shared pubkey")

	// And public-key recovery from the recoverable form must return the shared pubkey.
	recovered, err := gethcrypto.SigToPub(hash, ethSig)
	require.NoError(t, err)
	require.Equal(t, pubKeyBytes, gethcrypto.CompressPubkey(recovered),
		"recovered pubkey does not match the shared pubkey")
}

// TestECDSAKeyPersistence proves a shard survives a JSON round-trip with its cmp.Config intact.
func TestECDSAKeyPersistence(t *testing.T) {
	t.Parallel()

	configs, err := KeygenECDSA(2, 2)
	require.NoError(t, err)

	key := &CosignerECDSAKey{
		ID:     1,
		PubKey: mustMarshalPoint(t, configs[1].PublicPoint()),
		Config: configs[1],
	}

	b, err := key.MarshalJSON()
	require.NoError(t, err)

	loaded := &CosignerECDSAKey{}
	require.NoError(t, loaded.UnmarshalJSON(b))

	require.Equal(t, key.ID, loaded.ID)
	require.Equal(t, key.PubKey, loaded.PubKey)
	require.True(t, configs[1].PublicPoint().Equal(loaded.Config.PublicPoint()))

	// The reloaded share must still be able to sign together with the other cosigner.
	roundTripped := map[int]*cmp.Config{1: loaded.Config, 2: configs[2]}
	hash := ECDSADigestSHA256.Hash([]byte("persisted share can still sign"))
	sig, err := SignECDSA(roundTripped, []int{1, 2}, hash)
	require.NoError(t, err)
	require.True(t, sig.Verify(loaded.Config.PublicPoint(), hash))
}

func mustMarshalPoint(t *testing.T, p curve.Point) []byte {
	t.Helper()
	b, err := p.MarshalBinary()
	require.NoError(t, err)
	return b
}
