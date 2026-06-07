package signer

// CosignerSecurity is an interface for the security layer of the cosigner.
type CosignerSecurity interface {
	// GetID returns the ID of the cosigner.
	GetID() int

	// EncryptAndSign encrypts the nonce and signs it for authentication.
	EncryptAndSign(
		id int,
		noncePub []byte,
		nonceShare []byte,
	) (CosignerNonce, error)

	// DecryptAndVerify decrypts the nonce and verifies the signature to authenticate the source cosigner.
	DecryptAndVerify(
		id int,
		encryptedNoncePub []byte,
		encryptedNonceShare []byte,
		signature []byte,
	) (noncePub []byte, nonceShare []byte, err error)

	// EncryptForPeer encrypts an arbitrary-length payload for cosigner id and signs the
	// ciphertext for authentication. Unlike EncryptAndSign (which is specialized to the Ed25519
	// nonce format), this is a general primitive used to protect threshold-ECDSA MPC relay
	// messages, which are large and opaque.
	EncryptForPeer(id int, plaintext []byte) (ciphertext []byte, signature []byte, err error)

	// DecryptFromPeer verifies that ciphertext was sent by cosigner id and decrypts it.
	DecryptFromPeer(id int, ciphertext []byte, signature []byte) (plaintext []byte, err error)
}
