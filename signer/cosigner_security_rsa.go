package signer

import (
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"os"

	cometjson "github.com/cometbft/cometbft/libs/json"
	"golang.org/x/sync/errgroup"
)

var _ CosignerSecurity = &CosignerSecurityRSA{}

// CosignerSecurityRSA is an implementation of CosignerSecurity using RSA for encryption and P5S for digital signature.
type CosignerSecurityRSA struct {
	key        CosignerRSAKey
	rsaPubKeys map[int]CosignerRSAPubKey
}

// CosignerRSAKey is a cosigner's RSA public key.
type CosignerRSAPubKey struct {
	ID        int
	PublicKey rsa.PublicKey
}

// CosignerRSAKey is an RSA key for an m-of-n threshold signer, composed of a private key and n public keys.
type CosignerRSAKey struct {
	RSAKey  rsa.PrivateKey   `json:"rsaKey"`
	ID      int              `json:"id"`
	RSAPubs []*rsa.PublicKey `json:"rsaPubs"`
}

func (key *CosignerRSAKey) MarshalJSON() ([]byte, error) {
	type Alias CosignerRSAKey

	// marshal our private key and all public keys
	privateBytes := x509.MarshalPKCS1PrivateKey(&key.RSAKey)
	rsaPubKeysBytes := make([][]byte, len(key.RSAPubs))
	for i, pubKey := range key.RSAPubs {
		publicBytes := x509.MarshalPKCS1PublicKey(pubKey)
		rsaPubKeysBytes[i] = publicBytes
	}

	return json.Marshal(&struct {
		RSAKey  []byte   `json:"rsaKey"`
		RSAPubs [][]byte `json:"rsaPubs"`
		*Alias
	}{
		RSAKey:  privateBytes,
		RSAPubs: rsaPubKeysBytes,
		Alias:   (*Alias)(key),
	})
}

func (key *CosignerRSAKey) UnmarshalJSON(data []byte) error {
	type Alias CosignerRSAKey

	aux := &struct {
		RSAKey  []byte   `json:"rsaKey"`
		RSAPubs [][]byte `json:"rsaPubs"`
		*Alias
	}{
		Alias: (*Alias)(key),
	}
	if err := json.Unmarshal(data, &aux); err != nil {
		return err
	}
	privateKey, err := x509.ParsePKCS1PrivateKey(aux.RSAKey)
	if err != nil {
		return err
	}

	// unmarshal the public key bytes for each cosigner
	key.RSAPubs = make([]*rsa.PublicKey, len(aux.RSAPubs))
	for i, bytes := range aux.RSAPubs {
		cosignerRsaPubkey, err := x509.ParsePKCS1PublicKey(bytes)
		if err != nil {
			return err
		}
		key.RSAPubs[i] = cosignerRsaPubkey
	}

	key.RSAKey = *privateKey
	return nil
}

// LoadCosignerRSAKey loads a CosignerRSAKey from file.
func LoadCosignerRSAKey(file string) (CosignerRSAKey, error) {
	pvKey := CosignerRSAKey{}
	keyJSONBytes, err := os.ReadFile(file)
	if err != nil {
		return pvKey, err
	}

	err = json.Unmarshal(keyJSONBytes, &pvKey)
	if err != nil {
		return pvKey, err
	}

	return pvKey, nil
}

// NewCosignerSecurityRSA creates a new CosignerSecurityRSA.
func NewCosignerSecurityRSA(key CosignerRSAKey) *CosignerSecurityRSA {
	c := &CosignerSecurityRSA{
		key:        key,
		rsaPubKeys: make(map[int]CosignerRSAPubKey),
	}

	for i, pubKey := range key.RSAPubs {
		c.rsaPubKeys[i+1] = CosignerRSAPubKey{
			ID:        i + 1,
			PublicKey: *pubKey,
		}
	}

	return c
}

// GetID returns the ID of the cosigner.
func (c *CosignerSecurityRSA) GetID() int {
	return c.key.ID
}

// EncryptAndSign encrypts the nonce and signs it for authentication.
func (c *CosignerSecurityRSA) EncryptAndSign(id int, noncePub []byte, nonceShare []byte) (CosignerNonce, error) {
	nonce := CosignerNonce{
		SourceID: c.key.ID,
	}

	// grab the cosigner info for the ID being requested
	pubKey, ok := c.rsaPubKeys[id]
	if !ok {
		return nonce, fmt.Errorf("unknown cosigner ID: %d", id)
	}

	var encryptedPub []byte
	var encryptedShare []byte
	var eg errgroup.Group

	eg.Go(func() (err error) {
		encryptedShare, err = rsa.EncryptOAEP(sha256.New(), rand.Reader, &pubKey.PublicKey, nonceShare, nil)
		return err
	})

	eg.Go(func() (err error) {
		encryptedPub, err = rsa.EncryptOAEP(sha256.New(), rand.Reader, &pubKey.PublicKey, noncePub, nil)
		return err
	})

	if err := eg.Wait(); err != nil {
		return nonce, err
	}

	nonce.PubKey = encryptedPub
	nonce.Share = encryptedShare

	// sign the response payload with our private key
	// cosigners can verify the signature to confirm sender validity

	jsonBytes, err := cometjson.Marshal(nonce)

	if err != nil {
		return nonce, err
	}

	hash := sha256.Sum256(jsonBytes)
	signature, err := rsa.SignPSS(rand.Reader, &c.key.RSAKey, crypto.SHA256, hash[:], nil)
	if err != nil {
		return nonce, err
	}

	nonce.DestinationID = id
	nonce.Signature = signature

	return nonce, nil
}

// EncryptForPeer encrypts an arbitrary payload for cosigner id using hybrid encryption
// (AES-256-GCM for the payload, RSA-OAEP to wrap the symmetric key, since RSA-OAEP alone cannot
// encrypt payloads larger than the modulus) and signs the ciphertext with our key.
func (c *CosignerSecurityRSA) EncryptForPeer(id int, plaintext []byte) ([]byte, []byte, error) {
	pubKey, ok := c.rsaPubKeys[id]
	if !ok {
		return nil, nil, fmt.Errorf("unknown cosigner ID: %d", id)
	}

	aesKey := make([]byte, 32)
	if _, err := rand.Read(aesKey); err != nil {
		return nil, nil, err
	}
	block, err := aes.NewCipher(aesKey)
	if err != nil {
		return nil, nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, nil, err
	}
	sealed := gcm.Seal(nil, nonce, plaintext, nil)

	wrappedKey, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, &pubKey.PublicKey, aesKey, nil)
	if err != nil {
		return nil, nil, err
	}

	ciphertext := packHybrid(wrappedKey, nonce, sealed)
	hash := sha256.Sum256(ciphertext)
	signature, err := rsa.SignPSS(rand.Reader, &c.key.RSAKey, crypto.SHA256, hash[:], nil)
	if err != nil {
		return nil, nil, err
	}
	return ciphertext, signature, nil
}

// DecryptFromPeer verifies the ciphertext was signed by cosigner id and decrypts the hybrid
// payload with our key.
func (c *CosignerSecurityRSA) DecryptFromPeer(id int, ciphertext []byte, signature []byte) ([]byte, error) {
	pubKey, ok := c.rsaPubKeys[id]
	if !ok {
		return nil, fmt.Errorf("unknown cosigner: %d", id)
	}

	hash := sha256.Sum256(ciphertext)
	if err := rsa.VerifyPSS(&pubKey.PublicKey, crypto.SHA256, hash[:], signature, nil); err != nil {
		return nil, fmt.Errorf("signature is invalid: %w", err)
	}

	wrappedKey, nonce, sealed, err := unpackHybrid(ciphertext)
	if err != nil {
		return nil, err
	}

	aesKey, err := rsa.DecryptOAEP(sha256.New(), rand.Reader, &c.key.RSAKey, wrappedKey, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to unwrap aes key: %w", err)
	}
	block, err := aes.NewCipher(aesKey)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return gcm.Open(nil, nonce, sealed, nil)
}

// packHybrid serializes a hybrid ciphertext as:
//
//	uint16(len(wrappedKey)) || wrappedKey || uint8(len(nonce)) || nonce || sealed
func packHybrid(wrappedKey, nonce, sealed []byte) []byte {
	out := make([]byte, 0, 2+len(wrappedKey)+1+len(nonce)+len(sealed))
	var keyLen [2]byte
	binary.BigEndian.PutUint16(keyLen[:], uint16(len(wrappedKey)))
	out = append(out, keyLen[:]...)
	out = append(out, wrappedKey...)
	out = append(out, byte(len(nonce)))
	out = append(out, nonce...)
	out = append(out, sealed...)
	return out
}

func unpackHybrid(b []byte) (wrappedKey, nonce, sealed []byte, err error) {
	if len(b) < 3 {
		return nil, nil, nil, fmt.Errorf("hybrid ciphertext too short")
	}
	keyLen := int(binary.BigEndian.Uint16(b[:2]))
	b = b[2:]
	if len(b) < keyLen+1 {
		return nil, nil, nil, fmt.Errorf("hybrid ciphertext truncated (key)")
	}
	wrappedKey = b[:keyLen]
	b = b[keyLen:]
	nonceLen := int(b[0])
	b = b[1:]
	if len(b) < nonceLen {
		return nil, nil, nil, fmt.Errorf("hybrid ciphertext truncated (nonce)")
	}
	nonce = b[:nonceLen]
	sealed = b[nonceLen:]
	return wrappedKey, nonce, sealed, nil
}

// DecryptAndVerify decrypts the nonce and verifies
// the signature to authenticate the source cosigner.
func (c *CosignerSecurityRSA) DecryptAndVerify(
	id int,
	encryptedNoncePub []byte,
	encryptedNonceShare []byte,
	signature []byte,
) ([]byte, []byte, error) {
	pubKey, ok := c.rsaPubKeys[id]
	if !ok {
		return nil, nil, fmt.Errorf("unknown cosigner: %d", id)
	}

	digestMsg := CosignerNonce{
		SourceID: id,
		PubKey:   encryptedNoncePub,
		Share:    encryptedNonceShare,
	}

	digestBytes, err := cometjson.Marshal(digestMsg)
	if err != nil {
		return nil, nil, err
	}

	digest := sha256.Sum256(digestBytes)

	err = rsa.VerifyPSS(&pubKey.PublicKey, crypto.SHA256, digest[:], signature, nil)
	if err != nil {
		return nil, nil, err
	}

	var eg errgroup.Group

	var noncePub []byte
	var nonceShare []byte

	eg.Go(func() (err error) {
		noncePub, err = rsa.DecryptOAEP(sha256.New(), rand.Reader, &c.key.RSAKey, encryptedNoncePub, nil)
		return err
	})

	eg.Go(func() (err error) {
		nonceShare, err = rsa.DecryptOAEP(sha256.New(), rand.Reader, &c.key.RSAKey, encryptedNonceShare, nil)
		return err
	})

	if err := eg.Wait(); err != nil {
		return nil, nil, err
	}

	return noncePub, nonceShare, nil
}
