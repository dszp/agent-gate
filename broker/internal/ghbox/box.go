// Package ghbox seals GitHub token values into records that can be written
// at any time with a public key and read only with the private key, so a
// crashed broker can revoke what it minted once the seal is open again.
//
// A box is version(1) ‖ ephemeral public key(32) ‖ nonce(12) ‖ AES-256-GCM
// ciphertext and tag. Keys are raw 32-byte X25519 values. The version and
// ephemeral key are authenticated as additional data.
//
// A box carries no proof of who wrote it: anyone holding the public key can
// make one that opens.
package ghbox

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
)

const (
	version   = 1
	info      = "opgate gh revoke v1"
	keyLen    = 32 // X25519 scalar or point
	headerLen = 1 + keyLen
	nonceLen  = 12
	tagLen    = 16
)

// NewKey returns a fresh X25519 key pair.
func NewKey() (priv, pub []byte, err error) {
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("ghbox: generate key: %w", err)
	}
	return k.Bytes(), k.PublicKey().Bytes(), nil
}

// Seal encrypts plaintext to pub.
func Seal(pub, plaintext []byte) ([]byte, error) {
	recipient, err := ecdh.X25519().NewPublicKey(pub)
	if err != nil {
		return nil, fmt.Errorf("ghbox: public key: %w", err)
	}
	eph, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("ghbox: generate key: %w", err)
	}
	shared, err := eph.ECDH(recipient)
	if err != nil {
		return nil, fmt.Errorf("ghbox: key agreement: %w", err)
	}
	ephPub := eph.PublicKey().Bytes()
	aead, err := newAEAD(shared, ephPub, pub)
	if err != nil {
		return nil, err
	}
	header := append([]byte{version}, ephPub...)
	nonce := make([]byte, nonceLen)
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("ghbox: nonce: %w", err)
	}
	box := append(slices.Clone(header), nonce...)
	return aead.Seal(box, nonce, plaintext, header), nil
}

// Open decrypts a box made by Seal for priv's public key.
func Open(priv, box []byte) ([]byte, error) {
	k, err := ecdh.X25519().NewPrivateKey(priv)
	if err != nil {
		return nil, fmt.Errorf("ghbox: private key: %w", err)
	}
	if len(box) < headerLen+nonceLen+tagLen {
		return nil, errors.New("ghbox: box too short")
	}
	if box[0] != version {
		return nil, fmt.Errorf("ghbox: unknown version %d", box[0])
	}
	header, rest := box[:headerLen], box[headerLen:]
	ephPub := header[1:]
	eph, err := ecdh.X25519().NewPublicKey(ephPub)
	if err != nil {
		return nil, fmt.Errorf("ghbox: ephemeral key: %w", err)
	}
	shared, err := k.ECDH(eph)
	if err != nil {
		return nil, fmt.Errorf("ghbox: key agreement: %w", err)
	}
	aead, err := newAEAD(shared, ephPub, k.PublicKey().Bytes())
	if err != nil {
		return nil, err
	}
	plaintext, err := aead.Open(nil, rest[:nonceLen], rest[nonceLen:], header)
	if err != nil {
		return nil, errors.New("ghbox: wrong key or damaged box")
	}
	return plaintext, nil
}

// newAEAD derives the box key from the shared secret, bound to both public
// keys through the salt.
func newAEAD(shared, ephPub, recipientPub []byte) (cipher.AEAD, error) {
	salt := append(slices.Clone(ephPub), recipientPub...)
	key, err := hkdf.Key(sha256.New, shared, salt, info, 32)
	if err != nil {
		return nil, fmt.Errorf("ghbox: derive key: %w", err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("ghbox: cipher: %w", err)
	}
	return cipher.NewGCM(block)
}
