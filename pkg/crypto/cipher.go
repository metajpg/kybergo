package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
)

const (
	KeySize   = 32 // AES-256
	NonceSize = 12 // Standard GCM nonce size
)

// AEAD is a wrapper around cipher.AEAD for AES-256-GCM.
type AEAD struct {
	aead cipher.AEAD
}

// NewAEAD creates a new AEAD instance with the given key.
func NewAEAD(key []byte) (*AEAD, error) {
	if len(key) != KeySize {
		return nil, errors.New("invalid key size: must be 32 bytes for AES-256")
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("failed to create AES cipher: %w", err)
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("failed to create GCM: %w", err)
	}

	return &AEAD{aead: gcm}, nil
}

// Encrypt encrypts the plaintext using AES-256-GCM.
// It generates a random nonce and prepends it to the ciphertext.
// Format: Nonce (12 bytes) || Ciphertext || Tag (16 bytes, included in Ciphertext by Seal)
func (a *AEAD) Encrypt(plaintext []byte, additionalData []byte) ([]byte, error) {
	nonce := make([]byte, NonceSize)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, fmt.Errorf("failed to generate nonce: %w", err)
	}

	// Seal appends the ciphertext and the tag to the dst buffer.
	// We start with the nonce so it's easy to extract later.
	ciphertext := a.aead.Seal(nonce, nonce, plaintext, additionalData)

	return ciphertext, nil
}

// Decrypt decrypts the ciphertext using AES-256-GCM.
// It expects the nonce to be prepended to the ciphertext.
func (a *AEAD) Decrypt(ciphertext []byte, additionalData []byte) ([]byte, error) {
	if len(ciphertext) < NonceSize {
		return nil, errors.New("ciphertext too short")
	}

	nonce := ciphertext[:NonceSize]
	encryptedData := ciphertext[NonceSize:]

	plaintext, err := a.aead.Open(nil, nonce, encryptedData, additionalData)
	if err != nil {
		return nil, fmt.Errorf("decryption failed: %w", err)
	}

	return plaintext, nil
}
