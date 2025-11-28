package crypto

import (
	"crypto/sha256"
	"fmt"
	"io"

	"golang.org/x/crypto/hkdf"
)

// DeriveKeys derives session keys from the shared secret.
// It returns a client write key and a server write key (both AES-256).
// salt is optional (can be nil), used for PSK.
// context is optional (can be nil), used for info.
func DeriveKeys(sharedSecret []byte, salt []byte) (clientKey, serverKey []byte, err error) {
	hash := sha256.New

	// HKDF Extract & Expand
	// Salt is the PSK (if provided)
	// Info is fixed context "kybergo-v1"
	info := []byte("kybergo-v1")
	kdf := hkdf.New(hash, sharedSecret, salt, info)

	// Generate Client Key (32 bytes)
	clientKey = make([]byte, KeySize)
	if _, err := io.ReadFull(kdf, clientKey); err != nil {
		return nil, nil, fmt.Errorf("failed to derive client key: %w", err)
	}

	// Generate Server Key (32 bytes)
	serverKey = make([]byte, KeySize)
	if _, err := io.ReadFull(kdf, serverKey); err != nil {
		return nil, nil, fmt.Errorf("failed to derive server key: %w", err)
	}

	return clientKey, serverKey, nil
}
