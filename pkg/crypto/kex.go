package crypto

import (
	"crypto/ecdh"
	"crypto/rand"
	"errors"
	"fmt"

	"github.com/cloudflare/circl/kem"
	"github.com/cloudflare/circl/kem/mlkem/mlkem1024"
	"github.com/cloudflare/circl/kem/mlkem/mlkem768"
)

const (
	SecurityLevel768  = 768
	SecurityLevel1024 = 1024
)

// HybridKeyPair holds the key pairs for both X25519 and ML-KEM.
type HybridKeyPair struct {
	X25519PrivateKey *ecdh.PrivateKey
	X25519PublicKey  *ecdh.PublicKey
	MLKEMPrivateKey  kem.PrivateKey
	MLKEMPublicKey   kem.PublicKey
	Scheme           kem.Scheme
}

// GenerateHybridKeyPair generates a new hybrid key pair.
func GenerateHybridKeyPair(level int) (*HybridKeyPair, error) {
	// Generate X25519 Key Pair
	x25519Key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("failed to generate X25519 key: %w", err)
	}

	// Select Scheme
	var scheme kem.Scheme
	switch level {
	case SecurityLevel768:
		scheme = mlkem768.Scheme()
	case SecurityLevel1024:
		scheme = mlkem1024.Scheme()
	default:
		return nil, fmt.Errorf("unsupported security level: %d", level)
	}

	// Generate ML-KEM Key Pair
	mlkemPub, mlkemPriv, err := scheme.GenerateKeyPair()
	if err != nil {
		return nil, fmt.Errorf("failed to generate ML-KEM key: %w", err)
	}

	return &HybridKeyPair{
		X25519PrivateKey: x25519Key,
		X25519PublicKey:  x25519Key.PublicKey(),
		MLKEMPrivateKey:  mlkemPriv,
		MLKEMPublicKey:   mlkemPub,
		Scheme:           scheme,
	}, nil
}

// HybridSharedSecret holds the combined shared secret.
type HybridSharedSecret []byte

// Encapsulate generates a shared secret and encapsulates it for the given public key.
// It returns the shared secret and the ciphertext (encapsulation).
// The peerPublicKeyBytes should contain X25519 public key (32 bytes) followed by ML-KEM public key.
func Encapsulate(peerPublicKeyBytes []byte, level int) (HybridSharedSecret, []byte, error) {
	// Determine Scheme and Key Size
	var scheme kem.Scheme
	switch level {
	case SecurityLevel768:
		scheme = mlkem768.Scheme()
	case SecurityLevel1024:
		scheme = mlkem1024.Scheme()
	default:
		return nil, nil, fmt.Errorf("unsupported security level: %d", level)
	}

	if len(peerPublicKeyBytes) != 32+scheme.PublicKeySize() {
		return nil, nil, errors.New("invalid public key size")
	}

	// Parse X25519 Public Key
	x25519PubBytes := peerPublicKeyBytes[:32]
	x25519Pub, err := ecdh.X25519().NewPublicKey(x25519PubBytes)
	if err != nil {
		return nil, nil, fmt.Errorf("invalid X25519 public key: %w", err)
	}

	// Parse ML-KEM Public Key
	mlkemPubBytes := peerPublicKeyBytes[32:]
	mlkemPub, err := scheme.UnmarshalBinaryPublicKey(mlkemPubBytes)
	if err != nil {
		return nil, nil, fmt.Errorf("invalid ML-KEM public key: %w", err)
	}

	// 1. Generate Ephemeral X25519 Key Pair
	ephemeralPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to generate ephemeral X25519 key: %w", err)
	}

	// 2. Perform X25519 ECDH
	x25519Shared, err := ephemeralPriv.ECDH(x25519Pub)
	if err != nil {
		return nil, nil, fmt.Errorf("X25519 ECDH failed: %w", err)
	}

	// 3. Perform ML-KEM Encapsulation
	mlkemCiphertext, mlkemShared, err := scheme.Encapsulate(mlkemPub)
	if err != nil {
		return nil, nil, fmt.Errorf("ML-KEM encapsulation failed: %w", err)
	}

	// 4. Combine Shared Secrets (Concatenation for now, will be HKDF'd later)
	combinedSecret := append(x25519Shared, mlkemShared...)

	// 5. Construct Ciphertext (Ephemeral X25519 Pub || ML-KEM Ciphertext)
	ciphertext := append(ephemeralPriv.PublicKey().Bytes(), mlkemCiphertext...)

	return combinedSecret, ciphertext, nil
}

// Decapsulate decapsulates the shared secret using the private key and ciphertext.
// The ciphertext should contain Ephemeral X25519 public key (32 bytes) followed by ML-KEM ciphertext.
func Decapsulate(privKey *HybridKeyPair, ciphertext []byte) (HybridSharedSecret, error) {
	scheme := privKey.Scheme
	if len(ciphertext) != 32+scheme.CiphertextSize() {
		return nil, errors.New("invalid ciphertext size")
	}

	// Parse Ephemeral X25519 Public Key
	ephemeralPubBytes := ciphertext[:32]
	ephemeralPub, err := ecdh.X25519().NewPublicKey(ephemeralPubBytes)
	if err != nil {
		return nil, fmt.Errorf("invalid ephemeral X25519 public key: %w", err)
	}

	// 1. Perform X25519 ECDH
	x25519Shared, err := privKey.X25519PrivateKey.ECDH(ephemeralPub)
	if err != nil {
		return nil, fmt.Errorf("X25519 ECDH failed: %w", err)
	}

	// 2. Perform ML-KEM Decapsulation
	mlkemCiphertext := ciphertext[32:]
	mlkemShared, err := scheme.Decapsulate(privKey.MLKEMPrivateKey, mlkemCiphertext)
	if err != nil {
		return nil, fmt.Errorf("ML-KEM decapsulation failed: %w", err)
	}

	// 3. Combine Shared Secrets
	combinedSecret := append(x25519Shared, mlkemShared...)

	return combinedSecret, nil
}

// PublicKeyBytes returns the byte representation of the hybrid public key.
// Format: X25519_Pub (32 bytes) || MLKEM_Pub (Variable bytes)
func (kp *HybridKeyPair) PublicKeyBytes() []byte {
	var buf []byte
	buf = append(buf, kp.X25519PublicKey.Bytes()...)

	mlkemPubBytes, _ := kp.MLKEMPublicKey.MarshalBinary()
	buf = append(buf, mlkemPubBytes...)

	return buf
}
