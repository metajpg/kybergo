package crypto

import (
	"crypto/rand"
	"fmt"

	slhdsa "github.com/trailofbits/go-slh-dsa/slh_dsa"
)

// GenerateSigningKey generates a new SLH-DSA-SHAKE-128s key pair.
// Returns private key and public key as bytes.
func GenerateSigningKey() ([]byte, []byte, error) {
	// FIPS 205 SLH-DSA-SHAKE-128s
	params := slhdsa.SlhDsaShake_128s()
	priv, pub, err := slhdsa.SLHKeygen(params)
	if err != nil {
		return nil, nil, err
	}
	// Assume Bytes() method exists or they are convertible
	// Based on other similar libs.
	// If not, we might need to look at how to serialize.
	// The doc showed LoadSecretKey(params, b). It must have a way to dump b.
	return priv.Bytes(), pub.Bytes(), nil
}

// Sign signs the message using the private key bytes.
func Sign(privKeyBytes []byte, message []byte) ([]byte, error) {
	params := slhdsa.SlhDsaShake_128s()
	privKey, err := slhdsa.LoadSecretKey(params, privKeyBytes)
	if err != nil {
		return nil, fmt.Errorf("failed to load private key: %w", err)
	}

	// SLHSign(rand, M, ctx, sk)
	// We use nil context for now or empty?
	// FIPS 205 context is optional.
	sig, err := slhdsa.SLHSign(rand.Reader, message, nil, privKey)
	if err != nil {
		return nil, err
	}
	// Assumption: Signature struct has Bytes() method.
	// If not, we will see a compile error and might need to find another way.
	return sig.Bytes(), nil
}

// Verify verifies the signature against the message and public key bytes.
func Verify(pubKeyBytes, message, signature []byte) bool {
	params := slhdsa.SlhDsaShake_128s()
	pubKey, err := slhdsa.LoadPublicKey(params, pubKeyBytes)
	if err != nil {
		return false
	}

	// SLHVerify(M, sig, ctx, pk)
	// Signature type in library is a struct too?
	// func LoadSignature(params, b) (Signature, error)
	sig, err := slhdsa.LoadSignature(params, signature)
	if err != nil {
		return false
	}

	return slhdsa.SLHVerify(message, sig, nil, pubKey)
}

// GetPublicKey derives the public key bytes from the private key bytes.
func GetPublicKey(privKeyBytes []byte) ([]byte, error) {
	params := slhdsa.SlhDsaShake_128s()
	privKey, err := slhdsa.LoadSecretKey(params, privKeyBytes)
	if err != nil {
		return nil, fmt.Errorf("failed to load private key: %w", err)
	}
	// Derive public key from private key
	// SecretKey usually contains the public key or seed.
	// slh_dsa.SecretKey struct probably has Public() method?
	// The doc didn't show it explicitly but standard Go signer usually implements Public().
	// Checking if it matches crypto.Signer: Public() crypto.PublicKey
	pubKey := privKey.Public()
	// Assert type
	pk, ok := pubKey.(slhdsa.PublicKey)
	if !ok {
		// Try pointer
		pkPtr, okPtr := pubKey.(*slhdsa.PublicKey)
		if okPtr {
			return pkPtr.Bytes(), nil
		}
		return nil, fmt.Errorf("failed to cast public key: got %T, want slhdsa.PublicKey", pubKey)
	}
	return pk.Bytes(), nil
}
