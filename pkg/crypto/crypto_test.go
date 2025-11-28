package crypto

import (
	"bytes"
	"testing"
)

func TestHybridKeyExchange(t *testing.T) {
	// 1. Generate Key Pair
	kp, err := GenerateHybridKeyPair(SecurityLevel768)
	if err != nil {
		t.Fatalf("Failed to generate key pair: %v", err)
	}

	// 2. Encapsulate
	sharedSecretServer, ciphertext, err := Encapsulate(kp.PublicKeyBytes(), SecurityLevel768)
	if err != nil {
		t.Fatalf("Encapsulation failed: %v", err)
	}

	// 3. Server decapsulates shared secret
	serverSecret, err := Decapsulate(kp, ciphertext)
	if err != nil {
		t.Fatalf("Decapsulation failed: %v", err)
	}

	// 4. Verify Shared Secrets match
	if !bytes.Equal(sharedSecretServer, serverSecret) {
		t.Fatal("Shared secrets do not match")
	}
}

func TestAEAD(t *testing.T) {
	key := make([]byte, 32) // Zero key for testing
	aead, err := NewAEAD(key)
	if err != nil {
		t.Fatalf("Failed to create AEAD: %v", err)
	}

	plaintext := []byte("Hello, Kybergo!")
	aad := []byte("header")

	// Encrypt
	ciphertext, err := aead.Encrypt(plaintext, aad)
	if err != nil {
		t.Fatalf("Encryption failed: %v", err)
	}

	// Decrypt
	decrypted, err := aead.Decrypt(ciphertext, aad)
	if err != nil {
		t.Fatalf("Decryption failed: %v", err)
	}

	if !bytes.Equal(plaintext, decrypted) {
		t.Fatal("Decrypted text does not match plaintext")
	}
}

func TestHKDF(t *testing.T) {
	secret := []byte("shared_secret")
	context := []byte("test_context")

	clientKey, serverKey, err := DeriveKeys(secret, context)
	if err != nil {
		t.Fatalf("Key derivation failed: %v", err)
	}

	if len(clientKey) != 32 || len(serverKey) != 32 {
		t.Fatal("Derived keys have incorrect length")
	}

	if bytes.Equal(clientKey, serverKey) {
		t.Fatal("Client and Server keys should be different")
	}
}
