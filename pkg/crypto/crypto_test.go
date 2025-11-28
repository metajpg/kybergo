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

func TestHybridKeyExchange1024(t *testing.T) {
	// 1. Generate Key Pair
	kp, err := GenerateHybridKeyPair(SecurityLevel1024)
	if err != nil {
		t.Fatalf("Failed to generate key pair: %v", err)
	}

	// 2. Encapsulate
	sharedSecretServer, ciphertext, err := Encapsulate(kp.PublicKeyBytes(), SecurityLevel1024)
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
	psk := []byte("pre_shared_key_32_bytes_long_!!!")

	// 1. Derive with PSK
	clientKey1, serverKey1, err := DeriveKeys(secret, psk)
	if err != nil {
		t.Fatalf("Key derivation failed: %v", err)
	}

	if len(clientKey1) != 32 || len(serverKey1) != 32 {
		t.Fatal("Derived keys have incorrect length")
	}

	// 2. Derive without PSK (nil)
	clientKey2, serverKey2, err := DeriveKeys(secret, nil)
	if err != nil {
		t.Fatalf("Key derivation failed: %v", err)
	}

	// 3. Verify keys are different
	if bytes.Equal(clientKey1, clientKey2) {
		t.Fatal("Client keys derived with and without PSK should be different")
	}
	if bytes.Equal(serverKey1, serverKey2) {
		t.Fatal("Server keys derived with and without PSK should be different")
	}
}
