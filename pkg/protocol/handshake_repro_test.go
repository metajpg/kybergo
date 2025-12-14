package protocol

import (
	"bytes"
	"crypto/rand"
	"net"
	"testing"

	"github.com/coda/kybergo/pkg/crypto"
)

func TestAuthenticatedHandshakeFlow(t *testing.T) {
	// 0. Setup mock PSK
	psk := make([]byte, 32)
	rand.Read(psk)

	// 1. Client generates key pair
	clientKP, err := crypto.GenerateHybridKeyPair(crypto.SecurityLevel768)
	if err != nil {
		t.Fatalf("Client failed to generate keys: %v", err)
	}

	// 2. Client sends ClientHello (omitted, we duplicate logic)
	// Server receives public key from ClientHello
	clientPubKey := clientKP.PublicKeyBytes()

	// 3. Server Encapsulates
	sharedSecretServer, ciphertext, err := crypto.Encapsulate(clientPubKey, crypto.SecurityLevel768)
	if err != nil {
		t.Fatalf("Server encapsulation failed: %v", err)
	}

	// 4. Server Derives Session Keys
	clientKeyS, serverKeyS, err := crypto.DeriveKeys(sharedSecretServer, psk)
	if err != nil {
		t.Fatalf("Server key derivation failed: %v", err)
	}

	// 5. Server Creates Session
	// Note: Server uses 'false' for isInitiator? No, in implementation:
	// server.go: session, err := protocol.NewSession(raddr, clientKeyBytes, serverKeyBytes, false)
	raddr := &net.UDPAddr{IP: net.ParseIP("10.0.0.2"), Port: 12345}
	serverSession, err := NewSession(raddr, clientKeyS, serverKeyS, false)
	if err != nil {
		t.Fatalf("Server session creation failed: %v", err)
	}

	// 6. Server Encrypts Auth Payload
	// In server.go: authPayload, err = session.WriteAEAD.Encrypt(authData, nil)
	// authData is just "PKI"+Cert+Sig. Let's start with dummy data.
	authData := []byte("Assume this is the signed cert payload")
	encryptedAuthPayload, err := serverSession.WriteAEAD.Encrypt(authData, nil)
	if err != nil {
		t.Fatalf("Server auth payload encryption failed: %v", err)
	}

	// 7. Server Sends ServerHello (Marshalling)
	serverHelloBytes := MarshalServerHello(ciphertext, encryptedAuthPayload)

	// --- Network Transmission ---

	// 8. Client Receives ServerHello
	parsedServerHello, err := ParseServerHello(serverHelloBytes, len(ciphertext))
	if err != nil {
		t.Fatalf("Client failed to parse ServerHello: %v", err)
	}

	// 9. Client Decapsulates
	sharedSecretClient, err := crypto.Decapsulate(clientKP, parsedServerHello.Ciphertext)
	if err != nil {
		t.Fatalf("Client decapsulation failed: %v", err)
	}

	// 10. Verify Shared Secrets match
	if !bytes.Equal(sharedSecretServer, sharedSecretClient) {
		t.Fatal("Shared secrets do not match")
	}

	// 11. Client Derives Session Keys
	clientKeyC, serverKeyC, err := crypto.DeriveKeys(sharedSecretClient, psk)
	if err != nil {
		t.Fatalf("Client key derivation failed: %v", err)
	}

	// 12. Client Creates Session
	// client.go: session, err := protocol.NewSession(conn.RemoteAddr(), clientKeyBytes, serverKeyBytes, true)
	// isInitiator = true
	clientSession, err := NewSession(raddr, clientKeyC, serverKeyC, true)
	if err != nil {
		t.Fatalf("Client session creation failed: %v", err)
	}

	// 13. Client Decrypts Auth Payload
	// client.go: plaintext, err := session.ReadAEAD.Decrypt(serverHello.AuthPayload, nil)
	// Note: Client ReadAEAD uses serverKey. Server WriteAEAD uses serverKey.
	plaintext, err := clientSession.ReadAEAD.Decrypt(parsedServerHello.AuthPayload, nil)
	if err != nil {
		t.Fatalf("Client decryption failed: %v", err)
	}

	if !bytes.Equal(plaintext, authData) {
		t.Fatalf("Decrypted payload mismatch. Got %x, want %x", plaintext, authData)
	}
}
