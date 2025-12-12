package protocol

import (
	"bytes"
	"net"
	"testing"

	"github.com/coda/kybergo/pkg/crypto"
)

func TestHandshakeFlow(t *testing.T) {
	// 1. Client generates key pair
	clientKP, err := crypto.GenerateHybridKeyPair(crypto.SecurityLevel768)
	if err != nil {
		t.Fatalf("Client failed to generate keys: %v", err)
	}

	// 2. Client creates ClientHello
	clientHelloBytes := MarshalClientHello(net.IPv4(10, 0, 0, 2), nil, clientKP.PublicKeyBytes(), SuiteID768, false)

	// 3. Server parses ClientHello
	clientHello, err := ParseClientHello(clientHelloBytes)
	if err != nil {
		t.Fatalf("Server failed to parse ClientHello: %v", err)
	}

	// 4. Server Encapsulates
	sharedSecretServer, ciphertext, err := crypto.Encapsulate(clientHello.PublicKey, crypto.SecurityLevel768)
	if err != nil {
		t.Fatalf("Server encapsulation failed: %v", err)
	}

	// 5. Server creates ServerHello
	serverHelloBytes := MarshalServerHello(ciphertext, nil)

	// 6. Client parses ServerHello
	expectedSize := 32 + 1088 // ML-KEM-768
	serverHello, err := ParseServerHello(serverHelloBytes, expectedSize)
	if err != nil {
		t.Fatalf("Client failed to parse ServerHello: %v", err)
	}

	// 7. Client Decapsulates
	sharedSecretClient, err := crypto.Decapsulate(clientKP, serverHello.Ciphertext)
	if err != nil {
		t.Fatalf("Client decapsulation failed: %v", err)
	}

	// 8. Verify Shared Secrets match
	if !bytes.Equal(sharedSecretServer, sharedSecretClient) {
		t.Fatal("Shared secrets do not match")
	}
}
