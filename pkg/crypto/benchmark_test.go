package crypto

import (
	"testing"
)

func BenchmarkGenerateHybridKeyPair768(b *testing.B) {
	for i := 0; i < b.N; i++ {
		_, err := GenerateHybridKeyPair(SecurityLevel768)
		if err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkGenerateHybridKeyPair1024(b *testing.B) {
	for i := 0; i < b.N; i++ {
		_, err := GenerateHybridKeyPair(SecurityLevel1024)
		if err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkEncapsulate768(b *testing.B) {
	// Setup: Generate a key pair once
	kp, err := GenerateHybridKeyPair(SecurityLevel768)
	if err != nil {
		b.Fatal(err)
	}
	pubKeyBytes := kp.PublicKeyBytes()

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _, err := Encapsulate(pubKeyBytes, SecurityLevel768)
		if err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkEncapsulate1024(b *testing.B) {
	// Setup: Generate a key pair once
	kp, err := GenerateHybridKeyPair(SecurityLevel1024)
	if err != nil {
		b.Fatal(err)
	}
	pubKeyBytes := kp.PublicKeyBytes()

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _, err := Encapsulate(pubKeyBytes, SecurityLevel1024)
		if err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkDecapsulate768(b *testing.B) {
	// Setup: Generate key pair and encapsulation
	kp, err := GenerateHybridKeyPair(SecurityLevel768)
	if err != nil {
		b.Fatal(err)
	}
	pubKeyBytes := kp.PublicKeyBytes()
	_, ciphertext, err := Encapsulate(pubKeyBytes, SecurityLevel768)
	if err != nil {
		b.Fatal(err)
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, err := Decapsulate(kp, ciphertext)
		if err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkDecapsulate1024(b *testing.B) {
	// Setup: Generate key pair and encapsulation
	kp, err := GenerateHybridKeyPair(SecurityLevel1024)
	if err != nil {
		b.Fatal(err)
	}
	pubKeyBytes := kp.PublicKeyBytes()
	_, ciphertext, err := Encapsulate(pubKeyBytes, SecurityLevel1024)
	if err != nil {
		b.Fatal(err)
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, err := Decapsulate(kp, ciphertext)
		if err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkFullHandshakeSimulation768(b *testing.B) {
	// Simulate a full handshake flow (KeyGen -> Encap -> Decap)
	// This is less about pure primitive speed and more about the full flow cost
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		// Server generates static key (usually done once, but here we include it or maybe not?
		// Actually, usually server has static key. Client encapsulates to it.
		// Let's simulate: Client Encapsulating to a known Server PubKey, then Server Decapsulating.

		// Setup (per iter overhead, but let's include KeyGen to see full cost if we were doing ephemeral-ephemeral,
		// though our protocol is static-ephemeral for server-client usually.
		// Let's stick to the primitives above for clarity, this is just a combo.)

		// Let's just do KeyGen (Server) -> Encap (Client) -> Decap (Server)
		serverKP, _ := GenerateHybridKeyPair(SecurityLevel768)
		serverPub := serverKP.PublicKeyBytes()

		_, ct, _ := Encapsulate(serverPub, SecurityLevel768)

		_, _ = Decapsulate(serverKP, ct)
	}
}
