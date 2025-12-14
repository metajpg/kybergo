package pki

import (
	"net"
	"testing"
	"time"

	"github.com/coda/kybergo/pkg/crypto"
)

func TestCertificateLifecycle(t *testing.T) {
	// 1. Generate CA Keys
	caPriv, caPub, err := crypto.GenerateSigningKey()
	if err != nil {
		t.Fatalf("Failed to generate CA keys: %v", err)
	}

	// 2. Generate Subject Keys
	_, subPub, err := crypto.GenerateSigningKey()
	if err != nil {
		t.Fatalf("Failed to generate subject keys: %v", err)
	}

	// 3. Create Certificate
	cert := &Certificate{
		SerialNumber: 12345,
		Subject:      "test-client",
		IP:           net.ParseIP("10.0.0.2"),
		PublicKey:    subPub,
		NotBefore:    time.Now().Add(-1 * time.Hour),
		NotAfter:     time.Now().Add(1 * time.Hour),
		Issuer:       "Test CA",
	}

	// 4. Sign Certificate
	err = cert.Sign(caPriv)
	if err != nil {
		t.Fatalf("Failed to sign certificate: %v", err)
	}

	if len(cert.Signature) == 0 {
		t.Fatal("Signature is empty after signing")
	}

	// 5. Verify Certificate
	err = cert.Verify(caPub)
	if err != nil {
		t.Fatalf("Failed to verify certificate: %v", err)
	}

	// 6. Test Marshalling
	pemBytes, err := cert.MarshalPEM()
	if err != nil {
		t.Fatalf("Failed to marshal PEM: %v", err)
	}

	// 7. Test Unmarshalling
	decodedCert, err := UnmarshalPEM(pemBytes)
	if err != nil {
		t.Fatalf("Failed to unmarshal PEM: %v", err)
	}

	// 8. Verify Decoded Certificate
	err = decodedCert.Verify(caPub)
	if err != nil {
		t.Fatalf("Failed to verify decoded certificate: %v", err)
	}

	// 9. Negative Test: Tampering
	decodedCert.Subject = "tampered-client"
	err = decodedCert.Verify(caPub)
	if err == nil {
		t.Fatal("Verification succeeded on tampered certificate")
	}
}

func TestCertificateExpiry(t *testing.T) {
	caPriv, caPub, _ := crypto.GenerateSigningKey()
	_, subPub, _ := crypto.GenerateSigningKey()

	cert := &Certificate{
		Subject:   "expired-client",
		PublicKey: subPub,
		NotBefore: time.Now().Add(-2 * time.Hour),
		NotAfter:  time.Now().Add(-1 * time.Hour), // Expired
	}

	cert.Sign(caPriv)
	err := cert.Verify(caPub)
	if err == nil {
		t.Fatal("Verification succeeded for expired certificate")
	} else if err.Error() != "certificate has expired" {
		t.Fatalf("Unexpected error: %v", err)
	}
}
