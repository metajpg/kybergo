package pki

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/coda/kybergo/pkg/crypto"
)

// Certificate represents a simple identity certificate.
type Certificate struct {
	SerialNumber int64
	Subject      string // e.g., "client-1" or "server"
	IP           net.IP // Assigned Virtual IP
	PublicKey    []byte // The SLH-DSA Public Key bytes of the subject
	NotBefore    time.Time
	NotAfter     time.Time
	Issuer       string // e.g., "My Root CA"
	Signature    []byte // Signature of the certificate fields by the CA
}

// ToBytes serializes the certificate fields for signing (excluding Signature).
func (c *Certificate) ToBytes() ([]byte, error) {
	// Create a copy without the signature to sign/verify
	temp := *c
	temp.Signature = nil
	return json.Marshal(temp)
}

// Sign signs the certificate with the CA's private key bytes.
func (c *Certificate) Sign(caPrivKeyBytes []byte) error {
	data, err := c.ToBytes()
	if err != nil {
		return err
	}
	sig, err := crypto.Sign(caPrivKeyBytes, data)
	if err != nil {
		return err
	}
	c.Signature = sig
	return nil
}

// Verify verifies the certificate signature against the CA's public key bytes.
func (c *Certificate) Verify(caPubKeyBytes []byte) error {
	if len(c.Signature) == 0 {
		return errors.New("certificate is not signed")
	}

	data, err := c.ToBytes()
	if err != nil {
		return err
	}

	if !crypto.Verify(caPubKeyBytes, data, c.Signature) {
		return errors.New("invalid certificate signature")
	}

	// Verify Validity Period
	now := time.Now()
	if now.Before(c.NotBefore) {
		return errors.New("certificate is not yet valid")
	}
	if now.After(c.NotAfter) {
		return errors.New("certificate has expired")
	}

	return nil
}

// MarshalPEM serializes the certificate to a JSON-PEM format.
func (c *Certificate) MarshalPEM() ([]byte, error) {
	jsonBytes, err := json.Marshal(c)
	if err != nil {
		return nil, err
	}
	b64 := base64.StdEncoding.EncodeToString(jsonBytes)

	// Create a PEM-like block manually or just use raw base64 for simplicity if needed.
	// Let's use a clear header/footer.
	var buf bytes.Buffer
	buf.WriteString("-----BEGIN KYBERGO CERTIFICATE-----\n")

	// Split into 64-char lines
	for i := 0; i < len(b64); i += 64 {
		end := i + 64
		if end > len(b64) {
			end = len(b64)
		}
		buf.WriteString(b64[i:end] + "\n")
	}

	buf.WriteString("-----END KYBERGO CERTIFICATE-----\n")
	return buf.Bytes(), nil
}

// UnmarshalPEM parses a certificate from PEM format.
func UnmarshalPEM(data []byte) (*Certificate, error) {
	// Strip headers/footers
	cleanData := bytes.ReplaceAll(data, []byte("-----BEGIN KYBERGO CERTIFICATE-----"), []byte(""))
	cleanData = bytes.ReplaceAll(cleanData, []byte("-----END KYBERGO CERTIFICATE-----"), []byte(""))
	cleanData = bytes.TrimSpace(cleanData)
	cleanData = bytes.ReplaceAll(cleanData, []byte("\n"), []byte(""))

	jsonBytes, err := base64.StdEncoding.DecodeString(string(cleanData))
	if err != nil {
		return nil, fmt.Errorf("invalid base64 encoding: %w", err)
	}

	var cert Certificate
	if err := json.Unmarshal(jsonBytes, &cert); err != nil {
		return nil, fmt.Errorf("invalid json format: %w", err)
	}

	return &cert, nil
}
