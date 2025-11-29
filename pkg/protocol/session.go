package protocol

import (
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/coda/kybergo/pkg/crypto"
)

// Session represents an active secure session.
type Session struct {
	RemoteAddr net.Addr
	ReadAEAD   *crypto.AEAD
	WriteAEAD  *crypto.AEAD
	CreatedAt  time.Time
	LastActive time.Time
	mu         sync.Mutex
}

// NewSession creates a new session with the derived keys.
func NewSession(remoteAddr net.Addr, clientKey, serverKey []byte, isClient bool) (*Session, error) {
	var readKey, writeKey []byte
	if isClient {
		readKey = serverKey
		writeKey = clientKey
	} else {
		readKey = clientKey
		writeKey = serverKey
	}

	readAEAD, err := crypto.NewAEAD(readKey)
	if err != nil {
		return nil, fmt.Errorf("failed to create read AEAD: %w", err)
	}

	writeAEAD, err := crypto.NewAEAD(writeKey)
	if err != nil {
		return nil, fmt.Errorf("failed to create write AEAD: %w", err)
	}

	return &Session{
		RemoteAddr: remoteAddr,
		ReadAEAD:   readAEAD,
		WriteAEAD:  writeAEAD,
		CreatedAt:  time.Now(),
		LastActive: time.Now(),
	}, nil
}

// UpdateActivity updates the LastActive timestamp.
func (s *Session) UpdateActivity() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.LastActive = time.Now()
}

// IsActive checks if the session has been active within the timeout.
func (s *Session) IsActive(timeout time.Duration) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return time.Since(s.LastActive) < timeout
}

// EncryptPacket encrypts a payload.
// Format: Type (1) || Nonce (12) || Ciphertext (Payload + Tag)
func (s *Session) EncryptPacket(payload []byte) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	// Encrypt using WriteAEAD
	// Encrypt appends Nonce + Ciphertext + Tag
	encrypted, err := s.WriteAEAD.Encrypt(payload, nil)
	if err != nil {
		return nil, err
	}

	// Prepend Type
	packet := make([]byte, 1+len(encrypted))
	packet[0] = MsgTypeData
	copy(packet[1:], encrypted)

	return packet, nil
}

// EncryptKeepalive creates an encrypted keepalive packet.
func (s *Session) EncryptKeepalive() ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	// Encrypt empty payload
	encrypted, err := s.WriteAEAD.Encrypt(nil, nil)
	if err != nil {
		return nil, err
	}

	// Prepend Type
	packet := make([]byte, 1+len(encrypted))
	packet[0] = MsgTypeKeepalive // Ensure this constant is available or use 0x04
	copy(packet[1:], encrypted)

	return packet, nil
}

// DecryptPacket decrypts a packet.
// Expects packet to start with Type byte (which should be checked before calling this, or we skip it).
// If packet includes Type, we skip it.
func (s *Session) DecryptPacket(packet []byte) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if len(packet) < 1 {
		return nil, fmt.Errorf("packet too short")
	}

	// Skip Type byte
	encrypted := packet[1:]

	// Decrypt
	plaintext, err := s.ReadAEAD.Decrypt(encrypted, nil)
	if err != nil {
		return nil, err
	}

	return plaintext, nil
}
