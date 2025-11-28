package protocol

import (
	"errors"
)

const (
	MagicHeader        = "KYBERGO"
	MsgTypeClientHello = 0x01
	MsgTypeServerHello = 0x02
	MsgTypeData        = 0x03
)

// PacketHeader is the common header for all packets.
type PacketHeader struct {
	Type byte
}

// ClientHello represents the initial handshake message from the client.
type ClientHello struct {
	PublicKey []byte // X25519 (32) + ML-KEM (1184)
}

// ServerHello represents the response handshake message from the server.
type ServerHello struct {
	Ciphertext []byte // Ephemeral X25519 (32) + ML-KEM Ciphertext (1088)
}

// MarshalClientHello serializes a ClientHello message.
// Format: Type (1) || PublicKey
func MarshalClientHello(pubKey []byte) []byte {
	buf := make([]byte, 1+len(pubKey))
	buf[0] = MsgTypeClientHello
	copy(buf[1:], pubKey)
	return buf
}

// ParseClientHello parses a ClientHello message.
func ParseClientHello(data []byte) (*ClientHello, error) {
	if len(data) < 1 {
		return nil, errors.New("packet too short")
	}
	if data[0] != MsgTypeClientHello {
		return nil, errors.New("invalid message type")
	}
	return &ClientHello{PublicKey: data[1:]}, nil
}

// MarshalServerHello serializes a ServerHello message.
// Format: Type (1) || Ciphertext
func MarshalServerHello(ciphertext []byte) []byte {
	buf := make([]byte, 1+len(ciphertext))
	buf[0] = MsgTypeServerHello
	copy(buf[1:], ciphertext)
	return buf
}

// ParseServerHello parses a ServerHello message.
func ParseServerHello(data []byte) (*ServerHello, error) {
	if len(data) < 1 {
		return nil, errors.New("packet too short")
	}
	if data[0] != MsgTypeServerHello {
		return nil, errors.New("invalid message type")
	}
	return &ServerHello{Ciphertext: data[1:]}, nil
}
