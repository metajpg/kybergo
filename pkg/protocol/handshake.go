package protocol

import (
	"errors"
	"net"
)

const (
	MagicHeader        = "KYBERGO"
	MsgTypeClientHello = 0x01
	MsgTypeServerHello = 0x02
	MsgTypeData        = 0x03

	SuiteID768  = 0x01
	SuiteID1024 = 0x02
)

// PacketHeader is the common header for all packets.
type PacketHeader struct {
	Type byte
}

// ClientHello represents the initial handshake message from the client.
type ClientHello struct {
	Type      byte
	SuiteID   byte
	VirtualIP net.IP // 4 bytes for IPv4
	PublicKey []byte // X25519 (32) + ML-KEM (Variable)
}

// ServerHello represents the response handshake message from the server.
type ServerHello struct {
	Ciphertext []byte // Ephemeral X25519 (32) + ML-KEM Ciphertext (1088)
}

// MarshalClientHello serializes the ClientHello message.
func MarshalClientHello(virtualIP net.IP, publicKey []byte, suiteID byte) []byte {
	// 1 (Type) + 1 (SuiteID) + 4 (IP) + len(Key)
	ip4 := virtualIP.To4()
	if ip4 == nil {
		ip4 = net.IPv4(0, 0, 0, 0).To4()
	}

	buf := make([]byte, 1+1+4+len(publicKey))
	buf[0] = MsgTypeClientHello
	buf[1] = suiteID
	copy(buf[2:6], ip4)
	copy(buf[6:], publicKey)
	return buf
}

// ParseClientHello parses the ClientHello message.
func ParseClientHello(data []byte) (*ClientHello, error) {
	if len(data) < 6 { // Min size: Type + SuiteID + IP
		return nil, errors.New("ClientHello too short")
	}

	if data[0] != MsgTypeClientHello {
		return nil, errors.New("invalid message type")
	}

	suiteID := data[1]
	virtualIP := net.IP(make([]byte, 4))
	copy(virtualIP, data[2:6])
	publicKey := data[6:]

	return &ClientHello{
		Type:      MsgTypeClientHello,
		SuiteID:   suiteID,
		VirtualIP: virtualIP,
		PublicKey: publicKey,
	}, nil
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
