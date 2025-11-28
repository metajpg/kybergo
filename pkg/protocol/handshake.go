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
	IPVer     byte   // 4 for IPv4, 6 for IPv6
	VirtualIP net.IP // 4 or 16 bytes
	PublicKey []byte // X25519 (32) + ML-KEM (Variable)
}

// ServerHello represents the response handshake message from the server.
type ServerHello struct {
	Ciphertext []byte // Ephemeral X25519 (32) + ML-KEM Ciphertext (1088)
}

// MarshalClientHello serializes the ClientHello message.
// Format: Type (1) | SuiteID (1) | IPVer (1) | IP (4 or 16) | PublicKey (...)
func MarshalClientHello(virtualIP net.IP, publicKey []byte, suiteID byte) []byte {
	var ipBytes []byte
	var ipVer byte

	if ip4 := virtualIP.To4(); ip4 != nil {
		ipBytes = ip4
		ipVer = 4
	} else {
		ipBytes = virtualIP.To16()
		ipVer = 6
	}

	buf := make([]byte, 1+1+1+len(ipBytes)+len(publicKey))
	buf[0] = MsgTypeClientHello
	buf[1] = suiteID
	buf[2] = ipVer
	copy(buf[3:3+len(ipBytes)], ipBytes)
	copy(buf[3+len(ipBytes):], publicKey)
	return buf
}

// ParseClientHello parses the ClientHello message.
func ParseClientHello(data []byte) (*ClientHello, error) {
	if len(data) < 7 { // Min size: Type + SuiteID + IPVer + IP(4)
		return nil, errors.New("ClientHello too short")
	}

	if data[0] != MsgTypeClientHello {
		return nil, errors.New("invalid message type")
	}

	suiteID := data[1]
	ipVer := data[2]

	var ipLen int
	if ipVer == 4 {
		ipLen = 4
	} else if ipVer == 6 {
		ipLen = 16
	} else {
		return nil, errors.New("invalid IP version")
	}

	if len(data) < 3+ipLen {
		return nil, errors.New("ClientHello too short for IP")
	}

	virtualIP := net.IP(make([]byte, ipLen))
	copy(virtualIP, data[3:3+ipLen])
	publicKey := data[3+ipLen:]

	return &ClientHello{
		Type:      MsgTypeClientHello,
		SuiteID:   suiteID,
		IPVer:     ipVer,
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
