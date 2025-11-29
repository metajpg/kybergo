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
	MsgTypeKeepalive   = 0x04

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
	Flags     byte   // Bit 0: HasIPv4, Bit 1: HasIPv6
	IPv4      net.IP // 4 bytes (optional)
	IPv6      net.IP // 16 bytes (optional)
	PublicKey []byte // X25519 (32) + ML-KEM (Variable)
}

// ServerHello represents the response handshake message from the server.
type ServerHello struct {
	Ciphertext []byte // Ephemeral X25519 (32) + ML-KEM Ciphertext (1088)
}

// MarshalClientHello serializes the ClientHello message.
// Format: Type (1) | SuiteID (1) | Flags (1) | [IPv4 (4)] | [IPv6 (16)] | PublicKey (...)
func MarshalClientHello(ipv4 net.IP, ipv6 net.IP, publicKey []byte, suiteID byte) []byte {
	var flags byte
	var ip4Bytes []byte
	var ip6Bytes []byte

	if ipv4 != nil {
		ip4Bytes = ipv4.To4()
		if ip4Bytes != nil {
			flags |= 0x01
		}
	}
	if ipv6 != nil {
		ip6Bytes = ipv6.To16()
		if ip6Bytes != nil {
			flags |= 0x02
		}
	}

	size := 1 + 1 + 1 + len(publicKey)
	if (flags & 0x01) != 0 {
		size += 4
	}
	if (flags & 0x02) != 0 {
		size += 16
	}

	buf := make([]byte, size)
	buf[0] = MsgTypeClientHello
	buf[1] = suiteID
	buf[2] = flags

	offset := 3
	if (flags & 0x01) != 0 {
		copy(buf[offset:offset+4], ip4Bytes)
		offset += 4
	}
	if (flags & 0x02) != 0 {
		copy(buf[offset:offset+16], ip6Bytes)
		offset += 16
	}

	copy(buf[offset:], publicKey)
	return buf
}

// ParseClientHello parses the ClientHello message.
func ParseClientHello(data []byte) (*ClientHello, error) {
	if len(data) < 3 { // Min size: Type + SuiteID + Flags
		return nil, errors.New("ClientHello too short")
	}

	if data[0] != MsgTypeClientHello {
		return nil, errors.New("invalid message type")
	}

	suiteID := data[1]
	flags := data[2]

	offset := 3
	var ipv4 net.IP
	var ipv6 net.IP

	if (flags & 0x01) != 0 {
		if len(data) < offset+4 {
			return nil, errors.New("ClientHello too short for IPv4")
		}
		ipv4 = net.IP(make([]byte, 4))
		copy(ipv4, data[offset:offset+4])
		offset += 4
	}

	if (flags & 0x02) != 0 {
		if len(data) < offset+16 {
			return nil, errors.New("ClientHello too short for IPv6")
		}
		ipv6 = net.IP(make([]byte, 16))
		copy(ipv6, data[offset:offset+16])
		offset += 16
	}

	publicKey := data[offset:]

	return &ClientHello{
		Type:      MsgTypeClientHello,
		SuiteID:   suiteID,
		Flags:     flags,
		IPv4:      ipv4,
		IPv6:      ipv6,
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
