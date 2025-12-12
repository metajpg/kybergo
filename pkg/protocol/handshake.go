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
	MsgTypeClientAuth  = 0x05 // New PKI Auth message

	SuiteID768  = 0x01
	SuiteID1024 = 0x02

	FlagAuthPKI = 0x04 // Bit 2: Request PKI Auth
)

// PacketHeader is the common header for all packets.
type PacketHeader struct {
	Type byte
}

// ClientHello represents the initial handshake message from the client.
type ClientHello struct {
	Type      byte
	SuiteID   byte
	Flags     byte   // Bit 0: HasIPv4, Bit 1: HasIPv6, Bit 2: PKI
	IPv4      net.IP // 4 bytes (optional)
	IPv6      net.IP // 16 bytes (optional)
	PublicKey []byte // X25519 (32) + ML-KEM (Variable)
}

// ServerHello represents the response handshake message from the server.
type ServerHello struct {
	Ciphertext  []byte // Ephemeral X25519 (32) + ML-KEM Ciphertext (1088/1568)
	AuthPayload []byte // Optional Encrypted Authenticated Payload (Certificate + Signature)
}

// ClientAuth represents the authentication message from the client.
type ClientAuth struct {
	AuthPayload []byte // Encrypted Authenticated Payload (Certificate + Signature)
}

// MarshalClientHello serializes the ClientHello message.
// Format: Type (1) | SuiteID (1) | Flags (1) | [IPv4 (4)] | [IPv6 (16)] | PublicKey (...)
func MarshalClientHello(ipv4 net.IP, ipv6 net.IP, publicKey []byte, suiteID byte, pki bool) []byte {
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
	if pki {
		flags |= FlagAuthPKI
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
// Format: Type (1) || Ciphertext || [AuthPayload]
func MarshalServerHello(ciphertext []byte, authPayload []byte) []byte {
	size := 1 + len(ciphertext) + len(authPayload)
	buf := make([]byte, size)
	buf[0] = MsgTypeServerHello
	copy(buf[1:], ciphertext)
	if len(authPayload) > 0 {
		copy(buf[1+len(ciphertext):], authPayload)
	}
	return buf
}

// ParseServerHello parses a ServerHello message.
// We assume fixed size ciphertext based on suite for simpler parsing, OR we can infer it.
// Actually, ML-KEM ciphertext + Ephemeral X25519 pubkey is fixed size per suite.
// But ServerHello doesn't carry SuiteID. The client knows what it proposed.
// So the parser needs to know the ciphertext size relative to the suite.
// For now, we will assume standard encapsulation length for parsing unless passed in.
// However, since we appended AuthPayload, we need to know where Ciphertext ends.
// Let's modify ParseServerHello to accept expectedCiphertextSize.
func ParseServerHello(data []byte, expectedCiphertextSize int) (*ServerHello, error) {
	if len(data) < 1+expectedCiphertextSize {
		return nil, errors.New("packet too short")
	}
	if data[0] != MsgTypeServerHello {
		return nil, errors.New("invalid message type")
	}

	ciphertext := data[1 : 1+expectedCiphertextSize]
	var authPayload []byte
	if len(data) > 1+expectedCiphertextSize {
		authPayload = data[1+expectedCiphertextSize:]
	}

	return &ServerHello{
		Ciphertext:  ciphertext,
		AuthPayload: authPayload,
	}, nil
}

// MarshalClientAuth serializes a ClientAuth message.
// Format: Type (1) || AuthPayload
func MarshalClientAuth(authPayload []byte) []byte {
	buf := make([]byte, 1+len(authPayload))
	buf[0] = MsgTypeClientAuth
	copy(buf[1:], authPayload)
	return buf
}

// ParseClientAuth parses a ClientAuth message.
func ParseClientAuth(data []byte) (*ClientAuth, error) {
	if len(data) < 1 {
		return nil, errors.New("packet too short")
	}
	if data[0] != MsgTypeClientAuth {
		return nil, errors.New("invalid message type")
	}
	return &ClientAuth{AuthPayload: data[1:]}, nil
}
