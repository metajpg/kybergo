package main

import (
	"encoding/hex"
	"fmt"
	"log"
	"net"
	"sync"
	"time"

	"github.com/coda/kybergo/pkg/crypto"
	"github.com/coda/kybergo/pkg/protocol"
	"github.com/coda/kybergo/pkg/tunnel"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

var (
	serverListenAddr string
	serverTunName    string
	serverTunCIDR    string
	serverTunCIDR6   string // Added IPv6 CIDR
	serverMTU        int    // Added MTU
	serverPSK        string
)

var serverCmd = &cobra.Command{
	Use:   "server",
	Short: "Run in server mode",
	Run:   runServer,
}

func init() {
	serverCmd.Flags().StringVarP(&serverListenAddr, "listen", "l", "0.0.0.0:9000", "Listen address")
	serverCmd.Flags().StringVarP(&serverTunName, "tun", "t", "tun1", "TUN interface name")
	serverCmd.Flags().StringVarP(&serverTunCIDR, "cidr", "c", "10.0.0.1/24", "TUN interface CIDR (IPv4)")
	serverCmd.Flags().StringVar(&serverTunCIDR6, "cidr6", "", "TUN interface CIDR (IPv6) e.g. fd00::1/64") // Added IPv6 flag
	serverCmd.Flags().IntVar(&serverMTU, "mtu", 1350, "TUN interface MTU")                                 // Added MTU flag
	serverCmd.Flags().StringVar(&serverPSK, "psk", "", "Pre-Shared Key (hex encoded)")

	viper.BindPFlag("server.listen", serverCmd.Flags().Lookup("listen"))
	viper.BindPFlag("server.tun", serverCmd.Flags().Lookup("tun"))
	viper.BindPFlag("server.cidr", serverCmd.Flags().Lookup("cidr"))
	viper.BindPFlag("server.cidr6", serverCmd.Flags().Lookup("cidr6")) // Bind IPv6 flag
	viper.BindPFlag("server.mtu", serverCmd.Flags().Lookup("mtu"))     // Bind MTU flag
	viper.BindPFlag("server.psk", serverCmd.Flags().Lookup("psk"))

	rootCmd.AddCommand(serverCmd)
}

// SessionManager manages active sessions.
type SessionManager struct {
	sessions map[string]*protocol.Session // Key: VirtualIP (string)
	mu       sync.RWMutex
}

func (sm *SessionManager) AddSession(virtualIP net.IP, session *protocol.Session) {
	sm.mu.Lock()
	defer sm.mu.Unlock()

	if oldSession, exists := sm.sessions[virtualIP.String()]; exists {
		log.Printf("Session replaced for %s (Old Remote: %s, New Remote: %s)", virtualIP.String(), oldSession.RemoteAddr.String(), session.RemoteAddr.String())
	} else {
		log.Printf("New session established for %s from %s", virtualIP.String(), session.RemoteAddr.String())
	}
	sm.sessions[virtualIP.String()] = session
}

func (sm *SessionManager) Cleanup(timeout time.Duration) {
	sm.mu.Lock()
	defer sm.mu.Unlock()

	for ip, session := range sm.sessions {
		if !session.IsActive(timeout) {
			log.Printf("Session timed out for %s (Remote: %s)", ip, session.RemoteAddr.String())
			delete(sm.sessions, ip)
		}
	}
}

func (sm *SessionManager) GetSessionByIP(virtualIP net.IP) *protocol.Session {
	sm.mu.RLock()
	defer sm.mu.RUnlock()
	return sm.sessions[virtualIP.String()]
}

func (sm *SessionManager) GetSessionByAddr(addr net.Addr) *protocol.Session {
	sm.mu.RLock()
	defer sm.mu.RUnlock()
	for _, s := range sm.sessions {
		if s.RemoteAddr.String() == addr.String() {
			return s
		}
	}
	return nil
}

func runServer(cmd *cobra.Command, args []string) {
	listenAddr := viper.GetString("server.listen")
	tunName := viper.GetString("server.tun")
	tunCIDR := viper.GetString("server.cidr")
	tunCIDR6 := viper.GetString("server.cidr6") // Get IPv6 CIDR
	mtu := viper.GetInt("server.mtu")           // Get MTU
	pskHex := viper.GetString("server.psk")

	var psk []byte
	if pskHex != "" {
		var err error
		psk, err = hex.DecodeString(pskHex)
		if err != nil {
			log.Fatalf("Invalid PSK hex: %v", err)
		}
		if err != nil {
			log.Fatalf("Invalid PSK hex: %v", err)
		}
		if len(psk) == 0 {
			log.Fatalf("PSK cannot be empty")
		}
	}

	log.Printf("Starting server listening on %s...", listenAddr)

	// 1. Setup TUN Interface
	tun, err := tunnel.NewTUN(tunName, tunCIDR, tunCIDR6, mtu) // Pass MTU
	if err != nil {
		log.Fatalf("Failed to create TUN interface: %v", err)
	}
	defer tun.Close()
	log.Printf("TUN interface %s created with %s (IPv4) and %s (IPv6)", tunName, tunCIDR, tunCIDR6)

	// 2. Listen on UDP
	laddr, err := net.ResolveUDPAddr("udp", listenAddr)
	if err != nil {
		log.Fatalf("Failed to resolve listen address: %v", err)
	}
	conn, err := net.ListenUDP("udp", laddr)
	if err != nil {
		log.Fatalf("Failed to listen on UDP: %v", err)
	}
	defer conn.Close()

	sm := &SessionManager{
		sessions: make(map[string]*protocol.Session),
	}

	// Start Session Cleanup Loop
	go func() {
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		for range ticker.C {
			sm.Cleanup(2 * time.Minute)
		}
	}()

	// 3. Start Traffic Loop
	errChan := make(chan error, 2)

	// Read from UDP -> Handshake or Decrypt -> Write to TUN
	go func() {
		buf := make([]byte, 2048)
		for {
			n, raddr, err := conn.ReadFromUDP(buf)
			if err != nil {
				errChan <- fmt.Errorf("UDP read error: %w", err)
				return
			}

			packet := make([]byte, n)
			copy(packet, buf[:n])

			if len(packet) < 1 {
				continue
			}

			switch packet[0] {
			case protocol.MsgTypeClientHello:
				go handleHandshake(conn, raddr, packet, sm, psk) // Pass psk to handleHandshake
			case protocol.MsgTypeData:
				session := sm.GetSessionByAddr(raddr)
				if session == nil {
					log.Printf("Received data from unknown session: %s", raddr)
					continue
				}
				session.UpdateActivity()
				decrypted, err := session.DecryptPacket(packet)
				if err != nil {
					log.Printf("Decryption error from %s: %v", raddr, err)
					continue
				}
				_, err = tun.WritePacket(decrypted)
				if err != nil {
					log.Printf("TUN write error: %v", err)
				}
			case protocol.MsgTypeKeepalive:
				session := sm.GetSessionByAddr(raddr)
				if session == nil {
					continue
				}
				session.UpdateActivity()
				// Do not decrypt or forward, just keep alive.
				// Note: If we wanted to verify authenticity, we should decrypt it.
				// For now, we trust the IP/Port mapping for liveness check to keep it cheap?
				// Actually, to be secure against spoofing keeping a session alive, we SHOULD decrypt.
				// But Keepalive payload is empty.

				// Let's decrypt to verify it's from the valid client.
				_, err := session.DecryptPacket(packet)
				if err != nil {
					log.Printf("Keepalive decryption error from %s: %v", raddr, err)
				}
			default:
				log.Printf("Unknown packet type %d from %s", packet[0], raddr)
			}
		}
	}()

	// Read from TUN -> Parse Dest IP -> Encrypt -> Write to UDP (Routed Session)
	go func() {
		buf := make([]byte, 2000)
		for {
			n, err := tun.ReadPacket(buf)
			if err != nil {
				errChan <- fmt.Errorf("TUN read error: %w", err)
				return
			}

			packet := buf[:n]

			// Parse Destination Address
			var destIP net.IP

			if len(packet) < 1 {
				continue
			}

			version := packet[0] >> 4

			if version == 4 {
				// IPv4 Header: Version(4 bits) + IHL(4 bits) ... DestIP starts at byte 16
				if len(packet) < 20 {
					continue // Too short for IPv4 header
				}
				destIP = net.IP(packet[16:20])
			} else if version == 6 {
				// IPv6 Header: ... DestIP starts at byte 24 (Source is 8-24, Dest is 24-40)
				if len(packet) < 40 {
					continue // Too short for IPv6 header
				}
				destIP = net.IP(packet[24:40])
			} else {
				// Unknown version
				continue
			}

			session := sm.GetSessionByIP(destIP)
			if session == nil {
				// No session found for this destination IP
				// log.Printf("No route for destination: %s", destIP.String())
				continue
			}

			encrypted, err := session.EncryptPacket(packet)
			if err != nil {
				log.Printf("Encryption error: %v", err)
				continue
			}

			_, err = conn.WriteTo(encrypted, session.RemoteAddr)
			if err != nil {
				log.Printf("UDP write error: %v", err)
			}
		}
	}()

	log.Fatal(<-errChan)
}

func handleHandshake(conn *net.UDPConn, raddr net.Addr, packet []byte, sm *SessionManager, psk []byte) {
	clientHello, err := protocol.ParseClientHello(packet)
	if err != nil {
		log.Printf("Failed to parse ClientHello from %s: %v", raddr, err)
		return
	}

	// Determine Security Level from SuiteID
	var level int
	switch clientHello.SuiteID {
	case protocol.SuiteID768:
		level = crypto.SecurityLevel768
	case protocol.SuiteID1024:
		level = crypto.SecurityLevel1024
	default:
		log.Printf("Unsupported SuiteID %d from %s", clientHello.SuiteID, raddr)
		return
	}

	// Encapsulate
	sharedSecret, ciphertext, err := crypto.Encapsulate(clientHello.PublicKey, level)
	if err != nil {
		log.Printf("Encapsulation failed for %s: %v", raddr, err)
		return
	}

	// Send ServerHello
	serverHello := protocol.MarshalServerHello(ciphertext)
	_, err = conn.WriteTo(serverHello, raddr)
	if err != nil {
		log.Printf("Failed to send ServerHello to %s: %v", raddr, err)
		return
	}

	// Derive Keys
	clientKey, serverKey, err := crypto.DeriveKeys(sharedSecret, psk)
	if err != nil {
		log.Printf("Key derivation failed for %s: %v", raddr, err)
		return
	}

	// Create Session
	session, err := protocol.NewSession(raddr, clientKey, serverKey, false)
	if err != nil {
		log.Printf("Failed to create session for %s: %v", raddr, err)
		return
	}

	// Store session mapped to the VirtualIPs (v4 and/or v6)
	if clientHello.IPv4 != nil {
		sm.AddSession(clientHello.IPv4, session)
	}
	if clientHello.IPv6 != nil {
		sm.AddSession(clientHello.IPv6, session)
	}
}
