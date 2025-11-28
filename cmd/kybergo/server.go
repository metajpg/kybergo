package main

import (
	"fmt"
	"log"
	"net"
	"sync"

	"github.com/coda/kybergo/pkg/crypto"
	"github.com/coda/kybergo/pkg/protocol"
	"github.com/coda/kybergo/pkg/tunnel"
	"github.com/spf13/cobra"
)

var (
	serverListenAddr string
	serverTunName    string
	serverTunCIDR    string
)

var serverCmd = &cobra.Command{
	Use:   "server",
	Short: "Run in server mode",
	Run:   runServer,
}

func init() {
	serverCmd.Flags().StringVarP(&serverListenAddr, "listen", "l", "0.0.0.0:9000", "Listen address")
	serverCmd.Flags().StringVarP(&serverTunName, "tun", "t", "tun1", "TUN interface name")
	serverCmd.Flags().StringVarP(&serverTunCIDR, "cidr", "c", "10.0.0.1/24", "TUN interface CIDR")
	rootCmd.AddCommand(serverCmd)
}

// SessionManager manages active sessions.
type SessionManager struct {
	sessions map[string]*protocol.Session // Key: RemoteAddr.String()
	mu       sync.RWMutex
	// Simple routing map: VirtualIP -> RemoteAddr
	// For this PoC, we assume 1 client or we broadcast to the last seen client?
	// Let's implement a single client for simplicity first, or map based on IP.
	// Since we don't parse IP headers yet, we can't route easily from TUN -> UDP.
	// We will just store the *last* connected session and route everything there for now.
	activeSession *protocol.Session
}

func (sm *SessionManager) AddSession(addr net.Addr, session *protocol.Session) {
	sm.mu.Lock()
	defer sm.mu.Unlock()
	sm.sessions[addr.String()] = session
	sm.activeSession = session // Set as active for routing
	log.Printf("New session established with %s", addr.String())
}

func (sm *SessionManager) GetSession(addr net.Addr) *protocol.Session {
	sm.mu.RLock()
	defer sm.mu.RUnlock()
	return sm.sessions[addr.String()]
}

func (sm *SessionManager) GetActiveSession() *protocol.Session {
	sm.mu.RLock()
	defer sm.mu.RUnlock()
	return sm.activeSession
}

func runServer(cmd *cobra.Command, args []string) {
	log.Printf("Starting server listening on %s...", serverListenAddr)

	// 1. Setup TUN Interface
	tun, err := tunnel.NewTUN(serverTunName, serverTunCIDR)
	if err != nil {
		log.Fatalf("Failed to create TUN interface: %v", err)
	}
	defer tun.Close()
	log.Printf("TUN interface %s created with %s", serverTunName, serverTunCIDR)

	// 2. Listen on UDP
	laddr, err := net.ResolveUDPAddr("udp", serverListenAddr)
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
				go handleHandshake(conn, raddr, packet, sm)
			case protocol.MsgTypeData:
				session := sm.GetSession(raddr)
				if session == nil {
					log.Printf("Received data from unknown session: %s", raddr)
					continue
				}
				decrypted, err := session.DecryptPacket(packet)
				if err != nil {
					log.Printf("Decryption error from %s: %v", raddr, err)
					continue
				}
				_, err = tun.WritePacket(decrypted)
				if err != nil {
					log.Printf("TUN write error: %v", err)
				}
			default:
				log.Printf("Unknown packet type %d from %s", packet[0], raddr)
			}
		}
	}()

	// Read from TUN -> Encrypt -> Write to UDP (Active Session)
	go func() {
		buf := make([]byte, 2000)
		for {
			n, err := tun.ReadPacket(buf)
			if err != nil {
				errChan <- fmt.Errorf("TUN read error: %w", err)
				return
			}

			packet := buf[:n]
			session := sm.GetActiveSession()
			if session == nil {
				// Drop packet if no client connected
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

func handleHandshake(conn *net.UDPConn, raddr net.Addr, packet []byte, sm *SessionManager) {
	clientHello, err := protocol.ParseClientHello(packet)
	if err != nil {
		log.Printf("Failed to parse ClientHello from %s: %v", raddr, err)
		return
	}

	// Encapsulate
	sharedSecret, ciphertext, err := crypto.Encapsulate(clientHello.PublicKey)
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
	clientKey, serverKey, err := crypto.DeriveKeys(sharedSecret, []byte("kybergo-v1"))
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

	sm.AddSession(raddr, session)
}
