package main

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"log"
	"net"
	"os"
	"sync"
	"time"

	"github.com/coda/kybergo/pkg/crypto"
	"github.com/coda/kybergo/pkg/pki"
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

	// Load PSK
	var psk []byte
	pskFile := viper.GetString("server.psk_file")
	if pskFile != "" {
		var err error
		pskFile, err = expandPath(pskFile)
		if err != nil {
			log.Fatalf("Failed to expand PSK path: %v", err)
		}
		psk, err = os.ReadFile(pskFile)
		if err != nil {
			log.Fatalf("Failed to read PSK from file: %v", err)
		}
	} else if pskHex != "" {
		var err error
		psk, err = hex.DecodeString(pskHex)
		if err != nil {
			log.Fatalf("Invalid PSK hex: %v", err)
		}
	}

	// Enforce PSK only if NOT using PKI
	authMode := viper.GetString("server.auth_mode")
	if len(psk) == 0 && authMode != "pki" {
		log.Fatalf("PSK cannot be empty unless using PKI mode. Provide --psk or --psk-file.")
	}

	log.Printf("Starting server listening on %s...", listenAddr)

	// 1. Setup TUN Interface
	tun, err := tunnel.NewTUN(tunName, tunCIDR, tunCIDR6, mtu)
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

	// PKI Credentials
	// authMode, certFile, keyFile, caFile already declared or needed?
	// authMode is already declared above.
	certFile := viper.GetString("server.cert")
	keyFile := viper.GetString("server.key")
	caFile := viper.GetString("server.ca")

	var serverCert *pki.Certificate
	var serverKey []byte
	var caKey []byte
	// var err error // Removed to avoid redeclaration

	if authMode == "pki" {
		if certFile == "" || keyFile == "" || caFile == "" {
			log.Fatal("PKI mode requires --cert, --key, and --ca")
		}
		// Load Credentials
		// Expand paths
		var err error
		certFile, err = expandPath(certFile)
		if err != nil {
			log.Fatalf("Failed to expand cert path: %v", err)
		}
		keyFile, err = expandPath(keyFile)
		if err != nil {
			log.Fatalf("Failed to expand key path: %v", err)
		}
		caFile, err = expandPath(caFile)
		if err != nil {
			log.Fatalf("Failed to expand ca path: %v", err)
		}

		// Cert
		certBytes, err := os.ReadFile(certFile)
		if err != nil {
			log.Fatalf("Failed to read cert: %v", err)
		}
		serverCert, err = pki.UnmarshalPEM(certBytes)
		if err != nil {
			log.Fatalf("Failed to parse cert: %v", err)
		}
		// Key
		keyBytes, err := os.ReadFile(keyFile)
		if err != nil {
			log.Fatalf("Failed to read key: %v", err)
		}
		serverKey, err = base64.StdEncoding.DecodeString(string(keyBytes))
		if err != nil {
			log.Fatalf("Failed to decode key: %v", err)
		}
		// CA
		caBytes, err := os.ReadFile(caFile)
		if err != nil {
			log.Fatalf("Failed to read CA: %v", err)
		}
		caKey, err = base64.StdEncoding.DecodeString(string(caBytes))
		if err != nil {
			log.Fatalf("Failed to decode CA: %v", err)
		}
		log.Println("PKI credentials loaded successfully.")
	}

	// 3. Start Traffic Loop
	errChan := make(chan error, 2)

	// Read from TUN -> Parse Dest IP -> Encrypt -> Write to UDP (Routed Session)
	go func() {
		buf := make([]byte, 2000)
		for {
			n, err := tun.ReadPacket(buf)
			if err != nil {
				errChan <- fmt.Errorf("TUN read error: %w", err)
				return
			}

			packet := buf[:n] // This is line ~218 now?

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

	// 4. Start Server Loop (UDP Read)
	go func() {
		log.Printf("Listening on %s", tunName)
		buf := make([]byte, 65535) // Max UDP size
		for {
			n, raddr, err := conn.ReadFromUDP(buf)
			if err != nil {
				log.Printf("UDP read error: %v", err)
				errChan <- fmt.Errorf("UDP read error: %w", err)
				return
			}

			packet := make([]byte, n)
			copy(packet, buf[:n])

			go func() {
				if len(packet) < 1 {
					return
				}

				switch packet[0] {
				case protocol.MsgTypeClientHello:
					log.Printf("Received ClientHello from %s", raddr)
					go handleHandshake(conn, raddr, packet, sm, psk, authMode, serverCert, serverKey)

				case protocol.MsgTypeClientAuth:
					// Handle PKI Client Auth
					if authMode != "pki" {
						log.Printf("Received ClientAuth but server not in PKI mode from %s", raddr)
						return
					}
					session := sm.GetSessionByAddr(raddr)
					if session == nil {
						log.Printf("Received ClientAuth for unknown session from %s", raddr)
						return
					}

					// Parse ClientAuth
					clientAuth, err := protocol.ParseClientAuth(packet)
					if err != nil {
						log.Printf("Failed to parse ClientAuth from %s: %v", raddr, err)
						return
					}

					// Decrypt Payload (Cert + Sig)
					plaintext, err := session.ReadAEAD.Decrypt(clientAuth.AuthPayload, nil)
					if err != nil {
						log.Printf("Failed to decrypt ClientAuth payload from %s: %v", raddr, err)
						return
					}

					// Payload structure: {CertPEM}{Signature}
					pemEnd := bytes.Index(plaintext, []byte("-----END KYBERGO CERTIFICATE-----"))
					if pemEnd == -1 {
						log.Printf("Invalid ClientAuth payload (no PEM footer) from %s", raddr)
						return
					}
					pemEnd += len("-----END KYBERGO CERTIFICATE-----")

					certPEM := plaintext[:pemEnd]
					if len(plaintext) <= pemEnd {
						log.Printf("Invalid ClientAuth payload (no signature) from %s", raddr)
						return
					}
					signature := plaintext[pemEnd:]
					_ = signature // TODO: Verify signature over transcript

					// Parse Cert
					clientCert, err := pki.UnmarshalPEM(certPEM)
					if err != nil {
						log.Printf("Failed to parse client cert from %s: %v", raddr, err)
						return
					}

					// Verify Cert against CA
					if err := clientCert.Verify(caKey); err != nil {
						log.Printf("Client certificate verification failed from %s: %v", raddr, err)
						return
					}

					log.Printf("Client Authenticated: %s (IP: %s)", clientCert.Subject, clientCert.IP)

				case protocol.MsgTypeData:
					session := sm.GetSessionByAddr(raddr)
					if session == nil {
						log.Printf("Received data from unknown session: %s", raddr)
						return
					}
					session.UpdateActivity()
					decrypted, err := session.DecryptPacket(packet)
					if err != nil {
						log.Printf("Decryption error from %s: %v", raddr, err)
						return
					}
					_, err = tun.WritePacket(decrypted)
					if err != nil {
						log.Printf("TUN write error: %v", err)
					}
				case protocol.MsgTypeKeepalive:
					session := sm.GetSessionByAddr(raddr)
					if session == nil {
						return
					}
					session.UpdateActivity()
					_, err := session.DecryptPacket(packet)
					if err != nil {
						log.Printf("Keepalive decryption error from %s: %v", raddr, err)
					}
				default:
					log.Printf("Unknown packet type %d from %s", packet[0], raddr)
				}
			}()
		}
	}()

	log.Fatal(<-errChan)
}

func handleHandshake(conn *net.UDPConn, raddr net.Addr, packet []byte, sm *SessionManager, psk []byte, authMode string, serverCert *pki.Certificate, serverKey []byte) {
	clientHello, err := protocol.ParseClientHello(packet)
	if err != nil {
		log.Printf("Failed to parse ClientHello from %s: %v", raddr, err)
		return
	}

	isPKI := (clientHello.Flags & protocol.FlagAuthPKI) != 0
	serverAuthModePKI := authMode == "pki"

	if isPKI != serverAuthModePKI {
		log.Printf("Auth mode mismatch from %s: Client PKI=%v, Server PKI=%v", raddr, isPKI, serverAuthModePKI)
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

	// Derive Keys (needed early for encrypting ServerHello payload if using session keys?
	log.Printf("Deriving session keys for %s...", raddr)
	clientKeyBytes, serverKeyBytes, err := crypto.DeriveKeys(sharedSecret, psk)
	if err != nil {
		log.Printf("Key derivation failed for %s: %v", raddr, err)
		return
	}

	// Create Session (Server side)
	session, err := protocol.NewSession(raddr, clientKeyBytes, serverKeyBytes, false)
	if err != nil {
		log.Printf("Failed to create session for %s: %v", raddr, err)
		return
	}

	var authPayload []byte
	if isPKI {
		// Server Auth Payload: Encrypted(ServerCert + Signature of something?)
		// Ideally sign the ClientHello to bind context.
		// Let's sign ClientHello.
		sig, err := crypto.Sign(serverKey, packet) // packet is ClientHello
		if err != nil {
			log.Printf("Failed to sign ClientHello: %v", err)
			return
		}

		certPEM, err := serverCert.MarshalPEM()
		if err != nil {
			log.Printf("Failed to marshal cert: %v", err)
			return
		}

		authData := append(certPEM, sig...)

		// Encrypt with ServerWriteKey (which is session.WriteAEAD)
		authPayload, err = session.WriteAEAD.Encrypt(authData, nil)
		if err != nil {
			log.Printf("Failed to encrypt auth payload: %v", err)
			return
		}
	}

	// Send ServerHello
	serverHello := protocol.MarshalServerHello(ciphertext, authPayload)
	log.Printf("Sending ServerHello to %s (Payload Size: %d bytes)...", raddr, len(serverHello))
	_, err = conn.WriteTo(serverHello, raddr)
	if err != nil {
		log.Printf("Failed to send ServerHello to %s: %v", raddr, err)
		return
	}

	if isPKI {
		// PKI logic handled in main loop (ClientAuth)
		// We could set a flag here if we had session state management.

		// Since this is MVP, I will add session to SM.
		// AND I need to update `MsgTypeClientAuth` handler in main loop.

		// Wait, `handleHandshake` is creating the session.
		// Main loop needs to know about it.
		// If I return here, session is lost unless I add it to SM.
		// I will add it to SM. But `ClientAuth` handler needs `caKey` to verify.
		// `sm` doesn't store CA key.

		// I'll attach CA key to the session? No, that's ugly.
		// Main loop `runServer` has access to `caKey` (if I parse it there).
		// So `handleHandshake` doesn't need to block.

		// Refactoring `runServer`:
		// Move `authMode`, `cert`, `key` parsing to `runServer` top level.
		// Pass them to `handleHandshake` or `ClientAuth` handler.
	} else {
		// PSK mode - Session is ready.
	}

	// Store session
	// If PKI, session is "half-open" until ClientAuth.
	// But `sm` tracks by VIP. We don't know VIP until ClientAuth usually?
	// ClientHello allows sending VIP (IPv4/IPv6 options).
	// So we know VIP.

	if clientHello.IPv4 != nil {
		sm.AddSession(clientHello.IPv4, session)
	}
	if clientHello.IPv6 != nil {
		sm.AddSession(clientHello.IPv6, session)
	}
}
