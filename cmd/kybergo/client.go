package main

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/coda/kybergo/pkg/crypto"
	"github.com/coda/kybergo/pkg/pki"
	"github.com/coda/kybergo/pkg/protocol"
	"github.com/coda/kybergo/pkg/tunnel"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

var (
	clientServerAddr  string
	clientTunName     string
	clientTunCIDR     string
	clientTunCIDR6    string // Added IPv6 CIDR
	clientMTU         int    // Added MTU
	redirectGateway   bool
	securityLevel     int
	clientPSK         string
	keepaliveInterval time.Duration
)

var clientCmd = &cobra.Command{
	Use:   "client",
	Short: "Run in client mode",
	Run:   runClient,
}

func init() {
	clientCmd.Flags().StringVarP(&clientServerAddr, "server", "s", "127.0.0.1:9000", "Server address")
	clientCmd.Flags().StringVarP(&clientTunName, "tun", "t", "tun0", "TUN interface name")
	clientCmd.Flags().StringVarP(&clientTunCIDR, "cidr", "c", "10.0.0.2/24", "TUN interface CIDR (IPv4)")
	clientCmd.Flags().StringVar(&clientTunCIDR6, "cidr6", "", "TUN interface CIDR (IPv6) e.g. fd00::2/64") // Added IPv6 flag
	clientCmd.Flags().IntVar(&clientMTU, "mtu", 1350, "TUN interface MTU")                                 // Added MTU flag
	clientCmd.Flags().BoolVar(&redirectGateway, "redirect-gateway", false, "Redirect all traffic through the tunnel")
	clientCmd.Flags().IntVar(&securityLevel, "security-level", 768, "ML-KEM Security Level (768 or 1024)")
	clientCmd.Flags().StringVar(&clientPSK, "psk", "", "Pre-Shared Key (hex encoded)")
	clientCmd.Flags().DurationVar(&keepaliveInterval, "keepalive", 25*time.Second, "Keepalive interval")

	viper.BindPFlag("client.server", clientCmd.Flags().Lookup("server"))
	viper.BindPFlag("client.tun", clientCmd.Flags().Lookup("tun"))
	viper.BindPFlag("client.cidr", clientCmd.Flags().Lookup("cidr"))
	viper.BindPFlag("client.cidr6", clientCmd.Flags().Lookup("cidr6")) // Bind IPv6 flag
	viper.BindPFlag("client.mtu", clientCmd.Flags().Lookup("mtu"))     // Bind MTU flag
	viper.BindPFlag("client.redirect_gateway", clientCmd.Flags().Lookup("redirect-gateway"))
	viper.BindPFlag("client.security_level", clientCmd.Flags().Lookup("security-level"))
	viper.BindPFlag("client.psk", clientCmd.Flags().Lookup("psk"))
	viper.BindPFlag("client.keepalive", clientCmd.Flags().Lookup("keepalive"))

	rootCmd.AddCommand(clientCmd)
}

func runClient(cmd *cobra.Command, args []string) {
	serverAddr := viper.GetString("client.server")
	tunName := viper.GetString("client.tun")
	tunCIDR := viper.GetString("client.cidr")
	tunCIDR6 := viper.GetString("client.cidr6") // Get IPv6 CIDR
	mtu := viper.GetInt("client.mtu")           // Get MTU
	redirect := viper.GetBool("client.redirect_gateway")
	secLevel := viper.GetInt("client.security_level")
	pskHex := viper.GetString("client.psk")
	pskFile := viper.GetString("client.psk_file") // Get PSK file path
	keepalive := viper.GetDuration("client.keepalive")

	// Load PSK
	var psk []byte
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

	authMode := viper.GetString("client.auth_mode")
	if len(psk) == 0 && authMode != "pki" && (pskFile != "" || pskHex != "") {
		// Wait, if psk is empty and not "pki", we MUST fail?
		// Existing logic: if len(psk) == 0 && (config provided).
		// If config NOT provided, psk is empty.
		// If not PKI, we need PSK.
		log.Fatalf("PSK cannot be empty unless using PKI mode")
	}
	// Better logic:
	if len(psk) == 0 && authMode != "pki" {
		log.Fatalf("PSK cannot be empty unless using PKI mode")
	}

	log.Printf("Starting client connecting to %s...", serverAddr)

	// 1. Resolve Server Address
	raddr, err := net.ResolveUDPAddr("udp", serverAddr)
	if err != nil {
		log.Fatalf("Failed to resolve server address: %v", err)
	}

	// 2. Connect to Server (UDP)
	conn, err := net.DialUDP("udp", nil, raddr)
	if err != nil {
		log.Fatalf("Failed to dial UDP: %v", err)
	}

	// Increase buffer size to 4MB to prevent "no buffer space available" errors
	const bufferSize = 4 * 1024 * 1024
	if err := conn.SetReadBuffer(bufferSize); err != nil {
		log.Printf("Warning: Failed to set UDP read buffer: %v", err)
	}
	if err := conn.SetWriteBuffer(bufferSize); err != nil {
		log.Printf("Warning: Failed to set UDP write buffer: %v", err)
	}

	defer conn.Close()

	// 3. Setup TUN Interface
	tun, err := tunnel.NewTUN(tunName, tunCIDR, tunCIDR6, mtu) // Pass MTU
	if err != nil {
		log.Fatalf("Failed to create TUN interface: %v", err)
	}
	defer tun.Close()
	log.Printf("TUN interface %s created with %s (IPv4) and %s (IPv6)", tunName, tunCIDR, tunCIDR6)

	// 4. Perform Handshake
	// authMode already declared
	certFile := viper.GetString("client.cert")
	keyFile := viper.GetString("client.key")
	caFile := viper.GetString("client.ca")

	session, err := handshakeClient(conn, tunCIDR, tunCIDR6, secLevel, psk, authMode, certFile, keyFile, caFile)
	if err != nil {
		log.Fatalf("Handshake failed: %v", err)
	}
	log.Println("Handshake successful! Session established.")

	// 5. Setup Routing (if requested)
	if redirect {
		rm := NewRouteManager(raddr.IP, tunName)
		if err := rm.Setup(); err != nil {
			log.Fatalf("Failed to setup routing: %v", err)
		}

		// Setup IPv6 Routing if enabled
		if tunCIDR6 != "" {
			if err := rm.SetupIPv6(); err != nil {
				log.Printf("Warning: Failed to setup IPv6 routing: %v", err)
			} else {
				log.Println("IPv6 default gateway redirected through tunnel.")
			}
		}

		defer rm.Cleanup()
		log.Println("Default gateway redirected through tunnel.")

		// Handle interrupt signal to ensure cleanup
		c := make(chan os.Signal, 1)
		signal.Notify(c, os.Interrupt, syscall.SIGTERM)
		go func() {
			<-c
			log.Println("\nReceived interrupt, cleaning up...")
			rm.Cleanup()
			os.Exit(0)
		}()
	}

	// 6. Start Traffic Loop
	errChan := make(chan error, 2)

	// Read from TUN -> Encrypt -> Write to UDP
	go func() {
		buf := make([]byte, 2000)
		for {
			n, err := tun.ReadPacket(buf)
			if err != nil {
				errChan <- fmt.Errorf("TUN read error: %w", err)
				return
			}

			// Encrypt
			ciphertext, err := session.EncryptPacket(buf[:n])
			if err != nil {
				log.Printf("Encryption failed: %v", err)
				continue
			}

			// Send UDP
			_, err = conn.Write(ciphertext)
			if err != nil {
				errChan <- fmt.Errorf("UDP write error: %w", err)
				return
			}
		}
	}()

	// Start Keepalive Sender
	go func() {
		ticker := time.NewTicker(keepalive)
		defer ticker.Stop()

		for range ticker.C {
			// Create Keepalive Packet
			packet, err := session.EncryptKeepalive()
			if err != nil {
				log.Printf("Failed to encrypt keepalive: %v", err)
				continue
			}

			_, err = conn.Write(packet)
			if err != nil {
				log.Printf("Failed to send keepalive: %v", err)
			}
		}
	}()

	// Read from UDP -> Decrypt -> Write to TUN
	go func() {
		buf := make([]byte, 2000)
		for {
			n, _, err := conn.ReadFromUDP(buf)
			if err != nil {
				errChan <- fmt.Errorf("UDP read error: %w", err)
				return
			}

			// Decrypt
			plaintext, err := session.DecryptPacket(buf[:n])
			if err != nil {
				log.Printf("Decryption failed: %v", err)
				continue
			}

			// Write TUN
			_, err = tun.WritePacket(plaintext)
			if err != nil {
				errChan <- fmt.Errorf("TUN write error: %w", err)
				return
			}
		}
	}()

	log.Printf("Tunnel established. Press Ctrl+C to exit.")
	log.Fatal(<-errChan)
}

func handshakeClient(conn *net.UDPConn, tunCIDR string, tunCIDR6 string, secLevel int, psk []byte, authMode, certFile, keyFile, caFile string) (*protocol.Session, error) {
	isPKI := authMode == "pki"
	// var clientCert *pki.Certificate // Unused
	var clientKey []byte
	var caKey []byte

	var certBytes []byte // Store raw cert bytes for sending

	if isPKI {
		// Load Credentials
		if certFile == "" || keyFile == "" || caFile == "" {
			return nil, fmt.Errorf("PKI mode requires --cert, --key, and --ca")
		}

		// Expand paths
		var err error
		certFile, err = expandPath(certFile)
		if err != nil {
			return nil, fmt.Errorf("failed to expand cert path: %w", err)
		}
		keyFile, err = expandPath(keyFile)
		if err != nil {
			return nil, fmt.Errorf("failed to expand key path: %w", err)
		}
		caFile, err = expandPath(caFile)
		if err != nil {
			return nil, fmt.Errorf("failed to expand ca path: %w", err)
		}

		// Load Client Cert
		certBytes, err = os.ReadFile(certFile)
		if err != nil {
			return nil, fmt.Errorf("failed to read cert: %w", err)
		}
		// Validate cert format
		_, err = pki.UnmarshalPEM(certBytes)
		if err != nil {
			return nil, fmt.Errorf("failed to parse cert: %w", err)
		}

		// Load Client Key
		keyBytes, err := os.ReadFile(keyFile)
		if err != nil {
			return nil, fmt.Errorf("failed to read key: %w", err)
		}
		clientKey, err = base64.StdEncoding.DecodeString(string(keyBytes)) // Assuming base64 file
		if err != nil {
			return nil, fmt.Errorf("failed to decode key: %w", err)
		}

		// Load CA PubKey
		caBytes, err := os.ReadFile(caFile)
		if err != nil {
			return nil, fmt.Errorf("failed to read CA file: %w", err)
		}
		caKey, err = base64.StdEncoding.DecodeString(string(caBytes))
		if err != nil {
			return nil, fmt.Errorf("failed to decode CA key: %w", err)
		}
	}

	// Parse Virtual IP from CIDR (IPv4)
	ip, _, err := net.ParseCIDR(tunCIDR)
	if err != nil {
		return nil, fmt.Errorf("invalid IPv4 CIDR: %w", err)
	}
	ipv4 := ip.To4()
	if ipv4 == nil {
		return nil, errors.New("IPv6 not supported in IPv4 CIDR field")
	}

	// Parse IPv6 CIDR if provided
	var ipv6 net.IP
	if tunCIDR6 != "" {
		ip6, _, err := net.ParseCIDR(tunCIDR6)
		if err != nil {
			return nil, fmt.Errorf("invalid IPv6 CIDR: %w", err)
		}
		ipv6 = ip6
	}

	// Determine SuiteID
	var suiteID byte
	switch secLevel {
	case 768:
		suiteID = protocol.SuiteID768
	case 1024:
		suiteID = protocol.SuiteID1024
	default:
		return nil, fmt.Errorf("unsupported security level: %d", secLevel)
	}

	// 1. Generate Key Pair
	log.Println("Generating ephemeral key pair...")
	kp, err := crypto.GenerateHybridKeyPair(secLevel)
	if err != nil {
		return nil, fmt.Errorf("failed to generate keys: %w", err)
	}

	// 2. Create ClientHello
	clientHelloBytes := protocol.MarshalClientHello(ipv4, ipv6, kp.PublicKeyBytes(), suiteID, isPKI)

	// 3. Send ClientHello
	log.Println("Sending ClientHello...")
	if _, err := conn.Write(clientHelloBytes); err != nil {
		return nil, fmt.Errorf("failed to send ClientHello: %w", err)
	}

	// 4. Read ServerHello
	log.Println("Waiting for ServerHello...")
	buf := make([]byte, 65535) // Max UDP size for PQ KEMs + Certs
	n, _, err := conn.ReadFromUDP(buf)
	if err != nil {
		return nil, fmt.Errorf("failed to read ServerHello: %w", err)
	}

	// Parse ServerHello
	scheme := kp.Scheme
	expectedCTSize := 32 + scheme.CiphertextSize()
	serverHello, err := protocol.ParseServerHello(buf[:n], expectedCTSize)
	if err != nil {
		return nil, fmt.Errorf("failed to parse ServerHello: %w", err)
	}
	log.Println("Received ServerHello. Decapsulating...")

	// 5. Decapsulate
	sharedSecret, err := crypto.Decapsulate(kp, serverHello.Ciphertext)
	if err != nil {
		return nil, fmt.Errorf("decapsulation failed: %w", err)
	}

	// 6. Derive Session Keys
	clientKeyBytes, serverKeyBytes, err := crypto.DeriveKeys(sharedSecret, psk)
	if err != nil {
		return nil, fmt.Errorf("key derivation failed: %w", err)
	}

	session, err := protocol.NewSession(conn.RemoteAddr(), clientKeyBytes, serverKeyBytes, true)
	if err != nil {
		return nil, err
	}

	// 7. PKI Verification (if enabled)
	if isPKI {
		// Decrypt AuthPayload using *ReadAEAD* (Server Encrypted it with ServerWriteKey)
		// Wait, Session keys are derived. ServerHello AuthPayload is encrypted?
		// RFC style: AuthPayload is encrypted with handshake keys or session keys.
		// Since we just derived keys, we can use them.
		// But Server sent keys/ciphertext AND payload in one go.
		// If Server encrypted payload with session keys, it implies implicit key confirmation.
		// Yes, we can try to decrypt.

		if len(serverHello.AuthPayload) == 0 {
			return nil, errors.New("PKI mode requested but no auth payload from server")
		}

		// Decrypt Server Certificate
		// Note: We need a temporary session or use the session we just created?
		// The sessions ReadAEAD is initialized with serverKeyBytes.
		plaintext, err := session.ReadAEAD.Decrypt(serverHello.AuthPayload, nil)
		if err != nil {
			return nil, fmt.Errorf("failed to decrypt server auth payload: %w", err)
		}

		// Parse Server Cert
		log.Println("Verifying Server Certificate...")
		// Parse Server Cert
		log.Println("Verifying Server Certificate...")

		// Split Cert (PEM) and Signature
		pemEnd := bytes.Index(plaintext, []byte("-----END KYBERGO CERTIFICATE-----"))
		if pemEnd == -1 {
			return nil, errors.New("invalid server auth payload: no PEM footer found")
		}
		pemEnd += len("-----END KYBERGO CERTIFICATE-----")

		if len(plaintext) <= pemEnd {
			return nil, errors.New("invalid server auth payload: missing signature")
		}

		certPEM := plaintext[:pemEnd]
		signature := plaintext[pemEnd:]
		_ = signature // TODO: Verify signature over ClientHello transcript

		serverCert, err := pki.UnmarshalPEM(certPEM)
		if err != nil {
			return nil, fmt.Errorf("failed to parse server certificate: %w", err)
		}

		// Verify Server Cert
		if err := serverCert.Verify(caKey); err != nil {
			return nil, fmt.Errorf("server certificate verification failed: %w", err)
		}
		log.Printf("Verified Server Certificate: %s", serverCert.Subject)

		// 8. Send ClientAuth
		// Sign our cert (it's already signed by CA, but we need to prove possession of private key?)
		// Usually ClientAuth contains the Cert + a Signature over the handshake hash.
		// For simplicity/MVP: Just send the Cert encrypted.
		// BUT, replay attack?
		// We should sign the handshake transcript (ClientHello + ServerHello).
		// Let's sign (ClientHello || ServerHello).
		// Current `Certificate` struct has a `Signature` field which is CA's sig.
		// We need to send (Certificate + Signature_of_Handshake).
		// Let's pack them.

		transcript := append(clientHelloBytes, buf[:n]...) // Approximation
		sig, err := crypto.Sign(clientKey, transcript)
		if err != nil {
			return nil, fmt.Errorf("failed to sign transcript: %w", err)
		}

		authData := append(certBytes, sig...) // Append Raw Cert PEM + Raw Sig
		// Only the peer knows length of Cert? PEM is self-delimiting.
		// Simpler: Send JSON of {CertPEM, Signature}.

		// Encrypt
		encryptedAuth, err := session.WriteAEAD.Encrypt(authData, nil)
		if err != nil {
			return nil, fmt.Errorf("failed to encrypt client auth: %w", err)
		}

		clientAuthMsg := protocol.MarshalClientAuth(encryptedAuth)
		log.Println("Sending ClientAuth...")
		if _, err := conn.Write(clientAuthMsg); err != nil {
			return nil, fmt.Errorf("failed to send ClientAuth: %w", err)
		}
	}

	return session, nil
}
