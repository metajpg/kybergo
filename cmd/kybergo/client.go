package main

import (
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"net"

	"github.com/coda/kybergo/pkg/crypto"
	"github.com/coda/kybergo/pkg/protocol"
	"github.com/coda/kybergo/pkg/tunnel"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

var (
	clientServerAddr string
	clientTunName    string
	clientTunCIDR    string
	redirectGateway  bool
	securityLevel    int
	clientPSK        string // Added clientPSK
)

var clientCmd = &cobra.Command{
	Use:   "client",
	Short: "Run in client mode",
	Run:   runClient,
}

func init() {
	clientCmd.Flags().StringVarP(&clientServerAddr, "server", "s", "127.0.0.1:9000", "Server address")
	clientCmd.Flags().StringVarP(&clientTunName, "tun", "t", "tun0", "TUN interface name")
	clientCmd.Flags().StringVarP(&clientTunCIDR, "cidr", "c", "10.0.0.2/24", "TUN interface CIDR")
	clientCmd.Flags().BoolVar(&redirectGateway, "redirect-gateway", false, "Redirect all traffic through the tunnel")
	clientCmd.Flags().IntVar(&securityLevel, "security-level", 768, "ML-KEM Security Level (768 or 1024)")
	clientCmd.Flags().StringVar(&clientPSK, "psk", "", "Pre-Shared Key (hex encoded)") // Added PSK flag

	viper.BindPFlag("client.server", clientCmd.Flags().Lookup("server"))
	viper.BindPFlag("client.tun", clientCmd.Flags().Lookup("tun"))
	viper.BindPFlag("client.cidr", clientCmd.Flags().Lookup("cidr"))
	viper.BindPFlag("client.redirect_gateway", clientCmd.Flags().Lookup("redirect-gateway"))
	viper.BindPFlag("client.security_level", clientCmd.Flags().Lookup("security-level"))
	viper.BindPFlag("client.psk", clientCmd.Flags().Lookup("psk")) // Bind PSK flag

	rootCmd.AddCommand(clientCmd)
}

func runClient(cmd *cobra.Command, args []string) {
	serverAddr := viper.GetString("client.server")
	tunName := viper.GetString("client.tun")
	tunCIDR := viper.GetString("client.cidr")
	redirect := viper.GetBool("client.redirect_gateway")
	secLevel := viper.GetInt("client.security_level")
	pskHex := viper.GetString("client.psk") // Get PSK hex string

	var psk []byte
	if pskHex != "" {
		var err error
		psk, err = hex.DecodeString(pskHex)
		if err != nil {
			log.Fatalf("Invalid PSK hex: %v", err)
		}
		if len(psk) != 32 {
			log.Fatalf("PSK must be 32 bytes (64 hex chars)")
		}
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
	defer conn.Close()

	// 3. Setup TUN Interface
	tun, err := tunnel.NewTUN(tunName, tunCIDR)
	if err != nil {
		log.Fatalf("Failed to create TUN interface: %v", err)
	}
	defer tun.Close()
	log.Printf("TUN interface %s created with %s", tunName, tunCIDR)

	// 4. Perform Handshake
	session, err := handshakeClient(conn, tunCIDR, secLevel, psk) // Pass psk to handshakeClient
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
		defer rm.Cleanup()
		log.Println("Default gateway redirected through tunnel.")

		// Handle interrupt signal to ensure cleanup
		// Note: In a real app we'd use signal.Notify, but defer works for normal exit.
		// For SIGINT/SIGTERM, we rely on the user killing it gracefully or the OS cleaning up eventually (though routing changes persist).
		// Ideally we should trap signals.
	}

	// 6. Start Traffic Loop
	errChan := make(chan error, 2)

	// Read from TUN -> Encrypt -> Write to UDP
	go func() {
		buf := make([]byte, 2000) // MTU + Overhead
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

func handshakeClient(conn *net.UDPConn, tunCIDR string, secLevel int, psk []byte) (*protocol.Session, error) { // Updated signature
	// Parse Virtual IP from CIDR
	ip, _, err := net.ParseCIDR(tunCIDR)
	if err != nil {
		return nil, fmt.Errorf("invalid CIDR: %w", err)
	}
	virtualIP := ip.To4()
	if virtualIP == nil {
		return nil, errors.New("IPv6 not supported yet")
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
	kp, err := crypto.GenerateHybridKeyPair(secLevel)
	if err != nil {
		return nil, fmt.Errorf("failed to generate keys: %w", err)
	}

	// 2. Create ClientHello
	clientHelloBytes := protocol.MarshalClientHello(virtualIP, kp.PublicKeyBytes(), suiteID)

	// 3. Send ClientHello
	if _, err := conn.Write(clientHelloBytes); err != nil {
		return nil, fmt.Errorf("failed to send ClientHello: %w", err)
	}

	// 4. Read ServerHello
	buf := make([]byte, 2048) // Increased buffer for larger keys
	n, _, err := conn.ReadFromUDP(buf)
	if err != nil {
		return nil, fmt.Errorf("failed to read ServerHello: %w", err)
	}

	serverHello, err := protocol.ParseServerHello(buf[:n])
	if err != nil {
		return nil, fmt.Errorf("failed to parse ServerHello: %w", err)
	}

	// 5. Decapsulate
	sharedSecret, err := crypto.Decapsulate(kp, serverHello.Ciphertext)
	if err != nil {
		return nil, fmt.Errorf("decapsulation failed: %w", err)
	}

	// 6. Derive Session Keys
	clientKey, serverKey, err := crypto.DeriveKeys(sharedSecret, psk) // Pass psk to DeriveKeys
	if err != nil {
		return nil, fmt.Errorf("key derivation failed: %w", err)
	}

	return protocol.NewSession(conn.RemoteAddr(), clientKey, serverKey, true)
}
