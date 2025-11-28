package main

import (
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

	viper.BindPFlag("client.server", clientCmd.Flags().Lookup("server"))
	viper.BindPFlag("client.tun", clientCmd.Flags().Lookup("tun"))
	viper.BindPFlag("client.cidr", clientCmd.Flags().Lookup("cidr"))
	viper.BindPFlag("client.redirect_gateway", clientCmd.Flags().Lookup("redirect-gateway"))

	rootCmd.AddCommand(clientCmd)
}

func runClient(cmd *cobra.Command, args []string) {
	serverAddr := viper.GetString("client.server")
	tunName := viper.GetString("client.tun")
	tunCIDR := viper.GetString("client.cidr")
	redirect := viper.GetBool("client.redirect_gateway")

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
	session, err := handshakeClient(conn, tunCIDR)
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

	// 5. Start Traffic Loop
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

			packet := buf[:n]
			encrypted, err := session.EncryptPacket(packet)
			if err != nil {
				log.Printf("Encryption error: %v", err)
				continue
			}

			_, err = conn.Write(encrypted)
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

			packet := buf[:n]
			// Check if it's a data packet
			if len(packet) > 0 && packet[0] == protocol.MsgTypeData {
				decrypted, err := session.DecryptPacket(packet)
				if err != nil {
					log.Printf("Decryption error: %v", err)
					continue
				}

				_, err = tun.WritePacket(decrypted)
				if err != nil {
					errChan <- fmt.Errorf("TUN write error: %w", err)
					return
				}
			} else {
				log.Printf("Received non-data packet: type %d", packet[0])
			}
		}
	}()

	log.Fatal(<-errChan)
}

func handshakeClient(conn *net.UDPConn, tunCIDR string) (*protocol.Session, error) {
	// Parse Virtual IP from CIDR
	ip, _, err := net.ParseCIDR(tunCIDR)
	if err != nil {
		return nil, fmt.Errorf("invalid CIDR: %w", err)
	}

	// 1. Generate Ephemeral Key Pair
	kp, err := crypto.GenerateHybridKeyPair()
	if err != nil {
		return nil, fmt.Errorf("failed to generate key pair: %w", err)
	}

	// 2. Send ClientHello
	clientHello := protocol.MarshalClientHello(ip, kp.PublicKeyBytes())
	_, err = conn.Write(clientHello)
	if err != nil {
		return nil, fmt.Errorf("failed to send ClientHello: %w", err)
	}

	// 3. Receive ServerHello
	buf := make([]byte, 2048)
	n, _, err := conn.ReadFromUDP(buf)
	if err != nil {
		return nil, fmt.Errorf("failed to receive ServerHello: %w", err)
	}

	serverHello, err := protocol.ParseServerHello(buf[:n])
	if err != nil {
		return nil, fmt.Errorf("failed to parse ServerHello: %w", err)
	}

	// 4. Decapsulate
	sharedSecret, err := crypto.Decapsulate(kp, serverHello.Ciphertext)
	if err != nil {
		return nil, fmt.Errorf("decapsulation failed: %w", err)
	}

	// 5. Derive Keys
	clientKey, serverKey, err := crypto.DeriveKeys(sharedSecret, []byte("kybergo-v1"))
	if err != nil {
		return nil, fmt.Errorf("key derivation failed: %w", err)
	}

	// 6. Create Session
	return protocol.NewSession(conn.RemoteAddr(), clientKey, serverKey, true)
}
