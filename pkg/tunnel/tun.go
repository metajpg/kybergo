package tunnel

import (
	"fmt"
	"log"
	"net"
	"os/exec"
	"runtime"

	"github.com/songgao/water"
)

// Interface represents a TUN interface.
type Interface struct {
	ifce *water.Interface
	Name string
}

// NewTUN creates a new TUN interface with the given name and IP address/CIDR.
// cidr is IPv4, cidr6 is IPv6 (optional).
func NewTUN(name string, cidr string, cidr6 string, mtu int) (*Interface, error) {
	config := water.Config{
		DeviceType: water.TUN,
	}
	config.Name = name

	ifce, err := water.New(config)
	if err != nil {
		return nil, fmt.Errorf("failed to create TUN interface: %w", err)
	}

	tun := &Interface{
		ifce: ifce,
		Name: ifce.Name(),
	}

	if err := tun.configure(cidr, cidr6, mtu); err != nil {
		ifce.Close()
		return nil, err
	}

	return tun, nil
}

// ReadPacket reads a packet from the TUN interface.
func (t *Interface) ReadPacket(buf []byte) (int, error) {
	return t.ifce.Read(buf)
}

// WritePacket writes a packet to the TUN interface.
func (t *Interface) WritePacket(buf []byte) (int, error) {
	return t.ifce.Write(buf)
}

// Close closes the TUN interface.
func (t *Interface) Close() error {
	return t.ifce.Close()
}

// configure sets the IP address and brings the interface up.
func (t *Interface) configure(cidr string, cidr6 string, mtu int) error {
	// 1. Configure IPv4
	ip, ipNet, err := net.ParseCIDR(cidr)
	if err != nil {
		return fmt.Errorf("invalid IPv4 CIDR: %w", err)
	}

	if runtime.GOOS == "darwin" {
		// macOS: ifconfig utunX 10.0.0.1 10.0.0.1 up
		// Point-to-point requires destination address. We use the same address for simplicity in this PoC,
		// or we can calculate the network address.
		// For a tunnel, usually we set the peer address.
		// Let's assume a simple /24 where server is .1 and client is .2
		// For now, just setting the address.
		cmd := exec.Command("ifconfig", t.Name, ip.String(), ip.String(), "up")
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("failed to configure IPv4 on macOS: %v, output: %s", err, out)
		}

		// Set MTU
		cmdMTU := exec.Command("ifconfig", t.Name, "mtu", fmt.Sprintf("%d", mtu))
		if out, err := cmdMTU.CombinedOutput(); err != nil {
			return fmt.Errorf("failed to set MTU on macOS: %v, output: %s", err, out)
		}

		// Add route for the network
		// route add -net 10.0.0.0/24 -interface utunX
		network := ipNet.String()
		cmdRoute := exec.Command("route", "add", "-net", network, "-interface", t.Name)
		if out, err := cmdRoute.CombinedOutput(); err != nil {
			// Ignore error if route exists?
			fmt.Printf("Warning: failed to add IPv4 route: %v, output: %s\n", err, out)
		}

		// 2. Configure IPv6 (if provided)
		if cidr6 != "" {
			ip6, _, err := net.ParseCIDR(cidr6)
			if err != nil {
				return fmt.Errorf("invalid IPv6 CIDR: %w", err)
			}
			// macOS: ifconfig utunX inet6 add <addr>/<prefix>
			cmd6 := exec.Command("ifconfig", t.Name, "inet6", "add", cidr6)
			if out, err := cmd6.CombinedOutput(); err != nil {
				return fmt.Errorf("failed to configure IPv6 on macOS: %v, output: %s", err, out)
			}
			// macOS needs explicit route for IPv6 sometimes? usually adding address adds route.
			// But since it's P2P, we might need to be careful.
			// For now, assume adding address handles local subnet route.

			// Also ensure interface is up (already done above)
			log.Printf("Configured IPv6: %s (%s)", cidr6, ip6)
		}

	} else if runtime.GOOS == "linux" {
		// Linux: ip addr add 10.0.0.1/24 dev tun0
		//        ip link set dev tun0 up
		cmdAddr := exec.Command("ip", "addr", "add", cidr, "dev", t.Name)
		if out, err := cmdAddr.CombinedOutput(); err != nil {
			return fmt.Errorf("failed to add IPv4 on Linux: %v, output: %s", err, out)
		}

		// 2. Configure IPv6 (if provided)
		if cidr6 != "" {
			// Linux: ip -6 addr add <addr>/<prefix> dev tun0
			cmdAddr6 := exec.Command("ip", "-6", "addr", "add", cidr6, "dev", t.Name)
			if out, err := cmdAddr6.CombinedOutput(); err != nil {
				return fmt.Errorf("failed to add IPv6 on Linux: %v, output: %s", err, out)
			}
		}

		// Set MTU
		cmdMTU := exec.Command("ip", "link", "set", "dev", t.Name, "mtu", fmt.Sprintf("%d", mtu))
		if out, err := cmdMTU.CombinedOutput(); err != nil {
			return fmt.Errorf("failed to set MTU on Linux: %v, output: %s", err, out)
		}

		cmdLink := exec.Command("ip", "link", "set", "dev", t.Name, "up")
		if out, err := cmdLink.CombinedOutput(); err != nil {
			return fmt.Errorf("failed to set link up on Linux: %v, output: %s", err, out)
		}
	} else {
		return fmt.Errorf("unsupported OS: %s", runtime.GOOS)
	}

	return nil
}
