package tunnel

import (
	"fmt"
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
// Example: name="tun0", cidr="10.0.0.1/24"
func NewTUN(name string, cidr string) (*Interface, error) {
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

	if err := tun.configure(cidr); err != nil {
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
func (t *Interface) configure(cidr string) error {
	ip, ipNet, err := net.ParseCIDR(cidr)
	if err != nil {
		return fmt.Errorf("invalid CIDR: %w", err)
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
			return fmt.Errorf("failed to configure TUN on macOS: %v, output: %s", err, out)
		}

		// Add route for the network
		// route add -net 10.0.0.0/24 -interface utunX
		network := ipNet.String()
		cmdRoute := exec.Command("route", "add", "-net", network, "-interface", t.Name)
		if out, err := cmdRoute.CombinedOutput(); err != nil {
			// Ignore error if route exists?
			fmt.Printf("Warning: failed to add route: %v, output: %s\n", err, out)
		}

	} else if runtime.GOOS == "linux" {
		// Linux: ip addr add 10.0.0.1/24 dev tun0
		//        ip link set dev tun0 up
		cmdAddr := exec.Command("ip", "addr", "add", cidr, "dev", t.Name)
		if out, err := cmdAddr.CombinedOutput(); err != nil {
			return fmt.Errorf("failed to add IP on Linux: %v, output: %s", err, out)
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
