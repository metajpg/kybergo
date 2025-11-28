package main

import (
	"fmt"
	"log"
	"net"
	"os/exec"
	"runtime"
	"strings"
)

type RouteManager struct {
	ServerIP  net.IP
	GatewayIP net.IP
	TunName   string
}

func NewRouteManager(serverIP net.IP, tunName string) *RouteManager {
	return &RouteManager{
		ServerIP: serverIP,
		TunName:  tunName,
	}
}

func (rm *RouteManager) Setup() error {
	// 1. Get current default gateway
	// Try to find gateway for the server IP first, as that's what we really need.
	// If that fails or returns a tunnel, try default.
	gw, err := getDefaultGateway(rm.ServerIP)
	if err != nil {
		return fmt.Errorf("failed to get default gateway: %w", err)
	}
	rm.GatewayIP = gw
	log.Printf("Detected default gateway: %s", gw)

	// 2. Add specific route to Server IP via Gateway
	// This prevents the encrypted tunnel traffic from trying to go through the tunnel itself (routing loop)
	if err := addRoute(rm.ServerIP, rm.GatewayIP); err != nil {
		// If it fails, it might be because the route already exists.
		// We can try to delete it and re-add it, or just ignore if it's the same.
		// For now, let's log a warning and proceed, assuming it might be correct.
		log.Printf("Warning: failed to add server route (might already exist): %v", err)
	}

	// 3. Add two specific routes to cover the entire IPv4 space
	// 0.0.0.0/1 and 128.0.0.0/1
	// This overrides the default route (0.0.0.0/0) without deleting it.
	if err := addSpecificDefaultRoutes(rm.TunName); err != nil {
		// Cleanup on failure
		deleteRoute(rm.ServerIP)
		return fmt.Errorf("failed to add specific default routes: %w", err)
	}

	return nil
}

func (rm *RouteManager) Cleanup() {
	log.Println("Restoring routing table...")

	// 1. Delete specific default routes
	deleteSpecificDefaultRoutes(rm.TunName)

	// 2. Delete server route
	if err := deleteRoute(rm.ServerIP); err != nil {
		log.Printf("Error deleting server route: %v", err)
	}

	// 3. Delete IPv6 default route (if added)
	// We blindly try to delete it, ignoring errors if it wasn't added.
	deleteSpecificDefaultRoutesIPv6(rm.TunName)
}

func (rm *RouteManager) SetupIPv6() error {
	// For IPv6, we usually just add the default route ::/0 via the tunnel.
	// Unlike IPv4, we might not need to worry about the server IP if we are connecting via IPv4.
	// If connecting via IPv6, we would need to add a specific route to the server's IPv6 address.
	// For now, let's assume we connect via IPv4, so we can just route all IPv6 traffic.

	// If ServerIP is IPv6, we should add a specific route for it via the current gateway.
	if rm.ServerIP.To4() == nil {
		// Server is IPv6. We need to find the IPv6 gateway.
		// This is getting complicated. For now, let's assume IPv4 transport.
		log.Printf("Warning: IPv6 transport not fully supported for redirect-gateway yet. Assuming IPv4 transport.")
	}

	return addSpecificDefaultRoutesIPv6(rm.TunName)
}

// --- OS Specific Helpers ---

func getDefaultGateway(serverIP net.IP) (net.IP, error) {
	// Helper to parse route output
	parseRouteOutput := func(out []byte) net.IP {
		lines := strings.Split(string(out), "\n")
		for _, line := range lines {
			if strings.Contains(line, "gateway:") {
				parts := strings.Fields(line)
				if len(parts) >= 2 {
					return net.ParseIP(parts[1])
				}
			}
			// Linux output: default via 1.2.3.4 ...
			if strings.Contains(line, "via") {
				parts := strings.Fields(line)
				for i, part := range parts {
					if part == "via" && i+1 < len(parts) {
						return net.ParseIP(parts[i+1])
					}
				}
			}
		}
		return nil
	}

	if runtime.GOOS == "darwin" {
		// 1. Try route -n get <serverIP>
		// This is useful if a specific route to server already exists (recovery)
		out, err := exec.Command("route", "-n", "get", serverIP.String()).Output()
		if err == nil {
			if gw := parseRouteOutput(out); gw != nil {
				return gw, nil
			}
		}

		// 2. Try route -n get default
		out, err = exec.Command("route", "-n", "get", "default").Output()
		if err == nil {
			if gw := parseRouteOutput(out); gw != nil {
				return gw, nil
			}
		}
	} else if runtime.GOOS == "linux" {
		// 1. Try ip route get <serverIP>
		out, err := exec.Command("ip", "route", "get", serverIP.String()).Output()
		if err == nil {
			if gw := parseRouteOutput(out); gw != nil {
				return gw, nil
			}
		}

		// 2. Try ip route show default
		out, err = exec.Command("ip", "route", "show", "default").Output()
		if err == nil {
			if gw := parseRouteOutput(out); gw != nil {
				return gw, nil
			}
		}
	}
	return nil, fmt.Errorf("could not determine default gateway")
}

func addRoute(dst net.IP, gw net.IP) error {
	if runtime.GOOS == "darwin" {
		// route add <dst> <gw>
		// Use -host for single IP
		return exec.Command("route", "add", "-host", dst.String(), gw.String()).Run()
	} else if runtime.GOOS == "linux" {
		// ip route add <dst> via <gw>
		return exec.Command("ip", "route", "add", dst.String(), "via", gw.String()).Run()
	}
	return fmt.Errorf("unsupported OS")
}

func deleteRoute(dst net.IP) error {
	if runtime.GOOS == "darwin" {
		// route delete <dst>
		return exec.Command("route", "delete", "-host", dst.String()).Run()
	} else if runtime.GOOS == "linux" {
		// ip route del <dst>
		return exec.Command("ip", "route", "del", dst.String()).Run()
	}
	return fmt.Errorf("unsupported OS")
}

func addSpecificDefaultRoutes(tunName string) error {
	if runtime.GOOS == "darwin" {
		// route add 0.0.0.0/1 -interface <tun>
		if err := exec.Command("route", "add", "-net", "0.0.0.0/1", "-interface", tunName).Run(); err != nil {
			return err
		}
		// route add 128.0.0.0/1 -interface <tun>
		if err := exec.Command("route", "add", "-net", "128.0.0.0/1", "-interface", tunName).Run(); err != nil {
			// Cleanup first one
			exec.Command("route", "delete", "-net", "0.0.0.0/1").Run()
			return err
		}
		return nil
	} else if runtime.GOOS == "linux" {
		// ip route add 0.0.0.0/1 dev <tun>
		if err := exec.Command("ip", "route", "add", "0.0.0.0/1", "dev", tunName).Run(); err != nil {
			return err
		}
		// ip route add 128.0.0.0/1 dev <tun>
		if err := exec.Command("ip", "route", "add", "128.0.0.0/1", "dev", tunName).Run(); err != nil {
			exec.Command("ip", "route", "del", "0.0.0.0/1").Run()
			return err
		}
		return nil
	}
	return fmt.Errorf("unsupported OS")
}

func deleteSpecificDefaultRoutes(tunName string) {
	if runtime.GOOS == "darwin" {
		exec.Command("route", "delete", "-net", "0.0.0.0/1").Run()
		exec.Command("route", "delete", "-net", "128.0.0.0/1").Run()
	} else if runtime.GOOS == "linux" {
		exec.Command("ip", "route", "del", "0.0.0.0/1").Run()
		exec.Command("ip", "route", "del", "128.0.0.0/1").Run()
	}
}

func addSpecificDefaultRoutesIPv6(tunName string) error {
	if runtime.GOOS == "darwin" {
		// route add -inet6 ::/1 -interface utunX
		if err := exec.Command("route", "add", "-inet6", "::/1", "-interface", tunName).Run(); err != nil {
			return err
		}
		// route add -inet6 8000::/1 -interface utunX
		if err := exec.Command("route", "add", "-inet6", "8000::/1", "-interface", tunName).Run(); err != nil {
			exec.Command("route", "delete", "-inet6", "::/1").Run()
			return err
		}
		return nil
	} else if runtime.GOOS == "linux" {
		// ip -6 route add ::/1 dev tunX
		if err := exec.Command("ip", "-6", "route", "add", "::/1", "dev", tunName).Run(); err != nil {
			return err
		}
		// ip -6 route add 8000::/1 dev tunX
		if err := exec.Command("ip", "-6", "route", "add", "8000::/1", "dev", tunName).Run(); err != nil {
			exec.Command("ip", "-6", "route", "del", "::/1").Run()
			return err
		}
		return nil
	}
	return fmt.Errorf("unsupported OS")
}

func deleteSpecificDefaultRoutesIPv6(tunName string) {
	if runtime.GOOS == "darwin" {
		exec.Command("route", "delete", "-inet6", "::/1").Run()
		exec.Command("route", "delete", "-inet6", "8000::/1").Run()
	} else if runtime.GOOS == "linux" {
		exec.Command("ip", "-6", "route", "del", "::/1").Run()
		exec.Command("ip", "-6", "route", "del", "8000::/1").Run()
	}
}
