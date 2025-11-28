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
	gw, err := getDefaultGateway()
	if err != nil {
		return fmt.Errorf("failed to get default gateway: %w", err)
	}
	rm.GatewayIP = gw
	log.Printf("Detected default gateway: %s", gw)

	// 2. Add specific route to Server IP via Gateway
	// This prevents the encrypted tunnel traffic from trying to go through the tunnel itself (routing loop)
	if err := addRoute(rm.ServerIP, rm.GatewayIP); err != nil {
		return fmt.Errorf("failed to add server route: %w", err)
	}

	// 3. Delete default route
	if err := deleteDefaultRoute(); err != nil {
		// Try to cleanup if this fails
		deleteRoute(rm.ServerIP)
		return fmt.Errorf("failed to delete default route: %w", err)
	}

	// 4. Add new default route via TUN
	if err := addDefaultRouteTun(rm.TunName); err != nil {
		// Try to cleanup
		addDefaultRouteGw(rm.GatewayIP)
		deleteRoute(rm.ServerIP)
		return fmt.Errorf("failed to add tunnel default route: %w", err)
	}

	return nil
}

func (rm *RouteManager) Cleanup() {
	log.Println("Restoring routing table...")
	// 1. Delete default route (TUN)
	deleteDefaultRoute()

	// 2. Restore original default route
	if rm.GatewayIP != nil {
		if err := addDefaultRouteGw(rm.GatewayIP); err != nil {
			log.Printf("Error restoring default gateway: %v", err)
		}
	}

	// 3. Delete server route
	if err := deleteRoute(rm.ServerIP); err != nil {
		log.Printf("Error deleting server route: %v", err)
	}
}

// --- OS Specific Helpers ---

func getDefaultGateway() (net.IP, error) {
	if runtime.GOOS == "darwin" {
		// route -n get default
		out, err := exec.Command("route", "-n", "get", "default").Output()
		if err != nil {
			return nil, err
		}
		// Look for "gateway: 1.2.3.4"
		lines := strings.Split(string(out), "\n")
		for _, line := range lines {
			if strings.Contains(line, "gateway:") {
				parts := strings.Fields(line)
				if len(parts) >= 2 {
					return net.ParseIP(parts[1]), nil
				}
			}
		}
	} else if runtime.GOOS == "linux" {
		// ip route show default
		out, err := exec.Command("ip", "route", "show", "default").Output()
		if err != nil {
			return nil, err
		}
		// Output: default via 1.2.3.4 dev eth0 ...
		parts := strings.Fields(string(out))
		if len(parts) >= 3 && parts[0] == "default" && parts[1] == "via" {
			return net.ParseIP(parts[2]), nil
		}
	}
	return nil, fmt.Errorf("could not determine default gateway")
}

func addRoute(dst net.IP, gw net.IP) error {
	if runtime.GOOS == "darwin" {
		// route add <dst> <gw>
		return exec.Command("route", "add", dst.String(), gw.String()).Run()
	} else if runtime.GOOS == "linux" {
		// ip route add <dst> via <gw>
		return exec.Command("ip", "route", "add", dst.String(), "via", gw.String()).Run()
	}
	return fmt.Errorf("unsupported OS")
}

func deleteRoute(dst net.IP) error {
	if runtime.GOOS == "darwin" {
		// route delete <dst>
		return exec.Command("route", "delete", dst.String()).Run()
	} else if runtime.GOOS == "linux" {
		// ip route del <dst>
		return exec.Command("ip", "route", "del", dst.String()).Run()
	}
	return fmt.Errorf("unsupported OS")
}

func deleteDefaultRoute() error {
	if runtime.GOOS == "darwin" {
		// route delete default
		return exec.Command("route", "delete", "default").Run()
	} else if runtime.GOOS == "linux" {
		// ip route del default
		return exec.Command("ip", "route", "del", "default").Run()
	}
	return fmt.Errorf("unsupported OS")
}

func addDefaultRouteTun(tunName string) error {
	if runtime.GOOS == "darwin" {
		// route add default -interface <tun>
		return exec.Command("route", "add", "default", "-interface", tunName).Run()
	} else if runtime.GOOS == "linux" {
		// ip route add default dev <tun>
		return exec.Command("ip", "route", "add", "default", "dev", tunName).Run()
	}
	return fmt.Errorf("unsupported OS")
}

func addDefaultRouteGw(gw net.IP) error {
	if runtime.GOOS == "darwin" {
		// route add default <gw>
		return exec.Command("route", "add", "default", gw.String()).Run()
	} else if runtime.GOOS == "linux" {
		// ip route add default via <gw>
		return exec.Command("ip", "route", "add", "default", "via", gw.String()).Run()
	}
	return fmt.Errorf("unsupported OS")
}
