package main

import (
	"fmt"
	"log"
	"os"
	"os/exec"
	"sync"
	"time"

	"github.com/getlantern/systray"
)

var (
	cmd      *exec.Cmd
	mu       sync.Mutex
	running  bool
	stopping bool
)

func main() {
	systray.Run(onReady, onExit)
}

func onReady() {
	systray.SetTitle("KyberGuard")
	systray.SetTooltip("Kybergo VPN Watcher")

	mStatus := systray.AddMenuItem("Status: Disconnected", "VPN Status")
	mStatus.Disable()

	mConnect := systray.AddMenuItem("Connect", "Start VPN")
	mDisconnect := systray.AddMenuItem("Disconnect", "Stop VPN")
	mDisconnect.Hide()

	systray.AddSeparator()
	mQuit := systray.AddMenuItem("Quit", "Quit KyberGuard")

	go func() {
		for {
			select {
			case <-mConnect.ClickedCh:
				startVPN(mStatus, mConnect, mDisconnect)
			case <-mDisconnect.ClickedCh:
				stopVPN(mStatus, mConnect, mDisconnect)
			case <-mQuit.ClickedCh:
				systray.Quit()
			}
		}
	}()
}

func onExit() {
	stopVPN(nil, nil, nil)
}

func startVPN(mStatus, mConnect, mDisconnect *systray.MenuItem) {
	mu.Lock()
	if running {
		mu.Unlock()
		return
	}
	running = true
	stopping = false
	mu.Unlock()

	if mStatus != nil {
		mStatus.SetTitle("Status: Connecting...")
		mConnect.Hide()
		mDisconnect.Show()
	}

	go supervisor(mStatus)
}

func stopVPN(mStatus, mConnect, mDisconnect *systray.MenuItem) {
	mu.Lock()
	stopping = true
	running = false
	if cmd != nil && cmd.Process != nil {
		// Send SIGTERM to allow cleanup
		cmd.Process.Signal(os.Interrupt)
	}
	mu.Unlock()

	if mStatus != nil {
		mStatus.SetTitle("Status: Disconnected")
		mDisconnect.Hide()
		mConnect.Show()
	}
}

func supervisor(mStatus *systray.MenuItem) {
	for {
		mu.Lock()
		if stopping {
			mu.Unlock()
			return
		}
		mu.Unlock()

		// Assume kybergo binary is in the same directory or PATH.
		// We use absolute path if possible, but for now assume CWD or ./kybergo
		// Check if ./kybergo exists, else try "kybergo" from PATH
		binPath := "./kybergo"
		if _, err := os.Stat(binPath); os.IsNotExist(err) {
			binPath = "kybergo" // Try PATH
		}

		cmd = exec.Command(binPath, "client", "--config", "client.yaml")
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr

		notify("Kybergo", "Starting VPN connection...")
		if mStatus != nil {
			mStatus.SetTitle("Status: Connected")
		}

		err := cmd.Run()

		mu.Lock()
		if stopping {
			mu.Unlock()
			return
		}
		mu.Unlock()

		log.Printf("VPN exited: %v. Restarting in 5s...", err)
		notify("Kybergo", "VPN connection lost! Restarting...")
		if mStatus != nil {
			mStatus.SetTitle("Status: Reconnecting...")
		}
		time.Sleep(5 * time.Second)
	}
}

func notify(title, message string) {
	// Use osascript to display notification
	script := fmt.Sprintf("display notification \"%s\" with title \"%s\"", message, title)
	exec.Command("osascript", "-e", script).Run()
}
