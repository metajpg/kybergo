package main

import (
	"bytes"
	"flag"
	"fmt"
	"image"
	"image/color"
	"image/draw"
	"image/png"
	"log"
	"os"
	"os/exec"
	"sync"
	"time"

	"github.com/getlantern/systray"
)

var (
	cmd        *exec.Cmd
	mu         sync.Mutex
	running    bool
	stopping   bool
	configPath string
)

func main() {
	flag.StringVar(&configPath, "config", "client.yaml", "Path to kybergo config file")
	flag.Parse()

	systray.Run(onReady, onExit)
}

func onReady() {
	systray.SetTitle("KyberGuard")
	systray.SetTooltip("Kybergo VPN Watcher")
	setDisconnectedState()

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
		// Unicode Bold "Connecting..."
		mStatus.SetTitle("Status: 𝗖𝗼𝗻𝗻𝗲𝗰𝘁𝗶𝗻𝗴...")
		mConnect.Hide()
		mDisconnect.Show()
	}
	// Yellow/Orange for connecting
	systray.SetIcon(generateIcon(color.RGBA{255, 165, 0, 255}))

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
	setDisconnectedState()
}

func setDisconnectedState() {
	// Red for disconnected
	systray.SetIcon(generateIcon(color.RGBA{255, 0, 0, 255}))
}

func setConnectedState(mStatus *systray.MenuItem) {
	// Green for connected
	systray.SetIcon(generateIcon(color.RGBA{0, 255, 0, 255}))
	if mStatus != nil {
		// Unicode Bold "Connected"
		mStatus.SetTitle("Status: 𝗖𝗼𝗻𝗻𝗲𝗰𝘁𝗲𝗱")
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

		cmd = exec.Command(binPath, "client", "--config", configPath)
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr

		log.Println("Starting Kybergo client...")
		notify("Kybergo", "Starting VPN connection...")
		setConnectedState(mStatus)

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
			// Unicode Bold "Reconnecting..."
			mStatus.SetTitle("Status: 𝗥𝗲𝗰𝗼𝗻𝗻𝗲𝗰𝘁𝗶𝗻𝗴...")
		}
		// Orange for reconnecting
		systray.SetIcon(generateIcon(color.RGBA{255, 165, 0, 255}))
		time.Sleep(5 * time.Second)
	}
}

func generateIcon(c color.Color) []byte {
	width, height := 64, 64
	img := image.NewRGBA(image.Rect(0, 0, width, height))
	draw.Draw(img, img.Bounds(), &image.Uniform{c}, image.Point{}, draw.Src)

	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		log.Printf("Failed to encode icon: %v", err)
		return nil
	}
	return buf.Bytes()
}

func notify(title, message string) {
	// Use osascript to display notification
	script := fmt.Sprintf("display notification \"%s\" with title \"%s\"", message, title)
	exec.Command("osascript", "-e", script).Run()
}
