# Kybergo

**Kybergo** is a portable, post-quantum secure tunnel written in Go. It establishes a secure network tunnel between a client (e.g., macOS) and a server (e.g., Linux VPS) using a hybrid key exchange mechanism that combines classical elliptic curve cryptography with post-quantum lattice-based cryptography.

## Features

*   **Hybrid Key Exchange**: Combines X25519 (ECDH) with ML-KEM-768/1024 (Post-Quantum KEM).
*   **Pre-Shared Key (PSK)**: Optional quantum-safe PSK for additional authentication and security.
*   **Dual Stack Support**: Full IPv4 and IPv6 routing through the tunnel.
*   **TUN Interface**: Creates a virtual network interface (Layer 3).
*   **AES-256-GCM**: Authenticated encryption for data packets.
*   **Cross-Platform**: Runs on Linux and macOS.
*   **Multi-Client Support**: The server can handle multiple concurrent clients, routing traffic based on Virtual IPs.
*   **Cross-Platform**: Supports macOS and Linux.

## Installation

### Prerequisites
*   Go 1.21+

### Build
```bash
git clone https://github.com/coda/kybergo.git
cd kybergo
go build -o kybergo cmd/kybergo/*.go
```

## Usage

Kybergo requires `sudo` privileges to create and manage TUN interfaces.

### Server
```bash
sudo ./kybergo server \
  --listen 0.0.0.0:9000 \
  --tun tun0 \
  --cidr 10.0.0.1/24 \
  --cidr6 fd00::1/64 \
  --psk <32-byte-hex-key>
```

### Client
```bash
sudo ./kybergo client \
  --server <SERVER_IP>:9000 \
  --tun tun0 \
  --cidr 10.0.0.2/24 \
  --cidr6 fd00::2/64 \
  --psk <32-byte-hex-key> \
  --security-level 1024 \
  --redirect-gateway
```

### Configuration File
You can also use a YAML configuration file:

**Server (`server.yaml`):**
```yaml
server:
  listen: "0.0.0.0:9000"
  tun: "tun1"
  cidr: "10.0.0.1/24"
  cidr6: "fd00::1/64"
  psk: "<YOUR_PSK>"
```

**Client (`client.yaml`):**
```yaml
client:
  server: "1.2.3.4:9000"
  tun: "utun0"
  cidr: "10.0.0.2/24"
  cidr6: "fd00::2/64"
  psk: "<YOUR_PSK>"
  security_level: 1024
  redirect_gateway: true
  keepalive: "25s"
```

Run with config:
```bash
sudo ./kybergo client --config client.yaml
```

## PKI Authentication (Post-Quantum)

Kybergo supports Post-Quantum PKI authentication using **SLH-DSA-SHAKE-128s** (NIST Level 1).

### 1. Generate Keys
Follow the instructions in [walkthrough.md](walkthrough.md) to generate CA, server, and client certificates.

### 2. Configure Server (`server.yaml`)
```yaml
server:
  auth_mode: "pki"
  cert: "server.crt"
  key: "server.key"
  ca: "ca.pub"
  # ... other settings
```

### 3. Configure Client (`client.yaml`)
```yaml
client:
  auth_mode: "pki"
  cert: "client.crt"
  key: "client.key"
  ca: "ca.pub"
  # ... other settings
```

## Testing Connectivity
To test the tunnel between a local machine and a VPS:

1.  **Server**: Ensure UDP port 9000 is open and IP forwarding/NAT is enabled on the VPS.
2.  **Client**: Connect to the VPS IP.
3.  **Verify**: Ping the server's virtual IP from the client.
    ```bash
    ping 10.0.0.1
    ```

For detailed VPS deployment instructions, see [test-vps.md](test-vps.md).

## License
MIT
