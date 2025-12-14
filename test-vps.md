# VPS Deployment Guide

This guide explains how to deploy the Kybergo server on a Linux VPS and connect a local client.

## 1. Server Setup (Linux VPS)

### Prerequisites
- A Linux VPS (Ubuntu/Debian recommended)
- Root access (`sudo`)
- UDP port 9000 allowed in firewall

### Installation
1.  **Build the Server** (or upload the binary):
    ```bash
    git clone https://github.com/coda/kybergo.git
    cd kybergo
    go build -o kybergo cmd/kybergo/*.go
    ```

2.  **Enable IP Forwarding**:
    ```bash
    sysctl -w net.ipv4.ip_forward=1
    sysctl -w net.ipv6.conf.all.forwarding=1
    ```

3.  **Configure Firewall (UFW)**:
    ```bash
    ufw allow 9000/udp
    ```

4.  **Create Config (`server.yaml`)**:
    ```yaml
    server:
      listen: "0.0.0.0:9000"
      tun: "tun0"
      cidr: "10.0.0.1/24"
      cidr6: "fd00::1/64"
      psk: "<YOUR_32_BYTE_HEX_PSK>"
    ```

5.  **Run Server**:
    ```bash
    sudo ./kybergo server --config server.yaml
    ```

## 2. Client Setup (Local Machine)

### Configuration (`client.yaml`)
Create a `client.yaml` file on your local machine:

```yaml
client:
  server: "<VPS_PUBLIC_IP>:9000"
  tun: "utun0" # 'tun0' on Linux, 'utunX' on macOS
  cidr: "10.0.0.2/24"
  cidr6: "fd00::2/64"
  psk: "<YOUR_32_BYTE_HEX_PSK>"
  security_level: 1024
  redirect_gateway: true
  keepalive: "25s" # Prevent session timeouts
```

```bash
sudo ./kybergo client --config client.yaml
```

## 3. PKI Authentication (Optional)
To use Post-Quantum PKI instead of PSK:

1.  **Generate Keys** (Server & Client):
    See `walkthrough.md` for detailed key generation steps.

2.  **Server Config (`server.yaml`)**:
    ```yaml
    server:
      auth_mode: "pki"
      cert: "server.crt"
      key: "server.key"
      ca: "ca.pub"
      # ... other settings
    ```

3.  **Client Config (`client.yaml`)**:
    ```yaml
    client:
      auth_mode: "pki"
      cert: "client.crt"
      key: "client.key"
      ca: "ca.pub"
      # ... other settings
    ```

## 4. Verification
From the client, ping the server's virtual IP:
```bash
ping 10.0.0.1
ping6 fd00::1
```
