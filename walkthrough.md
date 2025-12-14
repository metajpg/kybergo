# Kybergo Walkthrough

## PKI Key Generation

This section details how to generate the necessary keys and certificates for running Kybergo in PKI authentication mode.

### 1. Generate Certificate Authority (CA)
First, generate the root CA private key and public key.

```bash
# Generate CA private key
./kybergo pki gen-key > ca.key

# Derive CA public key
./kybergo pki pubkey < ca.key > ca.pub
```

### 2. Generate Server Credentials
Generate the server's private key, public key, and sign it with the CA.

```bash
# Generate Server private key
./kybergo pki gen-key > server.key

# Derive Server public key
./kybergo pki pubkey < server.key > server.pub

# Sign Server public key (Create Certificate)
# Note: Adjust --ip and --subject as needed
./kybergo pki sign --ca ca.key --in server.pub --out server.crt --ip 10.0.0.1 --subject "vpn-server"
```

### 3. Generate Client Credentials
Generate the client's private key, public key, and sign it with the CA.

```bash
# Generate Client private key
./kybergo pki gen-key > client.key

# Derive Client public key
./kybergo pki pubkey < client.key > client.pub

# Sign Client public key (Create Certificate)
# Note: Adjust --ip and --subject as needed
./kybergo pki sign --ca ca.key --in client.pub --out client.crt --ip 10.0.0.2 --subject "client-alice"
```
