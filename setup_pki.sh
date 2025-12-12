#!/bin/bash
set -e

# Cleanup
rm -f *.key *.pub *.crt

echo "Generating CA..."
./kybergo pki gen-key > ca.key
./kybergo pki pubkey < ca.key > ca.pub

echo "Generating Server Credentials..."
./kybergo pki gen-key > server.key
./kybergo pki pubkey < server.key > server.pub
./kybergo pki sign --ca ca.key --in server.pub --out server.crt --ip 10.0.0.1 --subject "vpn-server"

echo "Generating Client Credentials..."
./kybergo pki gen-key > client.key
./kybergo pki pubkey < client.key > client.pub
./kybergo pki sign --ca ca.key --in client.pub --out client.crt --ip 10.0.0.2 --subject "client-alice"

echo "PKI Setup Complete."
ls -l *.key *.pub *.crt
