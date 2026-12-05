#!/bin/bash
set -e

echo "Waiting for QKD simulator..."
for _ in {1..30}; do
    if curl -sf http://192.168.100.1:8080/api/v1/keys/CONSB/status > /dev/null; then
        echo "QKD simulator is ready!"
        break
    fi
    sleep 1
done

echo "Setting up WireGuard interface..."
ip link add dev wg0 type wireguard
ip addr add 172.16.0.1/24 dev wg0
# wg may only read key files under /etc/wireguard: Ubuntu 26.04 AppArmor (issue #53)
install -D -m 600 /etc/arnika/node-a.key /etc/wireguard/node-a.key
wg set wg0 private-key /etc/wireguard/node-a.key listen-port 51820
wg set wg0 peer "$(cat /etc/arnika/node-b.pub)" allowed-ips 172.16.0.2/32 endpoint 10.0.0.2:51820
ip link set wg0 up

echo "Starting Arnika on node-a (MASTER)..."
SERVER_ADDRESS=10.0.0.2:9998 \
INTERVAL=5s \
KMS_URL="http://192.168.100.1:8080/api/v1/keys/CONSB" \
WIREGUARD_INTERFACE=wg0 \
WIREGUARD_PEER_PUBLIC_KEY="$(cat /etc/arnika/node-b.pub)" \
ARNIKA_PSK="mJNYzLNLRCl9jRRkP/Qsa74v4bem4BC+KbqQz+Ft9lQ=" \
DEBUG=true \
arnika &>> /tmp/arnika.log &

echo "Node-a started successfully"
