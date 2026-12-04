#!/bin/sh
# One Arnika node (docker/compose.arnika.yaml): a WireGuard tunnel wg0 to the peer node, keys
# exchanged through the shared /keys volume, then Arnika sets the PSK of that tunnel from the KMS.
#   ME, PEER: node names (container hosts); WG_IP, PEER_WG_IP: tunnel addresses
set -eu
k=/keys
if [ ! -s "$k/$ME.pub" ]; then
  # keys reach wg only through pipes: hosts with AppArmor (Ubuntu 26.04) confine /usr/bin/wg, even
  # in containers, to key files under /etc/wireguard ("fopen: Permission denied" elsewhere)
  key=$(wg genkey)
  echo "$key" > "$k/$ME.key"
  echo "$key" | wg pubkey > "$k/$ME.tmp" && mv "$k/$ME.tmp" "$k/$ME.pub"
fi
until [ -s "$k/$PEER.pub" ]; do sleep 0.2; done
peer_pub=$(cat "$k/$PEER.pub")
ip link del wg0 2>/dev/null || true
ip link add wg0 type wireguard
ip addr add "$WG_IP/24" dev wg0
# the peer's name resolves once its container runs (its key may be left from an earlier run)
until cat "$k/$ME.key" | wg set wg0 private-key /dev/stdin listen-port 51820 peer "$peer_pub" allowed-ips "$PEER_WG_IP/32" endpoint "$PEER:51820" 2>/dev/null; do sleep 0.5; done
ip link set wg0 up
WIREGUARD_INTERFACE=wg0 WIREGUARD_PEER_PUBLIC_KEY="$peer_pub" exec arnika
