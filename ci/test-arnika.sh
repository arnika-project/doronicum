#!/bin/bash
# Arnika as the encryptor under test (make enc-arnika-*; by hand: make up-arnika, then this):
# two Arnika nodes take their keys from their own KMEs over ETSI 014 and set them as the PSK of
# the WireGuard tunnel between them. Passes when both ends hold the same PSK, it rotates, the
# tunnel carries traffic, and the KMEs served the keys to the right SAEs (with ETSI 020: across
# the interworking node).
#   ARNIKA_SAE_2   SAE of arnika-2: sae-b (pair, default) or sae-d (across ETSI 020)
#   ARNIKA_TLS     1: the KMEs are reached over TLS, so their logs name the client certificate
#   ARNIKA_INTERVAL key interval of the nodes (default 10s)
set -eu
KMS="${KMS:-${ARNIKA_KMS_1:-http://kms-a:8080}}" # the log header only: the nodes reach their KMEs themselves
source "$(dirname "$0")/lib.sh"
P=${PROJECT:-doronicum} INTERVAL=${ARNIKA_INTERVAL:-10s}
SAE_2=${ARNIKA_SAE_2:-sae-b} TLS=${ARNIKA_TLS:-}
KME_2="kms-${SAE_2#sae-}" # kms-b or kms-d

# psk <node>: the WireGuard PSK Arnika set on wg0, empty while there is none
psk() { docker exec "$P-$1-1" wg show wg0 preshared-keys 2>/dev/null | awk '$2 != "(none)" { print $2 }'; }
# same_psk: the PSK both nodes hold, empty if they differ (retried: a rotation may sit in between)
same_psk() {
  local a b
  for _ in 1 2 3 4 5; do
    a=$(psk arnika-1) b=$(psk arnika-2)
    [[ -n "$a" && "$a" == "$b" ]] && { echo "$a"; return; }
    sleep 1
  done
}
# served <kms container> <peer SAE in the path> <caller SAE>: yes if that KME delivered ETSI 014
# keys for the peer; over TLS the request log line ends with the caller's certificate subject
served() {
  local who='' n
  [[ -z "$TLS" ]] || who=".*\\[CN=$3,"
  n=$(docker logs "$P-$1-1" 2>&1 | grep -cE "\\[200\\] GET /api/v1/keys/$2/(enc|dec)_keys$who" || true)
  [[ "$n" -gt 0 ]] && echo yes
}

printf '# Arnika %s: arnika-1 (sae-a at kme-a) <-> arnika-2 (%s at kme-%s), key interval %s\n---\n' \
  "$(docker exec "$P-arnika-1-1" arnika -version 2>&1 | head -1)" "$SAE_2" "${SAE_2#sae-}" "$INTERVAL"
for _ in $(seq 60); do [[ -n "$(psk arnika-1)" && -n "$(psk arnika-2)" ]] && break; sleep 1; done
check '01: arnika-1 set a PSK from kme-a' "$( [[ -n "$(psk arnika-1)" ]] && echo yes)" yes
check "02: arnika-2 set a PSK from kme-${SAE_2#sae-}" "$( [[ -n "$(psk arnika-2)" ]] && echo yes)" yes
first=$(same_psk)
check '03: both ends hold the same PSK' "${first:+same}" same
sleep $((${INTERVAL%s} + 2))
next=$(same_psk)
check "04: after $INTERVAL: a new PSK, again the same on both ends" "$( [[ -n "$next" && "$next" != "$first" ]] && echo rotated)" rotated
check '05: the tunnel carries traffic (ping 172.16.0.2 over wg0)' \
  "$(docker exec "$P-arnika-1-1" ping -c 3 -W 2 -I wg0 172.16.0.2 >/dev/null 2>&1 && echo ok)" ok
check "06: kme-a served ETSI 014 keys for $SAE_2 to ${TLS:+CN=}sae-a" "$(served kms-a "$SAE_2" sae-a)" yes
check "07: kme-${SAE_2#sae-} served ETSI 014 keys for sae-a to ${TLS:+CN=}$SAE_2" "$(served "$KME_2" sae-a "$SAE_2")" yes
if [[ "$SAE_2" != sae-b ]]; then # the keys crossed the interworking node b ─ c
  check '08: kme-b and kme-c passed the keys on with ETSI 020 (ext_keys: HTTP 202)' \
    "$( (docker logs "$P-kms-b-1"; docker logs "$P-kms-c-1") 2>&1 | grep -qE '\[ETSI020\] ext_keys: .* HTTP 202' && echo yes)" yes
fi
finish
