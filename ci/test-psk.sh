#!/bin/bash
# SKIP over TLS-PSK (PSK_LISTEN, build tag tlsx): the SKIP key flow of one pair of Key Providers
# with a pre-shared key instead of certificates. openssl s_client is the client (curl has no TLS-PSK).
#   make up PSK=1; make test-psk
#   KMS=psk://127.0.0.1:8448 PEER_KMS=psk://127.0.0.1:8449 PSK_FILE=pki/certs/psk.txt PSK_ID=skip-client \
#     LOCAL=alice REMOTE=bob bash ci/test-psk.sh
set -eu
KMS="${KMS:-psk://127.0.0.1:8448}"
source "$(dirname "$0")/lib.sh"
# psk_get <psk:// URL> [hex key] [cipher]: "HTTP <code>" and the body of a GET over TLS 1.2 PSK
psk_get() {
  local r
  printf '[CMD] (PSK %s, %s) GET %s\n' "$PSK_ID" "${3:-$PSK_CIPHER}" "$1" >&2
  r=$(psk_req GET "$1" '' "${2:-}" "${3:-}")
  printf 'HTTP %s\n%s\n' "$(status <<< "$r")" "$(body <<< "$r")"
}
LOCAL="${LOCAL:-alice}" REMOTE="${REMOTE:-bob}"
PEER_KMS="${PEER_KMS:-psk://127.0.0.1:8449}"
[[ -n "$(psk_key)" ]] || { printf 'ERROR: no key for %s in %s (qkdpki psk %s)\n' "$PSK_ID" "$PSK_FILE" "$PSK_ID" >&2; exit 1; }

printf '# local KP %s at %s, peer KP %s at %s, PSK identity %s\n---\n' "$LOCAL" "$KMS" "$REMOTE" "$PEER_KMS" "$PSK_ID"
r=$(psk_get "$KMS/capabilities")
check '01: GET /capabilities over TLS 1.2 DHE-PSK-AES256-CBC-SHA384 (SKIP Table 1)' "$(head -1 <<< "$r")" 'HTTP 200'
check '02: localSystemID' "$(json_field localSystemID <<< "$r")" "$LOCAL"
r=$(psk_get "$KMS/capabilities" "" DHE-PSK-AES256-CBC-SHA)
check '03: GET /capabilities over TLS 1.2 DHE-PSK-AES256-CBC-SHA (SKIP Table 1)' "$(head -1 <<< "$r")" 'HTTP 200'

r=$(psk_get "$KMS/key?remoteSystemID=$REMOTE")
check '04: GET /key at the local KP' "$(head -1 <<< "$r")" 'HTTP 200'
KEY_ID=$(json_field keyId <<< "$r") KEY=$(json_field key <<< "$r")
r=$(psk_get "$PEER_KMS/key/$KEY_ID?remoteSystemID=$LOCAL")
check "05: GET /key/$KEY_ID at the peer KP: the same key" "$(json_field key <<< "$r")" "$KEY"
check '06: GET /key/{keyId} again, zeroized after delivery (expect 400)' \
  "$(psk_get "$PEER_KMS/key/$KEY_ID?remoteSystemID=$LOCAL" | head -1)" 'HTTP 400'

check '07: ETSI 014 over TLS-PSK (expect 404: ETSI 014 needs certificates)' \
  "$(psk_get "$KMS/api/v1/keys/sae-b/status" | head -1)" 'HTTP 404'
check '08: KME-internal path over TLS-PSK (expect 404)' "$(psk_get "$KMS/link/v1/keys" | head -1)" 'HTTP 404'
check '09: wrong PSK: handshake refused, no HTTP answer' \
  "$(psk_get "$KMS/capabilities" 00112233445566778899aabbccddeeff | head -1)" 'HTTP 000'
finish
