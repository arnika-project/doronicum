#!/bin/bash
# SKIP (draft-singh-skip-00) suite for one pair of Key Providers. The local encryptor gets a
# key from its KP, the peer encryptor fetches it by keyId from its own KP (§2, §5).
# Mirrors ci/test-etsi.sh where the protocol has an equivalent ([ETSI nn]); SKIP has no
# request bodies, no "number" and no client identity.
#   KMS=<local KP> LOCAL=<its localSystemID> REMOTE=<peer KP ID> [PEER_KMS=<peer KP, default KMS>] bash ci/test-skip.sh
#   pair (make up), defaults: KMS=http://127.0.0.1:8081 LOCAL=alice PEER_KMS=http://127.0.0.1:8082 REMOTE=bob
#   single process (./build/doronicum): KMS=PEER_KMS=http://127.0.0.1:8080 LOCAL=Alice REMOTE=Bob
set -eu
source "$(dirname "$0")/lib.sh"
LOCAL="${LOCAL:-alice}" REMOTE="${REMOTE:-bob}"
PEER_KMS="${PEER_KMS:-http://127.0.0.1:8082}"
R="remoteSystemID=$REMOTE" # at the local KP: the peer
I="remoteSystemID=$LOCAL"  # at the peer KP: the KP that issued the key

new_key_id() {
  local kid
  kid=$(req GET "$KMS/key?$R" | body | json_field keyId)
  [[ -n "$kid" ]] || { printf 'ERROR: failed to extract keyId from /key response\n' >&2; exit 1; }
  printf '%s' "$kid"
}

printf '# local KP %s at %s, peer KP %s at %s\n---\n' "$LOCAL" "$KMS" "$REMOTE" "$PEER_KMS"
run_case '01: POST /capabilities, GET only (expect 405) [ETSI 01]' 'POST' "$KMS/capabilities" '{}' 405
run_case '02: GET /capabilities [ETSI 02]' 'GET' "$KMS/capabilities" ''
run_case '03: GET /key, default 256 bits [ETSI 04]' 'GET' "$KMS/key?$R" ''
run_case '04: GET /key?size=256 [ETSI 06]' 'GET' "$KMS/key?$R&size=256" ''
run_case '05: POST /key, GET only (expect 405)' 'POST' "$KMS/key?$R" '{}' 405
run_case '06: GET /key?size=512 [ETSI 17]' 'GET' "$KMS/key?$R&size=512" '' 200
run_case '07: GET /key?size=32, size is bits not bytes (expect 400) [ETSI 18]' 'GET' "$KMS/key?$R&size=32" '' 400
run_case '08: GET /key?size=260, not a multiple of 8 (expect 400) [ETSI 31]' 'GET' "$KMS/key?$R&size=260" '' 400
run_case '09: GET /key without remoteSystemID (expect 400) [ETSI 12]' 'GET' "$KMS/key" '' 400
run_case '10: GET /key for an unknown remoteSystemID (expect 400) [ETSI 23]' 'GET' "$KMS/key?remoteSystemID=Mallory" '' 400

KEY_ID=$(new_key_id)
run_case "11: GET /key/$KEY_ID at the peer KP [ETSI 14]" 'GET' "$PEER_KMS/key/$KEY_ID?$I" ''
run_case '12: GET /key/{keyId} again, zeroized after delivery (§4.2.2, expect 400) [ETSI 26]' 'GET' "$PEER_KMS/key/$KEY_ID?$I" '' 400
KEY_ID=$(new_key_id)
run_case "13: GET /key/$(tr a-f A-F <<< "$KEY_ID") uppercase keyId [ETSI 24]" 'GET' "$PEER_KMS/key/$(tr a-f A-F <<< "$KEY_ID")?$I" '' 200
KEY_ID=$(new_key_id)
run_case '14: GET /key/{keyId} without remoteSystemID (expect 400)' 'GET' "$PEER_KMS/key/$KEY_ID" '' 400
run_case '15: GET /key/{keyId} malformed keyId (Table 7, expect 400) [ETSI 22]' 'GET' "$PEER_KMS/key/nothex?$I" '' 400
run_case '16: GET /entropy, default 256 bits' 'GET' "$KMS/entropy" ''
run_case '17: GET /entropy?minentropy=128' 'GET' "$KMS/entropy?minentropy=128" '' 200
run_case '18: GET /entropy?minentropy=7 (expect 400)' 'GET' "$KMS/entropy?minentropy=7" '' 400

# Hard compliance
run_case "19: GET /key?remoteSystemID=$LOCAL, the KP's own ID (expect 400)" 'GET' "$KMS/key?$I" '' 400
run_case '20: GET /key/{keyId} naming the wrong issuing KP (expect 400) [ETSI 30]' 'GET' "$PEER_KMS/key/$KEY_ID?$R" '' 400
run_case '21: GET /key/{keyId} with the right issuing KP after 20, not zeroized by it [ETSI 29]' 'GET' "$PEER_KMS/key/$KEY_ID?$I" '' 200
run_case '22: GET /key/{keyId} never issued (expect 400) [ETSI 22]' 'GET' "$PEER_KMS/key/0100$(printf '0%.0s' {1..28})?$I" '' 400
run_case '23: GET an unknown path (Table 3, expect 404) [ETSI 36]' 'GET' "$KMS/nope" '' 404

finish
