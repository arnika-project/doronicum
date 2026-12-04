#!/bin/bash
# ETSI GS QKD 014 V1.1.1 suite for one master/backup SAE pair. The master calls status and
# enc_keys at its KME, the backup calls dec_keys at its own KME (§4, Figure 2).
#   KMS=<master's KME> MASTER=<SAE> BACKUP=<SAE> [BACKUP_KMS=<backup's KME, default KMS>] bash ci/test-etsi.sh
#   pair (make up), defaults: KMS=http://127.0.0.1:8081 MASTER=sae-a BACKUP_KMS=http://127.0.0.1:8082 BACKUP=sae-b
#   single process (./build/doronicum): KMS=BACKUP_KMS=http://127.0.0.1:8080 MASTER=CONSA BACKUP=CONSB
#   CLIENT_CERTS=pki/certs: each SAE calls with its own certificate, CN = SAE ID (§5.1)
set -eu
source "$(dirname "$0")/lib.sh"
MASTER="${MASTER:-sae-a}" BACKUP="${BACKUP:-sae-b}"
BACKUP_KMS="${BACKUP_KMS:-http://127.0.0.1:8082}"
M="$KMS/api/v1/keys/$BACKUP"        # master -> its KME: status, enc_keys
S="$BACKUP_KMS/api/v1/keys/$MASTER" # backup -> its KME: dec_keys
UNKNOWN=ffffffff-0100-4000-8000-000000000000

new_key_id() {
  local kid saved="$AS"
  as "client-$MASTER"
  kid=$(req POST "$M/enc_keys" '{"number":1,"size":256}' | body | json_field key_ID)
  as "$saved"
  [[ -n "$kid" ]] || { printf 'ERROR: failed to extract key_ID from enc_keys response\n' >&2; exit 1; }
  printf '%s' "$kid"
}

printf '# master %s at %s, backup %s at %s\n---\n' "$MASTER" "$KMS" "$BACKUP" "$BACKUP_KMS"
as "client-$MASTER"
run_case '01: POST /status, GET only (§5.2, expect 405)' 'POST' "$M/status" '{}' 405
run_case '02: GET /status' 'GET' "$M/status" ''
run_case '03: POST /enc_keys (empty body)' 'POST' "$M/enc_keys" '{}'
run_case '04: GET /enc_keys' 'GET' "$M/enc_keys" ''
run_case '05: POST /enc_keys?number=1&size=256' 'POST' "$M/enc_keys?number=1&size=256" '{}'
run_case '06: GET /enc_keys?number=1&size=256' 'GET' "$M/enc_keys?number=1&size=256" ''
run_case '07: GET /enc_keys?number=2&size=256, two keys' 'GET' "$M/enc_keys?number=2&size=256" '' 200
run_case '08: POST /enc_keys with {"number":1,"size":256}' 'POST' "$M/enc_keys" '{"number":1,"size":256}'
run_case '09: GET /enc_keys with {"number":1,"size":256}' 'GET' "$M/enc_keys" '{"number":1,"size":256}'
run_case '10: POST /enc_keys with {"number":1} (minimum body)' 'POST' "$M/enc_keys" '{"number":1}'
run_case '11: GET /enc_keys with {"number":1} (minimum body)' 'GET' "$M/enc_keys" '{"number":1}'
run_case '12: POST /enc_keys (no body, expect 400)' 'POST' "$M/enc_keys" '' 400
run_case '13: GET /enc_keys (no body)' 'GET' "$M/enc_keys" ''

as "client-$BACKUP"
KEY_ID=$(new_key_id)
run_case "14: GET /dec_keys?key_ID=$KEY_ID" 'GET' "$S/dec_keys?key_ID=$KEY_ID" ''
KEY_ID=$(new_key_id)
run_case "15: POST /dec_keys with {\"key_IDs\":[{\"key_ID\":\"$KEY_ID\"}]}" 'POST' "$S/dec_keys" '{"key_IDs":[{"key_ID":"'"$KEY_ID"'"}]}'

# Request shapes observed from real devices
as "client-$MASTER"
run_case '16: GET /enc_keys?number=3 (device CLI test)' 'GET' "$M/enc_keys?number=3&size=256" '' 200
run_case '17: GET /enc_keys?size=512' 'GET' "$M/enc_keys?size=512" '' 200
run_case '18: GET /enc_keys?size=32, size is bits not bytes (expect 400)' 'GET' "$M/enc_keys?size=32" '' 400
as "client-$BACKUP"
run_case "19: GET /dec_keys with JSON body (IKEv2 firewall)" 'GET' "$S/dec_keys" '{"key_IDs":[{"key_ID":"'"$(new_key_id)"'"}]}' 200
run_case "20: POST /dec_keys?key_ID=... without body" 'POST' "$S/dec_keys?key_ID=$(new_key_id)" '' 200
run_case "21: POST /dec_keys {\"key_IDs\":[\"...\"]} string form" 'POST' "$S/dec_keys" '{"key_IDs":["'"$(new_key_id)"'"]}' 200
run_case '22: GET /dec_keys unknown key_ID (§6.4, expect 400)' 'GET' "$S/dec_keys?key_ID=$UNKNOWN" '' 400
run_case '23: GET /status for unknown SAE (expect 400)' 'GET' "$KMS/api/v1/keys/UNKNOWN/status" '' 400
KEY_ID=$(new_key_id)
run_case "24: GET /dec_keys?key_ID=$(tr a-f A-F <<< "$KEY_ID") uppercase key_ID" 'GET' "$S/dec_keys?key_ID=$(tr a-f A-F <<< "$KEY_ID")" '' 200
run_case '25: POST /link/v1/keys, KME-internal, not reachable through the front end (expect 404 behind Caddy, 400 direct)' 'POST' "$KMS/link/v1/keys" '{}' "${LINK_EXPECT:-400}"

# Hard compliance
run_case '26: GET /dec_keys for a delivered key, removed from the pool (§5.4, expect 400)' 'GET' "$S/dec_keys?key_ID=$KEY_ID" '' 400
K1=$(new_key_id) K2=$(new_key_id)
run_case '27: POST /dec_keys with two key_IDs' 'POST' "$S/dec_keys" '{"key_IDs":[{"key_ID":"'"$K1"'"},{"key_ID":"'"$K2"'"}]}' 200
K1=$(new_key_id)
run_case '28: POST /dec_keys, one known and one unknown key_ID (expect 400)' 'POST' "$S/dec_keys" '{"key_IDs":[{"key_ID":"'"$K1"'"},{"key_ID":"'"$UNKNOWN"'"}]}' 400
run_case '29: GET /dec_keys for the known key of 28, not delivered by the failed request' 'GET' "$S/dec_keys?key_ID=$K1" '' 200
run_case "30: GET /dec_keys naming the backup as master (expect 400)" 'GET' "$BACKUP_KMS/api/v1/keys/$BACKUP/dec_keys?key_ID=$(new_key_id)" '' 400
as "client-$MASTER"
run_case '31: GET /enc_keys?size=260, not a multiple of 8 (§6.2, expect 400)' 'GET' "$M/enc_keys?size=260" '' 400
run_case '32: GET /enc_keys?number=129, above max_key_per_request (expect 400)' 'GET' "$M/enc_keys?number=129" '' 400
run_case '33: POST /enc_keys with extension_mandatory (§6.2, expect 400)' 'POST' "$M/enc_keys" '{"extension_mandatory":[{"abc_route_type":"direct"}]}' 400
run_case '34: POST /enc_keys for additional backup SAEs, max_SAE_ID_count is 0 (expect 400)' 'POST' "$M/enc_keys" '{"additional_slave_SAE_IDs":["X"]}' 400
run_case '35: POST /enc_keys with extension_optional, may be ignored (§6.2)' 'POST' "$M/enc_keys" '{"number":1,"extension_optional":[{"abc_max_age":30000}]}' 200
run_case '36: GET an unknown path (expect 404)' 'GET' "$KMS/api/v1/keys/$BACKUP/nope" '' 404
if [[ -n "$CLIENT_CERTS" ]]; then
  run_case "37: GET /dec_keys as the master, not the backup (§5.4, expect 401)" 'GET' "$S/dec_keys?key_ID=$(new_key_id)" '' 401
  as client
  run_case '38: GET /status with a certificate that names no SAE (§5.1, expect 401)' 'GET' "$M/status" '' 401
fi

finish
