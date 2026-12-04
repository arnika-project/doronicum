#!/bin/bash
# ETSI GS QKD 020 V1.1.1 suite against one interworking KME, called by its interop peer.
# Keys handed over are fetched at the target's KME: with ETSI GS QKD 014 dec_keys (PROTO=etsi014,
# default; initiator and target are SAEs) or SKIP /key/{keyId} (PROTO=skip; they are SKIP KPs).
#   KMS=<ETSI 020 URL of the KME under test> PEER=<calling KME> INITIATOR=<SAE behind the caller>
#   TARGET=<SAE reached through the KME under test> TARGET_KMS=<SAE URL of the target's KME>
#   BACK=<SAE behind the caller, for the routing-back case> CLIENT_CERTS=pki/certs bash ci/test-etsi020.sh
#   make up-etsi020: KMS=https://127.0.0.1:9446 (kme-c) PEER=kme-b TARGET_KMS=https://127.0.0.1:8447,
#                    INITIATOR/TARGET/BACK sae-b/sae-d/sae-a or, with PROTO=skip, bob/dave/alice
set -eu
source "$(dirname "$0")/lib.sh"
PROTO="${PROTO:-etsi014}"
if [[ "$PROTO" == skip ]]; then
  INITIATOR="${INITIATOR:-bob}" TARGET="${TARGET:-dave}" BACK="${BACK:-alice}"
else
  INITIATOR="${INITIATOR:-sae-b}" TARGET="${TARGET:-sae-d}" BACK="${BACK:-sae-a}"
fi
PEER="${PEER:-kme-b}"
TARGET_KMS="${TARGET_KMS:-https://127.0.0.1:8447}"
API="$KMS/kmapi/v1"

uuid() { local h; h=$(od -An -tx1 -N16 /dev/urandom | tr -d ' \n'); printf '%s-%s-4%s-8%s-%s' "${h:0:8}" "${h:8:4}" "${h:13:3}" "${h:17:3}" "${h:20:12}"; }
value() { head -c 32 /dev/urandom | base64; }
# container <key_id> <value> [target] [extra JSON members]
container() { printf '{"keys":[{"key_id":"%s","value":"%s"}],"initiator_sae_id":"%s","target_sae_ids":["%s"]%s}' "$1" "$2" "$INITIATOR" "${3:-$TARGET}" "${4:-}"; }
hex() { base64 -d | od -An -tx1 | tr -d ' \n'; }
# fetch <key_id>: the target fetches the key at its KME; prints the key in hex
fetch() {
  local saved="$AS"
  if [[ "$PROTO" == skip ]]; then # keyId = the UUID's 128 bits in hex
    as client; req GET "$TARGET_KMS/key/$(tr -d - <<< "$1")?remoteSystemID=$INITIATOR" | body | json_field key
  else
    as "client-$TARGET"; req GET "$TARGET_KMS/api/v1/keys/$INITIATOR/dec_keys?key_ID=$1" | body | json_field key | hex
  fi
  as "$saved"
}
FETCH="ETSI 014 dec_keys" && [[ "$PROTO" == skip ]] && FETCH="SKIP /key/{keyId}"

printf '# %s calls %s; keys %s -> %s, fetched at %s\n---\n' "$PEER" "$KMS" "$INITIATOR" "$TARGET" "$TARGET_KMS"
as "server-$PEER"
run_case '01: GET /kmapi/versions (§5.2)' 'GET' "$KMS/kmapi/versions" ''
run_case '02: POST /kmapi/versions (expect 405)' 'POST' "$KMS/kmapi/versions" '{}' 405
K1=$(uuid) V1=$(value)
run_case '03: POST ext_keys, synchronous mode (no ack_callback_url, §6.2.3.1)' 'POST' "$API/ext_keys" "$(container "$K1" "$V1")" 200
check "04: $TARGET gets the handed-over key with $FETCH" "$(fetch "$K1")" "$(hex <<< "$V1")"
run_case '05: POST ext_keys, asynchronous mode (expect 202, ack follows to the callback)' 'POST' "$API/ext_keys" "$(container "$(uuid)" "$(value)" "$TARGET" ",\"ack_callback_url\":\"https://$PEER:9445/kmapi/v1/ext_keys/ack\"")" 202
run_case '06: POST ext_keys without target_sae_ids (expect 400)' 'POST' "$API/ext_keys" "{\"keys\":[{\"key_id\":\"$(uuid)\",\"value\":\"$(value)\"}],\"initiator_sae_id\":\"$INITIATOR\"}" 400
run_case '07: POST ext_keys, key_id not a UUID (expect 400)' 'POST' "$API/ext_keys" "$(container nope "$(value)")" 400
run_case '08: POST ext_keys, value not base64 (expect 400)' 'POST' "$API/ext_keys" "$(container "$(uuid)" 'not base64!')" 400
run_case '09: POST ext_keys for an unknown target SAE (expect 400 key routing error)' 'POST' "$API/ext_keys" "$(container "$(uuid)" "$(value)" sae-unknown)" 400
run_case "10: POST ext_keys for $BACK, routed back to the caller (expect 400 invalid_routing)" 'POST' "$API/ext_keys" "$(container "$(uuid)" "$(value)" "$BACK")" 400
run_case '11: POST ext_keys with an http:// ack_callback_url (§7.1, expect 400)' 'POST' "$API/ext_keys" "$(container "$(uuid)" "$(value)" "$TARGET" ',"ack_callback_url":"http://x/ack"')" 400
run_case '12: POST ext_keys with two target SAEs (expect 503 no_route_multiple_targets)' 'POST' "$API/ext_keys" "{\"keys\":[{\"key_id\":\"$(uuid)\",\"value\":\"$(value)\"}],\"initiator_sae_id\":\"$INITIATOR\",\"target_sae_ids\":[\"$TARGET\",\"$BACK\"]}" 503
run_case '13: POST ext_keys with extension_mandatory (expect 503)' 'POST' "$API/ext_keys" "$(container "$(uuid)" "$(value)" "$TARGET" ',"extension_mandatory":{"E32473_route_type":"direct"}')" 503
K2=$(uuid)
run_case '14: POST ext_keys, synchronous, key to void next' 'POST' "$API/ext_keys" "$(container "$K2" "$(value)")" 200
run_case '15: POST ext_keys/void, synchronous (§6.4)' 'POST' "$API/ext_keys/void" "{\"key_ids\":[\"$K2\"],\"initiator_sae_id\":\"$INITIATOR\",\"target_sae_ids\":[\"$TARGET\"]}" 200
check "16: $TARGET does not get the voided key" "[$(fetch "$K2")]" "[]"
run_case '17: POST ext_keys/void without key_ids or all_confirmation (expect 400)' 'POST' "$API/ext_keys/void" "{\"key_ids\":[],\"initiator_sae_id\":\"$INITIATOR\",\"target_sae_ids\":[\"$TARGET\"]}" 400
run_case '18: POST ext_keys/ack for unknown keys (expect 400 key not present)' 'POST' "$API/ext_keys/ack" "[{\"key_id_container\":[{\"key_id\":\"$(uuid)\"}],\"ack_status\":\"relayed\",\"initiator_sae_id\":\"$INITIATOR\",\"target_sae_ids\":[\"$TARGET\"]}]" 400
run_case '19: POST ext_keys/ack, not an ack (expect 400 ack not understood)' 'POST' "$API/ext_keys/ack" '{}' 400
run_case '20: GET an unknown /kmapi path (expect 404)' 'GET' "$KMS/kmapi/v2/ext_keys" '' 404
as "client-sae-b"
run_case '21: POST ext_keys with an SAE certificate (§4.3, expect 401)' 'POST' "$API/ext_keys" "$(container "$(uuid)" "$(value)")" 401
if [[ -n "$CLIENT_CERTS" ]]; then
  as "server-$PEER"
  check '22: TLS 1.2 refused (§4.3: TLS 1.3 or higher)' "$(curl -s -o /dev/null -w '%{http_code}' --tls-max 1.2 $(opts) "$KMS/kmapi/versions" || true)" 000
fi
if [[ "$TARGET_KMS" != http://* ]]; then # the plain HTTP port serves ETSI 020 for bring-up
  as client
  check '23: the SAE port does not serve ETSI 020 (expect 404)' "$(req GET "$TARGET_KMS/kmapi/versions" | status)" 404
fi

finish
