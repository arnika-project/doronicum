#!/bin/bash
# Two QKD networks joined in an interworking node (make up-etsi020):
#
#   alice (a) ══ QKD ══ bob (b) ── ETSI GS QKD 020 ── clara (c) ══ QKD ══ dave (d)
#
# Keys are requested at the origin KME and fetched by ID at the destination KME, for ETSI 014
# and SKIP, in all twelve directions. a ═ b and c ═ d share keys over their QKD link; every other
# pair crosses b ─ c with ETSI 020 ext_keys/ack. Every request names exactly one peer. ETSI calls
# carry the SAE's own client certificate (CN = SAE ID), SKIP calls the shared client certificate
# (or, with psk:// URLs, the TLS-PSK identity; over plain HTTP no client identity at all).
# PROTO=etsi014 or PROTO=skip limits the checks to one protocol (default: both).
# With COMPOSE set (e.g. "docker compose -f docker/compose.yaml -f docker/compose.etsi020.yaml") it also checks the ETSI 020
# logs of bob and clara and that a -> d fails while kms-c is down, then recovers.
set -euo pipefail

KMS_A="${KMS_A:-https://127.0.0.1:8444}" KMS_B="${KMS_B:-https://127.0.0.1:8445}"
KMS_C="${KMS_C:-https://127.0.0.1:8446}" KMS_D="${KMS_D:-https://127.0.0.1:8447}"
SAE_A="${SAE_A:-sae-a}" SAE_B="${SAE_B:-sae-b}" SAE_C="${SAE_C:-sae-c}" SAE_D="${SAE_D:-sae-d}"
SKIP_A="${SKIP_A:-alice}" SKIP_B="${SKIP_B:-bob}" SKIP_C="${SKIP_C:-clara}" SKIP_D="${SKIP_D:-dave}"
D="$(cd "$(dirname "$0")/.." && pwd)"
CLIENT_CERTS="${CLIENT_CERTS-$D/pki/certs}" # empty: no client certificates (plain HTTP)
COMPOSE="${COMPOSE:-}"
PROTO="${PROTO:-both}"
source "$D/ci/http.sh" # KMS_* may be http://, https:// or psk:// URLs

# get / code [identity] <url>: as client cert <identity>, default the shared "client"
get() { if [[ $# -eq 1 ]]; then set -- client "$1"; fi; as "$1"; req GET "$2" | body; }
code() { if [[ $# -eq 1 ]]; then set -- client "$1"; fi; as "$1"; req GET "$2" | status; }
field() { sed -n "s/.*\"$1\":\"\\([^\"]*\\)\".*/\\1/p"; }
check() { if [[ "$2" == "$3" && -n "$2" ]]; then echo "[PASS] $1"; else echo "[FAIL] $1: '$2' != '$3'"; exit 1; fi; }
kms() { local v="KMS_$(tr a-d A-D <<< "$1")"; echo "${!v}"; }
sae() { local v="SAE_$(tr a-d A-D <<< "$1")"; echo "${!v}"; }
skip() { local v="SKIP_$(tr a-d A-D <<< "$1")"; echo "${!v}"; }

# etsi x y: master sae-x calls enc_keys at kms-x for backup sae-y, sae-y calls dec_keys at kms-y
etsi() {
  local x="$1" y="$2" resp id
  resp=$(get "client-$(sae "$x")" "$(kms "$x")/api/v1/keys/$(sae "$y")/enc_keys")
  id=$(field key_ID <<< "$resp")
  check "ETSI $x -> $y$3" "$(get "client-$(sae "$y")" "$(kms "$y")/api/v1/keys/$(sae "$x")/dec_keys?key_ID=$id" | field key)" "$(field key <<< "$resp")"
}

# skip_pair x y: /key at kms-x for system y, /key/{id} at kms-y for system x, then zeroized
skip_pair() {
  local x="$1" y="$2" resp id url
  resp=$(get "$(kms "$x")/key?remoteSystemID=$(skip "$y")")
  id=$(field keyId <<< "$resp")
  url="$(kms "$y")/key/$id?remoteSystemID=$(skip "$x")"
  check "SKIP $x -> $y$3" "$(get "$url" | field key)" "$(field key <<< "$resp")"
  check "SKIP $x -> $y zeroized at kms-$y" "$(code "$url")" 400
}

printf '# test-net.sh: twelve directions of a ═ b ─ c ═ d (%s), %s %s %s %s\n' "$PROTO" "$KMS_A" "$KMS_B" "$KMS_C" "$KMS_D"
for pair in ab ba cd dc bc cb ac ca bd db ad da; do
  x="${pair:0:1}" y="${pair:1:1}" note=" (ETSI 020 b -> c)"
  case "$pair" in ab | ba | cd | dc) note=" (QKD link)" ;; cb | ca | db | da) note=" (ETSI 020 c -> b)" ;; esac
  [[ "$PROTO" == skip ]] || etsi "$x" "$y" "$note"
  [[ "$PROTO" == etsi014 ]] || skip_pair "$x" "$y" "$note"
done

if [[ "$PROTO" == skip ]]; then
  FROM="$SKIP_A" TO="$SKIP_D"
  new_ad() { get "$KMS_A/key?remoteSystemID=$SKIP_D"; }
  code_ad() { code "$KMS_A/key?remoteSystemID=$SKIP_D"; }
  code_ab() { code "$KMS_A/key?remoteSystemID=$SKIP_B"; }
  again_ad() { skip_pair a d "$1"; }
  check "SKIP capabilities at kms-a: every reachable KP" "$(get "$KMS_A/capabilities" | sed -n 's/.*"remoteSystemID":\[\(.*\)\].*/\1/p')" "\"$SKIP_B\",\"$SKIP_C\",\"$SKIP_D\""
else
  FROM="$SAE_A" TO="$SAE_D"
  code_ad() { code "client-$SAE_A" "$KMS_A/api/v1/keys/$SAE_D/enc_keys"; }
  code_ab() { code "client-$SAE_A" "$KMS_A/api/v1/keys/$SAE_B/enc_keys"; }
  again_ad() { etsi a d "$1"; }
  check "status at kms-a for $SAE_D: target KME" "$(get "client-$SAE_A" "$KMS_A/api/v1/keys/$SAE_D/status" | field target_KME_ID)" kme-d
fi

if [[ -n "$COMPOSE" ]]; then
  log_b=$($COMPOSE logs kms-b) log_c=$($COMPOSE logs kms-c) # not piped into grep -q: SIGPIPE + pipefail
  grep -q "\[ETSI020\] ext_keys: .* $FROM -> $TO to kme-c: HTTP 202" <<< "$log_b" && echo "[PASS] kms-b sent ext_keys a -> d to kme-c" || { echo "[FAIL] no ext_keys in kms-b log"; exit 1; }
  grep -q "\[ETSI020\] ext_keys: .* $FROM -> $TO from kme-b (asynchronous)" <<< "$log_c" && echo "[PASS] kms-c accepted ext_keys a -> d from kme-b" || { echo "[FAIL] no ext_keys in kms-c log"; exit 1; }
  grep -q "\[ETSI020\] ack: relayed" <<< "$log_c" && echo "[PASS] kms-c acknowledged: relayed" || { echo "[FAIL] no ack in kms-c log"; exit 1; }

  $COMPOSE stop -t 1 kms-c >/dev/null 2>&1
  check "a -> d while kms-c is down: the key request fails" "$(code_ad)" 503
  check "a -> b still works while kms-c is down" "$(code_ab)" 200
  $COMPOSE start kms-c >/dev/null 2>&1
  for _ in $(seq 30); do [[ "$(code "$KMS_C/capabilities")" == 200 ]] && break; sleep 1; done
  again_ad " after kms-c is back"
fi
echo "# two QKD networks, ETSI GS QKD 020 interworking ($PROTO): all checks passed"
