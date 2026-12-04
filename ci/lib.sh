# Shared helpers for ci/test-*.sh (sourced, not executed).
#   KMS           server root URL, e.g. http://127.0.0.1:8081 (kms-a), https://127.0.0.1:8444 (TLS)
#                 or psk://127.0.0.1:8448 (TLS-PSK); the transports: ci/http.sh
#   CURL_OPTS     extra curl flags, e.g. -k
#   CLIENT_CERTS  mTLS: directory with ca.crt and <identity>.crt/.key (pki/certs); calls are
#                 made "as" an identity, client-<SAE> for ETSI (CN = SAE ID), client for SKIP
source "$(dirname "${BASH_SOURCE[0]}")/http.sh"
KMS="${KMS:-http://127.0.0.1:8081}"
KMS="${KMS%/}"
PASS=0
FAIL=0

printf '# %s against %s, started at %s\n---\n' "$(basename "$0")" "$KMS" "$(date '+%Y-%m-%d %H:%M:%S')"

# Every case ends with one line "[PASS] <label>" or "[FAIL] <label>: <why>" (ci/report.sh lists them).

# run_case <label> <method> <url> <json body or ''> [expected status, default any 2xx]
run_case() {
  local label="$1" method="$2" url="$3" data="$4" expected="${5:-}" response code body ok=false
  printf '%s\n' "$label"
  if [[ "$url" == psk://* ]]; then # openssl s_client, see ci/http.sh
    printf '[CMD] (PSK %s, %s) %s %s %s\n' "$PSK_ID" "$PSK_CIPHER" "$method" "$url" "$data"
  elif [[ -n "$data" ]]; then
    printf '[CMD] (as %s) curl -sS -X %s '\''%s'\'' -H "Content-Type: application/json" -d '\''%s'\''\n' "$AS" "$method" "$url" "$data"
  else
    printf '[CMD] (as %s) curl -sS -X %s '\''%s'\''\n' "$AS" "$method" "$url"
  fi
  response=$(req "$method" "$url" "$data")
  code="${response##*$'\n'}"
  body="${response%$'\n'"$code"}"
  if [[ -n "$expected" ]]; then
    [[ "$code" -eq "$expected" ]] && ok=true
  else
    [[ "$code" -ge 200 && "$code" -lt 300 ]] && ok=true
  fi
  printf '%s\n%s\n' "HTTP $code" "$body"
  if $ok; then PASS=$((PASS + 1)); printf '[PASS] %s\n---\n' "$label"
  else FAIL=$((FAIL + 1)); printf '[FAIL] %s: expected %s, got %s\n---\n' "$label" "${expected:-2xx}" "$code"; fi
}

# check <label> <got> <want>: a test case on a value instead of an HTTP status
check() {
  if [[ -n "$2" && "$2" == "$3" ]]; then PASS=$((PASS + 1)); printf '[PASS] %s\n---\n' "$1"
  else FAIL=$((FAIL + 1)); printf "[FAIL] %s: '%s' != '%s'\n---\n" "$1" "$2" "$3"; fi
}

# json_field <name>: first string value of "name" from stdin
json_field() { sed -n "s/.*\"$1\":\"\\([^\"]*\\)\".*/\\1/p"; }

finish() {
  printf '# Finished at %s — %d passed, %d failed\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$PASS" "$FAIL"
  [[ "$FAIL" -eq 0 ]]
}
