# One request transport for ci/*.sh (sourced): the URL scheme picks it.
#   http://, https://  curl; with CLIENT_CERTS (directory with ca.crt and <identity>.crt/.key) as
#                      client certificate AS (client-<SAE> for ETSI, CN = SAE ID; client for SKIP)
#   psk://host:port    TLS-PSK with openssl s_client (curl has none): TLS 1.2 PSK_CIPHER, identity
#                      PSK_ID with its key from PSK_FILE (identity:hexkey lines, qkdpki psk <id>)
CURL_OPTS="${CURL_OPTS:-}" # word-split on purpose
CLIENT_CERTS="${CLIENT_CERTS:-}"
AS="${AS:-client}"
PSK_ID="${PSK_ID:-skip-client}" PSK_FILE="${PSK_FILE:-$(dirname "${BASH_SOURCE[0]}")/../pki/certs/psk.txt}"
PSK_CIPHER="${PSK_CIPHER:-DHE-PSK-AES256-CBC-SHA384}"

# as <identity>: following requests use client cert <identity> (if CLIENT_CERTS is set)
as() { AS="$1"; }

opts() {
  printf '%s' "$CURL_OPTS"
  [[ -z "$CLIENT_CERTS" ]] || printf ' --cacert %s/ca.crt --cert %s/%s.crt --key %s/%s.key' \
    "$CLIENT_CERTS" "$CLIENT_CERTS" "$AS" "$CLIENT_CERTS" "$AS"
}

psk_key() { awk -F: -v id="$PSK_ID" '$1 == id { print $2; exit }' "$PSK_FILE"; }

# req <method> <url> [json body]: the response body, a newline, the HTTP status (000: no answer)
req() {
  local method="$1" url="$2" data="${3:-}"
  if [[ "$url" == psk://* ]]; then
    psk_req "$method" "$url" "$data"
  elif [[ -n "$data" ]]; then
    curl -sS $(opts) -w $'\n''%{http_code}' -X "$method" "$url" -H 'Content-Type: application/json' -d "$data"
  else
    curl -sS $(opts) -w $'\n''%{http_code}' -X "$method" "$url"
  fi
}

# psk_req <method> <psk://host:port/path> [body] [hex key] [cipher]: as req, over TLS-PSK
psk_req() {
  local rest="${2#psk://}" data="${3:-}" key="${4:-$(psk_key)}" cipher="${5:-$PSK_CIPHER}" resp code
  local hostport="${rest%%/*}" path="/${rest#*/}"
  [[ "$rest" == */* ]] || path=/
  resp=$({
    printf '%s %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n' "$1" "$path" "$hostport"
    [[ -z "$data" ]] || printf 'Content-Type: application/json\r\nContent-Length: %d\r\n' "${#data}"
    printf '\r\n%s' "$data"
  } | openssl s_client -quiet -connect "$hostport" -tls1_2 -cipher "$cipher" -psk_identity "$PSK_ID" -psk "$key" 2>/dev/null | tr -d '\r' || true)
  code=$(sed -n '1s/^HTTP\/1\.1 \([0-9]*\).*/\1/p' <<< "$resp")
  printf '%s\n%s' "$(sed '1,/^$/d' <<< "$resp")" "${code:-000}"
}

# body / status: the parts of a req answer (stdin)
body() { sed '$d'; }
status() { tail -n 1; }
