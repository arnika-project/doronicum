#!/bin/bash
# wait.sh <KMS URL>...: until each answers GET /capabilities with 200 (30 s each), over any
# transport of ci/http.sh (CLIENT_CERTS for https, PSK_ID/PSK_FILE for psk://).
source "$(dirname "$0")/http.sh"
for url; do
  for _ in $(seq 30); do [[ "$(req GET "${url%/}/capabilities" | status)" == 200 ]] && continue 2; sleep 1; done
  echo "wait.sh: $url did not answer" >&2
  exit 1
done
