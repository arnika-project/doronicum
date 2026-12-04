#!/bin/bash
# HISTORIC: the PKI tool is qkdpki (cmd/qkdpki, docs/QKDPKI.md); make pki runs "qkdpki setup",
# which takes the same arguments. This script stays as the openssl reference: what each step does
# in shell commands. It still works on the same directory.
#
# PKI for the mTLS front end (caddy/Caddyfile.mtls) and the devices that talk to it.
#
#   pki/gen-pki.sh [ARG ...]   writes everything to pki/certs/ ($PKI_DIR)
#
#   default ARGs: CONSA kme-a kme-b kme-c kme-d (KME certs, single node and 4 nodes)
#                 client:CONSA client:CONSB client:sae-a ... client:sae-d (SAE certs)
#
#   <kme-id>=<ip>[,<ip>...]   KME cert: server-<kme-id>.crt/.key (leaf + CA); server cert of its
#                             Caddy and client cert for ETSI GS QKD 020 calls to other KMEs
#   client:<name>             client cert: client-<name>.crt/.key/.enc.key/.p12 (CN=<name>)
#   csr:<file>                sign a CSR generated on the device as client cert (RSA >= 2048 or EC >= 256 bits)
#   psk:<identity>            TLS-PSK key for SKIP clients without certificates: a line identity:hexkey
#                             (32 random bytes) in psk.txt, kept if the identity is there already
#
# ETSI 014 identifies the calling SAE by its certificate: the client cert CN is the SAE ID.
# SKIP has no client identity; any cert from this CA will do.
#
# Always present in $PKI_DIR:
#   ca.crt / ca.key                       CA, REUSED if present (devices already trust it)
#   client.crt / client.key / client.p12  shared test client (CN=SAE), for SKIP and health checks
#
# Device rules baked in:
#   * Some clients validate the KME by the server cert CN, which must equal the KME ID.
#   * Others (Go clients such as arnika) validate the IP SAN against the address they dial.
#   * The CA needs basicConstraints CA:TRUE + keyUsage keyCertSign + subjectKeyIdentifier
#     or some clients refuse it.
#   * Server certs carry the CA after the leaf, like real KMEs: devices can pull the CA from
#     the handshake (openssl s_client -showcerts).
#   * .p12 bundles: 3DES/SHA1 PBE, non-empty password, CA included. Some devices reject a
#     bundle without the self-signed root and cannot import a bare PEM key.
#   * Re-minting the CA breaks every device that imported it: delete ca.* explicitly to rotate.
#   * Some clients pin the KME server cert itself, so a valid server-<kme-id>.crt with the same
#     names is kept; delete it to re-issue. Client certs are re-issued (the CA vouches for them).
#   * Leaves end before the CA does: a leaf outliving its issuer is rejected by some validators.
#   * <name>.enc.key: the key as PKCS#8, AES-256-CBC/PBKDF2 encrypted with the .p12 password,
#     for clients that only import encrypted keys or only FIPS-approved algorithms.
#   * Device clocks must be right (NTP): certificates are valid from the moment they are issued.
set -euo pipefail

PKI_DIR="${PKI_DIR:-$(cd "$(dirname "$0")" && pwd)/certs}"
DAYS="${DAYS:-3650}"
P12_PASS="${P12_PASS:-changeme}"
SUBJ="${SUBJ:-/O=doronicum/OU=KMS}"
CLIENT_EXT="keyUsage=digitalSignature
extendedKeyUsage=clientAuth"
[[ $# -gt 0 ]] || set -- CONSA kme-a kme-b kme-c kme-d client:CONSA client:CONSB client:sae-a client:sae-b client:sae-c client:sae-d

# Resolve CSR paths before changing directory.
args=()
for arg in "$@"; do
  [[ "$arg" == csr:* ]] && arg="csr:$(cd "$(dirname "${arg#csr:}")" && pwd)/$(basename "${arg#csr:}")"
  args+=("$arg")
done

mkdir -p "$PKI_DIR"
cd "$PKI_DIR"
umask 077

if [[ -f ca.crt && -f ca.key ]]; then
  echo "=== reusing CA: $(openssl x509 -in ca.crt -noout -subject)"
else
  echo "=== new CA"
  openssl req -x509 -new -nodes -newkey rsa:4096 -keyout ca.key -out ca.crt -days "$DAYS" -sha256 \
    -subj "$SUBJ/CN=doronicum KMS CA" \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -addext "subjectKeyIdentifier=hash"
fi

# Leaves end with the CA at the latest: the CA is reused, and a leaf outliving its issuer is
# rejected by some validators (and useless to all once the CA expires).
ca_end=$(openssl x509 -in ca.crt -noout -enddate | cut -d= -f2)
ca_end=$(date -u -d "$ca_end" +%s 2>/dev/null || date -u -j -f '%b %e %T %Y %Z' "$ca_end" +%s)
LEAF_DAYS=$(( (ca_end - $(date -u +%s)) / 86400 - 1 ))
(( LEAF_DAYS < DAYS )) || LEAF_DAYS=$DAYS
(( LEAF_DAYS > 0 )) || { echo "CA expired: delete $PKI_DIR/ca.* to rotate" >&2; exit 1; }

issue() { # $1=basename (signs $1.csr) $2=extensions
  printf '%s\n' "basicConstraints=CA:FALSE" "subjectKeyIdentifier=hash" \
    "authorityKeyIdentifier=keyid,issuer" "$2" > "$1.ext"
  openssl x509 -req -in "$1.csr" -CA ca.crt -CAkey ca.key -CAcreateserial \
    -out "$1.crt" -days "$LEAF_DAYS" -sha256 -extfile "$1.ext"
  rm -f "$1.csr" "$1.ext"
}

sign() { # $1=basename $2=CN $3=extensions
  openssl req -new -nodes -newkey rsa:2048 -keyout "$1.key" -out "$1.csr" -subj "$SUBJ/CN=$2"
  openssl pkcs8 -topk8 -v2 aes-256-cbc -in "$1.key" -out "$1.enc.key" -passout "pass:$P12_PASS"
  issue "$1" "$3"
}

keep() { # $1=cert $2=subject $3=SAN as openssl prints it: issued by our CA, same names, 30+ days left
  [[ -f "$1" ]] && openssl x509 -in "$1" -noout -checkend 2592000 >/dev/null &&
    [[ "$(openssl x509 -in "$1" -noout -subject -nameopt compat)" == "subject=$2" ]] &&
    [[ "$(openssl x509 -in "$1" -noout -ext subjectAltName | sed -n '2s/^ *//p')" == "$3" ]] &&
    openssl verify -CAfile ca.crt "$1" >/dev/null 2>&1
}

p12() { # $1=basename $2=friendly name
  openssl pkcs12 -export -inkey "$1.key" -in "$1.crt" -certfile ca.crt -name "$2" -out "$1.p12" \
    -passout "pass:$P12_PASS" -keypbe PBE-SHA1-3DES -certpbe PBE-SHA1-3DES -macalg sha1
}

for arg in "${args[@]}"; do
  case "$arg" in
    client:*)
      name="${arg#client:}"
      echo "=== client-$name  CN=$name"
      sign "client-$name" "$name" "$CLIENT_EXT"
      p12 "client-$name" "$name"
      ;;
    csr:*)
      csr="${arg#csr:}" base="$(basename "${csr%.*}")"
      openssl req -in "$csr" -noout -verify
      bits=$(openssl req -in "$csr" -noout -text | sed -n 's/.*Public-Key: (\([0-9]*\) bit.*/\1/p')
      min=2048; openssl req -in "$csr" -noout -text | grep -q id-ecPublicKey && min=256
      (( bits >= min )) || { echo "refusing $csr: $bits-bit key, minimum $min; generate a stronger key on the device" >&2; exit 1; }
      echo "=== $base.crt from CSR $(openssl req -in "$csr" -noout -subject)"
      cp "$csr" "$base.csr"
      issue "$base" "$CLIENT_EXT"
      echo "    on the device: trust ca.crt, then import $base.crt"
      ;;
    psk:*)
      id="${arg#psk:}"
      [[ "$id" != *:* && -n "$id" ]] || { echo "refusing psk:$id: identity must be non-empty and without ':'" >&2; exit 1; }
      key=$(awk -F: -v id="$id" '$1 == id { print $2; exit }' psk.txt 2>/dev/null || true)
      if [[ -n "$key" ]]; then echo "=== psk $id  kept"; else
        key=$(openssl rand -hex 32); echo "$id:$key" >> psk.txt; echo "=== psk $id  new"; fi
      echo "    on the device: PSK identity $id, key (hex) $key"
      ;;
    *)
      kme="${arg%%=*}" ips=""
      [[ "$arg" == *=* ]] && ips="${arg#*=}"
      san="DNS:$kme,DNS:localhost,IP:127.0.0.1"
      for ip in ${ips//,/ }; do [[ "$ip" == 127.0.0.1 ]] || san+=",IP:$ip"; done
      want="${san//IP:/IP Address:}"
      if keep "server-$kme.crt" "$SUBJ/CN=$kme" "${want//,/, }"; then
        echo "=== server-$kme  kept (clients may pin it; delete it to re-issue)"
        continue
      fi
      echo "=== server-$kme  CN=$kme  SAN=$san"
      sign "server-$kme" "$kme" "keyUsage=digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth,clientAuth
subjectAltName=$san"
      cat ca.crt >> "server-$kme.crt"
      ;;
  esac
done

if [[ ! -f client.crt ]]; then
  echo "=== client (SAE)"
  sign client SAE "$CLIENT_EXT"
fi
p12 client SAE
rm -f ca.srl
chmod 644 ./*.crt # certs are public; keys and p12 stay 600

for crt in client*.crt server-*.crt; do openssl verify -CAfile ca.crt "$crt"; done
echo "PKI in $PKI_DIR (.p12 and .enc.key password: $P12_PASS)"
