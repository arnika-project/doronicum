# doronicum: the KMS manual

doronicum is one static binary per KME, configured by environment variables only, with no container, proxy or library needed. This manual covers running it natively on Linux, macOS or FreeBSD, from a single process for a first look to two QKD networks joined over ETSI GS QKD 020, with the certificates from `qkdpki`. Running the same setups with Docker, and doronicum's own test suites, are in the [README](../README.md#with-docker-setups-and-test-suites) and [TESTING.md](TESTING.md).

In a hurry: [QUICKSTART.md](QUICKSTART.md) has the same first steps as copy-and-paste blocks. Every example below was run as shown, on one host with `127.0.0.1`. On several hosts, replace `127.0.0.1` with each host's address.

- [doronicum: the KMS manual](#doronicum-the-kms-manual)
  - [1. Install](#1-install)
    - [Release archives](#release-archives)
    - [From source](#from-source)
    - [What it runs on](#what-it-runs-on)
  - [2. A first look: one process](#2-a-first-look-one-process)
  - [3. Certificates: qkdpki](#3-certificates-qkdpki)
  - [4. A pair over mutual TLS](#4-a-pair-over-mutual-tls)
  - [5. SKIP over TLS-PSK](#5-skip-over-tls-psk)
  - [6. Two QKD networks over ETSI GS QKD 020](#6-two-qkd-networks-over-etsi-gs-qkd-020)
  - [7. Interconnecting with another KMS over ETSI GS QKD 020](#7-interconnecting-with-another-kms-over-etsi-gs-qkd-020)
    - [Step 1: agree on the values](#step-1-agree-on-the-values)
    - [Step 2: certificates](#step-2-certificates)
    - [Step 3: the topology](#step-3-the-topology)
    - [Step 4: start your interworking KME](#step-4-start-your-interworking-kme)
    - [Step 5: check the connection, both ways](#step-5-check-the-connection-both-ways)
    - [Step 6: a key in each direction](#step-6-a-key-in-each-direction)
    - [When it fails](#when-it-fails)
  - [8. Connecting an encryptor](#8-connecting-an-encryptor)
  - [9. Configuration](#9-configuration)
  - [10. Logs, debugging and faults](#10-logs-debugging-and-faults)
  - [11. FIPS 140-3](#11-fips-140-3)
  - [12. Troubleshooting](#12-troubleshooting)
  - [13. Post-quantum cryptography](#13-post-quantum-cryptography)

---

## 1. Install

### Release archives

Every release carries static binaries for Linux, macOS and FreeBSD on amd64 and arm64, one archive each, plus `SHA256SUMS`:

| Archive | Binary | For |
| --- | --- | --- |
| `doronicum-<version>-<os>-<arch>.tar.gz` | `doronicum-<os>-<arch>` | built-in TLS on Go's crypto/tls: ETSI 014 and SKIP over mutual TLS, ETSI 020 |
| `doronicum-tlsx-<version>-<os>-<arch>.tar.gz` | `doronicum-tlsx-<os>-<arch>` | the same, plus tlsx: SKIP over TLS-PSK (`PSK_LISTEN`) and `TLS_IMPL=tlsx` |
| `doronicum-fips-<version>-<os>-<arch>.tar.gz` | `doronicum-fips-<os>-<arch>` | the CMVP-certified Go Cryptographic Module v1.0.0, FIPS 140-3 mode on (§11) |
| `qkdpki-<version>-<os>-<arch>.tar.gz` | `qkdpki-<os>-<arch>` | the PKI tool ([QKDPKI.md](QKDPKI.md)) |

```bash
sha256sum -c SHA256SUMS --ignore-missing          # macOS: shasum -a 256 -c SHA256SUMS --ignore-missing
tar -xzf doronicum-v0.0.6-linux-amd64.tar.gz
tar -xzf qkdpki-v0.0.6-linux-amd64.tar.gz
sudo install doronicum-linux-amd64 /usr/local/bin/doronicum
sudo install qkdpki-linux-amd64 /usr/local/bin/qkdpki
```

The examples below call them `doronicum` and `qkdpki`. Install `doronicum-tlsx-…` as `doronicum-tlsx` for §5.

<!-- source:begin -->
### From source

Go (the version in `go.mod`):

```bash
make build                 # build/doronicum
make build TAGS=tlsx       # with tlsx (TLS-PSK, TLS_IMPL=tlsx)
make build FIPS=1          # FIPS 140-3 build
make qkdpki                # build/qkdpki
make dist VERSION=v0.0.6   # every release archive in build/dist/
```

Without make: `CGO_ENABLED=0 go build -o doronicum .` and `go build -o qkdpki ./cmd/qkdpki`.
<!-- source:end -->

### What it runs on

Linux, macOS and FreeBSD on amd64 and arm64, from the release archives; the binaries are static and need no libraries. doronicum needs no configuration file and takes no command-line arguments, except `doronicum seed`, which prints a new `KEY_SEED`: everything else is an environment variable (§9), and every setting has a default, and it logs to stderr. It keeps every key in memory: a restart forgets all keys that were issued but not yet fetched.

---

## 2. A first look: one process

Without `NODE` or `NETWORK`, one process is both KMEs of a pair: KME ID `CONSA`, SAEs `CONSA` and `CONSB`, SKIP Key Providers `Alice` and `Bob`, plain HTTP. Not for devices on a network (no TLS), but enough to see the protocols work.

![One process: both SAEs and both SKIP Key Providers of a pair talk to the same doronicum over plain HTTP](img/native-single.svg)

```bash
LISTEN=127.0.0.1:8080 doronicum
```

```
======== doronicum KMS simulator v0.0.6 ========
[CONF] listen address=127.0.0.1:8080 (LISTEN)
[WARN] KEY_SEED not set: the built-in default seed 000102030405060708090a0b0c0d0e0f, the same for everyone; keys are predictable (doronicum seed makes a secret one)
[CONF] node=local kme=CONSA SAEs=[CONSA CONSB] SKIP=[Alice Bob]
[CONF] ETSI /api/v1/keys/{SAE}/{enc_keys,dec_keys,status}; SKIP /capabilities /key /key/{keyId} /entropy
```

In a second terminal:

```bash
# ETSI GS QKD 014: CONSA (master) gets a key for CONSB, then CONSB gets the same key by its ID
curl -s http://127.0.0.1:8080/api/v1/keys/CONSB/enc_keys
#  -> {"keys":[{"key_ID":"ffffffff-0100-4…","key":"<base64>"}]}
curl -s "http://127.0.0.1:8080/api/v1/keys/CONSA/dec_keys?key_ID=<key_ID>"
#  -> the same key; a second call answers 400: every key is delivered once

# SKIP: Alice's encryptor gets a key shared with Bob, Bob's encryptor gets it by its keyId
curl -s "http://127.0.0.1:8080/key?remoteSystemID=Bob"
#  -> {"keyId":"0100…","key":"<hex>"}
curl -s "http://127.0.0.1:8080/key/<keyId>?remoteSystemID=Alice"
```

Over plain HTTP there is no client certificate, so doronicum takes the caller to be the SAE of the pair that is not named in the path. `KME_ID`, `SAE_IDS`, `SKIP_LOCAL_ID` and `SKIP_REMOTE_ID` rename them (§9). For TLS on this single process, add `TLS_LISTEN`, `TLS_CERT`, `TLS_KEY` and `TLS_CA` as in §4.

---

## 3. Certificates: qkdpki

Encryptors talk to their KME over mutual TLS: the KME presents a server certificate, the encryptor a client certificate, both from one CA. `qkdpki` makes and maintains them; its manual is [QKDPKI.md](QKDPKI.md).

```bash
qkdpki setup --dir pki kme-a=192.0.2.10 kme-b=192.0.2.11 client:sae-a client:sae-b
qkdpki check --dir pki
```

| File in `pki/` | Where |
| --- | --- |
| `ca.crt` | every KME (`TLS_CA`, `INTEROP_CA`) and every encryptor |
| `server-kme-a.crt`, `server-kme-a.key` | KME kme-a (`TLS_CERT`, `TLS_KEY`); CN `kme-a`, SAN with its address |
| `client-sae-a.p12` (or `.crt` + `.key` / `.enc.key`) | the encryptor that is SAE `sae-a`; CN `sae-a` |
| `psk.txt` | KMEs with `PSK_LISTEN` (§5) |
| `ca.key` | nowhere: keep it on the host that runs `qkdpki` |

Every address an encryptor dials must be in its KME's certificate: `kme-a=<address>[,<address>...]`, later `qkdpki update kme-a --ip <address>`. ETSI GS QKD 014 identifies the calling SAE by the CN of its client certificate, so the CN must be exactly the SAE ID configured at the KME.

---

## 4. A pair over mutual TLS

Two KMEs on one simulated QKD link, the usual point-to-point setup: encryptor A at kme-a, encryptor B at kme-b. Both processes use the same topology (`NETWORK`) and the same link secret (`KEY_SEED`).

**Defaults.** Without `NETWORK`, `NODE=a` and `NODE=b` use a built-in topology for exactly this pair (the file below, without `skip_ids`: the SKIP IDs are then `a` and `b`). Without `KEY_SEED`, both use the built-in seed `000102030405060708090a0b0c0d0e0f`. `LISTEN` defaults to the node's `url`, and `TLS_CERT`, `TLS_KEY`, `TLS_CA` to `pki/certs/server-<KME ID>.crt`, `.key` and `pki/certs/ca.crt`, where a plain `qkdpki setup` puts them. So `NODE=a TLS_LISTEN=127.0.0.1:8444 doronicum` and the same for b is all a test on one host needs ([QUICKSTART.md](QUICKSTART.md)). The built-in seed is public, so anyone can compute its keys: for encryptors, give both KMEs a secret seed of your own, as below.

**What "simulated QKD link" means.** A real QKD link is a fibre between two QKD devices that leaves both ends with the same secret key material; the keys themselves are never sent over a network. doronicum simulates that result, not the fibre: the two KMEs of a link share `KEY_SEED`, and each computes the same key from it and the key ID. **For keys between the two ends of a link, nothing is sent between the KMEs**: no connection, no request, nothing on the network. The KMEs of a link talk to each other only when a key must leave the link, towards another QKD network through an interworking node (§6, §7): then kme-a passes that key to kme-b over the plain HTTP `LISTEN` port (`POST /link/v1/keys`, one-time padded with the link key), standing in for the vendor-internal transport of a real QKD network. In a pair, the `url` entries and the `LISTEN` ports carry no key traffic.

![A native pair: two doronicum processes (one per host), each with its SAE port over mutual TLS and a private plain HTTP port (LISTEN) between the KMEs; same network.json and KEY_SEED](img/native-pair.svg)

`network.json`, the same on both hosts (or leave out `NETWORK` for the built-in pair):

```json
{
  "nodes": [
    { "id": "a", "kme_id": "kme-a", "saes": ["sae-a"], "skip_ids": ["alice"], "url": "http://127.0.0.1:8081" },
    { "id": "b", "kme_id": "kme-b", "saes": ["sae-b"], "skip_ids": ["bob"],   "url": "http://127.0.0.1:8082" }
  ],
  "links": [["a", "b"]]
}
```

```bash
seed=$(doronicum seed)                # once; the same secret KEY_SEED on both KMEs of the link
qkdpki setup --dir pki kme-a=127.0.0.1 kme-b=127.0.0.1 client:sae-a client:sae-b

NETWORK=network.json NODE=a KEY_SEED=$seed LISTEN=127.0.0.1:8081 \
  TLS_LISTEN=:8444 TLS_CERT=pki/server-kme-a.crt TLS_KEY=pki/server-kme-a.key TLS_CA=pki/ca.crt \
  doronicum &
NETWORK=network.json NODE=b KEY_SEED=$seed LISTEN=127.0.0.1:8082 \
  TLS_LISTEN=:8445 TLS_CERT=pki/server-kme-b.crt TLS_KEY=pki/server-kme-b.key TLS_CA=pki/ca.crt \
  doronicum &
```

Test it as the two encryptors would:

```bash
kc() { curl -s --cacert pki/ca.crt --cert pki/$1.crt --key pki/$1.key "${@:2}"; echo; }
# sae-a at kme-a
kc client-sae-a https://127.0.0.1:8444/api/v1/keys/sae-b/enc_keys
# sae-b at kme-b: same key
kc client-sae-b "https://127.0.0.1:8445/api/v1/keys/sae-a/dec_keys?key_ID=<key_ID>"
# SKIP at kme-a (KP alice)
kc client https://127.0.0.1:8444/key?remoteSystemID=bob
```

| Setting | Meaning |
| --- | --- |
| `NETWORK`, `NODE` | the topology file (default: the built-in pair) and this KME's node in it |
| `KEY_SEED` | the link secret: 64 hex characters (32 at least; `doronicum seed` or `openssl rand -hex 32` makes one), identical on both KMEs of a link, secret. Default: the public built-in seed, for tests only. A new seed on every start is fine: it only invalidates key IDs issued before |
| `LISTEN` | plain HTTP, for a quick look and for keys that leave the link (§6); in a pair it carries no key traffic. It trusts its callers: loopback, or a network only the KMEs reach, never the encryptors' network |
| `TLS_LISTEN`, `TLS_CERT`, `TLS_KEY`, `TLS_CA` | the SAE port: mutual TLS with the KME certificate, client certificates from `TLS_CA` |

On two hosts, each node's `url` is that host's address and port: `http://192.0.2.10:8081`, `http://192.0.2.11:8082`. A pair never uses it; once keys leave the link (§6), the KMEs call each other there. Keep that port reachable only between the KMEs (a firewall rule, or a separate network).

---

## 5. SKIP over TLS-PSK

Some SKIP encryptors speak only TLS 1.2 with a pre-shared key and no certificates. That needs the `doronicum-tlsx` binary (Go's crypto/tls has no TLS-PSK):

```bash
qkdpki psk --dir pki router2                       # prints the identity and the hex key for the encryptor
NETWORK=network.json NODE=a KEY_SEED=$seed LISTEN=127.0.0.1:8081 \
  TLS_LISTEN=:8444 TLS_CERT=pki/server-kme-a.crt TLS_KEY=pki/server-kme-a.key TLS_CA=pki/ca.crt \
  PSK_LISTEN=:8448 PSK_FILE=pki/psk.txt doronicum-tlsx &
```

The PSK port serves SKIP only (`/capabilities`, `/key`, `/entropy`), with TLS 1.2 DHE-PSK suites on ffdhe groups and TLS 1.3 with the PSK. Test it as the encryptor would, with the identity and its key from `pki/psk.txt`:

```bash
qkdpki check 127.0.0.1:8448 --dir pki --psk-identity router2 --get /capabilities
qkdpki check 127.0.0.1:8448 --dir pki --psk-identity router2 --tls 1.2      # a TLS 1.2-only encryptor
```

On the encryptor's host, without the PKI: `--psk <hexkey>` instead of `--dir`.

`psk.txt` is read at start: restart the KME after adding an identity. TLS-PSK is not available in FIPS mode.

---

## 6. Two QKD networks over ETSI GS QKD 020

Two point-to-point QKD networks, a ═ b and c ═ d, whose KMEs b and c form an interworking node. Any SAE can get a key with any other: sae-a and sae-d share keys that cross from kme-b to kme-c over ETSI GS QKD 020 (mutual TLS 1.3, KME certificates, no shared secret between the networks).

![Two QKD networks natively: four processes; a and b share KEY_SEED_AB, c and d KEY_SEED_CD; kme-b and kme-c talk ETSI GS QKD 020 on their INTEROP_LISTEN ports](img/native-etsi020.svg)

`network.json`, the same on all four:

```json
{
  "nodes": [
    { "id": "a", "kme_id": "kme-a", "saes": ["sae-a"], "skip_ids": ["alice"], "url": "http://127.0.0.1:8081" },
    { "id": "b", "kme_id": "kme-b", "saes": ["sae-b"], "skip_ids": ["bob"],   "url": "http://127.0.0.1:8082", "interop_url": "https://127.0.0.1:9445" },
    { "id": "c", "kme_id": "kme-c", "saes": ["sae-c"], "skip_ids": ["clara"], "url": "http://127.0.0.1:8083", "interop_url": "https://127.0.0.1:9446" },
    { "id": "d", "kme_id": "kme-d", "saes": ["sae-d"], "skip_ids": ["dave"],  "url": "http://127.0.0.1:8084" }
  ],
  "links": [["a", "b"], ["c", "d"]],
  "interop": [["b", "c"]]
}
```

```bash
AB=$(doronicum seed); CD=$(doronicum seed)                   # one secret per QKD network
qkdpki setup --dir pki kme-a=127.0.0.1 kme-b=127.0.0.1 kme-c=127.0.0.1 kme-d=127.0.0.1 client:sae-a client:sae-d
P=pki
tls() { echo TLS_CERT=$P/server-kme-$1.crt TLS_KEY=$P/server-kme-$1.key TLS_CA=$P/ca.crt; }
interop() { echo INTEROP_CERT=$P/server-kme-$1.crt INTEROP_KEY=$P/server-kme-$1.key INTEROP_CA=$P/ca.crt; }

env NETWORK=network.json NODE=a KEY_SEED=$AB LISTEN=127.0.0.1:8081 TLS_LISTEN=:8444 $(tls a) doronicum &
env NETWORK=network.json NODE=b KEY_SEED=$AB LISTEN=127.0.0.1:8082 TLS_LISTEN=:8445 \
  INTEROP_LISTEN=:9445 $(tls b) $(interop b) doronicum &
env NETWORK=network.json NODE=c KEY_SEED=$CD LISTEN=127.0.0.1:8083 TLS_LISTEN=:8446 \
  INTEROP_LISTEN=:9446 $(tls c) $(interop c) doronicum &
env NETWORK=network.json NODE=d KEY_SEED=$CD LISTEN=127.0.0.1:8084 TLS_LISTEN=:8447 $(tls d) doronicum &
```

```bash
# sae-a at kme-a, for sae-d
kc client-sae-a https://127.0.0.1:8444/api/v1/keys/sae-d/enc_keys
# sae-d at kme-d: same key
kc client-sae-d "https://127.0.0.1:8447/api/v1/keys/sae-a/dec_keys?key_ID=<key_ID>"
```

The interworking KMEs need both sides of ETSI 020: `INTEROP_LISTEN` serves the ETSI 020 port with `TLS_CERT`, `TLS_KEY` and `TLS_CA` (TLS 1.3, client certificate required), and `INTEROP_CERT`, `INTEROP_KEY` and `INTEROP_CA` are what the KME presents and trusts when it calls the other one. The `interop_url` of each must be an address in its certificate.

How a key travels from a to d, and what each log line means: [README, Topologies](../README.md#topologies). If kme-c is down, `enc_keys` for sae-d answers `503` after at most 5 s, and keys inside network 1 keep working.

---

## 7. Interconnecting with another KMS over ETSI GS QKD 020

doronicum can be one side of an interworking node with a KMS of another vendor or operator: keys for SAEs on the other side cross from your KME to theirs with ETSI GS QKD 020 `ext_keys`, and back. Below, your network is a ═ b as in §4; kme-b is your interworking KME; the other KMS is `kme-x` with its SAE `sae-x`, reachable at `https://198.51.100.20:9447`. Replace these names with the real ones.

### Step 1: agree on the values

Exchange these with the operator of the other KMS before configuring anything:

| You give them | They give you |
| --- | --- |
| your interworking KME's ID: `kme-b` (the CN of its certificate) | their KME ID: `kme-x` (the CN of their certificate) |
| your ETSI 020 base URL: `https://192.0.2.11:9445` | their ETSI 020 base URL: `https://198.51.100.20:9447` |
| your CA certificate: `pki/ca.crt` | their CA certificate: `kms-x-ca.crt` |
| the SAE IDs behind kme-b: `sae-a`, `sae-b` | the SAE IDs behind kme-x: `sae-x` |

SAE IDs must be unique across both networks. ETSI 020 needs mutual TLS 1.3: each KME presents its certificate and checks the other's against the other's CA.

### Step 2: certificates

Your interworking KME's certificate must name the address in your ETSI 020 URL, so their KMS can verify it:

```bash
qkdpki update --dir pki kme-b --ip 192.0.2.11            # or: qkdpki setup --dir pki kme-b=192.0.2.11
cat pki/ca.crt kms-x-ca.crt > pki/trust-b.pem            # kme-b accepts clients of both CAs
```

kme-b reads one CA file for its incoming connections, `TLS_CA`, for both its SAE port and its ETSI 020 port. It must hold your CA (for your SAEs) and theirs (for kme-x). A certificate from their CA is still not an SAE of yours: ETSI 014 accepts only client certificates whose CN is one of kme-b's SAE IDs.

If their KMS must present a certificate from your CA instead, sign their CSR as a KME certificate: `qkdpki sign kms-x.csr --server --name server-kme-x`.

### Step 3: the topology

Add the other KMS as a node, without `url` (there is no QKD link to it), with its ETSI 020 URL and its SAEs, and pair it with kme-b under `interop`. kme-b also needs its own `interop_url`: it is the base of the `ack_callback_url` doronicum sends, so their KMS must reach it.

```json
{
  "nodes": [
    { "id": "a", "kme_id": "kme-a", "saes": ["sae-a"], "skip_ids": ["alice"], "url": "http://127.0.0.1:8081" },
    { "id": "b", "kme_id": "kme-b", "saes": ["sae-b"], "skip_ids": ["bob"],   "url": "http://127.0.0.1:8082",
      "interop_url": "https://192.0.2.11:9445" },
    { "id": "x", "kme_id": "kme-x", "saes": ["sae-x"], "skip_ids": ["xavier"],
      "interop_url": "https://198.51.100.20:9447" }
  ],
  "links": [["a", "b"]],
  "interop": [["b", "x"]]
}
```

`kme_id` of node x must be exactly the CN of their client certificate: doronicum answers an ETSI 020 call from any other CN with `401`. Give `skip_ids` only if their side runs SKIP; they must not clash with yours.

### Step 4: start your interworking KME

```bash
NETWORK=network.json NODE=b KEY_SEED=$seed LISTEN=127.0.0.1:8082 \
  TLS_LISTEN=:8445 INTEROP_LISTEN=:9445 \
  TLS_CERT=pki/server-kme-b.crt TLS_KEY=pki/server-kme-b.key TLS_CA=pki/trust-b.pem \
  INTEROP_CERT=pki/server-kme-b.crt INTEROP_KEY=pki/server-kme-b.key INTEROP_CA=kms-x-ca.crt \
  DEBUG=true doronicum
```

| Setting | Direction | Value |
| --- | --- | --- |
| `INTEROP_LISTEN`, `TLS_CERT`, `TLS_KEY`, `TLS_CA` | their KMS calls you | your ETSI 020 port; your certificate; both CAs |
| `INTEROP_CERT`, `INTEROP_KEY`, `INTEROP_CA` | you call their KMS | your certificate; their CA |

kme-a (and any other KME of your network) restarts with the new `network.json` too, unchanged otherwise: it routes keys for `sae-x` to kme-b.

### Step 5: check the connection, both ways

Before the first key, test TLS and the ETSI 020 API with your KME's own certificate, as each KMS will call the other:

```bash
# you -> them: their certificate, their name, TLS 1.3, their ETSI 020 API
qkdpki check 198.51.100.20:9447 --ca kms-x-ca.crt --client pki/server-kme-b.crt --kme-id kme-x --tls 1.3 --get /kmapi/versions
# them -> you: run on their side with their certificate, or ask them for the equivalent
qkdpki check 192.0.2.11:9445 --ca pki/ca.crt --client kms-x.crt --client-key kms-x.key --kme-id kme-b --tls 1.3 --get /kmapi/versions
```

```
OK   198.51.100.20:9447: TLS 1.3 TLS_AES_128_GCM_SHA256 X25519MLKEM768, CN=kme-x, …
OK   198.51.100.20:9447: GET /kmapi/versions: 200 OK {"capabilities":["synchronous_mode"],"versions":["v1"]}
```

### Step 6: a key in each direction

```bash
# your sae-a gets a key for their sae-x at kme-a; sae-x gets it from kme-x by key_ID (on their side)
kc client-sae-a https://127.0.0.1:8444/api/v1/keys/sae-x/enc_keys
# their sae-x gets a key for your sae-a at kme-x; sae-a gets it at kme-a
kc client-sae-a "https://127.0.0.1:8444/api/v1/keys/sae-x/dec_keys?key_ID=<key_ID from their side>"
```

kme-b's log shows each step:

```
[ETSI020] ext_keys: 1 key(s) sae-a -> sae-x to kme-x: HTTP 202
[ETSI020] ext_keys: 1 key(s) sae-x -> sae-a from kme-x (asynchronous)
[ETSI020] ack: relayed for 1 container(s) to https://198.51.100.20:9447/kmapi/v1/ext_keys/ack
```

What doronicum does on the wire, so their side can match it:

| | doronicum |
| --- | --- |
| sends | `POST /kmapi/v1/ext_keys` in asynchronous mode, one target SAE per request, `ack_callback_url` = its `interop_url` + `/kmapi/v1/ext_keys/ack`; key IDs are UUIDs |
| waits | 5 s for the ack; then `enc_keys` answers `503` and doronicum sends `ext_keys/void` |
| accepts | `ext_keys` in asynchronous mode (answers `202`, sends the ack) and synchronous mode (no `ack_callback_url`: `200` with the acks), `ext_keys/void`, `ext_keys/ack`, `GET /kmapi/versions` |
| releases a key | to its SAE only once the other KMS acknowledged it (ETSI 020 §4.2, NOTE 2) |

### When it fails

| Symptom | Cause | Fix |
| --- | --- | --- |
| `qkdpki check`: `chain: … unknown authority` | the wrong CA file on one side | `INTEROP_CA` = their CA; their trust store = your `ca.crt` |
| `qkdpki check`: `does not name <address>` | your ETSI 020 address is not in kme-b's certificate (or theirs in theirs) | `qkdpki update kme-b --ip <address>` |
| `[TLS] … TLS handshake error … certificate` on kme-b | their client certificate is not from a CA in `TLS_CA` | add their CA to `trust-b.pem`, restart |
| `401` `"Client certificate … is not an interworking KME"` | node x's `kme_id` is not their certificate's CN | fix `kme_id` |
| `400` `target_sae_id_not_recognized` | an SAE the topology does not know | add it to the right node's `saes`, on both sides |
| `enc_keys` `503` after 5 s, `[ETSI020] … HTTP 202` but no `ack` line | their KMS cannot reach your `ack_callback_url` | `interop_url` of node b must be reachable from their KMS and in kme-b's certificate |
| `protocol version not supported` | one side offers TLS 1.2 only | ETSI 020 requires TLS 1.3 |

This setup was tested with a second doronicum standing in for the other KMS, on its own CA.

---

## 8. Connecting an encryptor

What an encryptor at kme-a needs:

| ETSI GS QKD 014 encryptor | SKIP encryptor |
| --- | --- |
| KME URL `https://<kme-a address>:8444` | Key Provider `https://<kme-a address>:8444` (TLS-PSK: `:8448`) |
| own SAE ID `sae-a` = the CN of its client certificate | local system ID `alice`, remote `bob` |
| peer SAE ID `sae-b` | client certificate: any from the CA (or PSK identity and key) |
| KME ID `kme-a` (the CN of the KME certificate) | |
| `ca.crt`, `client-sae-a.p12` (or `.crt` + `.key`) | `ca.crt`, a client certificate |
| key size in bits: 256 | key size 256 (SKIP's default) |

Which files a kind of encryptor imports, and how it checks the KME certificate: [QKDPKI.md §2](QKDPKI.md#2-what-encryptors-require). Before touching the encryptor, check from its network, with only its files:

```bash
qkdpki check 192.0.2.10:8444 --ca ca.crt --client client-sae-a.p12 --kme-id kme-a \
  --get /api/v1/keys/sae-b/status
```

Then watch the KME's log while the encryptor runs (§10): every request is one `[INFO]` line with the caller's certificate subject. A step-by-step test cycle with pass criteria: [ENCRYPTORS.md](ENCRYPTORS.md).

---

## 9. Configuration

Every setting is an environment variable.

| Variable | Default | Description |
| --- | --- | --- |
| `LISTEN` | the node's `url` (`host:port`); without `NODE` `:8080` | plain HTTP `host:port`: a quick look, and keys passed on to another QKD network (§6). Trusts its callers: keep it private |
| `NETWORK` | built-in pair, if `NODE` is set | topology file: one process per KME. The built-in one: nodes `a` (kme-a, sae-a, `url` `http://127.0.0.1:8081`) and `b` (kme-b, sae-b, `http://127.0.0.1:8082`), link a ═ b, SKIP IDs `a`, `b` |
| `NODE` | — | this KME's node `id` in `NETWORK`. Without `NODE` and `NETWORK`: one process for both ends of a pair (§2) |
| `KEY_SEED` | `000102030405060708090a0b0c0d0e0f` | the link secret, hex, at least 32 characters (`doronicum seed`), identical on the two KMEs of a QKD link. The default is public: its keys are predictable, and doronicum logs a `[WARN]` |
| `TLS_LISTEN` | — | SAE port with mutual TLS (ETSI 014, SKIP), e.g. `:8444` |
| `TLS_CERT`, `TLS_KEY` | `pki/certs/server-<KME ID>.crt`, `.key` | the KME certificate (leaf + CA) and its key, where `qkdpki` puts them by default, for `TLS_LISTEN` and `INTEROP_LISTEN` |
| `TLS_CA` | `pki/certs/ca.crt` | the CA of the client certificates, for `TLS_LISTEN` and `INTEROP_LISTEN` |
| `TLS_IMPL` | `tls` | `tls` (Go's crypto/tls) or `tlsx` (`doronicum-tlsx` only) on `TLS_LISTEN` |
| `INTEROP_LISTEN` | — | the ETSI 020 port of an interworking KME: mutual TLS 1.3, e.g. `:9445` |
| `INTEROP_CERT`, `INTEROP_KEY`, `INTEROP_CA` | — | what an interworking KME presents and trusts when it calls the other (TLS 1.3) |
| `PSK_LISTEN`, `PSK_FILE` | —, `pki/certs/psk.txt` | SKIP over TLS-PSK (`doronicum-tlsx` only): port, and the `identity:hexkey` file |
| `KME_ID` | `CONSA` | single process: its KME ID (match the CN of its certificate) |
| `SAE_IDS` | `CONSA,CONSB` | single process: the SAE IDs, at least two |
| `SKIP_LOCAL_ID`, `SKIP_REMOTE_ID` | `Alice`, `Bob` | single process: the two SKIP Key Providers |
| `FREEZE` | — | `<SAE ID>`, `both`, `skip`, `interop` or `all`: accept requests but never answer (a hung KMS) |
| `KEY_ID_PREFIX` | `true` | `false`: ETSI key IDs are plain random UUIDv4, without the `ffffffff-` start some IKEv2 clients require |
| `DEBUG` | `false` | `true`: log full requests and responses, **including keys** |

The topology file:

| Field | Meaning |
| --- | --- |
| `nodes[].id` | the node, as `NODE` |
| `nodes[].kme_id` | its KME ID (the CN of its certificate) |
| `nodes[].saes`, `nodes[].skip_ids` | the SAEs and SKIP Key Providers attached to it; unique across the file |
| `nodes[].url` | its plain HTTP `LISTEN` address, where the KMEs of its links pass on keys that leave the link; not used in a pair |
| `nodes[].interop_url` | interworking KMEs: their ETSI 020 address (`INTEROP_LISTEN`) |
| `links` | simulated QKD links: pairs of nodes that share a `KEY_SEED` and derive the same keys, without exchanging them |
| `interop` | interworking nodes: pairs of KMEs of different QKD networks |

Fixed by the specifications: key size 256 bits by default, 64 to 8192 bits in multiples of 8; at most 128 keys per ETSI 014 request.

---

## 10. Logs, debugging and faults

doronicum logs to stderr; redirect it (`doronicum 2>> kme-a.log`) or let a service manager collect it.

| Line | Meaning |
| --- | --- |
| `[CONF] …` | the configuration at start: ports, node, SAEs, TLS, FIPS mode |
| `[INFO] [<status>] <METHOD> <path> from <ip:port> [<identity>]` | one request; the identity is the client certificate subject, or `PSK="<identity>"` |
| `[LINK] …`, `[ETSI020] …`, `[HANDOVER] …` | keys crossing a QKD link or an interworking node |
| `[FREEZE] [---] <METHOD> <path> from <ip:port>` | a request held open by `FREEZE`, never answered |
| `[TLS] http: TLS handshake error from <ip:port>: <why>` | a client that failed TLS: no or wrong client certificate, no common cipher suite, or it refused the KME certificate |
| `[WARN] …`, `[ERROR] …` | something to read: a KME that does not answer, bad configuration (`[ERROR]` at start stops the process) |
| `[DEBUG] [REQ]`, `[DEBUG] [RESP]`, `[DEBUG] [TLS] …` | with `DEBUG=true`: full bodies (keys included), the negotiated TLS version, suite and group per connection |

`DEBUG=true` writes key material into the log: keep those logs in the lab.

To test how an encryptor handles a KMS that fails, start a KME with `FREEZE`: it accepts connections and requests and never answers (`FREEZE=sae-b` only for requests naming `sae-b`, `skip` for SKIP, `interop` for ETSI 020, `all` for everything). Stopping the process shows "KME down" (connection refused; the keys it held are lost); `kill -STOP` and `kill -CONT` show a paused KME.

---

## 11. FIPS 140-3

All of doronicum's cryptography (TLS, HKDF, HMAC, random keys) comes from the Go standard library. The `doronicum-fips` binary is built with the CMVP-certified Go Cryptographic Module v1.0.0 and runs in FIPS 140-3 mode; any other build does too with `GODEBUG=fips140=on`. The log says which: `[CONF] FIPS 140-3 mode=true`.

In FIPS mode TLS uses only approved algorithms (AES-GCM; X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, MLKEM1024, P-256, P-384, P-521; the Extended Master Secret in TLS 1.2), and TLS-PSK and `TLS_IMPL=tlsx` refuse to start. `doronicum-fips` cannot load ML-DSA certificates: the v1.0.0 module has no ML-DSA ([§13](#13-post-quantum-cryptography)). `qkdpki` is not a FIPS tool: its default `.p12` bundles use 3DES, which many encryptors still require; FIPS-mode encryptors take `.crt` with `.enc.key` instead ([QKDPKI.md §2](QKDPKI.md#2-what-encryptors-require)).

---

## 12. Troubleshooting

| Symptom | Cause | Fix |
| --- | --- | --- |
| `[ERROR] failed starting server: … address already in use` | another process on the port | `lsof -nP -iTCP:8444 -sTCP:LISTEN`; another port |
| `[WARN] KEY_SEED not set: the built-in default seed …` | no `KEY_SEED`: the public default | fine for a test; for encryptors the same secret `KEY_SEED` on both KMEs of the link |
| `[ERROR] PSK_LISTEN: this build has no TLS-PSK support` | `PSK_LISTEN` with `doronicum` | `doronicum-tlsx` |
| `dec_keys` answers `400` "one or more keys specified are not found on KME" for a key the peer just got | the two KMEs have different `KEY_SEED`s, or one restarted with a new seed | the same seed on both; fetch keys again after a restart |
| `401` without body on ETSI 014 | the client certificate's CN is not an SAE of this KME | the encryptor's certificate: `qkdpki check … --get /api/v1/keys/<peer>/status` |
| `[TLS] http: TLS handshake error … client didn't provide a certificate` | the encryptor sends no client certificate | configure it on the encryptor |
| the encryptor rejects the KME certificate | its address is not in the certificate, it does not trust `ca.crt`, or it pins an older certificate | `qkdpki check <address>:<port> --kme-id <kme>`, then `qkdpki update <kme> --ip <address>` |
| `503` on `enc_keys` across networks | the ETSI 020 path is down: kme-b or kme-c not running, `INTEROP_*` wrong, or `interop_url` not in the certificate | `[ETSI020]` and `[HANDOVER]` lines in kme-b's log |
| certificates "not yet valid" on the encryptor | its clock is behind | NTP on the encryptor |
| `[ERROR] NETWORK: node "x": no link or interop to another node, so it has no peer` | a node in the topology that reaches no other node | add it to `links` or `interop`, or remove it |
| `remote error: tls: internal error` on TLS 1.2; `[WARN] TLS_CERT …: ML-DSA works in TLS 1.3 only` | an ML-DSA server certificate: ML-DSA exists only in TLS 1.3 | TLS 1.3 on the encryptor, or an RSA/ECDSA certificate ([§13](#13-post-quantum-cryptography)) |

Doubt whether doronicum or the encryptor is wrong? doronicum's own test suite checks it against the specifications: [TESTING.md](TESTING.md).

---

## 13. Post-quantum cryptography

A QKD key is only as safe as the channel that delivers it to the encryptor. An attacker who records ETSI 014 or SKIP traffic today could decrypt it once a quantum computer breaks the TLS key exchange (X25519, ECDHE), and so learn the keys ("harvest now, decrypt later"). The answer is a post-quantum key exchange on the SAE interface. Certificates matter less here: they authenticate only while the connection is set up, so they cannot be broken afterwards.

| Interface | Cryptography | Post-quantum |
| --- | --- | --- |
| ETSI 014 and SKIP, mutual TLS (`TLS_LISTEN`) | TLS key exchange | **on by default**: X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024 (ML-KEM hybrids, FIPS 203) and MLKEM1024 come first, for clients that offer them (TLS 1.3) |
| | certificates | RSA or ECDSA by default; ML-DSA (FIPS 204) with `qkdpki --key mldsa65`, TLS 1.3 only |
| ETSI 020 (`INTEROP_LISTEN` and its client) | TLS 1.3 | the same groups; ML-DSA certificates work on both sides |
| SKIP over TLS-PSK (`PSK_LISTEN`) | PSK plus (EC)DHE | the 256-bit PSK is already quantum-safe; TLS 1.3 adds the ML-KEM groups |
| keys (`KEY_SEED`) | HKDF-SHA256, 256-bit keys | symmetric: not broken by a quantum computer |
| key IDs | HMAC-SHA256 tag | symmetric |
| relay between networks (`/link/v1/keys`) | one-time pad | information-theoretically secure |
| `.enc.key` | AES-256-CBC, PBKDF2-SHA256 | symmetric |

**Recommendation.** Nothing needs switching on in doronicum: a client that offers an ML-KEM group gets it. Configure encryptors to offer one (X25519MLKEM768, or SecP384r1MLKEM1024 where CNSA 2.0 applies) and check what they negotiate: the group is in `qkdpki check` and, with `DEBUG=true`, in each `[DEBUG] [TLS]` log line. Keep RSA or ECDSA certificates until the encryptor imports ML-DSA. Use an ML-DSA PKI to test encryptors that do ([QKDPKI.md §3.26](QKDPKI.md#326-a-post-quantum-pki-ml-dsa)).

Check the group a KME negotiates. `qkdpki check` names it after the cipher suite:

```bash
qkdpki check 127.0.0.1:8444 --client sae-a
```

```
OK   127.0.0.1:8444: TLS 1.3 TLS_AES_128_GCM_SHA256 X25519MLKEM768, CN=kme-a, DNS kme-a,localhost, IP 127.0.0.1, RSA 2048, until …
```

With OpenSSL 3.5 or later, choose the group as a CNSA 2.0 client would (`MLKEM1024` for pure ML-KEM):

```bash
openssl s_client -connect 127.0.0.1:8444 -groups SecP384r1MLKEM1024 -CAfile pki/certs/ca.crt \
  -cert pki/certs/client-sae-a.crt -key pki/certs/client-sae-a.key -verify_hostname kme-a </dev/null 2>/dev/null |
  grep -E 'Negotiated|Verify return'
```

```
Negotiated TLS1.3 group: SecP384r1MLKEM1024
Verify return code: 0 (ok)
```

Limits:

- ML-DSA exists only in TLS 1.3. With an ML-DSA certificate, doronicum logs `[WARN] TLS_CERT …: ML-DSA works in TLS 1.3 only` and TLS 1.2 clients fail with `tls: internal error`.
- `doronicum-fips` is built with the Go Cryptographic Module v1.0.0, which has no ML-DSA: it refuses ML-DSA certificates (`[ERROR] TLS_CERT/TLS_KEY: … mldsa: unavailable in FIPS 140-3 Go Cryptographic Module v1.0.0`). It does offer every ML-KEM group.
- `Caddyfile.mtls` offers X25519MLKEM768 only, as Caddy 2.10 knows no other ML-KEM group.
- TLS 1.2 has no post-quantum key exchange. The TLS 1.2 DHE_PSK suites of SKIP rely on the PSK, which is quantum-safe.
