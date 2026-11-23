<p align="center"><img src="docs/img/DORONICUM-logo_1024_fl.svg" width="180" alt="doronicum logo: a yellow doronicum flower"></p>

# doronicum

doronicum is a QKD KMS simulator. It serves keys over **ETSI GS QKD 014 v1.1.1** and **SKIP** (Secure Key Integration Protocol, draft-singh-skip-00), and passes keys between QKD networks with **ETSI GS QKD 020 v1.1.1**, so that QKD key consumers — encryptors, firewalls, routers, switches, [Arnika](https://github.com/arnika-project/arnika) — can be integrated and tested without QKD hardware. It is **not** a production KMS: keys are pseudo-random and held in memory.

**Scope.** doronicum stands in for a QKD KMS so that encryptor implementations can be tested before, and without, a real one. It is therefore strict where the standards are (every `shall` it implements is enforced, see [Protocol compliance](#protocol-compliance)), flexible where they leave room (request shapes, TLS versions and groups, certificate formats, the interpretations real QKD systems and encryptors make), and it is tested itself, so that a failing integration points at the encryptor, not at the simulator.

doronicum was originally based on the KMS simulator in Arnika (Apache-2.0), since rewritten. Simulator work continues here; the simulator in Arnika will be deprecated once doronicum is stable. Its behaviour is shaped by lab and field integrations with commercial firewalls, routers and switches, and of course Arnika.

doronicum terminates TLS itself: [built-in TLS](#built-in-tls) (Go standard library, FIPS 140-3 capable) makes one static binary a complete KME, with mutual TLS for devices and, in the `doronicum-tlsx` build, SKIP over TLS-PSK; no proxy, no container and no library needed. Without TLS settings it speaks plain HTTP, for a quick look.

![doronicum at a glance: key consumers → doronicum with built-in TLS (client cert = SAE ID; or plain HTTP) → ETSI 014, SKIP, ETSI 020 ⇄ peer and interworking KMEs](docs/img/overview.svg)

**Doronicum** (leopard’s bane, Gämswurz) is an **Arnika** look-alike from the Austrian Alps: it looks like Arnika but isn’t, just like the simulator looks like a QKD device to Arnika but isn’t one.

---

## Documentation

| Document | Content |
| --- | --- |
| [docs/QUICKSTART.md](docs/QUICKSTART.md) | copy-and-paste start with default settings, in five minutes |
| [docs/DORONICUM.md](docs/DORONICUM.md) | the KMS manual: install, one process, a pair over mutual TLS, SKIP over TLS-PSK, two QKD networks over ETSI 020, interconnecting with another KMS, configuration, logs, troubleshooting |
| [docs/QKDPKI.md](docs/QKDPKI.md) | `qkdpki`, the PKI tool: CA, KME and SAE certificates for every kind of encryptor, every change during operation, checks, and the openssl equivalent of every command |

This README is the overview and the protocol reference.

---

## Install

Every [release](https://github.com/arnika-project/doronicum/releases) carries static binaries for Linux, macOS and FreeBSD on amd64 and arm64, one archive each, plus `SHA256SUMS`:

| Archive | For |
| --- | --- |
| `doronicum-<version>-<os>-<arch>.tar.gz` | built-in TLS on Go's crypto/tls: ETSI 014 and SKIP over mutual TLS, ETSI 020 |
| `doronicum-tlsx-<version>-<os>-<arch>.tar.gz` | the same, plus tlsx: SKIP over TLS-PSK (`PSK_LISTEN`) and `TLS_IMPL=tlsx` |
| `doronicum-fips-<version>-<os>-<arch>.tar.gz` | the CMVP-certified Go Cryptographic Module v1.0.0, FIPS 140-3 mode on |
| `qkdpki-<version>-<os>-<arch>.tar.gz` | the PKI tool ([docs/QKDPKI.md](docs/QKDPKI.md)) |

```bash
sha256sum -c SHA256SUMS --ignore-missing          # macOS: shasum -a 256 -c SHA256SUMS --ignore-missing
tar -xzf doronicum-v0.0.5-linux-amd64.tar.gz && sudo install doronicum-linux-amd64 /usr/local/bin/doronicum
tar -xzf qkdpki-v0.0.5-linux-amd64.tar.gz && sudo install qkdpki-linux-amd64 /usr/local/bin/qkdpki
```

## Quick Start

doronicum is one static binary per KME, configured by environment variables; `qkdpki` makes its certificates. Run it on a lab host, an appliance or next to the encryptors. **Step by step: [docs/QUICKSTART.md](docs/QUICKSTART.md); everything else: [docs/DORONICUM.md](docs/DORONICUM.md).**

![One process: both SAEs and both SKIP Key Providers of a pair talk to the same doronicum over plain HTTP](docs/img/native-single.svg)

```bash
# a first look: one process is both KMEs of a pair (SAEs CONSA/CONSB, SKIP KPs Alice/Bob), plain HTTP
LISTEN=127.0.0.1:8080 doronicum &
curl -s http://127.0.0.1:8080/api/v1/keys/CONSB/enc_keys                          # ETSI 014: a key for CONSB
curl -s "http://127.0.0.1:8080/api/v1/keys/CONSA/dec_keys?key_ID=<key_ID>"        # CONSB: the same key
curl -s "http://127.0.0.1:8080/key?remoteSystemID=Bob"                            # SKIP

# for encryptors: certificates, then one KME per host with mutual TLS (docs/DORONICUM.md §4)
qkdpki setup --dir pki kme-a=192.0.2.10 kme-b=192.0.2.11 client:sae-a client:sae-b
seed=$(doronicum seed)        # the same on kme-b; without NETWORK, NODE=a/b is the built-in pair kme-a ═ kme-b
NODE=a KEY_SEED=$seed LISTEN=127.0.0.1:8081 \
  TLS_LISTEN=:8444 TLS_CERT=pki/server-kme-a.crt TLS_KEY=pki/server-kme-a.key TLS_CA=pki/ca.crt doronicum
qkdpki check 192.0.2.10:8444 --ca pki/ca.crt --client pki/client-sae-a.p12 --get /api/v1/keys/sae-b/status
```

![A native pair: two doronicum processes (one per host), each with its SAE port over mutual TLS and a private plain HTTP port for the QKD link; same network.json and KEY_SEED](docs/img/native-pair.svg)

Connecting an encryptor: [docs/DORONICUM.md §8](docs/DORONICUM.md#8-connecting-an-encryptor). Certificates for every kind of encryptor: [docs/QKDPKI.md](docs/QKDPKI.md).

## Certificates

`qkdpki setup` writes a lab PKI to `pki/certs/` (or `--dir`):

| File | For |
| --- | --- |
| `ca.crt` / `ca.key` | the CA; reused on every run, because devices already trust it |
| `server-<KME ID>.crt/.key` | one per KME: `kme-a` … `kme-d`, `CONSA` (single process). Server cert of its built-in TLS listener and, for ETSI 020, the KME's client cert (CN = KME ID). **Kept** on later runs while it is valid, because some clients pin it; `qkdpki update` / `renew` re-issue it |
| `client-<SAE ID>.crt/.key/.p12` | ETSI SAEs: `CONSA`, `CONSB`, `sae-a` … `sae-d`. The CN **is** the SAE ID |
| `<name>.enc.key` | the same private key as PKCS#8, AES-256-CBC/PBKDF2-encrypted with the `.p12` password, for clients that import only encrypted keys or only FIPS-approved algorithms |
| `client.crt/.key/.p12` | shared client (CN `SAE`) for SKIP and health checks; ETSI answers it with 401 |

For devices, issue certificates that name the KMS host's real IP and the KME ID. Some clients check the server cert CN (it must equal the KME ID), others (Go clients such as Arnika) check the IP SAN; `qkdpki` satisfies both:

```bash
qkdpki setup kme-a=192.168.3.151 kme-b=192.168.3.151    # server certs; keeps an existing CA
qkdpki setup client:sae-a client:sae-b                   # ETSI device: CN = its SAE ID
qkdpki client sw-a                                       # SKIP device: any name
qkdpki sign sw-a.csr                                     # or sign a CSR made on the device
```

Import `ca.crt` (trusted) and the device's `.p12` on the device, or its `.crt` and `.enc.key`. The bundle is password-protected (`changeme`), contains the root CA and uses the 3DES/SHA1 format, because some devices accept a PKCS#12 only in that form; not every device imports the CA from the bundle, so import `ca.crt` on its own as well. Signed CSRs need an RSA key of at least 2048 bits or an EC key of at least 256 bits (some devices generate 512-bit RSA keys by default). Certificates are valid from the moment they are issued and end before the CA does, so device clocks must be right (NTP). A client that pins the KME server certificate needs it re-imported whenever it is re-issued. Server certificates carry the CA after the leaf, so a client can also take the CA from the TLS handshake. One process serves one server certificate; clients that check the CN need one per KME ID.

![The PKI: one CA signs KME certificates, SAE certificates and certificates from CSRs; each encryptor imports one set of files (import profiles P12, PEM-ENC, PEM, CSR, PSK)](docs/img/pki-files.svg)

`qkdpki` also handles everything that changes during operation, with the same rules ([docs/QKDPKI.md](docs/QKDPKI.md)). Replaced certificates go to `archive/` and into `ca.crl`; keys are kept unless asked for (`--new-key`). `qkdpki help` lists every command and option.

```bash
qkdpki server kme-e --ip 10.0.0.15                       # a new KME (creates the CA in an empty directory)
qkdpki client sae-e                                      # a new SAE: .crt, .key, .enc.key, .p12
qkdpki update kme-a --ip 10.1.0.11 --rm-ip 10.0.0.11     # re-IP, same key
qkdpki update kme-a --dns kme-a.lab.example              # a DNS name, for clients that dial by name (SNI)
qkdpki update kme-a --cn 10.1.0.11                       # for clients that match the CN against the address they dial
qkdpki rename sae-a sae-x                                # new SAE or KME ID: CN, SAN and file names
qkdpki sign router1.csr --cn sae-c                       # a CSR from the device, as SAE sae-c
qkdpki renew --expiring                                  # everything that expires within 30 days
qkdpki revoke sae-x --reason keyCompromise               # into ca.crl, files archived
qkdpki export sae-a --out /tmp/sae-a --p12 modern        # everything one device imports, AES-256 .p12
qkdpki psk router2                                       # a TLS-PSK identity and its key, in psk.txt
qkdpki rand                                              # a 32-byte secret in base64 (e.g. a WireGuard preshared key)
qkdpki list                                              # every certificate: kind, status, expiry, names
qkdpki show 10.0.0.11:8444                               # what a KME presents; also files: .crt .csr .crl .p12 .key
qkdpki check                                             # the whole PKI against what encryptors need
qkdpki check 10.0.0.11:8444 --kme-id kme-a --client sae-a  # a running KME, as the encryptor sees it
qkdpki check 10.0.0.11:8444 --ca ca.crt --client client-sae-a.p12 --get /api/v1/keys/sae-b/status   # on the encryptor's host
qkdpki rotate-ca                                         # new CA, every certificate re-signed (keys kept)
```

## Built-in TLS

doronicum terminates TLS itself when a listen address is set, so a test setup needs nothing but the binary and the certificates from `qkdpki`. Each listener is independent, and the plain HTTP port (`LISTEN`) keeps running for keys that leave a QKD link and for debugging.

| Listener | Variables | Serves |
| --- | --- | --- |
| SAE, mutual TLS | `TLS_LISTEN`, `TLS_CERT`, `TLS_KEY`, `TLS_CA`, `TLS_IMPL` | ETSI 014 and SKIP; TLS 1.2/1.3; client cert CN = SAE ID. `TLS_IMPL=tlsx` (`doronicum-tlsx`) serves it with tlsx instead of crypto/tls, the same versions, suites and groups: to compare the two against a device |
| ETSI 020, mutual TLS 1.3 | `INTEROP_LISTEN` (and the three above) | `/kmapi/*` only |
| SKIP, TLS-PSK | `PSK_LISTEN`, `PSK_FILE` | SKIP only (ETSI 014 needs certificates). TLS 1.2 `TLS_DHE_PSK_WITH_AES_256_CBC_SHA384`, `…_CBC_SHA` (SKIP Table 1) and `…_GCM_SHA384`, on the RFC 7919 groups; TLS 1.3 `TLS_AES_256_GCM_SHA384` with an external PSK. `doronicum-tlsx` only |

**TLS offered:** TLS 1.2 (ECDHE-RSA with AES-GCM or ChaCha20) and TLS 1.3 (TLS 1.3 only on the ETSI 020 port); key exchange X25519MLKEM768, X25519, P-256, P-384 and P-521; no SNI needed; the client certificate must be signed with SHA-256 or stronger.

Each listener puts the caller's identity in `X-Client-Subject` itself: the certificate subject, or `PSK="<identity>"`; a client-sent value is replaced. `/link/*` is never served over TLS, `/kmapi/*` only on the ETSI 020 port. With `DEBUG=true` each request logs its TLS version, suite and group, and the TLS-PSK listener logs the suites and groups each client offers, the first thing to check with a new device. Failed handshakes are logged as `[TLS] http: TLS handshake error from …`. Certificates and PSKs are read at start: restart doronicum after re-issuing them.

```bash
qkdpki psk skip-client          # a 32-byte key for identity skip-client in pki/certs/psk.txt (identity:hexkey)

LISTEN=127.0.0.1:8080 TLS_LISTEN=:8443 TLS_CERT=pki/certs/server-CONSA.crt TLS_KEY=pki/certs/server-CONSA.key \
  TLS_CA=pki/certs/ca.crt PSK_LISTEN=:8448 PSK_FILE=pki/certs/psk.txt doronicum-tlsx
```

`doronicum-tlsx` carries both implementations ([tlsx](https://github.com/cB-Sigma/tlsx), a fork of Go's crypto/tls) and behaves as `doronicum` until `TLS_IMPL=tlsx` or `PSK_LISTEN` asks for tlsx; its start-up log says `[CONF] tlsx support=true`.

**FIPS 140-3.** All of doronicum's cryptography (TLS, HKDF, HMAC, random keys) comes from the Go standard library, so it runs in Go's FIPS 140-3 mode. `doronicum-fips` is built with the CMVP-certified Go Cryptographic Module v1.0.0 with FIPS mode on; any build runs in FIPS mode with `GODEBUG=fips140=on`. The log says which (`[CONF] FIPS 140-3 mode=true`). In FIPS mode built-in TLS offers only approved suites and groups (AES-GCM; X25519MLKEM768, P-256, P-384, P-521) and requires the Extended Master Secret in TLS 1.2, and tlsx (TLS-PSK, `TLS_IMPL=tlsx`) refuses to start: it implements its handshakes outside the module. `qkdpki` is not a FIPS tool: it writes the 3DES `.p12` bundles many encryptors still require.

---

## Topologies

**Network mode** (`NETWORK=<file>`, `NODE=<id>`): one process per KME, all loading the same topology file. Two point-to-point QKD networks whose KMEs b and c share an interworking node ([docs/DORONICUM.md §6](docs/DORONICUM.md#6-two-qkd-networks-over-etsi-gs-qkd-020) runs it):

![Topology: kme-a ═ QKD ═ kme-b ─ETSI 020─ kme-c ═ QKD ═ kme-d](docs/img/topology.svg)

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

`links` are QKD links within one QKD network; their two KMEs need the same `KEY_SEED`. `interop` pairs are KMEs of different QKD networks in one interworking node: they share no secret and talk ETSI GS QKD 020 over TLS 1.3 with their KME certificates. SAE and SKIP IDs are unique across the whole topology.

**How a key gets from a to d.** The SAEs see plain ETSI 014 or SKIP: sae-a calls `enc_keys` for sae-d at kme-a, sae-d calls `dec_keys` at kme-d. In between:

1. kme-a creates the key and sends it over its QKD link to kme-b, one-time padded with the link key. This hop is vendor-internal (ETSI 020 §4.7 step 2); doronicum uses `POST /link/v1/keys` on the KME's plain HTTP port.
2. kme-b calls `POST /kmapi/v1/ext_keys` on kme-c (asynchronous mode, `ack_callback_url` = kme-b) and gets `202`.
3. kme-c sends the key over its QKD link to kme-d (step 5), then calls `POST /kmapi/v1/ext_keys/ack` on kme-b: `relayed`.
4. kme-b answers kme-a, and kme-a returns the key to sae-a. A KME releases a key only once it reached the target's KME (§4.2, NOTE 2).

![One key for sae-a and sae-d: QKD push a→b, ETSI 020 ext_keys b→c, QKD push c→d, ack, then the key to sae-a; sae-d fetches it with dec_keys](docs/img/key-flow-a-d.svg)

If any step fails or no ack arrives within 5 s, `enc_keys` (or SKIP `/key`) returns 503, and kme-b voids the keys at kme-c (`ext_keys/void`). Keys between the two ends of a QKD link (a↔b, c↔d) need no message: both KMEs derive them from the link secret. Every request names exactly one peer: alice asks for a key with bob **or** with dave.

**A simulated QKD link sends nothing for its own keys.** Both KMEs of a link compute its keys, HKDF-SHA256 over the link secret (from `KEY_SEED`) and the key ID; the only traffic between them is step 1 above, for keys that leave the link, which are random. Each key ID carries a tag binding it to its two endpoints (master → backup SAE, issuing → remote KP), so a KME rejects an ID presented for any other pair instead of answering with a different key. Built-in TLS answers `/link/*` with 404 on every port, and `/kmapi/*` with 404 on the SAE port.

**Built-in pair** (`NODE` without `NETWORK`): nodes `a` (kme-a, sae-a) and `b` (kme-b, sae-b) on one QKD link, `url`s `http://127.0.0.1:8081` and `:8082`, SKIP IDs `a` and `b`.

**Single process** (neither `NETWORK` nor `NODE`): one process is both KMEs of a pair, KME ID `KME_ID` (`CONSA`). It serves the SAEs in `SAE_IDS` and both SKIP KPs (`SKIP_LOCAL_ID`, `SKIP_REMOTE_ID`); a key requested by one SAE is fetched by the other from the same process.

---

## Configuration

| Variable | Default | Description |
| --- | --- | --- |
| `LISTEN` | the node's `url` (`host:port`), else `:8080` | Plain HTTP listen address `host:port` |
| `NETWORK` | built-in pair, if `NODE` is set | Topology file; one process per KME |
| `NODE` | — | This KME's node ID in `NETWORK` (`a`, `b`, `c`). Neither `NODE` nor `NETWORK`: single process |
| `KEY_SEED` | `000102030405060708090a0b0c0d0e0f` | Hex, ≥ 32 chars (`doronicum seed` prints one), identical on the two KMEs of a QKD link. The default is public (predictable keys, a `[WARN]` at start): set your own for encryptors |
| `INTEROP_CERT`, `INTEROP_KEY`, `INTEROP_CA` | — | Network mode, interworking KMEs: the certificate this KME presents and the CA it trusts when it calls the other (outgoing ETSI 020, TLS 1.3) |
| `TLS_LISTEN` | — | [Built-in TLS](#built-in-tls): SAE port with mutual TLS, e.g. `:8443` |
| `TLS_CERT`, `TLS_KEY`, `TLS_CA` | `pki/certs/server-<KME ID>.crt`, `.key`, `pki/certs/ca.crt` (where `qkdpki` puts them) | Built-in TLS: server certificate (leaf + CA), its key, and the CA for client certificates; used by `TLS_LISTEN` and `INTEROP_LISTEN` |
| `TLS_IMPL` | `tls` | Built-in TLS on `TLS_LISTEN`: `tls` (crypto/tls) or `tlsx` (`doronicum-tlsx`) |
| `INTEROP_LISTEN` | — | Built-in TLS: ETSI 020 port (incoming), mutual TLS 1.3 with `TLS_CERT`/`TLS_KEY`/`TLS_CA`, e.g. `:9445` |
| `PSK_LISTEN`, `PSK_FILE` | —, `pki/certs/psk.txt` | Built-in TLS-PSK for SKIP (`doronicum-tlsx`): port, and the `identity:hexkey` file |
| `KME_ID` | `CONSA` | Single process: KME ID in `status`; match the server cert CN |
| `SAE_IDS` | `CONSA,CONSB` | Single process: the SAE IDs served |
| `SKIP_LOCAL_ID` | `Alice` | Single process: SKIP `localSystemID` |
| `SKIP_REMOTE_ID` | `Bob` | Single process: SKIP `remoteSystemID` |
| `FREEZE` | — | `<local SAE ID>`, `both`, `skip`, `interop` or `all`: requests are accepted but never answered (hung KMS / hung interworking KME) |
| `KEY_ID_PREFIX` | `true` | `false`: ETSI key IDs are plain random UUIDv4 instead of starting with `ffffffff-`; either form is accepted on `dec_keys` |
| `DEBUG` | `false` | `true` logs full requests and responses, **including key material** |

Every request is logged as `[INFO] [status] METHOD URI from <client>`; with built-in TLS the verified client certificate subject (or `PSK="<identity>"`) is appended (`[CN=sw-a,…]`), so you can see which device called and which never did. All log lines: [docs/DORONICUM.md §10](docs/DORONICUM.md#10-logs-debugging-and-faults).

**SAE identity.** With built-in TLS, doronicum takes the verified client certificate subject, and its CN is the calling SAE's ID (ETSI 014 §5.1). Without a client certificate (plain HTTP), doronicum assumes the caller is the first SAE on its KME other than the peer in the path. The plain HTTP port trusts a client-sent identity header, so keep that port on loopback or on a network only the KMEs reach.

---

## Guide: ETSI GS QKD 014

Two SAEs share a key. The **master** SAE asks its KME for a new key for the **backup** SAE and passes the `key_ID` to the backup (in-band, e.g. in IKEv2). The backup fetches the same key by ID from **its own** KME. Each key is delivered once on each side.

![ETSI 014: master SAE gets key_ID + key with enc_keys, passes the key_ID to the backup, backup gets the same key with dec_keys at its own KME](docs/img/etsi014-flow.svg)

**Pair** (as in [docs/DORONICUM.md §4](docs/DORONICUM.md#4-a-pair-over-mutual-tls)): master `sae-a` at kme-a (`:8444`), backup `sae-b` at kme-b (`:8445`):

```bash
P=pki
A="--cacert $P/ca.crt --cert $P/client-sae-a.crt --key $P/client-sae-a.key"   # master: CN = sae-a
B="--cacert $P/ca.crt --cert $P/client-sae-b.crt --key $P/client-sae-b.key"   # backup:  CN = sae-b
KME_A=https://127.0.0.1:8444 KME_B=https://127.0.0.1:8445

# 1. master at kme-a: status of the link to sae-b, then a key for sae-b (GET with query, or POST with body)
curl -s $A $KME_A/api/v1/keys/sae-b/status
curl -s $A "$KME_A/api/v1/keys/sae-b/enc_keys?number=1&size=256"
curl -s $A $KME_A/api/v1/keys/sae-b/enc_keys -H 'Content-Type: application/json' -d '{"number":2,"size":512}'
#    -> {"keys":[{"key_ID":"ffffffff-0100-4…","key":"<base64>"}]}

# 2. backup at kme-b: the same key by ID; the path names the master
curl -s $B "$KME_B/api/v1/keys/sae-a/dec_keys?key_ID=<key_ID>"
curl -s $B $KME_B/api/v1/keys/sae-a/dec_keys -H 'Content-Type: application/json' \
  -d '{"key_IDs":[{"key_ID":"<key_ID>"},{"key_ID":"<key_ID 2>"}]}'
```

The snippets need word splitting of `$A`, `$B`, `$C`: run them in bash, or `setopt sh_word_split` in zsh. On plain HTTP use `http://127.0.0.1:8081` (kme-a) and `:8082` (kme-b) without certificates.

**Across the interworking node** (as in [docs/DORONICUM.md §6](docs/DORONICUM.md#6-two-qkd-networks-over-etsi-gs-qkd-020)): master `sae-a` at kme-a, backup `sae-d` at kme-d; kme-b and kme-c pass the key with ETSI 020.

```bash
curl -s --cacert $P/ca.crt --cert $P/client-sae-a.crt --key $P/client-sae-a.key https://127.0.0.1:8444/api/v1/keys/sae-d/enc_keys
curl -s --cacert $P/ca.crt --cert $P/client-sae-d.crt --key $P/client-sae-d.key "https://127.0.0.1:8447/api/v1/keys/sae-a/dec_keys?key_ID=<key_ID>"
```

**Device settings:** KME address = the TLS port of the device's KME; KME ID = that server cert's CN (`kme-a`, `kme-b`, …); own SAE ID = the CN of its client certificate; peer SAE ID = the other side; key size in **bits** (256).

### ETSI reference

This documentation calls the two SAEs of a key **master** and **backup**. On the wire doronicum keeps the field names ETSI GS QKD 014 v1.1.1 defines, because encryptors parse them: the `status` response carries `slave_SAE_ID`, and `enc_keys` accepts `additional_slave_SAE_IDs`.

| Method | URL | Access | Caller |
| --- | --- | --- | --- |
| Get status | `/api/v1/keys/{backup_SAE_ID}/status` | GET | master SAE |
| Get key | `/api/v1/keys/{backup_SAE_ID}/enc_keys` | GET (query) or POST (body) | master SAE |
| Get key with key IDs | `/api/v1/keys/{master_SAE_ID}/dec_keys` | GET (`?key_ID=`) or POST (body) | backup SAE |

| Parameter | Supported | Notes |
| --- | --- | --- |
| `number` | Yes | 1–128 (`max_key_per_request`) |
| `size` | Yes | **bits**, 64–8192, multiple of 8 (`"size shall be a multiple of 8"`). `size=32` is rejected, which catches the bytes-vs-bits mistake |
| `additional_slave_SAE_IDs` | No | 400; `max_SAE_ID_count` is 0 |
| `extension_mandatory` | No | 400 `"not all extension_mandatory parameters are supported"` (§6.2) |
| `extension_optional` | Ignored | allowed by §6.2 |

Leniency for real clients, beyond the spec: parameters are read from the query **and** a JSON body on GET as well as POST (the body wins), and `dec_keys` also accepts GET with a JSON body (IKEv2 firewall) and the string form `{"key_IDs":["<id>"]}`. A POST with neither a body nor a query returns 400.

* **Key container** (§6.3): `{"keys":[{"key_ID":"…","key":"<base64>"}, …]}`; extension fields are omitted.
* **Status** (§6.1): `source_KME_ID` is this KME, `target_KME_ID` the backup's KME, `master_SAE_ID` the caller. The pool is bottomless: `stored_key_count = max_key_count = 100000`; `key_size 256`, `min_key_size 64`, `max_key_size 8192`, `max_key_per_request 128`, `max_SAE_ID_count 0`.
* **Key IDs**: `ffffffff-SSSS-4xxx-yxxx-xxxxtttttttt`, a UUIDv4 whose first segment is `ffffffff` (some IKEv2 clients require this; `KEY_ID_PREFIX=false` leaves it random), whose second is the key size in bits (`0100` = 256) and whose last 32 bits are the endpoint tag.

| Code | When |
| --- | --- |
| 200 | Success |
| 400 | Bad request: unknown SAE ID, invalid parameter or body, unsupported size/number/extension, master = backup, no QKD path. `dec_keys`: `"one or more keys specified are not found on KME"`: unknown, already delivered, or issued by another master; the whole request fails and no key is delivered |
| 401 | No body. Client certificate CN is not an SAE on this KME, or `dec_keys` from an SAE that is not the key's backup |
| 404 | Path outside the API |
| 405 | Method not allowed (e.g. POST on `/status`) |
| 503 | `enc_keys`: the key could not be handed over to the backup's QKD network (an interworking KME is down, no ack) |

---

## Guide: SKIP (draft-singh-skip-00)

Two encryptors share a key, each through its co-located Key Provider (KP). The initiator gets a key from its KP for the peer KP and passes the `keyId` to the responder (in IKEv2: `PPK_IDENTITY`). The responder fetches the key by ID from **its own** KP, naming the KP that issued it. The responder's copy is zeroized after delivery.

![SKIP: initiator gets keyId + key from KP alice, passes the keyId in IKEv2, responder gets the same key from KP bob naming alice](docs/img/skip-flow.svg)

**Pair** (as in [docs/DORONICUM.md §4](docs/DORONICUM.md#4-a-pair-over-mutual-tls)): KP `alice` at kme-a (`:8444`), KP `bob` at kme-b (`:8445`). Any client cert from the CA works; SKIP has no client identity.

```bash
C="--cacert pki/ca.crt --cert pki/client-sae-a.crt --key pki/client-sae-a.key"
KME_A=https://127.0.0.1:8444 KME_B=https://127.0.0.1:8445

# 1. both encryptors: what can my KP do, who are the peers?
curl -s $C $KME_A/capabilities
#    -> {"entropy":true,"key":true,"algorithm":"PRF","localSystemID":"alice","remoteSystemID":["bob"]}

# 2. initiator (alice's encryptor): a key shared with bob, default 256 bits
curl -s $C "$KME_A/key?remoteSystemID=bob"            # or &size=512
#    -> {"keyId":"0100…","key":"<hex>"}

# 3. responder (bob's encryptor): the same key by ID at its own KP; remoteSystemID names the issuing KP
curl -s $C "$KME_B/key/<keyId>?remoteSystemID=alice"  # a second call returns 400: zeroized

# entropy for the encryptor's own use
curl -s $C "$KME_A/entropy?minentropy=128"
```

**Across the interworking node** (as in [docs/DORONICUM.md §6](docs/DORONICUM.md#6-two-qkd-networks-over-etsi-gs-qkd-020)): alice's encryptor at kme-a (`:8444`), dave's at kme-d (`:8447`).

```bash
curl -s $C "https://127.0.0.1:8444/key?remoteSystemID=dave"
curl -s $C "https://127.0.0.1:8447/key/<keyId>?remoteSystemID=alice"
```

**SKIP over TLS-PSK**, for encryptors without certificates: [docs/DORONICUM.md §5](docs/DORONICUM.md#5-skip-over-tls-psk).

**Device settings:** KP address = the TLS port of the device's KP; the device learns `localSystemID` and its peers from `/capabilities`; the peer is the remote encryptor's `localSystemID`.

### SKIP reference

All methods are GET on the server root (same listener as ETSI). Keys and key IDs are hex.

| URL | Response |
| --- | --- |
| `/capabilities` | `localSystemID` and `remoteSystemID`: every other KP this one can share a key with (reachable in the topology) |
| `/key?remoteSystemID=<peer>[&size=<bits>]` | `{"keyId":"<128-bit hex>","key":"<hex>"}`, default 256 bits |
| `/key/{keyId}?remoteSystemID=<issuing KP>` | the same key, **once**: afterwards it is zeroized and returns 400 |
| `/entropy[?minentropy=<bits>]` | `{"randomStr":"<hex>","minentropy":256}` |

Codes follow the draft: 400 for a missing or unknown `remoteSystemID`, a bad size, or a malformed, unknown, used or foreign keyId (Table 7); 404 for unknown paths; 405 for non-GET; 503 if `/key` cannot hand the key over to the peer's QKD network. The draft defines no error body; doronicum sends `{"message":"…"}`. The keyId carries the key size in its first two bytes and the endpoint tag in its last four.

---

## Guide: ETSI GS QKD 020 (KME ↔ KME)

ETSI 020 connects KMEs of different QKD networks (or vendors, or policy domains) that sit in one interworking node. SAEs never call it. In [docs/DORONICUM.md §6](docs/DORONICUM.md#6-two-qkd-networks-over-etsi-gs-qkd-020), kme-b and kme-c serve it on `:9445` / `:9446`: TLS 1.3 only, and the client certificate CN must be the KME ID of the interworking peer (other certificates get 401).

![ETSI 020: asynchronous ext_keys with 202 and ack callback, synchronous ext_keys with the ack in the 200 response](docs/img/etsi020-modes.svg)

To act as kme-b towards kme-c, for example to test another vendor's KME in place of kme-b or to drive kme-c by hand:

```bash
P=pki; B="--cacert $P/ca.crt --cert $P/server-kme-b.crt --key $P/server-kme-b.key"
C=https://127.0.0.1:9446/kmapi

curl -s $B $C/versions          # {"capabilities":["synchronous_mode"],"versions":["v1"]}

# synchronous mode (no ack_callback_url): kme-c hands the key to kme-d, then answers 200 with the ack
curl -s $B $C/v1/ext_keys -H 'Content-Type: application/json' -d '{
  "keys": [{"key_id": "550e8400-e29b-41d4-a716-446655440000", "value": "wHHVxRwDJs3/bXd38GHP3oe4svTuRpZS0yCC7x4Ly+s="}],
  "initiator_sae_id": "sae-b", "target_sae_ids": ["sae-d"]}'
#   -> [{"key_id_container":[{"key_id":"550e8400-…"}],"ack_status":"relayed","initiator_sae_id":"sae-b","target_sae_ids":["sae-d"]}]

# sae-d now gets that key with ETSI 014 dec_keys at kme-d
curl -s --cacert $P/ca.crt --cert $P/client-sae-d.crt --key $P/client-sae-d.key \
  "https://127.0.0.1:8447/api/v1/keys/sae-b/dec_keys?key_ID=550e8400-e29b-41d4-a716-446655440000"

# asynchronous mode (required): add "ack_callback_url": "https://127.0.0.1:9445/kmapi/v1/ext_keys/ack" -> 202,
# then kme-c POSTs the ack there. Void keys not yet delivered:
curl -s $B $C/v1/ext_keys/void -H 'Content-Type: application/json' \
  -d '{"key_ids":["<key_id>"],"initiator_sae_id":"sae-b","target_sae_ids":["sae-d"]}'
```

**Interconnecting doronicum with another vendor's KMS** over ETSI 020, step by step: [docs/DORONICUM.md §7](docs/DORONICUM.md#7-interconnecting-with-another-kms-over-etsi-gs-qkd-020).

### ETSI 020 reference

| Method | URL | doronicum |
| --- | --- | --- |
| Get versions | `GET /kmapi/versions` | `v1`, capability `synchronous_mode` |
| Transfer keys | `POST /kmapi/v1/ext_keys` | asynchronous (202, then ack) and synchronous (200 with the acks); sends asynchronously |
| Acknowledge | `POST /kmapi/v1/ext_keys/ack` | 200 without body; 400 `key not present` / `ack not understood` |
| Void | `POST /kmapi/v1/ext_keys/void` | asynchronous and synchronous; `voided`, `failed to void` (already delivered), `key not present`; empty `key_ids` needs `all_confirmation: true` |

Errors are RFC 9457 problem details, `{"type":"https://qkd.etsi.org/gs020-interop-kms/<title>","status":…,"title":…,"details":{…}}`:

| Code | When |
| --- | --- |
| 400 | missing parameters, `key_id` not a UUID, `value` not base64, SAE ID over 64 characters, `ack_callback_url` not `https://`, unknown target (`target_sae_id_not_recognized`), route back to the caller (`invalid_routing`) |
| 401 | client certificate is not the interworking peer KME |
| 503 | more than one target (`no_route_multiple_targets`), `extension_mandatory` (`unsupported_mandatory_extension`), no route (`no_known_route`) |

A 400 or 401 leaves no association with the keys (§4.2). `extension_optional` is accepted and not acted on.

---

## Protocol compliance

Checked clause by clause against ETSI GS QKD 014, ETSI GS QKD 020 and draft-singh-skip-00 ([References](#references)); every point below has a case in doronicum's own test suite.

| Requirement | Status |
| --- | --- |
| ETSI §4/§5.1: HTTPS, TLS ≥ 1.2, mutual authentication, SAE identified by its certificate | With built-in `TLS_LISTEN` (client cert CN = SAE ID; others get 401). Plain HTTP is for bring-up only |
| ETSI §5.1: SAE verifies the KME ID from the server certificate | Server cert CN = `KME_ID` = `source_KME_ID` in `status` |
| ETSI §5.2–5.4: methods, URLs, GET/POST, master/backup roles | Yes |
| ETSI §5.3/§5.4 post-conditions: delivered keys leave the pool | Yes: each key is delivered once by `dec_keys`; a batch is all or nothing |
| ETSI §5.4: 401 if the requestor is not the key's backup | Yes, with client certificates |
| ETSI §6.1–6.5: data formats, error messages | Yes; `status_extension` and the `*_extension` fields are omitted (optional) |
| ETSI §6.2: multicast, `extension_mandatory` | Rejected with 400 as specified (`max_SAE_ID_count` 0) |
| SKIP §3: TLS 1.2/1.3, TLS 1.3 `TLS_AES_256_GCM_SHA384` | Yes. TLS-PSK: `PSK_LISTEN` (`doronicum-tlsx`), TLS 1.2 `TLS_DHE_PSK_WITH_AES_256_CBC_SHA384` and `…_CBC_SHA` as Table 1 lists, TLS 1.3 `TLS_AES_256_GCM_SHA384` |
| SKIP §4: GET only, 404/405, JSON responses | Yes |
| SKIP §4.1: capabilities, ≥ 1 `remoteSystemID` | Yes; glob patterns are not used |
| SKIP §4.2: 128-bit hex keyId, default 256-bit key, zeroized after delivery, keyId reveals nothing about the key | Yes; HKDF with a secret seed |
| SKIP §4.3: entropy, default 256 bits | Yes |
| ETSI 020 §4.3: HTTPS, TLS 1.3 or higher, mutual authentication with KME certificates | Yes: `INTEROP_LISTEN` is TLS 1.3 only with client certificates; doronicum's client requires TLS 1.3 |
| ETSI 020 §4.2: asynchronous mode required, synchronous optional | Both served; sent asynchronously |
| ETSI 020 §4.2: no association after 400/401; on errors or timeouts retry or void | Yes: all 400/401 checks run first; failed or unacknowledged `ext_keys` are voided; acks are retried 3 times, then the keys are voided |
| ETSI 020 §4.2 NOTE 2: release keys to SAEs only once relayed | Yes: `enc_keys` waits for the ack |
| ETSI 020 §4.6, §7: SAE IDs ≤ 64 characters, UUID `key_id`, base64 `value`, problem details | Yes; SKIP keyIds are UUIDv4 bit patterns so they travel as `key_id` |
| ETSI 020 §6.2: multiple targets, extensions | One target; `extension_mandatory` rejected with 503 as specified |

Deliberate deviations: the request-shape leniency listed in the ETSI 014 reference, the key pool never running dry, and ETSI 020 accepted without a client certificate on doronicum's plain HTTP port (bring-up only; built-in TLS always requires one).

---

## Fault injection

`FREEZE` makes the chosen endpoints accept the TCP/TLS connection and the request, then never answer, until the client gives up. `FREEZE=interop` on kme-c freezes only its ETSI 020 endpoints (a hung interworking KME). Use it to test client timeouts and retries. Outages at runtime, without restarting (e.g. a device's fallback to its static key and its return to the QKD key; wait for a re-key after each step):

| Command | Device sees | Recover with |
| --- | --- | --- |
| `kill -STOP <pid of kme-a>` | KME hangs; issued keys are kept | `kill -CONT <pid>` |
| `kill <pid of kme-a>` | connection refused | start kme-a again |
| `kill <pid of kme-c>` (ETSI 020) | keys across the interworking node: `enc_keys` 503; a↔b keys unaffected | start kme-c again |

A stopped KME forgets the keys it issued for its own SAEs and the keys handed over to it; a paused one does not. Keys between the two ends of a QKD link need no stored state.

---

## Testing

doronicum's own suite checks the simulator against the specifications in CI, over plain HTTP, built-in TLS (crypto/tls and tlsx) and TLS-PSK, also with the FIPS 140-3 build; an encryptor suite runs a real encryptor against it:

| Suite | Covers |
| --- | --- |
| ETSI 014 | 38 cases for one master/backup pair: status, `enc_keys` and `dec_keys` request shapes, sizes, numbers, single delivery, atomic batches, wrong master, extensions, errors, `/link` not exposed, the 401 cases |
| SKIP | 23 cases for one pair of KPs, each mirroring its ETSI counterpart where SKIP has one, plus zeroization, wrong issuer and `/entropy` |
| ETSI 020 | 23 cases against an interworking KME: versions, `ext_keys` synchronous and asynchronous, every 400/401/503 case, void, ack errors, TLS 1.2 refused, ETSI 020 not on the SAE port |
| TLS-PSK | 9 cases: both Table 1 suites, the key at both KPs, zeroization, ETSI 014 and `/link` refused, wrong PSK refused |
| Network | ETSI and SKIP keys in all twelve directions of a ═ b ─ c ═ d, SKIP zeroization at the destination, status across networks, an interworking KME outage |
| Encryptor | two [Arnika](https://github.com/arnika-project/arnika) nodes (latest v1.x) with a WireGuard tunnel, keyed over ETSI 014 on one pair and across ETSI 020: each sets a PSK from its KME, both hold the same PSK, it rotates, the tunnel carries traffic |

To test your own encryptor: run a setup from [docs/DORONICUM.md](docs/DORONICUM.md), check the KME first as the encryptor will see it with `qkdpki check` ([docs/QKDPKI.md §3.18](docs/QKDPKI.md#318-before-connecting-an-encryptor-check-the-running-kme)), then follow [docs/DORONICUM.md §8](docs/DORONICUM.md#8-connecting-an-encryptor).

---

## Limitations

| Feature | Behaviour |
| --- | --- |
| Key source | Pseudo-random (HKDF); no QKD, no key rate, the pool never runs dry |
| Storage | In memory; locally issued IDs are lost on restart. One map entry per issued or delivered key, never expired |
| QKD link | Simulated by a shared `KEY_SEED`: both KMEs compute the link's keys, nothing is sent between them. Only keys that leave the link (ETSI 020 setups) are pushed over plain HTTP (vendor-internal, unauthenticated) |
| ETSI 020 | One target SAE per request; no extensions; no retry of `ext_keys` (voided instead) |
| SAE authentication | Client cert CN = SAE ID (built-in TLS); no other mapping (e.g. device hostnames) |
| Key multicast, extensions | Not supported |
| TLS-PSK (SKIP's recommended mode) | `doronicum-tlsx` only. It uses tlsx, a young fork of Go's crypto/tls, so the default build leaves it out; it is not FIPS 140-3 capable and refuses to start in FIPS mode. TLS 1.3 binds the PSK to SHA-384 (`TLS_AES_256_GCM_SHA384`, SKIP Table 1); clients that bind it to SHA-256 (the RFC 8446 default, e.g. `openssl s_client -psk`) connect with TLS 1.2 |
| Built-in TLS | Certificates and PSKs are loaded at start (restart after re-issuing); HTTP/1.1 only on the TLS-PSK port |

## Roadmap

- Key-rate / exhaustion simulation (`stored_key_count` that drains and refills) and error-rate injection

## References

- [ETSI GS QKD 014 V1.1.1 (2019-02)](https://www.etsi.org/deliver/etsi_gs/QKD/001_099/014/01.01.01_60/gs_qkd014v010101p.pdf): REST-based key delivery API
- ETSI GS QKD 020 V1.1.1 (2026-06): REST-based interoperable key management systems; OpenAPI at [forge.etsi.org/rep/qkd/gs020-interop-kms](https://forge.etsi.org/rep/qkd/gs020-interop-kms)
- [draft-singh-skip-00](https://datatracker.ietf.org/doc/html/draft-singh-skip-00): Secure Key Integration Protocol
- [RFC 8784](https://datatracker.ietf.org/doc/html/rfc8784): Mixing preshared keys in IKEv2 for post-quantum security
- [Arnika](https://github.com/arnika-project/arnika): open-source QKD/PQC key agent; doronicum was originally based on its KMS simulator (Apache-2.0), since rewritten
