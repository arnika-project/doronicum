# Testing an encryptor against doronicum

doronicum stands in for the QKD KMS, so an encryptor (a router, firewall, switch, VPN gateway, software agent: any QKD key consumer) can be integrated and tested before a real QKD system is available. This manual shows how to set doronicum up for an encryptor, configure the encryptor, and run and judge the tests, with examples for the usual scenarios.

doronicum's own correctness is tested separately ([TESTING.md](TESTING.md), `make seq-all`): when an integration fails, start from the assumption that the simulator is right and check the encryptor's settings and logs first. AI agents automating these cycles: [AGENTS.md](../AGENTS.md).

- [Testing an encryptor against doronicum](#testing-an-encryptor-against-doronicum)
  - [1. How it works](#1-how-it-works)
  - [2. Pick a scenario](#2-pick-a-scenario)
  - [3. Certificates and keys](#3-certificates-and-keys)
  - [4. Start doronicum](#4-start-doronicum)
  - [5. Configure the encryptor](#5-configure-the-encryptor)
  - [6. Watch and judge the test](#6-watch-and-judge-the-test)
  - [7. Scenarios](#7-scenarios)
    - [A. ETSI 014 pair, mutual TLS](#a-etsi-014-pair-mutual-tls)
    - [B. One encryptor, curl as the peer](#b-one-encryptor-curl-as-the-peer)
    - [C. SKIP pair, mutual TLS](#c-skip-pair-mutual-tls)
    - [D. SKIP over TLS-PSK](#d-skip-over-tls-psk)
    - [E. Across ETSI 020](#e-across-etsi-020)
    - [F. Plain HTTP bring-up](#f-plain-http-bring-up)
    - [G. Compare TLS implementations](#g-compare-tls-implementations)
    - [H. FIPS 140-3](#h-fips-140-3)
    - [I. Outages, hangs and re-keying](#i-outages-hangs-and-re-keying)
    - [J. Native, without Docker](#j-native-without-docker)
  - [8. The reference encryptor: Arnika](#8-the-reference-encryptor-arnika)
  - [9. Adding your encryptor to the automated suite](#9-adding-your-encryptor-to-the-automated-suite)
  - [10. Troubleshooting](#10-troubleshooting)

---

## 1. How it works

Each encryptor talks to **its own KME** (one doronicum process), as it would to its own QKD KMS. The KMEs share keys among themselves:

- **Pair** (`kme-a ═ kme-b`): two KMEs on one simulated QKD link (a shared `KEY_SEED`: both compute the same keys, nothing passes between them), the usual point-to-point setup. Encryptor A at kme-a, encryptor B at kme-b.
- **Across ETSI 020** (`kme-a ═ kme-b ─ kme-c ═ kme-d`): two QKD networks joined in an interworking node. Encryptor A at kme-a, encryptor B at kme-d; every key crosses the ETSI GS QKD 020 link between kme-b and kme-c. Tests encryptors in a multi-network deployment.

The protocols an encryptor can use:

| Protocol | Encryptor role | Its identity | Key request | Peer fetches the key |
| --- | --- | --- | --- | --- |
| ETSI GS QKD 014 | SAE | client certificate, CN = SAE ID (§5.1) | `GET/POST /api/v1/keys/{peer SAE}/enc_keys` (master) | `GET/POST /api/v1/keys/{master SAE}/dec_keys?key_ID=…` (backup) |
| SKIP | encryptor of a Key Provider (KP) | none; any certificate from the CA, or a TLS-PSK identity | `GET /key?remoteSystemID={peer KP}` | `GET /key/{keyId}?remoteSystemID={issuing KP}` |

The names in every setup:

| Node | KME ID | ETSI 014 SAE | SKIP KP | Client certificate | TLS port | TLS-PSK port | Plain HTTP (host loopback) |
| --- | --- | --- | --- | --- | --- | --- | --- |
| a | `kme-a` | `sae-a` | `alice` | `client-sae-a` | `:8444` | `:8448` | `127.0.0.1:8081` |
| b | `kme-b` | `sae-b` | `bob` | `client-sae-b` | `:8445` | `:8449` | `127.0.0.1:8082` |
| c (ETSI 020) | `kme-c` | `sae-c` | `clara` | `client-sae-c` | `:8446` | `:8450` | `127.0.0.1:8083` |
| d (ETSI 020) | `kme-d` | `sae-d` | `dave` | `client-sae-d` | `:8447` | `:8451` | `127.0.0.1:8084` |

The TLS and TLS-PSK ports listen on every interface of the Docker host; the plain HTTP ports only on its loopback.

The cycle, step by step (§2–§6):

![The encryptor test cycle: scenario, certificates, start and wait, self-check, configure the encryptor, observe, judge; on failure, run the matching doronicum cell first](img/encryptor-cycle.svg)

## 2. Pick a scenario

| Your encryptor … | Protocol | Transport (`FRONT`, `PSK`) | Topology | Scenario |
| --- | --- | --- | --- | --- |
| speaks ETSI 014 with certificates (the common case) | ETSI 014 | `FRONT=tls` | pair | [A](#a-etsi-014-pair-mutual-tls) |
| is one device only (no second encryptor yet) | ETSI 014 / SKIP | `FRONT=tls` | pair, curl as the peer | [B](#b-one-encryptor-curl-as-the-peer) |
| speaks SKIP with certificates | SKIP | `FRONT=tls` | pair | [C](#c-skip-pair-mutual-tls) |
| speaks SKIP with a pre-shared key only | SKIP | `PSK=1` | pair | [D](#d-skip-over-tls-psk) |
| will run across QKD networks | either | as above | ETSI 020 | [E](#e-across-etsi-020) |
| is being brought up, TLS not configured yet | either | `FRONT=none` | pair | [F](#f-plain-http-bring-up) |
| fails the TLS handshake | either | `tls`, `tlsx`, `caddy` | pair | [G](#g-compare-tls-implementations) |
| runs in a FIPS 140-3 mode | ETSI 014 / SKIP | `FRONT=tls FIPS=1` | pair | [H](#h-fips-140-3) |
| must survive KMS outages and hangs | either | any | pair / ETSI 020 | [I](#i-outages-hangs-and-re-keying) |
| must be tested without Docker, on an appliance | either | built-in TLS | pair, ETSI 020 | [J](#j-native-without-docker), [DORONICUM.md](DORONICUM.md) |

## 3. Certificates and keys

`qkdpki` ([manual](QKDPKI.md); `make qkdpki` builds `build/qkdpki`, releases ship it) writes everything to `pki/certs/` and keeps the CA across runs, because devices trust it. `make up FRONT=tls` (any front end but `none`, or `PSK=1`) runs `qkdpki setup` for the default set. Server certificates must name the address the encryptor dials (some encryptors check the IP SAN, others the CN = KME ID; doronicum's certificates satisfy both):

```bash
qkdpki setup kme-a=192.0.2.10 kme-b=192.0.2.10      # server certs for the Docker host's address (keeps an existing CA)
qkdpki client sae-a; qkdpki client sae-b             # ETSI 014: one client cert per SAE, CN = SAE ID
qkdpki client enc-a                                  # SKIP: any name
qkdpki sign enc-a.csr --cn sae-a                     # or sign a CSR generated on the encryptor
qkdpki psk enc-a                                     # TLS-PSK: a 32-byte key for identity enc-a in psk.txt
qkdpki check 192.0.2.10:8444 --kme-id kme-a --client sae-a   # what the encryptor will see
# on the encryptor's host (or one next to it), with only ca.crt and its own files:
qkdpki check 192.0.2.10:8444 --ca ca.crt --client client-sae-a.p12 --get /api/v1/keys/sae-b/status
```

![qkdpki check from the encryptor's host: with only ca.crt and its certificate it connects like the encryptor and checks connect, chain, names, CN, client certificate and one request](img/qkdpki-check.svg)

Import on the encryptor: `pki/certs/ca.crt` as trusted CA, then its `client-<SAE>.p12` (password `changeme`), or `client-<SAE>.crt` with `client-<SAE>.key` (or the AES-encrypted `client-<SAE>.enc.key`, for encryptors that accept only encrypted or FIPS-approved key formats). The [README](../README.md#certificates) lists every file and format. Certificates are valid from the moment they are issued: set the encryptor's clock (NTP). An encryptor that pins the KME certificate needs it re-imported after every re-issue (`qkdpki` keeps valid ones). Re-IP, rename, renewal and revocation: [QKDPKI.md](QKDPKI.md).

## 4. Start doronicum

**Natively**, one `doronicum` process per KME, with the names and ports of the table in §1 ([DORONICUM.md](DORONICUM.md): pair §4, TLS-PSK §5, across ETSI 020 §6):

```bash
qkdpki setup --dir pki kme-a=<host IP> kme-b=<host IP> client:sae-a client:sae-b
seed=$(doronicum seed)
NETWORK=network.json NODE=a KEY_SEED=$seed LISTEN=127.0.0.1:8081 DEBUG=true \
  TLS_LISTEN=:8444 TLS_CERT=pki/server-kme-a.crt TLS_KEY=pki/server-kme-a.key TLS_CA=pki/ca.crt doronicum &
NETWORK=network.json NODE=b KEY_SEED=$seed LISTEN=127.0.0.1:8082 DEBUG=true \
  TLS_LISTEN=:8445 TLS_CERT=pki/server-kme-b.crt TLS_KEY=pki/server-kme-b.key TLS_CA=pki/ca.crt doronicum &
```

**With Docker**, the alternative: one command per setup, every scenario below, and the test cells (the TLS ports are reachable from the network):

```bash
make up FRONT=tls                  # pair a ═ b, built-in mutual TLS on :8444/:8445
make up FRONT=tls PSK=1            # plus SKIP over TLS-PSK on :8448/:8449
make up-etsi020 FRONT=tls          # two pairs, SAE ports :8444-:8447, ETSI 020 between kme-b and kme-c
DEBUG=true make up FRONT=tls       # debug logging: every request and response in full, key material included
make down                          # stop
```

Each `make up…` replaces the setup running before; with Docker, the PKI lives in `pki/certs/` (`make pki`). Start options: `FRONT=none|tls|tlsx|caddy`, `PSK=1`, `FIPS=1`, `DEBUG=true`, `FREEZE_A`…`FREEZE_D` ([I](#i-outages-hangs-and-re-keying)); the README's [Configuration](../README.md#configuration) lists every variable. Natively: [J](#j-native-without-docker) and [DORONICUM.md](DORONICUM.md).

Check that the KMEs answer before configuring the encryptor:

```bash
qkdpki check 127.0.0.1:8444 --ca pki/ca.crt --client pki/client-sae-a.crt --get /api/v1/keys/sae-b/status   # natively
CLIENT_CERTS=pki/certs bash ci/wait.sh https://127.0.0.1:8444 https://127.0.0.1:8445 && echo ready    # Docker
```

## 5. Configure the encryptor

**ETSI 014** (encryptor A at kme-a, peer B at kme-b):

| Setting | Value |
| --- | --- |
| KME address | `https://<Docker host>:8444` (B: `:8445`) |
| KME ID (where asked) | `kme-a` (B: `kme-b`), the CN of the server certificate |
| Own SAE ID | `sae-a` (B: `sae-b`), the CN of its client certificate |
| Peer SAE ID | `sae-b` (B: `sae-a`) |
| Key size | 256 bits (64 … 8192, multiples of 8); in **bits**, not bytes |
| Trusted CA | `pki/certs/ca.crt` |
| Client certificate | `client-sae-a.p12`, or `.crt` + `.key` / `.enc.key` |

**SKIP** (encryptor A at KP `alice` on kme-a, peer B at `bob` on kme-b):

| Setting | Value |
| --- | --- |
| KP address | `https://<Docker host>:8444` (B: `:8445`); TLS-PSK: `:8448` (B: `:8449`) |
| Remote system ID | `bob` (B: `alice`); the encryptor also learns its own `localSystemID` from `GET /capabilities` |
| Authentication | a client certificate from the CA, or TLS-PSK identity + hex key from `pki/certs/psk.txt` |
| TLS | 1.2 or 1.3; TLS-PSK: 1.2 `DHE-PSK-AES256-CBC-SHA384` / `…-CBC-SHA` / `…-GCM-SHA384`, 1.3 `TLS_AES_256_GCM_SHA384` |

Every request names exactly one peer.

## 6. Watch and judge the test

```bash
docker logs -f doronicum-kms-a-1                     # live, one KME
make logs                                            # snapshot of every container: build/logs/<run>/manual/
make trace KEY=<key ID>                              # one key through every KME, in time order
```

Every request is one line with status, path, caller and (over TLS) the verified identity:

```
[INFO] [200] GET /api/v1/keys/sae-b/enc_keys?number=1&size=256 from 192.0.2.20:51234 [CN=sae-a,OU=KMS,O=doronicum]
[INFO] [200] GET /api/v1/keys/sae-a/dec_keys?key_ID=ffffffff-0100-… from 192.0.2.21:40112 [CN=sae-b,OU=KMS,O=doronicum]
```

With `DEBUG=true` the TLS parameters follow (`[DEBUG] [TLS] TLS 1.3 TLS_AES_128_GCM_SHA256 X25519MLKEM768 from … [CN=…]`), failed handshakes are logged as `[TLS] http: TLS handshake error from …: <reason>`, and a TLS-PSK port logs what each client offered (`[DEBUG] [TLS] PSK ClientHello from …: suites=[…] groups=[…]`).

**The test passes when:**

1. Both encryptors hold the same key: compare the key the encryptor installed (its key ID, or a hash of the key in its debug output) with `make trace KEY=<key ID>`.
2. Traffic flows through the protected tunnel or link.
3. Keys are renewed at the encryptor's re-key interval: a new `enc_keys` / `/key` line each interval, each followed by the peer's `dec_keys` / `/key/{keyId}` with `200`.
4. The log shows no `4xx`/`5xx` answers the encryptor caused (`grep -v '\[200\]' kms-*.log`), and over TLS the right identity (`[CN=sae-a,…]`) at the right KME.
5. After an injected fault ([I](#i-outages-hangs-and-re-keying)) the encryptor falls back as configured and recovers on its own.

Write the result down with the log directory (`make logs`); `build/logs/` contains key material, keep it in the lab.

## 7. Scenarios

### A. ETSI 014 pair, mutual TLS

```bash
qkdpki setup kme-a=192.0.2.10 kme-b=192.0.2.10 client:sae-a client:sae-b
DEBUG=true make up FRONT=tls
```

Encryptor A: KME `https://192.0.2.10:8444`, KME ID `kme-a`, own SAE `sae-a`, peer `sae-b`, certificate `client-sae-a`. Encryptor B: `:8445`, `kme-b`, `sae-b`, peer `sae-a`, `client-sae-b`. Expect `enc_keys` at one KME and `dec_keys` with the same key ID at the other; which side is master depends on the encryptors.

A `401` without body at a KME means the certificate's CN is not a SAE of that KME (e.g. B's certificate used against kme-a); a `400` on `dec_keys` with a valid ID means the path names the wrong master SAE.

### B. One encryptor, curl as the peer

Test one device before the second exists: the device is sae-a at kme-a, curl plays sae-b at kme-b.

```bash
kc() { curl -s --cacert pki/certs/ca.crt --cert pki/certs/$1.crt --key pki/certs/$1.key "${@:2}"; echo; }

# the device is master: take the key ID kme-a gave it (DEBUG=true logs the response), fetch the same key as sae-b
docker logs doronicum-kms-a-1 2>&1 | grep -o '"key_ID":"[^"]*"' | tail -1
kc client-sae-b "https://127.0.0.1:8445/api/v1/keys/sae-a/dec_keys?key_ID=<key ID>"

# the device is backup: request a key as sae-b and hand the key ID to the device (its CLI or API)
kc client-sae-b https://127.0.0.1:8445/api/v1/keys/sae-a/enc_keys
```

SKIP works the same way: `kc client "https://127.0.0.1:8445/key?remoteSystemID=alice"` as bob's encryptor, `…/key/<keyId>?remoteSystemID=alice` to fetch alice's key.

### C. SKIP pair, mutual TLS

```bash
DEBUG=true make up FRONT=tls
```

Encryptor A: KP `https://192.0.2.10:8444`, remote system `bob`, any client certificate from the CA (e.g. `client`). Encryptor B: `:8445`, remote system `alice`. Expect `GET /key?remoteSystemID=bob` at kme-a and `GET /key/<keyId>?remoteSystemID=alice` at kme-b; a key fetched a second time answers `400` (zeroized after delivery, SKIP §4.2.2).

### D. SKIP over TLS-PSK

```bash
qkdpki setup psk:enc-a psk:enc-b        # prints identity and hex key per device
DEBUG=true make up FRONT=tls PSK=1      # TLS-PSK on :8448 (alice) and :8449 (bob)
```

Configure each encryptor with its identity and hex key, KP address `:8448` / `:8449`. The log names the identity of each request (`[PSK="enc-a"]`). If the handshake fails, the `PSK ClientHello` debug line shows the suites and groups the encryptor offered; doronicum offers the SKIP Table 1 suites. Not in FIPS mode (tlsx, [H](#h-fips-140-3)).

### E. Across ETSI 020

```bash
qkdpki setup kme-a=192.0.2.10 kme-d=192.0.2.10 client:sae-a client:sae-d
DEBUG=true make up-etsi020 FRONT=tls
```

Encryptor A at kme-a (`:8444`, SAE `sae-a`, peer `sae-d`), encryptor B at kme-d (`:8447`, SAE `sae-d`, peer `sae-a`); SKIP: KPs `alice` and `dave`. A key requested at kme-a goes kme-a → kme-b (QKD) → kme-c (ETSI 020) → kme-d (QKD) before kme-a answers; `make trace KEY=<id>` shows every hop, `[ETSI020]` lines in `kms-b.log` / `kms-c.log` the interworking. `enc_keys` answers `503` if the far side cannot be reached.

### F. Plain HTTP bring-up

```bash
DEBUG=true make up                      # FRONT=none: http://127.0.0.1:8081 / 8082, loopback only
```

For an encryptor (or a script) on the Docker host whose TLS is not configured yet: the protocol flow without certificates. Without a certificate, kme-a assumes the caller is its own SAE (`sae-a`). Not standard-compliant (ETSI 014 §5.1 requires mutual TLS) and never for devices on the network: plain HTTP trusts any identity.

### G. Compare TLS implementations

When the handshake fails, rerun the same setup with another TLS stack to tell an encryptor problem from an implementation corner:

```bash
DEBUG=true make up FRONT=tls     # Go crypto/tls (preferred)
DEBUG=true make up FRONT=tlsx    # tlsx, the same versions, suites and groups (TLS_IMPL=tlsx)
DEBUG=true make up FRONT=caddy   # Caddy in front, then docker logs doronicum-caddy-a-1
```

All three offer TLS 1.2 (ECDHE with AES-GCM or ChaCha20) and 1.3, key exchange X25519MLKEM768, X25519, P-256, P-384, P-521 (built-in TLS and tlsx also the post-quantum SecP256r1MLKEM768, SecP384r1MLKEM1024 and MLKEM1024), and require a client certificate signed by the CA. If all three refuse the encryptor, its TLS settings are the cause (version, suite, group, certificate, clock).

### H. FIPS 140-3

```bash
DEBUG=true make up FRONT=tls FIPS=1      # the CMVP-validated Go Cryptographic Module, FIPS mode on
```

The start-up log says `[CONF] FIPS 140-3 mode=true`. TLS is limited to approved algorithms (AES-GCM; the ML-KEM groups, P-256, P-384, P-521; TLS 1.2 with Extended Master Secret), the shape a FIPS-mode encryptor expects. TLS-PSK and `FRONT=tlsx` refuse to start in FIPS mode.

### I. Outages, hangs and re-keying

```bash
FREEZE_A=sae-b DEBUG=true make up FRONT=tls     # kme-a accepts requests naming sae-b but never answers (hung KMS)
FREEZE_A=all DEBUG=true make up FRONT=tls       # kme-a hangs on everything
docker pause doronicum-kms-a-1                  # KME hangs, keys kept; docker unpause … to recover
docker stop doronicum-kms-a-1                   # KME down, connection refused; docker start … (forgets its issued keys)
docker stop doronicum-kms-c-1                   # across ETSI 020 (scenario E): a ↔ d fails with 503, a ↔ b keeps working
```

Watch the encryptor's timeout, retry and fallback (e.g. its static key or tunnel teardown), and that it returns to QKD keys once the KME is back; wait one re-key interval after each step. The README's [Fault injection](../README.md#fault-injection) lists every mode.

### J. Native, without Docker

doronicum is one static binary: release archives for Linux, macOS and FreeBSD on amd64 and arm64 (`doronicum`, `doronicum-tlsx` with TLS-PSK, `doronicum-fips`), or `make build` / `make dist` from source. A pair as two processes, e.g. on an appliance or a lab host, configured by environment only:

```bash
cat > network.json <<'EOF'
{
  "nodes": [
    { "id": "a", "kme_id": "kme-a", "saes": ["sae-a"], "skip_ids": ["alice"], "url": "http://127.0.0.1:8081" },
    { "id": "b", "kme_id": "kme-b", "saes": ["sae-b"], "skip_ids": ["bob"],   "url": "http://127.0.0.1:8082" }
  ],
  "links": [["a", "b"]]
}
EOF
seed=$(doronicum seed)           # the same on both KMEs of a QKD link
C=pki/certs
NETWORK=network.json NODE=a KEY_SEED=$seed LISTEN=127.0.0.1:8081 TLS_LISTEN=:8444 \
  TLS_CERT=$C/server-kme-a.crt TLS_KEY=$C/server-kme-a.key TLS_CA=$C/ca.crt DEBUG=true ./build/doronicum &
NETWORK=network.json NODE=b KEY_SEED=$seed LISTEN=127.0.0.1:8082 TLS_LISTEN=:8445 \
  TLS_CERT=$C/server-kme-b.crt TLS_KEY=$C/server-kme-b.key TLS_CA=$C/ca.crt DEBUG=true ./build/doronicum &
```

The plain HTTP `LISTEN` port carries the key handover between the KMEs and trusts its callers: keep it on loopback, or on a network only the KMEs reach. A single process (neither `NETWORK` nor `NODE`) is both KMEs of a pair with SAEs `CONSA`/`CONSB` and KPs `Alice`/`Bob` (README: [Topologies](../README.md#topologies)). Add `PSK_LISTEN=:8448 PSK_FILE=$C/psk.txt` with a `make build TAGS=tlsx` binary for TLS-PSK. Every native setup, two QKD networks over ETSI 020 included: [DORONICUM.md](DORONICUM.md).

## 8. The reference encryptor: Arnika

[Arnika](https://github.com/arnika-project/arnika) (open source) is the encryptor doronicum tests itself against: two Arnika nodes with a WireGuard tunnel, each taking ETSI 014 keys from its own KME and setting them as the tunnel's pre-shared key. Either node may act as master. The encryptor suite runs the latest Arnika v1.x release (`ARNIKA_VERSION` to pin one) over every ETSI 014 transport, on a pair and across ETSI 020:

| `enc-`… | `http` | `tls` | `tlsx` | `caddy` |
| --- | --- | --- | --- | --- |
| `arnika-etsi014`: arnika-1 at kme-a ⇄ arnika-2 at kme-b | `enc-arnika-etsi014-http` | `…-tls` | `…-tlsx` | `…-caddy` |
| `arnika-etsi014-etsi020`: arnika-1 at kme-a ⇄ arnika-2 at kme-d | `enc-arnika-etsi014-etsi020-http` | `…-tls` | `…-tlsx` | `…-caddy` |

```bash
make enc-arnika-etsi014-tls          # one cell
make enc-arnika-etsi014-etsi020      # one row: across ETSI 020, every transport
make enc-all                         # every cell, then the overview (build/logs/<run>/report.md)
make enc-all FIPS=1                  # the FIPS build, without tlsx
make up-arnika FRONT=tls             # by hand: the pair with two Arnika nodes …
make test-arnika FRONT=tls           # … and its checks (ARNIKA_FAR=d after make up-arnika-etsi020)
```

`ci/test-arnika.sh` checks: each node set a PSK from its KME; both hold the same PSK; it rotates after the interval; the tunnel carries a ping; each KME served the keys to the right SAE (over TLS: `CN=sae-a` / `CN=sae-b|d`); across ETSI 020, kme-b and kme-c passed the keys on (`ext_keys: HTTP 202`). Needs the WireGuard kernel module in the Docker host (Docker Desktop and GitHub's Ubuntu runners have it) and GitHub access for the release download. Logs: `arnika-1.log`, `arnika-2.log` next to the KME logs.

The overview at the end of a run:

```md
## Encryptors against doronicum

| Cell | Result | Passed | Failed | Time |
| --- | --- | --- | --- | --- |
| enc-arnika-etsi014-etsi020-http | PASSED | 8 | 0 | 26 s |
| enc-arnika-etsi014-etsi020-tls | PASSED | 8 | 0 | 19 s |
…
```

## 9. Adding your encryptor to the automated suite

An encryptor that runs in a container (or can be driven from one) joins the suite the way Arnika does:

1. **Compose overlay** `docker/compose.<name>.yaml`: the encryptor's services, reaching their KMEs at `${…_KMS_1}` / `${…_KMS_2}` (`http://kms-a:8080` for plain HTTP, `https://kme-a:8444` for TLS: the names match the server certificates), with `../pki/certs` mounted. See `docker/compose.arnika.yaml`.
2. **Check script** `ci/test-<name>.sh`: source `ci/lib.sh` and express every verdict with `check '<label>' "<got>" "<want>"` (or `run_case` for HTTP calls), so each prints one `[PASS]` / `[FAIL]` line for the overview; end with `finish`. Judge what an operator would: same key on both ends, renewal, traffic, the identities in the KME logs. See `ci/test-arnika.sh`.
3. **Makefile**: an `up-<name>` target (like `up-arnika`, using `arnika_up` as the model), add `<name>-etsi014` (and others) to `ENC_PROTOS` with its `VIAS_<name>-…` transports, and an `_enc-<name>-<protocol>` target that starts the setup, waits (`$(WAIT) $(A) $(B)`) and runs the check script. The cells `enc-<name>-<protocol>-<via>`, the rows and `enc-all` follow.

## 10. Troubleshooting

| Symptom (encryptor or KME log) | Cause, fix |
| --- | --- |
| no request reaches the KME | address or port wrong, firewall between encryptor and Docker host, or the encryptor still uses plain HTTP: `curl -v` the same URL from the encryptor's network |
| `[TLS] http: TLS handshake error …: tls: client didn't provide a certificate` | the encryptor sends no client certificate (ETSI 014 requires one) |
| `… failed to verify certificate: x509: certificate signed by unknown authority` | the encryptor's certificate is not from `pki/certs/ca.crt` |
| `… remote error: tls: bad certificate` / `unknown certificate authority` | the encryptor refused doronicum's certificate: it does not trust `ca.crt`, or the address / KME ID does not match |
| `… no cipher suite supported by both client and server` / `no ECDHE curve supported by both client and server` | its TLS settings: compare with [G](#g-compare-tls-implementations); in FIPS mode only approved algorithms |
| `… bad record MAC` on a TLS-PSK port | wrong PSK, or identity and key mixed up |
| the encryptor rejects the server certificate | it dials an address the certificate does not name (`qkdpki check <that address>:<port> --kme-id kme-a`, then `qkdpki update kme-a --ip <that address>`), or it pins an older certificate; check its clock |
| ETSI 014 `401` without body | the client certificate CN is not a SAE of that KME; `qkdpki check <kme>:<port> --ca ca.crt --client <its certificate> --get /api/v1/keys/<peer>/status` from the encryptor's host shows which |
| ETSI 014 `400` `{"message": …}` | read the message: unknown SAE, wrong master SAE in the `dec_keys` path, key size not a multiple of 8, key already delivered |
| SKIP `400` on `/key/{keyId}` | the key was already fetched (zeroized), or `remoteSystemID` names the wrong issuing KP |
| `503` | across ETSI 020: the far KMEs or the interworking link are down or frozen (`[HANDOVER]`, `[ETSI020]` lines) |
| keys differ between the encryptors | they fetched different key IDs: `make trace KEY=<id>` for each; check which side is master and that the backup uses the ID it received |
| the encryptor hangs | a `FREEZE` setting or a paused KME from an earlier fault test: `make up …` again without it |
