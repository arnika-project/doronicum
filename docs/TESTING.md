# Testing doronicum

doronicum itself runs natively, one binary per KME ([DORONICUM.md](DORONICUM.md)); its test suites use Docker, so that every protocol and transport runs in a fixed, repeatable setup. doronicum is tested in two separate suites. **This guide covers doronicum's own tests** (`make seq-…`): the simulator against the ETSI 014, SKIP and ETSI 020 specifications, over every transport, so that an encryptor integration can trust it. Testing an encryptor against doronicum (`make enc-…`, or your own device) is [ENCRYPTORS.md](ENCRYPTORS.md); AI agents start at [AGENTS.md](../AGENTS.md).

This guide takes you from a fresh checkout to a passing test run, then shows how to read the results, follow one key through the logs, and test by hand. Protocol details are in the [README](../README.md) guides.

![What make seq-… does: start, wait, test, collect](img/test-sequence.svg)

- [1. Prerequisites](#1-prerequisites)
- [2. The two setups](#2-the-two-setups)
- [3. Run a test sequence](#3-run-a-test-sequence)
- [4. Read the result](#4-read-the-result)
- [5. Inspect the logs](#5-inspect-the-logs)
- [6. Test by hand](#6-test-by-hand)
- [7. Faults and outages](#7-faults-and-outages)
- [8. Stop and clean up](#8-stop-and-clean-up)
- [9. CI and act](#9-ci-and-act)
- [10. Troubleshooting](#10-troubleshooting)

---

## 1. Prerequisites

| Tool | For |
| --- | --- |
| Docker with Compose v2 | the setups (one container per KMS; per Caddy and Arnika node where used) |
| `make`, `bash`, `curl`, `openssl` | the sequences and test scripts (`openssl s_client` for TLS-PSK) |
| Go (version in `go.mod`) | `make test` (unit tests), native builds, and `make pki` (`qkdpki setup`); without Go, `make pki` runs `qkdpki` in the Go build image |
| [act](https://github.com/nektos/act) | optional: the GitHub CI job, locally |

Free host ports: `8444`–`8447` (SAEs), `9445`–`9446` (ETSI 020), `8448`–`8451` (TLS-PSK), `127.0.0.1:8081`–`8084` (plain HTTP to each KMS, for debugging).

Certificates are created on first use (`qkdpki setup` → `pki/certs/`, with Go or in the Go build image), nothing to do by hand.

## 2. The two setups

**Pair.** Two KMEs on one simulated QKD link: they share `KEY_SEED` and compute the same keys; nothing passes between them. Each SAE calls its own KME over mutual TLS with its own client certificate; the certificate CN is the SAE ID.

![Pair setup: sae-a → kms-a :8444 (built-in TLS) ═ QKD ═ kms-b :8445 (built-in TLS) ← sae-b](img/setup-pair.svg)

**ETSI 020: two pairs.** Two independent QKD networks with different link seeds. kme-b and kme-c sit in one interworking node and pass keys with ETSI GS QKD 020, so every SAE can share a key with every other SAE, also a ↔ d.

![ETSI 020 setup: a ═ b ─ETSI 020─ c ═ d](img/setup-etsi020.svg)

| Node | SAE (ETSI 014) | KP (SKIP) | Client cert | SAE port | KMS over HTTP | ETSI 020 |
| --- | --- | --- | --- | --- | --- | --- |
| a | `sae-a` | `alice` | `client-sae-a` | `https://127.0.0.1:8444` | `http://127.0.0.1:8081` | — |
| b | `sae-b` | `bob` | `client-sae-b` | `https://127.0.0.1:8445` | `http://127.0.0.1:8082` | `https://127.0.0.1:9445` (kme-b) |
| c | `sae-c` | `clara` | `client-sae-c` | `https://127.0.0.1:8446` | `http://127.0.0.1:8083` | `https://127.0.0.1:9446` (kme-c) |
| d | `sae-d` | `dave` | `client-sae-d` | `https://127.0.0.1:8447` | `http://127.0.0.1:8084` | — |

SKIP has no client identity: any certificate from the CA works (the tests use `client`).

**Transport.** How the SAEs reach their KMEs is chosen per setup; the ETSI 020 link between kme-b and kme-c is mutual TLS 1.3 with KME certificates in every case.

| Transport (sequence suffix) | Setup by hand | SAE URLs a … d |
| --- | --- | --- |
| `http`: plain HTTP, no certificates | `make up` (`FRONT=none`, the default) | `http://127.0.0.1:8081` … `8084` |
| `tls`: built-in TLS, crypto/tls (preferred) | `make up FRONT=tls` | `https://127.0.0.1:8444` … `8447` |
| `tlsx`: built-in TLS served by tlsx | `make up FRONT=tlsx` | `https://127.0.0.1:8444` … `8447` |
| `psk`: built-in TLS-PSK, SKIP only | `make up PSK=1` (key `skip-client` in `pki/certs/psk.txt`) | `psk://127.0.0.1:8448` … `8451` |
| `caddy`: a Caddy per KME | `make up FRONT=caddy` | `https://127.0.0.1:8444` … `8447` |

`make up-etsi020` takes the same `FRONT` and `PSK`. `psk://` URLs work in every test script (`ci/http.sh` sends them with `openssl s_client`; curl has no TLS-PSK). `FIPS=1` builds the image in FIPS 140-3 mode (not with `tlsx` or `psk`).

## 3. Run a test sequence

**Step 1: pick one.** A sequence starts its setup, waits until every SAE port answers, then runs the tests of one protocol over one transport: `make seq-<protocol>-<transport>`. `make seq-<protocol>` runs the whole row, `make seq-all` everything.

| Protocol (row) | Setup | Tests | Cases | Transports |
| --- | --- | --- | --- | --- |
| `etsi014` | pair | `ci/test-etsi.sh`, sae-a → sae-b | 38 (36 over http) | http, tls, tlsx, caddy |
| `skip` | pair | `ci/test-skip.sh`, alice → bob; psk also `ci/test-psk.sh` | 23 (+ 9) | http, tls, tlsx, psk, caddy |
| `etsi014-etsi020` | two pairs | `test-etsi.sh` for a→b, c→d, b→c, a→d, d→a; `test-etsi020.sh` (kme-c driven as kme-b); `test-net.sh` (all twelve directions, kms-c outage) | 5 × 38 + 23 + net checks | http, tls, tlsx, caddy |
| `skip-etsi020` | two pairs | the same with `test-skip.sh` and `PROTO=skip` | 5 × 23 + 23 + net checks | http, tls, tlsx, psk, caddy |

ETSI 014 has no psk cell: §5.1 identifies the SAE by its certificate. `make seq-all FIPS=1` leaves out the tlsx and psk cells. The encryptor rows (`enc-arnika-…`) are in [ENCRYPTORS.md](ENCRYPTORS.md#8-the-reference-encryptor-arnika).

**Step 2: run it.**

```bash
make seq-etsi014-tls
```

Sequences always run in **debug mode**: `DEBUG=true` makes every KMS log each request and response in full, key material included, together with the TLS version, suite and group of each request; behind Caddy, `CADDY_LOG_LEVEL=DEBUG` makes every Caddy log TLS handshakes and proxied requests. Every run uses the built-in seed unless `KEY_SEED_AB`/`KEY_SEED_CD` are set; keys issued before a restart are gone, because a KME holds them in memory only.

**Step 3: check the last line.** It names the result, the time and the log directory; the exit code is the test result too:

```
# Finished at 2026-11-04 19:29:01 — 38 passed, 0 failed
== seq-etsi014-tls: PASSED in 2 s, logs in build/logs/20261104-192859/seq-etsi014-tls
```

A row (`make seq-skip`) or the whole suite (`make seq-all`) ends with the **overview** instead: one line per cell, then the totals, also written to `build/logs/<run>/report.md` with every single test and its outcome (`make report` prints the latest run again):

```
## doronicum: own tests

| Cell | Result | Passed | Failed | Time |
| --- | --- | --- | --- | --- |
| seq-skip-http | PASSED | 23 | 0 | 2 s |
| seq-skip-tls | PASSED | 23 | 0 | 1 s |
| seq-skip-tlsx | PASSED | 23 | 0 | 2 s |
| seq-skip-psk | PASSED | 32 | 0 | 2 s |
| seq-skip-caddy | PASSED | 23 | 0 | 2 s |
| **5 cells** | **PASSED** | **124** | **0** | |
report: build/logs/20261105-212301/report.md
```

The setup keeps running, so you can continue by hand ([6](#6-test-by-hand)). Switching to another sequence or front end switches the setup; no `make down` needed in between.

With built-in TLS the KMS logs carry the TLS lines themselves: `[DEBUG] [TLS] <version> <suite> <group> from <client> [<identity>]` per request, `[TLS] http: TLS handshake error from …` for failed handshakes, and on the TLS-PSK port `[DEBUG] [TLS] PSK ClientHello from …: suites=[…] groups=[…]`, what a client offered, even when the handshake fails.

## 4. Read the result

`tests.log` holds everything the cell printed: container start-up, then every case as label, the exact command with the identity it ran as (`curl`, or for `psk://` URLs the TLS-PSK identity and suite), HTTP status and body, and the verdict, one `[PASS]` or `[FAIL]` line:

```
14: GET /dec_keys?key_ID=ffffffff-0100-4c42-a1f4-b1db0c6ae0f6
[CMD] (as client-sae-b) curl -sS -X GET 'https://127.0.0.1:8445/api/v1/keys/sae-a/dec_keys?key_ID=ffffffff-0100-4c42-a1f4-b1db0c6ae0f6'
HTTP 200
{"keys":[{"key_ID":"ffffffff-0100-4c42-a1f4-b1db0c6ae0f6","key":"…"}]}
[PASS] 14: GET /dec_keys?key_ID=ffffffff-0100-4c42-a1f4-b1db0c6ae0f6
---
```

A failed case says why: `[FAIL] <label>: expected 400, got 200`, or `[FAIL] <label>: 'got' != 'want'` for value checks. `report.md` lists every `[PASS]` / `[FAIL]` of a run by cell and script. To find failures and their cases:

```bash
grep -n -B5 '^\[FAIL\]' build/logs/latest/*/tests.log
```

Every case can be repeated alone: copy its `[CMD]` line and add the client certificate of the identity in brackets (see [6](#6-test-by-hand)).

## 5. Inspect the logs

### Where they are

```
build/logs/
├── latest -> 20261104-192913                  newest run (also set by make logs)
├── 20261104-192859/
│   └── seq-etsi014-tls/
│       ├── tests.log                          test output, PASSED / FAILED
│       ├── kms-a.log  kms-b.log               doronicum, debug
│       └── caddy-a.log  caddy-b.log           FRONT=caddy only: Caddy, debug (JSON lines)
└── 20261104-192913/
    └── seq-skip-etsi020-caddy/
        ├── tests.log
        ├── kms-a.log … kms-d.log
        └── caddy-a.log … caddy-d.log          FRONT=caddy only
```

`make seq-all` writes all sequences into one run directory. Logs are collected after the tests, also when they fail, and contain only the lines of that sequence. Every line starts with the container's UTC timestamp, so lines from different files can be merged in time order.

> **Debug logs contain key material.** `build/` is git-ignored and kept out of the Docker build context. Don't pass on logs of tests against real devices.

### What the KMS logs say

| Tag | Meaning |
| --- | --- |
| `[CONF]` | start-up: node, KME ID, SAEs, KPs, remote nodes and the path to each, `debug logging=true` |
| `[INFO] [status] METHOD path from … [CN=…]` | one line per request; the CN is the verified client certificate |
| `[DEBUG] [REQ]` / `[DEBUG] [RESP]` | full request (method, query, headers, body) and response body |
| `[LINK]` | keys pushed over a QKD link (`a pushes to b`), or a rejected push |
| `[HANDOVER]` | a key for a remote SAE could not be delivered (the SAE got 503) |
| `[ETSI020]` | `ext_keys`, `ack`, `void` sent or received, with the peer KME and HTTP status |
| `[FREEZE]` | a request deliberately left unanswered (`FREEZE`) |
| `[ERROR]` | should never appear |

Useful searches:

```bash
cd build/logs/latest/seq-etsi014-etsi020-tls
grep -h '\[INFO\]' kms-*.log | grep -v '\[200\]'      # every non-200 answer
grep '\[ETSI020\]' kms-b.log kms-c.log                 # interworking traffic
grep 'CN=' kms-a.log | grep -o 'CN=[^,]*' | sort | uniq -c   # who called kme-a
grep 'TLS handshake error' kms-*.log                   # refused clients, e.g. "client didn't provide a certificate"
grep 'TLS handshake error' caddy-*.log                 # the same behind Caddy (FRONT=caddy)
```

### Follow one key: make trace

`make trace KEY=<key ID>` prints every log line that names one key, from all containers, in time order. It takes the ID as UUID (ETSI) or hex (SKIP) and finds both forms, because inside the KMEs the ID is hex. It searches `build/logs/latest`, or `DIR=build/logs/<run>`.

The key of a→d in the ETSI 020 setup, after `make logs` (shortened: one timestamp per line, IDs and bodies cut):

```
$ make trace KEY=ffffffff-0100-46b1-98de-0aaf7d8efc04
…26.715 manual kms-b [DEBUG] [REQ] body={"from":"a","initiator":"sae-a","target":"sae-d","keys":[{"id":"ffffffff010046b1…","sealed":"u1Nr…"}]}
…26.716 manual kms-c [DEBUG] [REQ] body={"keys":[{"key_id":"ffffffff-0100-46b1-…","value":"czjd…"}],"initiator_sae_id":"sae-a","target_sae_ids":["sae-d"],"ack_callback_url":"https://kme-b:9445/kmapi/v1/ext_keys/ack"}
…26.717 manual kms-d [DEBUG] [REQ] body={"from":"c","initiator":"sae-a","target":"sae-d","keys":[{"id":"ffffffff010046b1…","sealed":"S/Ih…"}]}
…26.717 manual kms-b [DEBUG] [REQ] body=[{"key_id_container":[{"key_id":"ffffffff-0100-46b1-…"}],"ack_status":"relayed",…}]
…26.717 manual kms-a [DEBUG] [RESP] status=200 body={"keys":[{"key_ID":"ffffffff-0100-46b1-…","key":"czjd…"}]}
…26.745 manual kms-d [DEBUG] [REQ] method=GET path=/api/v1/keys/sae-a/dec_keys query=key_ID=ffffffff-0100-46b1-… [CN=sae-d,…]
…26.745 manual kms-d [DEBUG] [RESP] status=200 body={"keys":[{"key_ID":"ffffffff-0100-46b1-…","key":"czjd…"}]}
```

Read it with the drawing below: the push a → b over the QKD link (one-time padded: `sealed` differs per link), ETSI 020 `ext_keys` b → c with the plain key, the push c → d, the `relayed` ack back to kme-b, and only then the key to sae-a. sae-d gets the same key at kme-d.

![One key from sae-a to sae-d: QKD push, ETSI 020 ext_keys, QKD push, ack, dec_keys](img/key-flow-a-d.svg)

## 6. Test by hand

**Step 1: start a setup** (debug as in the sequences, or leave the two variables out):

```bash
DEBUG=true make up FRONT=tls   # pair (make up alone: plain HTTP, no TLS)
DEBUG=true make up-etsi020 FRONT=tls   # two pairs
```

**Step 2: a helper** that calls as one identity (works in bash and zsh):

```bash
kc() { curl -s --cacert pki/certs/ca.crt --cert pki/certs/$1.crt --key pki/certs/$1.key "${@:2}"; echo; }
```

**Step 3: ETSI 014 on the pair.** sae-a (master) gets a key for sae-b at kme-a; sae-b (backup) gets the same key by ID at kme-b:

```bash
kc client-sae-a https://127.0.0.1:8444/api/v1/keys/sae-b/status
kc client-sae-a https://127.0.0.1:8444/api/v1/keys/sae-b/enc_keys
#  -> {"keys":[{"key_ID":"ffffffff-0100-…","key":"<base64>"}]}
kc client-sae-b "https://127.0.0.1:8445/api/v1/keys/sae-a/dec_keys?key_ID=<key_ID>"
#  -> the same key; a second call answers 400: delivered once
```

**Step 4: SKIP on the pair.** alice's encryptor gets a key for bob; bob's gets it by ID, naming the issuer:

```bash
kc client https://127.0.0.1:8444/capabilities
kc client "https://127.0.0.1:8444/key?remoteSystemID=bob"
#  -> {"keyId":"0100…","key":"<hex>"}
kc client "https://127.0.0.1:8445/key/<keyId>?remoteSystemID=alice"
```

**Step 5: across ETSI 020** (`make up-etsi020 FRONT=tls`). The same calls, other ports and peers:

```bash
kc client-sae-a https://127.0.0.1:8444/api/v1/keys/sae-d/enc_keys
kc client-sae-d "https://127.0.0.1:8447/api/v1/keys/sae-a/dec_keys?key_ID=<key_ID>"

kc client "https://127.0.0.1:8444/key?remoteSystemID=dave"
kc client "https://127.0.0.1:8447/key/<keyId>?remoteSystemID=alice"
```

To drive ETSI 020 itself, call kme-c as kme-b: `kc server-kme-b https://127.0.0.1:9446/kmapi/versions`, more in the README's [ETSI 020 guide](../README.md#guide-etsi-gs-qkd-020-kme--kme).

**Step 6: keep the logs** of what you just did, then follow a key:

```bash
make logs                                    # -> build/logs/<run>/manual/, one file per container
make trace KEY=<key_ID>
```

Live instead: `docker logs -f doronicum-kms-b-1`.

**Single requests to one KMS without TLS** go to the plain HTTP ports (`http://127.0.0.1:8081` …). Without a client certificate the caller is that KME's own SAE.

## 7. Faults and outages

Freeze an endpoint (accepts, never answers) when starting:

```bash
FREEZE_B=sae-a DEBUG=true make up FRONT=tls  # kme-b never answers requests naming sae-a (sae-b's dec_keys)
FREEZE_C=interop DEBUG=true make up-etsi020  # kme-c hangs on ETSI 020
```

Outages at runtime, then `make logs`:

```bash
docker stop doronicum-kms-c-1     # a→d: 503, a↔b unaffected
docker start doronicum-kms-c-1
```

`seq-*-etsi020` runs the kms-c outage itself (`test-net.sh`). The [README](../README.md#fault-injection) lists all fault modes.

## 8. Stop and clean up

```bash
make down                 # stop and remove all containers (any setup, any front end)
rm -rf build/logs         # drop the collected logs (make clean drops all of build/)
```

## 9. CI and act

The `smoke` job in `.github/workflows/ci.yml` runs in debug mode too: the pair over plain HTTP, `make seq-all` (doronicum's own tests), `make enc-all` (encryptor tests), both again with `FIPS=1`, then Caddy TLS with Caddy's local CA. The `test` job also runs the Go tests in FIPS 140-3-only mode. On GitHub and Gitea, `build/logs` is kept as the workflow artifact `kms-logs`, also when a step fails.

Every `smoke` step runs through `ci/lab.sh`: a privileged `docker:dind` container (`doronicum-lab`) with its own Docker daemon and a copy of the checkout in `/lab`. The Compose setups bind-mount files from the checkout and publish their ports on `127.0.0.1`; in the lab both refer to the lab itself. Without it they would refer to the runner's Docker host, which a Gitea `act_runner` job (itself a container) neither shares files with nor reaches on `127.0.0.1`. The runner only needs the Docker socket and permission for privileged containers. Inside the lab, image builds and `make pki` use the lab's own network (`BUILD_NETWORK=host`), since on some hosts containers on a nested Docker network get no NAT; the lab prints at start whether its containers reach the internet. A runner behind an HTTP proxy: `HTTP_PROXY`, `HTTPS_PROXY`, `NO_PROXY` and `GOPROXY` reach the lab's Docker daemon, the image builds (as build arguments, not kept in the images) and `make pki`, never the KMEs; the lab adds `localhost,127.0.0.1,::1` to `NO_PROXY` for the tests.

```bash
ci/lab.sh make up         # any command, in /lab of the lab (started on first use)
ci/lab.sh logs            # copy /lab/build/logs to ./build/logs
ci/lab.sh down            # remove the lab
```

Locally:

```bash
act -j smoke                                    # as on GitHub; .actrc sets --bind
act -j smoke --bind=false --network bridge      # as on a Gitea act_runner (job in a container)
```

## 10. Troubleshooting

| Symptom | Cause, fix |
| --- | --- |
| `port is already allocated` | another setup or program on 8444–8451 / 9445–9446: `make down`, or stop it |
| a sequence hangs ~30 s at the start, then many failures | a KMS (or Caddy) never came up: `docker ps -a`, then its `kms-*.log` (`[ERROR]` at start: certificate or `PSK_LISTEN` settings) or `caddy-*.log` |
| `PSK_LISTEN: tlsx is not FIPS 140-3 capable` (or `TLS_IMPL=tlsx: …`) | a tlsx or psk cell with `FIPS=1`: drop `FIPS=1` there |
| a psk cell: every case `HTTP 000` | no TLS-PSK answer: `pki/certs/psk.txt` missing the `skip-client` key (`go run ./cmd/qkdpki psk skip-client`), or an image without `TAGS=tlsx` (`kms-*.log`: `PSK_LISTEN: this build has no TLS-PSK`) |
| curl certificate or handshake errors | missing or stale certificates: `make pki` (keeps the CA) |
| ETSI 014 answers **401 without a body** | the client certificate CN is not a SAE of that KME (e.g. sae-b calling kme-a). By spec |
| `/link/…` or `/kmapi/…` on a SAE port: 404 | by design: KME-to-KME paths are not exposed to SAEs |
| a key from an earlier run is not found | a KME keeps issued keys in memory only: after a restart, request new ones |
| `enc_keys` across ETSI 020 answers 503 | kms-b, kms-c or the far KMS is down or frozen; `[HANDOVER]` and `[ETSI020]` lines in `kms-b.log` say which |
