# AGENTS.md: running encryptor test cycles with doronicum

Instructions for AI agents (and scripts) that set up doronicum, configure it for an encryptor, run test cycles and report the results without a human in the loop. Human-oriented manuals: [docs/DORONICUM.md](docs/DORONICUM.md) (running doronicum natively, without Docker), [docs/ENCRYPTORS.md](docs/ENCRYPTORS.md) (encryptors), [docs/TESTING.md](docs/TESTING.md) (doronicum's own tests), [README.md](README.md) (everything else). Where this file and the code disagree, the code (`Makefile`, `docker/`, `ci/`) wins.

## 1. What doronicum is

A QKD KMS simulator: one process per KME, serving keys to encryptors over **ETSI GS QKD 014** (SAE ↔ KME) and **SKIP** (encryptor ↔ Key Provider), passing keys between QKD networks over **ETSI GS QKD 020** (KME ↔ KME). Keys are pseudo-random and held in memory. It replaces a real QKD KMS so encryptors can be tested without one.

Two test suites, never mix them up:

| Suite | Targets | Question it answers |
| --- | --- | --- |
| doronicum's own tests | `make seq-…`, `make seq-all` | Is the simulator correct (against the specifications)? |
| encryptor tests | `make enc-…`, `make enc-all`, or a manual cycle (§5) | Does this encryptor work with a standard-compliant KMS? |

If an encryptor test fails, run the matching doronicum row first (e.g. `make seq-etsi014` for an ETSI 014 encryptor). If that passes, the fault is on the encryptor side.

## 2. Rules

1. **Compliance is not negotiable.** Never change doronicum's protocol behaviour to make an encryptor pass. Every `shall` of ETSI 014, ETSI 020 and SKIP stays enforced. Report the encryptor's deviation instead.
2. **Key material.** `DEBUG=true` and every sequence log full requests and responses, keys included. `build/logs/` and `pki/certs/` stay local: never commit, upload or paste them outside the lab.
3. **Vendor neutrality.** Tracked files (code, docs, comments, commit messages) never name commercial encryptor vendors or models. Device-specific findings belong in the operator's private notes, never in tracked files.
4. **One setup at a time.** All setups share the Docker project `doronicum` and host ports; each `make up…` replaces the previous one. Do not run two sequences in parallel.
5. **Do not edit files under `ci/` or the `Makefile` while a sequence runs.** bash and make read them during the run.
6. **Read before you claim.** A cell has passed only if its `tests.log` ends with `== <cell>: PASSED`, or the report lists it as `PASSED`. Make's exit code alone is not enough when you piped the output.

## 3. Preflight

```bash
docker info >/dev/null && echo docker-ok                       # Docker with Compose v2
command -v make bash curl openssl git >/dev/null && echo tools-ok     # Go optional: without it, make pki runs qkdpki in the Go build image
make down                                                      # free the ports of any earlier setup
make pki                                                       # CA, server and client certificates: qkdpki setup (idempotent)
```

The ports must be free: `8444-8451`, `9445-9446`, and `127.0.0.1:8081-8084`. Arnika cells also need GitHub access (for the release download) and the WireGuard kernel module on the Docker host. The Go toolchain is needed for `make test` and native builds; `make pki` uses it if present, else runs `qkdpki` in the Go build image.

## 4. Fixed names and ports

| Node | KME ID | ETSI SAE | SKIP KP | Client cert (`pki/certs/`) | TLS (`tls`, `tlsx`, `caddy`) | TLS-PSK (`psk`) | plain HTTP (`http`) | ETSI 020 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| a | `kme-a` | `sae-a` | `alice` | `client-sae-a.crt/.key/.p12` | `https://<host>:8444` | `:8448` | `http://127.0.0.1:8081` | — |
| b | `kme-b` | `sae-b` | `bob` | `client-sae-b…` | `:8445` | `:8449` | `:8082` | `https://<host>:9445` |
| c | `kme-c` | `sae-c` | `clara` | `client-sae-c…` | `:8446` | `:8450` | `:8083` | `:9446` |
| d | `kme-d` | `sae-d` | `dave` | `client-sae-d…` | `:8447` | `:8451` | `:8084` | — |

- **Pair** (`make up`): nodes a, b. **Two pairs** (`make up-etsi020`): a, b, c, d; b and c form the interworking node.
- **Shared credentials:** CA `pki/certs/ca.crt`; SKIP client certificate `client` (any certificate from the CA works); TLS-PSK identity `skip-client` with its key in `pki/certs/psk.txt` (`identity:hexkey`). The `.p12` password is `changeme`.
- **Containers:** `doronicum-<service>-1`, where the service is `kms-a…kms-d`, `caddy-a…caddy-d` or `arnika-1`/`arnika-2`. Inside the Docker network the KMEs are `https://kme-a:8444` … (TLS) and `http://kms-a:8080` … (plain HTTP).

## 5. The encryptor test cycle

![The encryptor test cycle: scenario, certificates, start and wait, self-check, configure the encryptor, observe, judge; on failure, triage](docs/img/encryptor-cycle.svg)

### Step 1: choose the scenario

| Requirement | Command | Encryptor endpoints |
| --- | --- | --- |
| ETSI 014, certificates (default) | `make up FRONT=tls` | A: `:8444` as `sae-a`, peer `sae-b`; B: `:8445` as `sae-b`, peer `sae-a` |
| SKIP, certificates | `make up FRONT=tls` | A: KP `:8444`, remote `bob`; B: KP `:8445`, remote `alice` |
| SKIP, TLS-PSK | `make up FRONT=tls PSK=1` | A: `:8448`; B: `:8449`; PSK identity and key from `qkdpki psk <id>` |
| across QKD networks | `make up-etsi020 FRONT=tls` (`PSK=1` optional) | A at node a (`:8444`/`:8448`), B at node d (`:8447`/`:8451`), peers `sae-d`/`sae-a` or `dave`/`alice` |
| FIPS 140-3 encryptor | add `FIPS=1` (not with `PSK=1` or `FRONT=tlsx`) | as above |
| TLS stack comparison | `FRONT=tlsx` or `FRONT=caddy` instead of `tls` | as above |
| bring-up without TLS (host-local only) | `make up` (`FRONT=none`) | `http://127.0.0.1:8081` / `8082`; not compliant, never for devices on the network |

Always add `DEBUG=true` in front of the command for test cycles. For an encryptor on the network, first issue server certificates for the host address it dials: `qkdpki setup kme-a=<host IP> kme-b=<host IP>` (also `kme-c`/`kme-d` for two pairs). `qkdpki` is `build/qkdpki` after `make qkdpki`, or `go run ./cmd/qkdpki`.

### Step 2: credentials for the encryptor

```bash
qkdpki client <sae-id>                        # ETSI 014: CN = SAE ID (make pki issues sae-a…sae-d)
qkdpki sign <file>.csr --cn <sae-id>          # sign a CSR from the encryptor: writes <file>.crt
qkdpki psk <identity>                         # TLS-PSK: prints the identity and the hex key
qkdpki rand                                   # a 32-byte secret in base64 (ARNIKA_PSK, WireGuard PSK); not stored
qkdpki export <sae-id> --out <dir>            # everything the encryptor imports, in one directory
```

Later changes (re-IP, rename, renew, revoke, checks) with `qkdpki` too (`qkdpki help`; every scenario in [docs/QKDPKI.md](docs/QKDPKI.md), including which files each kind of encryptor imports). Before connecting an encryptor, `qkdpki check <host>:8444 --kme-id kme-a --client sae-a` shows what it will see: chain, names, CN. On the encryptor's host, with only `ca.crt` and its own files: `qkdpki check <host>:8444 --ca ca.crt --client client-sae-a.p12 --get /api/v1/keys/sae-b/status` (TLS, client certificate and an ETSI 014 answer; `--get /capabilities` for SKIP, `--tls 1.2`, `--sni`, `--debug`).

Give the encryptor `pki/certs/ca.crt` plus its client certificate, either `.p12` or `.crt` with `.key` / `.enc.key`.

### Step 3: start and wait

```bash
DEBUG=true make up FRONT=tls
CLIENT_CERTS=pki/certs bash ci/wait.sh https://127.0.0.1:8444 https://127.0.0.1:8445   # exit 0 when both answer, 1 when one does not within 30 s
```

`ci/wait.sh` accepts `http://`, `https://` and `psk://` URLs and gives each 30 s. A KME that does not answer has an `[ERROR]` line in `docker logs doronicum-kms-a-1`.

### Step 4: self-check before the encryptor

Prove the setup serves keys, so a later failure is the encryptor's:

```bash
kc() { curl -s --cacert pki/certs/ca.crt --cert pki/certs/$1.crt --key pki/certs/$1.key "${@:2}"; echo; }
id=$(kc client-sae-a https://127.0.0.1:8444/api/v1/keys/sae-b/enc_keys | sed -n 's/.*"key_ID":"\([^"]*\)".*/\1/p')
kc client-sae-b "https://127.0.0.1:8445/api/v1/keys/sae-a/dec_keys?key_ID=$id"            # same key: setup OK
kc client "https://127.0.0.1:8444/key?remoteSystemID=bob"                                  # SKIP
```

Or run the matching doronicum cell, e.g. `make seq-etsi014-tls`. It leaves the same setup running.

### Step 5: configure the encryptor and let it run

Apply the values from Step 1 (key size in **bits**, 256 by default). Wait at least two re-key intervals of the encryptor.

### Step 6: observe

```bash
docker logs doronicum-kms-a-1 2>&1 | grep '\[INFO\]'                    # one line per request
docker logs doronicum-kms-a-1 2>&1 | grep -E 'TLS handshake error|\[ERROR\]|\[WARN\]'
make logs                                                              # snapshot: build/logs/<run>/manual/<service>.log
make trace KEY=<key ID>                                                # one key across all KMEs, time-ordered
```

Request line format: `[INFO] [<status>] <METHOD> <path> from <ip:port> [<identity>]`. The identity is `CN=<SAE>,OU=KMS,O=doronicum` over mutual TLS, `PSK="<identity>"` over TLS-PSK, and absent over plain HTTP. Debug lines: `[DEBUG] [REQ]`, `[DEBUG] [RESP] status=… body=…`, `[DEBUG] [TLS] <version> <suite> <group> from … [<identity>]`, and `[DEBUG] [TLS] PSK ClientHello from …: suites=[…] groups=[…]`. Interworking lines are tagged `[LINK]`, `[ETSI020]` and `[HANDOVER]`.

### Step 7: judge

The cycle **passes** when all of these hold:

1. Each encryptor's KME logs `[200]` key requests from the expected identity: `enc_keys`/`dec_keys` for ETSI 014, `/key` and `/key/{keyId}` for SKIP.
2. Each key ID issued at one KME is fetched exactly once at the peer's KME with `[200]` (`make trace KEY=<id>`).
3. New keys appear every re-key interval.
4. The encryptors report an established tunnel or link using the QKD key, and traffic flows.
5. Over the observation window there are no `4xx`/`5xx` answers, handshake errors or `[ERROR]` lines. Exception: those caused deliberately in Step 8.

On failure, map the symptom with §8 and record: the scenario command, the failing log lines, and `make logs`.

### Step 8: robustness (optional)

| Fault | Inject | Expected | Recover |
| --- | --- | --- | --- |
| hung KME | `FREEZE_A=all DEBUG=true make up FRONT=tls` | requests to kme-a never answered; the encryptor times out and falls back | `make up FRONT=tls` |
| hung for one peer | `FREEZE_A=sae-b …` | only requests naming `sae-b` hang | same |
| KME paused | `docker pause doronicum-kms-a-1` | hangs; issued keys survive | `docker unpause doronicum-kms-a-1` |
| KME down | `docker stop doronicum-kms-a-1` | connection refused; issued keys are lost | `docker start doronicum-kms-a-1` |
| interworking down (two pairs) | `docker stop doronicum-kms-c-1` | a↔d `enc_keys` → `503`; a↔b unaffected | `docker start doronicum-kms-c-1` |

After recovery, the encryptor must return to QKD keys within its re-key interval.

### Step 9: teardown

```bash
make logs RUN=<label>     # optional: keep the evidence under build/logs/<label>/manual/
make down
```

## 6. Automated cycles

### The reference encryptor: Arnika

| Command | Runs |
| --- | --- |
| `make enc-all` | all encryptor cells, then the overview |
| `make enc-arnika-etsi014` | Arnika a ⇄ b over `http`, `tls`, `tlsx`, `caddy` |
| `make enc-arnika-etsi014-etsi020` | Arnika a ⇄ d across ETSI 020, the same four transports |
| `make enc-arnika-etsi014-<via>` | one cell (`via` = `http`, `tls`, `tlsx` or `caddy`) |
| `make enc-all FIPS=1` | FIPS 140-3 build, without the `tlsx` cells |
| `ARNIKA_VERSION=v1.0.1 make enc-all` | pin a release (default: the latest v1.x) |

### doronicum's own suite

| Command | Runs |
| --- | --- |
| `make seq-all` | 18 cells: `etsi014`, `etsi014-etsi020` × `http tls tlsx caddy`; `skip`, `skip-etsi020` × `http tls tlsx psk caddy` |
| `make seq-<protocol>` | one row |
| `make seq-<protocol>-<via>` | one cell |
| `make test` | Go unit tests, also in FIPS-only mode |

### Results

Each cell writes `build/logs/<run>/<cell>/`: `tests.log` plus one `<service>.log` per container. `build/logs/latest` points to the newest run. Machine-readable lines:

| Line | Meaning |
| --- | --- |
| `[PASS] <label>` | one test passed |
| `[FAIL] <label>: <why>` | one test failed; `why` = `expected <code>, got <code>` or `'<got>' != '<want>'` |
| `== <cell>: PASSED in <n> s, logs in <dir>` | the cell's verdict (last line of `tests.log`) |
| `== <cell>: FAILED in <n> s, logs in <dir>` | the cell failed. With no `[FAIL]` line, the setup itself failed: read the top of `tests.log` and the `kms-*.log` files |

Rows and suites end with `build/logs/<run>/report.md`: one table per suite (`| Cell | Result | Passed | Failed | Time |`, then a totals row) and every test under `# Every test`. `ci/report.sh <run dir>` (or `make report` for the latest run) rebuilds it. Its exit code is 0 only if every cell passed.

```bash
make enc-all RUN=nightly; rc=$?                       # pick the run directory name
grep -E '^\| (enc|seq)-' build/logs/nightly/report.md  # one row per cell
grep -rn '^\[FAIL\]' build/logs/nightly/*/tests.log   # every failed test
```

A row keeps going after a failed cell (`make -k`) and fails at the end if any cell did.

### Adding an encryptor to the automated suite

Follow the Arnika files, see [docs/ENCRYPTORS.md §9](docs/ENCRYPTORS.md#9-adding-your-encryptor-to-the-automated-suite):

- `docker/compose.<name>.yaml`
- `ci/test-<name>.sh`: uses `ci/lib.sh` `check`/`run_case`, so every verdict is a `[PASS]`/`[FAIL]` line
- `up-<name>` and `_enc-<name>-<protocol>` targets
- an `ENC_PROTOS` entry with its `VIAS_…` list

Run `make enc-<name>-<protocol>-tls` first, then the row.

## 7. Configuration reference

| Make variable | Values | Effect |
| --- | --- | --- |
| `FRONT` | `none` (default), `tls`, `tlsx`, `caddy` | what serves the SAE ports: plain HTTP only, built-in TLS (crypto/tls), built-in TLS (tlsx), Caddy |
| `PSK` | empty, `1` | adds SKIP over TLS-PSK ports |
| `FIPS` | empty, `1` | FIPS 140-3 build (certified Go Cryptographic Module); refuses `tlsx`/TLS-PSK |
| `DEBUG` | `true` | full request/response logging (key material) |
| `FREEZE_A`…`FREEZE_D` | `<SAE ID>`, `both`, `skip`, `interop`, `all` | accept, never answer |
| `KEY_SEED_AB`, `KEY_SEED_CD` | 64 hex chars | the link seeds (default: doronicum's built-in seed, the same on every `up`) |
| `ARNIKA_VERSION` | e.g. `v1.0.1` | Arnika release (default: latest v1.x) |
| `RUN` | a name | the log directory `build/logs/<RUN>/` |
| `TAGS` | `tlsx` | native build with tlsx (TLS-PSK, `TLS_IMPL=tlsx`) |

doronicum's process environment (native runs, see [docs/ENCRYPTORS.md §J](docs/ENCRYPTORS.md#j-native-without-docker)): `LISTEN`, `NETWORK`, `NODE`, `KEY_SEED`, `TLS_LISTEN`, `TLS_CERT`, `TLS_KEY`, `TLS_CA`, `TLS_IMPL`, `INTEROP_LISTEN`, `INTEROP_CERT`, `INTEROP_KEY`, `INTEROP_CA`, `PSK_LISTEN`, `PSK_FILE`, `FREEZE`, `KEY_ID_PREFIX`, `DEBUG`. Defaults and meaning are in the [README Configuration table](README.md#configuration).

## 8. Triage

| Symptom | Likely cause | Action |
| --- | --- | --- |
| `Bind for 0.0.0.0:84xx failed: port is already allocated` | an earlier setup or another program | `make down`; find the other program |
| `ci/wait.sh: … did not answer` | KME failed to start | `docker logs doronicum-kms-a-1` → `[ERROR]` line (certificate path, `PSK_LISTEN`, `TLS_IMPL`) |
| `[ERROR] PSK_LISTEN: tlsx is not FIPS 140-3 capable` | `PSK=1` or `FRONT=tlsx` with `FIPS=1` | drop one of them |
| psk cell: every case `HTTP 000` | no key for `skip-client`, or an image without tlsx | `qkdpki psk skip-client`; rerun (the make target builds with `TAGS=tlsx`) |
| `TLS handshake error …: client didn't provide a certificate` | the encryptor sends no client certificate | configure the client certificate |
| `TLS handshake error …: failed to verify certificate` | the client certificate is not from `ca.crt` | re-issue with `qkdpki client <SAE> --force` |
| `remote error: tls: bad certificate` / `unknown certificate authority` | the encryptor rejects the server certificate | it must trust `ca.crt`; the server certificate must name the address it dials (`qkdpki check <ip>:<port> --kme-id kme-a`, fix with `qkdpki update kme-a --ip <ip>`); check the encryptor's clock |
| `no cipher suite supported` / `no ECDHE curve supported` | TLS parameter mismatch | compare `FRONT=tls`, `tlsx`, `caddy`; in FIPS mode only approved algorithms |
| ETSI 014 `401` with an empty body | the certificate CN is not a SAE of that KME | the encryptor uses the wrong certificate or KME; reproduce with `qkdpki check <kme>:<port> --ca ca.crt --client <its certificate> --get /api/v1/keys/<peer>/status` |
| ETSI 014 `400` with `{"message":…}` | the message says why: unknown SAE, wrong master SAE in the `dec_keys` path, size not a multiple of 8, key already delivered | fix the encryptor's settings |
| SKIP `400` on `/key/{keyId}` | already fetched (zeroized), or wrong `remoteSystemID` | the peer must fetch exactly once, naming the issuing KP |
| `503` | ETSI 020 path down or frozen | `[HANDOVER]`/`[ETSI020]` lines in `kms-b.log`/`kms-c.log` |
| arnika cell: no PSK on a node | KMS error in `arnika-*.log`, or `RTNETLINK … not supported` | read the URL and status in the log; the Docker kernel lacks WireGuard |
| cell `FAILED` with no `[FAIL]` line | the setup failed before the tests | top of `tests.log`: build or compose error |
