<p align="center"><img src="docs/img/DORONICUM-logo_1024_fl.svg" width="180" alt="doronicum logo: a yellow doronicum flower"></p>

<h1 align="center"><img src="docs/img/doronicum-wordmark.svg" width="335" alt="doronicum"></h1>

doronicum is a **QKD KMS simulator**. It serves keys over **ETSI GS QKD 014 v1.1.1** and **SKIP** (Secure Key Integration Protocol, draft-singh-skip-00), and passes keys between QKD networks with **ETSI GS QKD 020 v1.1.1**, so that QKD key consumers — encryptors, firewalls, routers, switches, [Arnika](https://github.com/arnika-project/arnika) — can be tested without QKD hardware.
Its only intended purpose is **testing**: it simulates and emulates a QKD KMS and claims no other use. It is **not** a production KMS: keys are pseudo-random and held in memory.

**doronicum** is an independent open-source project, maintained by individual maintainers and the community.

[XBC Digital GmbH](https://xbc-digital.com/quantum-communication) is one of the contributors to **doronicum**. Releases and roadmap are decided by the maintainers.

For commercial support or custom changes please contact [XBC Digital GmbH](https://xbc-digital.com/quantum-communication) - <quantum@xbc-digital.com>.


**Scope.** doronicum stands in for a QKD KMS so that encryptor implementations can be tested before, and without, a real one. It is therefore strict where the standards are (every `shall` it implements is enforced, see [Protocol compliance](#protocol-compliance)), flexible where they leave room (request shapes, TLS versions and groups, transports, certificate formats, the interpretations real QKD systems and encryptors make), and it is tested itself, so that a failing integration points at the encryptor, not at the simulator. Testing is two separate suites: **doronicum's own tests** (`make seq-all`: the simulator against the specifications) and **encryptor tests** (`make enc-all`: a real encryptor against doronicum, today Arnika). To test your own encryptor: **[docs/ENCRYPTORS.md](docs/ENCRYPTORS.md)**; for AI agents running encryptor test cycles: **[AGENTS.md](AGENTS.md)**.

doronicum was originally based on the KMS simulator in Arnika (Apache-2.0), since rewritten. Simulator work continues here; the simulator in Arnika will be deprecated once doronicum is stable. Its behaviour is shaped by lab and field integrations with commercial firewalls, routers and switches, and of course Arnika.

doronicum terminates TLS itself: [built-in TLS](#built-in-tls) (Go standard library, FIPS 140-3 capable) makes one static binary a complete KME, with mutual TLS for devices and, as a build option, SKIP over TLS-PSK; no proxy, no container and no library needed, on any platform Go builds for. This is the preferred setup, and the one every test sequence uses. Without TLS settings it speaks plain HTTP, for a quick look. A [Caddy](https://caddyserver.com) reverse proxy in front of the plain HTTP port remains available as an alternative front end.

![doronicum at a glance: key consumers → doronicum with built-in TLS (client cert = SAE ID; or plain HTTP, or Caddy in front) → ETSI 014, SKIP, ETSI 020 ⇄ peer and interworking KMEs](docs/img/overview.svg)


> [!NOTE]
> **Doronicum** (leopard’s bane, Gämswurz) is an **Arnika** look-alike from the Austrian Alps: it looks like Arnika but isn’t, just like the simulator looks like a QKD device to Arnika but isn’t one.


## Contact

If you want to contact us, feel free to join the public **Matrix** room `#arnika:matrix.org` ([https://matrix.to/#/#arnika:matrix.org](https://matrix.to/#/#arnika:matrix.org)) or `arnika` channel on **IRC** `irc.oftc.net` or send us an email at <arnika@unbox.at> .



## Layout

| Path | Content |
| --- | --- |
| `main.go` | configuration (environment) and HTTP wiring |
| `kms/` | key pool: key IDs, topology, key handover over QKD links, HTTP helpers; `backend.go`: `KeyBackend`, the interchangeable source of key material (default `Simulated`: HKDF over the link seed) |
| `kms/etsi/` | ETSI GS QKD 014 API (SAE → KME) |
| `kms/skip/` | SKIP API (encryptor → KP) |
| `kms/etsi020/` | ETSI GS QKD 020 API and client (KME ↔ KME of another QKD network) |
| `kms/front/` | built-in TLS (preferred front end): mutual TLS (Go standard library) and, with `-tags tlsx`, tlsx for TLS-PSK and `TLS_IMPL=tlsx` |
| `caddy/` | optional Caddy front end: `Caddyfile` (TLS, Caddy's local CA), `Caddyfile.mtls` (mutual TLS with `pki/certs`) |
| `cmd/qkdpki/` | `qkdpki`, the PKI tool: CA, server and client certificates in `pki/certs/` (git-ignored); add, re-IP, rename, renew, revoke, sign CSRs, check, show, export |
| `pki/` | `certs/`: the PKI `qkdpki` writes (git-ignored) |
| `docker/` | `Dockerfile`, `compose.yaml` (the pair, plain HTTP); overlays `compose.tls.yaml` / `compose.caddy.yaml` (TLS front end), `compose.etsi020.yaml` + `compose.interop.yaml` / `compose.<front>.etsi020.yaml` (two pairs), `compose.psk.yaml` (TLS-PSK), `compose.arnika.yaml` + `Dockerfile.arnika` + `arnika.sh` (Arnika nodes); `network-ab.json`, `network-abcd.json` |
| `ci/` | test suites: doronicum's own (`test-etsi.sh`, `test-skip.sh`, `test-etsi020.sh`, `test-net.sh`, `test-psk.sh`), encryptors (`test-arnika.sh`); `lib.sh`, `http.sh` (transports), `wait.sh`, `report.sh` (run overview), `lab.sh` (CI: Docker-in-Docker lab) |
| `docs/` | [QUICKSTART.md](docs/QUICKSTART.md): copy-and-paste start with default settings; [DORONICUM.md](docs/DORONICUM.md): running doronicum natively, from one process to two QKD networks; [TESTING.md](docs/TESTING.md): doronicum's own tests, step by step; [ENCRYPTORS.md](docs/ENCRYPTORS.md): testing an encryptor against doronicum; [QKDPKI.md](docs/QKDPKI.md): the PKI tool, every scenario; `img/`: the drawings (SVG); `manual/`: the PDF manual build ([build.py](docs/manual/build.py), stylesheet) |
| `AGENTS.md` | the encryptor test cycle for AI agents: setups, configuration, commands, results, triage |
| `protocols/` | the SKIP draft doronicum implements; the ETSI specifications are free from etsi.org, not redistributable: [GS QKD 014 V1.1.1](https://www.etsi.org/deliver/etsi_gs/QKD/001_099/014/01.01.01_60/gs_qkd014v010101p.pdf), [GS QKD 020 V1.1.1](https://www.etsi.org/deliver/etsi_gs/QKD/001_099/020/01.01.01_60/gs_qkd020v010101p.pdf) |
| `build/.archify/` | the Archify diagrams (standalone HTML, each with its source `candidate.json`, linked to the source lines): one KME handing out a key (architecture), one key across two QKD networks (sequence) |
| `site/` | the website (GitHub Pages, `.github/workflows/pages.yml`): `index.html`, published with the Archify diagrams and `docs/img` |
| `SECURITY.md` | how to report a vulnerability, supported versions |
| `LICENSE`, `NOTICE`, `CITATION.cff` | Apache-2.0, the attribution redistributions keep, how to cite doronicum |

---

## Quick Start

doronicum is one static binary per KME, configured by environment variables; `qkdpki` makes its certificates. Native use is the main way to run it: on a lab host, an appliance or next to the encryptors. **Copy-and-paste start in five minutes: [docs/QUICKSTART.md](docs/QUICKSTART.md).** **The native manual, from one process to two QKD networks over ETSI 020: [docs/DORONICUM.md](docs/DORONICUM.md).**

![One process: both SAEs and both SKIP Key Providers of a pair talk to the same doronicum over plain HTTP](docs/img/native-single.svg)

```bash
# install: a release archive (Linux, macOS, FreeBSD; amd64, arm64), or make build && make qkdpki
tar -xzf doronicum-v0.0.6-linux-amd64.tar.gz && sudo install doronicum-linux-amd64 /usr/local/bin/doronicum
tar -xzf qkdpki-v0.0.6-linux-amd64.tar.gz && sudo install qkdpki-linux-amd64 /usr/local/bin/qkdpki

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

![A native pair: two doronicum processes (one per host), each with its SAE port over mutual TLS and a private plain HTTP port (LISTEN) between the KMEs; same network.json and KEY_SEED](docs/img/native-pair.svg)

Connecting an encryptor and judging the test: [docs/ENCRYPTORS.md](docs/ENCRYPTORS.md). Certificates for every kind of encryptor: [docs/QKDPKI.md](docs/QKDPKI.md).

## With Docker: setups and test suites

The alternative way: the same KMEs as containers, set up with one `make` command, and the test suites that check doronicum (and Arnika) in every combination of protocol and transport. Needs Docker with Compose v2.

Test sequences start a setup, wait for it, and run its tests over one SAE transport (the setup keeps running afterwards). Two suites:

**doronicum's own tests** check the simulator against the specifications, every protocol over every transport its specification allows:

| `seq-`… | `http` plain HTTP | `tls` built-in TLS (crypto/tls) | `tlsx` built-in TLS (tlsx) | `psk` built-in TLS-PSK | `caddy` Caddy |
| --- | --- | --- | --- | --- | --- |
| `etsi014`: ETSI 014, pair a ═ b | `seq-etsi014-http` | `seq-etsi014-tls` | `seq-etsi014-tlsx` | — (§5.1: certificates) | `seq-etsi014-caddy` |
| `etsi014-etsi020`: ETSI 014, two pairs a ═ b ─ c ═ d | `seq-etsi014-etsi020-http` | `…-tls` | `…-tlsx` | — | `…-caddy` |
| `skip`: SKIP, pair | `seq-skip-http` | `seq-skip-tls` | `seq-skip-tlsx` | `seq-skip-psk` | `seq-skip-caddy` |
| `skip-etsi020`: SKIP, two pairs | `seq-skip-etsi020-http` | `…-tls` | `…-tlsx` | `…-psk` | `…-caddy` |

**Encryptor tests** run a real encryptor against doronicum: two Arnika nodes (the latest v1.x release) with a WireGuard tunnel, keyed over ETSI 014, on one pair or across the ETSI 020 interworking node:

| `enc-`… | `http` | `tls` | `tlsx` | `caddy` |
| --- | --- | --- | --- | --- |
| `arnika-etsi014`: arnika-1 at kme-a ⇄ arnika-2 at kme-b | `enc-arnika-etsi014-http` | `…-tls` | `…-tlsx` | `…-caddy` |
| `arnika-etsi014-etsi020`: arnika-1 at kme-a ⇄ arnika-2 at kme-d | `enc-arnika-etsi014-etsi020-http` | `…-tls` | `…-tlsx` | `…-caddy` |

```bash
make seq-skip-tls            # one cell: SKIP, one pair, built-in TLS
make seq-skip                # one row: SKIP over http, tls, tlsx, psk and caddy
make seq-all                 # doronicum's own tests: every cell
make enc-all                 # encryptor tests: every Arnika cell
make seq-all FIPS=1          # the FIPS 140-3 build: without the tlsx and psk cells (tlsx is not FIPS-capable)
make report                  # the overview of the latest run again
make down

make test                    # Go unit tests, also in FIPS 140-3-only mode
```

Every row and suite ends with an **overview**: each cell with its result, test counts and time, printed and written to `build/logs/<run>/report.md` together with every single test and its outcome. The transport is how the SAEs reach their KMEs; the ETSI 020 link between kme-b and kme-c is mutual TLS 1.3 with KME certificates in every cell. For a quick look without certificates, `make up` starts the pair over plain HTTP on `127.0.0.1:8081`/`8082` (`make test-kms`), and `make run` one process on `:8080`.

Cells run in debug mode and keep the test output and every container's log in `build/logs/<run>/<cell>/` (`build/logs/latest`); `make trace KEY=<key ID>` follows one key through all logs. Or start a setup and test by hand: `make up FRONT=tls` (pair) / `make up-etsi020` (two pairs). **doronicum's own tests step by step: [docs/TESTING.md](docs/TESTING.md); testing an encryptor: [docs/ENCRYPTORS.md](docs/ENCRYPTORS.md).**

### Containers

**One ETSI 014 pair.** Two KMEs on one simulated QKD link (a shared `KEY_SEED`: both compute the same keys, nothing passes between them), each serving its SAEs with built-in TLS:

![Pair setup: sae-a → kms-a :8444 (built-in TLS) ═ QKD ═ kms-b :8445 (built-in TLS) ← sae-b](docs/img/setup-pair.svg)

**ETSI 020: two pairs.** A second pair c ═ d; kme-b and kme-c share an interworking node and pass keys with ETSI GS QKD 020, so sae-a and sae-d (or any other two SAEs) can share a key:

![ETSI 020 setup: a ═ b ─ETSI 020─ c ═ d, kme-b :9445 ⇄ kme-c :9446](docs/img/setup-etsi020.svg)

How one key gets from sae-a to sae-d: [Topologies](#topologies).

`FRONT` picks what serves TLS to the SAEs: `none` (plain HTTP only, the default), `tls` (doronicum's built-in TLS on crypto/tls: the preferred front end), `tlsx` (the same served by tlsx) or `caddy` (a Caddy reverse proxy per KME); the ports and tests are the same for the last three. `PSK=1` adds SKIP over TLS-PSK, with any `FRONT`. The ETSI 020 link is always mutual TLS 1.3.

| Mode | Start | Test | Ports |
| --- | --- | --- | --- |
| Pair a ═ b, plain HTTP | `make up` | `make test-kms` | kms-a/b `127.0.0.1:8081`/`8082`, no certificates |
| Pair a ═ b, mTLS | `make up FRONT=tls` (or `tlsx`, `caddy`) | `make seq-etsi014-tls`, `make seq-skip-tls`, `make test-kms-mtls` | `:8444`/`:8445`, client certs required; HTTP `127.0.0.1:8081`/`8082` |
| Pair a ═ b, TLS (Caddy only) | `make up-tls` | `make test-kms-tls` | caddy-a/b `:8444`/`:8445`, Caddy local CA, no client certs |
| Pair + TLS-PSK | `make up PSK=1` | `make seq-skip-psk`, `make test-psk` | plus kms-a/b `:8448`/`:8449` (SKIP over TLS-PSK) |
| Arnika on the pair / across ETSI 020 | `make up-arnika` / `make up-arnika-etsi020` (`FRONT` as above) | `make enc-arnika-etsi014-tls`, `make test-arnika` (`ARNIKA_FAR=d` across ETSI 020) | arnika-1, arnika-2 with a WireGuard tunnel, keys from kme-a and kme-b / kme-d |
| Two pairs a ═ b ─ c ═ d | `make up-etsi020` (`FRONT`, `PSK=1` as for the pair) | `make seq-etsi014-etsi020`, `make seq-skip-etsi020` | ETSI 020 `:9445`/`:9446`; HTTP `127.0.0.1:8083`/`8084`; TLS `:8446`/`:8447`, TLS-PSK `:8450`/`:8451` |

`make down` stops everything; each `make up…` replaces the setup running before. The pair is `docker/compose.yaml` (plain HTTP); a front end adds `docker/compose.tls.yaml` or `docker/compose.caddy.yaml`, TLS-PSK `docker/compose.psk.yaml`; ETSI 020 adds `docker/compose.etsi020.yaml`, the link `docker/compose.interop.yaml` (Caddy: `docker/compose.caddy.etsi020.yaml`) and the SAE ports of c, d (`docker/compose.tls.etsi020.yaml`, `docker/compose.psk.etsi020.yaml`); the comments in `docker/compose.yaml` list them, `make -n up…` prints the command. `FIPS=1` builds the image with the FIPS 140-3 module.

**Ready-made image:** [`ghcr.io/arnika-project/doronicum`](https://github.com/arnika-project/doronicum/pkgs/container/doronicum) is public, no login needed. Every release pushes `:<version>` (for example `:0.9.1`) and `:latest`, for linux/amd64 and linux/arm64, built with `TAGS=tlsx` and holding `doronicum` and `qkdpki` in `/usr/local/bin`. Settings are the [environment variables](#configuration); pin a version in CI (and let Dependabot bump it) rather than `:latest`.

```bash
docker pull ghcr.io/arnika-project/doronicum:latest
docker run --rm -p 8080:8080 ghcr.io/arnika-project/doronicum:latest          # one process, both KMEs, plain HTTP
docker run --rm -u "$(id -u):$(id -g)" -v "$PWD/pki:/pki" -w / ghcr.io/arnika-project/doronicum:latest qkdpki setup   # the PKI, without Go
```

The `make` setups below build their own image from the source instead, so they test the checkout.

**Without Docker:** [Quick Start](#quick-start) and [docs/DORONICUM.md](docs/DORONICUM.md). `make test-single` tests a native single process (`./build/doronicum` on `:8080`), what arnika's CI uses.

## Certificates

`make pki` (also run by `make up` with `FRONT` other than `none` or with `PSK=1`, and by `make up-etsi020`) runs `qkdpki setup` ([cmd/qkdpki](cmd/qkdpki), manual [docs/QKDPKI.md](docs/QKDPKI.md); with Go if installed, else in the Go build image), which writes everything to `pki/certs/`:

| File | For |
| --- | --- |
| `ca.crt` / `ca.key` | the CA; reused on every run, because devices already trust it |
| `server-<KME ID>.crt/.key` | one per KME: `kme-a` … `kme-d`, `CONSA` (native single process). Server cert of its built-in TLS listener (or Caddy) and, for ETSI 020, the KME's client cert (CN = KME ID). **Kept** on later runs while it is valid, because some clients pin it; `qkdpki update` / `renew` re-issue it |
| `client-<SAE ID>.crt/.key/.p12` | ETSI SAEs: `CONSA`, `CONSB`, `sae-a` … `sae-d`. The CN **is** the SAE ID |
| `<name>.enc.key` | the same private key as PKCS#8, AES-256-CBC/PBKDF2-encrypted with the `.p12` password, for clients that import only encrypted keys or only FIPS-approved algorithms |
| `client.crt/.key/.p12` | shared client (CN `SAE`) for SKIP and health checks; ETSI answers it with 401 |

For devices, issue certificates that name the KMS host's real IP and the KME ID. Some clients check the server cert CN (it must equal the KME ID), others (Go clients such as arnika) check the IP SAN; `qkdpki` satisfies both (`qkdpki` = `build/qkdpki` after `make qkdpki`, a release binary, or `go run ./cmd/qkdpki`):

```bash
qkdpki setup kme-a=192.0.2.10 kme-b=192.0.2.10    # server certs; keeps an existing CA
qkdpki setup client:sae-a client:sae-b                   # ETSI device: CN = its SAE ID
qkdpki client sw-a                                       # SKIP device: any name
qkdpki sign sw-a.csr                                     # or sign a CSR made on the device
```

Import `pki/certs/ca.crt` (trusted) and the device's `.p12` on the device, or its `.crt` and `.enc.key`. The bundle is password-protected (`changeme`), contains the root CA and uses the 3DES/SHA1 format, because some devices accept a PKCS#12 only in that form; not every device imports the CA from the bundle, so import `ca.crt` on its own as well. Signed CSRs need an RSA key of at least 2048 bits or an EC key of at least 256 bits (some devices generate 512-bit RSA keys by default). Certificates are valid from the moment they are issued and end before the CA does, so device clocks must be right (NTP). A client that pins the KME server certificate needs it re-imported whenever it is re-issued. Server certificates carry the CA after the leaf, so a client can also take the CA from the TLS handshake. One process (or one Caddy) serves one server certificate; clients that check the CN need one per KME ID.

![The PKI: one CA signs KME certificates, SAE certificates and certificates from CSRs; each encryptor imports one set of files (import profiles P12, PEM-ENC, PEM, CSR, PSK)](docs/img/pki-files.svg)

**qkdpki** (`make qkdpki`, release `qkdpki-*`; manual: [docs/QKDPKI.md](docs/QKDPKI.md), with the openssl equivalent of every command) also handles everything that changes during operation, with the same rules. Replaced certificates go to `pki/certs/archive/` and into `ca.crl`; keys are kept unless asked for (`--new-key`). `qkdpki help` lists every command and option.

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
qkdpki check 10.0.0.11:8448 --psk-identity router2      # a TLS-PSK port, as the encryptor sees it
qkdpki list                                              # every certificate: kind, status, expiry, names
qkdpki show 10.0.0.11:8444                               # what a KME presents; also files: .crt .csr .crl .p12 .key
qkdpki check                                             # the whole PKI against what encryptors need
qkdpki check 10.0.0.11:8444 --kme-id kme-a --client sae-a  # a running KME, as the encryptor sees it
qkdpki check 10.0.0.11:8444 --ca ca.crt --client client-sae-a.p12 --get /api/v1/keys/sae-b/status   # on the encryptor's host
qkdpki rotate-ca                                         # new CA, every certificate re-signed (keys kept)
```

**TLS offered by built-in TLS and `Caddyfile.mtls`:** TLS 1.2 (ECDHE-RSA with AES-GCM or ChaCha20) and TLS 1.3 (TLS 1.3 only on the ETSI 020 port); key exchange X25519MLKEM768, X25519, P-256, P-384 and P-521, and with built-in TLS also the post-quantum SecP256r1MLKEM768, SecP384r1MLKEM1024 and MLKEM1024 ([Post-quantum cryptography](#post-quantum-cryptography)); no SNI needed; the client certificate must be signed with SHA-256 or stronger. In FIPS mode, built-in TLS offers only FIPS-approved suites and groups (AES-GCM; the ML-KEM groups, P-256, P-384, P-521) and requires the Extended Master Secret in TLS 1.2. Clients that speak only TLS-PSK need built-in TLS with `-tags tlsx`.

Native, without Docker (single process, KME ID `CONSA`), behind Caddy instead of built-in TLS ([below](#built-in-tls)):

```bash
./build/doronicum &
KMS_UPSTREAM=127.0.0.1:8080 caddy run --config caddy/Caddyfile                                                # TLS
KMS_UPSTREAM=127.0.0.1:8080 PKI_DIR=./pki/certs caddy run --config caddy/Caddyfile.mtls --adapter caddyfile  # mTLS
```

## Built-in TLS

The preferred front end: doronicum terminates TLS itself when a listen address is set, so a test setup needs nothing but the binary and the certificates from `qkdpki`. Each listener is independent, and the plain HTTP port (`LISTEN`) keeps running for debugging and for keys the KMEs relay to another network (`/link/`).

| Listener | Variables | Serves |
| --- | --- | --- |
| SAE, mutual TLS | `TLS_LISTEN`, `TLS_CERT`, `TLS_KEY`, `TLS_CA`, `TLS_IMPL` | ETSI 014 and SKIP; TLS 1.2/1.3 as `Caddyfile.mtls`; client cert CN = SAE ID. `TLS_IMPL=tlsx` (builds with `-tags tlsx`) serves it with tlsx instead of crypto/tls, the same versions, suites and groups: to compare the two against a device |
| ETSI 020, mutual TLS 1.3 | `INTEROP_LISTEN` (and the three above) | `/kmapi/*` only, like Caddy's `INTEROP_PORT` |
| SKIP, TLS-PSK | `PSK_LISTEN`, `PSK_FILE` | SKIP only (ETSI 014 needs certificates). TLS 1.2 `TLS_DHE_PSK_WITH_AES_256_CBC_SHA384`, `…_CBC_SHA` (SKIP Table 1) and `…_GCM_SHA384`, on the RFC 7919 groups; TLS 1.3 `TLS_AES_256_GCM_SHA384` with an external PSK. Builds with `-tags tlsx` only |

Each listener puts the caller's identity in `X-Client-Subject` itself, as Caddy does: the certificate subject, or `PSK="<identity>"`; a client-sent value is replaced. The paths match Caddy's: `/link/*` is never served over TLS, `/kmapi/*` only on the ETSI 020 port. With `DEBUG=true` each request logs its TLS version, suite and group, and the TLS-PSK listener logs the suites and groups each client offers, the first thing to check with a new device. Failed handshakes are logged as `[TLS] http: TLS handshake error from …`. Certificates and PSKs are read at start: restart doronicum after re-issuing them.

```bash
make build                      # crypto/tls only: Go standard library, no other TLS code
make build TAGS=tlsx            # one binary with both: crypto/tls by default, plus tlsx (TLS-PSK, TLS_IMPL=tlsx)
qkdpki psk skip-client          # a 32-byte key for identity skip-client in pki/certs/psk.txt (identity:hexkey)

LISTEN=127.0.0.1:8080 TLS_LISTEN=:8443 TLS_CERT=pki/certs/server-CONSA.crt TLS_KEY=pki/certs/server-CONSA.key \
  TLS_CA=pki/certs/ca.crt PSK_LISTEN=:8448 PSK_FILE=pki/certs/psk.txt ./build/doronicum
```

The `tlsx` build ([github.com/cB-Sigma/tlsx](https://github.com/cB-Sigma/tlsx), a fork of Go's crypto/tls) carries both implementations and behaves as the default build until `TLS_IMPL=tlsx` or `PSK_LISTEN` asks for tlsx; its start-up log says `[CONF] tlsx support=true`. Both builds are static (`CGO_ENABLED=0`) and cross-compile like any Go program.

**Releases** carry three static binaries for each of Linux, macOS and FreeBSD on amd64 and arm64: `doronicum` (crypto/tls only), `doronicum-tlsx` (crypto/tls by default, plus tlsx) and `doronicum-fips` (FIPS 140-3, see below), as `<binary>-<version>-<os>-<arch>.tar.gz` with `SHA256SUMS`, plus the PKI tool `qkdpki` for each platform (`qkdpki-<version>-<os>-<arch>.tar.gz`). `make dist` builds the same archives locally in `build/dist/` (`PLATFORMS=linux/amd64 …` for fewer); the release workflow runs it after a security audit (`go mod verify`, `govulncheck` for both builds, vet, the tests).

**Manuals.** Each release also carries two PDF manuals for the release binaries: `doronicum-manual-<version>.pdf` (quick start, [DORONICUM.md](docs/DORONICUM.md), protocol compliance and limitations) and `qkdpki-manual-<version>.pdf` ([QKDPKI.md](docs/QKDPKI.md)). The release workflow builds them with `.github/workflows/manuals.yml`, which also runs on its own (Actions → Manuals, a version optional). Locally, with WeasyPrint and the fonts Open Sans and Hack installed (`pip install weasyprint markdown`):

```bash
python3 docs/manual/build.py --version v0.0.6      # build/manuals/*-manual-v0.0.6.pdf
```

The manuals leave out Docker and building from source: mark such parts of the docs `<!-- docker:begin -->` … `<!-- docker:end -->` or `<!-- source:begin -->` … `<!-- source:end -->`; the build stops if one is left in the text.

In the containers `FRONT=tls` (or `tlsx`) serves the SAE ports; `PSK=1` adds the TLS-PSK ports kms-a `:8448`, kms-b `:8449` (kms-c `:8450`, kms-d `:8451`). The test scripts reach them as `psk://127.0.0.1:8448` URLs (`ci/http.sh`: `openssl s_client`, curl has no TLS-PSK), so the whole SKIP suite runs over TLS-PSK; `make test-psk` adds the TLS-PSK specifics.

**FIPS 140-3.** All of doronicum's cryptography (TLS, HKDF, HMAC, random keys) comes from the Go standard library, so it runs in Go's FIPS 140-3 mode. `make build FIPS=1` (release `doronicum-fips-*`, image `make up… FIPS=1`) builds with `GOFIPS140=v1.0.0`, the CMVP-validated Go Cryptographic Module, with FIPS mode on; any build runs in FIPS mode with `GODEBUG=fips140=on`. The log says which (`[CONF] FIPS 140-3 mode=true`). In FIPS mode TLS is restricted to approved algorithms (see [Certificates](#certificates)), and tlsx (TLS-PSK, `TLS_IMPL=tlsx`) refuses to start: it implements its handshakes outside the module. `make test` and CI run the Go tests with `GODEBUG=fips140=only`, which fails on any non-approved algorithm (the PKI tool `qkdpki` is outside FIPS: it writes the 3DES `.p12` bundles encryptors import, so its tests skip in that mode), and CI runs every sequence except the tlsx and psk cells with the FIPS build.

```bash
make build FIPS=1               # FIPS 140-3: validated Go Cryptographic Module v1.0.0, FIPS mode on
```

---

## Post-quantum cryptography

The TLS key exchange is where a quantum computer would hurt a QKD setup: recorded ETSI 014 or SKIP traffic would reveal the keys later. doronicum's built-in TLS therefore puts the post-quantum ML-KEM groups first (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, MLKEM1024; FIPS 203, also in FIPS mode); every client that offers one gets it, nothing to configure. `qkdpki check` shows the negotiated group. Certificates stay RSA or ECDSA by default; `qkdpki --key mldsa44|mldsa65|mldsa87` issues ML-DSA (FIPS 204) certificates for encryptors that import them (TLS 1.3 only, not in `doronicum-fips`). Key derivation (HKDF-SHA256), key ID tags (HMAC-SHA256), the one-time-pad relay and TLS-PSK keys are symmetric and need no change. Details and examples: [DORONICUM.md §13](docs/DORONICUM.md#13-post-quantum-cryptography), [QKDPKI.md §3.26](docs/QKDPKI.md#326-a-post-quantum-pki-ml-dsa).

## Topologies

**Network mode** (`NETWORK=<file>`, `NODE=<id>`, what the containers run): one process per KME, all loading the same topology file. The pair runs [docker/network-ab.json](docker/network-ab.json) (`links: [["a","b"]]`); ETSI 020 runs [docker/network-abcd.json](docker/network-abcd.json): two point-to-point QKD networks whose KMEs b and c share an interworking node.

![Topology: kme-a ═ QKD ═ kme-b ─ETSI 020─ kme-c ═ QKD ═ kme-d](docs/img/topology.svg)

```json
{
  "nodes": [
    { "id": "a", "kme_id": "kme-a", "saes": ["sae-a"], "skip_ids": ["alice"], "url": "http://kms-a:8080" },
    { "id": "b", "kme_id": "kme-b", "saes": ["sae-b"], "skip_ids": ["bob"],   "url": "http://kms-b:8080", "interop_url": "https://kme-b:9445" },
    { "id": "c", "kme_id": "kme-c", "saes": ["sae-c"], "skip_ids": ["clara"], "url": "http://kms-c:8080", "interop_url": "https://kme-c:9446" },
    { "id": "d", "kme_id": "kme-d", "saes": ["sae-d"], "skip_ids": ["dave"],  "url": "http://kms-d:8080" }
  ],
  "links": [["a", "b"], ["c", "d"]],
  "interop": [["b", "c"]]
}
```

`links` are QKD links within one QKD network; their two KMEs need the same `KEY_SEED` (`KEY_SEED_AB`, `KEY_SEED_CD` in compose). `interop` pairs are KMEs of different QKD networks in one interworking node: they share no secret and talk ETSI GS QKD 020 over TLS 1.3 with their KME certificates. SAE and SKIP IDs are unique across the whole topology.

**How a key gets from a to d.** The SAEs see plain ETSI 014 or SKIP: sae-a calls `enc_keys` for sae-d at kme-a, sae-d calls `dec_keys` at kme-d. In between:

1. kme-a creates the key and sends it over its QKD link to kme-b, one-time padded with the link key. This hop is vendor-internal (ETSI 020 §4.7 step 2); doronicum uses `POST /link/v1/keys` on the KME's plain HTTP port.
2. kme-b calls `POST /kmapi/v1/ext_keys` on kme-c (asynchronous mode, `ack_callback_url` = kme-b) and gets `202`.
3. kme-c sends the key over its QKD link to kme-d (step 5), then calls `POST /kmapi/v1/ext_keys/ack` on kme-b: `relayed`.
4. kme-b answers kme-a, and kme-a returns the key to sae-a. A KME releases a key only once it reached the target's KME (§4.2, NOTE 2).

![One key for sae-a and sae-d: QKD push a→b, ETSI 020 ext_keys b→c, QKD push c→d, ack, then the key to sae-a; sae-d fetches it with dec_keys](docs/img/key-flow-a-d.svg)

If any step fails or no ack arrives within 5 s, `enc_keys` (or SKIP `/key`) returns 503, and kme-b voids the keys at kme-c (`ext_keys/void`). Keys between the two ends of a QKD link (a↔b, c↔d) need no message: both KMEs derive them from the link secret. Every request names exactly one peer: alice asks for a key with bob **or** with dave.

![Key material: ETSI 014, SKIP, ETSI 020 and the QKD link call the KME; the KME asks the KeyBackend port for bytes; the default adapter Simulated derives them with HKDF from the link seed](docs/img/key-backend.svg)

**A simulated QKD link sends nothing for its own keys.** Both KMEs of a link compute its keys, HKDF-SHA256 over the link secret (from `KEY_SEED`) and the key ID; the only traffic between them is step 1 above, for keys that leave the link, which are random. All key material comes from one interchangeable source, the `kms.KeyBackend` port ([kms/backend.go](kms/backend.go)); the default, `Simulated`, is this HKDF scheme. Each key ID carries a tag binding it to its two endpoints (master → backup SAE, issuing → remote KP), so a KME rejects an ID presented for any other pair instead of answering with a different key. The Caddy front ends and built-in TLS answer `/link/*` with 404 on every port, and `/kmapi/*` with 404 on the SAE port.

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
| `TLS_IMPL` | `tls` | Built-in TLS on `TLS_LISTEN`: `tls` (crypto/tls) or `tlsx` (build tag `tlsx`) |
| `INTEROP_LISTEN` | — | Built-in TLS: ETSI 020 port (incoming), mutual TLS 1.3 with `TLS_CERT`/`TLS_KEY`/`TLS_CA`, e.g. `:9445` |
| `PSK_LISTEN`, `PSK_FILE` | —, `pki/certs/psk.txt` | Built-in TLS-PSK for SKIP (build tag `tlsx`): port, and the `identity:hexkey` file |
| `KME_ID` | `CONSA` | Single process: KME ID in `status`; match the server cert CN |
| `SAE_IDS` | `CONSA,CONSB` | Single process: the SAE IDs served |
| `SKIP_LOCAL_ID` | `Alice` | Single process: SKIP `localSystemID` |
| `SKIP_REMOTE_ID` | `Bob` | Single process: SKIP `remoteSystemID` |
| `FREEZE` | — | `<local SAE ID>`, `both`, `skip`, `interop` or `all`: requests are accepted but never answered (hung KMS / hung interworking KME) |
| `KEY_ID_PREFIX` | `true` | `false`: ETSI key IDs are plain random UUIDv4 instead of starting with `ffffffff-`; either form is accepted on `dec_keys` |
| `DEBUG` | `false` | `true` logs full requests and responses, **including key material** (set by every `make seq-*`) |

Compose: `FREEZE_A` … `FREEZE_D`, `KEY_SEED_AB`/`KEY_SEED_CD` (default: the built-in seed), `CADDYFILE` (`Caddyfile.mtls` or `Caddyfile` for caddy-a/b), `TAGS` (`tlsx`: image with tlsx), `TLS_IMPL`, `GOFIPS140` (`v1.0.0`: FIPS image), `ARNIKA_VERSION`. Make: `FRONT` (`none`, `tls`, `tlsx` or `caddy`), `PSK` (`1`: TLS-PSK ports), `TAGS`, `FIPS` (`1`: FIPS 140-3 build), `ARNIKA_VERSION` (default: the latest v1.x release). Caddy: `KME_ID`, `KMS_PORT`, `INTEROP_PORT`, `KMS_SITE`, `KMS_UPSTREAM`, `PKI_DIR`, `CADDY_LOG_LEVEL` (`INFO`, or `DEBUG` for TLS handshakes and proxied requests; see the comments in `caddy/`).

Every request is logged as `[INFO] [status] METHOD URI from <client>`. Behind Caddy the client is taken from `X-Forwarded-For` (`<client> via <proxy>`), and with `Caddyfile.mtls` or built-in TLS the verified client certificate subject (or `PSK="<identity>"`) is appended (`[CN=sw-a,…]`), so you can see which device called and which never did.

**SAE identity.** With built-in TLS (or `Caddyfile.mtls`, which forwards it), doronicum takes the verified client certificate subject, and its CN is the calling SAE's ID (ETSI 014 §5.1). Without a client certificate (plain HTTP, `Caddyfile`), doronicum assumes the caller is the first SAE on its KME other than the peer in the path. `Caddyfile` drops any client-sent identity header; the plain HTTP port trusts it, so keep that port on loopback.

---

## Guide: ETSI GS QKD 014

Two SAEs share a key. The **master** SAE asks its KME for a new key for the **backup** SAE and passes the `key_ID` to the backup (in-band, e.g. in IKEv2). The backup fetches the same key by ID from **its own** KME. Each key is delivered once on each side.

![ETSI 014: master SAE gets key_ID + key with enc_keys, passes the key_ID to the backup, backup gets the same key with dec_keys at its own KME](docs/img/etsi014-flow.svg)

**Pair** (`make up FRONT=tls`): master `sae-a` at kme-a (`:8444`), backup `sae-b` at kme-b (`:8445`):

```bash
P=pki/certs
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

The snippets need word splitting of `$A`, `$B`, `$C`: run them in bash, or `setopt sh_word_split` in zsh ([docs/TESTING.md](docs/TESTING.md#6-test-by-hand) has a helper for both). With `make up-tls` (no client certificates), drop `$A`/`$B` and use `-k`: the caller is then the SAE of the KME. On plain HTTP use `http://127.0.0.1:8081` (kme-a) and `:8082` (kme-b).

**Across the interworking node** (`make up-etsi020 FRONT=tls`): master `sae-a` at kme-a, backup `sae-d` at kme-d; kme-b and kme-c pass the key with ETSI 020.

```bash
curl -s --cacert $P/ca.crt --cert $P/client-sae-a.crt --key $P/client-sae-a.key https://127.0.0.1:8444/api/v1/keys/sae-d/enc_keys
curl -s --cacert $P/ca.crt --cert $P/client-sae-d.crt --key $P/client-sae-d.key "https://127.0.0.1:8447/api/v1/keys/sae-a/dec_keys?key_ID=<key_ID>"
```

**Device settings:** KME address = the TLS port of the device's KME (built-in TLS or its Caddy); KME ID = that server cert's CN (`kme-a`, `kme-b`, …); own SAE ID = the CN of its client certificate; peer SAE ID = the other side; key size in **bits** (256).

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

**Pair** (`make up FRONT=tls`): KP `alice` at kme-a (`:8444`), KP `bob` at kme-b (`:8445`). Any client cert from the CA works; SKIP has no client identity.

```bash
C="--cacert pki/certs/ca.crt --cert pki/certs/client.crt --key pki/certs/client.key"   # or -k with make up-tls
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

**Across the interworking node** (`make up-etsi020 FRONT=tls`): alice's encryptor at kms-a (`:8444`), dave's at kms-d (`:8447`).

```bash
curl -s $C "https://127.0.0.1:8444/key?remoteSystemID=dave"
curl -s $C "https://127.0.0.1:8447/key/<keyId>?remoteSystemID=alice"
```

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

ETSI 020 connects KMEs of different QKD networks (or vendors, or policy domains) that sit in one interworking node. SAEs never call it. In `make up-etsi020`, kme-b and kme-c serve it on `:9445` / `:9446`: TLS 1.3 only, and the client certificate CN must be the KME ID of the interworking peer (other certificates get 401).

![ETSI 020: asynchronous ext_keys with 202 and ack callback, synchronous ext_keys with the ack in the 200 response](docs/img/etsi020-modes.svg)

To act as kme-b towards kme-c, for example to test another vendor's KME in place of kme-b or to drive kme-c by hand:

```bash
P=pki/certs; B="--cacert $P/ca.crt --cert $P/server-kme-b.crt --key $P/server-kme-b.key"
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

# asynchronous mode (required): add "ack_callback_url": "https://kme-b:9445/kmapi/v1/ext_keys/ack" -> 202,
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

A 400 or 401 leaves no association with the keys (§4.2). `extension_optional` is not acted on and passed on unchanged with the keys (§7.12). A void (`ext_keys/void`, or a failed handover) follows each key to wherever it went: over the QKD link or to the next interworking KME.

---

## Protocol compliance

Checked clause by clause against [ETSI GS QKD 014 V1.1.1](https://www.etsi.org/deliver/etsi_gs/QKD/001_099/014/01.01.01_60/gs_qkd014v010101p.pdf), [ETSI GS QKD 020 V1.1.1](https://www.etsi.org/deliver/etsi_gs/QKD/001_099/020/01.01.01_60/gs_qkd020v010101p.pdf) and [protocols/draft-singh-skip-00.txt](protocols/draft-singh-skip-00.txt); every point below has a case in `ci/test-etsi.sh`, `ci/test-skip.sh`, `ci/test-etsi020.sh` or a Go test.

| Requirement | Status |
| --- | --- |
| ETSI §4/§5.1: HTTPS, TLS ≥ 1.2, mutual authentication, SAE identified by its certificate | With `Caddyfile.mtls` or built-in `TLS_LISTEN` (client cert CN = SAE ID; others get 401). Plain HTTP and `Caddyfile` are for bring-up only |
| ETSI §5.1: SAE verifies the KME ID from the server certificate | Server cert CN = `KME_ID` = `source_KME_ID` in `status` |
| ETSI §5.2–5.4: methods, URLs, GET/POST, master/backup roles | Yes |
| ETSI §5.3/§5.4 post-conditions: delivered keys leave the pool | Yes: each key is delivered once by `dec_keys`; a batch is all or nothing |
| ETSI §5.4: 401 if the requestor is not the key's backup | Yes, with client certificates |
| ETSI §6.1–6.5: data formats, error messages | Yes; `status_extension` and the `*_extension` fields are omitted (optional) |
| ETSI §6.2: multicast, `extension_mandatory` | Rejected with 400 as specified (`max_SAE_ID_count` 0) |
| SKIP §3: TLS 1.2/1.3, TLS 1.3 `TLS_AES_256_GCM_SHA384` | Yes (Caddy or built-in). TLS-PSK: built-in `PSK_LISTEN` (`-tags tlsx`), TLS 1.2 `TLS_DHE_PSK_WITH_AES_256_CBC_SHA384` and `…_CBC_SHA` as Table 1 lists, TLS 1.3 `TLS_AES_256_GCM_SHA384` |
| SKIP §4: GET only, 404/405, JSON responses | Yes |
| SKIP §4.1: capabilities, ≥ 1 `remoteSystemID` | Yes; glob patterns are not used |
| SKIP §4.2: 128-bit hex keyId, default 256-bit key, zeroized after delivery, keyId reveals nothing about the key | Yes; HKDF with a secret seed |
| SKIP §4.3: entropy, default 256 bits | Yes |
| ETSI 020 §4.3: HTTPS, TLS 1.3 or higher, mutual authentication with KME certificates | Yes: Caddy `INTEROP_PORT` and built-in `INTEROP_LISTEN` are TLS 1.3 only with client certificates; doronicum's client requires TLS 1.3 |
| ETSI 020 §4.2: asynchronous mode required, synchronous optional | Both served; sent asynchronously |
| ETSI 020 §4.2: no association after 400/401; on errors or timeouts retry or void | Yes: all 400/401 checks run first; failed or unacknowledged `ext_keys` are voided; acks are retried 3 times, then the keys are voided |
| ETSI 020 §4.2 NOTE 2: release keys to SAEs only once relayed | Yes: `enc_keys` waits for the ack |
| ETSI 020 §4.6, §7: SAE IDs ≤ 64 characters, UUID `key_id`, base64 `value`, problem details | Yes; SKIP keyIds are UUIDv4 bit patterns so they travel as `key_id` |
| ETSI 020 §6.2: multiple targets, extensions | One target; `extension_mandatory` rejected with 503 as specified; `extension_optional` passed on unchanged (§7.12) |

Deliberate deviations: the request-shape leniency listed in the ETSI 014 reference, the key pool never running dry, and ETSI 020 accepted without a client certificate on doronicum's plain HTTP port (bring-up only; Caddy and built-in TLS always require one).

---

## Fault injection

`FREEZE` makes the chosen endpoints accept the TCP/TLS connection and the request, then never answer, until the client gives up. `FREEZE_C=interop` freezes only clara's ETSI 020 endpoints (a hung interworking KME). Use it to test client timeouts and retries. Outages at runtime, without restarting (e.g. a device's fallback to its static key and its return to the QKD key; wait for a re-key after each step):

| Command (`docker compose -f docker/compose.yaml …`) | Device sees | Recover with |
| --- | --- | --- |
| `pause kms-a` | KME hangs; issued keys are kept | `unpause kms-a` |
| `stop kms-a` | connection refused (behind Caddy: HTTP 502) | `start kms-a` |
| `stop caddy-a` (`FRONT=caddy`) | connection refused | `start caddy-a` |
| `stop kms-c` (ETSI 020) | keys across the interworking node: `enc_keys` 503; a↔b keys unaffected | `start kms-c` |

A stopped KME forgets the keys it issued for its own SAEs and the keys handed over to it; `pause` does not. Keys between the two ends of a QKD link need no stored state.

---

## Test suites

| Script | Covers |
| --- | --- |
| `ci/test-etsi.sh` | 38 ETSI 014 cases for one master/backup pair, each SAE calling its own KME: status, `enc_keys` and `dec_keys` request shapes, sizes, numbers, single delivery, atomic batches, wrong master, extensions, errors, `/link` not exposed; with `CLIENT_CERTS` also the 401 cases |
| `ci/test-skip.sh` | 23 SKIP cases for one pair of KPs; each mirrors its ETSI counterpart where SKIP has one (`[ETSI nn]` in the label), plus zeroization, wrong issuer and `/entropy` |
| `ci/test-etsi020.sh` | 23 ETSI 020 cases against kme-c as kme-b: versions, `ext_keys` synchronous (key then fetched at kme-d with ETSI 014, or SKIP with `PROTO=skip`) and asynchronous, every 400/401/503 case, void, ack errors, TLS 1.2 refused, ETSI 020 not on the SAE port |
| `ci/test-psk.sh` | 9 TLS-PSK specifics (`make up PSK=1`): both Table 1 suites, the key at both KPs, zeroization, ETSI 014 and `/link` refused, wrong PSK refused |
| `ci/test-arnika.sh` | encryptor test, 7 checks (8 across ETSI 020) with two Arnika nodes: each sets a PSK from its KME, both hold the same PSK, it rotates, the WireGuard tunnel carries traffic, the KMEs served the keys to the right SAEs (`CN=` over TLS), and across ETSI 020 kme-b and kme-c passed them on |
| `ci/report.sh` | the overview of a run (`make report`): every cell and every test with its outcome, `build/logs/<run>/report.md` |
| `ci/http.sh`, `ci/wait.sh` | the transport of every script, picked by the URL: `http://`, `https://` (curl, `CLIENT_CERTS`), `psk://` (`openssl s_client`, `PSK_ID`, `PSK_FILE`); waiting for a setup |
| `ci/test-net.sh` | ETSI and SKIP keys (`PROTO=etsi014` / `skip` for one) in all twelve directions of a ═ b ─ c ═ d, SKIP zeroization at the destination, status across networks; with `COMPOSE` set also the ETSI 020 log lines of kms-b and kms-c and a kms-c outage |

```bash
bash ci/test-etsi.sh            # the pair over HTTP: kms-a :8081 (sae-a) -> kms-b :8082 (sae-b)
bash ci/test-skip.sh            # alice at :8081, bob at :8082
make test-kms-mtls              # both over mutual TLS :8444/:8445, each SAE with its own client cert
make test-single                # ./build/doronicum: CONSA/CONSB, Alice/Bob on :8080
KMS=https://10.0.0.5:8444 BACKUP_KMS=https://10.0.0.5:8445 CLIENT_CERTS=pki/certs bash ci/test-etsi.sh   # other target
make test-skip KMS=psk://127.0.0.1:8448 PEER_KMS=psk://127.0.0.1:8449   # the SKIP suite over TLS-PSK (make up PSK=1)
```

| Row (`seq-` own tests, `enc-` encryptors) | Setup | Runs, in every cell of the row |
| --- | --- | --- |
| `seq-etsi014` | pair | `test-etsi.sh` sae-a -> sae-b |
| `seq-skip` | pair | `test-skip.sh` alice -> bob; the psk cell also `test-psk.sh` |
| `seq-etsi014-etsi020` | two pairs | `test-etsi.sh` for a->b, c->d, b->c, a->d, d->a; `test-etsi020.sh`; `test-net.sh` (ETSI 014, twelve directions, kms-c outage) |
| `seq-skip-etsi020` | two pairs | the same with `test-skip.sh`, `PROTO=skip` |
| `enc-arnika-etsi014` | pair + two Arnika nodes, latest v1.x release (`ARNIKA_VERSION`) | `test-arnika.sh`, arnika-1 at kme-a ⇄ arnika-2 at kme-b |
| `enc-arnika-etsi014-etsi020` | two pairs + two Arnika nodes | `test-arnika.sh ARNIKA_FAR=d`, arnika-1 at kme-a ⇄ arnika-2 at kme-d, across ETSI 020 |

The cells: [With Docker](#with-docker-setups-and-test-suites). A row runs all its cells, also after one fails, and fails if any did, then prints the overview; `seq-all` runs every doronicum row, `enc-all` every encryptor row. Over plain HTTP the suites skip the client-certificate cases (no certificate, no 401) and expect `/link` to answer (400).

Every sequence runs in debug mode (`DEBUG=true`, and `CADDY_LOG_LEVEL=DEBUG` behind Caddy) and writes `tests.log` and one `<service>.log` per container to `build/logs/<run>/<sequence>/`, also on failure; `make logs` does the same for a setup tested by hand, `make trace KEY=<id>` lists one key's log lines from all containers in time order. Reading them: [docs/TESTING.md](docs/TESTING.md#5-inspect-the-logs).

CI runs the Go tests with and without `-tags tlsx` and in FIPS-only mode, the pair suites over plain HTTP, doronicum's own suite (`seq-all`) and the encryptor suite (`enc-all`), both again with the FIPS build (`FIPS=1`), and the Caddy TLS suites, all in debug mode, and keeps `build/logs` as the artifact `kms-logs`. It runs locally with [act](https://github.com/nektos/act): `act` (all jobs) or `act -j smoke`. The smoke job runs every setup inside `ci/lab.sh`, a container with its own Docker daemon, so it works the same on GitHub, on a Gitea `act_runner` (jobs in containers) and with `act` on a Mac: [docs/TESTING.md §9](docs/TESTING.md#9-ci-and-act).

---

## Limitations

| Feature | Behaviour |
| --- | --- |
| Key source | Pseudo-random (HKDF); no QKD, no key rate, the pool never runs dry |
| Storage | In memory; locally issued IDs are lost on restart. One map entry per issued or delivered key, never expired |
| QKD link | Simulated by a shared `KEY_SEED`: both KMEs compute the link's keys, nothing is sent between them. Only keys that leave the link (ETSI 020 setups) are pushed over plain HTTP (vendor-internal, unauthenticated) |
| ETSI 020 | One target SAE per request; no extension implemented (`extension_optional` passed on, per-key `extension` dropped); no retry of `ext_keys` (voided instead) |
| SAE authentication | Client cert CN = SAE ID (built-in TLS or `Caddyfile.mtls`); no other mapping (e.g. device hostnames) |
| Key multicast, extensions | Not supported |
| TLS-PSK (SKIP's recommended mode) | Built-in TLS only, in builds with `-tags tlsx`. It uses tlsx, a young fork of Go's crypto/tls, so the default build leaves it out; it is not FIPS 140-3 capable and refuses to start in FIPS mode. TLS 1.3 binds the PSK to SHA-384 (`TLS_AES_256_GCM_SHA384`, SKIP Table 1); clients that bind it to SHA-256 (the RFC 8446 default, e.g. `openssl s_client -psk`) connect with TLS 1.2 |
| Built-in TLS | Certificates and PSKs are loaded at start (restart after re-issuing); HTTP/1.1 only on the TLS-PSK port |

## Roadmap

- Key-rate / exhaustion simulation (`stored_key_count` that drains and refills) and error-rate injection

## References

- [ETSI GS QKD 014 V1.1.1 (2019-02)](https://www.etsi.org/deliver/etsi_gs/QKD/001_099/014/01.01.01_60/gs_qkd014v010101p.pdf): REST-based key delivery API
- ETSI GS QKD 020 V1.1.1 (2026-06): REST-based interoperable key management systems; OpenAPI at [forge.etsi.org/rep/qkd/gs020-interop-kms](https://forge.etsi.org/rep/qkd/gs020-interop-kms)
- [draft-singh-skip-00](https://datatracker.ietf.org/doc/html/draft-singh-skip-00): Secure Key Integration Protocol
- [RFC 8784](https://datatracker.ietf.org/doc/html/rfc8784): Mixing preshared keys in IKEv2 for post-quantum security
- [Arnika](https://github.com/arnika-project/arnika): open-source QKD/PQC key agent; doronicum was originally based on its KMS simulator (Apache-2.0), since rewritten

## License

**doronicum** and **qkdpki** are licensed under the [Apache License 2.0](LICENSE). Redistributions, modified or not, keep the attribution in [NOTICE](NOTICE) (Apache-2.0 §4(d)).

**XBC brand.** The XBC name, the XBC logo ([docs/manual/xbc-logo.png](docs/manual/xbc-logo.png)) and the XBC corporate design of the PDF manuals ([docs/manual/manual.css](docs/manual/manual.css): layout, colours, typography) are © 2026 XBC-Digital GmbH, all rights reserved, and not licensed under the Apache License 2.0. They may be used, unmodified, only to build doronicum's own manuals; the published manuals may be passed on unmodified. Forks and derived works build their documentation without them (Apache-2.0 §6 grants no rights in names, trademarks or logos). Device integration know-how (XBC-Digital intellectual property) is not part of this repository or its releases; it is available through XBC-Digital's commercial services.

If you use doronicum in a product, a publication, research or a proof of concept, please credit the **Arnika Project**; [CITATION.cff](CITATION.cff) has the citation (GitHub: "Cite this repository").
