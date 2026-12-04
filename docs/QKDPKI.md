# qkdpki: the PKI manual

`qkdpki` runs the PKI of a QKD KMS lab: one static binary, no configuration file. It creates the CA, the KME server certificates and the SAE client certificates, signs CSRs from encryptors, and handles everything that changes later: new nodes, new addresses, new names, renewal, revocation and a new CA. It also checks certificates and running KMEs against what encryptors need, and it writes the files in the formats encryptors import.

With Docker, `make pki` (and so `make up`) runs it too (§3.22). Every scenario below shows the commands and what they print; §5 gives the openssl commands that do the same, for reference and for machines without `qkdpki`. Device classes are described by what they require (§2), never by product.

- [1. Basics](#1-basics)
- [2. What encryptors require](#2-what-encryptors-require)
- [3. Scenarios](#3-scenarios)
- [4. Reference](#4-reference)
- [5. openssl equivalents](#5-openssl-equivalents)

---

## 1. Basics

### Install

From a release: `qkdpki-<version>-<os>-<arch>.tar.gz` (Linux, macOS, FreeBSD; amd64, arm64), checksums in `SHA256SUMS`:

```bash
sha256sum -c SHA256SUMS --ignore-missing          # macOS: shasum -a 256 -c SHA256SUMS --ignore-missing
tar -xzf qkdpki-v0.0.6-linux-amd64.tar.gz
sudo install qkdpki-linux-amd64 /usr/local/bin/qkdpki
```

<!-- source:begin -->
From this repository: `make qkdpki` builds `build/qkdpki`; with Go, `go build -o qkdpki ./cmd/qkdpki`, or without building `go run ./cmd/qkdpki <command>`.
<!-- source:end -->

`qkdpki help` lists every command, and `qkdpki version` prints the version. The examples below call it `qkdpki`.

### Command line

```
qkdpki <command> [arguments] [options]
```

Options may come before or after the arguments. The PKI directory, password and validity also come from the environment:

| Option | Environment | Default | Meaning |
| --- | --- | --- | --- |
| `--dir` | `PKI_DIR` | `pki/certs` | the PKI directory |
| `--pass` | `P12_PASS` | `changeme` | password of `.p12` and `.enc.key`, at least 8 characters |
| `--days` | `DAYS` | `3650` | validity of new certificates; never beyond the CA (they end one day before it) |
| `--key` | | `rsa2048` (CA: `rsa4096`; `init` and `rotate-ca` take any other type for the CA) | type of new keys: `rsa2048`, `rsa3072`, `rsa4096`, `ec256`, `ec384`, `ec521`; post-quantum `mldsa44`, `mldsa65`, `mldsa87` (ML-DSA, TLS 1.3 only, [§3.26](#326-a-post-quantum-pki-ml-dsa)) |
| `--p12` | | `legacy` | `.p12` format: `legacy` (3DES/SHA-1, imported by every device) or `modern` (AES-256/PBKDF2) |
| `--debug` | `DEBUG=true` | off | every step on stderr: files read and written, keys made, certificates signed, CRL entries, the TLS handshake and peer chain, HTTP headers. Never key material |

The exit code is 0 on success and 1 on an error, or when `check` finds a `FAIL`. Errors go to stderr as `qkdpki <command>: <reason>`.

### The directory

![The PKI: one CA signs KME certificates, SAE certificates and certificates from CSRs; each encryptor imports one set of files (import profiles P12, PEM-ENC, PEM, CSR, PSK)](img/pki-files.svg)

The layout:

| File | Content |
| --- | --- |
| `ca.crt`, `ca.key` | the CA: RSA 4096 unless `init --key` chose another type, `CA:TRUE`, `keyCertSign`, `cRLSign`, subject key identifier |
| `ca.crl` | the revocation list, signed by the CA and valid for one year |
| `server-<KME ID>.crt` | KME certificate: the leaf, then the CA |
| `client-<SAE ID>.crt` | SAE certificate (ETSI GS QKD 014: the CN is the SAE ID) |
| `<name>.crt` | a certificate signed from a CSR; its key stays on the device |
| `<name>.key` | the private key, PKCS#8, unencrypted (mode 600) |
| `<name>.enc.key` | the same key, PKCS#8 encrypted (PBES2: PBKDF2-HMAC-SHA256, AES-256-CBC) with the password |
| `<name>.p12` | for clients: certificate, key and root CA, password-protected |
| `psk.txt` | TLS-PSK keys, one `identity:hexkey` line each |
| `archive/<name>-<serial>/` | every certificate and key that was replaced, renamed or revoked |
| `archive/ca-<serial>/` | the old CA after `rotate-ca` |

The certificates work like this:

- **Subject:** `O=doronicum, OU=KMS, CN=<id>`.
- **Validity:** they start one hour in the past, so devices whose clock is slightly behind accept them.
- **Contents:** they carry no CRL or OCSP address. Devices never fetch a revocation list.

KME certificates contain:

- **CN:** the KME ID.
- **SAN:** the KME ID, `localhost`, `127.0.0.1`, plus every `--ip` and `--dns` you give.
- **Extended key usage:** serverAuth and clientAuth. The same certificate serves the SAE port and authenticates the KME's own ETSI GS QKD 020 calls to other KMEs.

### Two rules that save devices

1. **Valid KME certificates are kept.** `qkdpki server` keeps a valid certificate with the same names and more than 30 days left, because some encryptors pin the KME certificate. `--force` re-issues it anyway.
2. **Nothing is deleted.** Before a certificate is replaced, `qkdpki` copies its files to `archive/` and lists it in `ca.crl` as `superseded`. A revoked certificate is moved to `archive/` and listed with the reason you give.

---

## 2. What encryptors require

Encryptors differ in what they import and in how they check the KME. Find out which import profile and which name rules your encryptor follows, then use the matching scenario.

### Import profiles: what goes onto the encryptor

| Profile | Files | Typical reason |
| --- | --- | --- |
| **P12** | `client-<sae>.p12` and `ca.crt`, imported as a trusted CA on its own | the encryptor imports certificate and key only as PKCS#12. Some ignore the CA inside the bundle, so import `ca.crt` separately as well |
| **PEM-ENC** | `client-<sae>.crt`, `client-<sae>.enc.key` with the password, `ca.crt` | the encryptor accepts only encrypted keys, or only FIPS-approved algorithms (a 3DES `.p12` is not) |
| **PEM** | `client-<sae>.crt`, `client-<sae>.key` (unencrypted PKCS#8), `ca.crt` (exactly one certificate per file) | the encryptor has no PKCS#12 import and refuses encrypted keys |
| **CSR** | the encryptor makes the key and a CSR; you return `<name>.crt` and `ca.crt` | the key must never leave the device |
| **PSK** | a PSK identity and a hex key from `psk.txt` | the encryptor speaks SKIP over TLS-PSK only, with no certificates |

### Name rules: how the encryptor checks the KME certificate

| Rule | The encryptor… | What the KME certificate needs |
| --- | --- | --- |
| **N1** | matches its configured KME ID against the CN | CN = KME ID (the default) |
| **N2** | matches the address it dials against the SAN | that IP (`--ip`) or DNS name (`--dns`) in the SAN |
| **N3** | matches the address it dials against the CN | CN = that address: `qkdpki update <kme> --cn <address>` |
| **N4** | stores (pins) the KME certificate itself | after every re-issue of `server-<kme>.crt`, import it again |
| **N5** | sends SNI, because it dials by DNS name | the DNS name in the SAN |

The default KME certificate meets N1 and N2 (for every address given with `--ip`). N1 and N3 together work only if the encryptor's configured KME ID is the address it dials.

### Other requirements every certificate already meets

- **Key types:** RSA from 2048 to 4096 bits, or ECDSA P-256, P-384 or P-521. Some encryptors document only 2048 and 4096-bit RSA, and Ed25519 is not imported everywhere.
- **Signatures:** SHA-256 or stronger. SHA-1 and MD5 are refused, especially in FIPS mode.
- **CA:** `CA:TRUE`, `keyCertSign` and a subject key identifier. Without them some encryptors refuse the CA.
- **Validity:** a leaf never outlives its CA.
- **Revocation:** there is no CRL or OCSP address in any certificate. An encryptor set to check revocation strictly needs that check relaxed for this CA.

---

## 3. Scenarios

![A certificate's life: issue, in use, change with the same key (update, rename, renew), revoke; replaced and revoked certificates go to archive/ and ca.crl; rotate-ca re-signs everything](img/pki-lifecycle.svg)

All examples use the default directory `pki/certs`. Add `--dir <dir>` or set `PKI_DIR` for another one.

### 3.1 A new lab, from nothing

One command makes a whole lab PKI:

```bash
qkdpki setup
```

This creates:

- the CA;
- KME certificates for `CONSA` (single process) and `kme-a` … `kme-d`;
- SAE certificates for `CONSA`, `CONSB` and `sae-a` … `sae-d`;
- the shared client `client.crt` (CN `SAE`, for SKIP and health checks).

Running it again keeps every valid certificate.

For encryptors on the network, give the KMEs the address they dial, and add the encryptors' SAEs:

```bash
qkdpki setup kme-a=192.0.2.10 kme-b=192.0.2.10 client:sae-a client:sae-b
qkdpki check
```

```
server-kme-a issued: CN=kme-a, DNS kme-a,localhost, IP 127.0.0.1,192.0.2.10, RSA 2048, until 2036-11-02
...
PKI in pki/certs (.p12 and .enc.key password: changeme); qkdpki list, qkdpki check
OK   ca: CN=doronicum KMS CA, RSA 4096, until 2036-11-03
OK   client-sae-a: CN=sae-a, RSA 2048, until 2036-11-02
OK   server-kme-a: CN=kme-a, DNS kme-a,localhost, IP 127.0.0.1,192.0.2.10, RSA 2048, until 2036-11-02
```

| `setup` argument | Same as |
| --- | --- |
| `<kme-id>` | `qkdpki server <kme-id>`, but keeps a valid certificate whatever its addresses |
| `<kme-id>=<ip>[,<ip>...]` | `qkdpki server <kme-id> --ip <ip>,...` |
| `client:<id>` | `qkdpki client <id>` |
| `csr:<file>` | `qkdpki sign <file>` |
| `psk:<identity>` | `qkdpki psk <identity>` |

Without `setup`, step by step:

```bash
qkdpki init                                    # the CA
qkdpki server kme-a --ip 192.0.2.10         # one certificate per KME
qkdpki client sae-a                            # one certificate per SAE
```

The first `server` or `client` also creates the CA in an empty directory.

### 3.2 Taking over an existing PKI

```bash
qkdpki list      # kind, status, expiry and names of every certificate
qkdpki check     # what encryptors would object to
```

Fix each `WARN` or `FAIL` with the command it names (table in §4.3). A typical finding on a fresh `qkdpki setup` (KMEs not yet given an address):

```
WARN server-kme-a: no IP SAN besides loopback: clients that dial the KME by address verify it (qkdpki update server-kme-a --ip <address>)
```

### 3.3 Adding a KME

```bash
qkdpki server kme-e --ip 10.0.0.15                         # one address
qkdpki server kme-e --ip 10.0.0.15,10.1.0.15               # several (a list, or --ip repeated)
qkdpki server kme-e --ip 10.0.0.15 --dns kme-e.lab.example # address and DNS name
```

- **Two KMEs on one host:** give both the host's address (`server kme-a --ip H`, `server kme-b --ip H`). Each KME presents its own certificate on its own port.
- **ETSI GS QKD 020 interworking:** the KME's certificate also authenticates its calls to the interworking KME (it carries clientAuth), so nothing else is needed. The other KME must trust the same `ca.crt`.
- **Running it twice with the same names** keeps the certificate (rule 1). With different names you get a new certificate with a new key. Use `update` (§3.8) to keep the key.

Install `server-kme-e.crt` and `server-kme-e.key` on the KME: `TLS_CERT`/`TLS_KEY` for built-in TLS, the `pki/certs` mount for containers.

### 3.4 Adding an encryptor (SAE)

```bash
qkdpki client sae-e          # ETSI GS QKD 014: the CN is the SAE ID the encryptor sends
qkdpki client switch-07      # SKIP: any name works; one certificate per device keeps the log readable
```

This writes `client-sae-e.crt`, `.key`, `.enc.key` and `.p12`. Choose the files by import profile (§2), or bundle them with `export` (§3.7).

ETSI GS QKD 014: the KME answers 401 when the CN is not one of its SAEs, so the CN must be exactly the SAE ID configured on the encryptor and in the KME topology.

### 3.5 The encryptor makes its own key (CSR)

Generate a key of at least 2048 bits (RSA) or 256 bits (EC) on the encryptor and export the CSR. Some encryptors generate 512-bit keys by default. Then sign it:

```bash
qkdpki sign router1.csr --cn sae-c            # client certificate, CN = SAE ID sae-c, file pki/certs/router1.crt
qkdpki sign router1.csr --cn sae-c --name client-sae-c   # the same, file client-sae-c.crt (listed with the SAEs)
qkdpki sign switch7.csr                       # SKIP: any CN, so the CSR's subject stays as it is
qkdpki sign kme.csr --server --ip 10.0.0.20   # a KME certificate for a key made elsewhere
```

```
router1 issued from router1.csr: CN=sae-c, ECDSA P-256, until 2036-11-02
  on the device: trust ca.crt, then import pki/certs/router1.crt
```

- **What is kept:** the CSR's subject, unless `--cn` overrides the CN, and its DNS and IP names, plus any `--ip` or `--dns` you add.
- **Weak keys are refused:** `refusing router1.csr: 1024-bit RSA key, minimum 2048: generate a stronger key on the device`.
- **No key here:** the key stays on the device, so `export` and `update --new-key` don't work for this certificate. `renew`, `update` (names) and `revoke` do.

### 3.6 An encryptor without certificates (TLS-PSK)

```bash
qkdpki psk router2
```

```
psk router2 new
  on the device: identity router2, key (hex) 8c79efb6…
```

This appends the line to `psk.txt`. Running it again prints the existing key. doronicum reads the file from `PSK_FILE`; restart the KME after adding an identity.

A shared secret that is not a TLS-PSK identity, such as Arnika's `ARNIKA_PSK` or a WireGuard preshared key, comes from `qkdpki rand`: 32 random bytes in base64, as `openssl rand -base64 32` prints them. `qkdpki rand 64` makes 64 bytes. Nothing is written to disk.

```bash
qkdpki rand
```

```
abo0P+Oq3pr+0oUc16L5YZEaxmYrMrAHje8eZfQaQZg=
```

### 3.7 Handing the files to an encryptor

```bash
qkdpki export sae-a --out /tmp/sae-a                                  # everything, default password and format
qkdpki export sae-a --out /tmp/sae-a --pass 'Lab-2026-sae-a'          # a password of its own
qkdpki export sae-a --out /tmp/sae-a --p12 modern                     # AES-256 bundle instead of 3DES
qkdpki export sae-a                                                   # rewrite .enc.key and .p12 in place
```

```
client-sae-a: ca.crt, client-sae-a.crt, client-sae-a.key, client-sae-a.enc.key, client-sae-a.p12 (legacy) in /tmp/sae-a, password "changeme"
```

Then pick the files by import profile:

| Profile | Copy to the encryptor |
| --- | --- |
| P12 | `client-sae-a.p12` (password) and `ca.crt` |
| PEM-ENC | `client-sae-a.crt`, `client-sae-a.enc.key` (password) and `ca.crt` |
| PEM | `client-sae-a.crt`, `client-sae-a.key` and `ca.crt` |

For pasting into a device CLI, every file except `.p12` is PEM text. Use `legacy` unless the encryptor rejects 3DES: older importers refuse AES bundles, and others refuse RC2, which `qkdpki` never writes. Delete exported keys once the device has them.

### 3.8 A KME moves to a new address (re-IP)

```bash
qkdpki update kme-a --ip 10.1.0.11 --rm-ip 10.0.0.11     # replace an address
qkdpki update kme-a --ip 172.16.0.11                     # add one (second interface, NAT address)
```

```
server-kme-a issued: CN=kme-a, DNS kme-a,localhost, IP 127.0.0.1,10.1.0.11, RSA 2048, until 2036-11-02
  clients that pin the KME certificate must import the new server-kme-a.crt
```

- **Key:** kept, so only the certificate changes.
- **Rollout:** install the new `server-kme-a.crt` on the KME and restart it.
- **Pinning:** encryptors that pin the certificate (N4) need it re-imported.
- **Name rule N3:** if the CN was the old address, change it as well (§3.10).

Every address an encryptor dials must be in the SAN, NAT addresses included. Check with §3.18 from the encryptor's side of the network.

### 3.9 DNS names and SNI

```bash
qkdpki update kme-a --dns kme-a.lab.example              # add
qkdpki update kme-a --rm-dns kme-a.old.example           # remove
```

An encryptor configured with a DNS name sends it as SNI and checks it against the SAN (N5). doronicum serves one certificate per port whatever the SNI, so every name of a KME belongs in its one certificate.

### 3.10 The encryptor matches the CN against the address (N3)

```bash
qkdpki update kme-a --cn 10.1.0.11
```

The CN becomes the address, and the address is added to the IP SAN. The KME ID stays in the DNS SAN. An encryptor that matches its KME ID against the CN (N1) then needs `10.1.0.11` as its KME ID.

### 3.11 Renaming a KME or SAE

```bash
qkdpki rename kme-a kme-x        # server-kme-a.* → server-kme-x.*, CN and DNS SAN kme-x
qkdpki rename sae-a sae-x        # client-sae-a.* → client-sae-x.*, CN sae-x (the new SAE ID)
qkdpki rename router1 router9    # a CSR-signed certificate: CN and file name
```

- **Key:** kept.
- **Old files:** moved to `archive/`, and the old certificate is listed as superseded.
- **Other configuration that names the KME or SAE:** for an SAE, change its ID in the KME topology (`network-*.json`, `SAE_IDS`) and on the encryptor. For a KME, change it in the topology and on every encryptor configured with it (N1).

### 3.12 Renewal

```bash
qkdpki renew server-kme-a                  # one certificate: same names, same key, new validity
qkdpki renew kme-a sae-a sae-b             # several
qkdpki renew --expiring                    # everything that expires within 30 days
qkdpki renew sae-a --new-key               # new key as well (key rotation)
```

`list` shows `expiring` 30 days ahead, and `check` warns. For unattended renewal, run `qkdpki renew --expiring` regularly (cron) and roll out what it prints. Renewed KME certificates must be re-imported where they are pinned (N4).

### 3.13 Testing how an encryptor handles expiry

```bash
qkdpki client sae-t --days 1 --force       # valid until tomorrow
qkdpki server kme-t --days 2 --force
```

`qkdpki` never issues a certificate that is already expired. Use a short validity and wait, or set the encryptor's clock ahead.

### 3.14 Key compromise, lost or replaced device

```bash
qkdpki revoke sae-a --reason keyCompromise     # out of service: listed in ca.crl, files to archive/
qkdpki client sae-a                            # the replacement: new key, same SAE ID
```

```
client-sae-a revoked (keyCompromise), serial 36fcc4cc…; files in pki/certs/archive
```

Encryptors don't fetch `ca.crl`. Revocation takes effect when you:

- remove the certificate from the old device, if you still have it;
- import `ca.crl` on the KMEs and peers that can import one;
- otherwise, for a compromised key, rotate the CA (§3.17).

To replace the key and keep the certificate's names, use `qkdpki renew sae-a --new-key` instead.

### 3.15 Taking a node out of service

```bash
qkdpki revoke kme-e --reason cessationOfOperation    # the default reason
qkdpki revoke sae-e
```

The reasons are `unspecified`, `keyCompromise`, `caCompromise`, `affiliationChanged`, `superseded` and `cessationOfOperation`.

A certificate that is no longer in the directory but was issued by this CA can be revoked from its file:

```bash
qkdpki revoke /tmp/from-device/old-client.crt --reason keyCompromise
```

### 3.16 The revocation list

```bash
qkdpki show ca.crl     # entries: serial, date, reason
qkdpki crl             # sign it again (it is valid for a year); run it before importing it anywhere
```

### 3.17 A new CA

```bash
qkdpki rotate-ca
```

```
old CA moved to pki/certs/archive/ca-1953e7e9…
CA created: CN=doronicum KMS CA,OU=KMS,O=doronicum, until 2036-11-03
client-sae-a issued: CN=sae-a, RSA 2048, until 2036-11-02
server-kme-a issued: …
  clients that pin the KME certificate must import the new server-kme-a.crt
every device must now trust the new ca.crt and import its new certificate
```

Every certificate is re-signed by the new CA with the same key and names, CSR-signed ones included. Every KME and every encryptor then needs:

- the new `ca.crt`;
- its new certificate (a new `.p12` for P12 encryptors);
- the KME certificate re-imported wherever it is pinned (N4).

There is no overlap period: certificates from the old CA stop working against KMEs that only trust the new one. Use `rotate-ca` when the CA is about to expire or is compromised. Keys are kept, so after a compromised CA key also run `renew --new-key` for every certificate whose key may be affected.

### 3.18 Before connecting an encryptor: check the running KME

```bash
qkdpki check 192.0.2.10:8444 --kme-id kme-a --client sae-a
```

```
OK   192.0.2.10:8444: TLS 1.3 TLS_AES_128_GCM_SHA256 X25519MLKEM768, CN=kme-a, DNS kme-a,localhost, IP 127.0.0.1,192.0.2.10, RSA 2048, until 2036-11-02
```

This connects the way an encryptor does, from wherever you run it, and verifies:

- that the chain is valid up to `ca.crt`;
- that the certificate names the address you dialed (N2);
- with `--kme-id`, that the CN is that KME ID (N1);
- that the certificate isn't revoked;
- that the KME sends the CA after the leaf.

With `--client`, it logs in with that SAE's certificate over mutual TLS.

Use the address and port the encryptor will use. A KME behind NAT must name the NAT address. Failures:

```
FAIL 192.0.2.10:8444: the certificate does not name 192.0.2.10: clients that check the address refuse it (qkdpki update --ip/--dns)
FAIL 192.0.2.10:8444: CN kme-a is not the KME ID kme-b: clients that match the KME ID against the CN refuse it
```

To see everything the KME presents:

```bash
qkdpki show 192.0.2.10:8444
```

On the encryptor's host itself, with only its own files, and with `--get`, `--sni`, `--tls`: §3.25.

### 3.19 Looking into any file

```bash
qkdpki show server-kme-a                   # by name: certificate and chain
qkdpki show /tmp/device-export.pem         # any PEM or DER certificate, chain, CSR or CRL
qkdpki show router1.csr                    # subject, key, signature, names, key-size problems
qkdpki show client-sae-a.p12               # bundle contents (--pass for another password)
qkdpki show client-sae-a.key               # key type and the certificate it belongs to
```

For each certificate, `show` prints:

- subject, issuer and serial;
- validity, with the days left;
- key and signature algorithm;
- SAN, constraints, key usage and extended key usage;
- SKI and AKI;
- the SHA-256, SHA-1 and MD5 fingerprints;
- whether this CA issued it and whether it's revoked.

The fingerprints let you compare against what an encryptor displays, for example a pinned KME certificate.

### 3.20 Routine check and automation

```bash
qkdpki list
qkdpki check || echo "the PKI needs attention"     # exit code 1 on any FAIL
qkdpki check sae-a server-kme-b /tmp/other.crt     # only these
```

`WARN` means most encryptors work but some don't. `FAIL` means encryptors refuse the certificate.

### 3.21 Undoing a change

Every replaced version is in `archive/<name>-<serial>/`. To go back, copy its files over the current ones. `check` then reports `revoked (superseded)`, because the replaced certificate is in `ca.crl`. Encryptors don't check that, but the cleaner way back is a forward change: `update` with the old names issues a new certificate with the same key.

<!-- docker:begin -->
### 3.22 With Docker: `make pki` and `make up`

`make up` runs `make pki` whenever `pki/certs/client-sae-d.crt` is missing, and `make pki` runs `qkdpki setup`. Everything valid is kept, so the only effect after `qkdpki revoke sae-d` or `qkdpki rename sae-d …` is a new `client-sae-d`. `make up FRONT=tls PSK=1` also runs `qkdpki psk skip-client` once.

Without Go installed, `make` runs `qkdpki` in the Go build image (Docker).
<!-- docker:end -->

### 3.23 Several PKIs

```bash
export PKI_DIR=/srv/lab2/pki     # or --dir on every call
qkdpki init
```

Each directory is a separate PKI with its own CA.

### 3.24 Clocks

Certificates are valid from one hour before they were issued. An encryptor whose clock is further behind, or with no clock set at all (no NTP, no real-time clock), refuses them as "not yet valid". Fix the clock, not the certificate.

---

### 3.25 On the encryptor's host: testing TLS to doronicum

![qkdpki check from the encryptor's host: with only ca.crt and its certificate it connects like the encryptor and checks connect, chain, names, CN, client certificate and one request](img/qkdpki-check.svg)

`qkdpki check <host:port>` connects the way an encryptor does. It needs no PKI directory and no `ca.key`, only the CA certificate and the encryptor's own files. Copy the `qkdpki` binary next to them on the encryptor's management host, or any host in the encryptor's network position, and run:

```bash
qkdpki check 10.0.0.11:8444 --ca ca.crt --client client-sae-a.crt --kme-id kme-a \
  --get /api/v1/keys/sae-b/status
```

```
OK   10.0.0.11:8444: TLS 1.3 TLS_AES_128_GCM_SHA256 X25519MLKEM768, CN=kme-a, DNS kme-a,localhost, IP 127.0.0.1,10.0.0.11, RSA 2048, until 2036-11-02
OK   10.0.0.11:8444: GET /api/v1/keys/sae-b/status: 200 OK {"source_KME_ID":"kme-a","target_KME_ID":"kme-b","master_SAE_ID":"sae-a",…}
```

| Option | Use |
| --- | --- |
| `--ca <file>` | the CA to trust (default: `ca.crt` of the PKI) |
| `--client <c>` | log in with mutual TLS: a name of the PKI, a `.crt`/`.pem` file (key: `--client-key`, default `<name>.key` next to it), or a `.p12` with `--pass` |
| `--kme-id <id>` | the CN the KME certificate must have (name rule N1) |
| `--sni <name>` | send this server name and check it against the certificate (N5); without it, the address is checked (N2) |
| `--tls 1.2` / `--tls 1.3` | only this TLS version, as an encryptor limited to it |
| `--get <path>` | after the handshake, one GET with the same settings; prints status and body |
| `--debug` | the handshake in detail: versions offered, cipher suite, the full peer chain, whether the KME asked for a client certificate, the HTTP headers |
| `--psk-identity <id>` | TLS-PSK instead of certificates, as an encryptor that speaks only TLS-PSK (SKIP; doronicum's `PSK_LISTEN`). No CA needed. Offers the TLS 1.2 PSK, DHE_PSK and ECDHE_PSK suites and TLS 1.3 with an external PSK (SHA-384); `--tls` and `--get` apply |
| `--psk <hexkey>` | the identity's key (default: its line in `psk.txt` of `--dir`, written by `qkdpki psk <id>`) |

Which request to send with `--get`:

| Protocol | `--get` | A good answer |
| --- | --- | --- |
| ETSI GS QKD 014 | `/api/v1/keys/<peer SAE>/status` | `200` with `master_SAE_ID` = the CN of your client certificate |
| SKIP | `/capabilities` | `200` with `localSystemID` and `remoteSystemID` |

`enc_keys`, `dec_keys` and `/key` work too, but each one takes a key from the KME and prints it.

More examples:

```bash
qkdpki check 10.0.0.11:8444 --ca ca.crt --client client-sae-a.p12 --pass changeme --tls 1.2   # a TLS 1.2-only encryptor with a .p12
qkdpki check kme-a.lab.example:8444 --ca ca.crt --client client-sae-a.crt --sni kme-a.lab.example   # dials by name
qkdpki check 10.0.0.12:8445 --ca ca.crt --client sw7.crt --client-key sw7.key --get /capabilities   # SKIP
qkdpki check 10.0.0.11:8448 --tls 1.2 --psk-identity router2 --psk <hexkey> --get /capabilities   # SKIP over TLS-PSK
qkdpki show 10.0.0.11:8444 --tls 1.2                                                          # what a TLS 1.2 client is shown
qkdpki check 10.0.0.11:8444 --ca ca.crt --client client-sae-a.p12 --debug                       # every step on stderr
```

What failures mean:

| Output | Cause | Fix |
| --- | --- | --- |
| `connect: connection refused`, `i/o timeout` | KME down, wrong port, a firewall between | the port the KME listens on (`[CONF]` lines of its log); firewall rules for the encryptor's address |
| `chain: x509: certificate signed by unknown authority` | the KME presents a certificate from another CA, or `--ca` is the wrong file | install the KME certificate of this PKI, or use the right `ca.crt` |
| `the certificate does not name <address>` | the encryptor's address or name is not in the SAN | `qkdpki update kme-a --ip <address>` (or `--dns`) |
| `CN … is not the KME ID …` | N1 encryptors would refuse it | `qkdpki rename`, or set the encryptor's KME ID to the CN |
| `WARN … the server asks for a client certificate and none was given` | no `--client` | give the encryptor's certificate |
| `GET …: remote error: tls: certificate required` / `bad certificate` | the KME refused the client certificate (none, or not from its CA) | the encryptor's certificate must come from this CA: `qkdpki client <sae>` |
| `GET …: 401 Unauthorized (ETSI 014: the client certificate CN is not an SAE of this KME)` | wrong certificate for this KME | the certificate whose CN is the SAE ID configured at this KME |
| `GET …: 400 …` | the message names the cause, for example an unknown SAE in the path | the path: the peer SAE ID |
| `tls: protocol version not supported` with `--tls 1.2` | the port allows only TLS 1.3 (the ETSI 020 port does) | the SAE port for encryptors |

TLS-PSK ports (SKIP over TLS-PSK), `qkdpki check <host>:8448 --psk-identity <id>`:

| Message | Meaning | Fix |
| --- | --- | --- |
| `OK … TLS-PSK TLS 1.2 TLS_DHE_PSK_WITH_AES_256_GCM_SHA384 FFDHE2048, identity <id>` | the KME knows the identity and the key | — |
| `remote error: tls: error decrypting message` (TLS 1.3; `invalid PSK binder` in the KME log), `remote error: tls: bad record MAC` (TLS 1.2) | the key differs from the KME's | the key of the identity in the KME's `psk.txt`; restart the KME after changing it |
| `remote error: tls: unrecognized name` (TLS 1.3), `remote error: tls: unknown PSK identity` (TLS 1.2) | the KME has no such identity | `qkdpki psk <id>`, then restart the KME |
| `first record does not look like a TLS handshake` | a plain HTTP port | the KME's `PSK_LISTEN` port |
| `… without the PSK: the server authenticated with a certificate` | a certificate port | the KME's `PSK_LISTEN` port |

### 3.26 A post-quantum PKI (ML-DSA)

ML-DSA (FIPS 204) is the post-quantum signature for certificates. `--key mldsa44`, `mldsa65` or `mldsa87` makes ML-DSA keys; every file works as with RSA: `.crt`, `.key`, `.enc.key`, `.p12` (both formats), and `sign` takes ML-DSA CSRs (OpenSSL 3.5 or later: `openssl req -new -newkey mldsa65 …`). Keep it in its own directory ([§3.23](#323-several-pkis)): a device that trusts an ML-DSA CA must verify ML-DSA signatures.

```bash
qkdpki init --dir pki/pq --key mldsa87      # CA: ML-DSA-87
qkdpki setup --dir pki/pq --key mldsa65     # KMEs and SAEs: ML-DSA-65, signed by the CA
```

One terminal: a KME on the post-quantum PKI. A second terminal: check it.

```bash
NODE=a TLS_LISTEN=127.0.0.1:8444 TLS_CERT=pki/pq/server-kme-a.crt TLS_KEY=pki/pq/server-kme-a.key TLS_CA=pki/pq/ca.crt doronicum
```

```bash
qkdpki check 127.0.0.1:8444 --dir pki/pq --kme-id kme-a --client sae-a
```

```
OK   127.0.0.1:8444: TLS 1.3 TLS_AES_128_GCM_SHA256 X25519MLKEM768, CN=kme-a, DNS kme-a,localhost, IP 127.0.0.1, ML-DSA-65, until …
```

With OpenSSL 3.5 or later, `Peer signature type: mldsa65` shows the ML-DSA handshake signature:

```bash
openssl s_client -connect 127.0.0.1:8444 -CAfile pki/pq/ca.crt -cert pki/pq/client-sae-a.crt \
  -key pki/pq/client-sae-a.key -verify_hostname kme-a </dev/null 2>/dev/null | grep -E 'Peer signature type|Verify return'
```

Limits: ML-DSA exists only in TLS 1.3, so TLS 1.2 clients fail (`qkdpki check … --tls 1.2`: `remote error: tls: internal error`), and `check` warns about every ML-DSA certificate because few devices import one yet. `doronicum-fips` cannot load ML-DSA keys. Post-quantum key exchange (ML-KEM) needs no certificate change; doronicum offers it with any key type ([DORONICUM.md §13](DORONICUM.md#13-post-quantum-cryptography)).

## 4. Reference

### 4.1 Commands

| Command | Arguments and options | Does |
| --- | --- | --- |
| `setup` | `[<kme-id>[=<ip>,...] client:<id> csr:<file> psk:<id> ...]` | a lab PKI in one go (§3.1) |
| `init` | `--key` | creates the CA, or keeps an existing one |
| `server` | `<kme-id>` `--ip` `--dns` `--force` `--key` `--days` | issues or keeps a KME certificate |
| `client` | `<sae-id>` `--ip` `--dns` `--force` `--key` `--days` | issues or keeps an SAE certificate |
| `sign` | `<file.csr>` `--cn` `--name` `--server` `--ip` `--dns` | signs a CSR |
| `psk` | `<identity>` | adds or prints a TLS-PSK key |
| `rand` | `[bytes]` (default 32) | prints a random secret in base64, writes nothing |
| `update` | `<name>` `--ip` `--rm-ip` `--dns` `--rm-dns` `--cn` `--new-key` | re-issues with changed names, keeping the key |
| `rename` | `<name> <new-id>` | new CN, DNS SAN and file names |
| `renew` | `<name>...` or `--expiring`, `--new-key` | new validity |
| `revoke` | `<name or file>` `--reason` | adds the certificate to `ca.crl`, archives its files |
| `crl` | | signs `ca.crl` again |
| `rotate-ca` | `--key` | new CA, every certificate re-signed |
| `export` | `<name>` `--out` `--pass` `--p12` | writes `.enc.key` and `.p12`; with `--out`, every file a device imports |
| `list` | | every certificate with kind, status, expiry and names |
| `show` | `<file, name or host:port>`, for `host:port` also `--client` `--sni` `--tls` | everything in it |
| `check` | `[name, file or host:port ...]` `--ca` `--client` `--client-key` `--kme-id` `--sni` `--tls` `--get` `--psk-identity` `--psk` | finds problems; for `host:port`, connects as an encryptor (§3.18, §3.25); exit code 1 on `FAIL` |

A `<name>` is a KME ID, an SAE ID or a file name: `kme-a`, `server-kme-a` and `server-kme-a.crt` all work. If both `server-x` and `client-x` exist, give the full name.

### 4.2 Statuses in `list`

| Status | Meaning |
| --- | --- |
| `ok` | valid, issued by this CA, not revoked |
| `expiring` | expires within 30 days |
| `expired`, `not` (not yet valid) | outside its validity |
| `revoked` | listed in `ca.crl` |
| `foreign` | not issued by this CA |

### 4.3 `check` messages

| Message | Level | Fix |
| --- | --- | --- |
| `basicConstraints CA:TRUE missing`, `keyUsage keyCertSign missing`, `subjectKeyIdentifier missing` (CA) | FAIL | `rotate-ca` |
| `expired`, `not yet valid` | FAIL | `renew`; for "not yet valid", the clock of this machine |
| `expires <date>` | WARN | `renew` |
| `<n>-bit RSA key, minimum 2048`, `EC key, minimum 256` | FAIL | `renew --new-key`, or a new CSR |
| `Ed25519 key`, `RSA <n>: … at most 4096`, `… only 2048 and 4096-bit RSA` | WARN | `renew --new-key --key rsa2048` |
| `ML-DSA-<n> key: post-quantum, TLS 1.3 only; few devices import it yet` | WARN | none for a PQC test; for other devices `renew --new-key --key rsa2048` |
| `signature SHA1-RSA` (or MD5) | FAIL | `renew` |
| `not issued by this CA` | FAIL | issue it here (`client`, `server`, `sign`) |
| `revoked (<reason>)` | FAIL | issue a new one |
| `outlives the CA` | WARN | `renew` |
| `no CN` (server or client) | FAIL | `update --cn` |
| `CN … is not in the SAN` | WARN | `update --dns <CN>`, or `--ip` if the CN is an address |
| `no IP SAN besides loopback` | WARN | `update <kme> --ip <address>` |
| `no clientAuth` (server) | WARN | `renew` (re-issued with clientAuth) |
| `no CA after the leaf` | WARN | `renew`, or install the full `server-<kme>.crt` on the KME |
| `neither serverAuth nor clientAuth` | FAIL | re-issue with `client` or `server` |
| `<name>.key does not belong to the certificate` | FAIL | `renew --new-key`, or restore the key from `archive/` |
| `chain: …` (remote) | FAIL | the KME serves a certificate from another CA: install the one from this PKI |
| `the certificate does not name <host>` (remote) | FAIL | `update <kme> --ip <host>` or `--dns <host>` |
| `CN … is not the KME ID …` (remote) | FAIL | `rename`, or `update --cn` |

### 4.4 Formats

| File | Format |
| --- | --- |
| `.crt` | PEM, LF line endings; KME certificates hold the leaf, then the CA |
| `.key` | PEM `PRIVATE KEY` (PKCS#8), unencrypted |
| `.enc.key` | PEM `ENCRYPTED PRIVATE KEY` (PKCS#8, PBES2: PBKDF2-HMAC-SHA256 with 100 000 iterations, AES-256-CBC). Reads as `openssl pkey -in x.enc.key` |
| `.p12`, `legacy` | PBE-SHA1-3DES for key and certificates, HMAC-SHA1 MAC, 2048 iterations. This is what `openssl pkcs12 -export -keypbe PBE-SHA1-3DES -certpbe PBE-SHA1-3DES -macalg sha1` writes |
| `.p12`, `modern` | PBES2 AES-256-CBC with PBKDF2-HMAC-SHA256, HMAC-SHA256 MAC |
| `ca.crl` | PEM `X509 CRL`, v2, CRL number, signed by the CA |

---

## 5. openssl equivalents

For reference: what each `qkdpki` command does, as openssl commands (OpenSSL 3.0 or later; tested with 4.1). They produce equivalent certificates, keys and bundles, and `qkdpki` reads them.

There are three differences:

- **Serial numbers:** `qkdpki` uses random 128-bit serials; here they come from `-set_serial`.
- **Start time:** `qkdpki` starts certificates an hour in the past. openssl can only do that from 3.4 on (`-not_before`).
- **Revocation records:** `qkdpki` keeps them in `ca.crl` itself, while openssl keeps them in its own database (`index.txt`). Run the openssl revocation commands in a separate directory: `openssl ca -gencrl` on a `qkdpki` directory replaces `ca.crl` with only what `index.txt` knows.

### 5.1 Shared definitions

```bash
cd pki/certs
SUBJ=/O=doronicum/OU=KMS
serial() { echo 0x$(openssl rand -hex 16); }

cat > client.ext <<'END'
basicConstraints       = critical,CA:FALSE
keyUsage               = critical,digitalSignature,keyEncipherment
extendedKeyUsage       = clientAuth
subjectKeyIdentifier   = hash
authorityKeyIdentifier = keyid
END

# a KME: as client.ext, plus serverAuth and its names (here kme-a at 192.0.2.10)
cat > server-kme-a.ext <<'END'
basicConstraints       = critical,CA:FALSE
keyUsage               = critical,digitalSignature,keyEncipherment
extendedKeyUsage       = serverAuth,clientAuth
subjectKeyIdentifier   = hash
authorityKeyIdentifier = keyid
subjectAltName         = DNS:kme-a,DNS:localhost,IP:127.0.0.1,IP:192.0.2.10
END
```

`keyEncipherment` applies to RSA keys only: leave it out for EC keys.

Leaves must end before the CA does. `qkdpki` computes this; with openssl, set `-days` below what this prints:

```bash
openssl x509 -in ca.crt -noout -enddate
```

### 5.2 `init`

```bash
openssl req -x509 -new -newkey rsa:4096 -nodes -keyout ca.key -out ca.crt -days 3650 -sha256 \
  -subj "$SUBJ/CN=doronicum KMS CA" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -addext "subjectKeyIdentifier=hash"
chmod 600 ca.key
```

### 5.3 `server`

```bash
openssl req -new -newkey rsa:2048 -nodes -keyout server-kme-a.key -out server-kme-a.csr -subj "$SUBJ/CN=kme-a"
openssl x509 -req -in server-kme-a.csr -CA ca.crt -CAkey ca.key -set_serial $(serial) -days 3649 -sha256 \
  -extfile server-kme-a.ext -out server-kme-a.crt
cat ca.crt >> server-kme-a.crt                         # the leaf, then the CA
openssl pkcs8 -topk8 -v2 aes-256-cbc -v2prf hmacWithSHA256 -iter 100000 \
  -in server-kme-a.key -out server-kme-a.enc.key -passout pass:changeme
rm server-kme-a.csr
```

For an EC key (`--key ec256`, `ec384`, `ec521`), replace `-newkey rsa:2048` with `-newkey ec -pkeyopt ec_paramgen_curve:P-256` (or `P-384`, `P-521`); for ML-DSA (`--key mldsa65`, OpenSSL 3.5 or later) with `-newkey mldsa65` and drop `-sha256`.

### 5.4 `client`

```bash
openssl req -new -newkey rsa:2048 -nodes -keyout client-sae-a.key -out client-sae-a.csr -subj "$SUBJ/CN=sae-a"
openssl x509 -req -in client-sae-a.csr -CA ca.crt -CAkey ca.key -set_serial $(serial) -days 3649 -sha256 \
  -extfile client.ext -out client-sae-a.crt
openssl pkcs8 -topk8 -v2 aes-256-cbc -v2prf hmacWithSHA256 -iter 100000 \
  -in client-sae-a.key -out client-sae-a.enc.key -passout pass:changeme
openssl pkcs12 -export -inkey client-sae-a.key -in client-sae-a.crt -certfile ca.crt -name sae-a \
  -out client-sae-a.p12 -passout pass:changeme -keypbe PBE-SHA1-3DES -certpbe PBE-SHA1-3DES -macalg sha1
rm client-sae-a.csr
```

Never use `openssl pkcs12 -legacy`: it writes RC2, which some encryptors reject.

### 5.5 `setup`

`init` (§5.2), then `server` (§5.3) or `client` (§5.4) for each argument, `sign` (§5.6) for `csr:`, `psk` (§5.7) for `psk:`.

### 5.6 `sign`

```bash
openssl req -in router1.csr -noout -verify                                   # signature
openssl req -in router1.csr -noout -text | grep -E 'Public-Key|ASN1 OID'     # RSA >= 2048, EC >= 256
openssl x509 -req -in router1.csr -subj "$SUBJ/CN=sae-c" -copy_extensions copy \
  -CA ca.crt -CAkey ca.key -set_serial $(serial) -days 3649 -sha256 -extfile client.ext -out router1.crt
```

`-copy_extensions copy` keeps the names in the CSR. Leave out `-subj` to keep the CSR's subject (`--cn` sets it), and use the server extension file for `--server`.

### 5.7 `psk`, `rand`

```bash
echo "router2:$(openssl rand -hex 32)" >> psk.txt && chmod 600 psk.txt
openssl rand -base64 32                                  # qkdpki rand
```

### 5.8 `update`, `rename`, `renew`

With the key in the directory, make a new CSR from it and sign it with the changed extension file (new `subjectAltName`) or the changed subject (new CN):

```bash
mkdir -p archive/server-kme-a-old && cp server-kme-a.* archive/server-kme-a-old/
openssl req -new -key server-kme-a.key -subj "$SUBJ/CN=kme-a" | \
  openssl x509 -req -CA ca.crt -CAkey ca.key -set_serial $(serial) -days 3649 -sha256 \
  -extfile server-kme-a.ext -out server-kme-a.crt
cat ca.crt >> server-kme-a.crt
```

Without the key (signed from a CSR), sign the public key of the old certificate:

```bash
openssl x509 -in router1.crt -noout -pubkey > router1.pub
openssl x509 -new -subj "$SUBJ/CN=sae-c" -force_pubkey router1.pub -CA ca.crt -CAkey ca.key \
  -set_serial $(serial) -days 3649 -sha256 -extfile client.ext -out router1.crt
```

- **`rename`:** the same with the new CN, the new DNS name in the extension file, and new file names.
- **`--new-key`:** run §5.3 or §5.4 again.
- **`renew --expiring`:** to find what expires within 30 days:

  ```bash
  for c in *.crt; do openssl x509 -in "$c" -noout -checkend 2592000 >/dev/null || echo "$c"; done
  ```

### 5.9 `revoke`, `crl`

The openssl CA database, created once:

```bash
cat > ca.cnf <<'END'
[ca]
default_ca = qkd
[qkd]
database         = index.txt
crlnumber        = crlnumber
certificate      = ca.crt
private_key      = ca.key
default_md       = sha256
default_crl_days = 365
END
touch index.txt && echo 01 > crlnumber
```

```bash
openssl ca -config ca.cnf -revoke client-sae-a.crt -crl_reason keyCompromise   # revoke
openssl ca -config ca.cnf -gencrl -out ca.crl                                   # crl
mkdir -p archive/client-sae-a && mv client-sae-a.* archive/client-sae-a/
```

### 5.10 `rotate-ca`

```bash
mkdir -p archive/ca-old && mv ca.crt ca.key ca.crl archive/ca-old/
```

Then run §5.2, and re-sign every certificate as in §5.8.

### 5.11 `export`

```bash
mkdir -p out && cp ca.crt client-sae-a.crt client-sae-a.key out/
openssl pkcs8 -topk8 -v2 aes-256-cbc -v2prf hmacWithSHA256 -iter 100000 \
  -in client-sae-a.key -out out/client-sae-a.enc.key -passout pass:New-password
openssl pkcs12 -export -inkey client-sae-a.key -in client-sae-a.crt -certfile ca.crt -name sae-a \
  -out out/client-sae-a.p12 -passout pass:New-password -keypbe PBE-SHA1-3DES -certpbe PBE-SHA1-3DES -macalg sha1
```

For `--p12 modern`, use `-keypbe AES-256-CBC -certpbe AES-256-CBC -macalg sha256`.

### 5.12 `list`

```bash
for c in *.crt; do
  echo "$c: $(openssl x509 -in "$c" -noout -subject -enddate -ext subjectAltName | tr '\n' ' ')"
done
```

### 5.13 `show`

```bash
openssl x509 -in server-kme-a.crt -noout -text -fingerprint -sha256        # the first certificate of a file
openssl crl2pkcs7 -nocrl -certfile server-kme-a.crt | openssl pkcs7 -print_certs -noout   # every one of a chain
openssl req -in router1.csr -noout -text -verify                           # CSR
openssl crl -in ca.crl -noout -text                                        # CRL
openssl pkcs12 -in client-sae-a.p12 -passin pass:changeme -info -nokeys    # .p12
openssl pkey -in client-sae-a.key -noout -text_pub                         # key
openssl s_client -connect 192.0.2.10:8444 -showcerts </dev/null         # what a server presents
```

### 5.14 `check`

```bash
openssl verify -CAfile ca.crt -crl_check -CRLfile ca.crl client-sae-a.crt          # chain, revocation
openssl x509 -in server-kme-a.crt -noout -checkend 2592000                         # 30 days left?
openssl x509 -in server-kme-a.crt -noout -checkip 192.0.2.10 -checkhost kme-a   # names (N1, N2)
openssl x509 -in ca.crt -noout -ext basicConstraints,keyUsage,subjectKeyIdentifier # the CA's extensions
[ "$(openssl x509 -in client-sae-a.crt -noout -pubkey)" = "$(openssl pkey -in client-sae-a.key -pubout)" ] \
  && echo "key matches"
```

A running KME, as the encryptor sees it (`qkdpki check 192.0.2.10:8444 --kme-id kme-a --client sae-a`):

```bash
openssl s_client -connect 192.0.2.10:8444 -CAfile ca.crt -cert client-sae-a.crt -key client-sae-a.key \
  -verify_ip 192.0.2.10 -verify_return_error -showcerts </dev/null | grep -E '^ *[0-9] s:|Verify return code|Protocol'
openssl s_client -connect 192.0.2.10:8444 -CAfile ca.crt </dev/null 2>/dev/null | openssl x509 -noout -subject
```

The second command shows the CN, which must be the KME ID.

The connection options of §3.25, with curl:

```bash
# --get
curl --cacert ca.crt --cert client-sae-a.crt --key client-sae-a.key https://10.0.0.11:8444/api/v1/keys/sae-b/status
# a .p12
curl --cacert ca.crt --cert client-sae-a.p12:changeme --cert-type P12 https://10.0.0.11:8444/capabilities
# --tls 1.2
curl --cacert ca.crt --tlsv1.2 --tls-max 1.2 …
# --sni
curl --cacert ca.crt --resolve kme-a.lab.example:8444:10.0.0.11 https://kme-a.lab.example:8444/…
# --debug
curl -v …
# --psk-identity, --psk: a TLS-PSK port
openssl s_client -connect 10.0.0.11:8448 -tls1_2 -psk_identity router2 -psk <hexkey> </dev/null
```

For encryptors that pin the KME certificate and want only the leaf:

```bash
openssl x509 -in server-kme-a.crt -out kme-a-leaf.crt
```
