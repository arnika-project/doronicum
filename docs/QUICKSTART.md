# doronicum quick start

From the release archives to two KMEs that hand out the same key, in a few minutes, on one Linux or macOS host. The commands are copy and paste, and use the defaults wherever there is one; each block says what it does and why. Only `doronicum` and `qkdpki` are needed; [step 7](#7-the-same-with-curl-and-openssl) shows the same with `curl` and `openssl`. The full manual is [DORONICUM.md](DORONICUM.md).

![Quick start: one host, three terminals. Terminal 1 runs kme-a, terminal 2 kme-b; both use the certificates in pki/certs and the built-in topology and seed. In terminal 3, qkdpki asks kme-a for a key as sae-a and kme-b for the same key as sae-b](img/quickstart.svg)

What you build:

- **kme-a and kme-b**: two doronicum processes, the two ends of one simulated QKD link. They share a secret, the seed, and compute the same keys from it; nothing is sent between them.
- **sae-a and sae-b**: the two encryptors (SAEs) that use the keys. Here `qkdpki` plays both: it connects over mutual TLS with the SAE's certificate, as an encryptor would.

## 1. Install

Download `doronicum-<version>-<os>-<arch>.tar.gz` and `qkdpki-<version>-<os>-<arch>.tar.gz` from the release into the current directory. Set your platform (`linux-amd64`, `linux-arm64`, `darwin-amd64`, `darwin-arm64`, `freebsd-amd64`, `freebsd-arm64`) and the version:

```bash
P=linux-amd64
V=v0.0.6
```

Unpack both and install them to `/usr/local/bin`:

```bash
tar -xzf doronicum-$V-$P.tar.gz
tar -xzf qkdpki-$V-$P.tar.gz
sudo install doronicum-$P /usr/local/bin/doronicum
sudo install qkdpki-$P /usr/local/bin/qkdpki
```

<!-- docker:begin -->
Or, with Docker, use the public container image instead (linux/amd64 and linux/arm64; both tools inside, `:latest` or a version such as `:0.9.1`):

```bash
docker pull ghcr.io/arnika-project/doronicum:latest
alias doronicum='docker run --rm -it --network host -v "$PWD/pki:/pki" -w / -e NODE -e TLS_LISTEN ghcr.io/arnika-project/doronicum:latest doronicum'
alias qkdpki='docker run --rm -it --network host -u "$(id -u):$(id -g)" -v "$PWD/pki:/pki" -w / ghcr.io/arnika-project/doronicum:latest qkdpki'
```

The aliases keep every command below unchanged: `pki/` in the current directory holds the certificates, `--network host` lets the processes reach each other on `127.0.0.1` (Linux; on macOS and Windows publish the ports with `-p` instead).
<!-- docker:end -->

## 2. Certificates

Everything lives in one working directory. Open three terminals and run this in each:

```bash
mkdir -p ~/doronicum-lab && cd ~/doronicum-lab
```

In terminal 3, make the certificates. The KMEs and the encryptors authenticate each other with mutual TLS, so each needs one, from a common CA:

```bash
qkdpki setup
```

It writes `pki/certs/`, where doronicum and `qkdpki` look by default:

| File | What it is |
| --- | --- |
| `ca.crt`, `ca.key` | the CA: KMEs and encryptors trust what it signed |
| `server-kme-a.crt`, `.key` (and kme-b, c, d) | the KMEs' certificates: CN = KME ID, valid for `localhost` and `127.0.0.1` |
| `client-sae-a.crt`, `.key`, `.p12` (and sae-b, c, d) | the encryptors' certificates: the CN `sae-a` tells the KME which SAE is calling (ETSI GS QKD 014) |

## 3. Start kme-a (terminal 1)

```bash
NODE=a TLS_LISTEN=127.0.0.1:8444 doronicum
```

| Setting | Why |
| --- | --- |
| `NODE=a` | which KME this process is: node a of the built-in topology, kme-a, serving sae-a |
| `TLS_LISTEN=127.0.0.1:8444` | the port encryptors connect to: HTTPS with mutual TLS, ETSI GS QKD 014 and SKIP |

Everything else is a default:

| Default | Value |
| --- | --- |
| topology (`NETWORK`) | built in: node a (kme-a, sae-a) and node b (kme-b, sae-b) on one QKD link; the file is in [step 8](#8-your-own-seed-and-topology) |
| seed (`KEY_SEED`) | built in: `000102030405060708090a0b0c0d0e0f`, the same on both KMEs |
| certificate (`TLS_CERT`, `TLS_KEY`) | `pki/certs/server-kme-a.crt` and `.key`: the KME ID's |
| client CA (`TLS_CA`) | `pki/certs/ca.crt`: only encryptors with a certificate from this CA get in |
| plain HTTP port (`LISTEN`) | `127.0.0.1:8081`, from node a's `url`; the KMEs would use it to pass on keys that leave the link, a pair never does |

It logs its settings, a `[WARN]` that the public built-in seed is in use, and then one line per request. Leave it running.

## 4. Start kme-b (terminal 2)

The same for node b, on its own port:

```bash
NODE=b TLS_LISTEN=127.0.0.1:8445 doronicum
```

It takes kme-b's certificate, the same CA, topology and seed, and `127.0.0.1:8082` as its plain HTTP port.

## 5. Get a key (terminal 3)

**sae-a asks kme-a for a key for sae-b** (ETSI GS QKD 014 `enc_keys`), and keeps the answer:

```bash
qkdpki check 127.0.0.1:8444 --client sae-a --get /api/v1/keys/sae-b/enc_keys | tee answer.txt
```

```
OK   127.0.0.1:8444: TLS 1.3 TLS_AES_128_GCM_SHA256 X25519MLKEM768, CN=kme-a, DNS kme-a,localhost, IP 127.0.0.1, RSA 2048, until …
OK   127.0.0.1:8444: GET /api/v1/keys/sae-b/enc_keys: 200 OK {"keys":[{"key_ID":"3f6c…","key":"q9Xc…"}]}
```

| Option | Why |
| --- | --- |
| `127.0.0.1:8444` | kme-a's `TLS_LISTEN` |
| `--client sae-a` | log in with `pki/certs/client-sae-a.crt`: the KME sees SAE sae-a |
| `--get …` | the request: `/api/v1/keys/<the other SAE>/enc_keys` |

The first line is the TLS connection as an encryptor sees it (checked against `pki/certs/ca.crt`), the second the KME's answer: a key and its `key_ID`.

**sae-b asks kme-b for the same key**, naming the `key_ID` (`dec_keys`). The first line takes the `key_ID` out of the saved answer:

```bash
id=$(grep -o '"key_ID":"[^"]*"' answer.txt | cut -d'"' -f4)
qkdpki check 127.0.0.1:8445 --client sae-b --get "/api/v1/keys/sae-a/dec_keys?key_ID=$id"
```

The answer carries the same `key` as before: kme-b computed it from the seed, without kme-a sending it. Ask again with the same `key_ID` and kme-b answers `400` (qkdpki prints `FAIL`): each key is handed out once at each end. Terminals 1 and 2 show each request as one `[INFO]` line.

## 6. Stop

Press Ctrl-C in terminals 1 and 2. The keys were held in memory only and are gone; the certificates stay for the next start.

## 7. The same with curl and openssl

Every step has a common-tool equivalent, for hosts without `qkdpki`, or for scripts:

| Step | with doronicum / qkdpki | with openssl / curl |
| --- | --- | --- |
| a seed (step 8) | `doronicum seed > seed.txt` | `openssl rand -hex 32 > seed.txt` |
| TLS check | `qkdpki check 127.0.0.1:8444 --client sae-a` | `openssl s_client -connect 127.0.0.1:8444 -CAfile pki/certs/ca.crt -cert pki/certs/client-sae-a.crt -key pki/certs/client-sae-a.key -verify_hostname kme-a </dev/null` |
| a request | `qkdpki check … --client sae-a --get <path>` | `curl --cacert pki/certs/ca.crt --cert pki/certs/client-sae-a.crt --key pki/certs/client-sae-a.key https://127.0.0.1:8444<path>` |

Step 5 with curl, in terminal 3:

```bash
kc() { curl -s --cacert pki/certs/ca.crt --cert pki/certs/client-$1.crt --key pki/certs/client-$1.key "${@:2}" && echo; }
kc sae-a https://127.0.0.1:8444/api/v1/keys/sae-b/enc_keys | tee answer.txt
id=$(grep -o '"key_ID":"[^"]*"' answer.txt | cut -d'"' -f4)
kc sae-b "https://127.0.0.1:8445/api/v1/keys/sae-a/dec_keys?key_ID=$id"
```

`kc <SAE> <URL>` is curl as that SAE: trust `ca.crt`, log in with the SAE's certificate and key.

### Even quicker: one process, no settings, curl

Without any settings, one doronicum process is both ends of a pair: SAEs `CONSA` and `CONSB`, SKIP Key Providers `Alice` and `Bob`, plain HTTP on port 8080, no certificates. Good for a first look at the API, never for encryptors on a network.

![One doronicum process: both KMEs of a pair, SAEs CONSA and CONSB, SKIP Key Providers Alice and Bob, over plain HTTP](img/native-single.svg)

Terminal 1:

```bash
doronicum
# or, with Docker: docker run --rm -p 8080:8080 ghcr.io/arnika-project/doronicum:latest
```

Terminal 3: an ETSI GS QKD 014 key for CONSA, then the same key for CONSB; a SKIP key for Alice, then the same key for Bob:

```bash
id=$(curl -s http://127.0.0.1:8080/api/v1/keys/CONSB/enc_keys | grep -o '"key_ID":"[^"]*"' | cut -d'"' -f4)
curl -s "http://127.0.0.1:8080/api/v1/keys/CONSA/dec_keys?key_ID=$id"; echo
kid=$(curl -s "http://127.0.0.1:8080/key?remoteSystemID=Bob" | grep -o '"keyId":"[^"]*"' | cut -d'"' -f4)
curl -s "http://127.0.0.1:8080/key/$kid?remoteSystemID=Alice"; echo
```

Without certificates, the caller is the SAE of the pair not named in the path. It listens on every interface; `LISTEN=127.0.0.1:8080` keeps it to this host. Ctrl-C stops it.

## 8. Your own seed and topology

The built-in seed is public: anyone can compute its keys. For real encryptors, make a secret one once, and give it to both KMEs:

```bash
doronicum seed > seed.txt
```

```bash
KEY_SEED=$(cat seed.txt) NODE=a TLS_LISTEN=127.0.0.1:8444 doronicum      # terminal 1
KEY_SEED=$(cat seed.txt) NODE=b TLS_LISTEN=127.0.0.1:8445 doronicum      # terminal 2
```

The built-in topology is this file:

```json
{
  "nodes": [
    { "id": "a", "kme_id": "kme-a", "saes": ["sae-a"], "url": "http://127.0.0.1:8081" },
    { "id": "b", "kme_id": "kme-b", "saes": ["sae-b"], "url": "http://127.0.0.1:8082" }
  ],
  "links": [["a", "b"]]
}
```

`kme_id` is the CN of the KME's certificate, `saes` the CNs of its encryptors' certificates; the SKIP IDs are the node IDs, `a` and `b`. For other names, more SAEs, or SKIP IDs of your own (`skip_ids`), save your version as `network.json` and add `NETWORK=network.json` to both commands. Both KMEs must get the same seed and the same file.

## 9. Next

| To | Read |
| --- | --- |
| serve encryptors on the network: the KMEs' real addresses in the certificates, one KME per host | [DORONICUM.md §3, §4](DORONICUM.md#4-a-pair-over-mutual-tls) |
| connect an encryptor: the values it needs, the files it imports | [DORONICUM.md §8](DORONICUM.md#8-connecting-an-encryptor), [QKDPKI.md §2](QKDPKI.md#2-what-encryptors-require) |
| SKIP over TLS-PSK | [DORONICUM.md §5](DORONICUM.md#5-skip-over-tls-psk) |
| two QKD networks, or another vendor's KMS, over ETSI GS QKD 020 | [DORONICUM.md §6, §7](DORONICUM.md#6-two-qkd-networks-over-etsi-gs-qkd-020) |
| every setting | [DORONICUM.md §9](DORONICUM.md#9-configuration) |
