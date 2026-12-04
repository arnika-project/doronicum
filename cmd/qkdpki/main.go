// qkdpki is the PKI of a QKD KMS lab: the CA, KME server certificates, SAE client certificates,
// CSR signing, re-IP, rename, renewal, revocation, checks, and bundles in the formats encryptors
// import. make pki runs qkdpki setup. Run qkdpki help.
package main

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"
)

var Version = "dev"

const usage = `qkdpki: the PKI of a QKD KMS lab (CA, KME and SAE certificates, CSRs, revocation, checks)

  qkdpki <command> [arguments] [options]      options may follow the arguments

Issue
  setup [arg ...]               a lab PKI in one go (what make pki runs), arguments:
                                <kme-id>[=<ip>,...] KME, client:<id> SAE, csr:<file>, psk:<id>;
                                default: CONSA kme-a..kme-d, clients CONSA CONSB sae-a..sae-d,
                                and the shared client (client.crt, CN SAE). Valid ones are kept
  init                          create the CA (kept if there is one)
  server <kme-id>               KME certificate: CN = KME ID, SAN = KME ID, localhost, 127.0.0.1
                                and every --ip / --dns; serverAuth + clientAuth; chain leaf + CA
  client <sae-id>               SAE certificate: CN = SAE ID (ETSI GS QKD 014 identifies the SAE
                                by it), clientAuth; .key, .enc.key and .p12 for the device
  sign <file.csr>               sign a CSR made on the device (the key never leaves it);
                                --cn sets the SAE ID, --server for a KME, --name the file name
  psk <identity>                TLS-PSK key for SKIP clients without certificates (psk.txt)
  rand [bytes]                  a random secret in base64 (default 32 bytes), as openssl rand
                                -base64 32: ARNIKA_PSK, a WireGuard preshared key. Not stored

Change (the old certificate is archived and listed in ca.crl as superseded)
  update <name>                 re-issue with changed names, same key unless --new-key:
                                --ip / --rm-ip, --dns / --rm-dns (SNI names), --cn
  rename <name> <new-id>        new KME or SAE ID: CN, DNS SAN and file names
  renew <name>... | --expiring  same names, new validity (--new-key: also a new key)
  revoke <name|file>            list in ca.crl (--reason), archive the files
  crl                           sign ca.crl again (it is valid for a year)
  rotate-ca                     new CA; re-signs every certificate with its key and names
  export <name>                 .enc.key and .p12 again (--pass, --p12), with --out a
                                directory holding everything a device imports

Inspect
  list                          every certificate: kind, status, expiry, names
  show <file|name|host:port>    everything in a certificate, chain, CSR, CRL, key or .p12,
                                or what a TLS server presents
  check [name|file|host:port]   check against what encryptors need (default: the whole PKI).
                                Exit code 1 on any FAIL
  check <host:port>             test a KME as an encryptor would, also on the encryptor's host
                                with only its files: chain, names, CN, TLS version, client
                                certificate, an HTTP request. Options below ("Connecting")

Options
  --dir <dir>      the PKI ($PKI_DIR, default pki/certs)
  --pass <pw>      password of .p12 and .enc.key ($P12_PASS, default changeme, at least 8)
  --days <n>       validity ($DAYS, default 3650; never beyond the CA)
  --key <type>     new keys: rsa2048 (default; CA rsa4096), rsa3072, rsa4096, ec256, ec384, ec521;
                   post-quantum mldsa44, mldsa65, mldsa87 (ML-DSA, FIPS 204: TLS 1.3 only)
  --p12 <format>   legacy (default: 3DES/SHA-1, imported by every device) or modern (AES-256)
  --force          server, client: re-issue a valid certificate with the same names
  --debug          every step on stderr: files, keys made, certificates signed, CRL, TLS
                   handshake and peer chain, HTTP headers (DEBUG=true does the same); never keys

Connecting (check and show <host:port>)
  --ca <file>      the CA to trust (default: ca.crt of the PKI; no ca.key needed)
  --client <c>     log in with mutual TLS: a name of the PKI, a .crt/.pem file, or a .p12 (--pass)
  --client-key <f> key of a .crt client certificate (default: <name>.key next to it)
  --kme-id <id>    the CN the server certificate must have (clients that match the KME ID)
  --sni <name>     send this server name and check it, as a client that dials by name
  --tls 1.2|1.3    only this TLS version, as a client limited to it
  --get <path>     then GET this path and print the answer: /api/v1/keys/<peer SAE>/status
                   (ETSI 014), /capabilities (SKIP). An enc_keys or /key request takes a key
  --psk-identity <id>  check: TLS-PSK instead of certificates, as a SKIP encryptor (doronicum
                   PSK_LISTEN); no CA needed. TLS 1.2 PSK/DHE_PSK/ECDHE_PSK suites and TLS 1.3
                   with an external PSK (SHA-384); --tls and --get apply
  --psk <hexkey>   the identity's key (default: its line in psk.txt of --dir, qkdpki psk <id>)

Examples
  A lab PKI (what make pki does), then the addresses encryptors dial
    qkdpki setup                                   the default lab: CA, KMEs, SAEs, shared client
    qkdpki setup kme-a=192.0.2.10 kme-b=192.0.2.10
    qkdpki setup kme-a=10.0.0.11,172.16.0.11 client:sae-a client:sae-b psk:router2
    qkdpki setup csr:router1.csr --dir /srv/lab2/pki   a CSR from a device, another PKI
    PKI_DIR=/srv/lab2/pki qkdpki setup kme-x=10.9.0.1  the same with the environment

  Add a KME or an encryptor
    qkdpki server kme-e --ip 10.0.0.15             KME certificate with the address it serves
    qkdpki server kme-e --ip 10.0.0.15 --dns kme-e.lab.example --key ec384
    qkdpki client sae-e                            ETSI 014: CN = the SAE ID
    qkdpki client switch-07 --days 365             SKIP: any name, valid one year
    qkdpki sign router1.csr --cn sae-c             key made on the device, as SAE sae-c
    qkdpki sign kme.csr --server --ip 10.0.0.20 --name server-kme-z
    qkdpki psk router2                             TLS-PSK identity and hex key
    qkdpki rand                                    32-byte secret, base64 (ARNIKA_PSK, WireGuard PSK)

  Hand the files to an encryptor
    qkdpki export sae-a --out /tmp/sae-a           ca.crt, .crt, .key, .enc.key, .p12
    qkdpki export sae-a --out /tmp/sae-a --pass 'S3cret-pw' --p12 modern

  Change during operation (same key, old version archived)
    qkdpki update kme-a --ip 10.1.0.11 --rm-ip 10.0.0.11   re-IP a KME
    qkdpki update kme-a --dns kme-a.lab.example    a DNS name for clients that send SNI
    qkdpki update kme-a --rm-dns kme-a.old.example
    qkdpki update kme-a --cn 10.1.0.11             clients that match the CN against the address
    qkdpki rename kme-a kme-x                      new KME ID: CN, DNS name, file names
    qkdpki rename sae-a sae-x                      new SAE ID

  Renew, revoke, replace the CA
    qkdpki renew server-kme-a                      new validity
    qkdpki renew --expiring                        everything that expires within 30 days
    qkdpki renew sae-a --new-key                   key rotation
    qkdpki revoke sae-a --reason keyCompromise     into ca.crl, files to archive/
    qkdpki revoke /tmp/old-client.crt              a certificate no longer in the directory
    qkdpki crl                                     sign ca.crl again (valid for a year)
    qkdpki rotate-ca                               new CA, every certificate re-signed

  Inspect and check
    qkdpki list                                    kind, status, expiry, names
    qkdpki show kme-a                              everything in a certificate and its chain
    qkdpki show ca.crl                             also .csr, .p12, .key, any PEM or DER file
    qkdpki show 10.0.0.11:8444                     what a running KME presents
    qkdpki check                                   the whole PKI; exit code 1 on FAIL
    qkdpki check sae-a server-kme-b                only these
    qkdpki check 10.0.0.11:8444 --kme-id kme-a --client sae-a   a KME as the encryptor sees it

  On an encryptor's host (only ca.crt and its own files, no PKI)
    qkdpki check 10.0.0.11:8444 --ca ca.crt --client sae-a.crt --get /api/v1/keys/sae-b/status
    qkdpki check 10.0.0.11:8444 --ca ca.crt --client client-sae-a.p12 --pass changeme --kme-id kme-a
    qkdpki check 10.0.0.11:8444 --ca ca.crt --client sw7.crt --client-key k.pem --get /capabilities
    qkdpki check kme-a.lab.example:8444 --ca ca.crt --sni kme-a.lab.example --tls 1.2
    qkdpki show 10.0.0.11:8444 --tls 1.2           what the KME presents to a TLS 1.2 client
    qkdpki check 10.0.0.11:8444 --ca ca.crt --client sae-a.p12 --debug   handshake in detail
    qkdpki check 10.0.0.11:8448 --psk-identity router-1 --get /capabilities   TLS-PSK, key from psk.txt
    qkdpki check 10.0.0.11:8448 --tls 1.2 --psk-identity router-1 --psk <hexkey>   on the device's host

Notes
  * Valid server certificates with unchanged names are kept: some clients pin the KME
    certificate. Every re-issued server certificate must be imported again there.
  * Certificates start an hour in the past for devices whose clock is a little behind;
    devices with no clock sync (NTP) still refuse them.
  * The certificates carry no CRL or OCSP address: devices do not fetch ca.crl. After
    revoke, remove the certificate on the device; import ca.crl where it can be imported.
`

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

type list []string

func (l *list) String() string { return strings.Join(*l, ",") }
func (l *list) Set(v string) error {
	for _, s := range strings.Split(v, ",") {
		if s = strings.TrimSpace(s); s != "" {
			*l = append(*l, s)
		}
	}
	return nil
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || slices.Contains([]string{"help", "-h", "--help", "-help"}, args[0]) {
		_, _ = fmt.Fprint(stdout, usage)
		return 0
	}
	if args[0] == "version" || args[0] == "--version" {
		_, _ = fmt.Fprintln(stdout, "qkdpki", Version)
		return 0
	}
	cmd := args[0]
	fs := flag.NewFlagSet("qkdpki "+cmd, flag.ContinueOnError)
	fs.SetOutput(io.Discard) // run prints the parse error once
	fs.Usage = func() { _, _ = fmt.Fprintf(stderr, "qkdpki %s: see qkdpki help\n", cmd) }
	p := &PKI{now: time.Now(), Out: func(f string, a ...any) { _, _ = fmt.Fprintf(stdout, f, a...) }}
	fs.StringVar(&p.Dir, "dir", env("PKI_DIR", "pki/certs"), "")
	fs.StringVar(&p.Pass, "pass", env("P12_PASS", "changeme"), "")
	fs.IntVar(&p.Days, "days", atoi(env("DAYS", "3650")), "")
	fs.StringVar(&p.Key, "key", "rsa2048", "")
	fs.StringVar(&p.P12, "p12", "legacy", "")
	var ips, rmIPs, dns, rmDNS list
	fs.Var(&ips, "ip", "")
	fs.Var(&rmIPs, "rm-ip", "")
	fs.Var(&dns, "dns", "")
	fs.Var(&rmDNS, "rm-dns", "")
	force := fs.Bool("force", false, "")
	newKey := fs.Bool("new-key", false, "")
	expiring := fs.Bool("expiring", false, "")
	server := fs.Bool("server", false, "")
	cn := fs.String("cn", "", "")
	name := fs.String("name", "", "")
	reason := fs.String("reason", "cessationOfOperation", "")
	out := fs.String("out", "", "")
	kmeID := fs.String("kme-id", "", "")
	client := fs.String("client", "", "")
	var r Remote
	fs.StringVar(&r.CA, "ca", "", "")
	fs.StringVar(&r.ClientKey, "client-key", "", "")
	fs.StringVar(&r.SNI, "sni", "", "")
	fs.StringVar(&r.TLS, "tls", "", "")
	fs.StringVar(&r.Get, "get", "", "")
	fs.StringVar(&r.PSKIdentity, "psk-identity", "", "")
	fs.StringVar(&r.PSK, "psk", "", "")
	debug := fs.Bool("debug", strings.EqualFold(os.Getenv("DEBUG"), "true"), "")

	pos, err := parse(fs, args[1:])
	debugf = func(string, ...any) {}
	if *debug {
		debugf = func(f string, a ...any) { _, _ = fmt.Fprintf(stderr, "[DEBUG] "+f+"\n", a...) }
	}
	r.KMEID, r.Client = *kmeID, *client
	if err == nil {
		err = p.validate(ips, rmIPs)
	}
	if err == nil {
		err = dispatch(p, cmd, pos, &opts{ips, rmIPs, dns, rmDNS, *force, *newKey, *expiring, *server, *cn, *name, *reason, *out, r})
	}
	var fail failures
	switch {
	case errors.As(err, &fail):
		return 1
	case err != nil:
		_, _ = fmt.Fprintln(stderr, "qkdpki "+cmd+":", err)
		return 1
	}
	return 0
}

type opts struct {
	ips, rmIPs, dns, rmDNS          list
	force, newKey, expiring, server bool
	cn, name, reason, out           string
	remote                          Remote
}

type failures int

func (f failures) Error() string { return fmt.Sprintf("%d failed", int(f)) }

// parse lets options follow the arguments: qkdpki server kme-a --ip 10.0.0.1.
func parse(fs *flag.FlagSet, args []string) ([]string, error) {
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		if args = fs.Args(); len(args) == 0 {
			return pos, nil
		}
		pos, args = append(pos, args[0]), args[1:]
	}
}

func (p *PKI) validate(lists ...list) error {
	for _, l := range lists {
		for _, ip := range l {
			if net.ParseIP(ip) == nil {
				return fmt.Errorf("%q is not an IP address", ip)
			}
		}
	}
	if p.Days < 1 {
		return errors.New("--days must be at least 1")
	}
	if p.P12 != "legacy" && p.P12 != "modern" {
		return errors.New("--p12: legacy or modern")
	}
	_, err := newKeyType(p.Key)
	return err
}

func newKeyType(k string) (string, error) {
	if slices.Contains([]string{"rsa2048", "rsa3072", "rsa4096", "ec256", "ec384", "ec521", "mldsa44", "mldsa65", "mldsa87"}, k) {
		return k, nil
	}
	return "", fmt.Errorf("--key %q: rsa2048, rsa3072, rsa4096, ec256, ec384, ec521, mldsa44, mldsa65 or mldsa87", k)
}

func dispatch(p *PKI, cmd string, pos []string, o *opts) error {
	want := func(n int, what string) error {
		if len(pos) != n {
			return fmt.Errorf("usage: qkdpki %s %s", cmd, what)
		}
		return nil
	}
	switch cmd {
	case "init":
		if err := want(0, ""); err != nil {
			return err
		}
		k := "rsa4096"
		if p.Key != "rsa2048" {
			k = p.Key
		}
		return p.Init(k)
	case "server", "client":
		if err := want(1, "<id>"); err != nil {
			return err
		}
		if err := p.ensureCA(); err != nil {
			return err
		}
		return p.leaf(cmd == "server", pos[0], cmd+"-"+pos[0], o.dns, parseIPs(o.ips), o.force)
	case "setup":
		return p.Setup(pos)
	case "sign":
		if err := want(1, "<file.csr>"); err != nil {
			return err
		}
		return p.SignCSR(pos[0], o.name, o.cn, o.server, o.dns, parseIPs(o.ips))
	case "psk":
		if err := want(1, "<identity>"); err != nil {
			return err
		}
		return p.PSK(pos[0])
	case "rand":
		n := 32
		if len(pos) > 1 {
			return errors.New("usage: qkdpki rand [bytes]")
		}
		if len(pos) == 1 {
			var err error
			if n, err = strconv.Atoi(pos[0]); err != nil || n < 1 || n > 4096 {
				return fmt.Errorf("bytes %q: a number from 1 to 4096", pos[0])
			}
		}
		b := make([]byte, n)
		_, _ = rand.Read(b) // never returns an error
		p.Out("%s\n", base64.StdEncoding.EncodeToString(b))
		return nil
	case "update":
		if err := want(1, "<name> [--ip|--rm-ip|--dns|--rm-dns|--cn|--new-key]"); err != nil {
			return err
		}
		if len(o.ips)+len(o.rmIPs)+len(o.dns)+len(o.rmDNS) == 0 && o.cn == "" && !o.newKey {
			return errors.New("nothing to change: --ip, --rm-ip, --dns, --rm-dns, --cn or --new-key (renew for new validity)")
		}
		return p.change(pos[0], "", o)
	case "rename":
		if err := want(2, "<name> <new-id>"); err != nil {
			return err
		}
		o.cn = pos[1]
		return p.change(pos[0], pos[1], o)
	case "renew":
		if err := p.load(); err != nil {
			return err
		}
		if o.expiring {
			pos = append(pos, p.expiring()...)
			if len(pos) == 0 {
				p.Out("nothing expires within 30 days\n")
			}
		} else if len(pos) == 0 {
			return errors.New("usage: qkdpki renew <name>... | --expiring")
		}
		for _, n := range pos {
			base, err := p.resolve(n)
			if err != nil {
				return err
			}
			if err := p.reissue(base, base, func(*spec) {}, o.newKey); err != nil {
				return err
			}
		}
		return nil
	case "revoke":
		if err := want(1, "<name|file> [--reason "+strings.Join(reasonList(), "|")+"]"); err != nil {
			return err
		}
		return p.Revoke(pos[0], o.reason)
	case "crl":
		if err := p.load(); err != nil {
			return err
		}
		entries, n, err := p.crl()
		if err != nil {
			return err
		}
		if err := p.writeCRL(entries, n.Add(n, big.NewInt(1))); err != nil {
			return err
		}
		p.Out("ca.crl #%s: %d revoked, valid until %s\n", n, len(entries), day(p.now.AddDate(1, 0, 0)))
		return nil
	case "rotate-ca":
		k := "rsa4096"
		if p.Key != "rsa2048" {
			k = p.Key
		}
		return p.RotateCA(k)
	case "export":
		if err := want(1, "<name> [--out dir]"); err != nil {
			return err
		}
		return p.Export(pos[0], o.out)
	case "list":
		return p.List()
	case "show":
		if err := want(1, "<file|name|host:port>"); err != nil {
			return err
		}
		_ = p.trust(o.remote.CA) // without a CA: no status
		return p.Show(pos[0], o.remote)
	case "check":
		n, err := p.Check(pos, o.remote)
		if err != nil {
			return err
		}
		if n > 0 {
			return failures(n)
		}
		return nil
	}
	return fmt.Errorf("unknown command (qkdpki help)")
}

// change is update and rename: names and CN of <name>, as <newID> when renaming.
func (p *PKI) change(name, newID string, o *opts) error {
	if err := p.load(); err != nil {
		return err
	}
	base, err := p.resolve(name)
	if err != nil {
		return err
	}
	newBase := base
	if newID != "" {
		if strings.ContainsAny(newID, "/\\ ") {
			return fmt.Errorf("%q: no spaces or slashes", newID)
		}
		newBase = newID
		for _, prefix := range []string{"server-", "client-"} {
			if strings.HasPrefix(base, prefix) {
				newBase = prefix + newID
			}
		}
	}
	return p.reissue(base, newBase, func(s *spec) {
		if ip := net.ParseIP(o.cn); ip != nil {
			s.ips = append(s.ips, ip) // clients that match the CN against the address they dial
		} else if i := slices.Index(s.dns, s.subject.CommonName); i >= 0 && o.cn != "" {
			s.dns[i] = o.cn // the KME ID is also a DNS name
		}
		if o.cn != "" {
			s.subject.CommonName = o.cn
		}
		s.dns = dedupe(append(slices.DeleteFunc(slices.Clone(s.dns), func(d string) bool { return slices.Contains(o.rmDNS, d) }), o.dns...))
		rm := parseIPs(o.rmIPs)
		s.ips = dedupeIP(append(slices.DeleteFunc(slices.Clone(s.ips), func(ip net.IP) bool { return slices.ContainsFunc(rm, ip.Equal) }), parseIPs(o.ips)...))
	}, o.newKey)
}

// Revoke lists a certificate of the PKI (or any file it issued) in ca.crl and archives its files.
func (p *PKI) Revoke(arg, reason string) error {
	code, ok := reasons[reason]
	if !ok {
		return fmt.Errorf("--reason: %s", strings.Join(reasonList(), ", "))
	}
	if err := p.load(); err != nil {
		return err
	}
	if base, err := p.resolve(arg); err == nil {
		if base == "ca" {
			return errors.New("the CA is not revoked: rotate-ca")
		}
		c, _ := p.cert(base)
		if err := p.retire(base, true, code); err != nil {
			return err
		}
		p.Out("%s revoked (%s), serial %x; files in %s\n", base, reason, c.SerialNumber, p.path("archive"))
		return nil
	}
	certs, err := readCerts(arg)
	if err != nil {
		return fmt.Errorf("no certificate %q here or as a file", arg)
	}
	if err := certs[0].CheckSignatureFrom(p.ca); err != nil {
		return fmt.Errorf("%s is not issued by this CA", arg)
	}
	if err := p.revoke(certs[0], code); err != nil {
		return err
	}
	p.Out("%s revoked (%s), serial %x\n", arg, reason, certs[0].SerialNumber)
	return nil
}

func (p *PKI) expiring() []string {
	var out []string
	files, _ := listCerts(p)
	for _, f := range files {
		if c, err := p.cert(f); err == nil && c.NotAfter.Sub(p.now) < expiringSoon {
			out = append(out, f)
		}
	}
	return out
}

func listCerts(p *PKI) ([]string, error) {
	entries, err := os.ReadDir(p.Dir)
	var out []string
	for _, e := range entries {
		if n, ok := strings.CutSuffix(e.Name(), ".crt"); ok && n != "ca" && !e.IsDir() {
			out = append(out, n)
		}
	}
	return out, err
}

func reasonList() []string {
	out := make([]string, 0, len(reasons))
	for k := range reasons {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

func parseIPs(l list) []net.IP {
	var out []net.IP
	for _, s := range l {
		out = append(out, net.ParseIP(s))
	}
	return out
}

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func atoi(s string) int {
	var n int
	_, _ = fmt.Sscan(s, &n)
	return n
}

// leaf issues (or keeps) the certificate of a KME (server) or an SAE as <base>.
func (p *PKI) leaf(server bool, id, base string, dns []string, ips []net.IP, force bool) error {
	if id == "" || strings.ContainsAny(id, "/\\ :=") {
		return fmt.Errorf("%q: an ID without spaces, slashes, ':' or '='", id)
	}
	s := spec{subject: org, server: server, dns: dedupe(dns), ips: dedupeIP(ips)}
	s.subject.CommonName = id
	if server {
		s.dns = dedupe(append([]string{id, "localhost"}, dns...))
		s.ips = dedupeIP(append([]net.IP{net.IPv4(127, 0, 0, 1)}, ips...))
	}
	return p.issue(base, s, force)
}

// defaultSetup is the lab: the single process (CONSA), the KMEs of make up and make
// up-etsi020, and their SAEs.
var defaultSetup = []string{"CONSA", "kme-a", "kme-b", "kme-c", "kme-d",
	"client:CONSA", "client:CONSB", "client:sae-a", "client:sae-b", "client:sae-c", "client:sae-d"}

// Setup makes a lab PKI from <kme-id>[=<ip>,...], client:<id>, csr:<file> and psk:<id> arguments,
// plus the shared client certificate (CN
// SAE) for SKIP and health checks. A KME given without addresses keeps a valid certificate
// whatever its names, so a run never undoes qkdpki update.
func (p *PKI) Setup(args []string) error {
	if len(args) == 0 {
		args = defaultSetup
	}
	if err := p.ensureCA(); err != nil {
		return err
	}
	for _, a := range args {
		var err error
		switch kind, val, _ := strings.Cut(a, ":"); kind {
		case "client":
			err = p.leaf(false, val, "client-"+val, nil, nil, false)
		case "csr":
			err = p.SignCSR(val, "", "", false, nil, nil)
		case "psk":
			err = p.PSK(val)
		default:
			id, addrs, withIPs := strings.Cut(a, "=")
			var ips []net.IP
			for _, ip := range strings.Split(addrs, ",") {
				if ip = strings.TrimSpace(ip); ip == "" {
					continue
				}
				if net.ParseIP(ip) == nil {
					return fmt.Errorf("%s: %q is not an IP address", a, ip)
				}
				ips = append(ips, net.ParseIP(ip))
			}
			if c, cerr := p.cert("server-" + id); !withIPs && cerr == nil && p.problem(c) == "" {
				p.Out("server-%s kept: valid until %s (give %s=<ip> to change its addresses)\n", id, day(c.NotAfter), id)
				continue
			}
			err = p.leaf(true, id, "server-"+id, nil, ips, false)
		}
		if err != nil {
			return fmt.Errorf("%s: %w", a, err)
		}
	}
	if !exists(p.path("client.crt")) {
		if err := p.leaf(false, "SAE", "client", nil, nil, false); err != nil {
			return err
		}
	}
	p.Out("PKI in %s (.p12 and .enc.key password: %s); qkdpki list, qkdpki check\n", p.Dir, p.Pass)
	return nil
}
