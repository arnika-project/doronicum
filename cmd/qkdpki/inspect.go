package main

import (
	"crypto"
	"crypto/ed25519"
	"crypto/md5" //nolint:gosec // fingerprints only
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/sha1" //nolint:gosec // fingerprints only, as devices display them
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"software.sslmate.com/src/go-pkcs12"
)

func summary(c *x509.Certificate) string {
	s := "CN=" + c.Subject.CommonName
	if len(c.DNSNames) > 0 {
		s += ", DNS " + strings.Join(c.DNSNames, ",")
	}
	if len(c.IPAddresses) > 0 {
		s += ", IP " + strings.Join(ipStrings(c.IPAddresses), ",")
	}
	return s + ", " + keyDesc(c.PublicKey) + ", until " + day(c.NotAfter)
}

func ipStrings(ips []net.IP) []string {
	out := make([]string, len(ips))
	for i, ip := range ips {
		out[i] = ip.String()
	}
	return out
}

func kind(c *x509.Certificate) string {
	switch {
	case c.IsCA:
		return "ca"
	case slices.Contains(c.ExtKeyUsage, x509.ExtKeyUsageServerAuth):
		return "server"
	case slices.Contains(c.ExtKeyUsage, x509.ExtKeyUsageClientAuth):
		return "client"
	}
	return "other"
}

// ---- list ----

func (p *PKI) List() error {
	if err := p.load(); err != nil {
		return err
	}
	files, _ := filepath.Glob(p.path("*.crt"))
	p.Out("%-24s %-7s %-12s %-11s %s\n", "NAME", "KIND", "STATUS", "EXPIRES", "NAMES")
	for _, f := range files {
		certs, err := readCerts(f)
		if err != nil {
			p.Out("%-24s %v\n", filepath.Base(f), err)
			continue
		}
		c := certs[0]
		status := "ok"
		if why := p.problem(c); why != "" {
			status = strings.Fields(why)[0]
			if strings.HasPrefix(why, "not issued") {
				status = "foreign"
			}
		} else if c.NotAfter.Sub(p.now) < expiringSoon {
			status = "expiring"
		}
		names := append([]string{"CN=" + c.Subject.CommonName}, c.DNSNames...)
		p.Out("%-24s %-7s %-12s %-11s %s\n", strings.TrimSuffix(filepath.Base(f), ".crt"), kind(c), status, day(c.NotAfter),
			strings.Join(append(names, ipStrings(c.IPAddresses)...), " "))
	}
	if entries, n, err := p.crl(); err == nil && n.Sign() > 0 {
		p.Out("\nca.crl #%s: %d revoked\n", n, len(entries))
	}
	if b, err := os.ReadFile(p.path("psk.txt")); err == nil {
		p.Out("psk.txt: %d identities\n", strings.Count(string(b), "\n"))
	}
	return nil
}

// ---- show ----

// Show prints what a file holds (certificate, chain, CSR, CRL, key, .p12), a certificate of the
// PKI by name, or what a TLS server at host:port presents.
func (p *PKI) Show(arg string, r Remote) error {
	if !exists(arg) && exists(p.path(arg)) {
		arg = p.path(arg) // a file of the PKI: ca.crl, client-sae-a.p12
	}
	if !exists(arg) {
		if _, _, err := net.SplitHostPort(arg); err == nil {
			cert, err := p.clientCert(r)
			if err != nil {
				return err
			}
			var requested bool
			conf, err := r.config(cert, &requested)
			if err != nil {
				return err
			}
			state, err := dial(arg, conf)
			if err != nil {
				return err
			}
			p.Out("%s: %s %s%s\n", arg, tls.VersionName(state.Version), tls.CipherSuiteName(state.CipherSuite), group(state.CurveID))
			for i, c := range state.PeerCertificates {
				p.Out("\n[%d]\n", i)
				p.describe(c)
			}
			return nil
		}
		base, err := p.resolve(arg)
		if err != nil {
			return err
		}
		arg = p.path(base + ".crt")
	}
	if strings.HasSuffix(arg, ".p12") || strings.HasSuffix(arg, ".pfx") {
		raw, err := os.ReadFile(arg)
		if err != nil {
			return err
		}
		key, c, cas, err := pkcs12.DecodeChain(raw, p.Pass)
		if err != nil {
			return fmt.Errorf("%s: %w (password: --pass)", arg, err)
		}
		p.Out("PKCS#12, key %s, %d CA certificate(s)\n\n", keyDesc(key.(crypto.Signer).Public()), len(cas))
		p.describe(c)
		for _, ca := range cas {
			p.Out("\n")
			p.describe(ca)
		}
		return nil
	}
	blocks, err := readPEM(arg)
	if err != nil {
		return err
	}
	if len(blocks) == 0 {
		certs, err := readCerts(arg) // DER
		if err != nil {
			return err
		}
		blocks = append(blocks, pemCert(certs[0].Raw)...)
	}
	for i, b := range blocks {
		if i > 0 {
			p.Out("\n")
		}
		switch b.Type {
		case "CERTIFICATE":
			c, err := x509.ParseCertificate(b.Bytes)
			if err != nil {
				return err
			}
			p.describe(c)
		case "CERTIFICATE REQUEST", "NEW CERTIFICATE REQUEST":
			r, err := x509.ParseCertificateRequest(b.Bytes)
			if err != nil {
				return err
			}
			p.Out("CSR\n  Subject:   %s\n  Key:       %s\n", r.Subject, keyDesc(r.PublicKey))
			p.Out("  Signature: %s, %s\n", r.SignatureAlgorithm, okErr(r.CheckSignature()))
			p.Out("  SAN:       %s\n", strings.Join(append(r.DNSNames, ipStrings(r.IPAddresses)...), ", "))
			if why := keyProblem(r.PublicKey); why != "" {
				p.Out("  Problem:   %s\n", why)
			}
		case "X509 CRL":
			l, err := x509.ParseRevocationList(b.Bytes)
			if err != nil {
				return err
			}
			p.Out("CRL #%s by %s, %s .. %s\n", l.Number, l.Issuer, day(l.ThisUpdate), day(l.NextUpdate))
			for _, e := range l.RevokedCertificateEntries {
				p.Out("  %x  %s  %s\n", e.SerialNumber, day(e.RevocationTime), reasonName(e.ReasonCode))
			}
		case "ENCRYPTED PRIVATE KEY":
			p.Out("private key, encrypted PKCS#8\n")
		default:
			key, err := readKey(arg)
			if err != nil {
				return err
			}
			p.Out("private key %s (%s)\n", keyDesc(key.Public()), b.Type)
			files, _ := filepath.Glob(filepath.Join(filepath.Dir(arg), "*.crt"))
			for _, f := range files {
				if certs, err := readCerts(f); err == nil && samePublic(certs[0].PublicKey, key.Public()) {
					p.Out("  belongs to %s\n", f)
				}
			}
		}
	}
	return nil
}

func okErr(err error) string {
	if err != nil {
		return "INVALID: " + err.Error()
	}
	return "valid"
}

var kuNames = []struct {
	ku   x509.KeyUsage
	name string
}{
	{x509.KeyUsageDigitalSignature, "digitalSignature"}, {x509.KeyUsageContentCommitment, "nonRepudiation"},
	{x509.KeyUsageKeyEncipherment, "keyEncipherment"}, {x509.KeyUsageDataEncipherment, "dataEncipherment"},
	{x509.KeyUsageKeyAgreement, "keyAgreement"}, {x509.KeyUsageCertSign, "keyCertSign"}, {x509.KeyUsageCRLSign, "cRLSign"},
}

var ekuNames = map[x509.ExtKeyUsage]string{
	x509.ExtKeyUsageServerAuth: "serverAuth", x509.ExtKeyUsageClientAuth: "clientAuth", x509.ExtKeyUsageAny: "any",
	x509.ExtKeyUsageCodeSigning: "codeSigning", x509.ExtKeyUsageEmailProtection: "emailProtection",
	x509.ExtKeyUsageIPSECEndSystem: "ipsecEndSystem", x509.ExtKeyUsageIPSECTunnel: "ipsecTunnel",
	x509.ExtKeyUsageIPSECUser: "ipsecUser", x509.ExtKeyUsageTimeStamping: "timeStamping", x509.ExtKeyUsageOCSPSigning: "OCSPSigning",
}

func (p *PKI) describe(c *x509.Certificate) {
	var ku, eku []string
	for _, k := range kuNames {
		if c.KeyUsage&k.ku != 0 {
			ku = append(ku, k.name)
		}
	}
	for _, e := range c.ExtKeyUsage {
		eku = append(eku, ekuNames[e])
	}
	for _, o := range c.UnknownExtKeyUsage {
		eku = append(eku, o.String())
	}
	bc := "CA:FALSE"
	if c.IsCA {
		bc = "CA:TRUE"
		if c.MaxPathLen > 0 || c.MaxPathLenZero {
			bc += fmt.Sprintf(", pathlen:%d", c.MaxPathLen)
		}
	}
	sha1sum, sha256sum, md5sum := sha1.Sum(c.Raw), sha256.Sum256(c.Raw), md5.Sum(c.Raw) //nolint:gosec // fingerprints
	p.Out("Certificate (%s)\n", kind(c))
	p.Out("  Subject:     %s\n  Issuer:      %s\n", c.Subject, c.Issuer)
	p.Out("  Serial:      %x\n", c.SerialNumber)
	p.Out("  Valid:       %s .. %s (%s)\n", c.NotBefore.UTC().Format(time.RFC3339), c.NotAfter.UTC().Format(time.RFC3339), left(c.NotAfter, p.now))
	p.Out("  Key:         %s\n  Signature:   %s\n", keyDesc(c.PublicKey), c.SignatureAlgorithm)
	p.Out("  SAN DNS:     %s\n  SAN IP:      %s\n", strings.Join(c.DNSNames, ", "), strings.Join(ipStrings(c.IPAddresses), ", "))
	if len(c.URIs) > 0 || len(c.EmailAddresses) > 0 {
		p.Out("  SAN other:   %v %v\n", c.URIs, c.EmailAddresses)
	}
	p.Out("  Constraints: %s\n  Key usage:   %s\n  Ext usage:   %s\n", bc, strings.Join(ku, ", "), strings.Join(eku, ", "))
	p.Out("  SKI:         %s\n  AKI:         %s\n", colon(c.SubjectKeyId), colon(c.AuthorityKeyId))
	if len(c.CRLDistributionPoints) > 0 || len(c.OCSPServer) > 0 {
		p.Out("  CRL/OCSP:    %v %v\n", c.CRLDistributionPoints, c.OCSPServer)
	}
	p.Out("  SHA-256:     %s\n  SHA-1:       %s\n  MD5:         %s\n", colon(sha256sum[:]), colon(sha1sum[:]), colon(md5sum[:]))
	if p.ca != nil && !c.Equal(p.ca) {
		if why := p.problem(c); why != "" {
			p.Out("  Status:      %s\n", why)
		} else {
			p.Out("  Status:      valid, issued by this CA\n")
		}
	}
}

func left(end, now time.Time) string {
	d := end.Sub(now)
	if d < 0 {
		return "expired"
	}
	return fmt.Sprintf("%d days left", int(d.Hours()/24))
}

func colon(b []byte) string {
	h := strings.ToUpper(hex.EncodeToString(b))
	var parts []string
	for i := 0; i < len(h); i += 2 {
		parts = append(parts, h[i:i+2])
	}
	return strings.Join(parts, ":")
}

// ---- check ----

// finding is one check result: level OK, WARN (works with most devices) or FAIL.
type finding struct{ level, what, msg string }

// Check checks the CA and the given certificates (default: every certificate of the PKI)
// against what QKD encryptors need, and returns the number of failures.
func (p *PKI) Check(targets []string, r Remote) (int, error) {
	remoteOnly := len(targets) > 0 && !slices.ContainsFunc(targets, func(t string) bool {
		_, _, err := net.SplitHostPort(t)
		return exists(t) || err != nil
	})
	if r.PSKIdentity == "" || !remoteOnly { // a TLS-PSK port needs no CA, local files do
		if err := p.trust(r.CA); err != nil {
			return 0, err
		}
	}
	var fs []finding
	if len(targets) == 0 {
		if !exists(p.path("ca.key")) {
			return 0, fmt.Errorf("no PKI in %s: give a certificate or host:port to check", p.Dir)
		}
		fs = append(fs, p.checkCA()...)
		files, _ := filepath.Glob(p.path("*.crt"))
		for _, f := range files {
			if b := strings.TrimSuffix(filepath.Base(f), ".crt"); b != "ca" {
				targets = append(targets, b)
			}
		}
	}
	for _, t := range targets {
		if !exists(t) {
			if _, _, err := net.SplitHostPort(t); err == nil && r.PSKIdentity != "" {
				fs = append(fs, p.checkPSK(t, r)...)
				continue
			} else if err == nil {
				fs = append(fs, p.checkRemote(t, r)...)
				continue
			}
		}
		base, file := t, t
		if !exists(t) {
			b, err := p.resolve(t)
			if err != nil {
				fs = append(fs, finding{"FAIL", t, err.Error()})
				continue
			}
			base, file = b, p.path(b+".crt")
		}
		certs, err := readCerts(file)
		if err != nil {
			fs = append(fs, finding{"FAIL", t, err.Error()})
			continue
		}
		if certs[0].IsCA {
			fs = append(fs, p.checkCA()...)
			continue
		}
		fs = append(fs, p.checkLeaf(strings.TrimSuffix(filepath.Base(base), ".crt"), certs, file)...)
	}
	fails := 0
	for _, f := range fs {
		if f.level == "FAIL" {
			fails++
		}
		if f.msg == "" {
			p.Out("%-4s %s\n", f.level, f.what)
		} else {
			p.Out("%-4s %s: %s\n", f.level, f.what, f.msg)
		}
	}
	return fails, nil
}

func (p *PKI) checkCA() []finding {
	c, f := p.ca, []finding{}
	add := func(level, msg string) { f = append(f, finding{level, "ca", msg}) }
	if !c.IsCA || !c.BasicConstraintsValid {
		add("FAIL", "basicConstraints CA:TRUE missing: devices refuse the CA")
	}
	if c.KeyUsage&x509.KeyUsageCertSign == 0 {
		add("FAIL", "keyUsage keyCertSign missing: devices refuse the CA")
	}
	if len(c.SubjectKeyId) == 0 {
		add("FAIL", "subjectKeyIdentifier missing: some devices refuse the CA")
	}
	f = append(f, p.common("ca", c)...)
	if len(f) == 0 {
		f = append(f, finding{"OK", "ca", summary(c)})
	}
	return f
}

// common checks every certificate: validity, key, signature.
func (p *PKI) common(what string, c *x509.Certificate) []finding {
	var f []finding
	add := func(level, msg string) { f = append(f, finding{level, what, msg}) }
	switch {
	case p.now.After(c.NotAfter):
		add("FAIL", "expired "+day(c.NotAfter))
	case p.now.Before(c.NotBefore):
		add("FAIL", "not yet valid: devices with a clock behind refuse it")
	case c.NotAfter.Sub(p.now) < expiringSoon:
		add("WARN", "expires "+day(c.NotAfter)+": qkdpki renew")
	}
	if why := keyProblem(c.PublicKey); why != "" {
		add("FAIL", why)
	}
	switch k := c.PublicKey.(type) {
	case ed25519.PublicKey:
		add("WARN", "Ed25519 key: not every device imports it; use RSA or ECDSA")
	case *mldsa.PublicKey:
		add("WARN", keyDesc(k)+" key: post-quantum, TLS 1.3 only; few devices import it yet")
	case *rsa.PublicKey:
		switch b := k.N.BitLen(); {
		case b > 4096:
			add("WARN", keyDesc(k)+": some devices accept at most 4096-bit RSA")
		case b != 2048 && b != 4096:
			add("WARN", keyDesc(k)+": some devices document only 2048 and 4096-bit RSA")
		}
	}
	switch c.SignatureAlgorithm {
	case x509.MD5WithRSA, x509.SHA1WithRSA, x509.ECDSAWithSHA1, x509.DSAWithSHA1:
		add("FAIL", "signature "+c.SignatureAlgorithm.String()+": SHA-1/MD5 are refused, especially in FIPS mode")
	}
	return f
}

func (p *PKI) checkLeaf(what string, chain []*x509.Certificate, file string) []finding {
	c := chain[0]
	f := p.common(what, c)
	add := func(level, msg string) { f = append(f, finding{level, what, msg}) }
	if why := p.problem(c); why != "" && !strings.HasPrefix(why, "expired") && !strings.HasPrefix(why, "not valid") {
		add("FAIL", why)
	}
	if c.NotAfter.After(p.ca.NotAfter) {
		add("WARN", "outlives the CA: some validators refuse it")
	}
	switch kind(c) {
	case "server":
		if c.Subject.CommonName == "" {
			add("FAIL", "no CN: clients that match the KME ID against the CN fail")
		} else if !slices.Contains(c.DNSNames, c.Subject.CommonName) && !slices.ContainsFunc(c.IPAddresses, net.ParseIP(c.Subject.CommonName).Equal) {
			add("WARN", "CN "+c.Subject.CommonName+" is not in the SAN: clients that match the name against the SAN fail")
		}
		if !slices.ContainsFunc(c.IPAddresses, func(ip net.IP) bool { return !ip.IsLoopback() }) {
			add("WARN", "no IP SAN besides loopback: clients that dial the KME by address verify it (qkdpki update "+what+" --ip <address>)")
		}
		if !slices.Contains(c.ExtKeyUsage, x509.ExtKeyUsageClientAuth) {
			add("WARN", "no clientAuth: the KME cannot call other KMEs with it (ETSI GS QKD 020)")
		}
		if len(chain) < 2 {
			add("WARN", "no CA after the leaf: administrators cannot take the CA from the handshake")
		}
	case "client":
		if c.Subject.CommonName == "" {
			add("FAIL", "no CN: the CN is the SAE ID (ETSI GS QKD 014)")
		}
	default:
		add("FAIL", "neither serverAuth nor clientAuth in extended key usage")
	}
	keyFile := strings.TrimSuffix(file, ".crt") + ".key"
	if key, err := readKey(keyFile); err == nil && !samePublic(c.PublicKey, key.Public()) {
		add("FAIL", filepath.Base(keyFile)+" does not belong to the certificate")
	}
	if !slices.ContainsFunc(f, func(x finding) bool { return x.level != "OK" }) {
		add("OK", summary(c))
	}
	return f
}

// Remote is how check connects to a TLS server, as an encryptor would: on the encryptor's own
// host it needs only the CA certificate (CA) and the encryptor's certificate (Client, ClientKey).
type Remote struct {
	CA        string // trust anchor file; default ca.crt of the PKI
	KMEID     string // expected CN (clients that match the KME ID against the CN)
	Client    string // client certificate: a name of the PKI, a .crt/.pem file (key: ClientKey) or a .p12
	ClientKey string // key file of a .crt client certificate; default <name>.key next to it
	SNI       string // server name to send and check, as a client that dials by name
	TLS       string // "", "1.2" or "1.3": only this version
	Get       string // a path to GET once connected, e.g. /api/v1/keys/sae-b/status
	// TLS-PSK instead of certificates (SKIP): the identity, and its key in hex (default: psk.txt)
	PSKIdentity, PSK string
}

func (r Remote) config(client *tls.Certificate, requested *bool) (*tls.Config, error) {
	conf := &tls.Config{InsecureSkipVerify: true, ServerName: r.SNI} //nolint:gosec // the chain is verified by the caller against the CA
	conf.GetClientCertificate = func(info *tls.CertificateRequestInfo) (*tls.Certificate, error) {
		*requested = true
		debugf("server asks for a client certificate (%d acceptable CAs)", len(info.AcceptableCAs))
		if client == nil {
			return &tls.Certificate{}, nil
		}
		return client, nil
	}
	switch r.TLS {
	case "":
	case "1.2":
		conf.MinVersion, conf.MaxVersion = tls.VersionTLS12, tls.VersionTLS12
	case "1.3":
		conf.MinVersion, conf.MaxVersion = tls.VersionTLS13, tls.VersionTLS13
	default:
		return nil, fmt.Errorf("--tls %q: 1.2 or 1.3", r.TLS)
	}
	return conf, nil
}

// dial connects to a TLS server and returns what it presented, verified or not.
func dial(addr string, conf *tls.Config) (*tls.ConnectionState, error) {
	if conf == nil {
		conf = &tls.Config{InsecureSkipVerify: true} //nolint:gosec // show: nothing is trusted
	}
	debugf("dial %s, SNI %q, TLS %s..%s", addr, conf.ServerName, tlsName(conf.MinVersion), tlsName(conf.MaxVersion))
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", addr, conf)
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()
	state := conn.ConnectionState()
	debugf("%s %s, ALPN %q, resumed %t", tls.VersionName(state.Version), tls.CipherSuiteName(state.CipherSuite), state.NegotiatedProtocol, state.DidResume)
	for i, c := range state.PeerCertificates {
		debugf("  [%d] %s, issuer %s, serial %x, until %s, DNS %v, IP %v", i, c.Subject, c.Issuer, c.SerialNumber, day(c.NotAfter), c.DNSNames, ipStrings(c.IPAddresses))
	}
	return &state, nil
}

func tlsName(v uint16) string {
	if v == 0 {
		return "default"
	}
	return tls.VersionName(v)
}

// clientCert loads the certificate check logs in with: a name of the PKI, a .p12, or a
// .crt/.pem file with its key.
func (p *PKI) clientCert(r Remote) (*tls.Certificate, error) {
	name := r.Client
	switch {
	case name == "":
		return nil, nil
	case strings.HasSuffix(name, ".p12") || strings.HasSuffix(name, ".pfx"):
		raw, err := os.ReadFile(name)
		if err != nil {
			return nil, err
		}
		key, c, cas, err := pkcs12.DecodeChain(raw, p.Pass)
		if err != nil {
			return nil, fmt.Errorf("%s: %w (password: --pass)", name, err)
		}
		cert := &tls.Certificate{Certificate: [][]byte{c.Raw}, PrivateKey: key, Leaf: c}
		for _, ca := range cas {
			cert.Certificate = append(cert.Certificate, ca.Raw)
		}
		debugf("client certificate %s from %s", c.Subject, name)
		return cert, nil
	case exists(name):
		keyFile := r.ClientKey
		if keyFile == "" {
			keyFile = strings.TrimSuffix(strings.TrimSuffix(name, ".crt"), ".pem") + ".key"
		}
		c, err := tls.LoadX509KeyPair(name, keyFile)
		if err != nil {
			return nil, fmt.Errorf("%s with %s: %w (an unencrypted key: --client-key, or a .p12)", name, keyFile, err)
		}
		debugf("client certificate %s, key %s", name, keyFile)
		return &c, nil
	}
	base, err := p.resolve(name)
	if err != nil {
		return nil, err
	}
	c, err := tls.LoadX509KeyPair(p.path(base+".crt"), p.path(base+".key"))
	if err == nil {
		debugf("client certificate %s of the PKI", base)
	}
	return &c, err
}

func (p *PKI) checkRemote(addr string, r Remote) []finding {
	var f []finding
	add := func(level, msg string) { f = append(f, finding{level, addr, msg}) }
	cert, err := p.clientCert(r)
	if err != nil {
		return []finding{{"FAIL", addr, "client certificate: " + err.Error()}}
	}
	var requested bool
	conf, err := r.config(cert, &requested)
	if err != nil {
		return []finding{{"FAIL", addr, err.Error()}}
	}
	state, err := dial(addr, conf)
	if err != nil {
		return []finding{{"FAIL", addr, err.Error()}}
	}
	leaf := state.PeerCertificates[0]
	pool, inter := x509.NewCertPool(), x509.NewCertPool()
	pool.AddCert(p.ca)
	for _, c := range state.PeerCertificates[1:] {
		inter.AddCert(c)
	}
	name, _, _ := net.SplitHostPort(addr)
	if r.SNI != "" {
		name = r.SNI
	}
	if chains, err := leaf.Verify(x509.VerifyOptions{Roots: pool, Intermediates: inter, CurrentTime: p.now}); err != nil {
		add("FAIL", "chain: "+err.Error())
	} else {
		debugf("chain verified: %d certificate(s) up to %s", len(chains[0]), chains[0][len(chains[0])-1].Subject)
	}
	if err := leaf.VerifyHostname(name); err != nil {
		add("FAIL", "the certificate does not name "+name+": clients that check the address refuse it (qkdpki update --ip/--dns)")
	}
	if r.KMEID != "" && leaf.Subject.CommonName != r.KMEID {
		add("FAIL", "CN "+leaf.Subject.CommonName+" is not the KME ID "+r.KMEID+": clients that match the KME ID against the CN refuse it")
	}
	if rv, _ := p.revoked(leaf); rv {
		add("FAIL", "the server presents a revoked certificate")
	}
	if len(state.PeerCertificates) < 2 {
		add("WARN", "no CA after the leaf")
	}
	if requested && cert == nil {
		add("WARN", "the server asks for a client certificate and none was given (--client)")
	}
	if !slices.ContainsFunc(f, func(x finding) bool { return x.level == "FAIL" }) {
		add("OK", tls.VersionName(state.Version)+" "+tls.CipherSuiteName(state.CipherSuite)+group(state.CurveID)+", "+summary(leaf))
	}
	if r.Get != "" {
		f = append(f, p.get(addr, r.Get, &http.Transport{TLSClientConfig: conf.Clone()}))
	}
	return f
}

// get sends one GET over the same TLS settings (tr): proves the KME answers the client, not
// only the handshake (a missing or wrong client certificate shows here).
func (p *PKI) get(addr, path string, tr *http.Transport) finding {
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	what := "GET " + path
	client := &http.Client{Timeout: 10 * time.Second, Transport: tr}
	resp, err := client.Get("https://" + addr + path)
	if err != nil {
		return finding{"FAIL", addr, what + ": " + err.Error()}
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	debugf("%s %s, %d bytes, headers %v", what, resp.Status, len(body), resp.Header)
	msg := what + ": " + resp.Status
	if b := strings.TrimSpace(string(body)); b != "" {
		msg += " " + b
	}
	if resp.StatusCode == http.StatusUnauthorized && strings.Contains(path, "/api/v1/keys/") {
		msg += " (ETSI 014: the client certificate CN is not an SAE of this KME)"
	}
	if resp.StatusCode >= 400 {
		return finding{"FAIL", addr, msg}
	}
	return finding{"OK", addr, msg}
}

// group names the key exchange group, " X25519MLKEM768" (post-quantum hybrid) or " P-384", if any.
func group(id tls.CurveID) string {
	if id == 0 {
		return ""
	}
	return " " + id.String()
}
