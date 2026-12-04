package main

import (
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1" //nolint:gosec // subject key identifier, RFC 5280 §4.2.1.2 method 1
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"software.sslmate.com/src/go-pkcs12"
)

// The directory layout:
//
//	ca.crt ca.key ca.crl         the CA and its revocation list
//	server-<kme-id>.crt/.key     KME certificate: leaf + CA, serverAuth + clientAuth (ETSI 020)
//	client-<sae-id>.crt/.key     SAE certificate: CN = SAE ID, clientAuth
//	<name>.enc.key, <name>.p12   the key as encrypted PKCS#8, and a PKCS#12 bundle (clients)
//	<name>.crt                   signed from a CSR (the key stays on the device)
//	psk.txt                      TLS-PSK identities, identity:hexkey
//	archive/<name>-<serial>/     every certificate and key that was replaced, revoked or renamed

var org = pkix.Name{Organization: []string{"doronicum"}, OrganizationalUnit: []string{"KMS"}}

const (
	expiringSoon = 30 * 24 * time.Hour
	backdate     = time.Hour // tolerates devices whose clock is a little behind
)

type PKI struct {
	Dir, Pass string
	P12       string // legacy (3DES/SHA-1: imported by every device) or modern (AES-256/PBKDF2)
	Days      int
	Key       string // key type of new leaves
	Out       func(format string, a ...any)

	ca    *x509.Certificate
	caKey crypto.Signer
	now   time.Time
}

func (p *PKI) path(name string) string { return filepath.Join(p.Dir, name) }

func exists(path string) bool { _, err := os.Stat(path); return err == nil }

// ---- CA ----

// Init creates the CA unless there is one. A new CA breaks every device that trusts the old.
func (p *PKI) Init(keyType string) error {
	if exists(p.path("ca.crt")) || exists(p.path("ca.key")) {
		if err := p.load(); err != nil {
			return err
		}
		p.Out("CA kept: %s, until %s (delete ca.* to rotate: every device must then import the new ca.crt)\n", p.ca.Subject, day(p.ca.NotAfter))
		return nil
	}
	key, err := newKey(keyType)
	if err != nil {
		return err
	}
	name := org
	name.CommonName = "doronicum KMS CA"
	t := &x509.Certificate{
		SerialNumber: serial(), Subject: name,
		NotBefore: p.now.Add(-backdate), NotAfter: p.now.AddDate(0, 0, p.Days),
		IsCA: true, BasicConstraintsValid: true,
		KeyUsage:     x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		SubjectKeyId: ski(key.Public()),
	}
	der, err := x509.CreateCertificate(rand.Reader, t, t, key.Public(), key)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(p.Dir, 0o755); err != nil {
		return err
	}
	if err := writeKey(p.path("ca.key"), key); err != nil {
		return err
	}
	if err := writePEM(p.path("ca.crt"), 0o644, pemCert(der)); err != nil {
		return err
	}
	if err := p.load(); err != nil {
		return err
	}
	p.Out("CA created: %s, until %s\n", p.ca.Subject, day(p.ca.NotAfter))
	return p.writeCRL(nil, big.NewInt(1))
}

// debugf prints what qkdpki does, with --debug or DEBUG=true; never key material.
var debugf = func(string, ...any) {}

// trust loads only the CA certificate, from file or the PKI: enough to check certificates and
// servers, also on an encryptor's host without ca.key.
func (p *PKI) trust(file string) error {
	if p.ca != nil {
		return nil
	}
	if file == "" {
		file = p.path("ca.crt")
	}
	certs, err := readCerts(file)
	if err != nil {
		return fmt.Errorf("no CA certificate: %w (--ca <ca.crt> or --dir <pki>)", err)
	}
	p.ca = certs[0]
	debugf("CA %s, serial %x, until %s, from %s", p.ca.Subject, p.ca.SerialNumber, day(p.ca.NotAfter), file)
	return nil
}

func (p *PKI) load() error {
	if p.caKey != nil {
		return nil
	}
	certs, err := readCerts(p.path("ca.crt"))
	if err != nil {
		return fmt.Errorf("no CA in %s (qkdpki init): %w", p.Dir, err)
	}
	key, err := readKey(p.path("ca.key"))
	if err != nil {
		return fmt.Errorf("CA key: %w", err)
	}
	if !samePublic(certs[0].PublicKey, key.Public()) {
		return errors.New("ca.key does not belong to ca.crt")
	}
	p.ca, p.caKey = certs[0], key
	debugf("CA %s, serial %x, until %s, key %s, in %s", p.ca.Subject, p.ca.SerialNumber, day(p.ca.NotAfter), keyDesc(key.Public()), p.Dir)
	return nil
}

// ensureCA loads the CA, or creates one in an empty directory.
func (p *PKI) ensureCA() error {
	if !exists(p.path("ca.crt")) && !exists(p.path("ca.key")) {
		return p.Init("rsa4096")
	}
	return p.load()
}

// ---- issuing ----

// spec is what a certificate says; sign turns it into one, signed by the CA.
type spec struct {
	subject pkix.Name
	dns     []string
	ips     []net.IP
	server  bool // serverAuth + clientAuth; else clientAuth only
	pub     crypto.PublicKey
}

func specOf(c *x509.Certificate) spec {
	return spec{subject: c.Subject, dns: c.DNSNames, ips: c.IPAddresses, server: slices.Contains(c.ExtKeyUsage, x509.ExtKeyUsageServerAuth), pub: c.PublicKey}
}

func (p *PKI) sign(s spec) (*x509.Certificate, error) {
	end := p.now.AddDate(0, 0, p.Days)
	if last := p.ca.NotAfter.Add(-24 * time.Hour); last.Before(end) {
		end = last // a leaf outliving its issuer is rejected by some validators
	}
	if !end.After(p.now) {
		return nil, fmt.Errorf("the CA expires on %s: rotate it (qkdpki rotate-ca)", day(p.ca.NotAfter))
	}
	s.subject.ExtraNames = nil
	t := &x509.Certificate{
		SerialNumber: serial(), Subject: s.subject, DNSNames: s.dns, IPAddresses: s.ips,
		NotBefore: p.now.Add(-backdate), NotAfter: end,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		SubjectKeyId:          ski(s.pub),
	}
	if _, ok := s.pub.(*rsa.PublicKey); ok {
		t.KeyUsage |= x509.KeyUsageKeyEncipherment // TLS 1.2 RSA key exchange
	}
	if s.server {
		t.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}
	}
	debugf("sign serial %x: %s, DNS %v, IP %v, %s .. %s, key %s, server %t", t.SerialNumber, t.Subject, t.DNSNames, ipStrings(t.IPAddresses),
		t.NotBefore.UTC().Format(time.RFC3339), t.NotAfter.UTC().Format(time.RFC3339), keyDesc(s.pub), s.server)
	der, err := x509.CreateCertificate(rand.Reader, t, p.ca, s.pub, p.caKey)
	if err != nil {
		return nil, err
	}
	return x509.ParseCertificate(der)
}

// save writes <base>.crt (servers: leaf + CA, so devices can take the CA from the handshake) and,
// with the key, <base>.key, <base>.enc.key and for clients <base>.p12.
func (p *PKI) save(base string, c *x509.Certificate, key crypto.Signer) error {
	blocks := pemCert(c.Raw)
	if specOf(c).server {
		blocks = append(blocks, pemCert(p.ca.Raw)...)
	}
	if err := writePEM(p.path(base+".crt"), 0o644, blocks); err != nil {
		return err
	}
	if key == nil {
		return nil
	}
	if err := writeKey(p.path(base+".key"), key); err != nil {
		return err
	}
	return p.export(p.Dir, base, c, key, !specOf(c).server || exists(p.path(base+".p12"))) // a server .p12 from export stays current
}

// export writes the password-protected forms of a key: <base>.enc.key and <base>.p12.
func (p *PKI) export(dir, base string, c *x509.Certificate, key crypto.Signer, withP12 bool) error {
	if len(p.Pass) < 8 {
		return errors.New("password: at least 8 characters, some devices refuse shorter ones")
	}
	enc, err := encryptPKCS8(key, p.Pass)
	if err != nil {
		return err
	}
	if err := writePEM(filepath.Join(dir, base+".enc.key"), 0o600, []*pem.Block{{Type: "ENCRYPTED PRIVATE KEY", Bytes: enc}}); err != nil {
		return err
	}
	if !withP12 {
		return nil
	}
	enc12 := pkcs12.LegacyDES.WithIterations(2048) // as openssl writes it; RC2 bundles are rejected by some devices, AES ones by others
	if p.P12 == "modern" {
		enc12 = pkcs12.Modern2023
	}
	pfx, err := enc12.Encode(key, c, []*x509.Certificate{p.ca}, p.Pass) // with the root: some devices need it
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, base+".p12"), pfx, 0o600)
}

// issue creates or keeps the certificate <base>: a valid one with the same names is kept (some
// clients pin the KME certificate), unless force.
func (p *PKI) issue(base string, s spec, force bool) error {
	if old, err := p.cert(base); err == nil && !force {
		debugf("%s exists: problem %q, same names %t, until %s", base, p.problem(old), sameNames(specOf(old), s), day(old.NotAfter))
		if p.problem(old) == "" && sameNames(specOf(old), s) && old.NotAfter.Sub(p.now) > expiringSoon {
			p.Out("%s kept: same names, valid until %s\n", base, day(old.NotAfter))
			if s.server {
				p.Out("  --force re-issues it; clients that pin the KME certificate must then import it again\n")
			}
			return nil
		}
	}
	key, err := newKey(p.Key)
	if err != nil {
		return err
	}
	s.pub = key.Public()
	c, err := p.sign(s)
	if err != nil {
		return err
	}
	if err := p.retire(base, false, 4); err != nil {
		return err
	}
	if err := p.save(base, c, key); err != nil {
		return err
	}
	p.Out("%s issued: %s\n", base, summary(c))
	return nil
}

// reissue signs <base> again with changes, keeping the key unless newKey, as <newBase>.
func (p *PKI) reissue(base, newBase string, change func(*spec), newKey bool) error {
	if base == "ca" || newBase == "ca" {
		return errors.New("the CA is changed only by qkdpki rotate-ca")
	}
	old, err := p.cert(base)
	if err != nil {
		return err
	}
	s := specOf(old)
	change(&s)
	key, _ := readKey(p.path(base + ".key"))
	if newKey {
		if key == nil {
			return fmt.Errorf("%s: the key is not here (signed from a CSR): make a new CSR on the device", base)
		}
		if key, err = newKeyLike(key); err != nil {
			return err
		}
		s.pub = key.Public()
	}
	if newBase != base && exists(p.path(newBase+".crt")) {
		return fmt.Errorf("%s exists already", newBase)
	}
	c, err := p.sign(s)
	if err != nil {
		return err
	}
	if err := p.retire(base, newBase != base, 4); err != nil {
		return err
	}
	if err := p.save(newBase, c, key); err != nil {
		return err
	}
	p.Out("%s issued: %s\n", newBase, summary(c))
	if s.server {
		p.Out("  clients that pin the KME certificate must import the new %s.crt\n", newBase)
	}
	return nil
}

// retire archives the files of <base> (moved, or copied when they stay in use) and lists the
// certificate in the CRL with reason (4 = superseded).
func (p *PKI) retire(base string, move bool, reason int) error {
	old, err := p.cert(base)
	if err != nil {
		return nil // nothing to retire
	}
	dir := p.path(filepath.Join("archive", fmt.Sprintf("%s-%x", base, old.SerialNumber)))
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	for _, ext := range []string{".crt", ".key", ".enc.key", ".p12"} {
		src := p.path(base + ext)
		b, err := os.ReadFile(src)
		if err != nil {
			continue
		}
		if err := os.WriteFile(filepath.Join(dir, base+ext), b, 0o600); err != nil {
			return err
		}
		debugf("archive %s -> %s (moved %t)", src, dir, move)
		if move {
			if err := os.Remove(src); err != nil {
				return err
			}
		}
	}
	return p.revoke(old, reason)
}

// ---- revocation ----

var reasons = map[string]int{"unspecified": 0, "keyCompromise": 1, "caCompromise": 2, "affiliationChanged": 3, "superseded": 4, "cessationOfOperation": 5}

func (p *PKI) crl() ([]x509.RevocationListEntry, *big.Int, error) {
	blocks, err := readPEM(p.path("ca.crl"))
	if errors.Is(err, os.ErrNotExist) {
		return nil, big.NewInt(0), nil
	}
	if err != nil || len(blocks) == 0 {
		return nil, nil, fmt.Errorf("ca.crl: %v", err)
	}
	l, err := x509.ParseRevocationList(blocks[0].Bytes)
	if err != nil {
		return nil, nil, fmt.Errorf("ca.crl: %w", err)
	}
	if err := l.CheckSignatureFrom(p.ca); err != nil {
		return nil, nil, fmt.Errorf("ca.crl is not signed by ca.crt: %w", err)
	}
	return l.RevokedCertificateEntries, l.Number, nil
}

func (p *PKI) revoked(c *x509.Certificate) (bool, int) {
	entries, _, _ := p.crl()
	for _, e := range entries {
		if e.SerialNumber.Cmp(c.SerialNumber) == 0 {
			return true, e.ReasonCode
		}
	}
	return false, 0
}

func (p *PKI) revoke(c *x509.Certificate, reason int) error {
	if c.CheckSignatureFrom(p.ca) != nil {
		return nil // not ours: nothing to list
	}
	entries, n, err := p.crl()
	if err != nil {
		return err
	}
	for _, e := range entries {
		if e.SerialNumber.Cmp(c.SerialNumber) == 0 {
			return nil
		}
	}
	entries = append(entries, x509.RevocationListEntry{SerialNumber: c.SerialNumber, RevocationTime: p.now, ReasonCode: reason})
	debugf("ca.crl: + serial %x (%s), %s", c.SerialNumber, reasonName(reason), c.Subject)
	return p.writeCRL(entries, n.Add(n, big.NewInt(1)))
}

func (p *PKI) writeCRL(entries []x509.RevocationListEntry, n *big.Int) error {
	der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		RevokedCertificateEntries: entries, Number: n,
		ThisUpdate: p.now, NextUpdate: p.now.AddDate(1, 0, 0),
	}, p.ca, p.caKey)
	if err != nil {
		return err
	}
	return writePEM(p.path("ca.crl"), 0o644, []*pem.Block{{Type: "X509 CRL", Bytes: der}})
}

// ---- lookup ----

// resolve finds the certificate a name means: a file, or <name>, server-<name>, client-<name>.
func (p *PKI) resolve(arg string) (string, error) {
	if strings.HasSuffix(arg, ".crt") {
		if filepath.Dir(arg) != "." && filepath.Clean(filepath.Dir(arg)) != filepath.Clean(p.Dir) {
			return "", fmt.Errorf("%s is not in %s", arg, p.Dir)
		}
		arg = strings.TrimSuffix(filepath.Base(arg), ".crt")
	}
	var found []string
	for _, b := range []string{arg, "server-" + arg, "client-" + arg} {
		if exists(p.path(b + ".crt")) {
			found = append(found, b)
		}
	}
	switch len(found) {
	case 0:
		return "", fmt.Errorf("no certificate %q in %s (qkdpki list)", arg, p.Dir)
	case 1:
		debugf("%s -> %s.crt", arg, found[0])
		return found[0], nil
	}
	return "", fmt.Errorf("%q is ambiguous: %s; give the full name", arg, strings.Join(found, ", "))
}

func (p *PKI) cert(base string) (*x509.Certificate, error) {
	certs, err := readCerts(p.path(base + ".crt"))
	if err != nil {
		return nil, err
	}
	return certs[0], nil
}

// problem is why c is unusable, "" if it is fine.
func (p *PKI) problem(c *x509.Certificate) string {
	switch {
	case c.CheckSignatureFrom(p.ca) != nil:
		return "not issued by this CA"
	case p.now.After(c.NotAfter):
		return "expired " + day(c.NotAfter)
	case p.now.Before(c.NotBefore):
		return "not valid before " + c.NotBefore.UTC().Format(time.RFC3339)
	}
	if r, why := p.revoked(c); r {
		return "revoked (" + reasonName(why) + ")"
	}
	return ""
}

func reasonName(code int) string {
	for k, v := range reasons {
		if v == code {
			return k
		}
	}
	return fmt.Sprint(code)
}

func sameNames(a, b spec) bool {
	ips := func(s spec) []string {
		var out []string
		for _, ip := range s.ips {
			out = append(out, ip.String())
		}
		slices.Sort(out)
		return out
	}
	return a.subject.CommonName == b.subject.CommonName && a.server == b.server &&
		slices.Equal(slices.Sorted(slices.Values(a.dns)), slices.Sorted(slices.Values(b.dns))) && slices.Equal(ips(a), ips(b))
}

// ---- keys ----

func newKey(kind string) (crypto.Signer, error) {
	debugf("new %s key", kind)
	switch kind {
	case "rsa2048", "rsa3072", "rsa4096":
		bits := map[string]int{"rsa2048": 2048, "rsa3072": 3072, "rsa4096": 4096}[kind]
		return rsa.GenerateKey(rand.Reader, bits)
	case "ec256":
		return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case "ec384":
		return ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	case "ec521":
		return ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	case "mldsa44":
		return mldsa.GenerateKey(mldsa.MLDSA44())
	case "mldsa65":
		return mldsa.GenerateKey(mldsa.MLDSA65())
	case "mldsa87":
		return mldsa.GenerateKey(mldsa.MLDSA87())
	}
	return nil, fmt.Errorf("key type %q: rsa2048, rsa3072, rsa4096, ec256, ec384, ec521, mldsa44, mldsa65 or mldsa87", kind)
}

func newKeyLike(k crypto.Signer) (crypto.Signer, error) {
	switch k := k.(type) {
	case *rsa.PrivateKey:
		return rsa.GenerateKey(rand.Reader, k.N.BitLen())
	case *ecdsa.PrivateKey:
		return ecdsa.GenerateKey(k.Curve, rand.Reader)
	case *mldsa.PrivateKey:
		return mldsa.GenerateKey(k.PublicKey().Parameters())
	}
	return newKey("rsa2048")
}

func keyDesc(pub crypto.PublicKey) string {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		return fmt.Sprintf("RSA %d", k.N.BitLen())
	case *ecdsa.PublicKey:
		return "ECDSA " + k.Curve.Params().Name
	case ed25519.PublicKey:
		return "Ed25519"
	case *mldsa.PublicKey:
		return k.Parameters().String()
	}
	return fmt.Sprintf("%T", pub)
}

// keyProblem rejects keys that are too weak for any device: RSA < 2048, EC < 256 bits.
func keyProblem(pub crypto.PublicKey) string {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		if k.N.BitLen() < 2048 {
			return fmt.Sprintf("%d-bit RSA key, minimum 2048: generate a stronger key on the device", k.N.BitLen())
		}
	case *ecdsa.PublicKey:
		if k.Curve.Params().BitSize < 256 {
			return fmt.Sprintf("%d-bit EC key, minimum 256", k.Curve.Params().BitSize)
		}
	}
	return ""
}

func samePublic(a, b crypto.PublicKey) bool {
	x, ok := a.(interface{ Equal(crypto.PublicKey) bool })
	return ok && x.Equal(b)
}

func ski(pub crypto.PublicKey) []byte {
	der, _ := x509.MarshalPKIXPublicKey(pub)
	var info struct {
		Alg asn1.RawValue
		Key asn1.BitString
	}
	_, _ = asn1.Unmarshal(der, &info)
	sum := sha1.Sum(info.Key.Bytes) //nolint:gosec // RFC 5280 key identifier, not a signature
	return sum[:]
}

func serial() *big.Int {
	n, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	return n.Add(n, big.NewInt(1))
}

// encryptPKCS8 is PKCS#8 encrypted with PBES2: PBKDF2-HMAC-SHA256 and AES-256-CBC, which FIPS
// devices accept and openssl writes with "pkcs8 -topk8 -v2 aes-256-cbc".
func encryptPKCS8(key crypto.Signer, pass string) ([]byte, error) {
	plain, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	salt, iv := make([]byte, 16), make([]byte, aes.BlockSize)
	_, _ = rand.Read(salt)
	_, _ = rand.Read(iv)
	const iter = 100000
	k, err := pbkdf2.Key(sha256.New, pass, salt, iter, 32)
	if err != nil {
		return nil, err
	}
	pad := aes.BlockSize - len(plain)%aes.BlockSize
	plain = append(plain, slices.Repeat([]byte{byte(pad)}, pad)...)
	block, _ := aes.NewCipher(k)
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(plain, plain)

	type algID struct {
		Algorithm asn1.ObjectIdentifier
		Params    any
	}
	params := struct {
		KDF algID
		Enc algID
	}{
		KDF: algID{asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 12}, struct {
			Salt []byte
			Iter int
			PRF  algID
		}{salt, iter, algID{asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 9}, asn1.NullRawValue}}},
		Enc: algID{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 42}, iv},
	}
	return asn1.Marshal(struct {
		Alg  algID
		Data []byte
	}{algID{asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 13}, params}, plain})
}

// ---- files ----

func pemCert(der []byte) []*pem.Block { return []*pem.Block{{Type: "CERTIFICATE", Bytes: der}} }

func writePEM(path string, mode os.FileMode, blocks []*pem.Block) error {
	var b []byte
	for _, blk := range blocks {
		b = append(b, pem.EncodeToMemory(blk)...)
	}
	_ = os.Remove(path) // a new mode applies only to a new file
	debugf("write %s (%o)", path, mode)
	return os.WriteFile(path, b, mode)
}

func writeKey(path string, key crypto.Signer) error {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	return writePEM(path, 0o600, []*pem.Block{{Type: "PRIVATE KEY", Bytes: der}})
}

func readPEM(path string) ([]*pem.Block, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var out []*pem.Block
	for {
		var blk *pem.Block
		if blk, b = pem.Decode(b); blk == nil {
			return out, nil
		}
		out = append(out, blk)
	}
}

func readCerts(path string) ([]*x509.Certificate, error) {
	blocks, err := readPEM(path)
	if err != nil {
		return nil, err
	}
	var certs []*x509.Certificate
	for _, b := range blocks {
		if b.Type == "CERTIFICATE" {
			c, err := x509.ParseCertificate(b.Bytes)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", path, err)
			}
			certs = append(certs, c)
		}
	}
	if len(certs) == 0 {
		raw, _ := os.ReadFile(path) // DER
		c, err := x509.ParseCertificate(raw)
		if err != nil {
			return nil, fmt.Errorf("%s: no certificate", path)
		}
		certs = append(certs, c)
	}
	return certs, nil
}

func readKey(path string) (crypto.Signer, error) {
	blocks, err := readPEM(path)
	if err != nil {
		return nil, err
	}
	for _, b := range blocks {
		var k any
		switch b.Type {
		case "PRIVATE KEY":
			k, err = x509.ParsePKCS8PrivateKey(b.Bytes)
		case "RSA PRIVATE KEY":
			k, err = x509.ParsePKCS1PrivateKey(b.Bytes)
		case "EC PRIVATE KEY":
			k, err = x509.ParseECPrivateKey(b.Bytes)
		default:
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		if s, ok := k.(crypto.Signer); ok {
			return s, nil
		}
	}
	return nil, fmt.Errorf("%s: no unencrypted private key", path)
}

func day(t time.Time) string { return t.UTC().Format("2006-01-02") }

// RotateCA replaces the CA and re-signs every certificate of the PKI with the new one, keeping
// keys and names (also those signed from a CSR: the certificate carries the public key).
func (p *PKI) RotateCA(keyType string) error {
	if err := p.load(); err != nil {
		return err
	}
	files, _ := filepath.Glob(p.path("*.crt"))
	dir := p.path(filepath.Join("archive", fmt.Sprintf("ca-%x", p.ca.SerialNumber)))
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	for _, f := range []string{"ca.crt", "ca.key", "ca.crl"} {
		if exists(p.path(f)) {
			if err := os.Rename(p.path(f), filepath.Join(dir, f)); err != nil {
				return err
			}
		}
	}
	p.Out("old CA moved to %s\n", dir)
	p.ca, p.caKey = nil, nil
	if err := p.Init(keyType); err != nil {
		return err
	}
	for _, f := range files {
		if base := strings.TrimSuffix(filepath.Base(f), ".crt"); base != "ca" {
			if err := p.reissue(base, base, func(*spec) {}, false); err != nil {
				return err
			}
		}
	}
	p.Out("every device must now trust the new ca.crt and import its new certificate\n")
	return nil
}

// SignCSR issues <name>.crt for a key that stays on the device.
func (p *PKI) SignCSR(file, name, cn string, server bool, dns []string, ips []net.IP) error {
	raw, err := os.ReadFile(file)
	if err != nil {
		return err
	}
	if blk, _ := pem.Decode(raw); blk != nil {
		raw = blk.Bytes
	}
	r, err := x509.ParseCertificateRequest(raw)
	if err != nil {
		return fmt.Errorf("%s: %w", file, err)
	}
	if err := r.CheckSignature(); err != nil {
		return fmt.Errorf("%s: invalid signature: %w", file, err)
	}
	if why := keyProblem(r.PublicKey); why != "" {
		return fmt.Errorf("refusing %s: %s", file, why)
	}
	if name == "" {
		name = strings.TrimSuffix(filepath.Base(file), filepath.Ext(file))
	}
	if name == "ca" || name == "." || name == ".." || strings.ContainsAny(name, `/\`) {
		return fmt.Errorf("--name %q: a file name in the PKI, not ca", name)
	}
	s := spec{subject: r.Subject, dns: dedupe(append(r.DNSNames, dns...)), ips: dedupeIP(append(r.IPAddresses, ips...)), server: server, pub: r.PublicKey}
	if cn != "" {
		s.subject.CommonName = cn
	}
	if err := p.ensureCA(); err != nil {
		return err
	}
	c, err := p.sign(s)
	if err != nil {
		return err
	}
	if err := p.retire(name, false, 4); err != nil {
		return err
	}
	for _, ext := range []string{".key", ".enc.key", ".p12"} {
		_ = os.Remove(p.path(name + ext)) // a key from an earlier issue no longer matches
	}
	if err := p.save(name, c, nil); err != nil {
		return err
	}
	p.Out("%s issued from %s: %s\n  on the device: trust ca.crt, then import %s\n", name, filepath.Base(file), summary(c), p.path(name+".crt"))
	return nil
}

// PSK prints the TLS-PSK key of identity, adding a random one to psk.txt if it has none.
func (p *PKI) PSK(id string) error {
	if id == "" || strings.ContainsAny(id, ": \t\n") {
		return errors.New("PSK identity: non-empty, without ':' or spaces")
	}
	b, _ := os.ReadFile(p.path("psk.txt"))
	for _, line := range strings.Split(string(b), "\n") {
		if k, ok := strings.CutPrefix(line, id+":"); ok {
			p.Out("psk %s kept\n  on the device: identity %s, key (hex) %s\n", id, id, k)
			return nil
		}
	}
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	if err := os.MkdirAll(p.Dir, 0o755); err != nil {
		return err
	}
	f, err := os.OpenFile(p.path("psk.txt"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	line := id + ":" + fmt.Sprintf("%x", key)
	if _, err := fmt.Fprintln(f, line); err != nil {
		return err
	}
	p.Out("psk %s new\n  on the device: identity %s, key (hex) %x\n", id, id, key)
	return f.Close()
}

// Export writes <name>.enc.key and <name>.p12 with the current password and P12 format; to
// another directory also ca.crt, <name>.crt and <name>.key: everything a device imports.
func (p *PKI) Export(name, out string) error {
	if err := p.load(); err != nil {
		return err
	}
	base, err := p.resolve(name)
	if err != nil {
		return err
	}
	if base == "ca" {
		return errors.New("the CA key never leaves the PKI: devices need only ca.crt")
	}
	c, _ := p.cert(base)
	key, err := readKey(p.path(base + ".key"))
	if err != nil {
		return fmt.Errorf("%s: no key here (signed from a CSR: the key is on the device)", base)
	}
	if out == "" {
		out = p.Dir
	}
	if err := os.MkdirAll(out, 0o700); err != nil {
		return err
	}
	if filepath.Clean(out) != filepath.Clean(p.Dir) {
		for _, f := range []string{"ca.crt", base + ".crt", base + ".key"} {
			b, err := os.ReadFile(p.path(f))
			if err != nil {
				return err
			}
			mode := os.FileMode(0o644)
			if strings.HasSuffix(f, ".key") {
				mode = 0o600
			}
			if err := os.WriteFile(filepath.Join(out, f), b, mode); err != nil {
				return err
			}
		}
	}
	if err := p.export(out, base, c, key, true); err != nil {
		return err
	}
	p.Out("%s: ca.crt, %s.crt, %s.key, %s.enc.key, %s.p12 (%s) in %s, password %q\n", base, base, base, base, base, p.P12, out, p.Pass)
	return nil
}

func dedupe(s []string) []string {
	var out []string
	for _, v := range s {
		if v != "" && !slices.Contains(out, v) {
			out = append(out, v)
		}
	}
	return out
}

func dedupeIP(s []net.IP) []net.IP {
	var out []net.IP
	for _, ip := range s {
		if !slices.ContainsFunc(out, ip.Equal) {
			out = append(out, ip)
		}
	}
	return out
}
