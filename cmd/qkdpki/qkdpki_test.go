package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/fips140"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cB-Sigma/tlsx"
	"software.sslmate.com/src/go-pkcs12"
)

// The tool writes what devices import: 3DES .p12 bundles and SHA-1 key identifiers, outside
// FIPS 140-3. doronicum's own tests run in FIPS-only mode too; these do not apply there.
func TestMain(m *testing.M) {
	if fips140.Enabled() {
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func rsaKey(bits int) (*rsa.PrivateKey, error) { return rsa.GenerateKey(rand.Reader, bits) }

// qk runs qkdpki on dir and returns its output; want is the expected exit code.
func qk(t *testing.T, dir string, want int, args ...string) string {
	t.Helper()
	var out, errOut bytes.Buffer
	if rc := run(append(args, "--dir", dir), &out, &errOut); rc != want {
		t.Fatalf("qkdpki %v: exit %d, want %d\n%s%s", args, rc, want, out.String(), errOut.String())
	}
	return out.String() + errOut.String()
}

func load(t *testing.T, dir, base string) *x509.Certificate {
	t.Helper()
	certs, err := readCerts(filepath.Join(dir, base+".crt"))
	if err != nil {
		t.Fatal(err)
	}
	return certs[0]
}

func TestLifecycle(t *testing.T) {
	dir := t.TempDir()
	qk(t, dir, 0, "server", "kme-a", "--ip", "10.0.0.11")
	qk(t, dir, 0, "client", "sae-a")
	srv := load(t, dir, "server-kme-a")
	if srv.Subject.CommonName != "kme-a" || !slices.Equal(srv.DNSNames, []string{"kme-a", "localhost"}) || len(srv.IPAddresses) != 2 {
		t.Fatalf("server names: %s", summary(srv))
	}

	// kept while the names are the same: clients may pin it
	if out := qk(t, dir, 0, "server", "kme-a", "--ip", "10.0.0.11"); !strings.Contains(out, "kept") {
		t.Fatal(out)
	}
	if load(t, dir, "server-kme-a").SerialNumber.Cmp(srv.SerialNumber) != 0 {
		t.Fatal("a valid server certificate with the same names was re-issued")
	}

	// re-IP keeps the key, supersedes the old certificate
	qk(t, dir, 0, "update", "kme-a", "--ip", "10.1.0.11", "--rm-ip", "10.0.0.11", "--dns", "kme-a.lab")
	moved := load(t, dir, "server-kme-a")
	if !samePublic(moved.PublicKey, srv.PublicKey) || ipStrings(moved.IPAddresses)[1] != "10.1.0.11" || !slices.Contains(moved.DNSNames, "kme-a.lab") {
		t.Fatalf("update: %s", summary(moved))
	}
	p := &PKI{Dir: dir}
	_ = p.load()
	if r, why := p.revoked(srv); !r || why != reasons["superseded"] {
		t.Fatal("the replaced certificate is not in ca.crl as superseded")
	}

	// CN = the address: also an IP SAN
	qk(t, dir, 0, "update", "kme-a", "--cn", "10.1.0.11")
	if c := load(t, dir, "server-kme-a"); c.Subject.CommonName != "10.1.0.11" || !slices.Contains(c.DNSNames, "kme-a") {
		t.Fatalf("CN as address: %s", summary(c))
	}

	// rename: CN and files
	qk(t, dir, 0, "rename", "sae-a", "sae-x")
	if exists(filepath.Join(dir, "client-sae-a.crt")) || load(t, dir, "client-sae-x").Subject.CommonName != "sae-x" {
		t.Fatal("rename")
	}
	key, c, cas, err := pkcs12.DecodeChain(must(os.ReadFile(filepath.Join(dir, "client-sae-x.p12"))), "changeme")
	if err != nil || c.Subject.CommonName != "sae-x" || len(cas) != 1 || !cas[0].IsCA || key == nil {
		t.Fatalf("p12: %v", err)
	}

	// revoke archives and lists
	gone := load(t, dir, "client-sae-x")
	qk(t, dir, 0, "revoke", "sae-x", "--reason", "keyCompromise")
	if r, why := p.revoked(gone); !r || why != 1 || exists(filepath.Join(dir, "client-sae-x.crt")) {
		t.Fatal("revoke")
	}
	if out := qk(t, dir, 1, "check", filepath.Join(dir, "archive", "client-sae-x-"+gone.SerialNumber.Text(16), "client-sae-x.crt")); !strings.Contains(out, "revoked") {
		t.Fatal(out)
	}

	if out := qk(t, dir, 0, "check"); strings.Contains(out, "FAIL") {
		t.Fatal(out)
	}

	// rotate-ca: every certificate re-signed by the new CA, keys kept
	before := load(t, dir, "server-kme-a")
	qk(t, dir, 0, "rotate-ca")
	after := load(t, dir, "server-kme-a")
	if !samePublic(after.PublicKey, before.PublicKey) || after.CheckSignatureFrom(load(t, dir, "ca")) != nil {
		t.Fatal("rotate-ca")
	}
}

func TestSignCSR(t *testing.T) {
	dir := t.TempDir()
	csr := func(name string, bits int) string {
		var der []byte
		if bits == 0 {
			k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			der, _ = x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "router1"}, DNSNames: []string{"router1.lab"}}, k)
		} else {
			k, _ := newKey("rsa2048")
			if bits == 1024 {
				k, _ = rsaKey(1024)
			}
			der, _ = x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "weak"}}, k)
		}
		f := filepath.Join(t.TempDir(), name)
		_ = os.WriteFile(f, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}), 0o600)
		return f
	}
	qk(t, dir, 0, "sign", csr("router1.csr", 0), "--cn", "sae-c")
	if c := load(t, dir, "router1"); c.Subject.CommonName != "sae-c" || kind(c) != "client" || !slices.Contains(c.DNSNames, "router1.lab") {
		t.Fatalf("sign: %s", summary(c))
	}
	if out := qk(t, dir, 1, "sign", csr("weak.csr", 1024)); !strings.Contains(out, "minimum 2048") {
		t.Fatal(out)
	}
	// a key that is not here cannot be replaced, the certificate can be renewed
	qk(t, dir, 1, "update", "router1", "--new-key")
	qk(t, dir, 0, "renew", "router1")
}

func TestRemoteCheck(t *testing.T) {
	dir := t.TempDir()
	qk(t, dir, 0, "server", "kme-a")
	qk(t, dir, 0, "client", "sae-a")
	pair, err := tls.LoadX509KeyPair(filepath.Join(dir, "server-kme-a.crt"), filepath.Join(dir, "server-kme-a.key"))
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(load(t, dir, "ca"))
	srv := httptest.NewUnstartedServer(http.NotFoundHandler())
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{pair}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool}
	srv.StartTLS()
	defer srv.Close()
	addr := srv.Listener.Addr().String() // 127.0.0.1: in the SAN
	if out := qk(t, dir, 0, "check", addr, "--kme-id", "kme-a", "--client", "sae-a"); !strings.Contains(out, "OK") {
		t.Fatal(out)
	}
	if out := qk(t, dir, 1, "check", addr, "--kme-id", "kme-b"); !strings.Contains(out, "is not the KME ID") {
		t.Fatal(out)
	}
	if out := qk(t, dir, 0, "show", addr); !strings.Contains(out, "CN=kme-a") {
		t.Fatal(out)
	}

	// on an encryptor's host: only ca.crt and the encryptor's files, no PKI
	host := t.TempDir()
	for _, f := range []string{"ca.crt", "client-sae-a.crt", "client-sae-a.key", "client-sae-a.p12"} {
		if err := os.WriteFile(filepath.Join(host, f), must(os.ReadFile(filepath.Join(dir, f))), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	ca, crt, p12 := filepath.Join(host, "ca.crt"), filepath.Join(host, "client-sae-a.crt"), filepath.Join(host, "client-sae-a.p12")
	srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"CN":"` + r.TLS.PeerCertificates[0].Subject.CommonName + `"}`))
	})
	if out := qk(t, host, 0, "check", addr, "--ca", ca, "--client", crt, "--get", "/api/v1/keys/sae-b/status"); !strings.Contains(out, `200 OK {"CN":"sae-a"}`) {
		t.Fatal(out)
	}
	if out := qk(t, host, 0, "check", addr, "--ca", ca, "--client", p12, "--tls", "1.2", "--debug"); !strings.Contains(out, "TLS 1.2") || !strings.Contains(out, "[DEBUG] server asks for a client certificate") {
		t.Fatal(out)
	}
	if out := qk(t, host, 1, "check", addr, "--ca", ca, "--get", "/"); !strings.Contains(out, "none was given") || !strings.Contains(out, "FAIL") {
		t.Fatal(out) // mutual TLS without a client certificate: the request fails
	}
	if out := qk(t, host, 1, "check", addr, "--ca", ca, "--sni", "kme-b.lab"); !strings.Contains(out, "does not name kme-b.lab") {
		t.Fatal(out)
	}
	qk(t, host, 1, "check") // no PKI here: nothing to check without a target
}

// openssl must read what qkdpki writes: the encrypted PKCS#8 key and the legacy .p12.
func TestOpenSSLReads(t *testing.T) {
	if _, err := exec.LookPath("openssl"); err != nil {
		t.Skip("no openssl")
	}
	dir := t.TempDir()
	qk(t, dir, 0, "client", "sae-a", "--key", "ec384")
	for _, args := range [][]string{
		{"pkey", "-in", filepath.Join(dir, "client-sae-a.enc.key"), "-passin", "pass:changeme", "-noout"},
		{"pkcs12", "-in", filepath.Join(dir, "client-sae-a.p12"), "-passin", "pass:changeme", "-noout"},
		{"verify", "-CAfile", filepath.Join(dir, "ca.crt"), filepath.Join(dir, "client-sae-a.crt")},
		{"crl", "-in", filepath.Join(dir, "ca.crl"), "-CAfile", filepath.Join(dir, "ca.crt"), "-noout"},
	} {
		if out, err := exec.Command("openssl", args...).CombinedOutput(); err != nil {
			t.Errorf("openssl %v: %v\n%s", args, err, out)
		}
	}
}

func TestRefusals(t *testing.T) {
	dir := t.TempDir()
	qk(t, dir, 1, "server", "kme-a", "--ip", "not-an-ip")
	qk(t, dir, 1, "client", "sae-a", "--pass", "short")
	qk(t, dir, 1, "update", "nothing-here", "--ip", "10.0.0.1")
	qk(t, dir, 0, "client", "x")
	qk(t, dir, 0, "server", "x")
	if out := qk(t, dir, 1, "update", "x", "--ip", "10.0.0.1"); !strings.Contains(out, "ambiguous") {
		t.Fatal(out)
	}
	qk(t, dir, 1, "revoke", "ca")
	if out := qk(t, dir, 0, "psk", "r1"); !strings.Contains(out, "new") {
		t.Fatal(out)
	}
	if out := qk(t, dir, 0, "psk", "r1"); !strings.Contains(out, "kept") {
		t.Fatal(out)
	}
	a, b := qk(t, dir, 0, "rand"), qk(t, dir, 0, "rand", "16")
	if k, err := base64.StdEncoding.DecodeString(strings.TrimSpace(a)); err != nil || len(k) != 32 || len(a) != 45 {
		t.Fatalf("rand: %q", a)
	}
	if k, _ := base64.StdEncoding.DecodeString(strings.TrimSpace(b)); len(k) != 16 || a == qk(t, dir, 0, "rand") {
		t.Fatalf("rand 16: %q", b)
	}
	qk(t, dir, 1, "rand", "0")
	qk(t, dir, 1, "rand", "x")

	// the CA changes only with rotate-ca, and its key never leaves the PKI
	for _, args := range [][]string{{"renew", "ca"}, {"update", "ca", "--dns", "x.lab"}, {"rename", "ca", "y"}, {"export", "ca", "--out", t.TempDir()}} {
		qk(t, dir, 1, args...)
	}
	key := must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	csr := filepath.Join(t.TempDir(), "ca.csr")
	der := must(x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "z"}}, key))
	if err := os.WriteFile(csr, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	qk(t, dir, 1, "sign", csr)
	qk(t, dir, 1, "sign", csr, "--name", "../z")
	if load(t, dir, "ca").IsCA != true || !exists(filepath.Join(dir, "ca.key")) {
		t.Fatal("the CA was changed")
	}
	// a CSR over an existing client: its old key bundles go, nothing stale for a device to import
	qk(t, dir, 0, "sign", csr, "--name", "client-x")
	if exists(filepath.Join(dir, "client-x.p12")) || exists(filepath.Join(dir, "client-x.enc.key")) {
		t.Fatal("stale .p12/.enc.key after sign")
	}
	// TLS-PSK mode still checks local files against the CA
	qk(t, dir, 0, "check", "server-x", "--psk-identity", "r1")
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

// setup makes the default lab, and a second run changes nothing.
func TestSetup(t *testing.T) {
	dir := t.TempDir()
	qk(t, dir, 0, "setup")
	for _, f := range []string{"ca.crt", "ca.key", "ca.crl", "server-CONSA.crt", "server-kme-d.crt", "client-CONSB.p12",
		"client-sae-d.crt", "client-sae-a.enc.key", "client.crt", "client.p12"} {
		if !exists(filepath.Join(dir, f)) {
			t.Errorf("setup: no %s", f)
		}
	}
	if c := load(t, dir, "client"); c.Subject.CommonName != "SAE" {
		t.Errorf("shared client CN %s", c.Subject.CommonName)
	}
	before := load(t, dir, "client-sae-a").SerialNumber
	qk(t, dir, 0, "update", "kme-a", "--ip", "10.0.0.11")
	qk(t, dir, 0, "setup")
	if load(t, dir, "client-sae-a").SerialNumber.Cmp(before) != 0 || len(load(t, dir, "server-kme-a").IPAddresses) != 2 {
		t.Fatal("a second setup changed certificates")
	}
	qk(t, dir, 0, "setup", "kme-a=10.0.0.12,10.0.0.13", "psk:skip-client", "client:enc-a")
	if c := load(t, dir, "server-kme-a"); len(c.IPAddresses) != 3 || !exists(filepath.Join(dir, "client-enc-a.crt")) {
		t.Fatalf("setup args: %s", summary(c))
	}
	qk(t, dir, 1, "setup", "kme-a=not-an-ip")
	if out := qk(t, dir, 0, "check"); strings.Contains(out, "FAIL") {
		t.Fatal(out)
	}
}

// check over TLS-PSK, as doronicum's PSK_LISTEN offers it: TLS 1.2 DHE_PSK and TLS 1.3 with
// an external SHA-384 PSK; the key from psk.txt or --psk.
func TestCheckPSK(t *testing.T) {
	dir := t.TempDir()
	qk(t, dir, 0, "psk", "router-1")
	line := strings.TrimSpace(string(must(os.ReadFile(filepath.Join(dir, "psk.txt")))))
	key := must(hex.DecodeString(strings.TrimPrefix(line, "router-1:")))
	ln := must(net.Listen("tcp", "127.0.0.1:0"))
	cfg := &tlsx.Config{MinVersion: tlsx.VersionTLS12, CipherSuites: []uint16{tlsx.TLS_DHE_PSK_WITH_AES_256_CBC_SHA384},
		CurvePreferences: []tlsx.CurveID{tlsx.X25519, tlsx.FFDHE2048},
		Ext: tlsx.ConfigExt{CipherSuitesTLS13: []uint16{tlsx.TLS_AES_256_GCM_SHA384}, PSK: &tlsx.PSKConfig{TLS13: true, Hash: crypto.SHA384,
			Lookup: func(_ context.Context, id []byte) ([]byte, error) {
				if string(id) == "router-1" {
					return key, nil
				}
				return nil, nil
			}}}}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`{"ok":1}`)) }), ReadHeaderTimeout: time.Second}
	go func() { _ = srv.Serve(tlsx.NewListener(ln, cfg)) }()
	defer func() { _ = srv.Close() }()
	addr := ln.Addr().String()

	if out := qk(t, dir, 0, "check", addr, "--psk-identity", "router-1", "--tls", "1.2", "--get", "/capabilities"); !strings.Contains(out, "TLS-PSK TLS 1.2 TLS_DHE_PSK_WITH_AES_256_CBC_SHA384 FFDHE2048, identity router-1") || !strings.Contains(out, `200 OK {"ok":1}`) {
		t.Fatal(out)
	}
	host := t.TempDir() // on the device's host: no PKI, no CA, the key given
	if out := qk(t, host, 0, "check", addr, "--psk-identity", "router-1", "--psk", hex.EncodeToString(key)); !strings.Contains(out, "TLS-PSK TLS 1.3 TLS_AES_256_GCM_SHA384") {
		t.Fatal(out)
	}
	if out := qk(t, host, 1, "check", addr, "--psk-identity", "router-2", "--psk", hex.EncodeToString(key)); !strings.Contains(out, "FAIL") {
		t.Fatal(out) // unknown identity
	}
	if out := qk(t, dir, 1, "check", addr, "--psk-identity", "router-1", "--psk", "00ff"); !strings.Contains(out, "FAIL") {
		t.Fatal(out) // wrong key
	}
}

// A post-quantum PKI: ML-DSA CA and leaves, mutual TLS 1.3 with a hybrid ML-KEM group.
func TestMLDSA(t *testing.T) {
	dir := t.TempDir()
	qk(t, dir, 0, "init", "--key", "mldsa87")
	qk(t, dir, 0, "server", "kme-a", "--key", "mldsa65")
	qk(t, dir, 0, "client", "sae-a", "--key", "mldsa65")
	if c := load(t, dir, "server-kme-a"); c.SignatureAlgorithm != x509.MLDSA87 || keyDesc(c.PublicKey) != "ML-DSA-65" {
		t.Fatalf("server: %s, signed %s", keyDesc(c.PublicKey), c.SignatureAlgorithm)
	}
	if k, err := readKey(filepath.Join(dir, "client-sae-a.key")); err != nil {
		t.Fatal(err)
	} else if n, err := newKeyLike(k); err != nil || keyDesc(n.Public()) != "ML-DSA-65" {
		t.Fatalf("renewed key: %v %v", n, err) // a new key keeps the parameter set
	}
	pair, err := tls.LoadX509KeyPair(filepath.Join(dir, "server-kme-a.crt"), filepath.Join(dir, "server-kme-a.key"))
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(load(t, dir, "ca"))
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(r.TLS.CurveID.String()))
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{pair}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool,
		CurvePreferences: []tls.CurveID{tls.SecP384r1MLKEM1024}}
	srv.StartTLS()
	defer srv.Close()
	addr := srv.Listener.Addr().String()
	p12 := filepath.Join(dir, "client-sae-a.p12")
	if out := qk(t, dir, 0, "check", addr, "--client", p12, "--get", "/"); !strings.Contains(out, "TLS 1.3 TLS_AES_128_GCM_SHA256 SecP384r1MLKEM1024") {
		t.Fatal(out)
	}
	if out := qk(t, dir, 0, "check"); !strings.Contains(out, "ML-DSA-65 key: post-quantum, TLS 1.3 only") {
		t.Fatal(out)
	}
	if out := qk(t, dir, 1, "check", addr, "--client", "sae-a", "--tls", "1.2"); !strings.Contains(out, "FAIL") {
		t.Fatal(out) // ML-DSA is TLS 1.3 only
	}
}
