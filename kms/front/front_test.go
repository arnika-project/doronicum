package front

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// pki writes a CA, a server cert for 127.0.0.1 (leaf + CA) and returns their paths and a client
// cert with the subject the PKI script issues.
func pki(t *testing.T) (dir string, pool *x509.CertPool, client tls.Certificate) {
	t.Helper()
	dir = t.TempDir()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, _ := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	ca, _ := x509.ParseCertificate(caDER)
	pool = x509.NewCertPool()
	pool.AddCert(ca)

	leaf := func(serial int64, cn string, usage x509.ExtKeyUsage) ([]byte, *ecdsa.PrivateKey) {
		key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(serial),
			Subject:   pkix.Name{CommonName: cn, OrganizationalUnit: []string{"KMS"}, Organization: []string{"doronicum"}},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage},
			IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		return der, key
	}
	write := func(name, typ string, der []byte) {
		f, _ := os.OpenFile(filepath.Join(dir, name), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		defer func() { _ = f.Close() }()
		_ = pem.Encode(f, &pem.Block{Type: typ, Bytes: der})
	}
	srvDER, srvKey := leaf(2, "kme-a", x509.ExtKeyUsageServerAuth)
	srvKeyDER, _ := x509.MarshalPKCS8PrivateKey(srvKey)
	write("server.crt", "CERTIFICATE", srvDER)
	write("server.crt", "CERTIFICATE", caDER)
	write("server.key", "PRIVATE KEY", srvKeyDER)
	write("ca.crt", "CERTIFICATE", caDER)

	cliDER, cliKey := leaf(3, "sae-a", x509.ExtKeyUsageClientAuth)
	return dir, pool, tls.Certificate{Certificate: [][]byte{cliDER}, PrivateKey: cliKey}
}

// start runs a listener from SAE/Interop/PSK on a free port and returns its address.
func start(t *testing.T, listen func(addr string) (func() error, error)) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	serve, err := listen(addr)
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = serve() }()
	for range 50 {
		if c, err := net.Dial("tcp", addr); err == nil {
			_ = c.Close()
			return addr
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("listener on %s did not come up", addr)
	return ""
}

// echo answers with the headers the protocol handlers would see.
var echo = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
	_, _ = io.WriteString(w, "subject="+r.Header.Get("X-Client-Subject")+" xff="+r.Header.Get("X-Forwarded-For"))
})

func get(t *testing.T, c *http.Client, url string) (int, string) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, url, nil)
	req.Header.Set("X-Client-Subject", "CN=spoofed")
	req.Header.Set("X-Forwarded-For", "10.6.6.6")
	resp, err := c.Do(req)
	if err != nil {
		t.Fatalf("GET %s: %v", url, err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body)
}

func client(cfg *tls.Config) *http.Client {
	return &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: cfg}}
}

func TestSAE(t *testing.T) { testSAE(t, SAE) }

// testSAE checks an SAE listener (SAE, or SAEX with tlsx) with a crypto/tls client.
func testSAE(t *testing.T, sae func(addr, cert, key, ca string, h http.Handler) (func() error, error)) {
	dir, pool, cert := pki(t)
	f := func(n string) string { return filepath.Join(dir, n) }
	addr := start(t, func(a string) (func() error, error) {
		return sae(a, f("server.crt"), f("server.key"), f("ca.crt"), echo)
	})
	base := "https://" + addr
	c := client(&tls.Config{RootCAs: pool, Certificates: []tls.Certificate{cert}})

	// The subject as caddy/Caddyfile.mtls forwards it; client-sent headers are replaced.
	if code, body := get(t, c, base+"/api/v1/keys/sae-b/status"); code != 200 || body != "subject=CN=sae-a,OU=KMS,O=doronicum xff=" {
		t.Errorf("ETSI 014: %d %q", code, body)
	}
	if code, _ := get(t, c, base+"/capabilities"); code != 200 {
		t.Errorf("SKIP: %d", code)
	}
	for _, p := range []string{"/link/v1/keys", "/kmapi/v1/ext_keys", "/api/../link/v1/keys"} {
		if code, body := get(t, c, base+p); code != 404 || strings.Contains(body, "subject=") {
			t.Errorf("%s: %d %q, want the JSON 404", p, code, body)
		}
	}
	// TLS 1.2 is offered (some devices have nothing newer); a client without a certificate is refused.
	c12 := client(&tls.Config{RootCAs: pool, Certificates: []tls.Certificate{cert}, MaxVersion: tls.VersionTLS12})
	if code, _ := get(t, c12, base+"/capabilities"); code != 200 {
		t.Errorf("TLS 1.2: %d", code)
	}
	if _, err := client(&tls.Config{RootCAs: pool}).Get(base + "/capabilities"); err == nil {
		t.Error("client without certificate accepted")
	}
	// Clients that offer a single post-quantum group (CNSA 2.0: P-384 or pure ML-KEM-1024).
	for _, g := range []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024, tls.MLKEM1024} {
		if code, _ := get(t, client(&tls.Config{RootCAs: pool, Certificates: []tls.Certificate{cert}, CurvePreferences: []tls.CurveID{g}}), base+"/capabilities"); code != 200 {
			t.Errorf("%s: %d", g, code)
		}
	}
}

func TestInterop(t *testing.T) {
	dir, pool, cert := pki(t)
	f := func(n string) string { return filepath.Join(dir, n) }
	addr := start(t, func(a string) (func() error, error) {
		return Interop(a, f("server.crt"), f("server.key"), f("ca.crt"), echo)
	})
	base := "https://" + addr
	c := client(&tls.Config{RootCAs: pool, Certificates: []tls.Certificate{cert}})
	if code, body := get(t, c, base+"/kmapi/v1/ext_keys"); code != 200 || !strings.HasPrefix(body, "subject=CN=sae-a,") {
		t.Errorf("ETSI 020: %d %q", code, body)
	}
	for _, p := range []string{"/api/v1/keys/sae-b/status", "/capabilities", "/link/v1/keys"} {
		if code, _ := get(t, c, base+p); code != 404 {
			t.Errorf("%s: %d, want 404", p, code)
		}
	}
	c12 := client(&tls.Config{RootCAs: pool, Certificates: []tls.Certificate{cert}, MaxVersion: tls.VersionTLS12})
	if _, err := c12.Get(base + "/kmapi/v1/ext_keys"); err == nil {
		t.Error("TLS 1.2 accepted on the ETSI 020 port (§4.3: TLS 1.3)")
	}
}

func TestMissingFiles(t *testing.T) {
	if _, err := SAE("127.0.0.1:0", "nope.crt", "nope.key", "nope.crt", echo); err == nil {
		t.Error("missing certificate accepted")
	}
}
