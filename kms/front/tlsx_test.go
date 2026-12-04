//go:build tlsx

package front

import (
	"context"
	"crypto"
	"crypto/fips140"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/cB-Sigma/tlsx"
)

const pskHex = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"

func pskClient(identity string, key []byte, base *tlsx.Config) *http.Client {
	cfg := base.Clone()
	cfg.ServerName = "kme-a" // required by the client API, no certificate is checked
	cfg.Ext.PSK = &tlsx.PSKConfig{Identity: []byte(identity), Key: key, TLS13: true, Hash: crypto.SHA384}
	return &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
		DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			raw, err := (&net.Dialer{}).DialContext(ctx, network, addr)
			if err != nil {
				return nil, err
			}
			c := tlsx.Client(raw, cfg)
			if err := c.HandshakeContext(ctx); err != nil {
				_ = raw.Close()
				return nil, err
			}
			return c, nil
		},
	}}
}

func TestPSK(t *testing.T) {
	file := filepath.Join(t.TempDir(), "psk.txt")
	if err := os.WriteFile(file, []byte("# identity:hexkey\nrouter-1:"+pskHex+"\n\nshort:c0ffee\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if fips140.Enabled() {
		if _, err := PSK("127.0.0.1:0", file, echo); err == nil {
			t.Fatal("TLS-PSK started in FIPS mode")
		}
		t.Skip("FIPS mode: TLS-PSK refused, as it should be")
	}
	addr := start(t, func(a string) (func() error, error) { return PSK(a, file, echo) })
	base := "https://" + addr
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i)
	}

	for _, tc := range []struct {
		name string
		cfg  *tlsx.Config
	}{
		{"TLS 1.2 DHE_PSK AES-256-CBC-SHA384", &tlsx.Config{MaxVersion: tlsx.VersionTLS12,
			CipherSuites: []uint16{tlsx.TLS_DHE_PSK_WITH_AES_256_CBC_SHA384}, CurvePreferences: []tlsx.CurveID{tlsx.FFDHE2048}}},
		{"TLS 1.2 DHE_PSK AES-256-CBC-SHA", &tlsx.Config{MaxVersion: tlsx.VersionTLS12,
			CipherSuites: []uint16{tlsx.TLS_DHE_PSK_WITH_AES_256_CBC_SHA}, CurvePreferences: []tlsx.CurveID{tlsx.FFDHE2048}}},
		{"TLS 1.3 external PSK", &tlsx.Config{MinVersion: tlsx.VersionTLS13}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := pskClient("router-1", key, tc.cfg)
			resp, err := c.Get(base + "/capabilities")
			if err != nil {
				t.Fatal(err)
			}
			body, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode != 200 || string(body) != `subject=PSK="router-1" xff=` {
				t.Errorf("%d %q", resp.StatusCode, body)
			}
		})
	}

	tls12 := &tlsx.Config{MaxVersion: tlsx.VersionTLS12, CipherSuites: []uint16{tlsx.TLS_DHE_PSK_WITH_AES_256_CBC_SHA384},
		CurvePreferences: []tlsx.CurveID{tlsx.FFDHE2048}}
	c := pskClient("router-1", key, tls12)
	if resp, err := c.Get(base + "/api/v1/keys/sae-b/status"); err != nil || resp.StatusCode != 404 {
		t.Errorf("ETSI 014 over PSK: %v %v, want 404 (certificates only)", resp, err)
	}
	wrong := append([]byte{}, key...)
	wrong[0] ^= 1
	for name, c := range map[string]*http.Client{
		"wrong key":        pskClient("router-1", wrong, tls12),
		"unknown identity": pskClient("router-2", key, tls12),
	} {
		if _, err := c.Get(base + "/capabilities"); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestSAEX(t *testing.T) {
	if fips140.Enabled() {
		if _, err := SAEX("127.0.0.1:0", "x.crt", "x.key", "ca.crt", echo); err == nil {
			t.Fatal("tlsx started in FIPS mode")
		}
		t.Skip("FIPS mode: tlsx refused, as it should be")
	}
	testSAE(t, SAEX)
}

func TestLoadPSKs(t *testing.T) {
	dir := t.TempDir()
	for name, content := range map[string]string{
		"no colon": "router-1 " + pskHex,
		"not hex":  "router-1:xyz",
		"empty":    "# nothing\n",
	} {
		file := filepath.Join(dir, "psk")
		_ = os.WriteFile(file, []byte(content), 0o600)
		if _, err := loadPSKs(file); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	file := filepath.Join(dir, "ok")
	_ = os.WriteFile(file, []byte("id:with:colon:"+pskHex+"\n"), 0o600)
	if keys, err := loadPSKs(file); err != nil || len(keys["id:with:colon"]) != 32 {
		t.Errorf("identity with colons: %v %v", keys, err)
	}
}
