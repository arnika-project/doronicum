//go:build tlsx

package front

import (
	"bufio"
	"context"
	"crypto"
	"crypto/fips140"
	"encoding/hex"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"

	"github.com/cB-Sigma/tlsx"

	"github.com/arnika-project/doronicum/kms"
)

// TLSX reports whether this build has tlsx (go build -tags tlsx): TLS-PSK and SAEX.
const TLSX = true

// PSK serves h with TLS-PSK on addr: SKIP only (ETSI 014 needs certificates). The keys come from
// file, one "identity:hexkey" per line; the identity is the client's X-Client-Subject "PSK=<id>".
//
// Offered, after SKIP Table 1: TLS 1.2 DHE_PSK with AES-256 (CBC-SHA384 and CBC-SHA as listed,
// GCM-SHA384 when the client prefers it) on the RFC 7919 groups; TLS 1.3 with an external PSK,
// TLS_AES_256_GCM_SHA384 and (EC)DHE.
func PSK(addr, file string, h http.Handler) (func() error, error) {
	if fips140.Enabled() {
		return nil, errFIPS("PSK_LISTEN")
	}
	keys, err := loadPSKs(file)
	if err != nil {
		return nil, err
	}
	cfg := &tlsx.Config{
		MinVersion: tlsx.VersionTLS12,
		CipherSuites: []uint16{
			tlsx.TLS_DHE_PSK_WITH_AES_256_GCM_SHA384,
			tlsx.TLS_DHE_PSK_WITH_AES_256_CBC_SHA384,
			tlsx.TLS_DHE_PSK_WITH_AES_256_CBC_SHA,
		},
		CurvePreferences: []tlsx.CurveID{tlsx.X25519MLKEM768, tlsx.SecP256r1MLKEM768, tlsx.SecP384r1MLKEM1024, tlsx.MLKEM1024,
			tlsx.X25519, tlsx.CurveP256, tlsx.CurveP384,
			tlsx.CurveP521, tlsx.FFDHE2048, tlsx.FFDHE3072, tlsx.FFDHE4096},
		Ext: tlsx.ConfigExt{CipherSuitesTLS13: []uint16{tlsx.TLS_AES_256_GCM_SHA384}, PSK: &tlsx.PSKConfig{
			TLS13: true,
			Hash:  crypto.SHA384, // TLS_AES_256_GCM_SHA384 (SKIP Table 1)
			Lookup: func(_ context.Context, id []byte) ([]byte, error) {
				return keys[string(id)], nil // nil: unknown identity, the handshake fails with an alert
			},
		}},
		GetConfigForClient: func(chi *tlsx.ClientHelloInfo) (*tlsx.Config, error) {
			if kms.Debug { // which suites and groups a client offers: the first thing to check with a new device
				names := make([]string, len(chi.CipherSuites))
				for i, s := range chi.CipherSuites {
					names[i] = tlsx.CipherSuiteName(s)
				}
				log.Printf("[DEBUG] [TLS] PSK ClientHello from %s: suites=%v groups=%v", chi.Conn.RemoteAddr(), names, chi.SupportedCurves)
			}
			return nil, nil
		},
	}
	return serve(addr, cfg, skipPath, h), nil
}

// SAEX is SAE served by tlsx instead of crypto/tls (TLS_IMPL=tlsx): the same versions, suites,
// groups and client certificate check, so a device can be tested against either implementation.
func SAEX(addr, cert, key, ca string, h http.Handler) (func() error, error) {
	if fips140.Enabled() {
		return nil, errFIPS("TLS_IMPL=tlsx")
	}
	pair, err := tlsx.LoadX509KeyPair(cert, key)
	if err != nil {
		return nil, fmt.Errorf("TLS_CERT/TLS_KEY: %w", err)
	}
	warnMLDSA(cert, addr, pair.Leaf)
	pool, err := loadCA(ca)
	if err != nil {
		return nil, err
	}
	cfg := &tlsx.Config{
		MinVersion:   tlsx.VersionTLS12,
		Certificates: []tlsx.Certificate{pair},
		ClientAuth:   tlsx.RequireAndVerifyClientCert,
		ClientCAs:    pool,
		CipherSuites: []uint16{ // as mtls in front.go
			tlsx.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, tlsx.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			tlsx.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, tlsx.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			tlsx.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256, tlsx.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
		},
		CurvePreferences: []tlsx.CurveID{tlsx.X25519MLKEM768, tlsx.SecP256r1MLKEM768, tlsx.SecP384r1MLKEM1024, tlsx.MLKEM1024,
			tlsx.X25519, tlsx.CurveP256, tlsx.CurveP384, tlsx.CurveP521},
	}
	return serve(addr, cfg, saePath, h), nil
}

// tlsx cannot use the FIPS module's TLS GCM and KDFs: its handshakes would panic in FIPS mode.
func errFIPS(setting string) error {
	return fmt.Errorf("%s: tlsx is not FIPS 140-3 capable; unset it in FIPS mode", setting)
}

// serve runs h on addr over tlsx; the caller is the client certificate subject or the PSK identity.
func serve(addr string, cfg *tlsx.Config, allow func(string) bool, h http.Handler) func() error {
	srv := server(addr, allow, h, func(r *http.Request) (string, string) {
		c, ok := r.Context().Value(connKey{}).(*tlsxConn)
		if !ok {
			return "", ""
		}
		s := c.ConnectionState()
		params := tlsx.VersionName(s.Version) + " " + tlsx.CipherSuiteName(s.CipherSuite) + " " + s.CurveID.String()
		if len(s.PeerCertificates) > 0 {
			return s.PeerCertificates[0].Subject.String(), params
		}
		return fmt.Sprintf("PSK=%q", s.Ext.PSKIdentity), params
	})
	return func() error {
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			return err
		}
		return srv.Serve(tlsxListener{ln, cfg})
	}
}

func skipPath(p string) bool {
	return p == "/capabilities" || p == "/key" || strings.HasPrefix(p, "/key/") || p == "/entropy"
}

// loadPSKs reads "identity:hexkey" lines; blank lines and # comments are skipped.
func loadPSKs(file string) (map[string][]byte, error) {
	f, err := os.Open(file)
	if err != nil {
		return nil, fmt.Errorf("PSK_FILE: %w", err)
	}
	defer func() { _ = f.Close() }()
	keys := map[string][]byte{}
	sc := bufio.NewScanner(f)
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		i := strings.LastIndex(line, ":")
		if i < 0 {
			return nil, fmt.Errorf("PSK_FILE %s:%d: want identity:hexkey", file, n)
		}
		id, key := line[:i], line[i+1:]
		k, err := hex.DecodeString(key)
		if err != nil || len(k) == 0 {
			return nil, fmt.Errorf("PSK_FILE %s:%d: key of %q is not hex", file, n, id)
		}
		if len(k) < 16 {
			log.Printf("[WARN] PSK_FILE %s:%d: key of %q has %d bytes; use 32 random bytes (openssl rand -hex 32) outside the lab", file, n, id, len(k))
		}
		keys[id] = k
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("PSK_FILE: %w", err)
	}
	if len(keys) == 0 {
		return nil, fmt.Errorf("PSK_FILE %s: no keys", file)
	}
	return keys, nil
}

type tlsxListener struct {
	net.Listener
	cfg *tlsx.Config
}

func (l tlsxListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &tlsxConn{Conn: tlsx.Server(c, l.cfg)}, nil
}

// tlsxConn logs a failed handshake: net/http logs that only for crypto/tls connections.
type tlsxConn struct {
	*tlsx.Conn
	once sync.Once
}

func (c *tlsxConn) Read(b []byte) (int, error) {
	c.once.Do(func() {
		if err := c.Handshake(); err != nil {
			log.Printf("[TLS] http: TLS handshake error from %s: %v", c.RemoteAddr(), err)
		}
	})
	return c.Conn.Read(b)
}
