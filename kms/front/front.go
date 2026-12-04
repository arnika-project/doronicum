// Package front terminates TLS inside doronicum, as an alternative to a reverse proxy such as
// caddy/Caddyfile.mtls. Each listener forwards the caller's TLS identity in X-Client-Subject,
// as the proxy does, so the protocol handlers work the same either way.
//
//   - SAE: ETSI GS QKD 014 and SKIP, TLS 1.2/1.3 with client certificates (the CN is the SAE ID);
//     SAEX serves the same with tlsx instead of crypto/tls (TLS_IMPL=tlsx, -tags tlsx)
//   - Interop: ETSI GS QKD 020 §4.3, TLS 1.3 with client certificates (the CN is the KME ID)
//   - PSK: SKIP over TLS-PSK, only in builds with -tags tlsx (tlsx.go)
package front

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"path"
	"strings"
	"time"

	"github.com/arnika-project/doronicum/kms"
)

// SAE serves h with mutual TLS on addr: ETSI 014 and SKIP, not the KME-internal paths.
func SAE(addr, cert, key, ca string, h http.Handler) (func() error, error) {
	return mtls(addr, cert, key, ca, tls.VersionTLS12, saePath, h)
}

// Interop serves h with mutual TLS 1.3 on addr: ETSI GS QKD 020 only.
func Interop(addr, cert, key, ca string, h http.Handler) (func() error, error) {
	return mtls(addr, cert, key, ca, tls.VersionTLS13, func(p string) bool { return strings.HasPrefix(p, "/kmapi/") }, h)
}

func saePath(p string) bool {
	return !strings.HasPrefix(p, "/link/") && !strings.HasPrefix(p, "/kmapi/")
}

func mtls(addr, cert, key, ca string, minVersion uint16, allow func(string) bool, h http.Handler) (func() error, error) {
	pair, err := tls.LoadX509KeyPair(cert, key) // the whole chain in cert is sent: leaf + CA
	if err != nil {
		return nil, fmt.Errorf("TLS_CERT/TLS_KEY: %w", err)
	}
	if minVersion < tls.VersionTLS13 {
		warnMLDSA(cert, addr, pair.Leaf)
	}
	pool, err := loadCA(ca)
	if err != nil {
		return nil, err
	}
	srv := server(addr, allow, h, func(r *http.Request) (string, string) {
		s := r.TLS
		if s == nil || len(s.PeerCertificates) == 0 {
			return "", ""
		}
		return s.PeerCertificates[0].Subject.String(), tls.VersionName(s.Version) + " " + tls.CipherSuiteName(s.CipherSuite) + " " + s.CurveID.String()
	})
	srv.TLSConfig = &tls.Config{
		MinVersion:   minVersion,
		Certificates: []tls.Certificate{pair},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    pool,
		// TLS 1.2: forward secrecy and AEAD only (TLS 1.3 suites are not configurable).
		CipherSuites: []uint16{
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256, tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
		},
		// ML-KEM groups enabled (crypto/tls prefers them itself); P-384/P-521 too: the only groups of some hardened clients.
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024, tls.MLKEM1024, tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521},
	}
	return func() error { return srv.ListenAndServeTLS("", "") }, nil
}

// warnMLDSA logs that an ML-DSA certificate fails TLS 1.2 clients on a listener that allows TLS 1.2.
func warnMLDSA(cert, addr string, leaf *x509.Certificate) {
	if leaf != nil && leaf.PublicKeyAlgorithm == x509.MLDSA {
		log.Printf("[WARN] TLS_CERT %s: ML-DSA works in TLS 1.3 only; TLS 1.2 clients on %s fail the handshake", cert, addr)
	}
}

func loadCA(ca string) (*x509.CertPool, error) {
	pem, err := os.ReadFile(ca)
	if err != nil {
		return nil, fmt.Errorf("TLS_CA: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("TLS_CA: no certificates in %s", ca)
	}
	return pool, nil
}

// server wraps h for one listener: only the paths allow accepts (others get the JSON 404), the
// caller's identity from peer (subject, TLS parameters) in X-Client-Subject, replacing any value
// the client sent, and no client-sent X-Forwarded-For (nothing in front of us).
func server(addr string, allow func(string) bool, h http.Handler, peer func(*http.Request) (string, string)) *http.Server {
	notFound := kms.Serve(func(*http.Request) string { return "" }, kms.NotFound)
	return &http.Server{
		Addr:              addr,
		ReadHeaderTimeout: 10 * time.Second, // no WriteTimeout: FREEZE holds requests open on purpose
		IdleTimeout:       2 * time.Minute,
		ErrorLog:          log.New(log.Writer(), "[TLS] ", log.Flags()|log.Lmsgprefix), // handshake errors
		ConnContext:       func(ctx context.Context, c net.Conn) context.Context { return context.WithValue(ctx, connKey{}, c) },
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			r.Header.Del("X-Forwarded-For")
			r.Header.Del("X-Client-Subject")
			subject, params := peer(r)
			if subject != "" {
				r.Header.Set("X-Client-Subject", subject)
			}
			if kms.Debug {
				log.Printf("[DEBUG] [TLS] %s from %s [%s]", params, r.RemoteAddr, subject)
			}
			if !allow(path.Clean(r.URL.Path)) {
				notFound(w, r)
				return
			}
			h.ServeHTTP(w, r)
		}),
	}
}

type connKey struct{}
