package main

import (
	"bufio"
	"context"
	"crypto"
	"crypto/fips140"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/cB-Sigma/tlsx"
)

// pskSuites are the TLS 1.2 PSK suites check offers, as openssl s_client -psk does: every
// DHE_PSK, ECDHE_PSK and PSK suite with AES, strongest first.
var pskSuites = []uint16{
	tlsx.TLS_DHE_PSK_WITH_AES_256_GCM_SHA384, tlsx.TLS_DHE_PSK_WITH_AES_256_CBC_SHA384, tlsx.TLS_DHE_PSK_WITH_AES_256_CBC_SHA,
	tlsx.TLS_ECDHE_PSK_WITH_AES_256_GCM_SHA384, tlsx.TLS_ECDHE_PSK_WITH_AES_256_CBC_SHA384, tlsx.TLS_ECDHE_PSK_WITH_AES_256_CBC_SHA,
	tlsx.TLS_PSK_WITH_AES_256_GCM_SHA384, tlsx.TLS_PSK_WITH_AES_256_CBC_SHA384, tlsx.TLS_PSK_WITH_AES_256_CBC_SHA,
	tlsx.TLS_DHE_PSK_WITH_AES_128_GCM_SHA256, tlsx.TLS_DHE_PSK_WITH_AES_128_CBC_SHA256, tlsx.TLS_DHE_PSK_WITH_AES_128_CBC_SHA,
	tlsx.TLS_ECDHE_PSK_WITH_AES_128_GCM_SHA256, tlsx.TLS_ECDHE_PSK_WITH_AES_128_CBC_SHA256, tlsx.TLS_ECDHE_PSK_WITH_AES_128_CBC_SHA,
	tlsx.TLS_PSK_WITH_AES_128_GCM_SHA256, tlsx.TLS_PSK_WITH_AES_128_CBC_SHA256, tlsx.TLS_PSK_WITH_AES_128_CBC_SHA,
}

// pskKey is the key of r.PSKIdentity: --psk (hex), else its line in psk.txt of the PKI.
func (p *PKI) pskKey(r Remote) ([]byte, error) {
	if r.PSK != "" {
		k, err := hex.DecodeString(r.PSK)
		if err != nil || len(k) == 0 {
			return nil, errors.New("--psk: the key in hex, e.g. 32 bytes from qkdpki psk <identity>")
		}
		return k, nil
	}
	f, err := os.Open(p.path("psk.txt"))
	if err != nil {
		return nil, fmt.Errorf("no --psk and %w", err)
	}
	defer func() { _ = f.Close() }()
	for sc := bufio.NewScanner(f); sc.Scan(); {
		if k, ok := strings.CutPrefix(strings.TrimSpace(sc.Text()), r.PSKIdentity+":"); ok {
			return hex.DecodeString(k)
		}
	}
	return nil, fmt.Errorf("no --psk, and %s has no identity %s (qkdpki psk %s)", p.path("psk.txt"), r.PSKIdentity, r.PSKIdentity)
}

func (r Remote) pskConfig(key []byte) (*tlsx.Config, error) {
	conf := &tlsx.Config{
		ServerName:         r.SNI,
		InsecureSkipVerify: true, //nolint:gosec // a PSK handshake has no certificate; one without the PSK fails below
		MinVersion:         tlsx.VersionTLS12,
		CipherSuites:       pskSuites,
		// DHE_PSK needs the RFC 7919 groups in supported_groups, ECDHE_PSK and TLS 1.3 the curves
		CurvePreferences: []tlsx.CurveID{tlsx.X25519MLKEM768, tlsx.SecP256r1MLKEM768, tlsx.SecP384r1MLKEM1024, tlsx.MLKEM1024,
			tlsx.X25519, tlsx.CurveP256, tlsx.CurveP384, tlsx.CurveP521,
			tlsx.FFDHE2048, tlsx.FFDHE3072, tlsx.FFDHE4096},
		// TLS 1.3: an external PSK with SHA-384, TLS_AES_256_GCM_SHA384 (SKIP Table 1, as doronicum)
		Ext: tlsx.ConfigExt{PSK: &tlsx.PSKConfig{Identity: []byte(r.PSKIdentity), Key: key, TLS13: true, Hash: crypto.SHA384}},
	}
	switch r.TLS {
	case "":
	case "1.2":
		conf.MaxVersion = tlsx.VersionTLS12
	case "1.3":
		conf.MinVersion = tlsx.VersionTLS13
	default:
		return nil, fmt.Errorf("--tls %q: 1.2 or 1.3", r.TLS)
	}
	return conf, nil
}

// checkPSK connects with TLS-PSK as an encryptor without certificates does (SKIP over TLS-PSK,
// doronicum's PSK_LISTEN): the handshake must use the PSK, then --get runs over it.
func (p *PKI) checkPSK(addr string, r Remote) []finding {
	fail := func(msg string) []finding { return []finding{{"FAIL", addr, msg}} }
	if fips140.Enabled() {
		return fail("TLS-PSK is not FIPS 140-3 approved: run qkdpki without GODEBUG=fips140")
	}
	key, err := p.pskKey(r)
	if err != nil {
		return fail(err.Error())
	}
	conf, err := r.pskConfig(key)
	if err != nil {
		return fail(err.Error())
	}
	dial := func(ctx context.Context, network, a string) (net.Conn, error) {
		debugf("dial %s with TLS-PSK, identity %s, TLS %s", a, r.PSKIdentity, r.TLS)
		return (&tlsx.Dialer{NetDialer: &net.Dialer{Timeout: 5 * time.Second}, Config: conf.Clone()}).DialContext(ctx, network, a)
	}
	c, err := dial(context.Background(), "tcp", addr)
	if err != nil {
		if strings.Contains(err.Error(), "tls:") {
			return fail(err.Error() + " (identity or key wrong, or no TLS-PSK on this port)")
		}
		return fail(err.Error())
	}
	state := c.(*tlsx.Conn).ConnectionState()
	_ = c.Close()
	if len(state.Ext.PSKIdentity) == 0 {
		return fail(tlsx.VersionName(state.Version) + " without the PSK: the server authenticated with a certificate")
	}
	f := []finding{{"OK", addr, fmt.Sprintf("TLS-PSK %s %s%s, identity %s", tlsx.VersionName(state.Version), tlsx.CipherSuiteName(state.CipherSuite), pskGroup(state.CurveID), state.Ext.PSKIdentity)}}
	if r.Get != "" {
		f = append(f, p.get(addr, r.Get, &http.Transport{DialTLSContext: dial}))
	}
	return f
}

// pskGroup is group for tlsx, which also names the FFDHE groups of TLS 1.2 DHE_PSK.
func pskGroup(id tlsx.CurveID) string {
	if id == 0 {
		return ""
	}
	return " " + id.String()
}
