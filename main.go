// doronicum is a QKD KMS simulator speaking ETSI GS QKD 014 and SKIP to SAEs and ETSI GS QKD 020
// to interworking KMEs, over plain HTTP behind a TLS-terminating reverse proxy (Caddy, see caddy/),
// or with built-in TLS (kms/front: TLS_LISTEN, INTEROP_LISTEN, PSK_LISTEN).
//
// Single mode (default): one process is the whole QKD network for two SAEs.
// Network mode (NETWORK=<file>, NODE=<id>): one process per KME. The two KMEs of a QKD link share
// keys; KMEs of different QKD networks in one interworking node pass keys with ETSI GS QKD 020.
package main

import (
	"crypto/fips140"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/arnika-project/doronicum/kms"
	"github.com/arnika-project/doronicum/kms/etsi"
	"github.com/arnika-project/doronicum/kms/etsi020"
	"github.com/arnika-project/doronicum/kms/front"
	"github.com/arnika-project/doronicum/kms/skip"
)

// Version is set at build time via -ldflags "-X main.Version=...".
var Version = "dev"

func main() {
	if len(os.Args) > 1 {
		if os.Args[1] != "seed" {
			log.Fatalf("[ERROR] doronicum takes no arguments (settings are environment variables) except seed: print a new KEY_SEED")
		}
		fmt.Println(hex.EncodeToString(kms.MustRandom(32)))
		return
	}
	log.SetFlags(log.Ldate | log.Ltime | log.Lmicroseconds) // the KMEs' logs are merged and sorted by time: seconds are too coarse
	listen, k, err := loadConfig()
	if err != nil {
		log.Fatalf("[ERROR] %v", err)
	}

	log.Printf("======== doronicum KMS simulator %s ========", Version)
	log.Printf("[CONF] listen address=%s (LISTEN)", listen)
	if env("KEY_SEED", "") == "" {
		log.Printf("[WARN] KEY_SEED not set: the built-in default seed %x, the same for everyone; keys are predictable (doronicum seed makes a secret one)", kms.DefaultSeed)
	}
	log.Printf("[CONF] node=%s kme=%s SAEs=%v SKIP=%v", k.Self.ID, k.Self.KMEID, k.Self.SAEs, k.Self.SKIPIDs)
	for _, n := range k.Net.Nodes {
		if n.ID != k.Self.ID {
			log.Printf("[CONF]  remote node=%s SAEs=%v SKIP=%v path=%v", n.ID, n.SAEs, n.SKIPIDs, k.Net.Path(k.Self.ID, n.ID))
		}
	}
	log.Printf("[CONF] ETSI /api/v1/keys/{SAE}/{enc_keys,dec_keys,status}; SKIP /capabilities /key /key/{keyId} /entropy")
	log.Printf("[CONF] key size=%d bits (%d..%d), max keys per request=%d", kms.DefaultKeySize, kms.MinKeySize, kms.MaxKeySize, kms.MaxKeysPerRequest)
	// "frozen SAE=none|CONSA|CONSA,CONSB": the line Arnika's e2e lab waits for (testcontainers wait.ForLog)
	log.Printf("[CONF] frozen SAE=%s (FREEZE=<SAE>,both,skip,interop,all: accept but never reply)", frozenSummary())
	log.Printf("[CONF] ETSI key ID prefix ffffffff-=%t (KEY_ID_PREFIX=false: plain random UUIDv4)", kms.KeyIDPrefix)
	log.Printf("[CONF] debug logging=%t (DEBUG=true logs key material)", kms.Debug)
	log.Printf("[CONF] tlsx support=%t (build tag tlsx: TLS-PSK, TLS_IMPL=tlsx)", front.TLSX)
	log.Printf("[CONF] FIPS 140-3 mode=%t (make build FIPS=1, or GODEBUG=fips140=on)", fips140.Enabled())

	client, err := interopClient()
	if err != nil {
		log.Fatalf("[ERROR] %v", err)
	}
	mux := newMux(k, client)
	ends, err := frontEnds(mux, k.Self.KMEID)
	if err != nil {
		log.Fatalf("[ERROR] %v", err)
	}
	if host, _, _ := net.SplitHostPort(listen); len(ends) > 0 && !net.ParseIP(host).IsLoopback() && host != "localhost" {
		log.Printf("[WARN] LISTEN=%s is plain HTTP and trusts X-Client-Subject: bind it to 127.0.0.1, or to a network only the KMEs reach (they relay keys over it)", listen)
	}
	log.Printf("============================================")
	for _, serve := range ends {
		go func() { log.Fatalf("[ERROR] failed starting server: %v", serve()) }()
	}
	if err := http.ListenAndServe(listen, mux); err != nil {
		log.Fatalf("[ERROR] failed starting server: %v", err)
	}
}

func newMux(k *kms.KME, interop *http.Client) *http.ServeMux {
	mux := http.NewServeMux()
	srv := &etsi020.Server{KME: k, Client: interop}
	k.Interop, k.InteropVoid = srv.ExtKeys, srv.Void
	for pattern, h := range srv.Routes() {
		mux.Handle(pattern, kms.Serve(etsi020.FreezeKey, h))
	}
	for pattern, h := range (&etsi.API{KME: k}).Routes() {
		mux.Handle(pattern, kms.Serve(etsi.FreezeKey, h))
	}
	for pattern, h := range (&skip.API{KME: k}).Routes() {
		mux.Handle(pattern, kms.Serve(skip.FreezeKey, h))
	}
	never := func(*http.Request) string { return "" }
	mux.Handle("/link/v1/keys", kms.Serve(never, k.LinkKeys))
	mux.Handle("/link/v1/void", kms.Serve(never, k.LinkVoid))
	mux.Handle("/", kms.Serve(never, kms.NotFound))
	return mux
}

// frontEnds are the built-in TLS listeners, each set by its address variable. LISTEN keeps
// serving plain HTTP for key relay between KMEs and debugging (it trusts X-Client-Subject: keep it private).
// The files default to the names qkdpki gives them in its default directory, pki/certs.
func frontEnds(h http.Handler, kmeID string) ([]func() error, error) {
	cert := env("TLS_CERT", "pki/certs/server-"+kmeID+".crt")
	key := env("TLS_KEY", "pki/certs/server-"+kmeID+".key")
	ca := env("TLS_CA", "pki/certs/ca.crt")
	sae, impl := front.SAE, "crypto/tls"
	switch v := env("TLS_IMPL", "tls"); v {
	case "tls":
	case "tlsx":
		sae, impl = front.SAEX, "tlsx"
	default:
		return nil, fmt.Errorf("TLS_IMPL must be tls or tlsx, got %q", v)
	}
	ends := []struct {
		name, addr string
		start      func(addr string) (func() error, error)
	}{
		{"TLS_LISTEN (mutual TLS: ETSI 014, SKIP; " + impl + ", TLS_IMPL)", env("TLS_LISTEN", ""),
			func(a string) (func() error, error) { return sae(a, cert, key, ca, h) }},
		{"INTEROP_LISTEN (mutual TLS 1.3: ETSI 020)", env("INTEROP_LISTEN", ""),
			func(a string) (func() error, error) { return front.Interop(a, cert, key, ca, h) }},
		{"PSK_LISTEN (TLS-PSK: SKIP)", env("PSK_LISTEN", ""),
			func(a string) (func() error, error) { return front.PSK(a, env("PSK_FILE", "pki/certs/psk.txt"), h) }},
	}
	var serve []func() error
	for _, e := range ends {
		if e.addr == "" {
			continue
		}
		s, err := e.start(e.addr)
		if err != nil {
			return nil, err
		}
		log.Printf("[CONF] built-in TLS address=%s %s", e.addr, e.name)
		if !strings.HasPrefix(e.name, "PSK") {
			log.Printf("[CONF]  certificate=%s key=%s client CA=%s (TLS_CERT, TLS_KEY, TLS_CA)", cert, key, ca)
		}
		serve = append(serve, s)
	}
	return serve, nil
}

// interopClient calls interworking KMEs (ETSI GS QKD 020 §4.3): TLS 1.3 or higher, with this
// KME's certificate (INTEROP_CERT/INTEROP_KEY) and the CA that issued the peer's (INTEROP_CA).
func interopClient() (*http.Client, error) {
	cert, key, ca := env("INTEROP_CERT", ""), env("INTEROP_KEY", ""), env("INTEROP_CA", "")
	if cert == "" {
		return nil, nil
	}
	pair, err := tls.LoadX509KeyPair(cert, key)
	if err != nil {
		return nil, fmt.Errorf("INTEROP_CERT/INTEROP_KEY: %w", err)
	}
	pem, err := os.ReadFile(ca)
	if err != nil {
		return nil, fmt.Errorf("INTEROP_CA: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("INTEROP_CA: no certificates in %s", ca)
	}
	tlsConf := &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{pair}, RootCAs: pool}
	return &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: tlsConf}}, nil
}

func loadConfig() (string, *kms.KME, error) {
	listen := env("LISTEN", "")
	kms.Debug = strings.EqualFold(env("DEBUG", ""), "true")
	kms.KeyIDPrefix = !strings.EqualFold(env("KEY_ID_PREFIX", ""), "false")

	seed := kms.DefaultSeed
	if v := env("KEY_SEED", ""); v != "" {
		s, err := hex.DecodeString(v)
		if err != nil || len(s) < 16 {
			return "", nil, fmt.Errorf("KEY_SEED must be at least 32 hex chars (e.g. doronicum seed)")
		}
		seed = s
	}

	var k *kms.KME
	if path := env("NETWORK", ""); path != "" || env("NODE", "") != "" {
		net, err := kms.LoadNetwork(path) // NODE without NETWORK: the built-in pair a ═ b
		if err != nil {
			return "", nil, fmt.Errorf("NETWORK: %w", err)
		}
		if k, err = kms.NewKME(net, env("NODE", ""), seed); err != nil {
			return "", nil, fmt.Errorf("NODE: %w", err)
		}
	} else {
		saes := split(env("SAE_IDS", "CONSA,CONSB"))
		if len(saes) < 2 || len(slices.Compact(slices.Sorted(slices.Values(saes)))) != len(saes) {
			return "", nil, fmt.Errorf("SAE_IDS must be at least two distinct comma-separated IDs, got %q", os.Getenv("SAE_IDS"))
		}
		local, remote := env("SKIP_LOCAL_ID", "Alice"), env("SKIP_REMOTE_ID", "Bob")
		if local == remote {
			return "", nil, fmt.Errorf("SKIP_LOCAL_ID and SKIP_REMOTE_ID must differ")
		}
		k = kms.SingleNode(env("KME_ID", "CONSA"), saes, []string{local, remote}, seed)
	}

	if listen == "" { // a node listens where its url says, so two KMEs on one host need no LISTEN
		listen = ":8080"
		if u, err := url.Parse(k.Self.URL); err == nil && u.Port() != "" {
			listen = u.Host
		}
	}

	kms.Frozen = map[string]bool{}
	for _, v := range split(os.Getenv("FREEZE")) {
		switch strings.ToLower(v) {
		case "skip":
			kms.Frozen["SKIP"] = true
		case "interop":
			kms.Frozen["INTEROP"] = true
		case "both", "all":
			for _, sae := range k.Self.SAEs {
				kms.Frozen[sae] = true
			}
			if strings.EqualFold(v, "all") {
				kms.Frozen["SKIP"], kms.Frozen["INTEROP"] = true, true
			}
		default:
			i := slices.IndexFunc(k.Self.SAEs, func(sae string) bool { return strings.EqualFold(sae, v) })
			if i < 0 {
				return "", nil, fmt.Errorf("FREEZE: unknown value %q (use a local SAE ID, both, skip, interop, all)", v)
			}
			kms.Frozen[k.Self.SAEs[i]] = true
		}
	}
	return listen, k, nil
}

func env(name, def string) string {
	if v := strings.TrimSpace(os.Getenv(name)); v != "" {
		return v
	}
	return def
}

func split(s string) []string {
	var out []string
	for _, v := range strings.Split(s, ",") {
		if v = strings.TrimSpace(v); v != "" {
			out = append(out, v)
		}
	}
	return out
}

func frozenSummary() string {
	if list := frozenList(); len(list) > 0 {
		return strings.Join(list, ",")
	}
	return "none"
}

func frozenList() []string {
	list := []string{}
	for k, v := range kms.Frozen {
		if v {
			list = append(list, k)
		}
	}
	slices.Sort(list)
	return list
}
