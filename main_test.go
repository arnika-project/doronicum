package main

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/arnika-project/doronicum/kms"
)

func TestLoadConfigSingleNode(t *testing.T) {
	for value, want := range map[string]string{
		"":            "none", // Arnika's e2e lab waits for "frozen SAE=none"
		"CONSA":       "CONSA",
		" consb ":     "CONSB",
		"both":        "CONSA,CONSB",
		"skip":        "SKIP",
		"interop":     "INTEROP",
		"all":         "CONSA,CONSB,INTEROP,SKIP",
		"CONSA,CONSB": "CONSA,CONSB",
	} {
		t.Setenv("FREEZE", value)
		if _, _, err := loadConfig(); err != nil {
			t.Fatalf("FREEZE=%q: %v", value, err)
		}
		if got := frozenSummary(); got != want {
			t.Fatalf("FREEZE=%q: want %q, got %q", value, want, got)
		}
	}
	t.Setenv("FREEZE", "")

	t.Setenv("SAE_IDS", "SAE1, SAE2")
	if _, k, err := loadConfig(); err != nil || strings.Join(k.Self.SAEs, ",") != "SAE1,SAE2" {
		t.Fatalf("SAE_IDS not applied: %v", err)
	}
	for env, bad := range map[string]string{"SAE_IDS": "ONLYONE", "KEY_SEED": "tooshort", "FREEZE": "bogus", "SKIP_REMOTE_ID": "Alice"} {
		t.Setenv(env, bad)
		if _, _, err := loadConfig(); err == nil {
			t.Fatalf("%s=%q must fail", env, bad)
		}
		t.Setenv(env, "")
	}
}

func TestLoadConfigNetworkNode(t *testing.T) {
	file := filepath.Join(t.TempDir(), "network.json")
	if err := os.WriteFile(file, []byte(`{"nodes":[{"id":"a","saes":["sae-a"],"skip_ids":["alice"]},
		{"id":"b","saes":["sae-b"],"skip_ids":["bob"]}],"links":[["a","b"]]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("NETWORK", file)
	t.Setenv("NODE", "b")
	_, k0, err := loadConfig() // no KEY_SEED: the default seed
	if err != nil {
		t.Fatalf("NETWORK without KEY_SEED: %v", err)
	}
	t.Setenv("KEY_SEED", "000102030405060708090a0b0c0d0e0f")
	_, k, err := loadConfig()
	if err == nil && !bytes.Equal(k0.Keys.LinkKey("a", "b", "id", 32), k.Keys.LinkKey("a", "b", "id", 32)) {
		t.Fatal("unset KEY_SEED must equal kms.DefaultSeed")
	}
	if err != nil || k.Self.KMEID != "kme-b" {
		t.Fatalf("network node: %v", err)
	}
	t.Setenv("FREEZE", "sae-a") // not attached to this node
	if _, _, err := loadConfig(); err == nil {
		t.Fatal("FREEZE of a remote SAE must fail")
	}
	t.Setenv("FREEZE", "")
	t.Setenv("NODE", "x")
	if _, _, err := loadConfig(); err == nil {
		t.Fatal("unknown NODE must fail")
	}
	t.Setenv("NETWORK", "") // NODE alone: the built-in pair
	t.Setenv("NODE", "a")
	if listen, k, err := loadConfig(); err != nil || k.Self.KMEID != "kme-a" || strings.Join(k.Self.SAEs, ",") != "sae-a" || listen != "127.0.0.1:8081" {
		t.Fatalf("built-in network: LISTEN %q (want the url of node a), %v", listen, err)
	}
	t.Setenv("NODE", "")
	if listen, _, _ := loadConfig(); listen != ":8080" {
		t.Fatalf("single process: LISTEN %q, want :8080", listen)
	}
}

func TestFreezeNeverRepliesAndLeavesOthersServing(t *testing.T) {
	mux := newMux(kms.SingleNode("CONSA", []string{"CONSA", "CONSB"}, []string{"Alice", "Bob"}, kms.DefaultSeed), nil)
	kms.Frozen = map[string]bool{"CONSA": true}
	defer func() { kms.Frozen = map[string]bool{} }()

	ctx, cancel := context.WithCancel(context.Background())
	w := httptest.NewRecorder()
	done := make(chan struct{})
	go func() {
		mux.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/v1/keys/CONSA/enc_keys", nil).WithContext(ctx))
		close(done)
	}()
	select {
	case <-done:
		t.Fatalf("frozen SAE replied %d %s", w.Code, w.Body.String())
	case <-time.After(100 * time.Millisecond):
	}
	cancel()
	<-done
	if w.Body.Len() != 0 {
		t.Fatalf("expected empty body, got %s", w.Body.String())
	}

	for _, target := range []string{"/api/v1/keys/CONSB/enc_keys", "/capabilities"} {
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest(http.MethodGet, target, nil))
		if w.Code != http.StatusOK {
			t.Fatalf("%s must still answer, got %d", target, w.Code)
		}
	}
}
