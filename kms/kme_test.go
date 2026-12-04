package kms

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
)

var names = map[string]string{"a": "alice", "b": "bob", "c": "clara", "d": "dave"}

// newChain starts KMEs on test servers, linked by QKD links in a row: a ═ b ═ c (no interop).
func newChain(t *testing.T, seed []byte, ids ...string) map[string]*KME {
	t.Helper()
	net := &Network{}
	muxes := map[string]*http.ServeMux{}
	for i, id := range ids {
		muxes[id] = http.NewServeMux()
		srv := httptest.NewServer(muxes[id])
		t.Cleanup(srv.Close)
		net.Nodes = append(net.Nodes, Node{ID: id, SAEs: []string{"sae-" + id}, SKIPIDs: []string{names[id]}, URL: srv.URL})
		if i > 0 {
			net.Links = append(net.Links, [2]string{ids[i-1], id})
		}
	}
	if err := net.validate(); err != nil {
		t.Fatal(err)
	}
	kmes := map[string]*KME{}
	for id, mux := range muxes {
		k, err := NewKME(net, id, seed)
		if err != nil {
			t.Fatal(err)
		}
		kmes[id] = k
		mux.Handle("/link/v1/keys", Serve(func(*http.Request) string { return "" }, k.LinkKeys))
		mux.Handle("/link/v1/void", Serve(func(*http.Request) string { return "" }, k.LinkVoid))
	}
	return kmes
}

// exchange issues a key at x for the SAE / SKIP system on y and fetches it at y.
func exchange(t *testing.T, x, y *KME, f Format, size int) {
	t.Helper()
	from, to := x.Self.SAEs[0], y.Self.SAEs[0]
	if f == SKIP {
		from, to = x.Self.SKIPIDs[0], y.Self.SKIPIDs[0]
	}
	ids, keys, err := x.Issue(context.Background(), f, from, to, y.Self, 1, size)
	if err != nil {
		t.Fatalf("%s -> %s: issue: %v", from, to, err)
	}
	canon, got, err := y.Fetch(f, strings.ToUpper(ids[0]), from, to, x.Self)
	if err != nil || !bytes.Equal(got, keys[0]) || len(got) != size/8 || !y.Claim(canon) {
		t.Fatalf("%s -> %s: fetch: %v", from, to, err)
	}
	if _, _, err := y.Fetch(f, ids[0], from, to, x.Self); !errors.Is(err, ErrNotFound) {
		t.Fatalf("%s -> %s: delivered twice", from, to)
	}
}

func TestPath(t *testing.T) {
	net := &Network{
		Nodes:   []Node{{ID: "a"}, {ID: "b", InteropURL: "https://b"}, {ID: "c", InteropURL: "https://c"}, {ID: "d"}},
		Links:   [][2]string{{"a", "b"}, {"c", "d"}},
		Interop: [][2]string{{"b", "c"}},
	}
	for _, tc := range []struct {
		from, to string
		want     []string
	}{
		{"a", "d", []string{"a", "b", "c", "d"}},
		{"d", "a", []string{"d", "c", "b", "a"}},
		{"a", "b", []string{"a", "b"}},
		{"b", "b", []string{"b"}},
		{"a", "x", nil},
	} {
		if got := net.Path(tc.from, tc.to); !slices.Equal(got, tc.want) {
			t.Errorf("Path(%s,%s) = %v, want %v", tc.from, tc.to, got, tc.want)
		}
	}
	if !net.Linked("b", "a") || net.Linked("b", "c") {
		t.Error("Linked: a ═ b is a QKD link, b ─ c is not")
	}
}

func TestLinkedKMEsDeriveTheSameKeys(t *testing.T) {
	kmes := newChain(t, DefaultSeed, "a", "b")
	for _, f := range []Format{ETSI, SKIP} {
		exchange(t, kmes["a"], kmes["b"], f, 512)
		exchange(t, kmes["b"], kmes["a"], f, 256)
	}
	if kmes["a"].Self.KMEID != "kme-a" {
		t.Errorf("default KME ID = %q, want kme-a", kmes["a"].Self.KMEID)
	}
}

func TestHandoverOverQKDLinks(t *testing.T) {
	kmes := newChain(t, DefaultSeed, "a", "b", "c")
	for _, f := range []Format{ETSI, SKIP} {
		exchange(t, kmes["a"], kmes["c"], f, 256) // pushed by a to b, by b to c
		exchange(t, kmes["c"], kmes["a"], f, 256)
	}
}

func TestKeyIDsAreBoundToTheirEndpoints(t *testing.T) {
	kmes := newChain(t, DefaultSeed, "a", "b")
	a := kmes["a"]
	for _, f := range []Format{ETSI, SKIP} {
		id := a.NewKeyID(f, "sae-a", "sae-b", 256)
		if _, size, ok := kmes["b"].ParseKeyID(f, strings.ToUpper(id), "sae-a", "sae-b"); !ok || size != 256 {
			t.Fatalf("%d: own endpoints rejected: %s", f, id)
		}
		if canon, _ := CanonID(f, id); CanonToUUID(canon)[14] != '4' {
			t.Fatalf("%d: %s is no UUIDv4 bit pattern", f, id)
		}
		for _, ends := range [][2]string{{"sae-b", "sae-a"}, {"sae-a", "sae-c"}, {"sae-c", "sae-b"}} {
			if _, _, ok := a.ParseKeyID(f, id, ends[0], ends[1]); ok {
				t.Errorf("%d: %s accepted for %v", f, id, ends)
			}
		}
	}
	if _, _, ok := a.ParseKeyID(ETSI, "00000000-0000-4000-8000-000000000000", "sae-a", "sae-b"); ok {
		t.Error("foreign UUID accepted")
	}
}

func TestKeyIDPrefixOff(t *testing.T) {
	kmes := newChain(t, DefaultSeed, "a", "b")
	KeyIDPrefix = false
	id := kmes["a"].NewKeyID(ETSI, "sae-a", "sae-b", 256)
	KeyIDPrefix = true
	if strings.HasPrefix(id, "ffffffff") || id[14] != '4' {
		t.Fatalf("not a plain UUIDv4: %s", id)
	}
	if _, size, ok := kmes["b"].ParseKeyID(ETSI, id, "sae-a", "sae-b"); !ok || size != 256 { // a peer with the prefix on accepts it
		t.Fatalf("rejected: %s", id)
	}
}

func TestWrongSeedBreaksTheLink(t *testing.T) {
	kmes := newChain(t, DefaultSeed, "a", "b")
	ids, keys, _ := kmes["a"].Issue(context.Background(), ETSI, "sae-a", "sae-b", kmes["b"].Self, 1, 256)
	other, _ := NewKME(kmes["b"].Net, "b", MustRandom(32))
	if _, got, _ := other.Fetch(ETSI, ids[0], "sae-a", "sae-b", kmes["a"].Self); bytes.Equal(got, keys[0]) {
		t.Fatal("a KME with another seed must not derive the same key")
	}
}

func TestLinkRejectsKMEsWithoutALink(t *testing.T) {
	kmes := newChain(t, DefaultSeed, "a", "b", "c")
	body := `{"from":"a","initiator":"sae-a","target":"sae-c","keys":[{"id":"00","sealed":"AA=="}]}`
	resp, err := http.Post(kmes["c"].Self.URL+"/link/v1/keys", "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("push from a to c (no QKD link): want 400, got %d", resp.StatusCode)
	}
}

func TestVoidFollowsTheKey(t *testing.T) {
	kmes := newChain(t, DefaultSeed, "a", "b", "c")
	ctx := context.Background()
	ids, _, err := kmes["a"].Issue(ctx, ETSI, "sae-a", "sae-c", kmes["c"].Self, 2, 256)
	if err != nil {
		t.Fatal(err)
	}
	c0, _ := CanonID(ETSI, ids[0])
	c1, _ := CanonID(ETSI, ids[1])
	if !kmes["c"].Claim(c1) { // ids[1] reached sae-c
		t.Fatal("claim")
	}
	if got := kmes["b"].Void(ctx, []string{c0, c1, "ff"}); got[c0] != Voided || got[c1] != FailedToVoid || got["ff"] != NotPresent {
		t.Fatalf("void at b: %v", got)
	}
	if _, _, err := kmes["c"].Fetch(ETSI, ids[0], "sae-a", "sae-c", kmes["a"].Self); !errors.Is(err, ErrNotFound) {
		t.Fatal("voided key still delivered")
	}
}

func TestClaimIsSingleUseAndAtomic(t *testing.T) {
	k := SingleNode("CONSA", []string{"CONSA", "CONSB"}, []string{"Alice", "Bob"}, DefaultSeed)
	ctx := context.Background()
	if _, _, err := k.Fetch(ETSI, k.NewKeyID(ETSI, "CONSA", "CONSB", 256), "CONSA", "CONSB", k.Self); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unissued local key: want ErrNotFound, got %v", err)
	}
	ids, keys, _ := k.Issue(ctx, SKIP, "Alice", "Bob", k.Self, 2, 256)
	id1, got, err := k.Fetch(SKIP, ids[0], "Alice", "Bob", k.Self)
	if err != nil || !bytes.Equal(got, keys[0]) {
		t.Fatalf("fetch: %v", err)
	}
	id2, _ := CanonID(SKIP, ids[1])
	if !k.Claim(id1) {
		t.Fatal("first claim failed")
	}
	if k.Claim(id2, id1) {
		t.Fatal("claim with a used key must fail")
	}
	if k.Claim(id2, id2) {
		t.Fatal("a key named twice must not be delivered twice")
	}
	if _, _, err := k.Fetch(SKIP, ids[0], "Alice", "Bob", k.Self); !errors.Is(err, ErrNotFound) {
		t.Fatalf("claimed key must be gone, got %v", err)
	}
	if _, _, err := k.Fetch(SKIP, ids[1], "Alice", "Bob", k.Self); err != nil {
		t.Fatalf("failed batch must leave the other key: %v", err)
	}
}

func TestNetworkValidation(t *testing.T) {
	for name, n := range map[string]Network{
		"duplicate SAE":          {Nodes: []Node{{ID: "a", SAEs: []string{"s"}}, {ID: "b", SAEs: []string{"s"}}}},
		"SAE equals a SKIP ID":   {Nodes: []Node{{ID: "a", SAEs: []string{"s"}}, {ID: "b", SKIPIDs: []string{"s"}}}},
		"unknown link":           {Nodes: []Node{{ID: "a"}}, Links: [][2]string{{"a", "x"}}},
		"self link":              {Nodes: []Node{{ID: "a"}}, Links: [][2]string{{"a", "a"}}},
		"duplicate node":         {Nodes: []Node{{ID: "a"}, {ID: "a"}}},
		"interop without an URL": {Nodes: []Node{{ID: "a"}, {ID: "b"}}, Interop: [][2]string{{"a", "b"}}},
		"node without a peer":    {Nodes: []Node{{ID: "a"}, {ID: "b"}, {ID: "c"}}, Links: [][2]string{{"a", "b"}}},
	} {
		if n.validate() == nil {
			t.Errorf("%s: want error", name)
		}
	}
}

// The default backend must keep the key material of earlier releases: KMEs of different
// versions on one QKD link derive the same keys.
func TestSimulatedGolden(t *testing.T) {
	s := Simulated{Seed: []byte("0123456789abcdef0123456789abcdef")}
	for _, c := range []struct{ a, b, id, want string }{
		{"b", "a", "00ff", "7f52ef798373edd68cfcaf4048328e1bda565b7698605a7c04485b68b7078438"},
		{"a", "b", "otp:00ff", "cec76b32c89b2876b2e900c45012de57"},
		{"a", "a", "00ff", "67ae1be24e6aeeaa83408d1547af2c31"},
	} {
		if got := hex.EncodeToString(s.LinkKey(c.a, c.b, c.id, len(c.want)/2)); got != c.want {
			t.Errorf("LinkKey(%s, %s, %s) = %s, want %s", c.a, c.b, c.id, got, c.want)
		}
	}
}

type zeroKeys struct{}

func (zeroKeys) LinkKey(_, _, _ string, n int) []byte { return make([]byte, n) }
func (zeroKeys) Random(n int) []byte                  { return make([]byte, n) }

func TestKeyBackendReplaced(t *testing.T) {
	k := SingleNode("CONSA", []string{"CONSA", "CONSB"}, nil, DefaultSeed)
	k.Keys = zeroKeys{}
	_, keys, err := k.Issue(context.Background(), ETSI, "CONSA", "CONSB", k.Self, 1, 256)
	if err != nil || !bytes.Equal(keys[0], make([]byte, 32)) {
		t.Fatalf("Issue did not use KME.Keys: %x, %v", keys, err)
	}
}
