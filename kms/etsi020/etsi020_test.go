package etsi020

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/arnika-project/doronicum/kms"
	"github.com/google/uuid"
)

var names = map[string]string{"a": "alice", "b": "bob", "c": "clara", "d": "dave"}

type node struct {
	k             *kms.KME
	srv           *Server
	mux           *http.ServeMux
	link, interop *httptest.Server
}

// newABCD starts a ═ b ─ c ═ d: two QKD networks with their own seeds, b and c interworking.
// Each KME has a plain HTTP server for its QKD link and a TLS server for ETSI 020, like kms-x
// behind caddy-x.
func newABCD(t *testing.T) map[string]*node {
	t.Helper()
	nodes := map[string]*node{}
	net := &kms.Network{Links: [][2]string{{"a", "b"}, {"c", "d"}}, Interop: [][2]string{{"b", "c"}}}
	for _, id := range []string{"a", "b", "c", "d"} {
		n := &node{mux: http.NewServeMux()}
		n.link, n.interop = httptest.NewServer(n.mux), httptest.NewTLSServer(n.mux)
		t.Cleanup(n.link.Close)
		t.Cleanup(n.interop.Close)
		nodes[id] = n
		net.Nodes = append(net.Nodes, kms.Node{ID: id, KMEID: "kme-" + id, SAEs: []string{"sae-" + id}, SKIPIDs: []string{names[id]}, URL: n.link.URL, InteropURL: n.interop.URL})
	}
	seeds := map[string][]byte{"a": kms.DefaultSeed, "c": kms.DefaultSeed} // the links a-b and c-d still get different keys
	seeds["b"], seeds["d"] = seeds["a"], seeds["c"]
	for id, n := range nodes {
		k, err := kms.NewKME(net, id, seeds[id])
		if err != nil {
			t.Fatal(err)
		}
		n.k = k
		n.srv = &Server{KME: k, Client: n.interop.Client(), Wait: 2 * time.Second}
		k.Interop, k.InteropVoid = n.srv.ExtKeys, n.srv.Void
		never := func(*http.Request) string { return "" }
		for pattern, h := range n.srv.Routes() {
			n.mux.Handle(pattern, kms.Serve(never, h))
		}
		n.mux.Handle("/link/v1/keys", kms.Serve(never, k.LinkKeys))
		n.mux.Handle("/link/v1/void", kms.Serve(never, k.LinkVoid))
	}
	return nodes
}

// exchange issues a key at x for y's SAE / SKIP system and fetches it at y.
func exchange(x, y *node, f kms.Format) error {
	from, to := x.k.Self.SAEs[0], y.k.Self.SAEs[0]
	if f == kms.SKIP {
		from, to = x.k.Self.SKIPIDs[0], y.k.Self.SKIPIDs[0]
	}
	ids, keys, err := x.k.Issue(context.Background(), f, from, to, y.k.Self, 2, 256)
	if err != nil {
		return err
	}
	for i, id := range ids {
		canon, got, err := y.k.Fetch(f, id, from, to, x.k.Self)
		if err != nil || !bytes.Equal(got, keys[i]) || !y.k.Claim(canon) {
			return errors.New("fetched key differs")
		}
	}
	return nil
}

func TestAllDirections(t *testing.T) {
	nodes := newABCD(t)
	for _, pair := range []string{"ab", "ba", "cd", "dc", "bc", "cb", "ac", "ca", "bd", "db", "ad", "da"} {
		for _, f := range []kms.Format{kms.ETSI, kms.SKIP} {
			if err := exchange(nodes[pair[:1]], nodes[pair[1:]], f); err != nil {
				t.Errorf("%s format %d: %v", pair, f, err)
			}
		}
	}
}

func TestInterworkingKMEDown(t *testing.T) {
	nodes := newABCD(t)
	nodes["c"].interop.Close()
	if err := exchange(nodes["a"], nodes["d"], kms.ETSI); !errors.Is(err, kms.ErrUnavailable) {
		t.Fatalf("a -> d without c: want ErrUnavailable, got %v", err)
	}
	if err := exchange(nodes["a"], nodes["b"], kms.ETSI); err != nil {
		t.Fatalf("a -> b needs no interworking: %v", err)
	}
}

func TestFailedDeliveryIsAcknowledgedAsFailed(t *testing.T) {
	nodes := newABCD(t)
	nodes["d"].link.Close() // c accepts, cannot reach d, acks "failed"
	start := time.Now()
	if err := exchange(nodes["a"], nodes["d"], kms.SKIP); !errors.Is(err, kms.ErrUnavailable) {
		t.Fatalf("want ErrUnavailable, got %v", err)
	}
	if time.Since(start) > time.Second {
		t.Fatal("a failed ack must end the wait, not the timeout")
	}
}

// do sends a request to n's ETSI 020 endpoint; cn, if set, is the client certificate CN.
func do(t *testing.T, n *node, method, path string, body any, cn ...string) (int, string) {
	t.Helper()
	raw, _ := json.Marshal(body)
	if s, ok := body.(string); ok {
		raw = []byte(s)
	}
	req := httptest.NewRequest(method, path, bytes.NewReader(raw))
	if len(cn) > 0 {
		req.Header.Set("X-Client-Subject", "CN="+cn[0]+",O=doronicum")
	}
	w := httptest.NewRecorder()
	n.mux.ServeHTTP(w, req)
	return w.Code, w.Body.String()
}

func extKeys(initiator, target string, ids ...string) extKeyContainer {
	c := extKeyContainer{InitiatorSAEID: initiator, TargetSAEIDs: []string{target}}
	for _, id := range ids {
		c.Keys = append(c.Keys, key{KeyID: id, Value: base64.StdEncoding.EncodeToString(kms.MustRandom(32))})
	}
	return c
}

func TestVersions(t *testing.T) {
	c := newABCD(t)["c"]
	if code, body := do(t, c, "GET", "/kmapi/versions", nil, "kme-b"); code != 200 || body != `{"capabilities":["synchronous_mode"],"versions":["v1"]}` {
		t.Fatalf("versions: %d %s", code, body)
	}
	if code, _ := do(t, c, "POST", "/kmapi/versions", nil); code != 405 {
		t.Fatalf("POST versions: want 405, got %d", code)
	}
}

func TestExtKeysSynchronousDeliversToTheTarget(t *testing.T) {
	nodes := newABCD(t)
	req := extKeys("sae-b", "sae-d", uuid.NewString())
	code, body := do(t, nodes["c"], "POST", "/kmapi/v1/ext_keys", req, "kme-b")
	var acks []ackContainer
	if code != 200 || json.Unmarshal([]byte(body), &acks) != nil || acks[0].AckStatus != relayed || acks[0].KeyIDContainer[0].KeyID != req.Keys[0].KeyID {
		t.Fatalf("sync ext_keys: %d %s", code, body)
	}
	_, got, err := nodes["d"].k.Fetch(kms.ETSI, req.Keys[0].KeyID, "sae-b", "sae-d", nodes["b"].k.Self)
	if err != nil || base64.StdEncoding.EncodeToString(got) != req.Keys[0].Value {
		t.Fatalf("key at d: %v", err)
	}
}

func TestExtKeysAsynchronousAcksToTheCallback(t *testing.T) {
	nodes := newABCD(t)
	acked := make(chan []ackContainer, 1)
	callback := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var acks []ackContainer
		raw, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(raw, &acks)
		acked <- acks
	}))
	defer callback.Close()
	req := extKeys("sae-b", "sae-c", uuid.NewString())
	req.AckCallbackURL = callback.URL + ackPath
	if code, body := do(t, nodes["c"], "POST", "/kmapi/v1/ext_keys", req, "kme-b"); code != 202 || body != "" {
		t.Fatalf("async ext_keys: want 202 without body, got %d %q", code, body)
	}
	select {
	case acks := <-acked:
		if acks[0].AckStatus != relayed || acks[0].InitiatorSAEID != "sae-b" || acks[0].TargetSAEIDs[0] != "sae-c" {
			t.Fatalf("ack: %+v", acks)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no ack")
	}
}

func TestExtKeysRejects(t *testing.T) {
	nodes := newABCD(t)
	id := uuid.NewString()
	withCallback := extKeys("sae-b", "sae-d", id)
	withCallback.AckCallbackURL = "http://kme-b/kmapi/v1/ext_keys/ack"
	twoTargets := extKeys("sae-b", "sae-d", id)
	twoTargets.TargetSAEIDs = []string{"sae-c", "sae-d"}
	mandatory := extKeys("sae-b", "sae-d", id)
	mandatory.ExtensionMandatory = map[string]any{"E32473_route_type": "direct"}
	badValue := extKeys("sae-b", "sae-d", id)
	badValue.Keys[0].Value = "not base64!"
	for _, tc := range []struct {
		name   string
		body   any
		cn     string
		status int
		detail string
	}{
		{"no body", "", "kme-b", 400, "missing_parameters"},
		{"no keys", extKeys("sae-b", "sae-d"), "kme-b", 400, "missing_parameters"},
		{"key_id not a UUID", extKeys("sae-b", "sae-d", "nope"), "kme-b", 400, "invalid_key"},
		{"value not base64", badValue, "kme-b", 400, "invalid_key"},
		{"http callback", withCallback, "kme-b", 400, "invalid_ack_callback_url"},
		{"unknown target", extKeys("sae-b", "sae-x", id), "kme-b", 400, "target_sae_id_not_recognized"},
		{"route back to the caller", extKeys("sae-c", "sae-a", id), "kme-b", 400, "invalid_routing"},
		{"two targets", twoTargets, "kme-b", 503, "no_route_multiple_targets"},
		{"mandatory extension", mandatory, "kme-b", 503, "unsupported_mandatory_extension"},
		{"SAE certificate", extKeys("sae-b", "sae-d", id), "sae-b", 401, "unauthorized"},
		{"KME without interworking", extKeys("sae-b", "sae-d", id), "kme-d", 401, "unauthorized"},
	} {
		code, body := do(t, nodes["c"], "POST", "/kmapi/v1/ext_keys", tc.body, tc.cn)
		var p problemDetails
		if code != tc.status || json.Unmarshal([]byte(body), &p) != nil || p.Status != tc.status ||
			!strings.HasPrefix(p.Type, "https://qkd.etsi.org/gs020-interop-kms/") || p.Details[tc.detail] == "" {
			t.Errorf("%s: want %d %s, got %d %s", tc.name, tc.status, tc.detail, code, body)
		}
	}
	// 400 and 401 leave no association (§4.2): the rejected key never reached d.
	if _, _, err := nodes["d"].k.Fetch(kms.ETSI, id, "sae-b", "sae-d", nodes["b"].k.Self); err == nil {
		t.Fatal("rejected key was delivered")
	}
}

func TestVoid(t *testing.T) {
	nodes := newABCD(t)
	req := extKeys("sae-b", "sae-d", uuid.NewString(), uuid.NewString(), uuid.NewString())
	if code, body := do(t, nodes["c"], "POST", "/kmapi/v1/ext_keys", req, "kme-b"); code != 200 {
		t.Fatalf("ext_keys: %d %s", code, body)
	}
	k0, k1, k2 := req.Keys[0].KeyID, req.Keys[1].KeyID, req.Keys[2].KeyID
	canon1, _ := kms.UUIDToCanon(k1)
	nodes["d"].k.Claim(canon1) // k1 reached sae-d

	void := voidContainer{KeyIDs: []string{k0, k1, uuid.NewString()}, InitiatorSAEID: "sae-b", TargetSAEIDs: []string{"sae-d"}}
	code, body := do(t, nodes["c"], "POST", "/kmapi/v1/ext_keys/void", void, "kme-b")
	var acks []ackContainer
	if code != 200 || json.Unmarshal([]byte(body), &acks) != nil || len(acks) != 3 {
		t.Fatalf("void: %d %s", code, body)
	}
	for _, a := range acks {
		want := map[string]string{k0: kms.Voided, k1: kms.FailedToVoid}[a.KeyIDContainer[0].KeyID]
		if want == "" {
			want = kms.NotPresent
		}
		if a.AckStatus != want {
			t.Errorf("void %s: want %s, got %s", a.KeyIDContainer[0].KeyID, want, a.AckStatus)
		}
	}
	if _, _, err := nodes["d"].k.Fetch(kms.ETSI, k0, "sae-b", "sae-d", nodes["b"].k.Self); err == nil {
		t.Fatal("voided key still delivered")
	}

	all := voidContainer{InitiatorSAEID: "sae-b", TargetSAEIDs: []string{"sae-d"}}
	if code, body := do(t, nodes["c"], "POST", "/kmapi/v1/ext_keys/void", all, "kme-b"); code != 400 || !strings.Contains(body, `"no_all_confirmation"`) {
		t.Fatalf("void without key_ids or all_confirmation: want 400 with no_all_confirmation (§7.6), got %d %s", code, body)
	}
	all.AllConfirmation = true
	if code, body := do(t, nodes["c"], "POST", "/kmapi/v1/ext_keys/void", all, "kme-b"); code != 200 || !strings.Contains(body, k2) {
		t.Fatalf("void all: %d %s", code, body)
	}
}

func TestAck(t *testing.T) {
	b := newABCD(t)["b"]
	unknown := []ackContainer{{KeyIDContainer: []keyID{{KeyID: uuid.NewString()}}, AckStatus: relayed, InitiatorSAEID: "sae-b", TargetSAEIDs: []string{"sae-c"}}}
	badStatus := []ackContainer{{KeyIDContainer: []keyID{{KeyID: uuid.NewString()}}, AckStatus: "done", InitiatorSAEID: "sae-b", TargetSAEIDs: []string{"sae-c"}}}
	for name, tc := range map[string]struct {
		body   any
		detail string
	}{
		"unknown key":    {unknown, "key_not_present"},
		"unknown status": {badStatus, "ack_not_understood"},
		"not JSON":       {"{", "ack_not_understood"},
	} {
		if code, body := do(t, b, "POST", ackPath, tc.body, "kme-c"); code != 400 || !strings.Contains(body, tc.detail) {
			t.Errorf("%s: want 400 %s, got %d %s", name, tc.detail, code, body)
		}
	}
}

// A void at the issuing KME follows the key over the QKD link and across ETSI 020 (b -> c).
func TestVoidAcrossInterworking(t *testing.T) {
	nodes := newABCD(t)
	ids, _, err := nodes["a"].k.Issue(context.Background(), kms.ETSI, "sae-a", "sae-d", nodes["a"].k.Net.Home("sae-d"), 1, 256)
	if err != nil {
		t.Fatal(err)
	}
	canon, _ := kms.CanonID(kms.ETSI, ids[0])
	if st := nodes["a"].k.Void(context.Background(), []string{canon}); st[canon] != kms.Voided {
		t.Fatalf("void at a: %v", st)
	}
	if _, _, err := nodes["d"].k.Fetch(kms.ETSI, ids[0], "sae-a", "sae-d", nodes["a"].k.Self); err == nil {
		t.Fatal("voided key still delivered at d")
	}
}
