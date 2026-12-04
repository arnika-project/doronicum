package skip

import (
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/arnika-project/doronicum/kms"
)

func newMux(k *kms.KME) *http.ServeMux {
	mux := http.NewServeMux()
	for pattern, h := range (&API{KME: k}).Routes() {
		mux.Handle(pattern, kms.Serve(FreezeKey, h))
	}
	mux.Handle("/", kms.Serve(FreezeKey, kms.NotFound))
	return mux
}

func do(t *testing.T, mux *http.ServeMux, method, target string) (int, string) {
	t.Helper()
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest(method, target, nil))
	return w.Code, w.Body.String()
}

func decode[T any](t *testing.T, body string) T {
	t.Helper()
	var v T
	if err := json.Unmarshal([]byte(body), &v); err != nil {
		t.Fatalf("decode %q: %v", body, err)
	}
	return v
}

func TestSingleNodeFlow(t *testing.T) {
	mux := newMux(kms.SingleNode("CONSA", []string{"CONSA", "CONSB"}, []string{"Alice", "Bob"}, kms.DefaultSeed))

	code, body := do(t, mux, "GET", "/capabilities")
	caps := decode[capabilities](t, body)
	if code != 200 || caps.LocalSystemID != "Alice" || !slices.Equal(caps.RemoteSystemID, []string{"Bob"}) || !caps.Key {
		t.Fatalf("capabilities: %d %s", code, body)
	}

	code, body = do(t, mux, "GET", "/key?remoteSystemID=Bob&size=128")
	k := decode[key](t, body)
	if raw, _ := hex.DecodeString(k.Key); code != 200 || len(k.KeyID) != 32 || len(raw) != 16 {
		t.Fatalf("key: %d %s", code, body)
	}

	// Bob's encryptor fetches it naming the issuing KP, Alice (§5 step 7).
	if code, _ := do(t, mux, "GET", "/key/"+k.KeyID+"?remoteSystemID=Bob"); code != http.StatusBadRequest {
		t.Fatalf("key by id naming the wrong issuer: want 400, got %d", code)
	}
	byID := "/key/" + strings.ToUpper(k.KeyID) + "?remoteSystemID=Alice"
	if code, body = do(t, mux, "GET", byID); code != 200 || decode[key](t, body) != k {
		t.Fatalf("key by id: %d %s", code, body)
	}
	if code, _ = do(t, mux, "GET", byID); code != http.StatusBadRequest {
		t.Fatalf("key must be zeroized after delivery, got %d", code)
	}

	for _, tc := range []struct {
		target string
		want   int
	}{
		{"/key", 400},
		{"/key?remoteSystemID=Mallory", 400},
		{"/key?remoteSystemID=Alice", 400}, // own system ID
		{"/key?remoteSystemID=Bob&size=32", 400},
		{"/key/nothex?remoteSystemID=Alice", 400},
		{"/key/0100" + strings.Repeat("0", 28) + "?remoteSystemID=Alice", 400}, // never issued
		{"/nope", 404},
		{"/entropy", 200},
		{"/entropy?minentropy=128", 200},
		{"/entropy?minentropy=7", 400},
	} {
		if code, body := do(t, mux, "GET", tc.target); code != tc.want {
			t.Errorf("%s: want %d, got %d %s", tc.target, tc.want, code, body)
		}
	}
	if code, _ := do(t, mux, "POST", "/capabilities"); code != http.StatusMethodNotAllowed {
		t.Errorf("POST /capabilities: want 405, got %d", code)
	}
	if _, body := do(t, mux, "GET", "/entropy?minentropy=128"); len(decode[entropy](t, body).RandomStr) != 32 || !strings.Contains(body, `"minentropy":128`) {
		t.Errorf("entropy: %s", body)
	}
}

// Two adjacent KPs, each with its own KME, like a MACsec switch pair: the built-in pair, whose
// SKIP IDs are its node IDs a and b.
func TestTwoNodesAB(t *testing.T) {
	net, err := kms.LoadNetwork("")
	if err != nil {
		t.Fatal(err)
	}
	kmeA, _ := kms.NewKME(net, "a", kms.DefaultSeed)
	kmeB, _ := kms.NewKME(net, "b", kms.DefaultSeed)
	muxA, muxB := newMux(kmeA), newMux(kmeB)

	if _, body := do(t, muxB, "GET", "/capabilities"); decode[capabilities](t, body).LocalSystemID != "b" {
		t.Fatalf("kms-b capabilities: %s", body)
	}
	_, body := do(t, muxA, "GET", "/key?remoteSystemID=b")
	k := decode[key](t, body)
	if code, body := do(t, muxB, "GET", "/key/"+k.KeyID+"?remoteSystemID=a"); code != 200 || decode[key](t, body) != k {
		t.Fatalf("kms-b could not resolve a's key: %d %s", code, body)
	}
	if code, _ := do(t, muxB, "GET", "/key/"+k.KeyID+"?remoteSystemID=a"); code != http.StatusBadRequest {
		t.Fatalf("zeroized at kms-b: want 400, got %d", code)
	}
	// Only b holds a's key: a's own KP does not answer for it.
	_, body = do(t, muxA, "GET", "/key?remoteSystemID=b")
	if code, _ := do(t, muxA, "GET", "/key/"+decode[key](t, body).KeyID+"?remoteSystemID=b"); code != http.StatusBadRequest {
		t.Fatalf("key by id at the issuing KP: want 400, got %d", code)
	}
}
