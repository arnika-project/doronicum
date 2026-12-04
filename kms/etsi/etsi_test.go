package etsi

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/arnika-project/doronicum/kms"
)

func newMux(k *kms.KME) *http.ServeMux {
	mux := http.NewServeMux()
	for pattern, h := range (&API{KME: k}).Routes() {
		mux.Handle(pattern, kms.Serve(FreezeKey, h))
	}
	return mux
}

func single() *http.ServeMux {
	return newMux(kms.SingleNode("CONSA", []string{"CONSA", "CONSB"}, []string{"Alice", "Bob"}, kms.DefaultSeed))
}

// do sends a request; cn, if set, is the client certificate CN forwarded by Caddy (mTLS).
func do(t *testing.T, mux *http.ServeMux, method, target, body string, cn ...string) (int, string) {
	t.Helper()
	var req *http.Request
	if body == "" {
		req = httptest.NewRequest(method, target, nil)
	} else {
		req = httptest.NewRequest(method, target, strings.NewReader(body))
	}
	if len(cn) > 0 {
		req.Header.Set("X-Client-Subject", "CN="+cn[0]+",OU=KMS,O=doronicum")
	}
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)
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

// encKeys: the master asks for keys shared with backup.
func encKeys(t *testing.T, mux *http.ServeMux, backup, query string, cn ...string) keyContainer {
	t.Helper()
	code, body := do(t, mux, http.MethodGet, "/api/v1/keys/"+backup+"/enc_keys"+query, "", cn...)
	if code != http.StatusOK {
		t.Fatalf("enc_keys%s: %d %s", query, code, body)
	}
	return decode[keyContainer](t, body)
}

// Single node, no client certificates: master CONSA (caller of enc_keys for backup CONSB),
// backup CONSB (caller of dec_keys for master CONSA).
func TestRequestVariants(t *testing.T) {
	mux := single()
	id := func() string { return encKeys(t, mux, "CONSB", "").Keys[0].KeyID }
	id1, id2 := id(), id()
	for _, tc := range []struct {
		name, method, target, body string
		want                       int
	}{
		{"status GET", "GET", "/api/v1/keys/CONSB/status", "", 200},
		{"status POST rejected", "POST", "/api/v1/keys/CONSB/status", "{}", 405},
		{"unknown SAE", "GET", "/api/v1/keys/NOPE/status", "", 400},
		{"enc GET defaults", "GET", "/api/v1/keys/CONSB/enc_keys", "", 200},
		{"enc GET JSON body", "GET", "/api/v1/keys/CONSB/enc_keys", `{"number":1,"size":256}`, 200},
		{"enc POST empty object", "POST", "/api/v1/keys/CONSB/enc_keys", "{}", 200},
		{"enc POST query only", "POST", "/api/v1/keys/CONSB/enc_keys?number=1&size=256", "", 200},
		{"enc POST extension_optional ignored", "POST", "/api/v1/keys/CONSB/enc_keys", `{"extension_optional":[{"x_y":1}]}`, 200},
		{"enc POST no body", "POST", "/api/v1/keys/CONSB/enc_keys", "", 400},
		{"enc PUT", "PUT", "/api/v1/keys/CONSB/enc_keys", "{}", 405},
		{"enc unknown backup", "GET", "/api/v1/keys/NOPE/enc_keys", "", 400},
		{"enc size in bytes", "GET", "/api/v1/keys/CONSB/enc_keys?size=32", "", 400},
		{"enc size not multiple of 8", "GET", "/api/v1/keys/CONSB/enc_keys?size=260", "", 400},
		{"enc number 0", "GET", "/api/v1/keys/CONSB/enc_keys?number=0", "", 400},
		{"enc number too big", "GET", "/api/v1/keys/CONSB/enc_keys?number=129", "", 400},
		{"enc multicast", "POST", "/api/v1/keys/CONSB/enc_keys", `{"additional_slave_SAE_IDs":["X"]}`, 400},
		{"enc mandatory extension", "POST", "/api/v1/keys/CONSB/enc_keys", `{"extension_mandatory":[{"x":1}]}`, 400},
		{"dec GET query", "GET", "/api/v1/keys/CONSA/dec_keys?key_ID=" + id1, "", 200},
		{"dec same key again (single use)", "GET", "/api/v1/keys/CONSA/dec_keys?key_ID=" + id1, "", 400},
		{"dec GET JSON body (IKEv2 firewall)", "GET", "/api/v1/keys/CONSA/dec_keys", `{"key_IDs":[{"key_ID":"` + id() + `"}]}` + "\n", 200},
		{"dec POST JSON body (IKEv2 router)", "POST", "/api/v1/keys/CONSA/dec_keys", `{"key_IDs":[{"key_ID":"` + id() + `"}]}`, 200},
		{"dec POST query, no body", "POST", "/api/v1/keys/CONSA/dec_keys?key_ID=" + id(), "", 200},
		{"dec string-array form", "POST", "/api/v1/keys/CONSA/dec_keys", `{"key_IDs":["` + id() + `"]}`, 200},
		{"dec uppercase ID", "GET", "/api/v1/keys/CONSA/dec_keys?key_ID=" + strings.ToUpper(id()), "", 200},
		{"dec wrong master in path", "GET", "/api/v1/keys/CONSB/dec_keys?key_ID=" + id2, "", 400},
		{"dec missing key_ID", "GET", "/api/v1/keys/CONSA/dec_keys", "", 400},
		{"dec empty key_ID", "POST", "/api/v1/keys/CONSA/dec_keys", `{"key_IDs":[{"key_ID":""}]}`, 400},
		{"dec bad JSON", "POST", "/api/v1/keys/CONSA/dec_keys", `{`, 400},
		{"dec unknown key", "GET", "/api/v1/keys/CONSA/dec_keys?key_ID=ffffffff-0100-4000-8000-000000000000", "", 400},
		{"dec foreign ID format", "GET", "/api/v1/keys/CONSA/dec_keys?key_ID=00000000-0000-0000-0000-000000000000", "", 400},
		{"dec unknown master", "GET", "/api/v1/keys/NOPE/dec_keys?key_ID=" + id2, "", 400},
	} {
		code, body := do(t, mux, tc.method, tc.target, tc.body)
		if code != tc.want {
			t.Errorf("%s: want %d, got %d %s", tc.name, tc.want, code, body)
		}
		if !strings.HasPrefix(body, "{") {
			t.Errorf("%s: want JSON body, got %q", tc.name, body)
		}
	}
	for target, msg := range map[string]string{
		"/api/v1/keys/CONSB/enc_keys?size=260":      "size shall be a multiple of 8",
		"/api/v1/keys/CONSA/dec_keys?key_ID=" + id1: "one or more keys specified are not found on KME",
	} {
		if _, body := do(t, mux, "GET", target, ""); decode[kms.Error](t, body).Message != msg {
			t.Errorf("%s: want message %q, got %s", target, msg, body)
		}
	}
	if _, body := do(t, mux, "POST", "/api/v1/keys/CONSB/enc_keys", `{"extension_mandatory":[{"x":1}]}`); !strings.Contains(body, "not all extension_mandatory parameters are supported") {
		t.Errorf("extension_mandatory message: %s", body)
	}
}

func TestRoundTripMultipleKeysAtomically(t *testing.T) {
	mux := single()
	enc := encKeys(t, mux, "CONSB", "?number=3&size=512")
	if len(enc.Keys) != 3 {
		t.Fatalf("want 3 keys, got %d", len(enc.Keys))
	}
	ids := make([]string, len(enc.Keys))
	for i, k := range enc.Keys {
		if !strings.HasPrefix(k.KeyID, "ffffffff-0200-4") { // required prefix, size 512 = 0x0200, UUIDv4
			t.Fatalf("unexpected key_ID format %s", k.KeyID)
		}
		if raw, _ := base64.StdEncoding.DecodeString(k.Key); len(raw) != 64 {
			t.Fatalf("want 64-byte key, got %d", len(raw))
		}
		ids[i] = `{"key_ID":"` + k.KeyID + `"}`
	}
	// One unknown ID fails the request and delivers none of the others (§6.4).
	bad := `{"key_IDs":[` + ids[0] + `,{"key_ID":"ffffffff-0200-4000-8000-000000000000"}]}`
	if code, _ := do(t, mux, "POST", "/api/v1/keys/CONSA/dec_keys", bad); code != http.StatusBadRequest {
		t.Fatalf("batch with unknown ID: want 400, got %d", code)
	}
	code, body := do(t, mux, "POST", "/api/v1/keys/CONSA/dec_keys", `{"key_IDs":[`+strings.Join(ids, ",")+`]}`)
	if code != http.StatusOK {
		t.Fatalf("dec_keys: %d %s", code, body)
	}
	if dec := decode[keyContainer](t, body); len(dec.Keys) != 3 || dec.Keys[2] != enc.Keys[2] {
		t.Fatalf("dec_keys returned %+v, want %+v", dec.Keys, enc.Keys)
	}
}

func TestStatusFollowsETSIMasterBackupRoles(t *testing.T) {
	_, body := do(t, single(), "GET", "/api/v1/keys/CONSB/status", "")
	s := decode[statusResponse](t, body)
	// GET /keys/{backup_SAE_ID}/status is called by the master (§5.2).
	if s.BackupSAEID != "CONSB" || s.MasterSAEID != "CONSA" || s.SourceKMEID != "CONSA" || s.TargetKMEID != "CONSA" {
		t.Fatalf("wrong roles: %+v", s)
	}
	if s.MaxKeyPerReq != kms.MaxKeysPerRequest || s.MinKeySize != kms.MinKeySize || s.MaxKeySize != kms.MaxKeySize || s.KeySize != 256 {
		t.Fatalf("wrong limits: %+v", s)
	}
	if !strings.Contains(body, `"max_SAE_ID_count":0`) || strings.Contains(body, "status_extension") {
		t.Fatalf("unexpected status fields: %s", body)
	}
}

// With client certificates (Caddyfile.mtls) the CN is the calling SAE (§5.1).
func TestClientCertificateIsTheSAE(t *testing.T) {
	mux := single()
	_, body := do(t, mux, "GET", "/api/v1/keys/CONSA/status", "", "CONSB")
	if s := decode[statusResponse](t, body); s.MasterSAEID != "CONSB" || s.BackupSAEID != "CONSA" {
		t.Fatalf("status by CONSB: %+v", s)
	}
	k := encKeys(t, mux, "CONSA", "", "CONSB").Keys[0] // master CONSB, backup CONSA
	for _, tc := range []struct {
		name, method, target, cn string
		want                     int
	}{
		{"unknown SAE certificate", "GET", "/api/v1/keys/CONSB/status", "laptop", 401},
		{"master and backup are the same SAE", "GET", "/api/v1/keys/CONSB/enc_keys", "CONSB", 400},
		{"dec_keys by an SAE that is not the backup", "GET", "/api/v1/keys/CONSB/dec_keys?key_ID=" + k.KeyID, "CONSB", 401},
		{"dec_keys by the backup", "GET", "/api/v1/keys/CONSB/dec_keys?key_ID=" + k.KeyID, "CONSA", 200},
	} {
		code, body := do(t, mux, tc.method, tc.target, "", tc.cn)
		if code != tc.want {
			t.Errorf("%s: want %d, got %d %s", tc.name, tc.want, code, body)
		}
		if code == http.StatusUnauthorized && body != "" {
			t.Errorf("%s: 401 has no response data model, got %q", tc.name, body)
		}
	}
}

// Two adjacent KMEs, the built-in pair kme-a ═ kme-b: enc_keys at kms-a, dec_keys at kms-b.
func TestTwoNodesAB(t *testing.T) {
	net, err := kms.LoadNetwork("")
	if err != nil {
		t.Fatal(err)
	}
	kmeA, _ := kms.NewKME(net, "a", kms.DefaultSeed)
	kmeB, _ := kms.NewKME(net, "b", kms.DefaultSeed)
	muxA, muxB := newMux(kmeA), newMux(kmeB)

	k := encKeys(t, muxA, "sae-b", "").Keys[0]
	if code, _ := do(t, muxA, "GET", "/api/v1/keys/sae-a/dec_keys?key_ID="+k.KeyID, ""); code != http.StatusUnauthorized {
		t.Fatalf("dec_keys at the master's own KME: want 401, got %d", code)
	}
	if code, _ := do(t, muxB, "GET", "/api/v1/keys/sae-a/dec_keys?key_ID="+k.KeyID, "", "sae-a"); code != http.StatusUnauthorized {
		t.Fatalf("sae-a's certificate at kms-b: want 401, got %d", code)
	}
	code, body := do(t, muxB, "GET", "/api/v1/keys/sae-a/dec_keys?key_ID="+k.KeyID, "", "sae-b")
	if code != http.StatusOK || decode[keyContainer](t, body).Keys[0] != k {
		t.Fatalf("kms-b could not resolve kms-a's key: %d %s", code, body)
	}
	_, body = do(t, muxA, "GET", "/api/v1/keys/sae-b/status", "")
	if s := decode[statusResponse](t, body); s.SourceKMEID != "kme-a" || s.TargetKMEID != "kme-b" || s.MasterSAEID != "sae-a" {
		t.Fatalf("status at kms-a: %+v", s)
	}
	if code, _ := do(t, muxA, "GET", "/api/v1/keys/sae-a/enc_keys", ""); code != http.StatusBadRequest {
		t.Fatalf("enc_keys for the only local SAE: want 400, got %d", code)
	}
}
