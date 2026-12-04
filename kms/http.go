package kms

import (
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

// Handler is a protocol endpoint: it returns the HTTP status and a JSON payload.
type Handler func(r *http.Request, body []byte) (status int, payload any)

// Error is the error body of ETSI 014 (§6.6), SKIP and ETSI 020: {"message": "…"}.
type Error struct {
	Message string `json:"message"`
}

func ErrMsg(message string) Error { return Error{message} }

var (
	Debug  bool                // log full requests and responses, including key material
	Frozen = map[string]bool{} // freeze keys (SAE IDs, "SKIP", "INTEROP") that never get an answer
)

const maxBodyBytes = 1 << 20

// Serve reads the body, applies FREEZE, runs h, writes its JSON payload and logs one line.
func Serve(freezeKey func(*http.Request) string, h Handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(io.LimitReader(r.Body, maxBodyBytes+1))
		debugRequest(r, body)

		if Frozen[freezeKey(r)] {
			log.Printf("[FREEZE] [---] %s %s from %s", r.Method, r.URL.RequestURI(), remote(r))
			<-r.Context().Done()
			return
		}

		status, payload := http.StatusBadRequest, any(ErrMsg("unable to read request body"))
		if len(body) > maxBodyBytes {
			status, payload = http.StatusRequestEntityTooLarge, any(ErrMsg("request body larger than 1 MiB"))
		} else if err == nil {
			status, payload = h(r, body)
		}
		respond(w, status, payload)
		log.Printf("[INFO] [%d] %s %s from %s", status, r.Method, r.URL.RequestURI(), remote(r))
	}
}

// NotFound answers paths outside both protocols (SKIP Table 3: 404) with a JSON body.
func NotFound(*http.Request, []byte) (int, any) {
	return http.StatusNotFound, ErrMsg("no such path")
}

// respond sends the status and payload as JSON; nil sends the status alone (ETSI 014 401 has no data model).
func respond(w http.ResponseWriter, status int, payload any) {
	var out []byte
	if payload != nil {
		enc, err := json.Marshal(payload)
		if err != nil {
			log.Printf("[ERROR] response not encodable: %v", err)
			status, enc = http.StatusInternalServerError, []byte(`{"message":"internal error"}`)
		}
		out = enc
		w.Header().Set("Content-Type", "application/json")
	}
	w.WriteHeader(status)
	if out != nil {
		if _, err := w.Write(out); err != nil {
			log.Printf("[ERROR] response not sent: %v", err)
		}
	}
	switch {
	case !Debug:
	case out == nil:
		log.Printf("[DEBUG] [RESP] status=%d (no body)", status)
	default:
		log.Printf("[DEBUG] [RESP] status=%d body=%s", status, out)
	}
}

// remote names the client; behind Caddy that is X-Forwarded-For, not the proxy, plus the
// verified client-cert subject caddy/Caddyfile.mtls forwards (which device called: a device
// that never shows up here never even tried, e.g. one without a client certificate).
func remote(r *http.Request) string {
	who := r.RemoteAddr
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		who = xff + " via " + r.RemoteAddr
	}
	if subject := r.Header.Get("X-Client-Subject"); subject != "" {
		who += " [" + subject + "]"
	}
	return who
}

// ClientCN is the CN of the client certificate that caddy/Caddyfile.mtls verified and forwards
// in X-Client-Subject, or "" without one (plain HTTP, TLS without client certificates).
func ClientCN(r *http.Request) string {
	for _, rdn := range strings.Split(r.Header.Get("X-Client-Subject"), ",") {
		if cn, ok := strings.CutPrefix(strings.TrimSpace(rdn), "CN="); ok {
			return cn
		}
	}
	return ""
}

func debugRequest(r *http.Request, body []byte) {
	if !Debug {
		return
	}
	log.Printf("[DEBUG] [REQ] method=%s path=%s query=%s remote=%s", r.Method, r.URL.Path, r.URL.RawQuery, remote(r))
	log.Printf("[DEBUG] [REQ] headers=%v", r.Header)
	if len(body) == 0 {
		body = []byte("<empty>")
	}
	log.Printf("[DEBUG] [REQ] body=%s", body)
}

// QueryInt sets *dst from query parameter name if present.
func QueryInt(q url.Values, name string, dst *int) error {
	raw := strings.TrimSpace(q.Get(name))
	if raw == "" {
		return nil
	}
	v, err := strconv.Atoi(raw)
	if err != nil {
		return fmt.Errorf("invalid %s parameter", name)
	}
	*dst = v
	return nil
}
