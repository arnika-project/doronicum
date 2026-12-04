// Package etsi020 serves and calls ETSI GS QKD 020 V1.1.1, the REST API for interoperable key
// management systems: KMEs of two QKD networks in one interworking node pass keys with ext_keys.
//
// doronicum implements the required asynchronous mode (202, then ext_keys/ack to the caller's
// ack_callback_url) and the optional synchronous mode (no ack_callback_url: 200 with the acks),
// ext_keys/void, and /kmapi/versions. It sends in asynchronous mode. One target SAE per request.
package etsi020

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/arnika-project/doronicum/kms"
)

// Server is one KME's ETSI GS QKD 020 endpoint and client.
type Server struct {
	KME    *kms.KME
	Client *http.Client  // to interworking KMEs: TLS 1.3 with this KME's certificate (§4.3)
	Wait   time.Duration // how long to wait for ext_keys/ack before voiding (default 5s)

	mu      sync.Mutex
	pending map[string]chan string // canonical key ID -> ack_status, for requests this KME sent
}

const (
	relayed    = "relayed"
	failed     = "failed"
	ackPath    = "/kmapi/v1/ext_keys/ack"
	maxSAEID   = 64
	maxRetries = 3
)

var ackStatuses = []string{relayed, kms.Voided, failed, kms.FailedToVoid, kms.NotPresent} // §6.3.1

func (s *Server) Routes() map[string]kms.Handler {
	return map[string]kms.Handler{
		"/kmapi/versions":         s.versions,
		"/kmapi/v1/ext_keys":      s.extKeys,
		ackPath:                   s.ack,
		"/kmapi/v1/ext_keys/void": s.void,
	}
}

// FreezeKey makes FREEZE=interop freeze all ETSI GS QKD 020 endpoints (hung interworking KME).
func FreezeKey(*http.Request) string { return "INTEROP" }

// ---- data formats (clause 7) ----

type key struct {
	KeyID     string         `json:"key_id"`
	Value     string         `json:"value"`
	Extension map[string]any `json:"extension,omitempty"`
}

type extKeyContainer struct {
	Keys               []key          `json:"keys"`
	InitiatorSAEID     string         `json:"initiator_sae_id"`
	TargetSAEIDs       []string       `json:"target_sae_ids"`
	AckCallbackURL     string         `json:"ack_callback_url,omitempty"`
	ExtensionMandatory map[string]any `json:"extension_mandatory,omitempty"`
	ExtensionOptional  map[string]any `json:"extension_optional,omitempty"`
}

type keyID struct {
	KeyID     string         `json:"key_id"`
	Extension map[string]any `json:"extension,omitempty"`
}

type ackContainer struct {
	KeyIDContainer []keyID        `json:"key_id_container"`
	AckStatus      string         `json:"ack_status"`
	InitiatorSAEID string         `json:"initiator_sae_id"`
	TargetSAEIDs   []string       `json:"target_sae_ids"`
	Message        string         `json:"message,omitempty"`
	Extension      map[string]any `json:"extension,omitempty"`
}

type voidContainer struct {
	KeyIDs          []string `json:"key_ids"`
	InitiatorSAEID  string   `json:"initiator_sae_id"`
	TargetSAEIDs    []string `json:"target_sae_ids"`
	AckCallbackURL  string   `json:"ack_callback_url,omitempty"`
	AllConfirmation bool     `json:"all_confirmation,omitempty"`
}

// problemDetails is RFC 9457, as clause 7.19 requires for every error response.
type problemDetails struct {
	Type    string            `json:"type"`
	Status  int               `json:"status"`
	Title   string            `json:"title"`
	Details map[string]string `json:"details,omitempty"`
}

func problem(status int, title, detailKey, detail string) (int, any) {
	return status, problemDetails{
		Type:    "https://qkd.etsi.org/gs020-interop-kms/" + strings.ReplaceAll(title, " ", "-"),
		Status:  status,
		Title:   title,
		Details: map[string]string{detailKey: detail},
	}
}

func methodNotAllowed() (int, any) {
	return problem(http.StatusMethodNotAllowed, "method not allowed", "method_not_allowed", "Method not allowed.")
}

// ---- server ----

// caller is the interworking KME calling: the CN of its client certificate must be the KME ID
// of an interop peer (§4.3). Without a client certificate (plain HTTP) the call is accepted.
func (s *Server) caller(r *http.Request) (*kms.Node, int, any) {
	cn := kms.ClientCN(r)
	if cn == "" {
		return nil, 0, nil
	}
	for _, pair := range s.KME.Net.Interop {
		for i, id := range pair {
			peer := s.KME.Net.Node(pair[1-i])
			if id == s.KME.Self.ID && peer.KMEID == cn {
				return peer, 0, nil
			}
		}
	}
	status, payload := problem(http.StatusUnauthorized, "unauthorized", "unauthorized", "Client certificate "+cn+" is not an interworking KME.")
	return nil, status, payload
}

// versions: GET /kmapi/versions (§5.2).
func (s *Server) versions(r *http.Request, _ []byte) (int, any) {
	if r.Method != http.MethodGet {
		return methodNotAllowed()
	}
	if _, status, payload := s.caller(r); status != 0 {
		return status, payload
	}
	return http.StatusOK, map[string][]string{"versions": {"v1"}, "capabilities": {"synchronous_mode"}}
}

// extKeys: POST /kmapi/v1/ext_keys (§6.2). Every check that can fail with 400 or 401 runs before
// the KME keeps any association with the keys (§4.2).
func (s *Server) extKeys(r *http.Request, body []byte) (int, any) {
	if r.Method != http.MethodPost {
		return methodNotAllowed()
	}
	from, status, payload := s.caller(r)
	if status != 0 {
		return status, payload
	}
	var req extKeyContainer
	if json.Unmarshal(body, &req) != nil || len(req.Keys) == 0 || req.InitiatorSAEID == "" || len(req.TargetSAEIDs) == 0 {
		return problem(http.StatusBadRequest, "missing parameters", "missing_parameters", "Required parameters are missing from the API call.")
	}
	if len(req.InitiatorSAEID) > maxSAEID || slices.ContainsFunc(req.TargetSAEIDs, func(id string) bool { return len(id) > maxSAEID }) {
		return problem(http.StatusBadRequest, "invalid parameters", "invalid_sae_id", "SAE IDs are limited to 64 characters (clause 4.6).")
	}
	if req.AckCallbackURL != "" && !strings.HasPrefix(req.AckCallbackURL, "https://") {
		return problem(http.StatusBadRequest, "invalid parameters", "invalid_ack_callback_url", "ack_callback_url shall start with https:// (clause 7.1).")
	}
	h := kms.Handover{From: req.InitiatorSAEID, To: req.TargetSAEIDs[0], ExtOptional: req.ExtensionOptional}
	for _, k := range req.Keys {
		canon, ok := kms.UUIDToCanon(k.KeyID)
		value, err := base64.StdEncoding.DecodeString(k.Value)
		if !ok || err != nil || len(value) == 0 {
			return problem(http.StatusBadRequest, "invalid parameters", "invalid_key", "key_id shall be a UUID and value base64-encoded key data.")
		}
		h.Keys = append(h.Keys, kms.Key{ID: canon, Value: value})
	}
	dest := s.KME.Net.Home(h.To)
	if dest == nil {
		return problem(http.StatusBadRequest, "key routing error", "target_sae_id_not_recognized", "KME associated with a target SAE ID is not known.")
	}
	path := s.KME.Net.Path(s.KME.Self.ID, dest.ID)
	if from != nil && len(path) > 1 && path[1] == from.ID {
		return problem(http.StatusBadRequest, "key routing error", "invalid_routing", "Routing this key to target SAE ID requires directly passing it back to the calling KME, which is invalid.")
	}
	switch {
	case len(req.TargetSAEIDs) > 1:
		return problem(http.StatusServiceUnavailable, "key routing error", "no_route_multiple_targets", "Routes not available to support these multiple target SAEs.")
	case len(req.ExtensionMandatory) > 0:
		return problem(http.StatusServiceUnavailable, "unsupported mandatory extension", "unsupported_mandatory_extension", "Mandatory extensions are not supported.")
	case path == nil:
		return problem(http.StatusServiceUnavailable, "key routing error", "no_known_route", "KME does not know a route to deliver to a target SAE ID.")
	}

	log.Printf("[ETSI020] ext_keys: %d key(s) %s -> %s from %s (%s)", len(h.Keys), h.From, h.To, peerName(from), mode(req.AckCallbackURL))
	if req.AckCallbackURL == "" {
		return http.StatusOK, []ackContainer{s.deliver(r.Context(), h)}
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		acks := []ackContainer{s.deliver(ctx, h)}
		if err := s.sendAck(ctx, req.AckCallbackURL, acks); err != nil {
			// §4.2: retried, so void the keys in this network and tell the caller.
			log.Printf("[ETSI020] ack to %s failed, voiding %d key(s): %v", req.AckCallbackURL, len(h.Keys), err)
			s.KME.Void(ctx, canonIDs(h))
			if from != nil {
				go s.voidAt(from, h)
			}
		}
	}()
	return http.StatusAccepted, nil
}

// deliver hands h on in this QKD network and returns the acknowledgement for it.
func (s *Server) deliver(ctx context.Context, h kms.Handover) ackContainer {
	ack := ackContainer{AckStatus: relayed, InitiatorSAEID: h.From, TargetSAEIDs: []string{h.To}, KeyIDContainer: keyIDs(h)}
	if err := s.KME.Deliver(ctx, h); err != nil {
		ack.AckStatus, ack.Message = failed, err.Error()
	}
	return ack
}

// ack: POST /kmapi/v1/ext_keys/ack (§6.3), results for requests this KME sent.
func (s *Server) ack(r *http.Request, body []byte) (int, any) {
	if r.Method != http.MethodPost {
		return methodNotAllowed()
	}
	if _, status, payload := s.caller(r); status != 0 {
		return status, payload
	}
	var acks []ackContainer
	if json.Unmarshal(body, &acks) != nil || len(acks) == 0 {
		return problem(http.StatusBadRequest, "ack not understood", "ack_not_understood", "KME cannot parse the submitted acknowledgement.")
	}
	for _, a := range acks {
		if !slices.Contains(ackStatuses, a.AckStatus) || len(a.KeyIDContainer) == 0 {
			return problem(http.StatusBadRequest, "ack not understood", "ack_not_understood", "KME cannot parse the submitted acknowledgement.")
		}
	}
	known := 0
	s.mu.Lock()
	for _, a := range acks {
		for _, k := range a.KeyIDContainer {
			canon, _ := kms.UUIDToCanon(k.KeyID)
			if ch, ok := s.pending[canon]; ok {
				select {
				case ch <- a.AckStatus:
				default: // already acknowledged
				}
				known++
			}
		}
	}
	s.mu.Unlock()
	if known == 0 {
		return problem(http.StatusBadRequest, "key not present", "key_not_present", "The acknowledged key ID(s) are not known to this KME.")
	}
	return http.StatusOK, nil
}

// void: POST /kmapi/v1/ext_keys/void (§6.4).
func (s *Server) void(r *http.Request, body []byte) (int, any) {
	if r.Method != http.MethodPost {
		return methodNotAllowed()
	}
	if _, status, payload := s.caller(r); status != 0 {
		return status, payload
	}
	var req voidContainer
	if json.Unmarshal(body, &req) != nil || req.InitiatorSAEID == "" || len(req.TargetSAEIDs) == 0 {
		return problem(http.StatusBadRequest, "missing parameters", "missing_parameters", "Required parameters are missing from the API call.")
	}
	if len(req.KeyIDs) == 0 && !req.AllConfirmation {
		return problem(http.StatusBadRequest, "missing parameters", "no_all_confirmation", "Voiding all keys requires all_confirmation true.")
	}
	if req.AckCallbackURL != "" && !strings.HasPrefix(req.AckCallbackURL, "https://") {
		return problem(http.StatusBadRequest, "invalid parameters", "invalid_ack_callback_url", "ack_callback_url shall start with https:// (clause 7.1).")
	}
	var ids []string
	for _, id := range req.KeyIDs {
		canon, ok := kms.UUIDToCanon(id)
		if !ok {
			return problem(http.StatusBadRequest, "invalid parameters", "invalid_key", "key_id shall be a UUID.")
		}
		ids = append(ids, canon)
	}
	if len(ids) == 0 {
		ids = s.KME.Between(req.InitiatorSAEID, req.TargetSAEIDs[0])
	}
	log.Printf("[ETSI020] void: %d key(s) %s -> %s (%s)", len(ids), req.InitiatorSAEID, req.TargetSAEIDs[0], mode(req.AckCallbackURL))
	result := func(ctx context.Context) []ackContainer {
		at := map[string]int{} // ack_status -> index in acks
		var acks []ackContainer
		for id, st := range s.KME.Void(ctx, ids) {
			if _, ok := at[st]; !ok {
				at[st] = len(acks)
				acks = append(acks, ackContainer{AckStatus: st, InitiatorSAEID: req.InitiatorSAEID, TargetSAEIDs: req.TargetSAEIDs})
			}
			acks[at[st]].KeyIDContainer = append(acks[at[st]].KeyIDContainer, keyID{KeyID: kms.CanonToUUID(id)})
		}
		return acks
	}
	if req.AckCallbackURL == "" {
		return http.StatusOK, result(r.Context())
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if acks := result(ctx); len(acks) > 0 {
			if err := s.sendAck(ctx, req.AckCallbackURL, acks); err != nil {
				log.Printf("[ETSI020] void ack to %s failed: %v", req.AckCallbackURL, err)
			}
		}
	}()
	return http.StatusAccepted, nil
}

// ---- client ----

// ExtKeys passes h to the interworking KME peer in asynchronous mode and waits for its
// acknowledgement (kms.KME.Interop). On a timeout or a server error it voids the keys there.
func (s *Server) ExtKeys(ctx context.Context, peer *kms.Node, h kms.Handover) error {
	req := extKeyContainer{InitiatorSAEID: h.From, TargetSAEIDs: []string{h.To}, AckCallbackURL: s.KME.Self.InteropURL + ackPath, ExtensionOptional: h.ExtOptional}
	for _, k := range h.Keys {
		req.Keys = append(req.Keys, key{KeyID: kms.CanonToUUID(k.ID), Value: base64.StdEncoding.EncodeToString(k.Value)})
	}
	acks := s.expect(h)
	status, err := s.post(ctx, peer.InteropURL+"/kmapi/v1/ext_keys", req)
	log.Printf("[ETSI020] ext_keys: %d key(s) %s -> %s to %s: HTTP %d %s", len(h.Keys), h.From, h.To, peer.KMEID, status, errOrEmpty(err))
	switch {
	case err == nil && status == http.StatusAccepted:
		err = s.await(ctx, acks, relayed)
	case err == nil:
		err = fmt.Errorf("HTTP %d", status)
	}
	s.forget(h) // before voidAt, which waits for acks of the same keys
	if err == nil {
		return nil
	}
	if status != http.StatusBadRequest && status != http.StatusUnauthorized { // those retain nothing (§4.2)
		go s.voidAt(peer, h)
	}
	return fmt.Errorf("ext_keys to %s: %w", peer.KMEID, err)
}

// voidAt voids h's keys at peer (§4.2: after an ext_keys error or timeout).
func (s *Server) voidAt(peer *kms.Node, h kms.Handover) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*s.wait())
	defer cancel()
	ids := make([]string, len(h.Keys))
	for i, k := range h.Keys {
		ids[i] = k.ID
	}
	s.Void(ctx, peer, h.From, h.To, ids)
}

// Void voids keys at the interworking KME peer (ext_keys/void, asynchronous mode) and returns
// the ack_status of each canonical ID acknowledged in time. KME.InteropVoid.
func (s *Server) Void(ctx context.Context, peer *kms.Node, from, to string, ids []string) map[string]string {
	h := kms.Handover{From: from, To: to}
	req := voidContainer{InitiatorSAEID: from, TargetSAEIDs: []string{to}, AckCallbackURL: s.KME.Self.InteropURL + ackPath}
	for _, id := range ids {
		h.Keys = append(h.Keys, kms.Key{ID: id})
		req.KeyIDs = append(req.KeyIDs, kms.CanonToUUID(id))
	}
	acks := s.expect(h)
	defer s.forget(h)
	res := map[string]string{}
	status, err := s.post(ctx, peer.InteropURL+"/kmapi/v1/ext_keys/void", req)
	if err == nil && status == http.StatusAccepted {
		timeout := time.After(s.wait())
	wait:
		for id, ch := range acks {
			select {
			case res[id] = <-ch:
			case <-timeout:
				err = errors.New("no ext_keys/ack in time")
				break wait
			case <-ctx.Done():
				err = ctx.Err()
				break wait
			}
		}
	}
	log.Printf("[ETSI020] void: %d key(s) %s -> %s at %s: HTTP %d %s", len(ids), from, to, peer.KMEID, status, errOrEmpty(err))
	return res
}

func (s *Server) expect(h kms.Handover) map[string]chan string {
	acks := map[string]chan string{}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.pending == nil {
		s.pending = map[string]chan string{}
	}
	for _, k := range h.Keys {
		acks[k.ID] = make(chan string, 1)
		s.pending[k.ID] = acks[k.ID]
	}
	return acks
}

func (s *Server) forget(h kms.Handover) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, k := range h.Keys {
		delete(s.pending, k.ID)
	}
}

// await waits until every key is acknowledged with one of ok.
func (s *Server) await(ctx context.Context, acks map[string]chan string, ok ...string) error {
	timeout := time.After(s.wait())
	for id, ch := range acks {
		select {
		case st := <-ch:
			if !slices.Contains(ok, st) {
				return fmt.Errorf("key %s: %s", kms.CanonToUUID(id), st)
			}
		case <-timeout:
			return errors.New("no ext_keys/ack in time")
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return nil
}

func (s *Server) sendAck(ctx context.Context, url string, acks []ackContainer) error {
	var err error
	for attempt := range maxRetries {
		if attempt > 0 {
			time.Sleep(time.Second)
		}
		var status int
		if status, err = s.post(ctx, url, acks); err == nil && status != http.StatusOK {
			err = fmt.Errorf("HTTP %d", status)
		}
		if err == nil {
			log.Printf("[ETSI020] ack: %s for %d container(s) to %s", acks[0].AckStatus, len(acks), url)
			return nil
		}
	}
	return err
}

func (s *Server) post(ctx context.Context, url string, body any) (int, error) {
	raw, _ := json.Marshal(body)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(raw))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/json; charset=UTF-8")
	client := s.Client
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	_ = resp.Body.Close()
	return resp.StatusCode, nil
}

func (s *Server) wait() time.Duration {
	if s.Wait > 0 {
		return s.Wait
	}
	return 5 * time.Second
}

func keyIDs(h kms.Handover) []keyID {
	ids := make([]keyID, len(h.Keys))
	for i, k := range h.Keys {
		ids[i] = keyID{KeyID: kms.CanonToUUID(k.ID)}
	}
	return ids
}

func canonIDs(h kms.Handover) []string {
	ids := make([]string, len(h.Keys))
	for i, k := range h.Keys {
		ids[i] = k.ID
	}
	return ids
}

func mode(callback string) string {
	if callback == "" {
		return "synchronous"
	}
	return "asynchronous"
}

func peerName(n *kms.Node) string {
	if n == nil {
		return "unauthenticated client"
	}
	return n.KMEID
}

func errOrEmpty(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}
