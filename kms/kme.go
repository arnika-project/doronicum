// Package kms is the simulated key management: key IDs and derivation, the topology of QKD
// links and interworking KMEs, key handover between them, and the shared HTTP plumbing used by
// the protocol packages kms/etsi (ETSI GS QKD 014), kms/skip (SKIP) and kms/etsi020 (ETSI GS
// QKD 020).
package kms

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"
)

var (
	ErrNotFound    = errors.New("key not found")
	ErrUnavailable = errors.New("key handover failed")
)

// Key is one key in a handover; ID is canonical (see CanonID).
type Key struct {
	ID    string
	Value []byte
}

// Handover passes keys towards the KME of To: over a QKD link, or with ETSI GS QKD 020
// ext_keys to an interworking KME of another QKD network.
type Handover struct {
	From string // initiator SAE / SKIP system
	To   string // target SAE / SKIP system
	Keys []Key
	// ExtOptional is ETSI 020 extension_optional: unsupported here, so passed on unchanged (§7.12).
	ExtOptional map[string]any
}

// KME is one key management entity.
//
// Key material comes from Keys (see KeyBackend). Between the two ends of a QKD link (a ═ b)
// both KMEs get the same key for a key ID, nothing is sent. A key for an SAE further away (a -> d)
// is random; it travels over the QKD link (one-time pad with the link key) to the interworking
// KME b, from there with ETSI GS QKD 020 ext_keys to c, and over c's QKD link to d. The issuing
// KME returns the key only once the handover is acknowledged (ETSI 020 §4.2, NOTE 2).
type KME struct {
	Net    *Network
	Self   *Node
	seed   []byte // key ID tags (NewKeyID)
	client *http.Client

	// Keys is the source of key material, Simulated{seed} unless replaced.
	Keys KeyBackend

	// Interop passes keys to an interworking KME (ETSI GS QKD 020 ext_keys). Set by kms/etsi020.
	Interop func(ctx context.Context, peer *Node, h Handover) error
	// InteropVoid voids keys at an interworking KME (ETSI GS QKD 020 ext_keys/void) and returns
	// the status of each canonical ID it learned. Set by kms/etsi020.
	InteropVoid func(ctx context.Context, peer *Node, from, to string, ids []string) map[string]string

	mu      sync.Mutex
	issued  map[string]bool    // keys for SAEs / SKIP systems on this node, until claimed
	used    map[string]bool    // claimed or voided keys: each key is delivered at most once
	stored  map[string]stored  // keys handed over to this KME for its SAEs
	transit map[string]transit // keys this KME passed on, for void
}

type stored struct {
	from, to string
	value    []byte
}

type transit struct{ next, from, to string }

func NewKME(net *Network, self string, seed []byte) (*KME, error) {
	node := net.Node(self)
	if node == nil {
		return nil, fmt.Errorf("node %q not in network", self)
	}
	return &KME{
		Net: net, Self: node, seed: seed, Keys: Simulated{Seed: seed},
		client:  &http.Client{Timeout: 10 * time.Second},
		issued:  map[string]bool{},
		used:    map[string]bool{},
		stored:  map[string]stored{},
		transit: map[string]transit{},
	}, nil
}

// SingleNode is the default: one process is the whole QKD network, serving both SAEs and
// both SKIP systems itself.
func SingleNode(kmeID string, saes, skipIDs []string, seed []byte) *KME {
	net := &Network{Nodes: []Node{{ID: "local", KMEID: kmeID, SAEs: saes, SKIPIDs: skipIDs}}}
	k, _ := NewKME(net, "local", seed)
	return k
}

// Reachable reports whether keys can be exchanged with dest at all.
func (k *KME) Reachable(dest *Node) bool { return k.Net.Path(k.Self.ID, dest.ID) != nil }

// Issue creates n keys from -> to, where to is attached to dest, and returns their IDs in
// format f. Keys leaving this QKD link are handed over first; ErrUnavailable if that fails.
func (k *KME) Issue(ctx context.Context, f Format, from, to string, dest *Node, n, sizeBits int) ([]string, [][]byte, error) {
	ids, keys := make([]string, n), make([][]byte, n)
	h := Handover{From: from, To: to}
	for i := range ids {
		ids[i] = k.NewKeyID(f, from, to, sizeBits)
		canon, _ := CanonID(f, ids[i])
		switch {
		case dest.ID == k.Self.ID:
			k.mu.Lock()
			k.issued[canon] = true
			k.mu.Unlock()
			keys[i] = k.Keys.LinkKey(dest.ID, dest.ID, canon, sizeBits/8)
		case k.Net.Linked(k.Self.ID, dest.ID):
			keys[i] = k.Keys.LinkKey(k.Self.ID, dest.ID, canon, sizeBits/8)
		default:
			keys[i] = k.Keys.Random(sizeBits / 8)
			h.Keys = append(h.Keys, Key{ID: canon, Value: keys[i]})
		}
	}
	if len(h.Keys) > 0 {
		if err := k.Deliver(ctx, h); err != nil {
			log.Printf("[HANDOVER] %d key(s) %s -> %s failed: %v", len(h.Keys), from, to, err)
			return nil, nil, ErrUnavailable
		}
	}
	return ids, keys, nil
}

// Deliver moves h one hop towards the KME of h.To, or stores it if that is this KME. It returns
// once the keys reached the target's KME.
func (k *KME) Deliver(ctx context.Context, h Handover) error {
	dest := k.Net.Home(h.To)
	if dest == nil {
		return fmt.Errorf("unknown target %q", h.To)
	}
	if dest.ID == k.Self.ID {
		k.mu.Lock()
		defer k.mu.Unlock()
		for _, key := range h.Keys {
			k.stored[key.ID] = stored{from: h.From, to: h.To, value: key.Value}
		}
		return nil
	}
	path := k.Net.Path(k.Self.ID, dest.ID)
	if path == nil {
		return fmt.Errorf("no route to %q", h.To)
	}
	next := k.Net.Node(path[1])
	var err error
	switch {
	case k.Net.Linked(k.Self.ID, next.ID):
		err = k.push(ctx, next, h)
	case k.Interop != nil:
		err = k.Interop(ctx, next, h)
	default:
		err = errors.New("ETSI GS QKD 020 not configured")
	}
	if err != nil {
		return err
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	for _, key := range h.Keys {
		k.transit[key.ID] = transit{next: next.ID, from: h.From, to: h.To} // ponytail: never expires, like used
	}
	return nil
}

// Between returns the canonical IDs of all undelivered keys from -> to held by or passed on
// through this KME (ETSI 020 void with all_confirmation).
func (k *KME) Between(from, to string) []string {
	k.mu.Lock()
	defer k.mu.Unlock()
	var ids []string
	for id, s := range k.stored {
		if s.from == from && s.to == to {
			ids = append(ids, id)
		}
	}
	for id, t := range k.transit {
		if t.from == from && t.to == to && !k.used[id] {
			ids = append(ids, id)
		}
	}
	return ids
}

// Fetch returns the key raw (format f) issued by from for to, where from is attached to origin.
// It changes no state: the caller claims the keys it delivers.
func (k *KME) Fetch(f Format, raw, from, to string, origin *Node) (string, []byte, error) {
	var canon string
	var key []byte
	if origin.ID == k.Self.ID || k.Net.Linked(origin.ID, k.Self.ID) {
		c, size, ok := k.ParseKeyID(f, raw, from, to)
		k.mu.Lock()
		local := k.issued[c]
		k.mu.Unlock()
		if !ok || (origin.ID == k.Self.ID && !local) {
			return "", nil, ErrNotFound
		}
		canon, key = c, k.Keys.LinkKey(origin.ID, k.Self.ID, c, size/8)
	} else {
		c, ok := CanonID(f, raw)
		k.mu.Lock()
		s, found := k.stored[c]
		k.mu.Unlock()
		if !ok || !found || s.from != from || s.to != to {
			return "", nil, ErrNotFound
		}
		canon, key = c, s.value
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.used[canon] {
		return "", nil, ErrNotFound
	}
	return canon, key, nil
}

// IssuedFor reports whether raw (format f) is a key from -> to, available or not.
func (k *KME) IssuedFor(f Format, raw, from, to string, origin *Node) bool {
	if origin.ID == k.Self.ID || k.Net.Linked(origin.ID, k.Self.ID) {
		_, _, ok := k.ParseKeyID(f, raw, from, to)
		return ok
	}
	c, _ := CanonID(f, raw)
	k.mu.Lock()
	defer k.mu.Unlock()
	s, ok := k.stored[c]
	return ok && s.from == from && s.to == to
}

// Claim marks keys as delivered, all or none: false if any of them was claimed before.
// ETSI 014 §5.4 and SKIP §4.2.2: a key is removed once it reached the receiving side.
func (k *KME) Claim(ids ...string) bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	seen := map[string]bool{}
	for _, id := range ids {
		if k.used[id] || seen[id] { // a key named twice would be delivered twice
			return false
		}
		seen[id] = true
	}
	for _, id := range ids {
		k.used[id] = true // ponytail: unbounded, one entry per delivered key; expire if runs get long
		delete(k.issued, id)
		delete(k.stored, id)
	}
	return true
}

// Void statuses, as ETSI GS QKD 020 ack_status.
const (
	Voided       = "voided"
	FailedToVoid = "failed to void"
	NotPresent   = "key not present"
)

// Void discards keys handed over to or through this KME so no SAE gets them (ETSI 020 §6.4),
// and returns the status of each canonical ID.
func (k *KME) Void(ctx context.Context, ids []string) map[string]string {
	type hop struct{ next, from, to string }
	status := map[string]string{}
	onward := map[hop][]string{} // keys passed on, per next node and SAE pair
	k.mu.Lock()
	for _, id := range ids {
		_, here := k.stored[id]
		switch {
		case k.used[id]:
			status[id] = FailedToVoid // already delivered to an SAE
		case here:
			delete(k.stored, id)
			k.used[id] = true
			status[id] = Voided
		case k.transit[id].next != "":
			h := hop(k.transit[id])
			onward[h] = append(onward[h], id)
		default:
			status[id] = NotPresent
		}
	}
	k.mu.Unlock()
	for h, ids := range onward {
		res := map[string]string{}
		var err error
		switch next := k.Net.Node(h.next); {
		case k.Net.Linked(k.Self.ID, h.next):
			err = k.post(ctx, next, "/link/v1/void", linkVoid{From: k.Self.ID, KeyIDs: ids}, &res)
		case k.InteropVoid != nil:
			res = k.InteropVoid(ctx, next, h.from, h.to, ids)
		default:
			err = errors.New("ETSI GS QKD 020 not configured")
		}
		for _, id := range ids {
			if status[id] = res[id]; err != nil || status[id] == "" {
				status[id] = FailedToVoid
			}
		}
	}
	return status
}

// ---- QKD link between the two KMEs of one QKD network (vendor-internal, not ETSI) ----
//
// How a QKD network moves a key between its KMEs is up to the vendor (ETSI GS QKD 020 §4.7
// steps 2, 5 and 8). doronicum pushes it to the KME at the other end of the link, one-time
// padded with the link key, and that KME delivers it onwards before it answers. Plain HTTP on
// the KME's internal port; the Caddy front ends answer /link/* with 404.

type linkKeys struct {
	From      string    `json:"from"` // sending node
	Initiator string    `json:"initiator"`
	Target    string    `json:"target"`
	Keys      []linkKey `json:"keys"`
	// ExtOptional travels with the keys to the next interworking KME (ETSI 020 §7.12).
	ExtOptional map[string]any `json:"extension_optional,omitempty"`
}

type linkKey struct {
	ID     string `json:"id"`
	Sealed string `json:"sealed"`
}

type linkVoid struct {
	From   string   `json:"from"`
	KeyIDs []string `json:"key_ids"`
}

func (k *KME) push(ctx context.Context, next *Node, h Handover) error {
	req := linkKeys{From: k.Self.ID, Initiator: h.From, Target: h.To, ExtOptional: h.ExtOptional}
	for _, key := range h.Keys {
		sealed := xor(key.Value, k.pad(k.Self.ID, next.ID, key.ID, len(key.Value)))
		req.Keys = append(req.Keys, linkKey{ID: key.ID, Sealed: base64.StdEncoding.EncodeToString(sealed)})
	}
	log.Printf("[LINK] %d key(s) %s -> %s: %s pushes to %s", len(h.Keys), h.From, h.To, k.Self.ID, next.ID)
	return k.post(ctx, next, "/link/v1/keys", req, nil)
}

// pad is the one-time pad protecting a key on the QKD link a-b.
func (k *KME) pad(a, b, id string, n int) []byte {
	return k.Keys.LinkKey(a, b, "otp:"+id, n)
}

func (k *KME) post(ctx context.Context, to *Node, path string, body, out any) error {
	raw, _ := json.Marshal(body)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, to.URL+path, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := k.client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK { // the next KME's reason, so it shows in this KME's log too
		why, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("%s%s: HTTP %d %s", to.ID, path, resp.StatusCode, strings.TrimSpace(string(why)))
	}
	if out != nil {
		return json.NewDecoder(resp.Body).Decode(out)
	}
	return nil
}

// LinkKeys serves POST /link/v1/keys from the KME at the other end of a QKD link.
func (k *KME) LinkKeys(r *http.Request, body []byte) (int, any) {
	if r.Method != http.MethodPost {
		return http.StatusMethodNotAllowed, ErrMsg("Method not allowed")
	}
	var req linkKeys
	if json.Unmarshal(body, &req) != nil || !k.Net.Linked(req.From, k.Self.ID) || len(req.Keys) == 0 {
		return http.StatusBadRequest, ErrMsg("invalid link request")
	}
	h := Handover{From: req.Initiator, To: req.Target, ExtOptional: req.ExtOptional}
	for _, key := range req.Keys {
		sealed, err := base64.StdEncoding.DecodeString(key.Sealed)
		if err != nil {
			return http.StatusBadRequest, ErrMsg("invalid link request")
		}
		h.Keys = append(h.Keys, Key{ID: key.ID, Value: xor(sealed, k.pad(req.From, k.Self.ID, key.ID, len(sealed)))})
	}
	if err := k.Deliver(r.Context(), h); err != nil {
		log.Printf("[LINK] %d key(s) %s -> %s from %s: %v", len(h.Keys), h.From, h.To, req.From, err)
		return http.StatusServiceUnavailable, ErrMsg(err.Error())
	}
	return http.StatusOK, map[string]int{"delivered": len(h.Keys)}
}

// LinkVoid serves POST /link/v1/void from the KME at the other end of a QKD link.
func (k *KME) LinkVoid(r *http.Request, body []byte) (int, any) {
	if r.Method != http.MethodPost {
		return http.StatusMethodNotAllowed, ErrMsg("Method not allowed")
	}
	var req linkVoid
	if json.Unmarshal(body, &req) != nil || !k.Net.Linked(req.From, k.Self.ID) {
		return http.StatusBadRequest, ErrMsg("invalid link request")
	}
	return http.StatusOK, k.Void(r.Context(), req.KeyIDs)
}
