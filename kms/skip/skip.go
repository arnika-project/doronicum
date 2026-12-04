// Package skip serves the Secure Key Integration Protocol (SKIP), draft-singh-skip-00.
// Hex-encoded keys and key IDs; a key fetched by ID is zeroized afterwards.
package skip

import (
	"encoding/hex"
	"net/http"

	"github.com/arnika-project/doronicum/kms"
)

type API struct{ KME *kms.KME }

func (a *API) Routes() map[string]kms.Handler {
	return map[string]kms.Handler{
		"/capabilities": a.capabilities,
		"/key":          a.key,
		"/key/{keyId}":  a.keyByID,
		"/entropy":      a.entropy,
	}
}

// FreezeKey makes FREEZE=skip freeze all SKIP endpoints.
func FreezeKey(*http.Request) string { return "SKIP" }

type capabilities struct {
	Entropy        bool     `json:"entropy"`
	Key            bool     `json:"key"`
	Algorithm      string   `json:"algorithm"`
	LocalSystemID  string   `json:"localSystemID"`
	RemoteSystemID []string `json:"remoteSystemID"`
}

type key struct {
	KeyID string `json:"keyId"`
	Key   string `json:"key"`
}

type entropy struct {
	RandomStr  string `json:"randomStr"`
	MinEntropy int    `json:"minentropy"`
}

// localID is this KME's SKIP system ID (localSystemID).
func (a *API) localID() string { return a.KME.Self.SKIPIDs[0] }

// remoteIDs are the KPs this one can synchronize a key with (§4.1.2): every other reachable
// SKIP system in the network. A single node also hosts the remote KP of the pair.
func (a *API) remoteIDs() []string {
	ids := []string{}
	for i := range a.KME.Net.Nodes {
		n := &a.KME.Net.Nodes[i]
		for _, id := range n.SKIPIDs {
			if id != a.localID() && a.KME.Reachable(n) {
				ids = append(ids, id)
			}
		}
	}
	return ids
}

func (a *API) capabilities(r *http.Request, _ []byte) (int, any) {
	if r.Method != http.MethodGet {
		return http.StatusMethodNotAllowed, errMethod
	}
	return http.StatusOK, capabilities{Entropy: true, Key: true, Algorithm: "PRF",
		LocalSystemID: a.localID(), RemoteSystemID: a.remoteIDs()}
}

var (
	errMethod   = kms.ErrMsg("Method not allowed")
	errNotFound = kms.ErrMsg("key not found")
	errRemote   = kms.ErrMsg("unknown remoteSystemID")
)

// remote returns remoteSystemID and the node hosting it.
func (a *API) remote(r *http.Request) (string, *kms.Node, int, any) {
	if r.Method != http.MethodGet {
		return "", nil, http.StatusMethodNotAllowed, errMethod
	}
	id := r.URL.Query().Get("remoteSystemID")
	if id == "" {
		return "", nil, http.StatusBadRequest, kms.ErrMsg("missing remoteSystemID")
	}
	node := a.KME.Net.SKIPHome(id)
	if node == nil || !a.KME.Reachable(node) {
		return "", nil, http.StatusBadRequest, errRemote
	}
	return id, node, 0, nil
}

// key: GET /key?remoteSystemID=<peer KP>[&size=<bits>] (§4.2), new key shared with that KP.
func (a *API) key(r *http.Request, _ []byte) (int, any) {
	remote, dest, status, payload := a.remote(r)
	if status != 0 {
		return status, payload
	}
	if remote == a.localID() {
		return http.StatusBadRequest, errRemote
	}
	size := kms.DefaultKeySize
	if err := kms.QueryInt(r.URL.Query(), "size", &size); err != nil {
		return http.StatusBadRequest, kms.ErrMsg(err.Error())
	}
	if err := kms.CheckKeySize(size); err != nil {
		return http.StatusBadRequest, kms.ErrMsg(err.Error())
	}
	ids, keys, err := a.KME.Issue(r.Context(), kms.SKIP, a.localID(), remote, dest, 1, size)
	if err != nil {
		return http.StatusServiceUnavailable, kms.ErrMsg(err.Error())
	}
	return http.StatusOK, key{KeyID: ids[0], Key: hex.EncodeToString(keys[0])}
}

// keyByID: GET /key/{keyId}?remoteSystemID=<KP that issued the key> (§4.2, §5 step 7).
// Delivered once, then zeroized (§4.2.2); unknown, used or malformed: 400 (Table 7).
func (a *API) keyByID(r *http.Request, _ []byte) (int, any) {
	issuer, origin, status, payload := a.remote(r)
	if status != 0 {
		return status, payload
	}
	for _, local := range a.KME.Self.SKIPIDs { // a single node hosts both KPs of the pair
		if local == issuer {
			continue
		}
		id, material, err := a.KME.Fetch(kms.SKIP, r.PathValue("keyId"), issuer, local, origin)
		if err != nil {
			continue
		}
		if !a.KME.Claim(id) {
			return http.StatusBadRequest, errNotFound
		}
		return http.StatusOK, key{KeyID: id, Key: hex.EncodeToString(material)}
	}
	return http.StatusBadRequest, errNotFound
}

// entropy: GET /entropy[?minentropy=<bits>] (§4.3), default 256 bits.
func (a *API) entropy(r *http.Request, _ []byte) (int, any) {
	if r.Method != http.MethodGet {
		return http.StatusMethodNotAllowed, errMethod
	}
	bits := kms.DefaultKeySize
	if err := kms.QueryInt(r.URL.Query(), "minentropy", &bits); err != nil {
		return http.StatusBadRequest, kms.ErrMsg(err.Error())
	}
	if err := kms.CheckKeySize(bits); err != nil {
		return http.StatusBadRequest, kms.ErrMsg(err.Error())
	}
	return http.StatusOK, entropy{RandomStr: hex.EncodeToString(a.KME.Keys.Random(bits / 8)), MinEntropy: bits}
}
