// Package etsi serves the ETSI GS QKD 014 V1.1.1 key delivery API.
package etsi

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/arnika-project/doronicum/kms"
)

type API struct{ KME *kms.KME }

func (a *API) Routes() map[string]kms.Handler {
	return map[string]kms.Handler{
		"/api/v1/keys/{sae}/enc_keys": a.encKeys,
		"/api/v1/keys/{sae}/dec_keys": a.decKeys,
		"/api/v1/keys/{sae}/status":   a.status,
	}
}

// FreezeKey makes FREEZE work per SAE in the path.
func FreezeKey(r *http.Request) string { return r.PathValue("sae") }

type keyContainer struct {
	Keys []key `json:"keys"`
}

type key struct {
	KeyID string `json:"key_ID"`
	Key   string `json:"key"`
}

type statusResponse struct {
	SourceKMEID    string `json:"source_KME_ID"`
	TargetKMEID    string `json:"target_KME_ID"`
	MasterSAEID    string `json:"master_SAE_ID"`
	BackupSAEID    string `json:"slave_SAE_ID"`
	KeySize        int    `json:"key_size"`
	StoredKeyCount int    `json:"stored_key_count"`
	MaxKeyCount    int    `json:"max_key_count"`
	MaxKeyPerReq   int    `json:"max_key_per_request"`
	MaxKeySize     int    `json:"max_key_size"`
	MinKeySize     int    `json:"min_key_size"`
	MaxSAEIDCount  int    `json:"max_SAE_ID_count"`
}

// The pool is bottomless; status reports it as always full.
const poolKeyCount = 100000

var (
	errUnknownSAE = kms.ErrMsg("unknown SAE ID")
	errNotFound   = kms.ErrMsg("one or more keys specified are not found on KME") // §6.4
	errMethod     = kms.ErrMsg("Method not allowed")
)

// caller is the SAE making the request. KMEs identify it by its certificate (§4, §5.1):
// behind caddy/Caddyfile.mtls the client certificate CN is the SAE ID, and an SAE not attached
// to this KME gets 401. Without a client certificate (plain HTTP, TLS only) the caller is
// assumed to be the first SAE on this KME other than peer.
func (a *API) caller(r *http.Request, peer string) (string, int, any) {
	if cn := kms.ClientCN(r); cn != "" {
		if !slices.Contains(a.KME.Self.SAEs, cn) {
			return "", http.StatusUnauthorized, nil
		}
		return cn, 0, nil
	}
	for _, sae := range a.KME.Self.SAEs {
		if sae != peer {
			return sae, 0, nil
		}
	}
	return "", http.StatusBadRequest, kms.ErrMsg("no SAE on this KME other than " + peer)
}

// master returns the calling master SAE and the home of backup_SAE_ID for status and enc_keys.
func (a *API) master(r *http.Request) (string, *kms.Node, int, any) {
	backup := r.PathValue("sae")
	home := a.KME.Net.SAEHome(backup)
	if home == nil {
		return "", nil, http.StatusBadRequest, errUnknownSAE
	}
	master, status, payload := a.caller(r, backup)
	switch {
	case status != 0:
		return "", nil, status, payload
	case master == backup:
		return "", nil, http.StatusBadRequest, kms.ErrMsg("master and backup SAE must differ")
	case !a.KME.Reachable(home):
		return "", nil, http.StatusBadRequest, kms.ErrMsg("no QKD path to SAE")
	}
	return master, home, 0, nil
}

// status: GET /api/v1/keys/{backup_SAE_ID}/status, called by the master SAE (§5.2, §6.1).
func (a *API) status(r *http.Request, _ []byte) (int, any) {
	if r.Method != http.MethodGet {
		return http.StatusMethodNotAllowed, errMethod
	}
	master, home, status, payload := a.master(r)
	if status != 0 {
		return status, payload
	}
	return http.StatusOK, statusResponse{
		SourceKMEID:    a.KME.Self.KMEID,
		TargetKMEID:    home.KMEID,
		MasterSAEID:    master,
		BackupSAEID:    r.PathValue("sae"),
		KeySize:        kms.DefaultKeySize,
		StoredKeyCount: poolKeyCount,
		MaxKeyCount:    poolKeyCount,
		MaxKeyPerReq:   kms.MaxKeysPerRequest,
		MaxKeySize:     kms.MaxKeySize,
		MinKeySize:     kms.MinKeySize,
	}
}

type encKeysRequest struct {
	Number                 int               `json:"number"`
	Size                   int               `json:"size"`
	AdditionalBackupSAEIDs []string          `json:"additional_slave_SAE_IDs"`
	ExtensionMandatory     []json.RawMessage `json:"extension_mandatory"`
}

// encKeys: /api/v1/keys/{backup_SAE_ID}/enc_keys (§5.3, §6.2).
// Parameters come from the query string and/or a JSON body on GET or POST; the body wins.
// extension_optional is ignored, as §6.2 allows.
func (a *API) encKeys(r *http.Request, body []byte) (int, any) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		return http.StatusMethodNotAllowed, errMethod
	}
	master, dest, status, payload := a.master(r)
	if status != 0 {
		return status, payload
	}

	req := encKeysRequest{Number: 1, Size: kms.DefaultKeySize}
	query := r.URL.Query()
	for name, dst := range map[string]*int{"number": &req.Number, "size": &req.Size} {
		if err := kms.QueryInt(query, name, dst); err != nil {
			return http.StatusBadRequest, kms.ErrMsg(err.Error())
		}
	}
	switch {
	case len(body) > 0:
		if err := json.Unmarshal(body, &req); err != nil {
			return http.StatusBadRequest, kms.ErrMsg("invalid JSON payload")
		}
	case r.Method == http.MethodPost && len(query) == 0:
		return http.StatusBadRequest, kms.ErrMsg("invalid JSON payload")
	}

	if len(req.AdditionalBackupSAEIDs) > 0 {
		return http.StatusBadRequest, kms.ErrMsg("additional_slave_SAE_IDs not supported (max_SAE_ID_count is 0)")
	}
	if len(req.ExtensionMandatory) > 0 {
		return http.StatusBadRequest, kms.ErrMsg("not all extension_mandatory parameters are supported") // §6.2
	}
	if req.Number < 1 || req.Number > kms.MaxKeysPerRequest {
		return http.StatusBadRequest, kms.ErrMsg(fmt.Sprintf("unsupported number: %d (1..%d)", req.Number, kms.MaxKeysPerRequest))
	}
	if err := kms.CheckKeySize(req.Size); err != nil {
		return http.StatusBadRequest, kms.ErrMsg(err.Error())
	}

	ids, material, err := a.KME.Issue(r.Context(), kms.ETSI, master, r.PathValue("sae"), dest, req.Number, req.Size)
	if err != nil {
		return http.StatusServiceUnavailable, kms.ErrMsg(err.Error())
	}
	keys := make([]key, req.Number)
	for i := range keys {
		keys[i] = key{KeyID: ids[i], Key: base64.StdEncoding.EncodeToString(material[i])}
	}
	return http.StatusOK, keyContainer{Keys: keys}
}

// decKeys: /api/v1/keys/{master_SAE_ID}/dec_keys (§5.4, §6.4), called by the backup SAE.
// Accepts ?key_ID=, {"key_IDs":[{"key_ID":"…"}]} and the non-standard {"key_IDs":["…"]},
// on GET or POST (some IKEv2 clients send GET with a JSON body). All keys or none are
// delivered, each once; a requestor that is not the backup the keys were issued for gets 401.
func (a *API) decKeys(r *http.Request, body []byte) (int, any) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		return http.StatusMethodNotAllowed, errMethod
	}
	master := r.PathValue("sae")
	origin := a.KME.Net.SAEHome(master)
	if origin == nil {
		return http.StatusBadRequest, errUnknownSAE
	}
	backups := []string{}
	if cn := kms.ClientCN(r); cn != "" {
		if !slices.Contains(a.KME.Self.SAEs, cn) {
			return http.StatusUnauthorized, nil
		}
		backups = append(backups, cn)
	} else {
		for _, sae := range a.KME.Self.SAEs {
			if sae != master {
				backups = append(backups, sae)
			}
		}
	}

	ids, status, payload := keyIDs(r, body)
	if status != 0 {
		return status, payload
	}

	keys := make([]key, 0, len(ids))
	claim := make([]string, 0, len(ids))
	for _, raw := range ids {
		id, material, ok := a.fetch(raw, master, origin, backups)
		if !ok {
			if a.issuedToOtherSAE(raw, master, origin, backups) {
				return http.StatusUnauthorized, nil
			}
			return http.StatusBadRequest, errNotFound
		}
		keys = append(keys, key{KeyID: kms.ExternalID(kms.ETSI, id), Key: base64.StdEncoding.EncodeToString(material)})
		claim = append(claim, id)
	}
	if !a.KME.Claim(claim...) {
		return http.StatusBadRequest, errNotFound
	}
	return http.StatusOK, keyContainer{Keys: keys}
}

// keyIDs collects the requested key IDs from the query and the body.
func keyIDs(r *http.Request, body []byte) ([]string, int, any) {
	var ids []string
	if id := strings.TrimSpace(r.URL.Query().Get("key_ID")); id != "" {
		ids = append(ids, id)
	}
	if len(body) > 0 {
		var req struct {
			KeyIDs []json.RawMessage `json:"key_IDs"`
		}
		if err := json.Unmarshal(body, &req); err != nil {
			return nil, http.StatusBadRequest, kms.ErrMsg("invalid JSON payload")
		}
		for _, raw := range req.KeyIDs {
			var entry struct {
				KeyID string `json:"key_ID"`
			}
			var id string
			if json.Unmarshal(raw, &entry) == nil {
				id = entry.KeyID
			} else if json.Unmarshal(raw, &id) != nil {
				return nil, http.StatusBadRequest, kms.ErrMsg("invalid key_IDs entry")
			}
			if id = strings.TrimSpace(id); id == "" {
				return nil, http.StatusBadRequest, kms.ErrMsg("key_ID cannot be empty")
			}
			ids = append(ids, id)
		}
	}
	if len(ids) == 0 {
		return nil, http.StatusBadRequest, kms.ErrMsg("missing key_ID")
	}
	if len(ids) > kms.MaxKeysPerRequest {
		return nil, http.StatusBadRequest, kms.ErrMsg(fmt.Sprintf("too many key_IDs: %d (max %d)", len(ids), kms.MaxKeysPerRequest))
	}
	return ids, 0, nil
}

// fetch returns the key id of master for one of backups.
func (a *API) fetch(id, master string, origin *kms.Node, backups []string) (string, []byte, bool) {
	for _, backup := range backups {
		if canon, key, err := a.KME.Fetch(kms.ETSI, id, master, backup, origin); err == nil {
			return canon, key, true
		}
	}
	return "", nil, false
}

// issuedToOtherSAE reports whether id was issued by master for an SAE other than backups.
func (a *API) issuedToOtherSAE(id, master string, origin *kms.Node, backups []string) bool {
	for _, n := range a.KME.Net.Nodes {
		for _, sae := range n.SAEs {
			if !slices.Contains(backups, sae) && a.KME.IssuedFor(kms.ETSI, id, master, sae, origin) {
				return true
			}
		}
	}
	return false
}
