package kms

import (
	"encoding/json"
	"fmt"
	"os"
	"slices"
)

// Node is one KME and the SAEs / SKIP systems it serves.
type Node struct {
	ID         string   `json:"id"`          // a, b, c, d
	KMEID      string   `json:"kme_id"`      // ETSI KME ID, default kme-<id>
	SKIPIDs    []string `json:"skip_ids"`    // SKIP system IDs hosted here; [0] is this KME's localSystemID
	SAEs       []string `json:"saes"`        // ETSI SAE IDs attached here
	URL        string   `json:"url"`         // QKD link peers reach this KME here, e.g. http://kms-a:8080
	InteropURL string   `json:"interop_url"` // ETSI GS QKD 020 base URL, e.g. https://kme-b:9445
}

// Network is the topology every KME knows:
//   - Links are QKD links within one QKD network (a ═ b, c ═ d): both ends hold the same key
//     stream, simulated by a link secret derived from KEY_SEED.
//   - Interop pairs are KMEs of different QKD networks in one interworking node (b ─ c). They
//     share no secret and pass keys with ETSI GS QKD 020 ext_keys.
type Network struct {
	Nodes   []Node      `json:"nodes"`
	Links   [][2]string `json:"links"`
	Interop [][2]string `json:"interop"`
}

// DefaultNetwork is the topology when NODE is set without NETWORK: one pair, kme-a ═ kme-b.
const DefaultNetwork = `{
  "nodes": [
    { "id": "a", "kme_id": "kme-a", "saes": ["sae-a"], "url": "http://127.0.0.1:8081" },
    { "id": "b", "kme_id": "kme-b", "saes": ["sae-b"], "url": "http://127.0.0.1:8082" }
  ],
  "links": [["a", "b"]]
}`

// LoadNetwork reads and validates a network file; "" is DefaultNetwork.
func LoadNetwork(path string) (*Network, error) {
	raw, err := []byte(DefaultNetwork), error(nil)
	if path != "" {
		raw, err = os.ReadFile(path)
	} else {
		path = "built-in network"
	}
	if err != nil {
		return nil, err
	}
	var n Network
	if err := json.Unmarshal(raw, &n); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &n, n.validate()
}

func (n *Network) validate() error {
	seen := map[string]string{}
	claim := func(kind, id, node string) error {
		if id == "" {
			return fmt.Errorf("node %q: empty %s", node, kind)
		}
		if other, dup := seen[kind+":"+id]; dup {
			return fmt.Errorf("%s %q on nodes %q and %q", kind, id, other, node)
		}
		seen[kind+":"+id] = node
		return nil
	}
	for i := range n.Nodes {
		nd := &n.Nodes[i]
		if nd.KMEID == "" {
			nd.KMEID = "kme-" + nd.ID
		}
		if len(nd.SKIPIDs) == 0 {
			nd.SKIPIDs = []string{nd.ID}
		}
		if err := claim("node", nd.ID, nd.ID); err != nil {
			return err
		}
		// One namespace: ETSI 020 names SAEs and SKIP systems alike in initiator/target IDs.
		for _, id := range slices.Concat(nd.SAEs, nd.SKIPIDs) {
			if err := claim("SAE/SKIP ID", id, nd.ID); err != nil {
				return err
			}
		}
	}
	for _, l := range slices.Concat(n.Links, n.Interop) {
		if n.Node(l[0]) == nil || n.Node(l[1]) == nil || l[0] == l[1] {
			return fmt.Errorf("link %v: unknown or identical nodes", l)
		}
	}
	for _, l := range n.Interop {
		for _, id := range l {
			if n.Node(id).InteropURL == "" {
				return fmt.Errorf("interop %v: node %q has no interop_url", l, id)
			}
		}
	}
	for _, nd := range n.Nodes { // SKIP §4.1.2: capabilities MUST name at least one remote system
		if len(nd.SKIPIDs) < 2 && !slices.ContainsFunc(n.Nodes, func(m Node) bool { return m.ID != nd.ID && n.Path(nd.ID, m.ID) != nil }) {
			return fmt.Errorf("node %q: no link or interop to another node, so it has no peer", nd.ID)
		}
	}
	return nil
}

func (n *Network) Node(id string) *Node {
	for i := range n.Nodes {
		if n.Nodes[i].ID == id {
			return &n.Nodes[i]
		}
	}
	return nil
}

// SAEHome returns the node an SAE is attached to.
func (n *Network) SAEHome(sae string) *Node {
	for i := range n.Nodes {
		if slices.Contains(n.Nodes[i].SAEs, sae) {
			return &n.Nodes[i]
		}
	}
	return nil
}

// Home returns the node of an SAE or SKIP system ID.
func (n *Network) Home(id string) *Node {
	if h := n.SAEHome(id); h != nil {
		return h
	}
	return n.SKIPHome(id)
}

// Linked reports whether a and b are the two ends of a QKD link.
func (n *Network) Linked(a, b string) bool { return has(n.Links, a, b) }

func has(pairs [][2]string, a, b string) bool {
	return slices.ContainsFunc(pairs, func(p [2]string) bool { return p == [2]string{a, b} || p == [2]string{b, a} })
}

// SKIPHome returns the node hosting a SKIP system ID.
func (n *Network) SKIPHome(id string) *Node {
	for i := range n.Nodes {
		if slices.Contains(n.Nodes[i].SKIPIDs, id) {
			return &n.Nodes[i]
		}
	}
	return nil
}

// Path is the canonical shortest path from -> to over QKD links and interop pairs
// (BFS, neighbours in sorted order), or nil.
func (n *Network) Path(from, to string) []string {
	prev := map[string]string{from: ""}
	queue := []string{from}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		if cur == to {
			path := []string{to}
			for p := prev[to]; p != ""; p = prev[p] {
				path = append([]string{p}, path...)
			}
			return path
		}
		for _, nb := range n.neighbours(cur) {
			if _, ok := prev[nb]; !ok {
				prev[nb] = cur
				queue = append(queue, nb)
			}
		}
	}
	return nil
}

func (n *Network) neighbours(id string) []string {
	var out []string
	for _, l := range slices.Concat(n.Links, n.Interop) {
		switch id {
		case l[0]:
			out = append(out, l[1])
		case l[1]:
			out = append(out, l[0])
		}
	}
	slices.Sort(out)
	return out
}
