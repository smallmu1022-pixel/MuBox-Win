package node

import (
	"sort"
	"strings"
)

// NodeChange is one entry of a subscription diff. It carries names
// and fingerprint IDs only — never credentials or parameter values.
// Fields lists the names of connection parameters that changed
// (e.g. "port", "uuid"), never their values.
type NodeChange struct {
	Name    string   `json:"name"`
	OldName string   `json:"oldName,omitempty"`
	OldID   string   `json:"oldId,omitempty"`
	NewID   string   `json:"newId,omitempty"`
	Fields  []string `json:"fields,omitempty"`
}

// SubDiff is the change summary of one subscription update plus the
// old->new pairing used for anti-breakage reference migration.
// Pairing maps an old fingerprint ID to its successor node when the
// airport changed connection parameters (fingerprint changed) but
// the node is unambiguously the same entry. Renames maps an old
// display name to the new one for paired/kept nodes whose name
// changed, so name-based references can follow.
type SubDiff struct {
	Added        []NodeChange
	Removed      []NodeChange
	Renamed      []NodeChange
	ParamChanged []NodeChange
	Kept         int // fingerprint unchanged (renames included)
	Pairing      map[string]*Node
	Renames      map[string]string
}

// Changed reports whether anything at all changed.
func (d SubDiff) Changed() bool {
	return len(d.Added)+len(d.Removed)+len(d.Renamed)+len(d.ParamChanged) > 0
}

// DiffSubscription pairs old subscription nodes with freshly fetched
// ones from the SAME group and summarises the change. Pairing is
// deliberately conservative — a wrong migration silently chains
// through the wrong node, which is worse than a stale reference the
// user re-picks:
//
//  1. identical fingerprint (kept; a name change is a rename);
//  2. same display name, unique on both sides (parameter change);
//  3. same server+protocol, unique on both sides (rename plus
//     parameter change).
//
// Anything ambiguous (duplicate names, several nodes on one server)
// stays unpaired: added/removed, and references to it surface as
// stale exactly as before. Pairing is one-to-one; each tier only
// consumes nodes left over by the previous tier. Callers must pass
// only the updating group's old nodes — cross-group pairing could
// steal another airport's identical entry.
func DiffSubscription(oldNodes, newNodes []*Node) SubDiff {
	diff := SubDiff{
		Pairing: map[string]*Node{},
		Renames: map[string]string{},
	}
	// Airport info entries (剩余流量/到期 notices) are excluded:
	// they are never fronts or exits and their names churn with
	// the traffic figures on every update.
	oldLeft := diffableNodes(oldNodes)
	newLeft := diffableNodes(newNodes)

	oldNameCount := countBy(oldLeft, func(n *Node) string { return n.Name })
	newNameCount := countBy(newLeft, func(n *Node) string { return n.Name })
	noteRename := func(old, new *Node) {
		if old.Name == new.Name || old.Name == "" || new.Name == "" {
			return
		}
		// Name-based references can only follow when the old name
		// identified exactly one node and the new name is not
		// already taken by another entry.
		if oldNameCount[old.Name] == 1 && newNameCount[new.Name] == 1 {
			diff.Renames[old.Name] = new.Name
		}
	}

	// Tier 1: identical fingerprint.
	newByID := map[string][]*Node{}
	for _, n := range newLeft {
		newByID[n.ID()] = append(newByID[n.ID()], n)
	}
	var rest []*Node
	for _, old := range oldLeft {
		if cands := newByID[old.ID()]; len(cands) > 0 {
			new := cands[0]
			newByID[old.ID()] = cands[1:]
			diff.Kept++
			if old.Name != new.Name {
				diff.Renamed = append(diff.Renamed, NodeChange{
					Name: new.Name, OldName: old.Name,
					OldID: old.ID(), NewID: new.ID(),
				})
				noteRename(old, new)
			}
			continue
		}
		rest = append(rest, old)
	}
	oldLeft = rest
	newLeft = nil
	for _, cands := range newByID {
		newLeft = append(newLeft, cands...)
	}
	sortNodesByName(newLeft)

	// Tiers 2 and 3 share the unique-key pairing shape.
	pairUnique := func(key func(*Node) string) {
		oldCount := countBy(oldLeft, key)
		newCount := countBy(newLeft, key)
		newByKey := map[string]*Node{}
		for _, n := range newLeft {
			if k := key(n); k != "" && newCount[k] == 1 {
				newByKey[k] = n
			}
		}
		var oldRest []*Node
		consumed := map[*Node]bool{}
		for _, old := range oldLeft {
			k := key(old)
			new, ok := newByKey[k]
			if k == "" || oldCount[k] != 1 || !ok || consumed[new] {
				oldRest = append(oldRest, old)
				continue
			}
			consumed[new] = true
			diff.Pairing[old.ID()] = new
			diff.ParamChanged = append(diff.ParamChanged, NodeChange{
				Name: new.Name, OldName: old.Name,
				OldID: old.ID(), NewID: new.ID(),
				Fields: ChangedFields(old, new),
			})
			noteRename(old, new)
		}
		oldLeft = oldRest
		var newRest []*Node
		for _, n := range newLeft {
			if !consumed[n] {
				newRest = append(newRest, n)
			}
		}
		newLeft = newRest
	}

	// Tier 2: same display name, unique on both sides.
	pairUnique(func(n *Node) string { return strings.TrimSpace(n.Name) })
	// Tier 3: same server+protocol, unique on both sides.
	pairUnique(func(n *Node) string {
		server := strings.ToLower(strings.TrimSpace(n.Server))
		if server == "" {
			return ""
		}
		return strings.ToLower(n.Protocol) + "\x00" + server
	})

	for _, n := range oldLeft {
		diff.Removed = append(diff.Removed, NodeChange{Name: n.Name, OldID: n.ID()})
	}
	for _, n := range newLeft {
		diff.Added = append(diff.Added, NodeChange{Name: n.Name, NewID: n.ID()})
	}
	sortChanges(diff.Added)
	sortChanges(diff.Removed)
	sortChanges(diff.Renamed)
	sortChanges(diff.ParamChanged)
	return diff
}

// ChangedFields lists the fingerprint parameter names whose values
// differ between two nodes. Values are never returned: several are
// credentials. It diffs the same canonical rendering ID() hashes,
// so every parameter that can change the fingerprint is covered.
func ChangedFields(a, b *Node) []string {
	if a == nil || b == nil {
		return nil
	}
	parse := func(s string) map[string]string {
		m := map[string]string{}
		for _, line := range strings.Split(s, "\n") {
			if k, v, ok := strings.Cut(line, "="); ok {
				m[k] = v
			}
		}
		return m
	}
	pa, pb := parse(a.fingerprintParams()), parse(b.fingerprintParams())
	seen := map[string]bool{}
	var fields []string
	add := func(k string) {
		if strings.HasPrefix(k, "header ") {
			k = "transportHeaders"
		}
		if !seen[k] {
			seen[k] = true
			fields = append(fields, k)
		}
	}
	for k, va := range pa {
		if pb[k] != va {
			add(k)
		}
	}
	for k := range pb {
		if _, ok := pa[k]; !ok {
			add(k)
		}
	}
	sort.Strings(fields)
	if len(fields) == 0 && a.ID() != b.ID() {
		// Defensive: an ID difference must never summarise as
		// "nothing changed".
		fields = []string{"params"}
	}
	return fields
}

func diffableNodes(nodes []*Node) []*Node {
	out := make([]*Node, 0, len(nodes))
	for _, n := range nodes {
		if n != nil && !IsInfoNode(n) && !IsInfoName(n.Name) {
			out = append(out, n)
		}
	}
	return out
}

func countBy(nodes []*Node, key func(*Node) string) map[string]int {
	m := map[string]int{}
	for _, n := range nodes {
		m[key(n)]++
	}
	return m
}

func sortNodesByName(nodes []*Node) {
	sort.Slice(nodes, func(i, j int) bool { return nodes[i].Name < nodes[j].Name })
}

func sortChanges(changes []NodeChange) {
	sort.Slice(changes, func(i, j int) bool { return changes[i].Name < changes[j].Name })
}
