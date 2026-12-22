// Package settings holds MuBox-Win user settings and resolves node
// references by name. A reference that no longer resolves (subscription
// renamed or deleted the node) is an explicit error, never a silent
// direct fallback — same semantics as Android.
package settings

import (
	"fmt"
	"sort"
	"strings"

	"mubox-win/internal/node"
)

const (
	ModeGlobal = "global"
	ModeSmart  = "smart"
)

// ProcessExit pins one process to a named exit node (smart mode only).
type ProcessExit struct {
	Process  string `json:"process"`
	NodeName string `json:"nodeName"`
}

// Settings is persisted as JSON in the per-user config directory.
// It is NOT part of backup (backup is nodes/subscriptions only).
type Settings struct {
	Mode            string          `json:"mode"` // global|smart
	ChainFronts     []string        `json:"chainFronts"`
	DirectProcesses []string        `json:"directProcesses"`
	ProcessExits    []ProcessExit   `json:"processExits"`
	BlockQUIC       bool            `json:"blockQuic"`
	RuleSets        map[string]bool `json:"ruleSets"`
	RunningLog      bool            `json:"runningLog"` // default off
}

// Default mirrors Android defaults: global mode, QUIC blocked, all five
// rule sets on, running log off.
func Default() Settings {
	return Settings{
		Mode:      ModeGlobal,
		BlockQUIC: true,
		RuleSets: map[string]bool{
			"cn": true, "private": true, "geolocation-!cn": true, "ads": true,
		},
	}
}

// Normalize fills defaults for zero values from older files and
// canonicalises process names (trimmed, lower-cased, de-duplicated).
func (s *Settings) Normalize() {
	if s.Mode != ModeSmart {
		s.Mode = ModeGlobal
	}
	if s.RuleSets == nil {
		s.RuleSets = Default().RuleSets
	}
	s.DirectProcesses = normalizeProcesses(s.DirectProcesses)
	seen := map[string]bool{}
	exits := s.ProcessExits[:0]
	for _, e := range s.ProcessExits {
		e.Process = normalizeProcess(e.Process)
		e.NodeName = strings.TrimSpace(e.NodeName)
		if e.Process == "" || e.NodeName == "" || seen[e.Process] {
			continue
		}
		seen[e.Process] = true
		exits = append(exits, e)
	}
	s.ProcessExits = exits
	fronts := s.ChainFronts[:0]
	seenF := map[string]bool{}
	for _, f := range s.ChainFronts {
		f = strings.TrimSpace(f)
		if f == "" || seenF[f] {
			continue
		}
		seenF[f] = true
		fronts = append(fronts, f)
	}
	s.ChainFronts = fronts
}

func normalizeProcess(p string) string {
	return strings.ToLower(strings.TrimSpace(p))
}

func normalizeProcesses(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, p := range in {
		p = normalizeProcess(p)
		if p == "" || seen[p] {
			continue
		}
		seen[p] = true
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

// FindNode resolves a node by exact name. Duplicate names are an error:
// guessing would silently route through the wrong exit.
func FindNode(nodes []*node.Node, name string) (*node.Node, error) {
	var found *node.Node
	for _, n := range nodes {
		if n.Name == name {
			if found != nil {
				return nil, fmt.Errorf("节点名重复，无法确定引用: %s（请改名或删除重复节点）", name)
			}
			found = n
		}
	}
	if found == nil {
		return nil, fmt.Errorf("引用的节点不存在: %s（订阅改名/删除后需重新选择，不会静默直连）", name)
	}
	return found, nil
}

// ResolveFronts resolves chain front names to nodes, in saved order.
func (s Settings) ResolveFronts(nodes []*node.Node, exit *node.Node) ([]*node.Node, error) {
	var fronts []*node.Node
	for _, name := range s.ChainFronts {
		n, err := FindNode(nodes, name)
		if err != nil {
			return nil, fmt.Errorf("链式前置%s", err)
		}
		if exit != nil && n == exit {
			return nil, fmt.Errorf("链式前置不能与出口是同一节点: %s", name)
		}
		fronts = append(fronts, n)
	}
	return fronts, nil
}

// ResolvedExit is one process pinned to a resolved exit node.
type ResolvedExit struct {
	Process string
	Node    *node.Node
}

// ResolveProcessExits validates smart-mode process rules: a process
// cannot be both direct and pinned, and every pinned node must exist.
func (s Settings) ResolveProcessExits(nodes []*node.Node) ([]ResolvedExit, error) {
	direct := map[string]bool{}
	for _, p := range s.DirectProcesses {
		direct[p] = true
	}
	var out []ResolvedExit
	for _, e := range s.ProcessExits {
		if direct[e.Process] {
			return nil, fmt.Errorf("进程 %s 同时设置了直连和指定出口，请只保留一个", e.Process)
		}
		n, err := FindNode(nodes, e.NodeName)
		if err != nil {
			return nil, fmt.Errorf("进程 %s 的指定出口%s", e.Process, err)
		}
		out = append(out, ResolvedExit{Process: e.Process, Node: n})
	}
	return out, nil
}
