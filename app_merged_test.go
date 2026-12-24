package main

import (
	"testing"

	"mubox-win/internal/group"
	"mubox-win/internal/node"
	"mubox-win/internal/settings"
)

func mustAppNode(t *testing.T, raw, groupID string) *node.Node {
	t.Helper()
	n, err := node.ParseLink(raw)
	if err != nil {
		t.Fatal(err)
	}
	n.GroupID = groupID
	return n
}

// Merged scope （合并机场）: subscription nodes only — manual exit
// excluded, disabled group excluded, identical fingerprint from
// two airports tested/picked once.
func TestMergedGroupScope(t *testing.T) {
	jp := mustAppNode(t, "vless://11111111-2222-4333-8444-555555555555@jp.example.com:443?security=tls#日本高速05", "g-a")
	jpDup := mustAppNode(t, "vless://11111111-2222-4333-8444-555555555555@jp.example.com:443?security=tls#日本高速05副本", "g-b")
	hk := mustAppNode(t, "trojan://secret@hk.example.com:443?sni=hk.example.com#香港01", "g-b")
	off := mustAppNode(t, "trojan://secret@off.example.com:443?sni=off.example.com#禁用组节点", "g-off")
	exit := mustAppNode(t, "socks://u:p@203.0.113.1:1080#英国出口", group.ManualGroupID)
	a := &App{
		nodes: []*node.Node{jp, jpDup, hk, off, exit},
		groups: []group.Group{
			group.ManualGroup(),
			{ID: "g-a", Name: "良心云", Kind: group.KindSubscription, Enabled: true},
			{ID: "g-b", Name: "顺畅网络", Kind: group.KindSubscription, Enabled: true},
			{ID: "g-off", Name: "已禁用", Kind: group.KindSubscription, Enabled: false},
		},
		delays: map[string]int{},
	}
	got := a.nodesInGroupLocked(MergedGroupID)
	if len(got) != 2 || got[0] != jp || got[1] != hk {
		names := []string{}
		for _, n := range got {
			names = append(names, n.Name)
		}
		t.Fatalf("merged scope = %v, want [日本高速05 香港01]", names)
	}
	// Single-group scope unchanged.
	if got := a.nodesInGroupLocked("g-b"); len(got) != 2 {
		t.Fatalf("group g-b scope = %d nodes, want 2", len(got))
	}
}

// Candidate checks: legacy name/ID refs show checked, candidates
// carry fingerprint ID + subscription flag for the merged view.
func TestCandidateCheckedByLegacyRef(t *testing.T) {
	jp := mustAppNode(t, "vless://11111111-2222-4333-8444-555555555555@jp.example.com:443?security=tls#日本高速05", "g-a")
	hk := mustAppNode(t, "trojan://secret@hk.example.com:443?sni=hk.example.com#香港01", "g-b")
	exit := mustAppNode(t, "socks://u:p@203.0.113.1:1080#英国出口", group.ManualGroupID)
	a := &App{
		nodes: []*node.Node{jp, hk, exit},
		groups: []group.Group{
			group.ManualGroup(),
			{ID: "g-a", Name: "良心云", Kind: group.KindSubscription, Enabled: true},
			{ID: "g-b", Name: "顺畅网络", Kind: group.KindSubscription, Enabled: true},
		},
		delays: map[string]int{},
	}
	a.settings.SetChainFronts("英国出口", []string{"日本高速05", hk.LegacyID()})
	edit := a.GetManualNodeEdit(exit.ID())
	checked := map[string]bool{}
	for _, c := range edit.Candidates {
		if c.ID == "" {
			t.Fatalf("candidate %s missing fingerprint ID", c.Name)
		}
		if !c.Subscription {
			t.Fatalf("candidate %s must be marked subscription", c.Name)
		}
		checked[c.Name] = c.Checked
	}
	if !checked["日本高速05"] || !checked["香港01"] {
		t.Fatalf("legacy refs must show checked: %v", checked)
	}
	// Saving by ID stores IDs; resolve still works with merged off
	// (settings carry no merged dependency).
	a.settings.SetChainFronts("英国出口", []string{jp.ID(), hk.ID()})
	saved := a.settings.FrontNamesFor("英国出口")
	if len(saved) != 2 || saved[0] != jp.ID() || saved[1] != hk.ID() {
		t.Fatalf("saved fronts = %v, want fingerprint IDs", saved)
	}
	fronts, err := a.settings.ResolveFronts(a.nodes, exit)
	if err != nil || len(fronts) != 2 {
		t.Fatalf("resolve saved ID fronts: %v err=%v", fronts, err)
	}
	_ = settings.Settings{}
}

// Startup migration moves legacy delay records to the new ID.
func TestMigrateIdentityDelays(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir()) // migration persists; keep it in temp
	jp := mustAppNode(t, "vless://11111111-2222-4333-8444-555555555555@jp.example.com:443?security=tls#日本高速05", "g-a")
	a := &App{
		nodes:  []*node.Node{jp},
		groups: []group.Group{group.ManualGroup()},
		delays: map[string]int{jp.LegacyID(): 54},
	}
	a.settings.SetChainFronts("英国出口", []string{"日本高速05"})
	a.migrateIdentityLocked()
	if a.delays[jp.ID()] != 54 {
		t.Fatalf("delay not migrated: %v", a.delays)
	}
	if _, ok := a.delays[jp.LegacyID()]; ok {
		t.Fatal("legacy delay key must be removed")
	}
	if got := a.settings.FrontNamesFor("英国出口"); len(got) != 1 || got[0] != jp.ID() {
		t.Fatalf("front ref not migrated: %v", got)
	}
}
