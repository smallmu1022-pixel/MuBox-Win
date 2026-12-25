package main

import (
	"context"
	"errors"
	"testing"

	"mubox-win/internal/agent"
	"mubox-win/internal/group"
	"mubox-win/internal/node"
)

func TestFluencyEligibleFilter(t *testing.T) {
	cases := []struct {
		proto, transport, kind string
		enabled, want          bool
	}{
		{"vless", "tcp", group.KindSubscription, true, true},
		{"hysteria2", "tcp", group.KindSubscription, true, true},
		{"socks", "tcp", group.KindSubscription, true, true},
		{"vless", "xhttp", group.KindSubscription, true, false},     // Win 无 XHTTP
		{"vless", "splithttp", group.KindSubscription, true, false}, // 同上
		{"openvpn", "tcp", group.KindSubscription, true, false},     // 不支持协议
		{"vless", "tcp", group.KindManual, true, false},             // 手动/出口不参选
		{"vless", "tcp", group.KindSubscription, false, false},      // 禁用分组
	}
	for _, c := range cases {
		if got := fluencyEligible(c.proto, c.transport, c.kind, c.enabled); got != c.want {
			t.Errorf("fluencyEligible(%s,%s,%s,%v)=%v want %v",
				c.proto, c.transport, c.kind, c.enabled, got, c.want)
		}
	}
}

// Restore must run on every exit path: completion, cancel,
// validity abort and pin failure; restore failure is reported.
func TestFluencyMeasureLoopRestore(t *testing.T) {
	cands := []agent.FluencyCandidate{{ID: "a", Name: "a"}, {ID: "b", Name: "b"}, {ID: "c", Name: "c"}}
	okMeasure := func(_ context.Context, _ int, cand agent.FluencyCandidate) agent.FluencyCandidate {
		cand.OK = true
		return cand
	}
	run := func(ctx context.Context, pin func(int) error, valid func() bool, restoreErr error) (bool, error) {
		restored := false
		_, err := runFluencyMeasureLoop(ctx, cands, pin,
			func() error { restored = true; return restoreErr },
			okMeasure, nil, valid)
		return restored, err
	}
	if restored, err := run(context.Background(), func(int) error { return nil }, nil, nil); !restored || err != nil {
		t.Fatalf("complete: restored=%v err=%v", restored, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if restored, err := run(ctx, func(int) error { return nil }, nil, nil); !restored || err == nil {
		t.Fatalf("cancel: restored=%v err=%v", restored, err)
	}
	if restored, err := run(context.Background(), func(int) error { return nil },
		func() bool { return false }, nil); !restored || err == nil {
		t.Fatalf("invalid: restored=%v err=%v", restored, err)
	}
	// Pin failure marks that candidate failed, loop continues, restore runs.
	restored := false
	out, err := runFluencyMeasureLoop(context.Background(), cands,
		func(i int) error {
			if i == 1 {
				return errors.New("clash down")
			}
			return nil
		},
		func() error { restored = true; return nil }, okMeasure, nil, nil)
	if !restored || err != nil || out[1].OK || !out[0].OK || !out[2].OK {
		t.Fatalf("pin fail: restored=%v err=%v out=%+v", restored, err, out)
	}
	if _, err := run(context.Background(), func(int) error { return nil }, nil,
		errors.New("restore boom")); err == nil {
		t.Fatal("restore failure must be reported, not swallowed")
	}
}

func fluencyTestApp(t *testing.T) (*App, *node.Node, []*node.Node) {
	t.Helper()
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	a := NewApp()
	exit := &node.Node{Name: "UK-VPS-Vision", Protocol: "vless",
		Server: "exit.example.com", Port: 9753, UUID: "exit-uuid",
		GroupID: group.ManualGroupID}
	fronts := []*node.Node{
		{Name: "JP日本高速01", Protocol: "vless", Server: "jp1.example.com",
			Port: 443, UUID: "u1", GroupID: "sub-a", Source: "机场A"},
		{Name: "HK香港高速02", Protocol: "trojan", Server: "hk2.example.com",
			Port: 443, Password: "p2", GroupID: "sub-b", Source: "机场B"},
		{Name: "SG新加坡01", Protocol: "vless", Server: "sg1.example.com",
			Port: 443, UUID: "u3", GroupID: "sub-a", Source: "机场A"},
	}
	a.nodes = append([]*node.Node{exit}, fronts...)
	a.groups = []group.Group{
		group.ManualGroup(),
		{ID: "sub-a", Name: "机场A", Kind: group.KindSubscription, Enabled: true},
		{ID: "sub-b", Name: "机场B", Kind: group.KindSubscription, Enabled: true},
	}
	a.selected = 0
	a.settings.SetChainFronts(exit.Name, []string{fronts[0].ID()})
	return a, exit, fronts
}

func TestFluencyCandidatesExcludeExitAndManual(t *testing.T) {
	a, exit, fronts := fluencyTestApp(t)
	// A manual node and an XHTTP subscription node must not enter.
	a.nodes = append(a.nodes,
		&node.Node{Name: "自建2", Protocol: "socks", Server: "m.example.com",
			Port: 1080, GroupID: group.ManualGroupID},
		&node.Node{Name: "XHTTP节点", Protocol: "vless", Transport: "xhttp",
			Server: "x.example.com", Port: 443, UUID: "ux", GroupID: "sub-a"},
		fronts[0], // merged duplicate, deduped by id
	)
	a.mu.Lock()
	got := a.fluencyCandidatesLocked(exit)
	a.mu.Unlock()
	if len(got) != 3 {
		names := []string{}
		for _, n := range got {
			names = append(names, n.Name)
		}
		t.Fatalf("candidates = %v, want the 3 subscription fronts", names)
	}
}

// Adopt replaces the checked set, marks history adopted, and the
// advisor undo restores the previous checked set. Unmeasured ids
// are rejected by the whitelist.
func TestApplyAdvisorFluencyAndUndo(t *testing.T) {
	a, exit, fronts := fluencyTestApp(t)
	a.advisorHist.Fluency = []agent.FluencyRun{{
		Exit: exit.Name,
		Candidates: []agent.FluencyCandidate{
			{ID: fronts[1].ID(), Name: fronts[1].Name, OK: true},
			{ID: fronts[2].ID(), Name: fronts[2].Name, OK: true},
			{ID: fronts[0].ID(), Name: fronts[0].Name, OK: false},
		},
		Recommended: []string{fronts[1].Name, fronts[2].Name},
	}}
	if res := a.ApplyAdvisorFluency([]string{fronts[0].ID()}); res.OK {
		t.Fatal("failed/unmeasured candidate must be rejected")
	}
	res := a.ApplyAdvisorFluency([]string{fronts[1].ID(), fronts[2].ID()})
	if !res.OK {
		t.Fatalf("apply failed: %s", res.Message)
	}
	got := a.settings.FrontNamesFor(exit.Name)
	if len(got) != 2 || got[0] != fronts[1].ID() || got[1] != fronts[2].ID() {
		t.Fatalf("checked set = %v, want recommended ids", got)
	}
	if !a.advisorHist.Fluency[0].Adopted {
		t.Fatal("history run must be marked adopted")
	}
	undo := a.UndoAdvisorAdoption()
	if !undo.OK {
		t.Fatalf("undo failed: %s", undo.Message)
	}
	got = a.settings.FrontNamesFor(exit.Name)
	if len(got) != 1 || got[0] != fronts[0].ID() {
		t.Fatalf("after undo checked = %v, want original front", got)
	}
}
