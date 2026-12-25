package settings

import (
	"testing"

	"mubox-win/internal/node"
)

// Legacy checks (names / legacy IDs) migrate to fingerprint IDs;
// unresolvable entries are kept, never silently dropped.
func TestMigrateChainFrontRefs(t *testing.T) {
	exit := mustNode(t, "socks://u:p@203.0.113.1:1080#英国出口")
	jp := mustNode(t, "vless://11111111-2222-4333-8444-555555555555@jp.example.com:443?security=tls#日本高速05")
	hk := mustNode(t, "trojan://secret@hk.example.com:443?sni=hk.example.com#香港01")
	nodes := []*node.Node{exit, jp, hk}
	s := Settings{
		ChainExit:   "英国出口",
		ChainFronts: []string{"日本高速05", hk.LegacyID(), "已删除节点"},
		ChainFrontsByExit: map[string][]string{
			"英国出口": {"日本高速05", jp.ID()},
		},
		Combos: []Combo{{Name: "c", ExitNode: "英国出口", Fronts: []string{"香港01"}}},
	}
	rewritten, kept, total := s.MigrateChainFrontRefs(nodes)
	if rewritten == 0 || kept != 5 || total != 6 {
		t.Fatalf("rewritten=%d kept=%d total=%d, want >0/5/6", rewritten, kept, total)
	}
	// Per-exit list dedupes name+ID of the same node to one ID.
	if got := s.ChainFrontsByExit["英国出口"]; len(got) != 1 || got[0] != jp.ID() {
		t.Fatalf("per-exit fronts = %v, want [%s]", got, jp.ID())
	}
	if got := s.ChainFronts; len(got) != 3 || got[0] != jp.ID() || got[1] != hk.ID() || got[2] != "已删除节点" {
		t.Fatalf("legacy mirror = %v, want [jpID hkID 已删除节点]", got)
	}
	if got := s.Combos[0].Fronts; len(got) != 1 || got[0] != hk.ID() {
		t.Fatalf("combo fronts = %v, want [hkID]", got)
	}
	// Idempotent: second run rewrites nothing.
	if again, _, _ := s.MigrateChainFrontRefs(nodes); again != 0 {
		t.Fatalf("migration must be idempotent, rewrote %d again", again)
	}
	// Migrated checks resolve after an airport rename.
	jpRenamed := mustNode(t, "vless://11111111-2222-4333-8444-555555555555@jp.example.com:443?security=tls#JP-新名字")
	fronts, err := s.ResolveFronts([]*node.Node{exit, jpRenamed, hk}, exit)
	if err != nil || len(fronts) != 1 || fronts[0] != jpRenamed {
		t.Fatalf("renamed front must resolve by fingerprint: %v %v", fronts, err)
	}
}

// Same display name in two airports: fingerprint refs pick the
// exact node; a bare duplicate name still errors explicitly.
func TestResolveFrontsSameNameDifferentAirports(t *testing.T) {
	exit := mustNode(t, "socks://u:p@203.0.113.1:1080#英国出口")
	a := mustNode(t, "vless://11111111-2222-4333-8444-555555555555@a.example.com:443?security=tls#日本高速05")
	b := mustNode(t, "vless://99999999-8888-4777-8666-555555555555@b.example.com:443?security=tls#日本高速05")
	nodes := []*node.Node{exit, a, b}

	s := Settings{ChainExit: "英国出口", ChainFrontsByExit: map[string][]string{"英国出口": {b.ID(), a.ID()}}}
	fronts, err := s.ResolveFronts(nodes, exit)
	if err != nil || len(fronts) != 2 || fronts[0] != b || fronts[1] != a {
		t.Fatalf("cross-airport fingerprint fronts = %v err=%v", fronts, err)
	}
	// Same node checked twice (two airports, identical params)
	// collapses to one front for the kernel detour.
	dup := mustNode(t, "vless://11111111-2222-4333-8444-555555555555@a.example.com:443?security=tls#日本高速05副本")
	s.ChainFrontsByExit["英国出口"] = []string{a.ID(), dup.ID()}
	fronts, err = s.ResolveFronts([]*node.Node{exit, a, dup}, exit)
	if err != nil || len(fronts) != 1 {
		t.Fatalf("identical fronts must dedupe to 1: %v err=%v", fronts, err)
	}
	// Bare duplicate name: explicit error, no guessing.
	s.ChainFrontsByExit["英国出口"] = []string{"日本高速05"}
	if _, err := s.ResolveFronts(nodes, exit); err == nil {
		t.Fatal("duplicate bare name must error")
	}
	// Legacy ID still resolves (dual recognition).
	s.ChainFrontsByExit["英国出口"] = []string{a.LegacyID()}
	fronts, err = s.ResolveFronts(nodes, exit)
	if err != nil || len(fronts) != 1 || fronts[0] != a {
		t.Fatalf("legacy ID must resolve: %v err=%v", fronts, err)
	}
}

// Beta3: missing refs on non-selected exits and in combos are
// reported deduped (legacy mirror must not double-report), with
// their exit named; resolvable refs never appear.
func TestMissingChainFrontRefsAllExits(t *testing.T) {
	exit := mustNode(t, "socks://u:p@203.0.113.1:1080#英国出口")
	jp := mustNode(t, "vless://11111111-2222-4333-8444-555555555555@jp.example.com:443?security=tls#日本高速05")
	nodes := []*node.Node{exit, jp}
	s := Settings{
		ChainExit:   "英国出口",
		ChainFronts: []string{jp.ID(), "deadbeefdeadbeef"},
		ChainFrontsByExit: map[string][]string{
			"英国出口":     {jp.ID(), "deadbeefdeadbeef"},
			"英国Vision": {"cafebabecafebabe"},
		},
		Combos: []Combo{{Name: "组合A", ExitNode: "英国Vision", Fronts: []string{"cafebabecafebabe", jp.ID()}}},
	}
	missing := s.MissingChainFrontRefs(nodes)
	if len(missing) != 3 {
		t.Fatalf("missing = %+v, want 3 deduped entries", missing)
	}
	byRef := map[string]MissingChainFrontRef{}
	for _, m := range missing {
		byRef[m.Ref+m.Combo] = m
	}
	if m := byRef["deadbeefdeadbeef"]; m.Exit != "英国出口" {
		t.Fatalf("legacy/map missing = %+v", m)
	}
	if m := byRef["cafebabecafebabe"]; m.Exit != "英国Vision" || m.Combo != "" {
		t.Fatalf("other-exit missing = %+v", m)
	}
	if m := byRef["cafebabecafebabe组合A"]; m.Combo != "组合A" {
		t.Fatalf("combo missing = %+v", m)
	}
	// References are reported, never dropped.
	if len(s.ChainFrontsByExit["英国Vision"]) != 1 {
		t.Fatal("missing ref must stay stored")
	}
}
