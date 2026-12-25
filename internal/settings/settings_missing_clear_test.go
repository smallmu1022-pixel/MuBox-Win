package settings

import (
	"testing"

	"mubox-win/internal/node"
)

// Beta7: clearing missing refs removes only the requested
// reference records (per-exit map + legacy mirror + combo),
// never a normal checked front.
func clearFixture(t *testing.T) (Settings, []*node.Node, *node.Node) {
	t.Helper()
	exit := mustNode(t, "socks://u:p@203.0.113.1:1080#英国Vision")
	jp := mustNode(t, "vless://11111111-2222-4333-8444-555555555555@jp.example.com:443?security=tls#日本高速05")
	s := Settings{
		ChainExit:   "英国Vision",
		ChainFronts: []string{jp.ID(), "9731cf3eb0dff92a"},
		ChainFrontsByExit: map[string][]string{
			"英国Vision": {jp.ID(), "9731cf3eb0dff92a", "deadbeefdeadbeef"},
			"英国SOCKS":  {"cafebabecafebabe"},
		},
		Combos: []Combo{{Name: "组合A", ExitNode: "英国Vision",
			Fronts: []string{"9731cf3eb0dff92a", jp.ID()}}},
	}
	return s, []*node.Node{exit, jp}, jp
}

func TestClearMissingOneRef(t *testing.T) {
	s, nodes, jp := clearFixture(t)
	n, err := s.ClearMissingChainFrontRefs(nodes, []MissingChainFrontRef{
		{Exit: "英国Vision", Ref: "9731cf3eb0dff92a"},
	})
	if err != nil || n != 1 {
		t.Fatalf("clear one: n=%d err=%v", n, err)
	}
	// Map and legacy mirror both drop it; the normal check stays.
	if got := s.ChainFrontsByExit["英国Vision"]; len(got) != 2 || got[0] != jp.ID() {
		t.Fatalf("map fronts = %v, want [jp deadbeef]", got)
	}
	if got := s.ChainFronts; len(got) != 1 || got[0] != jp.ID() {
		t.Fatalf("legacy mirror = %v, want [jp]", got)
	}
	// The same ref inside a combo is a separate record: untouched.
	if got := s.Combos[0].Fronts; len(got) != 2 {
		t.Fatalf("combo fronts = %v, must be untouched by per-exit clear", got)
	}
	// Other exit untouched.
	if got := s.ChainFrontsByExit["英国SOCKS"]; len(got) != 1 {
		t.Fatalf("other exit = %v, must be untouched", got)
	}
}

func TestClearMissingAllRefs(t *testing.T) {
	s, nodes, jp := clearFixture(t)
	targets := s.MissingChainFrontRefs(nodes)
	if len(targets) != 4 {
		t.Fatalf("missing = %+v, want 4", targets)
	}
	n, err := s.ClearMissingChainFrontRefs(nodes, targets)
	if err != nil || n != 4 {
		t.Fatalf("clear all: n=%d err=%v", n, err)
	}
	if left := s.MissingChainFrontRefs(nodes); len(left) != 0 {
		t.Fatalf("missing after clear = %+v, want none", left)
	}
	if got := s.ChainFrontsByExit["英国Vision"]; len(got) != 1 || got[0] != jp.ID() {
		t.Fatalf("normal check must survive clear-all: %v", got)
	}
	if _, ok := s.ChainFrontsByExit["英国SOCKS"]; ok {
		t.Fatal("emptied exit entry must be deleted")
	}
	if got := s.Combos[0].Fronts; len(got) != 1 || got[0] != jp.ID() {
		t.Fatalf("combo normal check must survive: %v", got)
	}
}

func TestClearMissingRejectsNonMissing(t *testing.T) {
	s, nodes, jp := clearFixture(t)
	// A resolvable checked front is not clearable here.
	if _, err := s.ClearMissingChainFrontRefs(nodes, []MissingChainFrontRef{
		{Exit: "英国Vision", Ref: jp.ID()},
	}); err == nil {
		t.Fatal("clearing a normal checked front must be rejected")
	}
	// A ref that does not exist at all is rejected, and a mixed
	// batch clears nothing (all-or-nothing whitelist).
	if _, err := s.ClearMissingChainFrontRefs(nodes, []MissingChainFrontRef{
		{Exit: "英国Vision", Ref: "9731cf3eb0dff92a"},
		{Exit: "英国Vision", Ref: "0000000000000000"},
	}); err == nil {
		t.Fatal("unknown ref must be rejected")
	}
	if got := s.ChainFrontsByExit["英国Vision"]; len(got) != 3 {
		t.Fatalf("rejected batch must change nothing: %v", got)
	}
	// Wrong exit for a real missing ref is rejected too.
	if _, err := s.ClearMissingChainFrontRefs(nodes, []MissingChainFrontRef{
		{Exit: "英国SOCKS", Ref: "9731cf3eb0dff92a"},
	}); err == nil {
		t.Fatal("missing ref under wrong exit must be rejected")
	}
	if _, err := s.ClearMissingChainFrontRefs(nodes, nil); err == nil {
		t.Fatal("empty target list must be rejected")
	}
}
