package settings

import (
	"strings"
	"testing"

	"mubox-win/internal/node"
)

func mustNode(t *testing.T, raw string) *node.Node {
	t.Helper()
	n, err := node.ParseLink(raw)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func TestBrokenChainFrontExplicitError(t *testing.T) {
	exit := mustNode(t, "socks://u:p@203.0.113.1:1080#exit")
	s := Settings{ChainFronts: []string{"renamed-away"}}
	_, err := s.ResolveFronts([]*node.Node{exit}, exit)
	if err == nil || !strings.Contains(err.Error(), "renamed-away") {
		t.Fatalf("want explicit broken-front error, got %v", err)
	}
}

func TestChainFrontCannotBeExit(t *testing.T) {
	exit := mustNode(t, "socks://u:p@203.0.113.1:1080#exit")
	s := Settings{ChainFronts: []string{"exit"}}
	if _, err := s.ResolveFronts([]*node.Node{exit}, exit); err == nil {
		t.Fatal("front == exit must error")
	}
}

func TestBrokenSpecifiedExitExplicitError(t *testing.T) {
	s := Settings{ProcessExits: []ProcessExit{{Process: "chrome.exe", NodeName: "gone"}}}
	_, err := s.ResolveProcessExits(nil)
	if err == nil || !strings.Contains(err.Error(), "chrome.exe") {
		t.Fatalf("want explicit broken specified-exit error, got %v", err)
	}
}

func TestDirectAndPinnedConflict(t *testing.T) {
	n := mustNode(t, "socks://u:p@203.0.113.1:1080#exit")
	s := Settings{
		DirectProcesses: []string{"chrome.exe"},
		ProcessExits:    []ProcessExit{{Process: "chrome.exe", NodeName: "exit"}},
	}
	if _, err := s.ResolveProcessExits([]*node.Node{n}); err == nil {
		t.Fatal("direct+pinned conflict must error")
	}
}

func TestNormalizeDefaults(t *testing.T) {
	s := Settings{DirectProcesses: []string{" Chrome.EXE ", "chrome.exe", ""}}
	s.Normalize()
	if s.Mode != ModeGlobal || len(s.DirectProcesses) != 1 || s.DirectProcesses[0] != "chrome.exe" {
		t.Fatalf("normalize wrong: %+v", s)
	}
	if Default().RunningLog {
		t.Fatal("running log must default off")
	}
	if !Default().BlockQUIC {
		t.Fatal("QUIC block must default on")
	}
}

func TestChainFrontsOnlyForChainExit(t *testing.T) {
	exit := mustNode(t, "socks://u:p@203.0.113.1:1080#uk-exit")
	front := mustNode(t, "socks://u:p@203.0.113.2:1080#front-a")
	other := mustNode(t, "socks://u:p@203.0.113.3:1080#airport-node")
	s := Settings{ChainFronts: []string{"front-a"}, ChainExit: "uk-exit"}
	nodes := []*node.Node{exit, front, other}
	fronts, err := s.ResolveFronts(nodes, exit)
	if err != nil || len(fronts) != 1 {
		t.Fatalf("chain exit must keep fronts: %v %v", fronts, err)
	}
	fronts, err = s.ResolveFronts(nodes, other)
	if err != nil || len(fronts) != 0 {
		t.Fatalf("switched node must not inherit chain: %v %v", fronts, err)
	}
	// Switching to the front itself must connect directly, not error.
	fronts, err = s.ResolveFronts(nodes, front)
	if err != nil || len(fronts) != 0 {
		t.Fatalf("front as exit must not inherit chain: %v %v", fronts, err)
	}
}

// Liu: SOCKS chain失效 after editing another exit — fronts are
// per exit, editing VPS-Vision must not wipe UK-SOCKS' chain, and
// selecting UK-SOCKS must resolve its own fronts again.
func TestChainFrontsPerExit(t *testing.T) {
	s := Settings{}
	s.SetChainFronts("UK-SOCKS", []string{"JP01", "HK01"})
	s.SetChainFronts("VPS-Vision", []string{"JP02"})
	if got := s.FrontNamesFor("UK-SOCKS"); len(got) != 2 || got[0] != "JP01" {
		t.Fatalf("UK-SOCKS fronts lost: %v", got)
	}
	if got := s.FrontNamesFor("VPS-Vision"); len(got) != 1 || got[0] != "JP02" {
		t.Fatalf("VPS-Vision fronts: %v", got)
	}
	if got := s.FrontNamesFor("airport-node"); len(got) != 0 {
		t.Fatalf("unrelated node inherited fronts: %v", got)
	}
	// Clearing one exit leaves the other.
	s.SetChainFronts("VPS-Vision", nil)
	if got := s.FrontNamesFor("UK-SOCKS"); len(got) != 2 {
		t.Fatalf("clearing Vision wiped SOCKS: %v", got)
	}
	// Legacy single-exit settings migrate into the map.
	legacy := Settings{ChainExit: "UK-SOCKS", ChainFronts: []string{"JP01"}}
	legacy.Normalize()
	if got := legacy.FrontNamesFor("UK-SOCKS"); len(got) != 1 {
		t.Fatalf("legacy migration: %v", got)
	}
	// Rename follows key + front references.
	s.RenameChainNode("UK-SOCKS", "UK-SOCKS2")
	if got := s.FrontNamesFor("UK-SOCKS2"); len(got) != 2 {
		t.Fatalf("rename key: %v", got)
	}
}

// Encryption fronts resolve like any other front (kernel
// carries the client half).
func TestResolveFrontsKeepsEncryptionFronts(t *testing.T) {
	exit := mustNode(t, "socks://u:p@203.0.113.1:1080#uk-exit")
	enc := mustNode(t, "vless://00000000-1111-2222-3333-444444444444@example.com:443?encryption=mlkem768x25519plus.native.0rtt.AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8&security=tls&sni=example.com#enc-front")
	hy2 := mustNode(t, "hysteria2://pass@example.com:443?sni=example.com#hy2-front")
	s := Settings{}
	s.SetChainFronts("uk-exit", []string{"enc-front", "hy2-front"})
	fronts, err := s.ResolveFronts([]*node.Node{exit, enc, hy2}, exit)
	if err != nil || len(fronts) != 2 || fronts[0].Name != "enc-front" || fronts[1].Name != "hy2-front" {
		t.Fatalf("encryption front must be kept in order: %v %v", fronts, err)
	}
	s.SetChainFronts("uk-exit", []string{"enc-front"})
	fronts, err = s.ResolveFronts([]*node.Node{exit, enc, hy2}, exit)
	if err != nil || len(fronts) != 1 {
		t.Fatalf("all-encryption fronts must resolve: %v %v", fronts, err)
	}
}

func TestRuleSetIntervalNormalizeClamp(t *testing.T) {
	for in, want := range map[int]int{0: 1440, -5: 1440, 1: 15, 5: 15, 14: 15, 15: 15, 60: 60, 1440: 1440} {
		s := Settings{RuleSetUpdateInterval: in}
		s.Normalize()
		if s.RuleSetUpdateInterval != want {
			t.Fatalf("interval %d normalized to %d, want %d", in, s.RuleSetUpdateInterval, want)
		}
	}
}

// Clone is deep: slices, maps and nested combo fronts.
func TestSettingsCloneDeep(t *testing.T) {
	s := Settings{
		ChainFronts:       []string{"a"},
		ChainFrontsByExit: map[string][]string{"e": {"f"}},
		RuleSets:          map[string]bool{"ads": true},
		Combos:            []Combo{{Name: "c", Fronts: []string{"x"}}},
	}
	c := s.Clone()
	c.ChainFronts[0] = "MUT"
	c.ChainFrontsByExit["e"][0] = "MUT"
	c.RuleSets["ads"] = false
	c.Combos[0].Fronts[0] = "MUT"
	if s.ChainFronts[0] != "a" || s.ChainFrontsByExit["e"][0] != "f" ||
		!s.RuleSets["ads"] || s.Combos[0].Fronts[0] != "x" {
		t.Fatalf("clone aliased original: %+v", s)
	}
}
