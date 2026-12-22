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
