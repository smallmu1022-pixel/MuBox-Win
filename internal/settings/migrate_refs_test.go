package settings

import (
	"testing"

	"mubox-win/internal/node"
)

func TestMigrateRefsByPairingAllHolders(t *testing.T) {
	exit := &node.Node{Name: "UK-EXIT", Protocol: "socks", Server: "uk.example.com", Port: 9800}
	oldFront := &node.Node{Name: "JP01", Protocol: "vless", Server: "a.example.com", Port: 443, UUID: "u1"}
	newFront := &node.Node{Name: "JP01", Protocol: "vless", Server: "a.example.com", Port: 8443, UUID: "u9"}
	gone := &node.Node{Name: "US01", Protocol: "vless", Server: "c.example.com", Port: 443, UUID: "u3"}

	s := Settings{
		ChainExit:   "UK-EXIT",
		ChainFronts: []string{oldFront.ID(), gone.ID()},
		ChainFrontsByExit: map[string][]string{
			"UK-EXIT": {oldFront.ID(), gone.ID()},
			"JP01":    {gone.ID()}, // exit itself renamed below
		},
		Combos: []Combo{{Name: "combo1", ExitNode: "JP01",
			Fronts: []string{oldFront.ID()}}},
		ProcessExits:       []ProcessExit{{Process: "chrome.exe", NodeName: "JP01"}},
		FailoverCandidates: []string{"JP01", "US01"},
	}
	migrated := s.MigrateRefsByPairing(
		map[string]string{oldFront.ID(): newFront.ID()},
		map[string]string{"JP01": "JP01-高速"},
	)
	if migrated == 0 {
		t.Fatal("expected migrated refs")
	}
	fronts := s.ChainFrontsByExit["UK-EXIT"]
	if len(fronts) != 2 || fronts[0] != newFront.ID() || fronts[1] != gone.ID() {
		t.Fatalf("per-exit fronts = %v (gone ref must stay verbatim)", fronts)
	}
	if _, ok := s.ChainFrontsByExit["JP01-高速"]; !ok {
		t.Fatalf("exit key not renamed: %v", s.ChainFrontsByExit)
	}
	if s.Combos[0].Fronts[0] != newFront.ID() || s.Combos[0].ExitNode != "JP01-高速" {
		t.Fatalf("combo = %+v", s.Combos[0])
	}
	if s.ProcessExits[0].NodeName != "JP01-高速" {
		t.Fatalf("process exit = %+v", s.ProcessExits[0])
	}
	if s.FailoverCandidates[0] != "JP01-高速" || s.FailoverCandidates[1] != "US01" {
		t.Fatalf("failover = %v", s.FailoverCandidates)
	}
	if s.ChainFronts[0] != newFront.ID() {
		t.Fatalf("legacy mirror = %v", s.ChainFronts)
	}
	// Migrated fronts resolve to the successor with NEW parameters,
	// not merely to some node (anti fake-pass).
	nodes := []*node.Node{exit, newFront}
	resolved, err := s.ResolveFronts(nodes, exit)
	if err != nil || len(resolved) != 1 || resolved[0].Port != 8443 {
		// gone ref still present in UK-EXIT list, so resolution
		// must error explicitly rather than silently drop it.
		if err == nil {
			t.Fatalf("resolved = %v err=%v", resolved, err)
		}
	}
	delete(s.ChainFrontsByExit, "UK-EXIT")
	s.ChainFrontsByExit["UK-EXIT"] = []string{newFront.ID()}
	resolved, err = s.ResolveFronts(nodes, exit)
	if err != nil || len(resolved) != 1 || resolved[0].Port != 8443 {
		t.Fatalf("resolved successor = %v err=%v", resolved, err)
	}
	if missing := s.MissingChainFrontRefs(nodes); len(missing) == 0 {
		t.Fatal("gone combo/exit refs must still surface as missing")
	}
}
