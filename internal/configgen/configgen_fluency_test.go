package configgen

import (
	"encoding/json"
	"strings"
	"testing"

	"mubox-win/internal/node"
)

// Fluency core: route final is the chain exit, exit detours via
// the candidate selector, no urltest member probing on its own,
// own loopback ports distinct from delay/main cores.
func TestGenerateFluencyTest(t *testing.T) {
	nodes := delayTestNodes(t)
	exit, cands := nodes[0], nodes[1:]
	raw, err := GenerateFluencyTest(exit, cands, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	var cfg map[string]any
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatal(err)
	}
	route := cfg["route"].(map[string]any)
	if route["final"] != "test-0" {
		t.Fatalf("route final = %v, want test-0 (chain exit)", route["final"])
	}
	inbounds := cfg["inbounds"].([]any)
	if port := inbounds[0].(map[string]any)["listen_port"]; port != float64(FluencyMixedPort) {
		t.Fatalf("mixed port = %v, want %d", port, FluencyMixedPort)
	}
	var exitDetour string
	var selMembers []any
	for _, ob := range cfg["outbounds"].([]any) {
		m := ob.(map[string]any)
		if m["type"] == "urltest" {
			t.Fatal("urltest must be removed from fluency core")
		}
		if m["tag"] == "test-0" {
			exitDetour, _ = m["detour"].(string)
		}
		if m["tag"] == "test-0-front-sel" {
			selMembers = m["outbounds"].([]any)
		}
	}
	if exitDetour != "test-0-front-sel" {
		t.Fatalf("exit detour = %q, want test-0-front-sel", exitDetour)
	}
	if len(selMembers) != len(cands) {
		t.Fatalf("selector members = %v, want %d candidates", selMembers, len(cands))
	}
	for _, member := range selMembers {
		if member == "test-0-front" {
			t.Fatal("urltest group must not remain a selector member")
		}
	}
	if !strings.Contains(string(raw), "127.0.0.1:19092") {
		t.Fatal("clash_api must listen on fluency port 19092")
	}
	if _, err := GenerateFluencyTest(nil, cands, "", nil); err == nil {
		t.Fatal("nil exit must error")
	}
	if _, err := GenerateFluencyTest(exit, nil, "", nil); err == nil {
		t.Fatal("no candidates must error")
	}
	var _ = node.Node{}
}
