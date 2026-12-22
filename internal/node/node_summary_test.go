package node

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestNodeIDStableAndSummary(t *testing.T) {
	raw := "trojan://secret@example.com:443?sni=example.com#TJ"
	n := mustParse(t, raw)
	n.GroupID = "g-abc"
	id := n.ID()
	if len(id) != 16 {
		t.Fatalf("ID must be 16 hex chars, got %q", id)
	}
	for _, c := range id {
		if !strings.ContainsRune("0123456789abcdef", c) {
			t.Fatalf("ID must be lowercase hex, got %q", id)
		}
	}
	// Same link parsed again -> same ID (stable across refresh).
	n2 := mustParse(t, raw)
	if n2.ID() != id {
		t.Fatalf("ID not stable: %q vs %q", n2.ID(), id)
	}
	// Different link -> different ID.
	n3 := mustParse(t, "trojan://secret@example.com:8443?sni=example.com#TJ")
	if n3.ID() == id {
		t.Fatal("different links must not share an ID")
	}
	s := n.Summary()
	if s.ID != id || s.GroupID != "g-abc" {
		t.Fatalf("Summary must fill ID/GroupID: %+v", s)
	}
	// App-layer fields default to zero values.
	if s.GroupName != "" || s.DelayMs != 0 || s.Selected || s.Disabled {
		t.Fatalf("Summary app fields must default zero: %+v", s)
	}
	// JSON keys are camelCase and carry no credentials.
	encoded, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{`"id"`, `"groupId"`, `"groupName"`, `"delayMs"`, `"selected"`, `"disabled"`} {
		if !strings.Contains(string(encoded), key) {
			t.Fatalf("Summary JSON missing %s: %s", key, encoded)
		}
	}
	if strings.Contains(string(encoded), "secret") {
		t.Fatalf("Summary JSON leaks credentials: %s", encoded)
	}
	var nilNode *Node
	if nilNode.ID() != "" || nilNode.Summary() != (Summary{}) {
		t.Fatal("nil node must yield empty ID/Summary, not panic")
	}
}

func TestSummaryInfoFlag(t *testing.T) {
	info, err := ParseLink("vless://00000000-0000-4000-8000-000000000000@203.0.113.1:443?security=tls#剩余流量：100 GB")
	if err != nil {
		t.Fatal(err)
	}
	if !info.Summary().Info {
		t.Fatal("remaining-traffic entry must be flagged Info")
	}
	real, err := ParseLink("vless://00000000-0000-4000-8000-000000000000@203.0.113.1:443?security=tls#JP日本高速01")
	if err != nil {
		t.Fatal(err)
	}
	if real.Summary().Info {
		t.Fatal("real node must not be flagged Info")
	}
}
