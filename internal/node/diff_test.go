package node

import "testing"

func diffNode(name, server string, port int, uuid string) *Node {
	return &Node{Name: name, Protocol: "vless", Server: server, Port: port,
		UUID: uuid, Security: "tls", Transport: "tcp"}
}

func TestDiffKeptRenamedAddedRemoved(t *testing.T) {
	old := []*Node{
		diffNode("JP01", "a.example.com", 443, "u1"),
		diffNode("JP02", "b.example.com", 443, "u2"),
		diffNode("US01", "c.example.com", 443, "u3"),
	}
	newNodes := []*Node{
		diffNode("JP01", "a.example.com", 443, "u1"),
		diffNode("JP02-高速", "b.example.com", 443, "u2"),
		diffNode("SG01", "d.example.com", 443, "u4"),
	}
	d := DiffSubscription(old, newNodes)
	if d.Kept != 2 || len(d.Renamed) != 1 || len(d.Added) != 1 || len(d.Removed) != 1 {
		t.Fatalf("diff = %+v", d)
	}
	if d.Renames["JP02"] != "JP02-高速" {
		t.Fatalf("renames = %v", d.Renames)
	}
	if len(d.Pairing) != 0 {
		t.Fatalf("rename-only must not pair: %v", d.Pairing)
	}
}

func TestDiffParamChangeSameNamePairs(t *testing.T) {
	old := []*Node{diffNode("JP01", "a.example.com", 443, "u1")}
	newNodes := []*Node{diffNode("JP01", "a.example.com", 8443, "u9")}
	d := DiffSubscription(old, newNodes)
	if len(d.ParamChanged) != 1 || len(d.Added) != 0 || len(d.Removed) != 0 {
		t.Fatalf("diff = %+v", d)
	}
	succ := d.Pairing[old[0].ID()]
	if succ == nil || succ.Port != 8443 {
		t.Fatalf("pairing = %v", d.Pairing)
	}
	fields := d.ParamChanged[0].Fields
	joined := ""
	for _, f := range fields {
		joined += f + ","
	}
	if joined != "port,uuid," {
		t.Fatalf("fields = %v (names only, no values)", fields)
	}
}

func TestDiffRenamePlusParamChangePairsByServer(t *testing.T) {
	old := []*Node{diffNode("JP01", "a.example.com", 443, "u1")}
	newNodes := []*Node{diffNode("日本高速01", "a.example.com", 8443, "u1")}
	d := DiffSubscription(old, newNodes)
	if len(d.ParamChanged) != 1 || d.Pairing[old[0].ID()] == nil {
		t.Fatalf("diff = %+v", d)
	}
	if d.Renames["JP01"] != "日本高速01" {
		t.Fatalf("renames = %v", d.Renames)
	}
}

func TestDiffDuplicateNameNeverPairs(t *testing.T) {
	old := []*Node{
		diffNode("JP01", "a.example.com", 443, "u1"),
		diffNode("JP01", "b.example.com", 443, "u2"),
	}
	newNodes := []*Node{
		diffNode("JP01", "a.example.com", 8443, "u1"),
		diffNode("JP01", "b.example.com", 8443, "u2"),
	}
	d := DiffSubscription(old, newNodes)
	// Server+protocol is unique per node, so tier 3 may pair each
	// with its own server — but never cross-pair by the shared name.
	for oldID, succ := range d.Pairing {
		for _, o := range old {
			if o.ID() == oldID && o.Server != succ.Server {
				t.Fatalf("cross-paired %s -> %s", o.Server, succ.Server)
			}
		}
	}
	if len(d.Renames) != 0 {
		t.Fatalf("duplicate names must not rename-migrate: %v", d.Renames)
	}
}

func TestDiffSharedServerAmbiguousNoPair(t *testing.T) {
	old := []*Node{
		diffNode("JP01", "a.example.com", 443, "u1"),
		diffNode("JP02", "a.example.com", 8443, "u1"),
	}
	newNodes := []*Node{
		diffNode("JP01x", "a.example.com", 9443, "u1"),
		diffNode("JP02x", "a.example.com", 10443, "u1"),
	}
	d := DiffSubscription(old, newNodes)
	if len(d.Pairing) != 0 || len(d.Added) != 2 || len(d.Removed) != 2 {
		t.Fatalf("ambiguous shared server must not pair: %+v", d)
	}
}

func TestDiffInfoNodesExcluded(t *testing.T) {
	old := []*Node{
		diffNode("剩余流量：100GB", "localhost", 443, "u0"),
		diffNode("JP01", "a.example.com", 443, "u1"),
	}
	newNodes := []*Node{
		diffNode("剩余流量：90GB", "localhost", 443, "u0"),
		diffNode("JP01", "a.example.com", 443, "u1"),
	}
	d := DiffSubscription(old, newNodes)
	if d.Changed() || d.Kept != 1 {
		t.Fatalf("info churn must not count as change: %+v", d)
	}
}
