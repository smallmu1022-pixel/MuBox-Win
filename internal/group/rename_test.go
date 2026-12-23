package group

import "testing"

func TestRenameAnyGroup(t *testing.T) {
	groups := []Group{
		ManualGroup(),
		{ID: "g-sub", Name: "良心云", Kind: KindSubscription, Enabled: true},
	}
	// Built-in manual group renames like any other.
	out, err := RenameGroup(groups, ManualGroupID, "我的出口")
	if err != nil || out[0].Name != "我的出口" {
		t.Fatalf("rename manual: %v %+v", err, out)
	}
	if groups[0].Name != "自建节点" {
		t.Fatal("input slice mutated")
	}
	out, err = RenameGroup(groups, "g-sub", "机场一")
	if err != nil || out[1].Name != "机场一" {
		t.Fatalf("rename sub: %v %+v", err, out)
	}
	if _, err := RenameGroup(groups, "g-sub", "  "); err == nil {
		t.Fatal("empty name accepted")
	}
	if _, err := RenameGroup(groups, "g-sub", "自建节点"); err == nil {
		t.Fatal("duplicate name accepted")
	}
	if _, err := RenameGroup(groups, "nope", "x"); err == nil {
		t.Fatal("missing group accepted")
	}
}

func TestNewCustomGroup(t *testing.T) {
	groups := []Group{ManualGroup()}
	g, err := NewCustomGroup(groups, "英国出口")
	if err != nil || g.Kind != KindManual || g.ID == "" || g.ID == ManualGroupID || !g.Enabled {
		t.Fatalf("custom group: %v %+v", err, g)
	}
	if _, err := NewCustomGroup(groups, "自建节点"); err == nil {
		t.Fatal("duplicate custom name accepted")
	}
	if _, err := NewCustomGroup(groups, " "); err == nil {
		t.Fatal("empty custom name accepted")
	}
}
