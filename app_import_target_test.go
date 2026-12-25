package main

import (
	"testing"

	"mubox-win/internal/core"
	"mubox-win/internal/group"
	"mubox-win/internal/node"
	"mubox-win/internal/traffic"
)

// Import confirm dialog target-group choice (Liu screenshot: the
// dropdown rendered blank) and capsule drag reorder persistence.

func testAppWithGroups(t *testing.T) *App {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", dir)
	t.Setenv("APPDATA", dir)
	return &App{
		selected: -1, traffic: traffic.New(), engine: core.New(),
		groups: []group.Group{
			group.ManualGroup(),
			{ID: "sub-a", Name: "良心云", Kind: group.KindSubscription, URL: "https://a.example/sub", Enabled: true},
			{ID: "sub-b", Name: "Kitty Network", Kind: group.KindSubscription, URL: "https://b.example/sub", Enabled: true},
		},
	}
}

func fetchedNodes() *fetchedSub {
	return &fetchedSub{nodes: []*node.Node{
		{Name: "JP01", Protocol: "vless", Server: "jp.example", Port: 443, Raw: "vless://jp01"},
		{Name: "HK01", Protocol: "vless", Server: "hk.example", Port: 443, Raw: "vless://hk01"},
	}}
}

func TestConfirmSubscriptionIntoChosenGroup(t *testing.T) {
	a := testAppWithGroups(t)
	a.pendingImp = &pendingImport{token: "tok", kind: "subscription", name: "良心云", rawURL: "https://a.example/sub", fetched: fetchedNodes()}
	sum := a.ConfirmImportPreview("tok", false, false, "cloudflare", false, "sub-b", "")
	if len(sum.Errors) > 0 || sum.Added != 2 {
		t.Fatalf("confirm into sub-b: %+v", sum)
	}
	for _, n := range a.nodes {
		if n.GroupID != "sub-b" {
			t.Fatalf("node %s landed in %q, want sub-b", n.Name, n.GroupID)
		}
	}
	g, _ := a.groupByIDLocked("sub-b")
	if g.URL != "https://a.example/sub" {
		t.Fatalf("chosen subscription group URL = %q, want taken over", g.URL)
	}
}

func TestConfirmSubscriptionNewGroupAndManualMerge(t *testing.T) {
	a := testAppWithGroups(t)
	a.nodes = []*node.Node{{Name: "Mine", Protocol: "socks", Server: "127.0.0.1", Port: 1080, Raw: "socks://mine", GroupID: group.ManualGroupID}}
	a.pendingImp = &pendingImport{token: "tok", kind: "subscription", name: "良心云", rawURL: "https://a.example/sub", fetched: fetchedNodes()}
	sum := a.ConfirmImportPreview("tok", false, false, "cloudflare", false, group.ManualGroupID, "")
	if len(sum.Errors) > 0 || sum.Added != 2 || len(a.nodes) != 3 {
		t.Fatalf("merge into manual: %+v nodes=%d", sum, len(a.nodes))
	}
	g, _ := a.groupByIDLocked(group.ManualGroupID)
	if g.Kind != group.KindManual {
		t.Fatalf("manual group converted to %q", g.Kind)
	}

	a.pendingImp = &pendingImport{token: "tok2", kind: "subscription", name: "良心云", rawURL: "https://a.example/sub", fetched: fetchedNodes()}
	sum = a.ConfirmImportPreview("tok2", false, false, "cloudflare", false, "", "新机场")
	if len(sum.Errors) > 0 {
		t.Fatalf("new group: %+v", sum)
	}
	found := false
	for _, gr := range a.groups {
		if gr.Name == "新机场" && gr.Kind == group.KindSubscription {
			found = true
			for _, n := range a.nodes {
				if n.Name == "JP01" && n.GroupID == gr.ID {
					goto ok
				}
			}
			t.Fatalf("nodes not in new group %s", gr.ID)
		ok:
		}
	}
	if !found {
		t.Fatal("new subscription group not created")
	}
}

func TestReorderGroupsPersistsOrder(t *testing.T) {
	a := testAppWithGroups(t)
	a.ReorderGroups([]string{"sub-b", group.ManualGroupID, "sub-a"})
	want := []string{"sub-b", group.ManualGroupID, "sub-a"}
	if len(a.groups) != len(want) {
		t.Fatalf("groups = %v", a.groups)
	}
	for i, id := range want {
		if a.groups[i].ID != id {
			t.Fatalf("order[%d] = %q, want %q", i, a.groups[i].ID, id)
		}
	}
	// Stale/partial id list: missing groups keep relative order at end.
	out := reorderGroupsByIDs(a.groups, []string{"sub-a", "nope"})
	if out[0].ID != "sub-a" || out[1].ID != "sub-b" || out[2].ID != group.ManualGroupID {
		t.Fatalf("partial reorder = %v", out)
	}
}

// 更新订阅本次响应无 subscription-userinfo（路由/UA/格式差异）时
// 不得把已存流量/到期清零——Liu Beta1/2 节点页组头只剩
// 「良心云·订阅」、流量行消失。报告了新 Total/Expire 才覆盖。
func TestReplaceGroupNodesKeepsUserInfoWhenMissing(t *testing.T) {
	a := testAppWithGroups(t)
	g := &a.groups[1]
	g.Upload, g.Download, g.Total, g.Expire = 1<<30, 2<<30, 100<<30, 1798761600

	// 本次无 userinfo：全部保留，组头流量行数据不丢。
	a.replaceGroupNodesLocked(g, fetchedNodes())
	if g.Upload != 1<<30 || g.Download != 2<<30 || g.Total != 100<<30 || g.Expire != 1798761600 {
		t.Fatalf("missing userinfo wiped stored info: %+v", *g)
	}
	if g.TrafficText() == "" || g.ExpireText() == "" {
		t.Fatalf("traffic/expire text empty after missing-userinfo update: %q %q", g.TrafficText(), g.ExpireText())
	}

	// 只报告新到期：到期更新，流量保留。
	f := fetchedNodes()
	f.info.Expire = 1893456000
	a.replaceGroupNodesLocked(g, f)
	if g.Expire != 1893456000 || g.Total != 100<<30 || g.Download != 2<<30 {
		t.Fatalf("expire-only update: %+v", *g)
	}

	// 报告新 Total（周期重置已用归零）：用量以新报告为准。
	f = fetchedNodes()
	f.info.Total = 200 << 30
	a.replaceGroupNodesLocked(g, f)
	if g.Total != 200<<30 || g.Upload != 0 || g.Download != 0 || g.Expire != 1893456000 {
		t.Fatalf("new total update: %+v", *g)
	}
}
