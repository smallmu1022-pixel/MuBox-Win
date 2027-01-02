package main

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"mubox-win/internal/core"
	"mubox-win/internal/group"
	"mubox-win/internal/node"
	"mubox-win/internal/ruleset"
	"mubox-win/internal/settings"
	"mubox-win/internal/traffic"
)

// Beta on the current formal base must not be offered that same
// formal, but must see the next formal as an update (the
// Beta -> formal upgrade path Liu asked to verify).
func TestUpdateRoutesSelection(t *testing.T) {
	if got := ruleset.Routes(true, 2080); len(got) != 2 ||
		got[0] != ruleset.RouteProxy || got[1] != ruleset.RouteDirect {
		t.Fatalf("connected routes = %v, want [proxy direct]", got)
	}
	if got := ruleset.Routes(false, 2080); len(got) != 1 || got[0] != ruleset.RouteDirect {
		t.Fatalf("disconnected routes = %v, want [direct]", got)
	}
}

// A dead proxy route falls back to direct; the verified file
// lands in place and no .part remains.
func TestDownloadUpdateAssetRouteFallback(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", dir)
	t.Setenv("APPDATA", dir)
	body := append([]byte("MZ"), bytes.Repeat([]byte{0}, (1<<20)+10)...)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(body)
	}))
	defer srv.Close()
	a := &App{engine: core.New(), settings: settings.Settings{ProxyPort: 1}}
	dest := filepath.Join(dir, "MuBox-Slim-Setup-1.0.4.exe")
	route, fe := a.downloadUpdateAssetAllow(srv.URL+"/MuBox-Slim-Setup.exe",
		int64(len(body)), "", dest, []ruleset.Route{ruleset.RouteProxy, ruleset.RouteDirect},
		func(string) bool { return true }) // httptest host: bypass allowlist in test only
	if fe != nil {
		t.Fatalf("download failed: %+v", fe)
	}
	if route != ruleset.RouteDirect {
		t.Fatalf("route = %s, want direct fallback", route)
	}
	if _, err := os.Stat(dest); err != nil {
		t.Fatalf("installer missing: %v", err)
	}
	if _, err := os.Stat(dest + ".part"); !os.IsNotExist(err) {
		t.Fatalf(".part must not remain, stat err = %v", err)
	}
}

// Total failure is a classified summary: no URL, IP or raw
// English error text leaks into the message.
func TestUpdateFailMessageSanitised(t *testing.T) {
	fe := ruleset.ClassifyNetError(
		&netOpErrorForTest{}, "github.com")
	msg := updateFailMessage(fe.Label, []ruleset.Route{ruleset.RouteDirect})
	for _, bad := range []string{"http", "203.0.113", "forcibly", "wsarecv"} {
		if strings.Contains(msg, bad) {
			t.Fatalf("message leaks %q: %s", bad, msg)
		}
	}
	if !strings.Contains(msg, "连接代理后重试") {
		t.Fatalf("disconnected hint missing: %s", msg)
	}
}

type netOpErrorForTest struct{}

func (e *netOpErrorForTest) Error() string {
	return "read tcp 172.19.0.1:56044->185.199.108.133:443: wsarecv: An existing connection was forcibly closed by the remote host."
}

// Custom manual groups (「英国」 exits) survive an export/import
// round trip with group name and nodes; subscription groups and
// built-in manual nodes keep working.
func TestBackupCustomManualGroupRoundTrip(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", dir)
	t.Setenv("APPDATA", dir)
	a := &App{
		selected: -1, traffic: traffic.New(), engine: core.New(),
		groups: []group.Group{
			group.ManualGroup(),
			{ID: "uk", Name: "英国", Kind: group.KindManual, Enabled: true},
			{ID: "sub-a", Name: "良心云", Kind: group.KindSubscription, URL: "https://a.example/sub", Enabled: true},
		},
		nodes: []*node.Node{
			{Name: "builtin", Raw: "socks://u:p@203.0.113.1:1080#builtin", GroupID: group.ManualGroupID},
			{Name: "UK-SOCKS", Raw: "socks://u:p@203.0.113.2:9800#UK-SOCKS", GroupID: "uk"},
			{Name: "JP01", Raw: "socks://u:p@203.0.113.3:1080#JP01", GroupID: "sub-a"},
		},
	}
	text := a.ExportBackup()
	if text == "" || !strings.Contains(text, "英国") || !strings.Contains(text, "UK-SOCKS") {
		t.Fatalf("export missing custom manual group: %s", text)
	}
	b := &App{selected: -1, traffic: traffic.New(), engine: core.New()}
	sum := b.ImportBackup(text)
	if sum.Added != 3 {
		t.Fatalf("import added = %d, want 3 (%+v)", sum.Added, sum)
	}
	var ukGroup *group.Group
	for i := range b.groups {
		if b.groups[i].Name == "英国" {
			ukGroup = &b.groups[i]
		}
	}
	if ukGroup == nil || ukGroup.Kind != group.KindManual {
		t.Fatalf("英国 manual group not restored: %+v", b.groups)
	}
	found := false
	for _, n := range b.nodes {
		if n.Name == "UK-SOCKS" && n.GroupID == ukGroup.ID {
			found = true
		}
	}
	if !found {
		t.Fatalf("UK-SOCKS not in restored 英国 group: %+v", b.nodes)
	}
}
