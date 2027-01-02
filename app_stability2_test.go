package main

import (
	"bytes"
	"compress/zlib"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"mubox-win/internal/core"
	"mubox-win/internal/group"
	"mubox-win/internal/settings"
	"mubox-win/internal/traffic"
)

func testApp(t *testing.T) *App {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", dir)
	t.Setenv("APPDATA", dir)
	return &App{selected: -1, traffic: traffic.New(), engine: core.New(),
		settings: settings.Default(), delays: map[string]int{}}
}

func makeSRSBody(payload string) []byte {
	var buf bytes.Buffer
	buf.WriteString("SRS")
	buf.WriteByte(3)
	zw := zlib.NewWriter(&buf)
	_, _ = zw.Write([]byte(payload))
	_ = zw.Close()
	return buf.Bytes()
}

// SaveCustomRuleSet rejects a case-only duplicate name instead of
// letting two sets share a tag/file; "a b" vs "a-b" both save
// with distinct hashed tags.
func TestSaveCustomRuleSetCollisionRejected(t *testing.T) {
	a := testApp(t)
	if st := a.SaveCustomRuleSet("Ads", "https://example.com/a.srs", "proxy", true); !strings.Contains(st.Message, "已保存") {
		t.Fatalf("first save: %q", st.Message)
	}
	if st := a.SaveCustomRuleSet("ads", "https://example.com/b.srs", "proxy", true); !strings.Contains(st.Message, "冲突") {
		t.Fatalf("case-dup save must be rejected: %q", st.Message)
	}
	if len(a.settings.CustomRuleSets) != 1 {
		t.Fatalf("rejected save mutated settings: %+v", a.settings.CustomRuleSets)
	}
	_ = a.SaveCustomRuleSet("a b", "https://example.com/c.srs", "proxy", true)
	_ = a.SaveCustomRuleSet("a-b", "https://example.com/d.srs", "proxy", true)
	if len(a.settings.CustomRuleSets) != 3 {
		t.Fatalf("a b / a-b must both save: %+v", a.settings.CustomRuleSets)
	}
	if customRuleSetTag("a b") == customRuleSetTag("a-b") {
		t.Fatal("a b and a-b tags collide")
	}
	// Updating the same name in place still works.
	if st := a.SaveCustomRuleSet("Ads", "https://example.com/a2.srs", "direct", false); !strings.Contains(st.Message, "已保存") {
		t.Fatalf("in-place update: %q", st.Message)
	}
}

// UpdateAllRuleSets and the automatic scheduler include enabled
// custom rule sets (they were manual-only before).
func TestCustomRuleSetInUpdateAllAndAuto(t *testing.T) {
	body := makeSRSBody("custom-rules")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(body)
	}))
	defer srv.Close()

	a := testApp(t)
	a.settings.RuleSets = map[string]bool{} // all built-ins off
	a.settings.CustomRuleSets = []settings.CustomRuleSet{
		{Name: "我的规则", URL: srv.URL + "/mine.srs", Action: "proxy", Enabled: true},
		{Name: "禁用规则", URL: srv.URL + "/off.srs", Action: "proxy", Enabled: false},
	}
	st, okCount, failCount := a.updateAllRuleSets()
	if okCount != 1 || failCount != 0 {
		t.Fatalf("updateAll ok=%d fail=%d msg=%q, want only the enabled custom set", okCount, failCount, st.Message)
	}
	path, err := customRuleSetExistingPath("我的规则", ".srs")
	if err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, body) {
		t.Fatalf("custom file = %v %q", err, got)
	}
	if !strings.Contains(filepath.Base(path), customRuleSetTag("我的规则")) {
		t.Fatalf("custom file not under hashed tag: %s", path)
	}

	// Auto scheduler: remove the file, one tick must re-download.
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	a.settings.RuleSetAutoUpdate = true
	a.settings.RuleSetUpdateInterval = 1440
	a.ruleSetAutoUpdateOnce(time.Now())
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("auto update did not download custom set: %v", err)
	}
}

// ImportBackup snapshots the pre-restore state (7-day prune)
// before replacing nodes/groups.
func TestImportBackupPreRestoreSnapshot(t *testing.T) {
	a := testApp(t)
	a.ensureManualLocked()
	sum := a.ImportText("socks://u:p@203.0.113.1:1080#old-node")
	if sum.Added != 1 {
		t.Fatalf("seed import: %+v", sum)
	}
	// An expired snapshot and an unrelated file: only the expired
	// snapshot is pruned.
	dir, err := configFilePath("backup-snapshots")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	expired := filepath.Join(dir, "pre-restore-20200101-000000.json")
	keep := filepath.Join(dir, "notes.txt")
	_ = os.WriteFile(expired, []byte("{}"), 0o600)
	_ = os.WriteFile(keep, []byte("keep"), 0o600)
	old := time.Now().Add(-8 * 24 * time.Hour)
	_ = os.Chtimes(expired, old, old)
	_ = os.Chtimes(keep, old, old)

	backup := `{"version":2,"nodes":["socks://u:p@203.0.113.9:1080#new-node"],"subscriptions":[]}`
	sum = a.ImportBackup(backup)
	if len(sum.Errors) > 0 || sum.Added != 1 {
		t.Fatalf("restore: %+v", sum)
	}
	if len(a.nodes) != 1 || a.nodes[0].Name != "new-node" {
		t.Fatalf("nodes after restore: %+v", a.nodes)
	}
	if !strings.Contains(sum.Message, "pre-restore-") {
		t.Fatalf("message must name snapshot: %q", sum.Message)
	}
	entries, _ := os.ReadDir(dir)
	var snapshots []string
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "pre-restore-") {
			snapshots = append(snapshots, e.Name())
		}
	}
	if len(snapshots) != 1 {
		t.Fatalf("snapshots = %v, want exactly the fresh one (expired pruned)", snapshots)
	}
	data, err := os.ReadFile(filepath.Join(dir, snapshots[0]))
	if err != nil || !strings.Contains(string(data), "old-node") {
		t.Fatalf("snapshot must hold pre-restore nodes: %v %s", err, data)
	}
	if _, err := os.Stat(keep); err != nil {
		t.Fatal("unrelated file must not be pruned")
	}
}

// Subscription update single-flight: a second concurrent update
// for the same group is rejected explicitly, no fetch/writeback.
func TestUpdateSubscriptionSingleFlight(t *testing.T) {
	body := "socks://u:p@203.0.113.1:1080#JP-new\n"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("subscription-userinfo", "upload=1; download=2; total=100; expire=1893456000")
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()

	a := testApp(t)
	a.ensureManualLocked()
	a.groups = append(a.groups, group.Group{ID: "sub1", Name: "机场",
		Kind: group.KindSubscription, URL: srv.URL, Enabled: true})

	if !a.tryBeginSubUpdate("sub1") {
		t.Fatal("gate should be free")
	}
	sum := a.UpdateSubscription("sub1")
	if len(sum.Errors) == 0 || !strings.Contains(sum.Errors[0], "正在更新中") {
		t.Fatalf("concurrent update must be rejected: %+v", sum)
	}
	a.endSubUpdate("sub1")

	sum = a.UpdateSubscription("sub1")
	if len(sum.Errors) > 0 || len(a.nodes) != 1 {
		t.Fatalf("update after gate release: %+v nodes=%d", sum, len(a.nodes))
	}
}

// If the subscription URL is edited while a fetch is in flight,
// the fetched nodes are discarded instead of written into the
// edited group.
func TestUpdateSubscriptionURLChangedDuringFetch(t *testing.T) {
	release := make(chan struct{})
	entered := make(chan struct{}, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case entered <- struct{}{}:
		default:
		}
		<-release
		w.Header().Set("subscription-userinfo", "upload=1; download=2; total=100; expire=1893456000")
		_, _ = w.Write([]byte("socks://u:p@203.0.113.1:1080#jp\n"))
	}))
	defer srv.Close()

	a := testApp(t)
	a.ensureManualLocked()
	a.groups = append(a.groups, group.Group{ID: "sub1", Name: "机场",
		Kind: group.KindSubscription, URL: srv.URL, Enabled: true})

	done := make(chan ImportSummary, 1)
	go func() { done <- a.UpdateSubscription("sub1") }()
	<-entered // fetch in flight
	a.mu.Lock()
	for i := range a.groups {
		if a.groups[i].ID == "sub1" {
			a.groups[i].URL = srv.URL + "/edited"
		}
	}
	a.mu.Unlock()
	close(release)
	sum := <-done
	if len(sum.Errors) == 0 || !strings.Contains(sum.Errors[0], "已放弃本次拉取结果") {
		t.Fatalf("URL-changed update must be discarded: %+v", sum)
	}
	if len(a.nodes) != 0 {
		t.Fatalf("discarded fetch wrote nodes: %+v", a.nodes)
	}
}

// SaveSettings rejects an invalid custom rule naming the line,
// and persists nothing; a valid rule saves.
func TestSaveSettingsRejectsInvalidCustomRule(t *testing.T) {
	a := testApp(t)
	s := a.settings.Clone()
	s.CustomRules = []settings.CustomRule{
		{Type: "domain_suffix", Value: "example.com", Outbound: "direct"},
		{Type: "ip_cidr", Value: "10.0.0.1", Outbound: "direct"},
	}
	st := a.SaveSettings(s)
	if !strings.Contains(st.Message, "未保存") || !strings.Contains(st.Message, "第 2 条") {
		t.Fatalf("invalid rule save message: %q", st.Message)
	}
	if len(a.settings.CustomRules) != 0 {
		t.Fatalf("rejected save persisted rules: %+v", a.settings.CustomRules)
	}
	s.CustomRules[1].Value = "10.0.0.0/8"
	s.CustomRules = append(s.CustomRules,
		settings.CustomRule{Type: "port", Value: "80abc", Outbound: "proxy"})
	if st := a.SaveSettings(s); !strings.Contains(st.Message, "第 3 条") {
		t.Fatalf("strict port save message: %q", st.Message)
	}
	s.CustomRules[2].Value = "8080"
	if st := a.SaveSettings(s); strings.Contains(st.Message, "未保存") {
		t.Fatalf("valid rules rejected: %q", st.Message)
	}
	if len(a.settings.CustomRules) != 3 {
		t.Fatalf("valid rules not saved: %+v", a.settings.CustomRules)
	}
}

// Pre-restore snapshots are capped at the newest 10 even when
// none is older than 7 days.
func TestPreRestoreSnapshotCountCap(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	for i := 0; i < 12; i++ {
		p := filepath.Join(dir, "pre-restore-20270102-0000"+string(rune('a'+i))+".json")
		if err := os.WriteFile(p, []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
		mt := now.Add(-time.Duration(12-i) * time.Minute)
		_ = os.Chtimes(p, mt, mt)
	}
	prunePreRestoreSnapshots(dir, now, preRestoreSnapshotMaxAge, preRestoreSnapshotMaxCount)
	entries, _ := os.ReadDir(dir)
	if len(entries) != preRestoreSnapshotMaxCount {
		t.Fatalf("snapshots kept = %d, want cap %d", len(entries), preRestoreSnapshotMaxCount)
	}
	// Oldest two pruned, newest kept.
	if _, err := os.Stat(filepath.Join(dir, "pre-restore-20270102-0000a.json")); !os.IsNotExist(err) {
		t.Fatal("oldest snapshot must be pruned by count cap")
	}
	if _, err := os.Stat(filepath.Join(dir, "pre-restore-20270102-0000l.json")); err != nil {
		t.Fatal("newest snapshot must be kept")
	}
}
