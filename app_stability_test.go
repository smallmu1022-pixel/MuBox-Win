package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"mubox-win/internal/core"
	"mubox-win/internal/group"
	"mubox-win/internal/node"
	"mubox-win/internal/ruleset"
	"mubox-win/internal/settings"
	"mubox-win/internal/traffic"
)

// Atomic write: content lands, .bak mirrors it, no temp remains,
// and a second write replaces both.
func TestWriteFile600AtomicAndBackup(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sub", "nodes.json")
	if err := writeFile600Err(path, []byte(`{"v":1}`)); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{path, path + ".bak"} {
		data, err := os.ReadFile(p)
		if err != nil || string(data) != `{"v":1}` {
			t.Fatalf("%s = %q, %v", p, data, err)
		}
	}
	if err := writeFile600Err(path, []byte(`{"v":2}`)); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(path + ".bak")
	if string(data) != `{"v":2}` {
		t.Fatalf("bak not mirrored: %q", data)
	}
	entries, _ := os.ReadDir(filepath.Dir(path))
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".mubox-tmp-") {
			t.Fatalf("temp file left behind: %s", e.Name())
		}
	}
}

// Corrupt main falls back to .bak; both corrupt is reported;
// first run (neither exists) is neither.
func TestReadStateWithBackup(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "settings.json")
	valid := func(b []byte) bool {
		var m map[string]any
		return json.Unmarshal(b, &m) == nil && m != nil
	}
	if _, rec, both, ok := readStateWithBackup(path, valid); ok || rec || both {
		t.Fatalf("first run = rec %v both %v ok %v", rec, both, ok)
	}
	_ = os.WriteFile(path, []byte("{corrupt"), 0o600)
	_ = os.WriteFile(path+".bak", []byte(`{"mode":"smart"}`), 0o600)
	data, rec, both, ok := readStateWithBackup(path, valid)
	if !ok || !rec || both || string(data) != `{"mode":"smart"}` {
		t.Fatalf("fallback = %q rec %v both %v ok %v", data, rec, both, ok)
	}
	_ = os.WriteFile(path+".bak", []byte("{also bad"), 0o600)
	if _, rec, both, ok := readStateWithBackup(path, valid); ok || rec || !both {
		t.Fatalf("both corrupt = rec %v both %v ok %v", rec, both, ok)
	}
	// Main missing, bak valid: recover.
	_ = os.Remove(path)
	_ = os.WriteFile(path+".bak", []byte(`{"mode":"global"}`), 0o600)
	if data, rec, _, ok := readStateWithBackup(path, valid); !ok || !rec ||
		string(data) != `{"mode":"global"}` {
		t.Fatalf("missing-main fallback = %q rec %v ok %v", data, rec, ok)
	}
}

// loadState recovers nodes+settings from .bak and records the
// promptable note.
func TestLoadStateRecoversFromBackup(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", dir)
	t.Setenv("APPDATA", dir)
	cfgDir := filepath.Join(dir, "MuBox")
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	nodes := `{"nodes":[{"raw":"socks://u:p@203.0.113.1:1080#UK","source":"","groupId":"manual"}],"groups":[{"id":"manual","name":"自建节点","kind":"manual","enabled":true}],"selectedName":"UK"}`
	_ = os.WriteFile(filepath.Join(cfgDir, "nodes.json"), []byte("{broken"), 0o600)
	_ = os.WriteFile(filepath.Join(cfgDir, "nodes.json.bak"), []byte(nodes), 0o600)
	_ = os.WriteFile(filepath.Join(cfgDir, "settings.json"), []byte("{broken"), 0o600)
	_ = os.WriteFile(filepath.Join(cfgDir, "settings.json.bak"),
		[]byte(`{"mode":"global","proxyPort":2081}`), 0o600)
	a := &App{selected: -1, traffic: traffic.New(), engine: core.New(),
		settings: settings.Default(), delays: map[string]int{}}
	a.loadState()
	if len(a.nodes) != 1 || a.nodes[0].Name != "UK" {
		t.Fatalf("nodes not recovered: %+v", a.nodes)
	}
	if a.settings.ProxyPort != 2081 {
		t.Fatalf("settings not recovered: %+v", a.settings)
	}
	if !strings.Contains(a.stateRecoveryNote, "nodes.json") ||
		!strings.Contains(a.stateRecoveryNote, "settings.json") {
		t.Fatalf("recovery note missing: %q", a.stateRecoveryNote)
	}
}

// RenameGroup persists to nodes.json (async write flushed).
func TestRenameGroupPersists(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", dir)
	t.Setenv("APPDATA", dir)
	a := &App{selected: -1, traffic: traffic.New(), engine: core.New(),
		settings: settings.Default(), delays: map[string]int{},
		groups: []group.Group{group.ManualGroup(),
			{ID: "g1", Name: "旧名", Kind: group.KindSubscription,
				URL: "https://a.example/sub", Enabled: true}},
		nodes: []*node.Node{{Name: "JP01", Raw: "socks://u:p@203.0.113.2:1080#JP01",
			Source: "旧名", GroupID: "g1"}},
	}
	st := a.RenameGroup("g1", "新名")
	if !strings.Contains(st.Message, "新名") {
		t.Fatalf("rename status = %q", st.Message)
	}
	if !a.flushPendingSaves(2 * time.Second) {
		t.Fatal("async save did not flush")
	}
	data, err := os.ReadFile(filepath.Join(dir, "MuBox", "nodes.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "新名") ||
		strings.Contains(string(data), "旧名") {
		t.Fatalf("renamed group not persisted: %s", data)
	}
}

// flushPendingSaves waits for in-flight writes and times out
// honestly when one is stuck.
func TestFlushPendingSaves(t *testing.T) {
	a := &App{}
	if !a.flushPendingSaves(time.Second) {
		t.Fatal("idle flush must succeed immediately")
	}
	a.beginAsyncSave()
	if a.flushPendingSaves(20 * time.Millisecond) {
		t.Fatal("flush must time out while a save is pending")
	}
	go func() {
		time.Sleep(30 * time.Millisecond)
		a.endAsyncSave()
	}()
	if !a.flushPendingSaves(2 * time.Second) {
		t.Fatal("flush must succeed once the save ends")
	}
}

// Update download allowlist: only this repo's GitHub release
// path and the release-asset hosts, https only.
func TestUpdateDownloadAllowlist(t *testing.T) {
	allow := []string{
		"https://github.com/smallmu1022-pixel/MuBox-Win/releases/download/v1.0.9/MuBox-Slim-Setup.exe",
		"https://objects.githubusercontent.com/github-production-release-asset/1/abc?sig=x",
		"https://release-assets.githubusercontent.com/github-production-release-asset/1/abc?sig=x",
	}
	deny := []string{
		"http://github.com/smallmu1022-pixel/MuBox-Win/releases/download/v1.0.9/MuBox-Slim-Setup.exe",
		"https://github.com/other/repo/releases/download/v1/MuBox-Slim-Setup.exe",
		"https://github.com/smallmu1022-pixel/MuBox-Win/releases",
		"https://evil.example/MuBox-Slim-Setup.exe",
		"https://objects.githubusercontent.com.evil.example/x",
		"https://user@github.com/smallmu1022-pixel/MuBox-Win/releases/download/v1/x.exe",
		"", "not a url",
	}
	for _, u := range allow {
		if !isAllowedUpdateDownloadURL(u) {
			t.Errorf("want allow: %s", u)
		}
	}
	for _, u := range deny {
		if isAllowedUpdateDownloadURL(u) {
			t.Errorf("want deny: %s", u)
		}
	}
}

// SHA-256 mismatch rejects the download and leaves no file;
// a matching digest passes (test policy allows httptest).
func TestDownloadUpdateAssetSHA256(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", dir)
	t.Setenv("APPDATA", dir)
	body := append([]byte("MZ"), bytes.Repeat([]byte{0}, (1<<20)+10)...)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(body)
	}))
	defer srv.Close()
	a := &App{engine: core.New(), settings: settings.Settings{ProxyPort: 1}}
	allowAll := func(string) bool { return true }
	dest := filepath.Join(dir, "setup.exe")
	sum := sha256.Sum256(body)
	good := hex.EncodeToString(sum[:])
	if _, fe := a.downloadUpdateAssetAllow(srv.URL+"/MuBox-Slim-Setup.exe",
		int64(len(body)), strings.Repeat("0", 64), dest,
		[]ruleset.Route{ruleset.RouteDirect}, allowAll); fe == nil ||
		!strings.Contains(fe.Label, "SHA-256") {
		t.Fatalf("mismatch must fail with SHA label: %+v", fe)
	}
	if _, err := os.Stat(dest); !os.IsNotExist(err) {
		t.Fatalf("rejected installer must not remain: %v", err)
	}
	if _, fe := a.downloadUpdateAssetAllow(srv.URL+"/MuBox-Slim-Setup.exe",
		int64(len(body)), good, dest,
		[]ruleset.Route{ruleset.RouteDirect}, allowAll); fe != nil {
		t.Fatalf("matching digest must pass: %+v", fe)
	}
	// Confirm-time recompute helper agrees, then detects a swap.
	if got, err := fileSHA256(dest); err != nil || got != good {
		t.Fatalf("fileSHA256 = %q, %v", got, err)
	}
	_ = os.WriteFile(dest, append(body, 1), 0o600)
	if got, _ := fileSHA256(dest); got == good {
		t.Fatal("swapped file must not match the recorded digest")
	}
	// Random temp names differ and keep the .exe suffix.
	p1, err1 := randomUpdateTempPath("1.0.9")
	p2, err2 := randomUpdateTempPath("1.0.9")
	if err1 != nil || err2 != nil || p1 == p2 ||
		!strings.HasSuffix(p1, ".exe") {
		t.Fatalf("random temp paths: %q %q %v %v", p1, p2, err1, err2)
	}
}

// GetSettings deep copy: mutating the returned object (slices,
// maps, nested combo fronts) never touches live settings.
func TestGetSettingsDeepCopy(t *testing.T) {
	a := &App{settings: settings.Settings{
		ChainFronts:       []string{"a"},
		ChainFrontsByExit: map[string][]string{"exit": {"f1"}},
		DirectProcesses:   []string{"p.exe"},
		RuleSets:          map[string]bool{"ads": true},
		Combos:            []settings.Combo{{Name: "c", Fronts: []string{"x"}}},
		CollapsedGroups:   []string{"g"},
	}}
	got := a.GetSettings()
	got.ChainFronts[0] = "MUT"
	got.ChainFrontsByExit["exit"][0] = "MUT"
	got.ChainFrontsByExit["new"] = []string{"MUT"}
	got.DirectProcesses[0] = "MUT"
	got.RuleSets["ads"] = false
	got.Combos[0].Fronts[0] = "MUT"
	got.CollapsedGroups[0] = "MUT"
	if a.settings.ChainFronts[0] != "a" ||
		a.settings.ChainFrontsByExit["exit"][0] != "f1" ||
		len(a.settings.ChainFrontsByExit) != 1 ||
		a.settings.DirectProcesses[0] != "p.exe" ||
		!a.settings.RuleSets["ads"] ||
		a.settings.Combos[0].Fronts[0] != "x" ||
		a.settings.CollapsedGroups[0] != "g" {
		t.Fatalf("live settings mutated via getter: %+v", a.settings)
	}
}

// fetchExitIP: non-200 and non-IP bodies fall through to the
// next endpoint; all failing is an error, never a fake IP.
func TestFetchExitIPFallback(t *testing.T) {
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "nope", http.StatusBadGateway)
	}))
	defer bad.Close()
	html := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("<html>blocked</html>"))
	}))
	defer html.Close()
	good := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("203.0.113.9\n"))
	}))
	defer good.Close()
	client := &http.Client{Timeout: 2 * time.Second}
	ip, err := fetchExitIP(client, []string{bad.URL, html.URL, good.URL})
	if err != nil || ip != "203.0.113.9" {
		t.Fatalf("fetchExitIP = %q, %v", ip, err)
	}
	if _, err := fetchExitIP(client, []string{bad.URL, html.URL}); err == nil {
		t.Fatal("all endpoints failing must error")
	}
}

// Delay snapshot is a deep copy; single-flight rejects a second
// concurrent test without recording anything.
func TestSnapshotNodesAndDelaySingleFlight(t *testing.T) {
	n := &node.Node{Name: "JP", Protocol: "vless", Server: "example.com",
		Port: 443, ALPN: []string{"h2"},
		TransportHeaders: map[string]string{"Host": "a.example"}}
	snap := snapshotNodes([]*node.Node{n})
	n.Name, n.ALPN[0], n.TransportHeaders["Host"] = "MUT", "MUT", "MUT"
	if snap[0].Name != "JP" || snap[0].ALPN[0] != "h2" ||
		snap[0].TransportHeaders["Host"] != "a.example" {
		t.Fatalf("snapshot aliased live node: %+v", snap[0])
	}
	a := &App{delays: map[string]int{}}
	a.delayRunMu.Lock()
	results := a.runDelayTest(snap)
	a.delayRunMu.Unlock()
	if len(results) != 1 || results[0].DelayMs != -1 ||
		!strings.Contains(results[0].Error, "已有测速") {
		t.Fatalf("single-flight rejection = %+v", results)
	}
	if len(a.delays) != 0 {
		t.Fatalf("rejected test must not record delays: %v", a.delays)
	}
	// Dynamic port allocation returns a usable loopback port.
	port, err := allocateFreeLoopbackPort()
	if err != nil || port < 1 || port > 65535 {
		t.Fatalf("allocateFreeLoopbackPort = %d, %v", port, err)
	}
}

// Clash secret generation: 64 hex chars, distinct per call,
// stable per App once ensured.
func TestClashSecretGeneration(t *testing.T) {
	s1, err := newClashSecret()
	if err != nil || len(s1) != 64 {
		t.Fatalf("secret = %q, %v", s1, err)
	}
	s2, _ := newClashSecret()
	if s1 == s2 {
		t.Fatal("secrets must differ per generation")
	}
	a := &App{}
	got1, err := a.ensureClashSecretLocked()
	if err != nil || got1 == "" {
		t.Fatalf("ensure = %q, %v", got1, err)
	}
	got2, _ := a.ensureClashSecretLocked()
	if got1 != got2 {
		t.Fatal("per-process secret must be stable")
	}
	req, err := clashRequest(http.MethodGet, "http://127.0.0.1:9090/connections", got1, nil)
	if err != nil || req.Header.Get("Authorization") != "Bearer "+got1 {
		t.Fatalf("clashRequest auth header wrong: %v", err)
	}
}
