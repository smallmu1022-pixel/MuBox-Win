package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"mubox-win/internal/settings"
	"mubox-win/internal/traffic"
)

type fakeEngine struct {
	running bool
	stops   int
}

func (f *fakeEngine) Start([]byte) error { f.running = true; return nil }
func (f *fakeEngine) Stop() error        { f.running = false; f.stops++; return nil }
func (f *fakeEngine) Running() bool      { return f.running }
func (f *fakeEngine) BuiltIn() bool      { return true }

func watchdogTestApp(t *testing.T) (*App, *fakeEngine) {
	t.Helper()
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	eng := &fakeEngine{running: true}
	return &App{
		engine: eng, settings: settings.Default(), traffic: traffic.New(),
		selected: -1, delays: map[string]int{},
		activeMode: "global", activeProxyPort: 2080, connectedAt: 123,
	}, eng
}

// Three consecutive failed probes restore the system proxy, stop
// the engine and mark disconnected; two failures alone do not,
// and a success in between resets the count.
func TestWatchdogThreeFailuresRestoreProxy(t *testing.T) {
	a, eng := watchdogTestApp(t)
	restored := []int{}
	oldProbe, oldRestore := watchdogProbe, watchdogRestoreProxy
	defer func() { watchdogProbe, watchdogRestoreProxy = oldProbe, oldRestore }()
	watchdogRestoreProxy = func(port int) error { restored = append(restored, port); return nil }
	alive := false
	watchdogProbe = func(int) bool { return alive }

	a.watchdogTick()
	a.watchdogTick()
	if len(restored) != 0 || a.activeMode == "" {
		t.Fatalf("fired early: restored=%v activeMode=%q", restored, a.activeMode)
	}
	alive = true
	a.watchdogTick() // success resets
	alive = false
	a.watchdogTick()
	a.watchdogTick()
	if len(restored) != 0 {
		t.Fatalf("count not reset by success: restored=%v", restored)
	}
	a.watchdogTick() // third consecutive failure
	if len(restored) != 1 || restored[0] != 2080 {
		t.Fatalf("restored=%v, want [2080]", restored)
	}
	if eng.running || eng.stops != 1 || a.activeMode != "" || a.activeProxyPort != 0 || a.connectedAt != 0 {
		t.Fatalf("state after watchdog: running=%v stops=%d activeMode=%q port=%d connectedAt=%d",
			eng.running, eng.stops, a.activeMode, a.activeProxyPort, a.connectedAt)
	}
	// Further ticks while disconnected never re-fire.
	a.watchdogTick()
	a.watchdogTick()
	a.watchdogTick()
	if len(restored) != 1 {
		t.Fatalf("re-fired while disconnected: restored=%v", restored)
	}
	// Evidence line lands even with the running log off, and it
	// states the window / not-a-kill-switch plainly.
	log := a.GetRunningLog()
	if !strings.Contains(log, "watchdog: core unreachable 3 probes x 3s") ||
		!strings.Contains(log, "not a kill switch") {
		t.Fatalf("watchdog log line missing/wrong: %q", log)
	}
}

// A dead engine (Running false) counts as a failed probe without
// dialling, and quitting suppresses the watchdog entirely.
func TestWatchdogDeadEngineAndQuitting(t *testing.T) {
	a, eng := watchdogTestApp(t)
	restored := 0
	oldProbe, oldRestore := watchdogProbe, watchdogRestoreProxy
	defer func() { watchdogProbe, watchdogRestoreProxy = oldProbe, oldRestore }()
	watchdogRestoreProxy = func(int) error { restored++; return nil }
	watchdogProbe = func(int) bool { t.Fatal("must not dial when engine is dead"); return false }

	eng.running = false
	a.watchdogTick()
	a.watchdogTick()
	a.watchdogTick()
	if restored != 1 || a.activeMode != "" {
		t.Fatalf("dead engine: restored=%d activeMode=%q", restored, a.activeMode)
	}

	a2, _ := watchdogTestApp(t)
	a2.quitting = true
	a2.watchdogTick()
	a2.watchdogTick()
	a2.watchdogTick()
	if restored != 1 || a2.activeMode == "" {
		t.Fatalf("quitting must suppress: restored=%d activeMode=%q", restored, a2.activeMode)
	}
}

// core.log over the cap rotates to .1 (previous generation
// replaced) with a fresh empty file; under the cap nothing moves.
func TestRotateCoreLog(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "core.log")
	if outcome, _ := rotateCoreLog(path); outcome != "" {
		t.Fatalf("missing file outcome=%q", outcome)
	}
	if err := os.WriteFile(path, []byte("small\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if outcome, _ := rotateCoreLog(path); outcome != "" {
		t.Fatalf("under cap outcome=%q", outcome)
	}
	big := strings.Repeat("x", coreLogMaxBytes+1) + "\nTAILMARKER\n"
	if err := os.WriteFile(path+".1", []byte("old generation"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(big), 0o600); err != nil {
		t.Fatal(err)
	}
	outcome, size := rotateCoreLog(path)
	if outcome != "rotated" || size != int64(len(big)) {
		t.Fatalf("outcome=%q size=%d", outcome, size)
	}
	if info, err := os.Stat(path); err != nil || info.Size() != 0 {
		t.Fatalf("fresh core.log: %v size=%v", err, info)
	}
	rotated, err := os.ReadFile(path + ".1")
	if err != nil || !strings.HasSuffix(string(rotated), "TAILMARKER\n") ||
		strings.Contains(string(rotated), "old generation") {
		t.Fatalf("core.log.1 wrong: err=%v tail=%q", err, string(rotated[max(0, len(rotated)-32):]))
	}
	// Second rotation replaces .1 again; total stays bounded.
	if err := os.WriteFile(path, []byte(big), 0o600); err != nil {
		t.Fatal(err)
	}
	if outcome, _ := rotateCoreLog(path); outcome != "rotated" {
		t.Fatalf("second rotation outcome=%q", outcome)
	}
}
