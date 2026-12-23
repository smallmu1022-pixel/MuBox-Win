package winreg

import "testing"

func TestWebViewDescendants(t *testing.T) {
	procs := []ProcInfo{
		{PID: 100, Parent: 4, Exe: "MuBox.exe"},
		{PID: 101, Parent: 100, Exe: "msedgewebview2.exe"}, // browser
		{PID: 102, Parent: 101, Exe: "msedgewebview2.exe"}, // renderer
		{PID: 103, Parent: 101, Exe: "MsEdgeWebView2.EXE"}, // GPU, case differs
		{PID: 104, Parent: 100, Exe: "schtasks.exe"},       // own child, not WebView2: keep
		{PID: 200, Parent: 4, Exe: "msedgewebview2.exe"},   // another app's: keep
		{PID: 201, Parent: 200, Exe: "msedgewebview2.exe"}, // another app's child: keep
	}
	got := WebViewDescendants(procs, 100)
	want := map[uint32]bool{101: true, 102: true, 103: true}
	if len(got) != len(want) {
		t.Fatalf("got %v, want keys of %v", got, want)
	}
	for _, pid := range got {
		if !want[pid] {
			t.Fatalf("unexpected pid %d in %v", pid, got)
		}
	}
}

func TestOrphanedWebView(t *testing.T) {
	procs := []ProcInfo{
		{PID: 100, Parent: 4, Exe: "MuBox.exe"},
		{PID: 101, Parent: 100, Exe: "msedgewebview2.exe"}, // parent alive: keep
		{PID: 301, Parent: 999, Exe: "msedgewebview2.exe"}, // parent dead: orphan
		{PID: 302, Parent: 301, Exe: "msedgewebview2.exe"}, // parent is the orphan browser: alive in table, kept by this selector, dies with it / next pass
		{PID: 303, Parent: 998, Exe: "notepad.exe"},        // orphan but not WebView2: keep
	}
	got := OrphanedWebView(procs)
	if len(got) != 1 || got[0] != 301 {
		t.Fatalf("got %v, want [301]", got)
	}
}

func TestKillOrderLeavesFirst(t *testing.T) {
	got := KillOrder([]uint32{101, 102, 103})
	want := []uint32{103, 102, 101}
	if len(got) != len(want) {
		t.Fatalf("got %v want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %v want %v (browser process must die last)", got, want)
		}
	}
	if len(KillOrder(nil)) != 0 {
		t.Fatal("empty input must stay empty")
	}
}

func TestJobLimitKillOnJobCloseValue(t *testing.T) {
	// JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE per Win32 headers; a wrong
	// flag value would silently bind a job that kills nothing.
	if JobLimitKillOnJobClose != 0x00002000 {
		t.Fatalf("got %#x want 0x2000", JobLimitKillOnJobClose)
	}
}
