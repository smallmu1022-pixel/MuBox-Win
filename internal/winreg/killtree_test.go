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
