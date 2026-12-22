package processlist

import "testing"

func TestSystemProcessesList(t *testing.T) {
	list := SystemProcesses()
	set := map[string]bool{}
	for _, p := range list {
		if set[p] {
			t.Fatalf("duplicate system process %q", p)
		}
		set[p] = true
	}
	for _, want := range []string{
		"svchost.exe", "lsass.exe", "csrss.exe", "smss.exe",
		"wininit.exe", "winlogon.exe", "services.exe", "spoolsv.exe",
		"searchindexer.exe", "msmpeng.exe", "dllhost.exe", "conhost.exe",
		"fontdrvhost.exe", "dwm.exe", "registry", "system", "idle",
	} {
		if !set[want] {
			t.Fatalf("system list missing %q: %v", want, list)
		}
	}
	// User processes must never be auto-excluded.
	for _, banned := range []string{
		"explorer.exe", "chrome.exe", "searchhost.exe", "msedge.exe",
		"code.exe", "wechat.exe", "mubox.exe",
	} {
		if set[banned] {
			t.Fatalf("user process %q must not be in system list", banned)
		}
	}
	// Returned slice is a copy.
	list[0] = "mutated.exe"
	if SystemProcesses()[0] == "mutated.exe" {
		t.Fatal("SystemProcesses must return a copy")
	}
}

func TestIsSystemProcess(t *testing.T) {
	for _, name := range []string{
		"svchost.exe", "SVCHOST.EXE", " Svchost.exe ",
		`C:\Windows\System32\svchost.exe`, "C:/Windows/System32/lsass.exe",
		"svchost", "System", "Registry", "MsMpEng.exe", "SearchIndexer.exe",
	} {
		if !IsSystemProcess(name) {
			t.Fatalf("IsSystemProcess(%q) = false, want true", name)
		}
	}
	for _, name := range []string{
		"explorer.exe", "chrome.exe", "", "  ", "svchost.exe.evil",
		"notepad.exe", `C:\Users\me\svchost-helper.exe`,
	} {
		if IsSystemProcess(name) {
			t.Fatalf("IsSystemProcess(%q) = true, want false", name)
		}
	}
}
