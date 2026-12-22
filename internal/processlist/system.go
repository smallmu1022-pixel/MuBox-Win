package processlist

import "strings"

// systemProcesses are Windows OS processes that must never be routed
// through the proxy when 排除系统进程 is on: session/security/service
// hosts and kernel pseudo-processes. User processes (explorer.exe,
// chrome.exe, SearchHost.exe, ...) are deliberately NOT listed —
// excluding them is the user's own per-process choice.
//
// Names are lower-case executable names as sing-box process_name
// matching sees them; kernel pseudo-processes have no .exe suffix.
var systemProcesses = []string{
	"system",
	"registry",
	"idle",
	"secure system",
	"memory compression",
	"smss.exe",
	"csrss.exe",
	"wininit.exe",
	"winlogon.exe",
	"services.exe",
	"lsass.exe",
	"lsalso.exe",
	"svchost.exe",
	"fontdrvhost.exe",
	"dwm.exe",
	"spoolsv.exe",
	"dllhost.exe",
	"conhost.exe",
	"audiodg.exe",
	"wmiprvse.exe",
	"searchindexer.exe",
	"msmpeng.exe",
	"nissrv.exe",
	"securityhealthservice.exe",
	"trustedinstaller.exe",
	"tiworker.exe",
}

var systemProcessSet = func() map[string]bool {
	m := make(map[string]bool, len(systemProcesses))
	for _, p := range systemProcesses {
		m[p] = true
	}
	return m
}()

// SystemProcesses returns the system-process exclusion list. The
// slice is a copy; callers may sort or append without corrupting
// the package list.
func SystemProcesses() []string {
	out := make([]string, len(systemProcesses))
	copy(out, systemProcesses)
	return out
}

// IsSystemProcess reports whether name is a Windows system process.
// Matching is case-insensitive, ignores surrounding whitespace and
// any directory prefix (C:\Windows\System32\svchost.exe), and
// tolerates a missing .exe suffix (svchost).
func IsSystemProcess(name string) bool {
	n := strings.ToLower(strings.TrimSpace(name))
	if i := strings.LastIndexAny(n, `\/`); i >= 0 {
		n = n[i+1:]
	}
	if n == "" {
		return false
	}
	if systemProcessSet[n] {
		return true
	}
	if !strings.HasSuffix(n, ".exe") {
		return systemProcessSet[n+".exe"]
	}
	return false
}
