package winreg

import "strings"

// ProcInfo is one process-table row, kept platform-neutral so the
// selection logic below is regression-testable off Windows.
type ProcInfo struct {
	PID    uint32
	Parent uint32
	Exe    string
}

// JobLimitKillOnJobClose is JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE:
// when the last handle to the job closes (including the host
// process dying by any route), the kernel terminates every process
// in the job. Kept platform-neutral so the value is testable.
const JobLimitKillOnJobClose uint32 = 0x00002000

// JobLimitBreakawayOK is JOB_OBJECT_LIMIT_BREAKAWAY_OK: a child
// launched with CREATE_BREAKAWAY_FROM_JOB leaves the job. Only
// the update installer asks (it must outlive MuBox, which it
// taskkills before overwriting); the WebView2 group never does.
const JobLimitBreakawayOK uint32 = 0x00000800

// KillOrder reverses a breadth-first descendant list so leaf
// processes (renderer/GPU/utility) die before the WebView2 browser
// process that could respawn them.
func KillOrder(pids []uint32) []uint32 {
	out := make([]uint32, len(pids))
	for i, pid := range pids {
		out[len(pids)-1-i] = pid
	}
	return out
}

func isWebView(exe string) bool {
	return strings.EqualFold(exe, "msedgewebview2.exe")
}

// WebViewDescendants returns the PIDs of every msedgewebview2.exe
// process descended from rootPID (the WebView2 browser process and
// its renderer/GPU/utility children). Only WebView2 processes are
// selected: quitting MuBox must take its whole process group out of
// Task Manager (Liu 2026-12-23, fourth report: 退出杀后台进程怎么
// 又不行了) without ever touching unrelated child processes.
func WebViewDescendants(procs []ProcInfo, rootPID uint32) []uint32 {
	children := map[uint32][]ProcInfo{}
	for _, p := range procs {
		children[p.Parent] = append(children[p.Parent], p)
	}
	var out []uint32
	seen := map[uint32]bool{rootPID: true}
	queue := []uint32{rootPID}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		for _, c := range children[cur] {
			if seen[c.PID] {
				continue
			}
			seen[c.PID] = true
			queue = append(queue, c.PID)
			if isWebView(c.Exe) {
				out = append(out, c.PID)
			}
		}
	}
	return out
}

// OrphanedWebView returns msedgewebview2.exe PIDs whose parent
// process no longer exists. The installer's `taskkill /IM MuBox.exe
// /F` (and any abrupt MuBox death) orphans the previous instance's
// WebView2 group: it lingers in Task Manager as background
// processes even after the new instance exits cleanly, which reads
// as "exit does not kill the background processes". A WebView2
// whose parent is still alive belongs to a running app (MuBox or
// another program) and is never selected.
func OrphanedWebView(procs []ProcInfo) []uint32 {
	alive := map[uint32]bool{}
	for _, p := range procs {
		alive[p.PID] = true
	}
	var out []uint32
	for _, p := range procs {
		if isWebView(p.Exe) && !alive[p.Parent] {
			out = append(out, p.PID)
		}
	}
	return out
}
