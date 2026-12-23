//go:build windows

package winreg

import (
	"os"
	"syscall"
	"unsafe"
)

const (
	th32csSnapProcess = 0x00000002
	processTerminate  = 0x0001
	invalidHandle     = ^uintptr(0)
)

type processEntry32W struct {
	dwSize              uint32
	cntUsage            uint32
	th32ProcessID       uint32
	th32DefaultHeapID   uintptr
	th32ModuleID        uint32
	cntThreads          uint32
	th32ParentProcessID uint32
	pcPriClassBase      int32
	dwFlags             uint32
	szExeFile           [260]uint16
}

func snapshotProcesses() []ProcInfo {
	kernel32 := syscall.NewLazyDLL("kernel32.dll")
	snap, _, _ := kernel32.NewProc("CreateToolhelp32Snapshot").Call(th32csSnapProcess, 0)
	if snap == 0 || snap == invalidHandle {
		return nil
	}
	defer kernel32.NewProc("CloseHandle").Call(snap)
	var e processEntry32W
	e.dwSize = uint32(unsafe.Sizeof(e))
	var out []ProcInfo
	r, _, _ := kernel32.NewProc("Process32FirstW").Call(snap, uintptr(unsafe.Pointer(&e)))
	for r != 0 {
		out = append(out, ProcInfo{
			PID:    e.th32ProcessID,
			Parent: e.th32ParentProcessID,
			Exe:    syscall.UTF16ToString(e.szExeFile[:]),
		})
		r, _, _ = kernel32.NewProc("Process32NextW").Call(snap, uintptr(unsafe.Pointer(&e)))
	}
	return out
}

func terminatePID(pid uint32) bool {
	kernel32 := syscall.NewLazyDLL("kernel32.dll")
	h, _, _ := kernel32.NewProc("OpenProcess").Call(processTerminate, 0, uintptr(pid))
	if h == 0 {
		return false
	}
	defer kernel32.NewProc("CloseHandle").Call(h)
	r, _, _ := kernel32.NewProc("TerminateProcess").Call(h, 0)
	return r != 0
}

func killPIDs(pids []uint32) int {
	killed := 0
	for _, pid := range KillOrder(pids) {
		if terminatePID(pid) {
			killed++
		}
	}
	return killed
}

// KillWebViewChildren terminates this process's own WebView2 group
// (browser + renderer/GPU/utility children) and returns how many
// were killed. Called on the real-exit path: an abrupt os.Exit
// alone can leave WebView2 children orphaned in Task Manager, so
// exit kills them explicitly instead of hoping they notice the
// parent died (Liu 2026-12-23: 退出杀后台进程怎么又不行了).
func KillWebViewChildren() int {
	// Two descendant passes plus an orphan sweep: killing the
	// browser process breaks the parent chain to any child the
	// first snapshot missed (spawned late, or reparented), so a
	// single snapshot-and-kill can leave renderer/GPU processes
	// behind. The orphan sweep then selects exactly those
	// parentless WebView2 leftovers. This is the fallback path;
	// the Job Object bound at startup is the primary guarantee.
	killed := 0
	for pass := 0; pass < 2; pass++ {
		n := killPIDs(WebViewDescendants(snapshotProcesses(), uint32(os.Getpid())))
		killed += n
		if n == 0 {
			break
		}
	}
	killed += KillOrphanedWebView()
	return killed
}

// KillOrphanedWebView terminates WebView2 processes whose parent is
// already dead — the previous MuBox instance's group left behind by
// the installer's taskkill or an abrupt death. Two passes: killing
// an orphaned browser process orphans its own children, which the
// second snapshot then selects. WebView2 groups belonging to any
// still-running app are never touched.
func KillOrphanedWebView() int {
	killed := 0
	for pass := 0; pass < 2; pass++ {
		n := killPIDs(OrphanedWebView(snapshotProcesses()))
		killed += n
		if n == 0 {
			break
		}
	}
	return killed
}
