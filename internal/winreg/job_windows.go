//go:build windows

package winreg

import (
	"os"
	"syscall"
	"unsafe"
)

// jobHandle is the process-lifetime Job Object handle. It must
// never be closed while MuBox runs: JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
// makes the kernel terminate every process in the job the moment
// the last job handle closes, which includes MuBox dying by any
// route (tray quit, os.Exit, crash, installer taskkill /F).
var jobHandle uintptr

type jobBasicLimitInformation struct {
	perProcessUserTimeLimit int64
	perJobUserTimeLimit     int64
	limitFlags              uint32
	minimumWorkingSetSize   uintptr
	maximumWorkingSetSize   uintptr
	activeProcessLimit      uint32
	affinity                uintptr
	priorityClass           uint32
	schedulingClass         uint32
}

type jobIoCounters struct {
	readOperationCount  uint64
	writeOperationCount uint64
	otherOperationCount uint64
	readTransferCount   uint64
	writeTransferCount  uint64
	otherTransferCount  uint64
}

type jobExtendedLimitInformation struct {
	basicLimitInformation jobBasicLimitInformation
	ioInfo                jobIoCounters
	processMemoryLimit    uintptr
	jobMemoryLimit        uintptr
	peakProcessMemoryUsed uintptr
	peakJobMemoryUsed     uintptr
}

const jobObjectExtendedLimitInformationClass = 9

// BindKillOnCloseJob puts this process into a Job Object with
// KILL_ON_JOB_CLOSE before Wails spawns the WebView2 group, so the
// whole group is born inside the job and the kernel — not exit-time
// code — guarantees it dies with MuBox. The previous fix enumerated
// WebView2 descendants by parent PID at exit and terminated them
// one by one; that depends on the exit path running, on parent
// links still being intact in the snapshot, and on no child being
// spawned or reparented between snapshot and kill, and Liu's device
// still showed background processes after tray quit (2026-12-23).
// Returns false if the job could not be created/assigned (the
// exit-time killtree sweep remains as fallback).
func BindKillOnCloseJob() bool {
	if jobHandle != 0 {
		return true
	}
	kernel32 := syscall.NewLazyDLL("kernel32.dll")
	job, _, _ := kernel32.NewProc("CreateJobObjectW").Call(0, 0)
	if job == 0 {
		return false
	}
	var info jobExtendedLimitInformation
	// BREAKAWAY_OK lets the update installer (launched with
	// CREATE_BREAKAWAY_FROM_JOB) survive MuBox being taskkilled by
	// that same installer mid-upgrade; children that do not ask
	// to break away (WebView2 group) still die with the job.
	info.basicLimitInformation.limitFlags = JobLimitKillOnJobClose | JobLimitBreakawayOK
	r, _, _ := kernel32.NewProc("SetInformationJobObject").Call(
		job,
		jobObjectExtendedLimitInformationClass,
		uintptr(unsafe.Pointer(&info)),
		uintptr(unsafe.Sizeof(info)),
	)
	if r == 0 {
		kernel32.NewProc("CloseHandle").Call(job)
		return false
	}
	// GetCurrentProcess returns the pseudo-handle (HANDLE)-1.
	r, _, _ = kernel32.NewProc("AssignProcessToJobObject").Call(job, ^uintptr(0))
	if r == 0 {
		kernel32.NewProc("CloseHandle").Call(job)
		return false
	}
	jobHandle = job
	return true
}

// JobBound reports whether BindKillOnCloseJob succeeded.
func JobBound() bool { return jobHandle != 0 }

// TerminateSelf ends this process via TerminateProcess, bypassing
// any runtime shutdown path that could stall. The job object then
// takes the WebView2 group with it.
func TerminateSelf() {
	kernel32 := syscall.NewLazyDLL("kernel32.dll")
	kernel32.NewProc("TerminateProcess").Call(^uintptr(0), 0)
	os.Exit(0) // unreachable unless TerminateProcess itself failed
}
