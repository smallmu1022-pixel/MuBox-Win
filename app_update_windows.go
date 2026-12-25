//go:build windows

package main

import (
	"os/exec"
	"syscall"
)

// CREATE_BREAKAWAY_FROM_JOB: the installer must survive MuBox
// dying — it taskkills the running MuBox before overwriting, and
// MuBox's kill-on-close job would otherwise take the installer
// (a plain child, born inside the job) down with it mid-install.
// The job carries JOB_OBJECT_LIMIT_BREAKAWAY_OK to allow this.
const createBreakawayFromJob = 0x01000000
const detachedProcess = 0x00000008

func launchInstaller(path string) error {
	cmd := exec.Command(path)
	cmd.SysprocAttr = &syscall.SysprocAttr{
		CreationFlags: createBreakawayFromJob | detachedProcess,
	}
	return cmd.Start()
}
