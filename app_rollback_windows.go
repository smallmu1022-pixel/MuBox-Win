//go:build windows

package main

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"
)

// launchRollbackHelper copies the installed launcher to a temp
// directory and starts that copy in its hidden
// --mubox-rollback-execute mode. The copy is essential: the
// restore replaces MuBoxLauncher.exe in the install dir, which
// Windows would refuse while the installed launcher is the
// running helper. MuBox itself runs elevated, so the helper
// inherits elevation and can write the per-machine install dir
// without a second UAC prompt. Breakaway from the kill-on-close
// job so quitting MuBox does not take the helper with it (same
// reasoning as launchInstaller).
func launchRollbackHelper(installDir string) error {
	src := filepath.Join(installDir, "MuBoxLauncher.exe")
	in, err := os.Open(src)
	if err != nil {
		return fmt.Errorf("open launcher: %w", err)
	}
	defer in.Close()
	b := make([]byte, 6)
	if _, err := rand.Read(b); err != nil {
		return err
	}
	tmpDir := filepath.Join(os.TempDir(), "MuBoxRollback-"+hex.EncodeToString(b))
	if err := os.MkdirAll(tmpDir, 0o755); err != nil {
		return err
	}
	helper := filepath.Join(tmpDir, "MuBoxLauncher.exe")
	out, err := os.OpenFile(helper, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o755)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	cmd := exec.Command(helper,
		"--mubox-rollback-execute",
		"--install-dir", installDir,
		"--wait-pid", strconv.Itoa(os.Getpid()),
	)
	cmd.Dir = tmpDir
	cmd.SysProcAttr = &syscall.SysProcAttr{
		CreationFlags: createBreakawayFromJob | detachedProcess,
	}
	return cmd.Start()
}
