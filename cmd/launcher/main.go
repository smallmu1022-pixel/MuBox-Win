//go:build windows

// MuBoxLauncher is the no-shield desktop entry point for MuBox.
//
// MuBox.exe declares requireAdministrator in its manifest (the sing-box
// TUN inbound needs elevation), so Windows overlays a UAC shield on any
// shortcut that points straight at it. This launcher carries no such
// manifest (plain asInvoker), so shortcuts pointing here show the plain
// cat icon; it then starts the sibling MuBox.exe elevated via the
// ShellExecute "runas" verb, which raises the usual UAC prompt. TUN
// behaviour is unchanged: MuBox itself still always runs elevated.
//
// Hidden rollback modes (batch C, never used by shortcuts):
//
//	--mubox-backup-rollback --install-dir <dir> --version <v> [--source s]
//	    Snapshot the installed MuBox.exe / MuBoxLauncher.exe /
//	    wintun.dll into <dir>/rollback/ with a SHA-256 manifest
//	    (internal/rollback). The NSIS installer extracts the NEW
//	    launcher to $PLUGINSDIR and runs this before overwriting,
//	    so even an install predating the rollback feature gets
//	    backed up — the old installed launcher is never asked to
//	    do something it does not understand. Silent; exit code
//	    0 = backup verified in place, 1 = failed (installer
//	    aborts before overwriting anything).
//
//	--mubox-rollback-execute --install-dir <dir> --wait-pid <pid>
//	    Restore the backup over the installed trio, fix the
//	    registry version strings, and relaunch MuBox. Run by the
//	    app from a temp copy of the launcher (the installed
//	    launcher is one of the files being replaced) after
//	    waiting for the MuBox pid to exit. Errors are shown in a
//	    message box because the app has already quit by then.
//
// Built by CI with -ldflags "-s -w -H windowsgui" so no console
// window flashes.
package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"mubox-win/internal/rollback"
)

var (
	shell32 = syscall.NewLazyDLL("shell32.dll")
	user32  = syscall.NewLazyDLL("user32.dll")
	advapi  = syscall.NewLazyDLL("advapi32.dll")
	kernel  = syscall.NewLazyDLL("kernel32.dll")

	procShellExecuteW       = shell32.NewProc("ShellExecuteW")
	procMessageBoxW         = user32.NewProc("MessageBoxW")
	procOpenProcessToken    = advapi.NewProc("OpenProcessToken")
	procGetTokenInformation = advapi.NewProc("GetTokenInformation")
	procGetCurrentProcess   = kernel.NewProc("GetCurrentProcess")
	procOpenProcess         = kernel.NewProc("OpenProcess")
	procWaitForSingleObject = kernel.NewProc("WaitForSingleObject")
	procCloseHandle         = kernel.NewProc("CloseHandle")
)

const (
	swShowNormal   = 1
	mbIconError    = 0x00000010
	tokenQuery     = 0x0008
	tokenElevation = 20 // TOKEN_INFORMATION_CLASS.TokenElevation
	errorCancelled = 1223

	synchronizeAccess = 0x00100000 // SYNCHRONIZE
	waitTimeout       = 0x00000102 // WAIT_TIMEOUT
)

func messageBox(text string) {
	t, _ := syscall.UTF16PtrFromString(text)
	caption, _ := syscall.UTF16PtrFromString("MuBox")
	procMessageBoxW.Call(0, uintptr(unsafe.Pointer(t)),
		uintptr(unsafe.Pointer(caption)), mbIconError)
}

// isElevated reports whether this process already runs with an elevated
// token (e.g. the user right-clicked "run as administrator" on the
// launcher). Then MuBox.exe can be started directly with no UAC prompt.
func isElevated() bool {
	proc, _, _ := procGetCurrentProcess.Call()
	var token uintptr
	r, _, _ := procOpenProcessToken.Call(proc, tokenQuery,
		uintptr(unsafe.Pointer(&token)))
	if r == 0 {
		return false
	}
	defer procCloseHandle.Call(token)
	var elevation uint32
	var returned uint32
	r, _, _ = procGetTokenInformation.Call(token, tokenElevation,
		uintptr(unsafe.Pointer(&elevation)), 4,
		uintptr(unsafe.Pointer(&returned)))
	return r != 0 && elevation != 0
}

// quoteArg quotes one argument for a Windows command line (the
// ShellExecute parameters string), following CommandLineToArgvW rules.
func quoteArg(arg string) string {
	if arg != "" && !strings.ContainsAny(arg, " \t\"") {
		return arg
	}
	var b strings.Builder
	b.WriteByte('"')
	backslashes := 0
	for _, c := range arg {
		switch c {
		case '\\':
			backslashes++
		case '"':
			b.WriteString(strings.Repeat(`\`, backslashes*2+1))
			b.WriteByte('"')
			backslashes = 0
		default:
			b.WriteString(strings.Repeat(`\`, backslashes))
			backslashes = 0
			b.WriteRune(c)
		}
	}
	b.WriteString(strings.Repeat(`\`, backslashes*2))
	b.WriteByte('"')
	return b.String()
}

// launchMuBox starts dir/MuBox.exe elevated: directly when this
// process already is, via the runas verb otherwise. Returns
// false only on a real failure; a declined UAC prompt is a user
// choice and reports true (quiet exit), matching the shortcut
// behaviour this launcher has always had.
func launchMuBox(dir string, args []string) bool {
	target := filepath.Join(dir, "MuBox.exe")
	if isElevated() {
		cmd := exec.Command(target, args...)
		cmd.Dir = dir
		if err := cmd.Start(); err != nil {
			messageBox("启动 MuBox 失败：" + err.Error())
			return false
		}
		return true
	}
	quoted := make([]string, len(args))
	for i, a := range args {
		quoted[i] = quoteArg(a)
	}
	verb, _ := syscall.UTF16PtrFromString("runas")
	file, _ := syscall.UTF16PtrFromString(target)
	params, _ := syscall.UTF16PtrFromString(strings.Join(quoted, " "))
	workDir, _ := syscall.UTF16PtrFromString(dir)
	r, _, callErr := procShellExecuteW.Call(0,
		uintptr(unsafe.Pointer(verb)),
		uintptr(unsafe.Pointer(file)),
		uintptr(unsafe.Pointer(params)),
		uintptr(unsafe.Pointer(workDir)),
		swShowNormal)
	if r > 32 {
		return true
	}
	if errno, ok := callErr.(syscall.Errno); ok && uintptr(errno) == errorCancelled {
		return true
	}
	messageBox("启动 MuBox 失败，请右键以管理员身份运行 MuBox.exe，或重新安装 MuBox。")
	return false
}

// flagValue reads "--name value" pairs from the hidden-mode args.
func flagValue(args []string, name string) string {
	for i := 0; i+1 < len(args); i++ {
		if args[i] == name {
			return args[i+1]
		}
	}
	return ""
}

// runBackupMode is --mubox-backup-rollback: silent, exit-code
// only. The installer shows its own abort message on failure.
func runBackupMode(args []string) int {
	dir := flagValue(args, "--install-dir")
	if dir == "" {
		return 1
	}
	source := flagValue(args, "--source")
	if source == "" {
		source = rollback.SourceInstaller
	}
	if _, err := rollback.Backup(dir, flagValue(args, "--version"), source); err != nil {
		return 1
	}
	return 0
}

// waitForPidExit blocks until pid exits or the timeout passes.
// A pid that cannot be opened is already gone (or not ours to
// wait on); either way there is nothing to wait for. Returns
// false on timeout — restoring over a still-running MuBox
// would fail on locked files and must not be attempted.
func waitForPidExit(pid int, timeout time.Duration) bool {
	if pid <= 0 {
		return true
	}
	h, _, _ := procOpenProcess.Call(synchronizeAccess, 0, uintptr(pid))
	if h == 0 {
		return true
	}
	defer procCloseHandle.Call(h)
	r, _, _ := procWaitForSingleObject.Call(h, uintptr(timeout/time.Millisecond))
	return r != waitTimeout
}

// fixRegistryVersion puts the version strings the installer
// wrote back to the restored version, so 设置/控制面板 and the
// next installer's backup version agree with the files on disk.
// Best effort via reg.exe (this helper runs elevated): a
// registry miss must not fail an otherwise complete rollback.
func fixRegistryVersion(version string) {
	if version == "" || version == "unknown" {
		return
	}
	add := func(key, name, value string) {
		cmd := exec.Command("reg.exe", "add", key, "/v", name, "/t", "REG_SZ", "/d", value, "/f", "/reg:64")
		cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
		_ = cmd.Run()
	}
	add(`HKLM\Software\MuBox`, "Version", version)
	uninstall := `HKLM\Software\Microsoft\Windows\CurrentVersion\Uninstall\MuBox`
	add(uninstall, "DisplayVersion", version)
	add(uninstall, "DisplayName", "MuBox "+version)
}

// runRollbackExecuteMode is --mubox-rollback-execute: wait for
// MuBox to exit, verify + restore the backup trio, fix the
// registry version, relaunch. The app has quit by the time this
// runs, so failures surface as a message box, never silently.
func runRollbackExecuteMode(args []string) int {
	dir := flagValue(args, "--install-dir")
	if dir == "" {
		messageBox("退回失败：缺少安装目录。当前版本未被替换。")
		return 1
	}
	pid, _ := strconv.Atoi(flagValue(args, "--wait-pid"))
	if !waitForPidExit(pid, 60*time.Second) {
		messageBox("退回失败：MuBox 未能退出。请手动退出 MuBox（含托盘）后，在关于页重新点「退回上一版本」。")
		return 1
	}
	// Let WebView2 children / file handles drain after the main
	// process dies before replacing files.
	time.Sleep(500 * time.Millisecond)
	m, err := rollback.Restore(dir)
	if err != nil {
		messageBox("退回失败：" + err.Error() + "\n请重新安装 MuBox 恢复；节点与设置在 %AppData%\\MuBox，不受影响。")
		return 1
	}
	fixRegistryVersion(m.Version)
	if !launchMuBox(dir, nil) {
		return 1
	}
	return 0
}

func main() {
	args := os.Args[1:]
	// Hidden rollback modes first: they carry their own install
	// dir and must not fall through to the shortcut launch (the
	// backup mode runs from $PLUGINSDIR, where no MuBox.exe
	// sibling exists).
	if len(args) > 0 {
		switch args[0] {
		case "--mubox-backup-rollback":
			os.Exit(runBackupMode(args[1:]))
		case "--mubox-rollback-execute":
			os.Exit(runRollbackExecuteMode(args[1:]))
		}
	}

	self, err := os.Executable()
	if err != nil {
		messageBox("无法定位 MuBox 安装目录，请重新安装 MuBox。")
		os.Exit(1)
	}
	dir := filepath.Dir(self)
	if _, err := os.Stat(filepath.Join(dir, "MuBox.exe")); err != nil {
		messageBox("未找到 MuBox.exe（应在启动器同一目录），请重新安装 MuBox。")
		os.Exit(1)
	}
	if !launchMuBox(dir, args) {
		os.Exit(1)
	}
}
