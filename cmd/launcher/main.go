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
// Pure syscall, no new dependencies. Built by CI with
// -ldflags "-s -w -H windowsgui" so no console window flashes.
package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"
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
	procCloseHandle         = kernel.NewProc("CloseHandle")
)

const (
	swShowNormal   = 1
	mbIconError    = 0x00000010
	tokenQuery     = 0x0008
	tokenElevation = 20 // TOKEN_INFORMATION_CLASS.TokenElevation
	errorCancelled = 1223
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

func main() {
	self, err := os.Executable()
	if err != nil {
		messageBox("无法定位 MuBox 安装目录，请重新安装 MuBox。")
		os.Exit(1)
	}
	dir := filepath.Dir(self)
	target := filepath.Join(dir, "MuBox.exe")
	if _, err := os.Stat(target); err != nil {
		messageBox("未找到 MuBox.exe（应在启动器同一目录），请重新安装 MuBox。")
		os.Exit(1)
	}
	args := os.Args[1:]

	if isElevated() {
		cmd := exec.Command(target, args...)
		cmd.Dir = dir
		if err := cmd.Start(); err != nil {
			messageBox("启动 MuBox 失败：" + err.Error())
			os.Exit(1)
		}
		return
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
		return
	}
	// The user declined the UAC prompt: exit quietly, that is a choice,
	// not an error worth a dialog.
	if errno, ok := callErr.(syscall.Errno); ok && uintptr(errno) == errorCancelled {
		return
	}
	messageBox("启动 MuBox 失败，请右键以管理员身份运行 MuBox.exe，或重新安装 MuBox。")
	os.Exit(1)
}
