//go:build windows

// Package winreg wraps the few HKCU registry writes MuBox needs
// (autostart, Windows system proxy) via advapi32 syscalls, plus the
// single-instance mutex. No third-party dependency.
package winreg

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"unsafe"
)

const (
	hkcu          = 0x80000001
	keySetValue   = 0x0002
	regSZ         = 1
	regDWORD      = 4
	runKey        = `Software\Microsoft\Windows\CurrentVersion\Run`
	inetKey       = `Software\Microsoft\Windows\CurrentVersion\Internet Settings`
	alreadyExists = 183
)

var (
	advapi32       = syscall.NewLazyDLL("advapi32.dll")
	regOpenKeyEx   = advapi32.NewProc("RegOpenKeyExW")
	regSetValueEx  = advapi32.NewProc("RegSetValueExW")
	regDeleteValue = advapi32.NewProc("RegDeleteValueW")
	regCloseKey    = advapi32.NewProc("RegCloseKey")
)

func openKey(path string) (uintptr, error) {
	p, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return 0, err
	}
	var h uintptr
	r, _, _ := regOpenKeyEx.Call(hkcu, uintptr(unsafe.Pointer(p)), 0, keySetValue, uintptr(unsafe.Pointer(&h)))
	if r != 0 {
		return 0, fmt.Errorf("RegOpenKeyEx %s: %d", path, r)
	}
	return h, nil
}

func setString(h uintptr, name, value string) error {
	n, _ := syscall.UTF16PtrFromString(name)
	v, _ := syscall.UTF16FromString(value)
	r, _, _ := regSetValueEx.Call(h, uintptr(unsafe.Pointer(n)), 0, regSZ,
		uintptr(unsafe.Pointer(&v[0])), uintptr(len(v)*2))
	if r != 0 {
		return fmt.Errorf("RegSetValueEx %s: %d", name, r)
	}
	return nil
}

func setDWord(h uintptr, name string, value uint32) error {
	n, _ := syscall.UTF16PtrFromString(name)
	r, _, _ := regSetValueEx.Call(h, uintptr(unsafe.Pointer(n)), 0, regDWORD,
		uintptr(unsafe.Pointer(&value)), 4)
	if r != 0 {
		return fmt.Errorf("RegSetValueEx %s: %d", name, r)
	}
	return nil
}

// SetAutoStart writes/removes the HKCU Run entry for MuBox.
func SetAutoStart(enabled bool, exePath string) error {
	h, err := openKey(runKey)
	if err != nil {
		return err
	}
	defer regCloseKey.Call(h)
	if !enabled {
		n, _ := syscall.UTF16PtrFromString("MuBox")
		regDeleteValue.Call(h, uintptr(unsafe.Pointer(n)))
		return nil
	}
	return setString(h, "MuBox", fmt.Sprintf("%q", exePath))
}

// runSchtasks runs schtasks.exe without flashing a console window.
func runSchtasks(args ...string) error {
	cmd := exec.Command("schtasks.exe", args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	out, err := cmd.CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg == "" {
			msg = err.Error()
		}
		return fmt.Errorf("schtasks %s: %s", strings.Join(args, " "), msg)
	}
	return nil
}

// SetAutoStartTask creates/removes the limited-privilege logon
// scheduled task for 开机自启不连接: logon starts MuBox unelevated
// in the tray with no UAC prompt and no auto-connect. Removing
// an absent task is not an error; an existing task that the
// unelevated app cannot overwrite (created highest-privilege by
// an older build) still launches fine, so that is not an error
// either.
func SetAutoStartTask(enabled bool, exePath string) error {
	if enabled {
		if err := runSchtasks(CreateAutoStartTaskArgs(exePath)...); err != nil {
			if runSchtasks(QueryAutoStartTaskArgs()...) == nil {
				return nil // legacy highest-privilege task still works
			}
			return err
		}
		return nil
	}
	if err := runSchtasks(QueryAutoStartTaskArgs()...); err != nil {
		return nil // task absent: nothing to remove
	}
	return runSchtasks(DeleteAutoStartTaskArgs()...)
}

// SetSystemProxy points the Windows system proxy at the local mixed
// inbound and refreshes WinInet so browsers pick it up immediately.
func SetSystemProxy(port int) error {
	h, err := openKey(inetKey)
	if err != nil {
		return err
	}
	defer regCloseKey.Call(h)
	if err := setString(h, "ProxyServer", fmt.Sprintf("127.0.0.1:%d", port)); err != nil {
		return err
	}
	if err := setString(h, "ProxyOverride", "<local>"); err != nil {
		return err
	}
	if err := setDWord(h, "ProxyEnable", 1); err != nil {
		return err
	}
	refreshWinInet()
	return nil
}

// ClearSystemProxy disables the Windows system proxy enable flag.
func ClearSystemProxy() error {
	h, err := openKey(inetKey)
	if err != nil {
		return err
	}
	defer regCloseKey.Call(h)
	if err := setDWord(h, "ProxyEnable", 0); err != nil {
		return err
	}
	refreshWinInet()
	return nil
}

// ClearSystemProxyIfOurs disables the system proxy only when the
// registered ProxyServer is MuBox's own mixed inbound. Called on
// TUN/pure-proxy connects so a leftover from system-proxy mode
// cannot bypass or break TUN takeover; other apps' proxy settings
// are left alone.
func ClearSystemProxyIfOurs(port int) error {
	h, err := openKey(inetKey)
	if err != nil {
		return err
	}
	defer regCloseKey.Call(h)
	name, _ := syscall.UTF16PtrFromString("ProxyServer")
	buf := make([]uint16, 512)
	size := uint32(len(buf) * 2)
	proc := advapi32.NewProc("RegQueryValueExW")
	r, _, _ := proc.Call(h, uintptr(unsafe.Pointer(name)), 0, 0,
		uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)))
	if r != 0 {
		return nil // no ProxyServer value: nothing of ours to clear
	}
	if !IsOurProxyServer(syscall.UTF16ToString(buf), port) {
		return nil
	}
	if err := setDWord(h, "ProxyEnable", 0); err != nil {
		return err
	}
	refreshWinInet()
	return nil
}

// FlushDNSCache clears the Windows DNS resolver cache. TUN
// connects/disconnects change where system DNS answers come from;
// without a flush, Edge keeps using answers (or failures) cached
// from before the takeover — webpages fail in TUN while system
// proxy, which resolves remotely, opens fine.
func FlushDNSCache() {
	proc := syscall.NewLazyDLL("dnsapi.dll").NewProc("DnsFlushResolverCache")
	proc.Call()
}

func refreshWinInet() {
	proc := syscall.NewLazyDLL("wininet.dll").NewProc("InternetSetOptionW")
	proc.Call(0, 39, 0, 0) // INTERNET_OPTION_SETTINGS_CHANGED
	proc.Call(0, 37, 0, 0) // INTERNET_OPTION_REFRESH
}

// BringExistingToFront shows and foregrounds the already-running
// MuBox window. A second launch used to exit silently when the
// first instance sat hidden in the tray, which reads as "the app
// cannot open at all" after an upgrade install (Liu 2026-12-23).
func BringExistingToFront() {
	user32 := syscall.NewLazyDLL("user32.dll")
	title, _ := syscall.UTF16PtrFromString("MuBox")
	hwnd, _, _ := user32.NewProc("FindWindowW").Call(0, uintptr(unsafe.Pointer(title)))
	if hwnd == 0 {
		return
	}
	user32.NewProc("ShowWindow").Call(hwnd, 9) // SW_RESTORE
	user32.NewProc("SetForegroundWindow").Call(hwnd)
}

// ShowErrorBox displays a modal error dialog. Used for startup
// crashes, where no window/log page exists yet to report through.
func ShowErrorBox(text string) {
	user32 := syscall.NewLazyDLL("user32.dll")
	body, _ := syscall.UTF16PtrFromString(text)
	caption, _ := syscall.UTF16PtrFromString("MuBox")
	user32.NewProc("MessageBoxW").Call(0, uintptr(unsafe.Pointer(body)),
		uintptr(unsafe.Pointer(caption)), 0x10) // MB_ICONERROR
}

// AcquireSingleInstance creates a named mutex; false means another
// MuBox instance already holds it. Fails open on errors.
func AcquireSingleInstance() bool {
	create := syscall.NewLazyDLL("kernel32.dll").NewProc("CreateMutexW")
	name, _ := syscall.UTF16PtrFromString("MuBox-SingleInstance")
	r, _, err := create.Call(0, 0, uintptr(unsafe.Pointer(name)))
	if r == 0 {
		return true
	}
	return err != syscall.Errno(alreadyExists)
}

// IsAdmin reports whether this process runs elevated. With the
// asInvoker manifest MuBox normally starts unelevated (no shield
// on the shortcut, no UAC on open); only a TUN connect relaunches
// elevated (Liu 2026-12-23).
func IsAdmin() bool {
	r, _, _ := syscall.NewLazyDLL("shell32.dll").NewProc("IsUserAnAdmin").Call()
	return r != 0
}

// RelaunchElevated starts an elevated copy of this executable
// with the given arguments via ShellExecute "runas" (one UAC
// prompt). Declining the prompt returns ErrElevationCancelled;
// the caller stays unelevated and disconnected.
func RelaunchElevated(args ...string) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	verb, _ := syscall.UTF16PtrFromString("runas")
	file, _ := syscall.UTF16PtrFromString(exe)
	params, _ := syscall.UTF16PtrFromString(strings.Join(args, " "))
	r, _, callErr := syscall.NewLazyDLL("shell32.dll").NewProc("ShellExecuteW").Call(
		0, uintptr(unsafe.Pointer(verb)), uintptr(unsafe.Pointer(file)),
		uintptr(unsafe.Pointer(params)), 0, 1) // SW_SHOWNORMAL
	if r > 32 {
		return nil
	}
	if errno, ok := callErr.(syscall.Errno); ok && errno == 1223 { // ERROR_CANCELLED
		return ErrElevationCancelled
	}
	if r == 5 { // SE_ERR_ACCESSDENIED: UAC declined on some builds
		return ErrElevationCancelled
	}
	return fmt.Errorf("ShellExecute runas failed: %d (%v)", r, callErr)
}
