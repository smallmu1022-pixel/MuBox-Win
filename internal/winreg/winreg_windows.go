//go:build windows

// Package winreg wraps the few HKCU registry writes MuBox needs
// (autostart, Windows system proxy) via advapi32 syscalls, plus the
// single-instance mutex. No third-party dependency.
package winreg

import (
	"fmt"
	"os/exec"
	"strings"
	"syscall"
	"unsafe"
)

const (
	hkcu          = 0x80000001
	keySetValue   = 0x0002
	keyQueryValue = 0x0001
	regSZ         = 1
	regDWORD      = 4
	runKey        = `Software\Microsoft\Windows\CurrentVersion\Run`
	inetKey       = `Software\Microsoft\Windows\CurrentVersion\Internet Settings`
	backupKey     = `Software\MuBox`
	alreadyExists = 183
)

var (
	advapi32       = syscall.NewLazyDLL("advapi32.dll")
	regOpenKeyEx   = advapi32.NewProc("RegOpenKeyExW")
	regSetValueEx  = advapi32.NewProc("RegSetValueExW")
	regDeleteValue = advapi32.NewProc("RegDeleteValueW")
	regQueryValue  = advapi32.NewProc("RegQueryValueExW")
	regCreateKeyEx = advapi32.NewProc("RegCreateKeyExW")
	regCloseKey    = advapi32.NewProc("RegCloseKey")
)

func openKey(path string) (uintptr, error) {
	p, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return 0, err
	}
	var h uintptr
	r, _, _ := regOpenKeyEx.Call(hkcu, uintptr(unsafe.Pointer(p)), 0, keyQueryValue|keySetValue, uintptr(unsafe.Pointer(&h)))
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

// SetAutoStartTask creates/removes the highest-privilege logon
// scheduled task for 开机自启不连接. Creating it requires the
// elevation MuBox already runs with (TUN manifest); afterwards
// logon starts MuBox elevated in the tray with no UAC prompt.
// Removing an absent task is not an error.
func SetAutoStartTask(enabled bool, exePath string) error {
	if enabled {
		return runSchtasks(CreateAutoStartTaskArgs(exePath)...)
	}
	if err := runSchtasks(QueryAutoStartTaskArgs()...); err != nil {
		return nil // task absent: nothing to remove
	}
	return runSchtasks(DeleteAutoStartTaskArgs()...)
}

// readProxyState reads the three WinINET proxy values from an
// open Internet Settings key, tracking presence per value.
func readProxyState(h uintptr) ProxyState {
	var st ProxyState
	if v, ok := queryDWord(h, "ProxyEnable"); ok {
		st.EnablePresent, st.Enable = true, v
	}
	if v, ok := queryString(h, "ProxyServer"); ok {
		st.ServerPresent, st.Server = true, v
	}
	if v, ok := queryString(h, "ProxyOverride"); ok {
		st.OverridePresent, st.Override = true, v
	}
	return st
}

func queryString(h uintptr, name string) (string, bool) {
	n, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return "", false
	}
	buf := make([]uint16, 2048)
	size := uint32(len(buf) * 2)
	r, _, _ := regQueryValue.Call(h, uintptr(unsafe.Pointer(n)), 0, 0,
		uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)))
	if r != 0 {
		return "", false
	}
	return syscall.UTF16ToString(buf), true
}

func queryDWord(h uintptr, name string) (uint32, bool) {
	n, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return 0, false
	}
	var v uint32
	size := uint32(4)
	r, _, _ := regQueryValue.Call(h, uintptr(unsafe.Pointer(n)), 0, 0,
		uintptr(unsafe.Pointer(&v)), uintptr(unsafe.Pointer(&size)))
	if r != 0 {
		return 0, false
	}
	return v, true
}

func deleteValue(h uintptr, name string) {
	n, err := syscall.UTF16PtrFromString(name)
	if err == nil {
		regDeleteValue.Call(h, uintptr(unsafe.Pointer(n)))
	}
}

// The pre-takeover originals are persisted under HKCU\Software\
// MuBox (not just in memory) so a crash while system-proxy mode
// owns the registry still restores the user's values on the
// next disconnect/clear instead of losing them.
func saveProxySnapshot(st ProxyState) {
	p, err := syscall.UTF16PtrFromString(backupKey)
	if err != nil {
		return
	}
	var h uintptr
	r, _, _ := regCreateKeyEx.Call(hkcu, uintptr(unsafe.Pointer(p)), 0, 0, 0,
		keyQueryValue|keySetValue, 0, uintptr(unsafe.Pointer(&h)), 0)
	if r != 0 {
		return
	}
	defer regCloseKey.Call(h)
	_ = setDWord(h, "ProxyBackupPresent", 1)
	_ = setDWord(h, "ProxyBackupEnablePresent", boolDWord(st.EnablePresent))
	_ = setDWord(h, "ProxyBackupEnable", st.Enable)
	_ = setDWord(h, "ProxyBackupServerPresent", boolDWord(st.ServerPresent))
	_ = setString(h, "ProxyBackupServer", st.Server)
	_ = setDWord(h, "ProxyBackupOverridePresent", boolDWord(st.OverridePresent))
	_ = setString(h, "ProxyBackupOverride", st.Override)
}

func boolDWord(b bool) uint32 {
	if b {
		return 1
	}
	return 0
}

func loadProxySnapshot() (ProxyState, bool) {
	h, err := openKey(backupKey)
	if err != nil {
		return ProxyState{}, false
	}
	defer regCloseKey.Call(h)
	if v, ok := queryDWord(h, "ProxyBackupPresent"); !ok || v != 1 {
		return ProxyState{}, false
	}
	var st ProxyState
	if v, ok := queryDWord(h, "ProxyBackupEnablePresent"); ok && v == 1 {
		st.EnablePresent = true
		st.Enable, _ = queryDWord(h, "ProxyBackupEnable")
	}
	if v, ok := queryDWord(h, "ProxyBackupServerPresent"); ok && v == 1 {
		st.ServerPresent = true
		st.Server, _ = queryString(h, "ProxyBackupServer")
	}
	if v, ok := queryDWord(h, "ProxyBackupOverridePresent"); ok && v == 1 {
		st.OverridePresent = true
		st.Override, _ = queryString(h, "ProxyBackupOverride")
	}
	return st, true
}

func clearProxySnapshot() {
	h, err := openKey(backupKey)
	if err != nil {
		return
	}
	defer regCloseKey.Call(h)
	for _, name := range []string{
		"ProxyBackupPresent", "ProxyBackupEnablePresent", "ProxyBackupEnable",
		"ProxyBackupServerPresent", "ProxyBackupServer",
		"ProxyBackupOverridePresent", "ProxyBackupOverride",
	} {
		deleteValue(h, name)
	}
}

// applyProxyState writes a snapshot back exactly: present values
// are set, absent values are deleted.
func applyProxyState(h uintptr, st ProxyState) error {
	if st.ServerPresent {
		if err := setString(h, "ProxyServer", st.Server); err != nil {
			return err
		}
	} else {
		deleteValue(h, "ProxyServer")
	}
	if st.OverridePresent {
		if err := setString(h, "ProxyOverride", st.Override); err != nil {
			return err
		}
	} else {
		deleteValue(h, "ProxyOverride")
	}
	if st.EnablePresent {
		return setDWord(h, "ProxyEnable", st.Enable)
	}
	deleteValue(h, "ProxyEnable")
	return nil
}

// SetSystemProxy points the Windows system proxy at the local
// mixed inbound and refreshes WinInet so browsers pick it up
// immediately. The user's original ProxyEnable/ProxyServer/
// ProxyOverride are snapshotted first (persisted, crash-safe)
// and the bypass list keeps the user's entries with <local>
// ensured — disconnect restores the originals exactly.
func SetSystemProxy(port int) error {
	h, err := openKey(inetKey)
	if err != nil {
		return err
	}
	defer regCloseKey.Call(h)
	current := readProxyState(h)
	snapshot, hasSnapshot := loadProxySnapshot()
	if ShouldSnapshotOriginal(current, port) {
		snapshot, hasSnapshot = current, true
		saveProxySnapshot(snapshot)
	} else if !hasSnapshot {
		// Our own leftover from an older build with no snapshot:
		// restoring means "disabled", recorded so clear agrees.
		snapshot, hasSnapshot = LegacyOursSnapshot(), true
		saveProxySnapshot(snapshot)
	}
	overrideBase := current.Override
	if !ShouldSnapshotOriginal(current, port) {
		overrideBase = snapshot.Override
	}
	if err := setString(h, "ProxyServer", fmt.Sprintf("127.0.0.1:%d", port)); err != nil {
		return err
	}
	if err := setString(h, "ProxyOverride", MergeProxyOverride(overrideBase)); err != nil {
		return err
	}
	if err := setDWord(h, "ProxyEnable", 1); err != nil {
		return err
	}
	refreshWinInet()
	return nil
}

// restoreSystemProxyLocked puts the snapshotted originals back
// (or just disables when no snapshot exists) and drops the
// snapshot. Caller holds the open Internet Settings key.
func restoreSystemProxy(h uintptr) error {
	if snapshot, ok := loadProxySnapshot(); ok {
		err := applyProxyState(h, snapshot)
		clearProxySnapshot()
		refreshWinInet()
		return err
	}
	if err := setDWord(h, "ProxyEnable", 0); err != nil {
		return err
	}
	refreshWinInet()
	return nil
}

// ClearSystemProxy restores the snapshotted original system
// proxy values; with no snapshot it disables the enable flag.
func ClearSystemProxy() error {
	h, err := openKey(inetKey)
	if err != nil {
		return err
	}
	defer regCloseKey.Call(h)
	return restoreSystemProxy(h)
}

// ClearSystemProxyIfOurs restores the user's original system
// proxy values only when the registered ProxyServer is MuBox's
// own mixed inbound. Called on disconnect (every takeover mode)
// and on TUN/pure-proxy connects so a leftover from system-proxy
// mode cannot bypass or break TUN takeover; a proxy value some
// other app set after us is left alone (and the stale snapshot
// dropped, since the user has moved on).
func ClearSystemProxyIfOurs(port int) error {
	h, err := openKey(inetKey)
	if err != nil {
		return err
	}
	defer regCloseKey.Call(h)
	current := readProxyState(h)
	if !IsOurProxyServer(current.Server, port) {
		if _, ok := loadProxySnapshot(); ok {
			clearProxySnapshot()
		}
		return nil
	}
	return restoreSystemProxy(h)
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
