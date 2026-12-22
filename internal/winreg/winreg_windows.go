//go:build windows

// Package winreg wraps the few HKCU registry writes MuBox needs
// (autostart, Windows system proxy) via advapi32 syscalls, plus the
// single-instance mutex. No third-party dependency.
package winreg

import (
	"fmt"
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

func refreshWinInet() {
	proc := syscall.NewLazyDLL("wininet.dll").NewProc("InternetSetOptionW")
	proc.Call(0, 39, 0, 0) // INTERNET_OPTION_SETTINGS_CHANGED
	proc.Call(0, 37, 0, 0) // INTERNET_OPTION_REFRESH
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
