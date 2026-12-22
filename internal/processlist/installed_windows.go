//go:build windows

package processlist

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"
)

// Installed enumerates installed-app exe names from Start-menu
// shortcuts, registry uninstall entries and common install
// directories, so auto判定 sees software that is not running.
func Installed() ([]string, error) {
	var groups [][]string
	groups = append(groups, startMenuShortcuts())
	groups = append(groups, registryUninstallApps())
	for _, root := range commonInstallRoots() {
		// Depth 2 covers Program Files\Tencent\WeChat\WeChat.exe and
		// Local\Programs\<app>\<app>.exe; bounded directory visits.
		groups = append(groups, ScanExeDir(root, 2, 3000))
	}
	return MergeNames(groups...), nil
}

// ListAll merges running processes with installed apps.
func ListAll() ([]string, error) {
	running, _ := List()
	installed, _ := Installed()
	return MergeNames(running, installed), nil
}

func startMenuShortcuts() []string {
	var roots []string
	if pd := os.Getenv("ProgramData"); pd != "" {
		roots = append(roots, filepath.Join(pd, "Microsoft", "Windows", "Start Menu", "Programs"))
	}
	if ad := os.Getenv("AppData"); ad != "" {
		roots = append(roots, filepath.Join(ad, "Microsoft", "Windows", "Start Menu", "Programs"))
	}
	var found []string
	for _, root := range roots {
		visited := 0
		_ = filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			if d.IsDir() {
				visited++
				if visited > 2000 {
					return filepath.SkipAll
				}
				return nil
			}
			if strings.HasSuffix(strings.ToLower(d.Name()), ".lnk") {
				if data, err := os.ReadFile(path); err == nil && len(data) <= 1<<20 {
					found = append(found, ShortcutExeNames(data)...)
				}
			}
			return nil
		})
	}
	return MergeNames(found)
}

func commonInstallRoots() []string {
	var roots []string
	for _, env := range []string{"ProgramFiles", "ProgramFiles(x86)"} {
		if v := os.Getenv(env); v != "" {
			roots = append(roots, v)
		}
	}
	if la := os.Getenv("LocalAppData"); la != "" {
		roots = append(roots, filepath.Join(la, "Programs"))
	}
	return roots
}

// --- registry uninstall entries via advapi32 ---

const (
	hkcu         = 0x80000001
	hklm         = 0x80000002
	keyRead      = 0x20019
	keyWow64_64  = 0x0100
	keyWow64_32  = 0x0200
	uninstallKey = `Software\Microsoft\Windows\CurrentVersion\Uninstall`
	errorNoMore  = 259
)

var (
	advapi32        = syscall.NewLazyDLL("advapi32.dll")
	regOpenKeyExW   = advapi32.NewProc("RegOpenKeyExW")
	regEnumKeyExW   = advapi32.NewProc("RegEnumKeyExW")
	regQueryValueW  = advapi32.NewProc("RegQueryValueExW")
	regCloseKeyProc = advapi32.NewProc("RegCloseKey")
)

func regOpen(root uintptr, path string, access uintptr) (uintptr, bool) {
	p, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return 0, false
	}
	var h uintptr
	r, _, _ := regOpenKeyExW.Call(root, uintptr(unsafe.Pointer(p)), 0, access, uintptr(unsafe.Pointer(&h)))
	return h, r == 0
}

func regString(h uintptr, name string) string {
	n, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return ""
	}
	buf := make([]uint16, 1024)
	size := uint32(len(buf) * 2)
	r, _, _ := regQueryValueW.Call(h, uintptr(unsafe.Pointer(n)), 0, 0,
		uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)))
	if r != 0 || size < 2 {
		return ""
	}
	return syscall.UTF16ToString(buf[:size/2])
}

func registryUninstallApps() []string {
	type view struct {
		root   uintptr
		access uintptr
	}
	views := []view{
		{hklm, keyRead | keyWow64_64},
		{hklm, keyRead | keyWow64_32},
		{hkcu, keyRead},
	}
	var found []string
	for _, v := range views {
		h, ok := regOpen(v.root, uninstallKey, v.access)
		if !ok {
			continue
		}
		for i := 0; i < 2000; i++ {
			nameBuf := make([]uint16, 512)
			nameLen := uint32(len(nameBuf))
			r, _, _ := regEnumKeyExW.Call(h, uintptr(i),
				uintptr(unsafe.Pointer(&nameBuf[0])), uintptr(unsafe.Pointer(&nameLen)),
				0, 0, 0, 0)
			if r == errorNoMore {
				break
			}
			if r != 0 {
				break
			}
			sub := syscall.UTF16ToString(nameBuf[:nameLen])
			sh, ok := regOpen(h, sub, v.access)
			if !ok {
				continue
			}
			if icon := regString(sh, "DisplayIcon"); icon != "" {
				if name := ExeName(icon); name != "" {
					found = append(found, name)
				}
			}
			if loc := regString(sh, "InstallLocation"); loc != "" {
				// Top level plus one subdir: many installers put the
				// exe in <InstallLocation>\bin or a version folder.
				found = append(found, ScanExeDir(strings.Trim(loc, `"`), 1, 200)...)
			}
			regCloseKeyProc.Call(sh)
		}
		regCloseKeyProc.Call(h)
	}
	return MergeNames(found)
}
