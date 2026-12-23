package processlist

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"unicode/utf16"
)

// Installed-app enumeration (Liu: 分应用自动判定不会主动获取电脑内软件).
// Auto判定 previously only saw running processes, so a domestic app
// that was installed but not open was never checked direct. The
// Windows implementation merges three installed sources — Start-menu
// shortcut targets, registry uninstall entries (InstallLocation /
// DisplayIcon) and common install directories — with running
// processes. The pure helpers here are platform-independent and
// unit-tested; installed_windows.go does the OS enumeration.

// ExeName returns the lower-cased executable base name of a path or
// registry value ("C:\Apps\WeChat.exe,0" -> "wechat.exe"), or "" when
// the value does not name an .exe.
func ExeName(value string) string {
	v := strings.TrimSpace(strings.Trim(value, `"`))
	if i := strings.LastIndex(v, ","); i >= 0 {
		// DisplayIcon form: path,iconIndex — only strip when the
		// tail is a plain number so real commas in paths survive.
		tail := strings.TrimSpace(v[i+1:])
		numeric := tail != ""
		for _, r := range tail {
			if r < '0' || r > '9' {
				numeric = false
			}
		}
		if numeric {
			v = strings.TrimSpace(strings.Trim(v[:i], `"`))
		}
	}
	if i := strings.LastIndexAny(v, `\/`); i >= 0 {
		v = v[i+1:]
	}
	v = strings.ToLower(strings.TrimSpace(v))
	if !strings.HasSuffix(v, ".exe") || v == ".exe" {
		return ""
	}
	return v
}

// isJunkExe filters uninstallers/helpers that are never the app
// process itself, so the picker and auto判定 stay clean.
func isJunkExe(name string) bool {
	switch name {
	case "uninstall.exe", "unins000.exe", "unins001.exe", "setup.exe",
		"install.exe", "updater.exe", "update.exe", "crashpad_handler.exe",
		"crashhandler.exe", "elevate.exe", "helper.exe":
		return true
	}
	return strings.HasPrefix(name, "unins") && strings.HasSuffix(name, ".exe")
}

// MergeNames de-duplicates and sorts exe names from several sources,
// dropping blanks, non-exe values and junk helpers.
func MergeNames(groups ...[]string) []string {
	seen := map[string]bool{}
	var out []string
	for _, g := range groups {
		for _, n := range g {
			name := ExeName(n)
			if name == "" {
				// Running-process names arrive already as base names.
				name = strings.ToLower(strings.TrimSpace(n))
				if !strings.HasSuffix(name, ".exe") {
					continue
				}
			}
			if seen[name] || isJunkExe(name) {
				continue
			}
			seen[name] = true
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}

// ShortcutExeNames extracts target exe names from a .lnk file's raw
// bytes. Shell-link targets are stored as UTF-16LE (and sometimes
// ANSI) paths; scanning for printable strings ending in .exe finds
// the target without a full shell-link parser. Working-directory and
// icon paths may also appear — harmless, they name the same app dir.
func ShortcutExeNames(data []byte) []string {
	var found []string
	// UTF-16LE strings.
	var run []uint16
	flush16 := func() {
		if len(run) >= 5 {
			s := string(utf16.Decode(run))
			if name := ExeName(s); name != "" {
				found = append(found, name)
			}
		}
		run = nil
	}
	for i := 0; i+1 < len(data); i += 2 {
		c := uint16(data[i]) | uint16(data[i+1])<<8
		if c >= 0x20 && c < 0xFFFE {
			run = append(run, c)
		} else {
			flush16()
		}
	}
	flush16()
	// ANSI strings.
	var ab []byte
	flushA := func() {
		if len(ab) >= 5 {
			if name := ExeName(string(ab)); name != "" {
				found = append(found, name)
			}
		}
		ab = nil
	}
	for _, b := range data {
		if b >= 0x20 && b < 0x7F {
			ab = append(ab, b)
		} else {
			flushA()
		}
	}
	flushA()
	return MergeNames(found)
}

// ScanExeDir collects exe base names under root up to maxDepth levels
// deep, visiting at most maxDirs directories (bounded: common install
// roots are large). Missing/unreadable dirs are skipped silently.
func ScanExeDir(root string, maxDepth, maxDirs int) []string {
	if root == "" || maxDepth < 0 || maxDirs <= 0 {
		return nil
	}
	var found []string
	visited := 0
	var walk func(dir string, depth int)
	walk = func(dir string, depth int) {
		if visited >= maxDirs {
			return
		}
		visited++
		entries, err := os.ReadDir(dir)
		if err != nil {
			return
		}
		for _, e := range entries {
			if e.IsDir() {
				if depth < maxDepth {
					walk(filepath.Join(dir, e.Name()), depth+1)
				}
				continue
			}
			if name := ExeName(e.Name()); name != "" {
				found = append(found, name)
			}
		}
	}
	walk(root, 0)
	return MergeNames(found)
}
