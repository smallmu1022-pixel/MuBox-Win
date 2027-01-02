package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"mubox-win/internal/appinfo"
	"mubox-win/internal/rollback"
)

// Batch C wiring tests: the rollback surface must be reachable
// end to end (About button -> StartRollback -> launcher helper;
// installer + in-app update -> backup), and the merged-group
// virtual window must carry the hard 64-item cap. Static file
// checks pin the cross-file wiring that unit tests cannot run
// (NSIS script, launcher hidden modes, frontend), following the
// batch B pattern of asserting the discriminating strings.

func readRepoFile(t *testing.T, rel string) string {
	t.Helper()
	b, err := os.ReadFile(rel)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestGetRollbackInfoStates(t *testing.T) {
	dir := t.TempDir()
	for name, content := range map[string]string{
		"MuBox.exe": "exe", "MuBoxLauncher.exe": "launcher", "wintun.dll": "wintun",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	rollbackInstallDirOverride = dir
	defer func() { rollbackInstallDirOverride = "" }()
	a := &App{}

	// No backup yet: unavailable, not verified, no error state.
	info := a.GetRollbackInfo()
	if info.Available || info.Verified {
		t.Fatalf("no-backup info = %+v", info)
	}

	// Backup of an older version: available + verified + usable.
	if _, err := rollback.Backup(dir, "0.0.1-old", rollback.SourceInstaller); err != nil {
		t.Fatal(err)
	}
	info = a.GetRollbackInfo()
	if !info.Available || !info.Verified || info.SameVersion || info.Version != "0.0.1-old" {
		t.Fatalf("older-backup info = %+v", info)
	}

	// Backup of the running version: same-version no-op.
	if _, err := rollback.Backup(dir, appinfo.Version, rollback.SourceInAppUpdate); err != nil {
		t.Fatal(err)
	}
	info = a.GetRollbackInfo()
	if !info.Available || !info.Verified || !info.SameVersion {
		t.Fatalf("same-version info = %+v", info)
	}
	if res := a.StartRollback(); res.Started {
		t.Fatalf("same-version rollback must not start: %+v", res)
	}

	// Tampered backup: available but unverified, start refused
	// before any disconnect/helper launch.
	if _, err := rollback.Backup(dir, "0.0.1-old", rollback.SourceInstaller); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, rollback.DirName, "MuBox.exe"), []byte("evil"), 0o644); err != nil {
		t.Fatal(err)
	}
	info = a.GetRollbackInfo()
	if !info.Available || info.Verified {
		t.Fatalf("tampered info = %+v", info)
	}
	if res := a.StartRollback(); res.Started {
		t.Fatalf("tampered rollback must not start: %+v", res)
	}
}

func TestRollbackWiring(t *testing.T) {
	// In-app update backs up before disconnecting.
	update := readRepoFile(t, "app_update.go")
	backupAt := strings.Index(update, "backupCurrentVersionForUpdate()")
	disconnectAt := strings.Index(update, "a.Disconnect()")
	if backupAt < 0 || disconnectAt < 0 || backupAt > disconnectAt {
		t.Fatal("ConfirmUpdateInstall must back up the current version before Disconnect")
	}

	// Launcher hidden modes exist and use the rollback package.
	launcher := readRepoFile(t, "cmd/launcher/main.go")
	for _, want := range []string{
		"--mubox-backup-rollback", "--mubox-rollback-execute",
		"rollback.Backup", "rollback.Restore", "waitForPidExit",
	} {
		if !strings.Contains(launcher, want) {
			t.Fatalf("launcher missing %q", want)
		}
	}

	// NSIS: backup call (new launcher from $PLUGINSDIR) runs
	// before the first program-file overwrite, aborts on
	// failure, and uninstall removes the backup dir.
	nsi := readRepoFile(t, "build/windows/installer/installer.nsi")
	backupCall := strings.Index(nsi, "--mubox-backup-rollback")
	overwrite := strings.Index(nsi, `File "/oname=${PRODUCT_EXE}"`)
	if backupCall < 0 || overwrite < 0 || backupCall > overwrite {
		t.Fatal("NSIS backup call must precede the MuBox.exe overwrite")
	}
	for _, want := range []string{
		`File "/oname=$PLUGINSDIR\${PRODUCT_LAUNCHER}"`,
		`RMDir /r "$INSTDIR\rollback"`,
	} {
		if !strings.Contains(nsi, want) {
			t.Fatalf("installer.nsi missing %q", want)
		}
	}

	// About page: row + button in HTML, GetRollbackInfo /
	// StartRollback in JS, zh+en i18n keys paired.
	html := readRepoFile(t, "frontend/dist/index.html")
	for _, want := range []string{`id="rollbackBtn"`, `id="rollbackInfo"`, `data-i18n="rollbackLabel"`} {
		if !strings.Contains(html, want) {
			t.Fatalf("index.html missing %q", want)
		}
	}
	js := readRepoFile(t, "frontend/dist/main.js")
	for _, want := range []string{
		`hasMethod("GetRollbackInfo")`, `hasMethod("StartRollback")`,
		"renderRollbackInfo", "rollbackConfirmText",
	} {
		if !strings.Contains(js, want) {
			t.Fatalf("main.js missing %q", want)
		}
	}
	if n := strings.Count(js, "rollbackLabel:"); n != 2 {
		t.Fatalf("rollbackLabel i18n entries = %d, want zh+en pair", n)
	}
}

func TestVirtualWindowHardCap64(t *testing.T) {
	js := readRepoFile(t, "frontend/dist/main.js")
	for _, want := range []string{
		"const VIRTUAL_MAX_ITEMS = 64;",
		"Math.min(VIRTUAL_MAX_ITEMS",
		"start + cap",
		"maxItems: 64", // merged/node list call site
		"st.maxItems",
	} {
		if !strings.Contains(js, want) {
			t.Fatalf("main.js virtual cap missing %q", want)
		}
	}
	// The range function itself must clamp, not just callers:
	// a caller passing maxItems=10000 still gets at most 64.
	fnStart := strings.Index(js, "function virtualWindowRange")
	fnEnd := strings.Index(js[fnStart:], "\n}\n")
	if fnStart < 0 || fnEnd < 0 {
		t.Fatal("virtualWindowRange not found")
	}
	fn := js[fnStart : fnStart+fnEnd]
	if !strings.Contains(fn, "VIRTUAL_MAX_ITEMS") || !strings.Contains(fn, "maxRows") {
		t.Fatalf("virtualWindowRange does not enforce the cap:\n%s", fn)
	}
}
