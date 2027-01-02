package rollback

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeInstall(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func read(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestBackupRestoreRoundTrip(t *testing.T) {
	dir := t.TempDir()
	writeInstall(t, dir, map[string]string{
		"MuBox.exe":         "exe-v1",
		"MuBoxLauncher.exe": "launcher-v1",
		"wintun.dll":        "wintun-v1",
	})
	m, err := Backup(dir, "1.0.8", SourceInstaller)
	if err != nil {
		t.Fatal(err)
	}
	if m.Version != "1.0.8" || m.Source != SourceInstaller || len(m.Files) != 3 || len(m.Absent) != 0 {
		t.Fatalf("manifest = %+v", m)
	}
	for _, f := range m.Files {
		if len(f.SHA256) != 64 || f.Size <= 0 {
			t.Fatalf("bad entry %+v", f)
		}
		if got := read(t, filepath.Join(dir, DirName, f.Name)); !strings.HasSuffix(got, "-v1") {
			t.Fatalf("backup %s = %q", f.Name, got)
		}
	}
	// Simulate the update overwriting the trio.
	writeInstall(t, dir, map[string]string{
		"MuBox.exe":         "exe-v2",
		"MuBoxLauncher.exe": "launcher-v2",
		"wintun.dll":        "wintun-v2",
	})
	restored, err := Restore(dir)
	if err != nil {
		t.Fatal(err)
	}
	if restored.Version != "1.0.8" {
		t.Fatalf("restored version %q", restored.Version)
	}
	for name, want := range map[string]string{
		"MuBox.exe": "exe-v1", "MuBoxLauncher.exe": "launcher-v1", "wintun.dll": "wintun-v1",
	} {
		if got := read(t, filepath.Join(dir, name)); got != want {
			t.Fatalf("%s = %q, want %q", name, got, want)
		}
	}
	// No staging/old leftovers, backup kept for the About page.
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if strings.Contains(e.Name(), ".rollback-") || strings.Contains(e.Name(), ".tmp-") || strings.Contains(e.Name(), ".old-") {
			t.Fatalf("leftover %s", e.Name())
		}
	}
	if _, err := Verify(dir); err != nil {
		t.Fatalf("backup must survive restore: %v", err)
	}
}

func TestBackupAbsentWintunRemovedOnRestore(t *testing.T) {
	dir := t.TempDir()
	// Pre-v1.0.8 install: no wintun.dll beside the exe.
	writeInstall(t, dir, map[string]string{
		"MuBox.exe":         "exe-old",
		"MuBoxLauncher.exe": "launcher-old",
	})
	m, err := Backup(dir, "1.0.7", SourceInAppUpdate)
	if err != nil {
		t.Fatal(err)
	}
	if len(m.Absent) != 1 || m.Absent[0] != "wintun.dll" {
		t.Fatalf("absent = %v", m.Absent)
	}
	writeInstall(t, dir, map[string]string{
		"MuBox.exe": "exe-new", "MuBoxLauncher.exe": "launcher-new", "wintun.dll": "wintun-new",
	})
	if _, err := Restore(dir); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "wintun.dll")); !os.IsNotExist(err) {
		t.Fatalf("wintun.dll from the newer version must be removed, stat err=%v", err)
	}
	if got := read(t, filepath.Join(dir, "MuBox.exe")); got != "exe-old" {
		t.Fatalf("MuBox.exe = %q", got)
	}
}

func TestRestoreRefusesTamperedBackup(t *testing.T) {
	dir := t.TempDir()
	writeInstall(t, dir, map[string]string{
		"MuBox.exe": "exe-v1", "MuBoxLauncher.exe": "launcher-v1", "wintun.dll": "wintun-v1",
	})
	if _, err := Backup(dir, "1.0.8", SourceInstaller); err != nil {
		t.Fatal(err)
	}
	writeInstall(t, dir, map[string]string{
		"MuBox.exe": "exe-v2", "MuBoxLauncher.exe": "launcher-v2", "wintun.dll": "wintun-v2",
	})
	// Tamper with the backed-up exe: restore must refuse and
	// leave the current version byte-identical.
	if err := os.WriteFile(filepath.Join(dir, DirName, "MuBox.exe"), []byte("evil"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(dir); err == nil {
		t.Fatal("Verify must fail on a tampered backup")
	}
	if _, err := Restore(dir); err == nil {
		t.Fatal("Restore must refuse a tampered backup")
	}
	if got := read(t, filepath.Join(dir, "MuBox.exe")); got != "exe-v2" {
		t.Fatalf("current MuBox.exe changed to %q", got)
	}
}

func TestBackupReplacesPreviousGenerationOnly(t *testing.T) {
	dir := t.TempDir()
	writeInstall(t, dir, map[string]string{"MuBox.exe": "exe-v1", "MuBoxLauncher.exe": "l1", "wintun.dll": "w1"})
	if _, err := Backup(dir, "1.0.7", SourceInstaller); err != nil {
		t.Fatal(err)
	}
	writeInstall(t, dir, map[string]string{"MuBox.exe": "exe-v2", "MuBoxLauncher.exe": "l2", "wintun.dll": "w2"})
	m, err := Backup(dir, "1.0.8", SourceInAppUpdate)
	if err != nil {
		t.Fatal(err)
	}
	if m.Version != "1.0.8" || read(t, filepath.Join(dir, DirName, "MuBox.exe")) != "exe-v2" {
		t.Fatalf("second backup did not replace the first: %+v", m)
	}
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), DirName+".") {
			t.Fatalf("staging leftover %s", e.Name())
		}
	}
}

func TestBackupRequiresMuBoxExe(t *testing.T) {
	dir := t.TempDir()
	if _, err := Backup(dir, "1.0.8", SourceInstaller); err == nil {
		t.Fatal("backup of a non-install dir must fail")
	}
	if _, ok, err := Load(dir); err != nil || ok {
		t.Fatalf("Load on no backup = ok=%v err=%v, want ok=false err=nil", ok, err)
	}
}

func TestLoadRejectsCraftedManifest(t *testing.T) {
	dir := t.TempDir()
	writeInstall(t, dir, map[string]string{"MuBox.exe": "exe"})
	backupDir := filepath.Join(dir, DirName)
	if err := os.MkdirAll(backupDir, 0o755); err != nil {
		t.Fatal(err)
	}
	// A manifest pointing outside the whitelist must be rejected
	// before any file is read or written.
	crafted := `{"version":"9.9.9","source":"installer","createdAt":"2027-01-02T00:00:00Z",` +
		`"files":[{"name":"../evil.exe","sha256":"` + strings.Repeat("a", 64) + `","size":3},` +
		`{"name":"MuBox.exe","sha256":"` + strings.Repeat("b", 64) + `","size":3}]}`
	if err := os.WriteFile(filepath.Join(backupDir, ManifestName), []byte(crafted), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Load(dir); err == nil {
		t.Fatal("crafted manifest must be rejected")
	}
	if _, err := Restore(dir); err == nil {
		t.Fatal("restore from crafted manifest must be rejected")
	}
}

func TestSanitizeVersion(t *testing.T) {
	if got := sanitizeVersion(""); got != "unknown" {
		t.Fatalf("empty -> %q", got)
	}
	if got := sanitizeVersion(`1.0.8\evil`); got != "unknown" {
		t.Fatalf("separator -> %q", got)
	}
	if got := sanitizeVersion("1.0.8Beta1"); got != "1.0.8Beta1" {
		t.Fatalf("beta -> %q", got)
	}
}
