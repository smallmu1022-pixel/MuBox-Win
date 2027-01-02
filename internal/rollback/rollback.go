// Package rollback keeps exactly one previous-version backup of
// the installed program files so an update can be undone from the
// About page ("退回上一版本").
//
// The backup lives in <installDir>/rollback/ and holds the trio
// that must move together across versions:
//
//	MuBox.exe           the app (embedded kernel)
//	MuBoxLauncher.exe   the no-shield shortcut target
//	wintun.dll          official Wintun, loaded beside MuBox.exe
//	                    by sing-tun since 1.15.0-beta.8
//
// plus manifest.json recording the backed-up display version,
// where the backup came from (installer overwrite / in-app
// update), when it was taken, and the SHA-256 + size of every
// file. A file that did not exist in the old version (e.g.
// wintun.dll before v1.0.8) is listed under Absent so a restore
// removes the newer copy instead of leaving a mismatched trio.
//
// Writers: the NSIS installer (via the new launcher's hidden
// --mubox-backup-rollback mode, extracted to $PLUGINSDIR so even
// a pre-rollback-feature install gets backed up) and the app
// itself before launching an in-app update installer. Reader /
// executor: the launcher's hidden --mubox-rollback-execute mode,
// run from a temp copy after MuBox has exited, because the files
// being replaced include the launcher itself.
//
// Safety rules:
//   - Backup stages into rollback.tmp-* inside the install dir,
//     hashes while copying, verifies the staged copies, and only
//     then swaps the directory in; a failed backup never destroys
//     the previous good one.
//   - Restore verifies every backup hash BEFORE touching the
//     installed files; a tampered/truncated backup is refused
//     with the current version left exactly as it was.
//   - Restore replaces each file via a verified temp copy +
//     rename, keeping the replaced file as *.rollback-old-*
//     until the whole trio is in place and re-verified, so a
//     mid-restore failure can put the current version back.
//   - Only the whitelisted trio names are ever read from or
//     written to the manifest; a crafted manifest cannot point
//     the restore at arbitrary paths.
package rollback

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// DirName is the backup directory inside the install dir. The
// NSIS installer never touches unknown files in $INSTDIR, so the
// backup survives overwrites; uninstall removes it explicitly.
const DirName = "rollback"

// ManifestName is the hash manifest inside DirName.
const ManifestName = "manifest.json"

// Files is the whitelisted program-file trio, in restore order
// (launcher first so shortcuts keep working throughout, app last
// is not required — MuBox is not running during a restore).
var Files = []string{"MuBox.exe", "MuBoxLauncher.exe", "wintun.dll"}

// Sources recorded in the manifest.
const (
	SourceInstaller   = "installer"
	SourceInAppUpdate = "in-app-update"
)

// FileEntry is one backed-up file's integrity record.
type FileEntry struct {
	Name   string `json:"name"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

// Manifest is rollback/manifest.json.
type Manifest struct {
	Version   string      `json:"version"`
	Source    string      `json:"source"`
	CreatedAt string      `json:"createdAt"` // RFC3339, UTC
	Files     []FileEntry `json:"files"`
	Absent    []string    `json:"absent,omitempty"`
}

func isWhitelisted(name string) bool {
	for _, f := range Files {
		if f == name {
			return true
		}
	}
	return false
}

// sanitizeVersion keeps a display version safe to store and to
// show back in the UI / registry: short, no path separators or
// control characters. Empty becomes "unknown" (an install old
// enough to have no registry Version value).
func sanitizeVersion(v string) string {
	v = strings.TrimSpace(v)
	if len(v) > 64 {
		v = v[:64]
	}
	for _, r := range v {
		if r < 0x20 || r == 0x7f || r == '/' || r == '\\' {
			return "unknown"
		}
	}
	if v == "" {
		return "unknown"
	}
	return v
}

func sanitizeSource(s string) string {
	switch s {
	case SourceInstaller, SourceInAppUpdate:
		return s
	default:
		return SourceInstaller
	}
}

func randSuffix() (string, error) {
	b := make([]byte, 6)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// copyAndHash copies src to dst (0600-ish via 0644: program files
// in a per-machine install dir must stay readable/executable by
// all users; the directory ACLs govern write access), fsyncs,
// and returns the SHA-256 + size of what was written.
func copyAndHash(src, dst string) (string, int64, error) {
	in, err := os.Open(src)
	if err != nil {
		return "", 0, err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
	if err != nil {
		return "", 0, err
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(out, h), in)
	if err == nil {
		err = out.Sync()
	}
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(dst)
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

func hashFile(path string) (string, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

// Backup snapshots the currently installed trio into
// <installDir>/rollback/, replacing any previous backup (only
// one generation is kept: the version being overwritten is the
// one a rollback should return to). MuBox.exe must exist —
// backing up a directory that is not a MuBox install is an
// error, not an empty backup. The other two files may be absent
// (recorded in Manifest.Absent).
func Backup(installDir, version, source string) (Manifest, error) {
	if strings.TrimSpace(installDir) == "" {
		return Manifest{}, fmt.Errorf("rollback: empty install dir")
	}
	if st, err := os.Stat(filepath.Join(installDir, "MuBox.exe")); err != nil || st.IsDir() {
		return Manifest{}, fmt.Errorf("rollback: no MuBox.exe in %s", installDir)
	}
	suffix, err := randSuffix()
	if err != nil {
		return Manifest{}, err
	}
	staging := filepath.Join(installDir, DirName+".tmp-"+suffix)
	if err := os.MkdirAll(staging, 0o755); err != nil {
		return Manifest{}, err
	}
	// Any failure before the swap leaves the previous backup
	// untouched; the staging dir is always cleaned up.
	committed := false
	defer func() {
		if !committed {
			_ = os.RemoveAll(staging)
		}
	}()

	m := Manifest{
		Version:   sanitizeVersion(version),
		Source:    sanitizeSource(source),
		CreatedAt: time.Now().UTC().Format(time.RFC3339),
	}
	for _, name := range Files {
		src := filepath.Join(installDir, name)
		if _, err := os.Stat(src); err != nil {
			if os.IsNotExist(err) {
				m.Absent = append(m.Absent, name)
				continue
			}
			return Manifest{}, err
		}
		sum, size, err := copyAndHash(src, filepath.Join(staging, name))
		if err != nil {
			return Manifest{}, fmt.Errorf("rollback: backup %s: %w", name, err)
		}
		if size == 0 {
			return Manifest{}, fmt.Errorf("rollback: %s is empty, refusing to back it up", name)
		}
		m.Files = append(m.Files, FileEntry{Name: name, SHA256: sum, Size: size})
	}
	if len(m.Files) == 0 {
		return Manifest{}, fmt.Errorf("rollback: nothing to back up in %s", installDir)
	}
	raw, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return Manifest{}, err
	}
	if err := os.WriteFile(filepath.Join(staging, ManifestName), append(raw, '\n'), 0o644); err != nil {
		return Manifest{}, err
	}
	// Verify the staged copies against the manifest before the
	// swap: what lands in rollback/ is proven readable + intact.
	if err := verifyDir(staging, m); err != nil {
		return Manifest{}, err
	}

	target := filepath.Join(installDir, DirName)
	old := ""
	if _, err := os.Stat(target); err == nil {
		old = filepath.Join(installDir, DirName+".old-"+suffix)
		if err := os.Rename(target, old); err != nil {
			return Manifest{}, fmt.Errorf("rollback: move previous backup aside: %w", err)
		}
	}
	if err := os.Rename(staging, target); err != nil {
		if old != "" {
			_ = os.Rename(old, target) // put the good backup back
		}
		return Manifest{}, fmt.Errorf("rollback: install new backup: %w", err)
	}
	committed = true
	if old != "" {
		_ = os.RemoveAll(old)
	}
	return m, nil
}

// Load reads and validates the manifest. ok=false (with nil
// error) means no backup exists yet — the normal state before
// the first update. A present-but-invalid manifest is an error.
func Load(installDir string) (m Manifest, ok bool, err error) {
	raw, err := os.ReadFile(filepath.Join(installDir, DirName, ManifestName))
	if err != nil {
		if os.IsNotExist(err) {
			return Manifest{}, false, nil
		}
		return Manifest{}, false, err
	}
	if err := json.Unmarshal(raw, &m); err != nil {
		return Manifest{}, false, fmt.Errorf("rollback: parse manifest: %w", err)
	}
	if err := m.validate(); err != nil {
		return Manifest{}, false, err
	}
	m.Version = sanitizeVersion(m.Version)
	return m, true, nil
}

func (m Manifest) validate() error {
	if len(m.Files) == 0 {
		return fmt.Errorf("rollback: manifest lists no files")
	}
	seen := map[string]bool{}
	for _, f := range m.Files {
		if !isWhitelisted(f.Name) {
			return fmt.Errorf("rollback: manifest file %q is not in the program-file whitelist", f.Name)
		}
		if seen[f.Name] {
			return fmt.Errorf("rollback: manifest lists %s twice", f.Name)
		}
		seen[f.Name] = true
		if len(f.SHA256) != 64 {
			return fmt.Errorf("rollback: manifest hash for %s is malformed", f.Name)
		}
		if _, err := hex.DecodeString(f.SHA256); err != nil {
			return fmt.Errorf("rollback: manifest hash for %s is malformed", f.Name)
		}
		if f.Size <= 0 {
			return fmt.Errorf("rollback: manifest size for %s is invalid", f.Name)
		}
	}
	for _, name := range m.Absent {
		if !isWhitelisted(name) || seen[name] {
			return fmt.Errorf("rollback: manifest absent entry %q is invalid", name)
		}
	}
	if !seen["MuBox.exe"] {
		return fmt.Errorf("rollback: manifest has no MuBox.exe")
	}
	return nil
}

func verifyDir(dir string, m Manifest) error {
	for _, f := range m.Files {
		sum, size, err := hashFile(filepath.Join(dir, f.Name))
		if err != nil {
			return fmt.Errorf("rollback: verify %s: %w", f.Name, err)
		}
		if size != f.Size || !strings.EqualFold(sum, f.SHA256) {
			return fmt.Errorf("rollback: %s failed SHA-256 verification (size %d/%d)", f.Name, size, f.Size)
		}
	}
	return nil
}

// Verify loads the manifest and checks every backed-up file
// against its recorded hash. This is the gate both the About
// page (button enabled only when it passes) and Restore use.
func Verify(installDir string) (Manifest, error) {
	m, ok, err := Load(installDir)
	if err != nil {
		return Manifest{}, err
	}
	if !ok {
		return Manifest{}, fmt.Errorf("rollback: no backup in %s", installDir)
	}
	if err := verifyDir(filepath.Join(installDir, DirName), m); err != nil {
		return Manifest{}, err
	}
	return m, nil
}

// Restore puts the backed-up trio back into installDir. The
// caller must guarantee MuBox.exe / MuBoxLauncher.exe from
// installDir are not running (the launcher helper waits for the
// app to exit and runs from a temp copy of itself).
//
// The backup itself is kept after a successful restore: the
// About page then shows backup version == current version and
// disables the button, and a later update overwrites the backup
// with the then-current version as usual.
func Restore(installDir string) (Manifest, error) {
	m, err := Verify(installDir)
	if err != nil {
		return Manifest{}, err
	}
	backupDir := filepath.Join(installDir, DirName)
	suffix, err := randSuffix()
	if err != nil {
		return Manifest{}, err
	}

	type placed struct {
		name    string
		oldPath string // "" when there was no file to keep
	}
	var done []placed
	undo := func() {
		// Best effort: put the pre-restore files back.
		for i := len(done) - 1; i >= 0; i-- {
			p := done[i]
			_ = os.Remove(filepath.Join(installDir, p.name))
			if p.oldPath != "" {
				_ = os.Rename(p.oldPath, filepath.Join(installDir, p.name))
			}
		}
	}

	// Files present in the backup: stage a verified copy beside
	// the target, move the current file aside, move the copy in.
	for _, f := range m.Files {
		tmp := filepath.Join(installDir, f.Name+".rollback-new-"+suffix)
		sum, size, err := copyAndHash(filepath.Join(backupDir, f.Name), tmp)
		if err != nil {
			undo()
			return Manifest{}, fmt.Errorf("rollback: stage %s: %w", f.Name, err)
		}
		if size != f.Size || !strings.EqualFold(sum, f.SHA256) {
			_ = os.Remove(tmp)
			undo()
			return Manifest{}, fmt.Errorf("rollback: staged %s failed SHA-256 verification", f.Name)
		}
		target := filepath.Join(installDir, f.Name)
		oldPath := ""
		if _, err := os.Stat(target); err == nil {
			oldPath = filepath.Join(installDir, f.Name+".rollback-old-"+suffix)
			if err := os.Rename(target, oldPath); err != nil {
				_ = os.Remove(tmp)
				undo()
				return Manifest{}, fmt.Errorf("rollback: move current %s aside: %w", f.Name, err)
			}
		}
		if err := os.Rename(tmp, target); err != nil {
			if oldPath != "" {
				_ = os.Rename(oldPath, target)
			}
			_ = os.Remove(tmp)
			undo()
			return Manifest{}, fmt.Errorf("rollback: install restored %s: %w", f.Name, err)
		}
		done = append(done, placed{name: f.Name, oldPath: oldPath})
	}
	// Files absent in the backed-up version: move the newer copy
	// aside (deleted only after the whole restore verifies).
	for _, name := range m.Absent {
		target := filepath.Join(installDir, name)
		if _, err := os.Stat(target); err != nil {
			continue
		}
		oldPath := filepath.Join(installDir, name+".rollback-old-"+suffix)
		if err := os.Rename(target, oldPath); err != nil {
			undo()
			return Manifest{}, fmt.Errorf("rollback: remove %s (absent in v%s): %w", name, m.Version, err)
		}
		done = append(done, placed{name: name, oldPath: oldPath})
	}
	// Final proof: installed files hash to the manifest values.
	if err := verifyDir(installDir, m); err != nil {
		undo()
		return Manifest{}, err
	}
	for _, p := range done {
		if p.oldPath != "" {
			_ = os.Remove(p.oldPath)
		}
	}
	return m, nil
}

// SortedFileNames is a small helper for logs/UI summaries.
func (m Manifest) SortedFileNames() []string {
	names := make([]string, 0, len(m.Files))
	for _, f := range m.Files {
		names = append(names, f.Name)
	}
	sort.Strings(names)
	return names
}
