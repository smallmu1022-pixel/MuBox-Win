//go:build !windows

package ruleset

import "os"

// replaceFile atomically renames tmp over dest (POSIX rename
// replaces an existing destination).
func replaceFile(tmp, dest string) error {
	return os.Rename(tmp, dest)
}
