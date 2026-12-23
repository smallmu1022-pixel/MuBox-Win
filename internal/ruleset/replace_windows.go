//go:build windows

package ruleset

import (
	"fmt"
	"syscall"
	"unsafe"
)

var (
	kernel32       = syscall.NewLazyDLL("kernel32.dll")
	procMoveFileEx = kernel32.NewProc("MoveFileExW")
)

const (
	moveFileReplaceExisting = 0x00000001
	moveFileWriteThrough    = 0x00000008
)

// replaceFile moves tmp over dest with MOVEFILE_REPLACE_EXISTING:
// os.Rename on Windows cannot replace an existing file, which would
// break every rule-set update after the first.
func replaceFile(tmp, dest string) error {
	tmpPtr, err := syscall.UTF16PtrFromString(tmp)
	if err != nil {
		return err
	}
	destPtr, err := syscall.UTF16PtrFromString(dest)
	if err != nil {
		return err
	}
	r, _, callErr := procMoveFileEx.Call(
		uintptr(unsafe.Pointer(tmpPtr)),
		uintptr(unsafe.Pointer(destPtr)),
		moveFileReplaceExisting|moveFileWriteThrough,
	)
	if r == 0 {
		return fmt.Errorf("MoveFileEx 失败: %v", callErr)
	}
	return nil
}
