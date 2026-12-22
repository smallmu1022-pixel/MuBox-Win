//go:build !windows

package tray

import "errors"

// Run is unsupported off Windows.
func Run(cb Callbacks) error {
	return errors.New("托盘仅支持 Windows")
}
