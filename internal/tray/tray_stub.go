//go:build !windows

package tray

import "errors"

// Run is unsupported off Windows.
func Run(cb Callbacks) error {
	return errors.New("托盘仅支持 Windows")
}

// notifyConnected is a no-op off Windows; SetConnected still records
// the state so Connected() stays truthful.
func notifyConnected() {}

// RemoveIcon is a no-op off Windows.
func RemoveIcon() {}

// notifyBalloon is a no-op off Windows.
func notifyBalloon(title, body string) {}
