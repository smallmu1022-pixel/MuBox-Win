package main

import "testing"

// The exit watchdog slot is claimed exactly once; a second quit
// request must not spawn a second watchdog, and the first claim
// must never be silently consumed without arming (the sync.Once
// failure mode behind "tray quit does not kill background
// processes", Liu 2026-12-23).
func TestTryArmExitWatchdogOnce(t *testing.T) {
	a := &App{}
	if !a.tryArmExitWatchdog() {
		t.Fatal("first claim must arm the watchdog")
	}
	if a.tryArmExitWatchdog() {
		t.Fatal("second claim must not re-arm")
	}
	if !a.exitArmed.Load() {
		t.Fatal("armed flag must stay set")
	}
}
