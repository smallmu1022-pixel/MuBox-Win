// Package tray provides the Windows system-tray icon with node/mode
// switching. The real implementation is Windows-only (Win32
// Shell_NotifyIcon via syscall, no extra dependency); other platforms
// get an explicit unsupported stub. The icon is the MuBox cat
// (internal/caticon): green ring connected, grey ring disconnected.
package tray

import "sync/atomic"

// MenuItem is one tray menu entry. ID is reported back on click.
type MenuItem struct {
	ID      int
	Label   string
	Checked bool
	Sub     []MenuItem
}

// Callbacks are invoked from the tray message loop goroutine.
type Callbacks struct {
	// Menu builds the current menu each time it is opened, so node and
	// mode state are never stale.
	Menu func() []MenuItem
	// OnSelect handles a clicked item ID.
	OnSelect func(id int)
	// OnDoubleClick shows the main window.
	OnDoubleClick func()
	// OnBalloonClick fires when the patrol balloon is clicked;
	// falls back to OnDoubleClick when nil.
	OnBalloonClick func()
}

var connectedState atomic.Bool

// SetConnected switches the tray cat between its connected (green
// ring) and disconnected (grey ring) forms. It is safe to call from
// any goroutine and before Run starts: the state is remembered and
// applied when the icon is created, and later calls are marshalled
// onto the tray window's message loop.
func SetConnected(connected bool) {
	connectedState.Store(connected)
	notifyConnected()
}

// Connected reports the last state passed to SetConnected.
func Connected() bool {
	return connectedState.Load()
}

// Notify shows a tray balloon notification (advisor patrol).
// Clicking the balloon or double-clicking the icon shows the
// main window via OnDoubleClick. Safe from any goroutine;
// no-op before Run / off Windows.
func Notify(title, body string) { notifyBalloon(title, body) }
