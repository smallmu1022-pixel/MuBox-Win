// Package tray provides the Windows system-tray icon with node/mode
// switching. The real implementation is Windows-only (Win32
// Shell_NotifyIcon via syscall, no extra dependency); other platforms
// get an explicit unsupported stub.
package tray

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
}
