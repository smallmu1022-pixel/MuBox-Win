// Package lifecycle holds the window-close decision as pure logic
// so it can be regression-tested without Wails or a real window.
package lifecycle

// CloseAction is what clicking the window X (or Alt+F4) does.
type CloseAction int

const (
	// HideToTray keeps the process resident with the proxy up.
	HideToTray CloseAction = iota
	// Quit truly exits: core stops, TUN/system proxy restored,
	// the whole MuBox process group disappears.
	Quit
)

// DecideClose is the auto判定 for the close button (Liu
// 2026-12-23: 软件关闭，系统进程还在后台活跃）:
//
//   - Already quitting (tray 退出）: always Quit.
//   - 关闭窗口最小化到托盘 off: always Quit, even connected.
//   - Connected: HideToTray, so closing the window never drops
//     the proxy the user is actively using.
//   - Not connected: Quit. A disconnected MuBox has nothing to
//     keep resident for; hiding it only leaves the main process
//     plus six WebView2 processes sitting in Task Manager,
//     which reads as "closed but still running".
func DecideClose(closeToTray, connected, quitting bool) CloseAction {
	if quitting || !closeToTray || !connected {
		return Quit
	}
	return HideToTray
}
