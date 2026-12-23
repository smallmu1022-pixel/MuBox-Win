package winreg

import "errors"

// ElevatedConnectArg marks a relaunch that exists only to connect
// with administrator rights: the unelevated instance the user
// clicked Connect in hands over to an elevated copy of itself
// (ShellExecute "runas") and quits. The elevated copy must
// auto-connect on startup even when 自动连接 is off, and must
// wait for the single-instance mutex the old instance still
// holds while it exits.
const ElevatedConnectArg = "--elevated-connect"

// ErrElevationCancelled is returned when the user declines the
// UAC prompt (ERROR_CANCELLED). The connect must then report
// plainly and stay disconnected, never fake a connection.
var ErrElevationCancelled = errors.New("用户取消了管理员权限确认")

// NeedsElevation reports whether connecting in this takeover
// mode requires administrator rights the process does not have.
// Only TUN creates a virtual adapter; pure-proxy and
// system-proxy connects never prompt (Liu 2026-12-23: 去掉盾牌,
// 打开不弹框, 点连接建 TUN 时才提权).
func NeedsElevation(takeoverMode string, isAdmin bool) bool {
	return takeoverMode == "tun" && !isAdmin
}

// IsElevatedConnectLaunch reports an --elevated-connect relaunch.
func IsElevatedConnectLaunch(args []string) bool {
	for _, arg := range args {
		if arg == ElevatedConnectArg {
			return true
		}
	}
	return false
}
