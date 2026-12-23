//go:build !windows

package winreg

import "os"

func SetAutoStart(enabled bool, exePath string) error     { return nil }
func SetAutoStartTask(enabled bool, exePath string) error { return nil }
func SetSystemProxy(port int) error                       { return nil }
func ClearSystemProxy() error                             { return nil }
func ClearSystemProxyIfOurs(port int) error               { return nil }
func FlushDNSCache()                                      {}
func AcquireSingleInstance() bool                         { return true }
func BringExistingToFront()                               {}
func ShowErrorBox(text string)                            {}
func KillWebViewChildren() int                            { return 0 }
func KillOrphanedWebView() int                            { return 0 }
func BindKillOnCloseJob() bool                            { return false }
func JobBound() bool                                      { return false }
func TerminateSelf()                                      { os.Exit(0) }
func IsAdmin() bool                                       { return true }
func RelaunchElevated(args ...string) error               { return ErrElevationCancelled }
