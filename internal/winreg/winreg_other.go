//go:build !windows

package winreg

func SetAutoStart(enabled bool, exePath string) error     { return nil }
func SetAutoStartTask(enabled bool, exePath string) error { return nil }
func SetSystemProxy(port int) error                       { return nil }
func ClearSystemProxy() error                             { return nil }
func AcquireSingleInstance() bool                         { return true }
