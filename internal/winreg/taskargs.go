package winreg

// AutoStartArg marks a scheduled-task logon launch: the app stays
// resident in the tray and must not auto-connect (开机自启不连接).
const AutoStartArg = "--autostart"

// AutoStartTaskName is the Task Scheduler entry created for
// 开机自启不连接. Limited run level: with the asInvoker manifest
// the logon launch needs no elevation and shows no UAC prompt;
// it stays tray-resident and never auto-connects, and a later
// TUN connect click elevates then. Limited also lets the
// unelevated app create the task itself.
const AutoStartTaskName = "MuBox"

// CreateAutoStartTaskArgs builds the schtasks /Create arguments:
// logon trigger, limited privileges, 5s delay so the shell tray
// exists before the tray icon is created.
func CreateAutoStartTaskArgs(exePath string) []string {
	return []string{
		"/Create",
		"/TN", AutoStartTaskName,
		"/TR", `"` + exePath + `" ` + AutoStartArg,
		"/SC", "ONLOGON",
		"/RL", "LIMITED",
		"/DELAY", "0000:05",
		"/F",
	}
}

// DeleteAutoStartTaskArgs builds the schtasks /Delete arguments.
func DeleteAutoStartTaskArgs() []string {
	return []string{"/Delete", "/TN", AutoStartTaskName, "/F"}
}

// QueryAutoStartTaskArgs builds the schtasks /Query arguments used
// to tell "task absent" (fine) from a real delete failure.
func QueryAutoStartTaskArgs() []string {
	return []string{"/Query", "/TN", AutoStartTaskName}
}
