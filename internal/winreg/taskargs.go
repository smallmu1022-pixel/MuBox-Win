package winreg

// AutoStartArg marks a scheduled-task logon launch: the app stays
// resident in the tray and must not auto-connect (开机自启不连接).
const AutoStartArg = "--autostart"

// AutoStartTaskName is the Task Scheduler entry created for
// 开机自启不连接. Highest run level is what removes the UAC prompt
// at logon: the task is created while MuBox already runs elevated
// (TUN manifest), and Task Scheduler then starts it elevated
// without asking again. A plain HKCU Run entry cannot do that.
const AutoStartTaskName = "MuBox"

// CreateAutoStartTaskArgs builds the schtasks /Create arguments:
// logon trigger, highest privileges, 5s delay so the shell tray
// exists before the tray icon is created.
func CreateAutoStartTaskArgs(exePath string) []string {
	return []string{
		"/Create",
		"/TN", AutoStartTaskName,
		"/TR", `"` + exePath + `" ` + AutoStartArg,
		"/SC", "ONLOGON",
		"/RL", "HIGHEST",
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
