package winreg

import "strings"

// ProxyState is one snapshot of the WinINET system-proxy values
// (ProxyEnable / ProxyServer / ProxyOverride) including which
// values were present at all, so restoring can reproduce the
// exact prior state — including "value absent" — instead of
// merely disabling the proxy and losing the user's own server
// and bypass list.
type ProxyState struct {
	EnablePresent   bool
	Enable          uint32
	ServerPresent   bool
	Server          string
	OverridePresent bool
	Override        string
}

// MergeProxyOverride returns the ProxyOverride bypass list to
// write while MuBox owns the system proxy: the user's original
// entries preserved verbatim and in order, with <local> ensured
// present (appended only when missing). The old code overwrote
// the list with bare "<local>", destroying user bypass entries
// on every system-proxy connect.
func MergeProxyOverride(original string) string {
	var parts []string
	seen := map[string]bool{}
	for _, part := range strings.Split(original, ";") {
		part = strings.TrimSpace(part)
		if part == "" || seen[strings.ToLower(part)] {
			continue
		}
		seen[strings.ToLower(part)] = true
		parts = append(parts, part)
	}
	if !seen["<local>"] {
		parts = append(parts, "<local>")
	}
	return strings.Join(parts, ";")
}

// ShouldSnapshotOriginal reports whether SetSystemProxy must
// record the current values as the user's originals before
// overwriting them: only when the current ProxyServer is not
// already MuBox's own. When it is ours (reconnect, or a crash
// left it behind), the earlier snapshot — if any — is the real
// original and must not be replaced by our own values.
func ShouldSnapshotOriginal(current ProxyState, port int) bool {
	return !IsOurProxyServer(current.Server, port)
}

// LegacyOursSnapshot is the restore target when the current
// proxy is MuBox's own but no snapshot was ever recorded (set
// by an older build): proxy disabled, nothing else touched.
func LegacyOursSnapshot() ProxyState {
	return ProxyState{EnablePresent: true, Enable: 0}
}
