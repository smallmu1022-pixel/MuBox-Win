package winreg

import (
	"fmt"
	"strings"
)

// IsOurProxyServer reports whether a WinINET ProxyServer registry
// value is the one MuBox itself writes for system-proxy takeover
// (127.0.0.1:<mixedPort>, optionally with a scheme or per-protocol
// prefixes). TUN/pure-proxy connects clear only our own leftover
// value: disconnect clears the system proxy only when the current
// takeover mode is still "system", so switching takeover to TUN
// while connected (or after a crash in system mode) left Edge
// pointing at the mixed inbound — webpages then bypassed TUN
// entirely or died with the old core, while system-proxy mode
// looked fine (Liu 2026-12-23). A proxy value some other app set
// is never touched.
func IsOurProxyServer(value string, port int) bool {
	v := strings.ToLower(strings.TrimSpace(value))
	if v == "" || port < 1 || port > 65535 {
		return false
	}
	// Per-protocol form: http=127.0.0.1:2080;https=127.0.0.1:2080
	for _, part := range strings.Split(v, ";") {
		p := strings.TrimSpace(part)
		if i := strings.LastIndex(p, "="); i >= 0 {
			p = strings.TrimSpace(p[i+1:])
		}
		p = strings.TrimPrefix(p, "http://")
		p = strings.TrimPrefix(p, "https://")
		p = strings.TrimPrefix(p, "socks5://")
		p = strings.TrimPrefix(p, "socks://")
		if p == fmt.Sprintf("127.0.0.1:%d", port) ||
			p == fmt.Sprintf("localhost:%d", port) {
			return true
		}
	}
	return false
}
