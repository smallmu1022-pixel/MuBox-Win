package delay

// Connected delay tests must not dial through the app's own TUN.
//
// While connected, auto_route captures the app process's TCP
// connects into the TUN inbound. The TUN user-space stack
// completes the handshake locally (SYN-ACK from the stack, then
// the core dials the real server under the MuBox.exe direct
// rule), so connect() returns in <1ms no matter how far the
// node server is — every other subscription group measured
// while connected showed a fake "1 ms" (Liu, 2026-12-23).
//
// Fix: bind the ping socket to a physical (non-TUN) interface
// address, and on Windows also pin the egress interface with
// IP_UNICAST_IF, so the SYN leaves the real NIC and the
// measured handshake is the real one. When no physical
// interface can be bound while the MuBox TUN is up, a sub-2ms
// result to a public target is the TUN answering locally, not
// a measurement: report it as an error instead of a fake 1ms.

import (
	"net"
	"strings"
	"sync"
	"time"
)

// tunIPv4Net / tunIPv6Net are the MuBox TUN addresses
// (configgen: 172.19.0.1/30, fd00::1/126).
var (
	tunIPv4Net = &net.IPNet{IP: net.ParseIP("172.19.0.0"), Mask: net.CIDRMask(30, 32)}
	tunIPv6Net = &net.IPNet{IP: net.ParseIP("fd00::"), Mask: net.CIDRMask(126, 128)}
)

// ifaceInfo is the testable slice of net.Interface.
type ifaceInfo struct {
	Name  string
	Index int
	Up    bool
	Loop  bool
	Addrs []net.IP
}

func isTunIface(ifc ifaceInfo) bool {
	name := strings.ToLower(ifc.Name)
	if name == "mubox" || strings.HasPrefix(name, "tun") ||
		strings.Contains(name, "wintun") {
		return true
	}
	for _, ip := range ifc.Addrs {
		if tunIPv4Net.Contains(ip) || tunIPv6Net.Contains(ip) {
			return true
		}
	}
	return false
}

// pickBind selects a physical interface address to bind a ping
// to target from. It returns the bind IP and interface index,
// or nil when no suitable physical interface exists (e.g. only
// the TUN and loopback are up).
func pickBind(ifaces []ifaceInfo, target net.IP) (net.IP, int) {
	targetV4 := target.To4() != nil
	var fallback net.IP
	fallbackIdx := 0
	for _, ifc := range ifaces {
		if !ifc.Up || ifc.Loop || isTunIface(ifc) {
			continue
		}
		for _, ip := range ifc.Addrs {
			if targetV4 {
				ip4 := ip.To4()
				if ip4 == nil || ip4.IsLoopback() ||
					ip4.IsLinkLocalUnicast() {
					continue
				}
				// Prefer a LAN address (the physical NIC);
				// keep any other IPv4 as fallback.
				if ip4.IsPrivate() {
					return ip4, ifc.Index
				}
				if fallback == nil {
					fallback, fallbackIdx = ip4, ifc.Index
				}
			} else {
				if ip.To4() != nil || !ip.IsGlobalUnicast() {
					continue
				}
				return ip, ifc.Index
			}
		}
	}
	return fallback, fallbackIdx
}

// tunPresent reports whether the MuBox TUN interface is up,
// i.e. the app is connected and unbound dials get captured.
func tunPresent(ifaces []ifaceInfo) bool {
	for _, ifc := range ifaces {
		if ifc.Up && isTunIface(ifc) {
			return true
		}
	}
	return false
}

// fakeLocalAnswer judges a finished connect: with the TUN up
// and no physical bind, a sub-2ms handshake to a public target
// was answered by the TUN stack locally. LAN/loopback targets
// can genuinely answer that fast and stay valid.
func fakeLocalAnswer(elapsedMs int64, bound, tunUp bool, target net.IP) bool {
	if bound || !tunUp || elapsedMs >= 2 {
		return false
	}
	return !target.IsLoopback() && !target.IsPrivate() &&
		!target.IsLinkLocalUnicast()
}

var (
	ifaceCacheMu sync.Mutex
	ifaceCache   []ifaceInfo
	ifaceCacheAt time.Time
)

// currentIfaces enumerates interfaces, cached briefly so a
// 50-concurrency group test does not enumerate per node.
func currentIfaces() []ifaceInfo {
	ifaceCacheMu.Lock()
	defer ifaceCacheMu.Unlock()
	if ifaceCache != nil && time.Since(ifaceCacheAt) < 5*time.Second {
		return ifaceCache
	}
	raw, err := net.Interfaces()
	if err != nil {
		return ifaceCache
	}
	out := make([]ifaceInfo, 0, len(raw))
	for _, ifc := range raw {
		info := ifaceInfo{
			Name:  ifc.Name,
			Index: ifc.Index,
			Up:    ifc.Flags&net.FlagUp != 0,
			Loop:  ifc.Flags&net.FlagLoopback != 0,
		}
		addrs, _ := ifc.Addrs()
		for _, a := range addrs {
			if ipnet, ok := a.(*net.IPNet); ok {
				info.Addrs = append(info.Addrs, ipnet.IP)
			}
		}
		out = append(out, info)
	}
	ifaceCache, ifaceCacheAt = out, time.Now()
	return out
}

// needsBind reports whether a ping to target must bind a
// physical interface: only while the TUN is up (unbound dials
// get captured and answered locally) and only for public
// targets. Loopback/LAN targets are never answered by the TUN
// stack, and binding a physical NIC for them breaks the dial
// (CI #119: TcpPing to a local listener timed out). With no
// TUN up there is nothing to bypass either.
func needsBind(tunUp bool, target net.IP) bool {
	if !tunUp {
		return false
	}
	return !target.IsLoopback() && !target.IsPrivate() &&
		!target.IsLinkLocalUnicast()
}

// bindDialer builds the ping dialer for one target IP: bound
// to a physical interface when one exists so a running TUN
// cannot answer the handshake locally.
func bindDialer(target net.IP, timeout time.Duration) (dialer net.Dialer, bound, tunUp bool) {
	dialer = net.Dialer{Timeout: timeout}
	ifaces := currentIfaces()
	tunUp = tunPresent(ifaces)
	if !needsBind(tunUp, target) {
		return dialer, false, tunUp
	}
	bindIP, ifIndex := pickBind(ifaces, target)
	if bindIP == nil {
		return dialer, false, tunUp
	}
	dialer.LocalAddr = &net.TCPAddr{IP: bindIP}
	dialer.Control = egressControl(ifIndex, target.To4() != nil)
	return dialer, true, tunUp
}
