package settings

import "net"

// EffectiveDNSStrategy resolves "auto" at connect time.
// Auto is dual-stack with IPv4 first (prefer_ipv4): both A and
// AAAA are resolved and IPv6 is used when IPv4 is absent, but
// node-server domains are not steered onto IPv6 endpoints.
// The previous auto=prefer_ipv6 on any machine with a global
// IPv6 address sent airport front domains to IPv6 addresses
// that reset the connection (Liu log 2026-12-23: front TCP to
// [2406:...]:443 forcibly closed, chain probe failed, DNS via
// proxy dead) while the same nodes worked over IPv4. Manual
// strategies pass through unchanged.
func (s Settings) EffectiveDNSStrategy() string {
	if s.DNSStrategy != DNSStrategyAuto {
		return s.DNSStrategy
	}
	return StrategyForIPv6(HasGlobalIPv6())
}

func StrategyForIPv6(hasIPv6 bool) string {
	// hasIPv6 no longer flips auto to prefer_ipv6 (see above);
	// kept as a parameter so callers/tests stay explicit.
	_ = hasIPv6
	return DNSStrategyPreferIPv4
}

// HasGlobalIPv6 reports whether any up, non-loopback interface
// carries a global unicast IPv6 address. The MuBox TUN address
// (fd00::/126 ULA) is not global, so it never self-triggers.
func HasGlobalIPv6() bool {
	ifaces, err := net.Interfaces()
	if err != nil {
		return false
	}
	for _, ifc := range ifaces {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := ifc.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipnet, ok := a.(*net.IPNet)
			if ok && ipnet.IP.To4() == nil && ipnet.IP.IsGlobalUnicast() {
				return true
			}
		}
	}
	return false
}
