package settings

import "net"

// EffectiveDNSStrategy resolves "auto" at connect time.
// Auto is dual-stack (Liu 2026-12-23: 自动包含 IPv6 和 IPv4):
// it resolves to prefer_ipv4 — A and AAAA both queried, IPv4
// answer preferred, IPv6 used when no IPv4 exists. prefer_ipv4
// is internal-only now (the 优先 IPv4/IPv6 options were deleted
// from the UI; default strategy is ipv4_only). Auto must not be
// prefer_ipv6: that sent airport front domains to IPv6
// addresses that reset the connection (Liu log 2026-12-23)
// while the same nodes worked over IPv4. Manual strategies
// (ipv4_only/ipv6_only) pass through unchanged. Note dual-stack
// auto lets AAAA answers reach Windows again; if an exit has no
// IPv6 egress Edge may retry IPv6 destinations — that is the
// explicit trade-off of choosing 自动 over the 仅 IPv4 default.
func (s Settings) EffectiveDNSStrategy() string {
	if s.DNSStrategy != DNSStrategyAuto {
		return s.DNSStrategy
	}
	return StrategyForIPv6(HasGlobalIPv6())
}

func StrategyForIPv6(hasIPv6 bool) string {
	// Dual-stack either way; hasIPv6 never flips auto to
	// prefer_ipv6 (see above). Kept as a parameter so
	// callers/tests stay explicit.
	_ = hasIPv6
	return "prefer_ipv4"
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

// GlobalIPv6Addresses lists the global unicast IPv6 addresses on
// up, non-loopback interfaces (the MuBox TUN fd00::/126 ULA never
// qualifies). Empty means this machine has no native IPv6 surface
// to leak through. Order follows interface enumeration; duplicates
// are removed.
func GlobalIPv6Addresses() []string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var out []string
	seen := map[string]bool{}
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
				s := ipnet.IP.String()
				if !seen[s] {
					seen[s] = true
					out = append(out, s)
				}
			}
		}
	}
	return out
}
