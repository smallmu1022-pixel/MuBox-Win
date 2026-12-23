package settings

import "net"

// EffectiveDNSStrategy resolves "auto" at connect time: a machine
// with a global IPv6 address prefers IPv6, otherwise IPv4
// (Android AUTO caliber). Manual strategies pass through.
func (s Settings) EffectiveDNSStrategy() string {
	if s.DNSStrategy != DNSStrategyAuto {
		return s.DNSStrategy
	}
	return StrategyForIPv6(HasGlobalIPv6())
}

func StrategyForIPv6(hasIPv6 bool) string {
	if hasIPv6 {
		return DNSStrategyPreferIPv6
	}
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
