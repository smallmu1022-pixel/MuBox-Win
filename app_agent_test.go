package main

import (
	"net"
	"testing"
)

// v1.0.4Beta1: the DNS-strategy evidence must not count MuBox's
// own TUN addresses (172.19.0.1 / fd00::1) or private ULA as a
// v6-capable network — that made HasIPv6 permanently true while
// connected and the mismatch card never fired (Liu 2026-12-25).
func TestIPFamilyEvidence(t *testing.T) {
	cases := []struct {
		iface string
		ip    string
		want4 bool
		want6 bool
	}{
		{"MuBox", "172.19.0.1", false, false},
		{"MuBox", "fd00::1", false, false},
		{"以太网", "fd00::1", false, false},      // ULA on physical NIC
		{"以太网", "fe80::1", false, false},      // link-local
		{"以太网", "192.168.1.20", true, false},  // private LAN v4 counts
		{"以太网", "172.19.0.1", false, false},   // TUN addr, renamed iface
		{"以太网", "240e:1234::1", false, true},  // global v6 counts
		{"WLAN", "2001:db8::1", false, false}, // documentation prefix
		{"以太网", "2001:0000:4136:e378:8000:63bf:3fff:fdd2", false, false}, // Teredo 2001:0000::/32
		{"以太网", "2002:c0a8:0114::1", false, false},                      // 6to4 2002::/16
		{"以太网", "2001:4860:4860::8888", false, true},                    // real global v6 still counts
		{"WLAN", "127.0.0.1", false, false},
		{"WLAN", "::1", false, false},
	}
	for _, c := range cases {
		got4, got6 := ipFamilyEvidence(c.iface, net.ParseIP(c.ip))
		if got4 != c.want4 || got6 != c.want6 {
			t.Errorf("ipFamilyEvidence(%q,%s)=(%v,%v) want (%v,%v)",
				c.iface, c.ip, got4, got6, c.want4, c.want6)
		}
	}
	if got4, got6 := ipFamilyEvidence("以太网", nil); got4 || got6 {
		t.Errorf("nil IP must count as neither, got (%v,%v)", got4, got6)
	}
}
