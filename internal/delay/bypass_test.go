package delay

import (
	"net"
	"testing"
)

// Connected-state fixture: MuBox TUN up (172.19.0.1/30) plus a
// physical LAN NIC. The ping must bind the NIC, never the TUN —
// dialing unbound lets the TUN stack answer locally and every
// node shows a fake 1ms (Liu 2026-12-23).
func connectedIfaces() []ifaceInfo {
	return []ifaceInfo{
		{Name: "Loopback Pseudo-Interface 1", Index: 1, Up: true, Loop: true,
			Addrs: []net.IP{net.ParseIP("127.0.0.1")}},
		{Name: "MuBox", Index: 12, Up: true,
			Addrs: []net.IP{net.ParseIP("172.19.0.1"), net.ParseIP("fd00::1")}},
		{Name: "以太网", Index: 7, Up: true,
			Addrs: []net.IP{net.ParseIP("192.168.31.39")}},
	}
}

func TestPickBindSkipsTunWhileConnected(t *testing.T) {
	ip, idx := pickBind(connectedIfaces(), net.ParseIP("13.212.159.241"))
	if ip == nil || ip.String() != "192.168.31.39" || idx != 7 {
		t.Fatalf("bind = %v idx %d, want 192.168.31.39 idx 7", ip, idx)
	}
	if !tunPresent(connectedIfaces()) {
		t.Fatal("tunPresent = false with MuBox TUN up")
	}
}

func TestPickBindTunOnlyReturnsNil(t *testing.T) {
	ifaces := connectedIfaces()[:2] // loopback + TUN only
	if ip, _ := pickBind(ifaces, net.ParseIP("8.8.8.8")); ip != nil {
		t.Fatalf("bind = %v, want nil (no physical NIC)", ip)
	}
}

func TestNeedsBindOnlyPublicWhileTunUp(t *testing.T) {
	pub := net.ParseIP("13.212.159.241")
	if !needsBind(true, pub) {
		t.Fatal("public target with TUN up must bind physical NIC")
	}
	if needsBind(false, pub) {
		t.Fatal("no TUN up: nothing to bypass, must not bind")
	}
	// CI #119 regression: binding a physical NIC for a loopback
	// target made TcpPing to a local listener time out.
	if needsBind(true, net.ParseIP("127.0.0.1")) {
		t.Fatal("loopback target must not bind physical NIC")
	}
	if needsBind(true, net.ParseIP("192.168.31.1")) {
		t.Fatal("LAN target must not bind physical NIC")
	}
}

func TestFakeLocalAnswerGuard(t *testing.T) {
	pub := net.ParseIP("13.212.159.241")
	if !fakeLocalAnswer(0, false, true, pub) {
		t.Fatal("0ms unbound with TUN up must be judged fake")
	}
	if !fakeLocalAnswer(1, false, true, pub) {
		t.Fatal("1ms unbound with TUN up must be judged fake")
	}
	if fakeLocalAnswer(1, true, true, pub) {
		t.Fatal("bound ping is a real measurement even at 1ms")
	}
	if fakeLocalAnswer(1, false, false, pub) {
		t.Fatal("no TUN up: 1ms is not the TUN answering")
	}
	if fakeLocalAnswer(66, false, true, pub) {
		t.Fatal("66ms is a real handshake, not local answer")
	}
	if fakeLocalAnswer(0, false, true, net.ParseIP("192.168.31.1")) {
		t.Fatal("LAN target can genuinely answer in <2ms")
	}
}
