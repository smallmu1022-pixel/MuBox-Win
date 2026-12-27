package main

import (
	"net"
	"testing"

	"mubox-win/internal/traffic"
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

// v1.0.5Beta1: advisor results must never carry a zero Status.
// Rejection / goto / test / undo-failure paths returned no Status,
// kernelBuiltIn serialized false, and the UI warned "no sing-box
// core" on the healthy formal build while connected (Liu
// 2026-12-27). withAgentStatus is the single exit filler.
type fakeEngine struct{ running, builtIn bool }

func (f *fakeEngine) Start([]byte) error { return nil }
func (f *fakeEngine) Stop() error        { return nil }
func (f *fakeEngine) Running() bool      { return f.running }
func (f *fakeEngine) BuiltIn() bool      { return f.builtIn }

func TestAgentResultStatusNeverZero(t *testing.T) {
	a := &App{
		engine:   &fakeEngine{running: true, builtIn: true},
		traffic:  traffic.New(),
		selected: -1,
	}
	// Zero-Status result (the old rejection/goto/test shape) is
	// refilled from the real engine state.
	res := a.withAgentStatus(AgentActionResult{OK: false, Message: "已拒绝"})
	if !res.Status.KernelBuiltIn || !res.Status.Connected {
		t.Errorf("zero status not refilled: %+v", res.Status)
	}
	if res.OK || res.Message != "已拒绝" {
		t.Errorf("outcome fields must survive refill: %+v", res)
	}
	// A status message from the action is preserved.
	res = a.withAgentStatus(AgentActionResult{
		OK: true, Message: "ok", Status: Status{Message: "已采纳"},
	})
	if res.Status.Message != "已采纳" || !res.Status.KernelBuiltIn {
		t.Errorf("status message lost on refill: %+v", res.Status)
	}
	// Undo with nothing to undo: failure path also exits filled.
	res = a.UndoAdvisorAdoption()
	if res.OK {
		t.Errorf("undo without adoption must fail")
	}
	if !res.Status.KernelBuiltIn || !res.Status.Connected {
		t.Errorf("undo failure status not refilled: %+v", res.Status)
	}
	// Stub engine honesty is kept: builtIn=false stays false.
	a.engine = &fakeEngine{running: false, builtIn: false}
	res = a.withAgentStatus(AgentActionResult{OK: true, Message: "已打开对应页面"})
	if res.Status.KernelBuiltIn || res.Status.Connected {
		t.Errorf("stub engine must not claim kernel/connection: %+v", res.Status)
	}
}
