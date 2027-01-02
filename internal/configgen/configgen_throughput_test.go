package configgen

import (
	"testing"

	"mubox-win/internal/node"
)

// Batch 3 TUN + throughput: only the new sing-tun stack (no
// "stack" field ever), strict_route opt-in (default off, the
// 2026-12-23 WFP breakage), real UDP NAT fields instead of the
// no-op endpoint_independent_nat, MTU bounds incl. auto-probed
// values, and HY2 congestion档位 filled only where the node
// left the field unset.

func tunInbound(t *testing.T, opts Options) map[string]any {
	t.Helper()
	opts.TUNEnabled = true
	raw, err := Generate(testNode(t), opts)
	if err != nil {
		t.Fatal(err)
	}
	inbounds := decode(t, raw)["inbounds"].([]any)
	tun, _ := inbounds[0].(map[string]any)
	if tun["type"] != "tun" {
		t.Fatalf("first inbound is not tun: %v", tun)
	}
	return tun
}

func TestTunNewStackOnlyAndDefaults(t *testing.T) {
	tun := tunInbound(t, Options{})
	if _, has := tun["stack"]; has {
		t.Fatalf("stack field must never be written: %v", tun)
	}
	if tun["strict_route"] != false {
		t.Fatalf("strict_route default must stay off: %v", tun)
	}
	if tun["mtu"] != float64(1400) || tun["udp_timeout"] != "300s" ||
		tun["udp_mapping"] != "endpoint_independent" ||
		tun["udp_filtering"] != "endpoint_independent" {
		t.Fatalf("default TUN fields wrong: %v", tun)
	}
	if _, has := tun["udp_nat_max"]; has {
		t.Fatalf("udp_nat_max must be omitted when auto: %v", tun)
	}
	if _, has := tun["endpoint_independent_nat"]; has {
		t.Fatalf("no-op endpoint_independent_nat must not be emitted: %v", tun)
	}
}

func TestTunStrictRouteAndUDPNATOptions(t *testing.T) {
	tun := tunInbound(t, Options{
		TunStrictRoute: true, TunUDPTimeoutSec: 60,
		TunUDPNATMax: 16384, TunUDPFiltering: "address_and_port_dependent",
	})
	if tun["strict_route"] != true || tun["udp_timeout"] != "60s" ||
		tun["udp_nat_max"] != float64(16384) ||
		tun["udp_filtering"] != "address_and_port_dependent" ||
		tun["udp_mapping"] != "endpoint_independent" {
		t.Fatalf("opt-in TUN fields must reach the config: %v", tun)
	}
	// Illegal values fall back to the previous behaviour.
	tun = tunInbound(t, Options{
		TunUDPTimeoutSec: 999, TunUDPNATMax: 12345, TunUDPFiltering: "bogus",
	})
	if tun["udp_timeout"] != "300s" || tun["udp_filtering"] != "endpoint_independent" {
		t.Fatalf("illegal UDP NAT values must fall back: %v", tun)
	}
	if _, has := tun["udp_nat_max"]; has {
		t.Fatalf("illegal udp_nat_max must be omitted: %v", tun)
	}
	for _, sec := range []int{180, 300, 600} {
		want := map[int]string{180: "180s", 300: "300s", 600: "600s"}[sec]
		if got := tunInbound(t, Options{TunUDPTimeoutSec: sec})["udp_timeout"]; got != want {
			t.Fatalf("udp_timeout %d: got %v want %s", sec, got, want)
		}
	}
}

func TestTunMTUBounds(t *testing.T) {
	for _, mtu := range []int{1280, 1392, 1400, 1500} {
		if got := tunInbound(t, Options{TunMTU: mtu})["mtu"]; got != float64(mtu) {
			t.Fatalf("mtu %d: got %v", mtu, got)
		}
	}
	for _, mtu := range []int{0, 1279, 1501, 9000, -1} {
		if got := tunInbound(t, Options{TunMTU: mtu})["mtu"]; got != float64(1400) {
			t.Fatalf("illegal mtu %d must fall back 1400, got %v", mtu, got)
		}
	}
}

func hy2Node(t *testing.T) *node.Node {
	t.Helper()
	n, err := node.ParseLink("hysteria2://pass@example.com:443?sni=example.com#HY2")
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func proxyOutbound(t *testing.T, exit *node.Node, opts Options) map[string]any {
	t.Helper()
	raw, err := Generate(exit, opts)
	if err != nil {
		t.Fatal(err)
	}
	for _, o := range decode(t, raw)["outbounds"].([]any) {
		if m, _ := o.(map[string]any); m["tag"] == "proxy" {
			return m
		}
	}
	t.Fatal("proxy outbound missing")
	return nil
}

func TestHy2TuningFillsOnlyUnsetFields(t *testing.T) {
	opts := Options{Hy2BBRProfile: "aggressive", Hy2UpMbps: 100, Hy2DownMbps: 200}
	out := proxyOutbound(t, hy2Node(t), opts)
	if out["up_mbps"] != float64(100) || out["down_mbps"] != float64(200) {
		t.Fatalf("HY2 Brutal档位 must reach the config: %v", out)
	}
	if _, has := out["bbr_profile"]; has {
		t.Fatalf("bbr_profile is inert under Brutal and must not be filled: %v", out)
	}
	// BBR档位 alone (no bandwidth anywhere) reaches the config.
	out = proxyOutbound(t, hy2Node(t), Options{Hy2BBRProfile: "aggressive"})
	if out["bbr_profile"] != "aggressive" {
		t.Fatalf("HY2 BBR档位 must reach the config: %v", out)
	}
	// Node-specified values win over the global档位.
	n := hy2Node(t)
	n.BBRProfile, n.UpMbps, n.DownMbps = "conservative", 50, 60
	out = proxyOutbound(t, n, opts)
	if out["bbr_profile"] != "conservative" || out["up_mbps"] != float64(50) ||
		out["down_mbps"] != float64(60) {
		t.Fatalf("node HY2 values must win: %v", out)
	}
	// Defaults emit nothing extra (BBR, kernel standard).
	out = proxyOutbound(t, hy2Node(t), Options{})
	for _, k := range []string{"bbr_profile", "up_mbps", "down_mbps"} {
		if _, has := out[k]; has {
			t.Fatalf("default HY2 must not emit %s: %v", k, out)
		}
	}
	// Illegal档位 are dropped, never emitted for the kernel to reject.
	out = proxyOutbound(t, hy2Node(t), Options{Hy2BBRProfile: "turbo", Hy2UpMbps: -5})
	if _, has := out["bbr_profile"]; has {
		t.Fatalf("illegal bbr_profile emitted: %v", out)
	}
	if _, has := out["up_mbps"]; has {
		t.Fatalf("negative up_mbps emitted: %v", out)
	}
	// Non-HY2 outbounds are untouched.
	out = proxyOutbound(t, testNode(t), opts)
	for _, k := range []string{"bbr_profile", "up_mbps", "down_mbps"} {
		if _, has := out[k]; has {
			t.Fatalf("non-HY2 outbound must not gain %s: %v", k, out)
		}
	}
}

func TestChainFrontNodeOwnMultiplexPreserved(t *testing.T) {
	// No injection switch anymore: a plain VLESS front gets no
	// multiplex block, and a node-supplied block is kept as-is.
	plain := chainNode(t, "vless", "front-plain")
	raw, err := Generate(testNode(t), Options{TUNEnabled: true, Fronts: []*node.Node{plain}})
	if err != nil {
		t.Fatal(err)
	}
	outs := decode(t, raw)["outbounds"].([]any)
	if _, has := outs[0].(map[string]any)["multiplex"]; has {
		t.Fatalf("plain front must not be injected: %v", outs[0])
	}
	own := chainNode(t, "vless", "front-own")
	own.Multiplex = &node.Multiplex{Enabled: true, Protocol: "yamux", MaxConnections: 8}
	raw, err = Generate(testNode(t), Options{TUNEnabled: true, Fronts: []*node.Node{own}})
	if err != nil {
		t.Fatal(err)
	}
	outs = decode(t, raw)["outbounds"].([]any)
	mux, ok := outs[0].(map[string]any)["multiplex"].(map[string]any)
	if !ok || mux["protocol"] != "yamux" || mux["max_connections"] != float64(8) {
		t.Fatalf("node own multiplex must be preserved: %v", outs[0])
	}
}
