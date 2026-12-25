package configgen

import (
	"testing"

	"mubox-win/internal/node"
)

// Beta5 throughput A/B knobs: TUN stack/MTU档位 and front multiplex
// injection. Defaults must equal the previous hard-coded behaviour
// (no stack field = new sing-tun stack, MTU 1400, no multiplex).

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

func TestTunStackAndMTUMatrix(t *testing.T) {
	// system档位 writes stack:"system" (old system stack).
	if got := tunInbound(t, Options{TunStack: "system"})["stack"]; got != "system" {
		t.Fatalf("system档位 must write stack=system, got %v", got)
	}
	// default / empty / illegal / stale gvisor+mixed write NO
	// stack field: sing-tun new stack, identical to pre-Beta5.
	// (gvisor/mixed without with_gvisor would only warn + fall
	// back in the kernel — never emit them.)
	for _, stack := range []string{"default", "", "bogus", "gvisor", "mixed"} {
		if got, has := tunInbound(t, Options{TunStack: stack})["stack"]; has {
			t.Fatalf("stack %q must omit the field, got %v", stack, got)
		}
	}
	for _, mtu := range []int{1280, 1400, 1500} {
		if got := tunInbound(t, Options{TunMTU: mtu})["mtu"]; got != float64(mtu) {
			t.Fatalf("mtu %d: got %v", mtu, got)
		}
	}
	// Illegal MTU falls back to 1400.
	if tun := tunInbound(t, Options{TunMTU: 9000}); tun["mtu"] != float64(1400) {
		t.Fatalf("illegal MTU must fall back 1400: %v", tun)
	}
	if tun := tunInbound(t, Options{}); tun["mtu"] != float64(1400) {
		t.Fatalf("zero options must be MTU 1400: %v", tun)
	}
}

func frontOutbound(t *testing.T, front *node.Node, mux bool) (frontOut, proxyOut map[string]any) {
	t.Helper()
	raw, err := Generate(testNode(t), Options{
		TUNEnabled: true, FrontMultiplex: mux,
		Fronts: []*node.Node{front},
	})
	if err != nil {
		t.Fatal(err)
	}
	outs := decode(t, raw)["outbounds"].([]any)
	frontOut, _ = outs[0].(map[string]any)
	proxyOut, _ = outs[1].(map[string]any)
	if frontOut["tag"] != "front-0" || proxyOut["tag"] != "proxy" {
		t.Fatalf("unexpected outbound order: %v / %v", frontOut, proxyOut)
	}
	return frontOut, proxyOut
}

func TestFrontMultiplexInjectionMatrix(t *testing.T) {
	// VLESS/Trojan fronts get the smux block when the switch is on.
	for _, proto := range []string{"vless", "trojan"} {
		frontOut, proxyOut := frontOutbound(t, chainNode(t, proto, "front-"+proto), true)
		mux, ok := frontOut["multiplex"].(map[string]any)
		if !ok || mux["enabled"] != true || mux["protocol"] != "smux" || mux["max_connections"] != float64(4) {
			t.Fatalf("%s front must get smux max_connections=4: %v", proto, frontOut)
		}
		// The exit itself is never injected.
		if _, has := proxyOut["multiplex"]; has {
			t.Fatalf("exit outbound must not be injected: %v", proxyOut)
		}
	}
	// AnyTLS/HY2/SOCKS/HTTP fronts have no sing-mux field: no injection.
	for _, proto := range []string{"anytls", "hysteria2", "socks", "http"} {
		frontOut, _ := frontOutbound(t, chainNode(t, proto, "front-"+proto), true)
		if _, has := frontOut["multiplex"]; has {
			t.Fatalf("%s front must not get multiplex: %v", proto, frontOut)
		}
	}
	// Switch off: nothing injected (previous behaviour).
	frontOut, _ := frontOutbound(t, chainNode(t, "vless", "front-off"), false)
	if _, has := frontOut["multiplex"]; has {
		t.Fatalf("switch off must not inject: %v", frontOut)
	}
}

func TestFrontMultiplexNodeConfigWins(t *testing.T) {
	// Node-supplied multiplex (yamux, max_connections 8) is kept.
	front := chainNode(t, "vless", "front-own")
	front.Multiplex = &node.Multiplex{Enabled: true, Protocol: "yamux", MaxConnections: 8}
	frontOut, _ := frontOutbound(t, front, true)
	mux, ok := frontOut["multiplex"].(map[string]any)
	if !ok || mux["protocol"] != "yamux" || mux["max_connections"] != float64(8) {
		t.Fatalf("node multiplex must win over injection: %v", frontOut)
	}
	// Node-supplied disabled multiplex is also respected: the A/B
	// switch must not silently re-enable it.
	front.Multiplex = &node.Multiplex{Enabled: false, Protocol: "smux"}
	frontOut, _ = frontOutbound(t, front, true)
	if _, has := frontOut["multiplex"]; has {
		t.Fatalf("node-disabled multiplex must stay off: %v", frontOut)
	}
}

func TestFrontMultiplexSingleNodeNotInjected(t *testing.T) {
	// No chain: the single exit node is not a front, never injected.
	raw, err := Generate(testNode(t), Options{TUNEnabled: true, FrontMultiplex: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, o := range decode(t, raw)["outbounds"].([]any) {
		out, _ := o.(map[string]any)
		if _, has := out["multiplex"]; has {
			t.Fatalf("single-node outbound must not be injected: %v", out)
		}
	}
}
