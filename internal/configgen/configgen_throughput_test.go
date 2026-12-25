package configgen

import (
	"testing"

	"mubox-win/internal/node"
)

// Beta5 throughput A/B knobs: TUN stack/MTU档位. Defaults must
// equal the previous hard-coded behaviour (no stack field = new
// sing-tun stack, MTU 1400). The front-multiplex switch was
// removed in Beta3: chain fronts are never injected, while a
// node's own multiplex config still passes through untouched.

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
