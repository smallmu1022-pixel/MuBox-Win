package configgen

import (
	"strings"
	"testing"

	"mubox-win/internal/node"
)

// Liu: 所有协议都要支持链式代理. Every one of the six protocols
// must work both as the exit (detouring through fronts) and as a
// front. Config generation is protocol-agnostic (detour is added to
// the exit outbound whatever its type), and this matrix locks that
// in: 6 exits x 6 single fronts + multi-front urltest per exit.
var chainProtocolLinks = map[string]string{
	"vless":     "vless://00000000-0000-4000-8000-000000000000@203.0.113.10:443?security=reality&sni=www.apple.com&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=abcd&flow=xtls-rprx-vision#%s",
	"trojan":    "trojan://secret@203.0.113.11:443?sni=example.com#%s",
	"hysteria2": "hysteria2://secret@203.0.113.12:443?sni=example.com#%s",
	"anytls":    "anytls://secret@203.0.113.13:443?sni=example.com#%s",
	"socks":     "socks://u:p@203.0.113.14:1080#%s",
	"http":      "http://u:p@203.0.113.15:8080#%s",
}

func chainNode(t *testing.T, proto, name string) *node.Node {
	t.Helper()
	n := mustParse(t, strings.Replace(chainProtocolLinks[proto], "%s", name, 1))
	if n.Protocol != proto {
		t.Fatalf("parsed protocol %q, want %q", n.Protocol, proto)
	}
	return n
}

func TestChainAllProtocolsExitAndFront(t *testing.T) {
	protos := []string{"vless", "trojan", "hysteria2", "anytls", "socks", "http"}
	for _, exitProto := range protos {
		for _, frontProto := range protos {
			exit := chainNode(t, exitProto, "exit-"+exitProto)
			front := chainNode(t, frontProto, "front-"+frontProto)
			raw, err := Generate(exit, Options{TUNEnabled: true, Fronts: []*node.Node{front}})
			if err != nil {
				t.Fatalf("exit %s via front %s: %v", exitProto, frontProto, err)
			}
			m := decode(t, raw)
			outs, _ := m["outbounds"].([]any)
			if len(outs) != 3 {
				t.Fatalf("exit %s via front %s: %d outbounds, want front,proxy,direct", exitProto, frontProto, len(outs))
			}
			frontOut, _ := outs[0].(map[string]any)
			proxyOut, _ := outs[1].(map[string]any)
			if frontOut["tag"] != "front-0" || frontOut["type"] != frontProto {
				t.Fatalf("exit %s via front %s: first outbound = %v, want front-0/%s (fronts must precede exit)", exitProto, frontProto, frontOut, frontProto)
			}
			if proxyOut["tag"] != "proxy" || proxyOut["type"] != exitProto || proxyOut["detour"] != "front-0" {
				t.Fatalf("exit %s via front %s: proxy outbound = %v, want proxy/%s detour front-0", exitProto, frontProto, proxyOut, exitProto)
			}
		}
		// Multi-front: fronts, urltest group, nested selector, then exit.
		exit := chainNode(t, exitProto, "exit-"+exitProto)
		f1 := chainNode(t, "vless", "front-a")
		f2 := chainNode(t, "hysteria2", "front-b")
		raw, err := Generate(exit, Options{TUNEnabled: true, Fronts: []*node.Node{f1, f2}})
		if err != nil {
			t.Fatalf("exit %s multi-front: %v", exitProto, err)
		}
		tags := outboundTags(t, raw)
		if strings.Join(tags, ",") != "front-0,front-1,front,detour-sel,proxy,direct" {
			t.Fatalf("exit %s multi-front order = %v", exitProto, tags)
		}
		m := decode(t, raw)
		outs, _ := m["outbounds"].([]any)
		proxyOut, _ := outs[4].(map[string]any)
		if proxyOut["type"] != exitProto || proxyOut["detour"] != "detour-sel" {
			t.Fatalf("exit %s multi-front proxy = %v, want detour detour-sel", exitProto, proxyOut)
		}
	}
}
