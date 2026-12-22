package configgen

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"mubox-win/internal/node"
)

func delayTestNodes(t *testing.T) []*node.Node {
	t.Helper()
	var nodes []*node.Node
	for _, raw := range []string{
		"vless://00000000-1111-2222-3333-444444444444@example.com:443?security=reality&sni=www.apple.com&fp=chrome&pbk=PUBKEY&flow=xtls-rprx-vision#UK",
		"trojan://secret@example.org:443?sni=example.org#TJ",
		"socks5://user:pass@203.0.113.7:1080#SK",
	} {
		n, err := node.ParseLink(raw)
		if err != nil {
			t.Fatal(err)
		}
		nodes = append(nodes, n)
	}
	return nodes
}

func TestGenerateDelayTest(t *testing.T) {
	nodes := delayTestNodes(t)
	raw, tags, err := GenerateDelayTest(nodes, 19090)
	if err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(tags) != "[test-0 test-1 test-2]" {
		t.Fatalf("tags = %v, want [test-0 test-1 test-2]", tags)
	}
	var cfg map[string]any
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatal(err)
	}

	// No TUN anywhere: the test core must never touch system routes.
	inbounds := cfg["inbounds"].([]any)
	if len(inbounds) != 1 {
		t.Fatalf("want exactly one mixed inbound, got %v", inbounds)
	}
	mixed := inbounds[0].(map[string]any)
	if mixed["type"] != "mixed" || mixed["listen"] != "127.0.0.1" ||
		mixed["listen_port"] != float64(DelayMixedPort) {
		t.Fatalf("mixed inbound wrong: %v", mixed)
	}
	if strings.Contains(string(raw), `"type": "tun"`) {
		t.Fatal("delay-test config must not contain a tun inbound")
	}

	// Outbounds: one test-i per node in order, selector over all.
	outbounds := cfg["outbounds"].([]any)
	if len(outbounds) != len(nodes)+2 { // nodes + selector + direct
		t.Fatalf("outbounds = %d, want %d", len(outbounds), len(nodes)+2)
	}
	for i, tag := range tags {
		ob := outbounds[i].(map[string]any)
		if ob["tag"] != tag || ob["type"] != nodes[i].Protocol {
			t.Fatalf("outbound %d = %v, want tag %s type %s", i, ob, tag, nodes[i].Protocol)
		}
	}
	selector := outbounds[len(nodes)].(map[string]any)
	if selector["type"] != "selector" || selector["tag"] != "select" {
		t.Fatalf("selector wrong: %v", selector)
	}
	selTags := selector["outbounds"].([]any)
	if len(selTags) != len(tags) {
		t.Fatalf("selector members = %v, want %v", selTags, tags)
	}
	for i, tag := range tags {
		if selTags[i] != tag {
			t.Fatalf("selector member %d = %v, want %s", i, selTags[i], tag)
		}
	}

	// Route final is the selector.
	route := cfg["route"].(map[string]any)
	if route["final"] != "select" {
		t.Fatalf("route final = %v, want select", route["final"])
	}

	// DNS mirrors Generate; remote detours through the selector.
	servers := cfg["dns"].(map[string]any)["servers"].([]any)
	remote := servers[1].(map[string]any)
	if remote["tag"] != "remote-dns" || remote["server"] != "1.1.1.1" || remote["detour"] != "select" {
		t.Fatalf("remote dns wrong: %v", remote)
	}
	if servers[0].(map[string]any)["tag"] != "dns-bootstrap" ||
		servers[2].(map[string]any)["tag"] != "direct-dns" {
		t.Fatalf("bootstrap/direct dns wrong: %v", servers)
	}

	// clash_api on the requested loopback port; cache/fakeip off.
	exp := cfg["experimental"].(map[string]any)
	clash := exp["clash_api"].(map[string]any)
	if clash["external_controller"] != "127.0.0.1:19090" {
		t.Fatalf("clash_api controller wrong: %v", clash)
	}
	cache := exp["cache_file"].(map[string]any)
	if cache["enabled"] != false || cache["store_fakeip"] != false {
		t.Fatalf("cache_file must be off with fakeip off: %v", cache)
	}
	if strings.Contains(string(raw), `"type": "fakeip"`) {
		t.Fatal("fake DNS must stay off in delay-test config")
	}
	if cfg["log"].(map[string]any)["level"] != "warn" {
		t.Fatalf("log level must be warn: %v", cfg["log"])
	}
}

func TestGenerateDelayTestErrors(t *testing.T) {
	nodes := delayTestNodes(t)
	if _, _, err := GenerateDelayTest(nil, 19090); err == nil {
		t.Fatal("empty nodes must error")
	}
	if _, _, err := GenerateDelayTest([]*node.Node{nil}, 19090); err == nil {
		t.Fatal("nil node must error")
	}
	if _, _, err := GenerateDelayTest(nodes, 0); err == nil {
		t.Fatal("clash port 0 must error")
	}
	if _, _, err := GenerateDelayTest(nodes, 70000); err == nil {
		t.Fatal("clash port out of range must error")
	}
	xhttp := &node.Node{Name: "X", Protocol: "vless", Server: "example.com",
		Port: 9163, UUID: "00000000-1111-2222-3333-444444444444", Transport: "xhttp"}
	if _, _, err := GenerateDelayTest([]*node.Node{nodes[0], xhttp}, 19090); err == nil ||
		!strings.Contains(err.Error(), "Win 版不支持 XHTTP") {
		t.Fatalf("XHTTP node must be rejected, got err=%v", err)
	}
}
