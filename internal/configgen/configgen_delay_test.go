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

	// Outbounds: one test-i per node in order, then direct. No
	// selector (Android latency config): nothing may detour DNS
	// through a test node.
	outbounds := cfg["outbounds"].([]any)
	if len(outbounds) != len(nodes)+1 { // nodes + direct
		t.Fatalf("outbounds = %d, want %d", len(outbounds), len(nodes)+1)
	}
	for i, tag := range tags {
		ob := outbounds[i].(map[string]any)
		if ob["tag"] != tag || ob["type"] != nodes[i].Protocol {
			t.Fatalf("outbound %d = %v, want tag %s type %s", i, ob, tag, nodes[i].Protocol)
		}
	}
	if strings.Contains(string(raw), `"selector"`) ||
		strings.Contains(string(raw), `"detour": "select"`) {
		t.Fatal("delay config must not contain selector/remote-dns detour")
	}

	// Route final is direct (Android latency config).
	route := cfg["route"].(map[string]any)
	if route["final"] != "direct" {
		t.Fatalf("route final = %v, want direct", route["final"])
	}

	// DNS final is the local resolver; no remote detour poisoning.
	dns := cfg["dns"].(map[string]any)
	if dns["final"] != "direct-dns" {
		t.Fatalf("dns final = %v, want direct-dns", dns["final"])
	}
	servers := dns["servers"].([]any)
	if len(servers) != 2 ||
		servers[0].(map[string]any)["tag"] != "dns-bootstrap" ||
		servers[1].(map[string]any)["tag"] != "direct-dns" {
		t.Fatalf("bootstrap/direct dns wrong: %v", servers)
	}
	for _, s := range servers {
		if _, has := s.(map[string]any)["detour"]; has {
			t.Fatalf("delay dns server must not detour: %v", s)
		}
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

func TestGenerateDelayTestChainFronts(t *testing.T) {
	nodes := delayTestNodes(t) // UK, TJ, SK(socks exit)
	exit := nodes[2]
	// Multi-front: fronts + urltest precede exit, exit detours via group.
	raw, tags, err := GenerateDelayTestWithChain([]*node.Node{exit}, 19090, "",
		map[string][]*node.Node{exit.Name: {nodes[0], nodes[1]}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(tags) != "[test-0]" {
		t.Fatalf("tags=%v", tags)
	}
	var cfg map[string]any
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatal(err)
	}
	obs := cfg["outbounds"].([]any)
	var order []string
	byTag := map[string]map[string]any{}
	for _, o := range obs {
		m := o.(map[string]any)
		order = append(order, m["tag"].(string))
		byTag[m["tag"].(string)] = m
	}
	want := "[test-0-front-0 test-0-front-1 test-0-front test-0-front-sel test-0 direct]"
	if fmt.Sprint(order) != want {
		t.Fatalf("order=%v want %v", order, want)
	}
	// Exit detours via nested selector (default first front), not
	// straight into urltest with no history in a throwaway core.
	if byTag["test-0"]["detour"] != "test-0-front-sel" {
		t.Fatalf("exit detour=%v", byTag["test-0"]["detour"])
	}
	if byTag["test-0-front"]["type"] != "urltest" {
		t.Fatal("front group not urltest")
	}
	if byTag["test-0-front-sel"]["type"] != "selector" ||
		byTag["test-0-front-sel"]["default"] != "test-0-front-0" {
		t.Fatalf("front selector wrong: %v", byTag["test-0-front-sel"])
	}
	// Single front: direct detour, no urltest.
	raw, _, err = GenerateDelayTestWithChain([]*node.Node{exit}, 19090, "",
		map[string][]*node.Node{exit.Name: {nodes[0]}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), `"urltest"`) {
		t.Fatal("single front must not urltest")
	}
	if !strings.Contains(string(raw), `"detour": "test-0-front-0"`) {
		t.Fatal("single front detour missing")
	}
	// No fronts: unchanged direct outbound, no detour.
	raw, _, err = GenerateDelayTest([]*node.Node{exit}, 19090)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), `"detour": "test-`) {
		t.Fatal("no-front exit must not detour")
	}
}

func TestGenerateDelayTestServerIPOverride(t *testing.T) {
	nodes := delayTestNodes(t)
	raw, _, err := GenerateDelayTestWithChain(nodes, 19090, "", nil,
		map[string]string{nodes[0].Name: "198.51.100.9"})
	if err != nil {
		t.Fatal(err)
	}
	var cfg map[string]any
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatal(err)
	}
	ob := cfg["outbounds"].([]any)[0].(map[string]any)
	if ob["server"] != "198.51.100.9" {
		t.Fatalf("pre-resolved server IP not applied: %v", ob["server"])
	}
	if _, has := ob["domain_resolver"]; has {
		t.Fatal("IP override must drop domain_resolver (no bootstrap dial)")
	}
	if tls, ok := ob["tls"].(map[string]any); !ok || tls["server_name"] == "" {
		t.Fatalf("SNI must be preserved with IP override: %v", ob["tls"])
	}
	// Unresolved node keeps domain + bootstrap resolver.
	ob2 := cfg["outbounds"].([]any)[1].(map[string]any)
	if ob2["domain_resolver"] != "dns-bootstrap" {
		t.Fatalf("unresolved node must keep bootstrap: %v", ob2)
	}
}

// Clash secret lands in both the main and delay-test configs;
// without one, no secret key is emitted (old behaviour).
func TestClashSecretInjection(t *testing.T) {
	nodes := delayTestNodes(t)
	raw, _, err := GenerateDelayTestWithChainLogSecret(nodes, 19090, 19091, "", nil, nil, "", "s3cr3t")
	if err != nil {
		t.Fatal(err)
	}
	var cfg map[string]any
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatal(err)
	}
	clash := cfg["experimental"].(map[string]any)["clash_api"].(map[string]any)
	if clash["secret"] != "s3cr3t" ||
		clash["external_controller"] != "127.0.0.1:19090" {
		t.Fatalf("delay clash_api = %v", clash)
	}
	mixed := cfg["inbounds"].([]any)[0].(map[string]any)
	if mixed["listen_port"] != float64(19091) {
		t.Fatalf("delay mixed port = %v", mixed["listen_port"])
	}
	raw, err = Generate(nodes[0], Options{ClashAPI: true, ClashSecret: "main-secret"})
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatal(err)
	}
	clash = cfg["experimental"].(map[string]any)["clash_api"].(map[string]any)
	if clash["secret"] != "main-secret" {
		t.Fatalf("main clash_api = %v", clash)
	}
	raw, err = Generate(nodes[0], Options{ClashAPI: true})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), `"secret"`) {
		t.Fatal("no secret must be emitted when unset")
	}
}
