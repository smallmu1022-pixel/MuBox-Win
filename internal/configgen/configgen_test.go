package configgen

import (
	"encoding/json"
	"strings"
	"testing"

	"mubox-win/internal/node"
)

func testNode(t *testing.T) *node.Node {
	t.Helper()
	n, err := node.ParseLink("vless://00000000-1111-2222-3333-444444444444@example.com:443?security=reality&sni=www.apple.com&fp=chrome&pbk=PUBKEY&flow=xtls-rprx-vision#UK")
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func TestGenerateGlobalTUN(t *testing.T) {
	raw, err := Generate(testNode(t), Options{TUNEnabled: true})
	if err != nil {
		t.Fatal(err)
	}
	var cfg map[string]any
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatal(err)
	}
	inbounds := cfg["inbounds"].([]any)
	if len(inbounds) != 2 {
		t.Fatalf("want tun+mixed inbounds, got %v", inbounds)
	}
	tun := inbounds[0].(map[string]any)
	if tun["type"] != "tun" || tun["auto_route"] != true || tun["strict_route"] != false {
		t.Fatalf("tun inbound wrong: %v", tun)
	}
	if tun["interface_name"] != "MuBox" || tun["udp_mapping"] != "endpoint_independent" ||
		tun["udp_filtering"] != "endpoint_independent" || tun["udp_timeout"] != "300s" {
		t.Fatalf("tun adapter must be the stable MuBox name with endpoint-independent UDP NAT: %v", tun)
	}
	if _, has := tun["stack"]; has {
		t.Fatalf("tun must never write a stack field (new sing-tun stack only): %v", tun)
	}
	if _, has := tun["endpoint_independent_nat"]; has {
		t.Fatalf("endpoint_independent_nat is a no-op since 1.14 and must not be emitted: %v", tun)
	}
	mixed := inbounds[1].(map[string]any)
	if mixed["listen_port"] != float64(2080) || mixed["listen"] != "127.0.0.1" {
		t.Fatalf("mixed inbound wrong: %v", mixed)
	}
	dns := cfg["dns"].(map[string]any)
	servers := dns["servers"].([]any)
	remote := servers[1].(map[string]any)
	direct := servers[2].(map[string]any)
	if remote["server"] != "1.1.1.1" || remote["detour"] != "proxy" {
		t.Fatalf("remote dns must go via proxy: %v", remote)
	}
	if direct["server"] != "223.5.5.5" || direct["detour"] != nil {
		t.Fatalf("direct dns wrong: %v", direct)
	}
	if strings.Contains(string(raw), `"type": "fakeip"`) || strings.Contains(string(raw), `"fakeip": {`) {
		t.Fatal("fake DNS must stay off: config contains fakeip")
	}
	route := cfg["route"].(map[string]any)
	if route["final"] != "proxy" {
		t.Fatalf("route final must be proxy: %v", route)
	}
	foundHijack := false
	for _, r := range route["rules"].([]any) {
		if r.(map[string]any)["action"] == "hijack-dns" {
			foundHijack = true
		}
	}
	if !foundHijack {
		t.Fatal("route must hijack DNS into the DNS module")
	}
}

func TestGenerateMixedOnlyIsNotGlobal(t *testing.T) {
	raw, err := Generate(testNode(t), Options{TUNEnabled: false})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), `"tun"`) {
		t.Fatal("mixed-only config must not contain a tun inbound")
	}
}

func TestGenerateNilNode(t *testing.T) {
	if _, err := Generate(nil, Options{TUNEnabled: true}); err == nil {
		t.Fatal("nil node must error, never generate a direct-only config")
	}
}

func TestGenerateNoXHTTP(t *testing.T) {
	raw, err := Generate(testNode(t), Options{TUNEnabled: true})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.ToLower(string(raw)), "xhttp") {
		t.Fatal("generated config must not contain xhttp")
	}
}

func TestGenerateRejectsXHTTPNode(t *testing.T) {
	// Even a hand-built XHTTP node (bypassing ParseLink) must error,
	// never render a silently downgraded config.
	n := &node.Node{Protocol: "vless", Server: "example.com", Port: 9163,
		UUID: "00000000-1111-2222-3333-444444444444", Transport: "xhttp"}
	if _, err := Generate(n, Options{TUNEnabled: true}); err == nil ||
		!strings.Contains(err.Error(), "Win 版不支持 XHTTP") {
		t.Fatalf("XHTTP node must be rejected, got err=%v", err)
	}
}

func TestCustomRulesBlockAndNoTun(t *testing.T) {
	exit := testNode(t)
	cfg, err := Generate(exit, Options{Smart: true, TUNEnabled: false, DNSTimeoutSec: 5,
		BlockProcesses: []string{"bad.exe"},
		CustomRules: []CustomRule{
			{Type: "domain_suffix", Value: "example.org", Outbound: "direct"},
			{Type: "ip_cidr", Value: "203.0.113.0/24", Outbound: "reject"},
			{Type: "port", Value: "25", Outbound: "reject"},
		}})
	if err != nil {
		t.Fatal(err)
	}
	s := string(cfg)
	for _, want := range []string{`"domain_suffix"`, "example.org", "203.0.113.0/24", "bad.exe", `"timeout": "5s"`} {
		if !strings.Contains(s, want) {
			t.Fatalf("missing %s in %s", want, s)
		}
	}
	if strings.Contains(s, `"type": "tun"`) {
		t.Fatal("pure-proxy mode must not create TUN inbound")
	}
}

// Invalid custom-rule values are skipped at generation (strict
// port parse, CIDR/domain validation) instead of reaching the
// kernel and failing the whole connect; valid rules survive.
func TestCustomRulesInvalidSkipped(t *testing.T) {
	raw, err := Generate(testNode(t), Options{
		Smart: true, TUNEnabled: true,
		CustomRules: []CustomRule{
			{Type: "port", Value: "80abc", Outbound: "direct"},
			{Type: "port", Value: "8443", Outbound: "direct"},
			{Type: "ip_cidr", Value: "10.0.0.1", Outbound: "direct"},
			{Type: "ip_cidr", Value: "10.0.0.0/8", Outbound: "direct"},
			{Type: "domain", Value: "https://bad.example", Outbound: "proxy"},
			{Type: "domain_suffix", Value: "good.example", Outbound: "proxy"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	s := string(raw)
	for _, bad := range []string{"80abc", `"10.0.0.1"`, "https://bad.example"} {
		if strings.Contains(s, bad) {
			t.Fatalf("invalid rule value emitted: %s in %s", bad, s)
		}
	}
	for _, good := range []string{"8443", "10.0.0.0/8", "good.example"} {
		if !strings.Contains(s, good) {
			t.Fatalf("valid rule missing %s in %s", good, s)
		}
	}
}
