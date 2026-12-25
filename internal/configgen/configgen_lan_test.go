package configgen

import (
	"encoding/json"
	"testing"
)

func lanInbounds(t *testing.T, opts Options) map[string]map[string]any {
	t.Helper()
	raw, err := Generate(testNode(t), opts)
	if err != nil {
		t.Fatal(err)
	}
	var cfg map[string]any
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatal(err)
	}
	out := map[string]map[string]any{}
	for _, in := range cfg["inbounds"].([]any) {
		m := in.(map[string]any)
		out[m["tag"].(string)] = m
	}
	// Sniff rule must cover lan-in so LAN traffic gets the same
	// routing treatment as mixed-in (no direct bypass).
	route := cfg["route"].(map[string]any)
	found := false
	for _, r := range route["rules"].([]any) {
		rule := r.(map[string]any)
		if rule["action"] != "sniff" {
			continue
		}
		for _, tag := range rule["inbound"].([]any) {
			if tag == "lan-in" {
				found = true
			}
		}
	}
	if !found {
		t.Fatal("sniff rule must include lan-in")
	}
	if route["final"] != "proxy" {
		t.Fatalf("route final must stay proxy, got %v", route["final"])
	}
	// DNS privacy for LAN clients (Liu): no inbound-scoped DNS or
	// route rule may send lan-in names direct; DNS final is the
	// remote DoH detouring through the proxy exit, identical for
	// mixed-in and lan-in. (Smart-mode geosite-cn direct-dns is a
	// domain rule, not inbound-scoped, and is DoH-encrypted.)
	dns := cfg["dns"].(map[string]any)
	if dns["final"] != "remote-dns" {
		t.Fatalf("dns final must be remote-dns, got %v", dns["final"])
	}
	remoteOK := false
	for _, srv := range dns["servers"].([]any) {
		m := srv.(map[string]any)
		if m["tag"] == "remote-dns" && m["detour"] == "proxy" && m["type"] == "https" {
			remoteOK = true
		}
	}
	if !remoteOK {
		t.Fatal("remote-dns must be DoH detouring via proxy")
	}
	if rules, ok := dns["rules"].([]any); ok {
		for _, r := range rules {
			rule := r.(map[string]any)
			if _, scoped := rule["inbound"]; scoped {
				t.Fatalf("dns rule must not be inbound-scoped (LAN would diverge): %v", rule)
			}
		}
	}
	for _, r := range route["rules"].([]any) {
		rule := r.(map[string]any)
		inbounds, _ := rule["inbound"].([]any)
		for _, tag := range inbounds {
			if tag == "lan-in" && rule["action"] != "sniff" {
				t.Fatalf("lan-in route rule must only sniff, got %v", rule)
			}
		}
	}
	return out
}

func TestLANInboundAuthIsolation(t *testing.T) {
	in := lanInbounds(t, Options{
		TUNEnabled: true, MixedPort: 2080, MixedListen: "127.0.0.1",
		LANEnabled: true, LANPort: 2081,
		LANUsername: "mubox-test", LANPassword: "secret-pass",
	})
	mixed := in["mixed-in"]
	if mixed["listen"] != "127.0.0.1" || mixed["listen_port"] != float64(2080) {
		t.Fatalf("main mixed must stay loopback: %v", mixed)
	}
	if _, ok := mixed["users"]; ok {
		t.Fatal("main mixed inbound must never carry auth (local apps stay password-free)")
	}
	lan := in["lan-in"]
	if lan == nil || lan["listen"] != "0.0.0.0" || lan["listen_port"] != float64(2081) {
		t.Fatalf("lan inbound wrong: %v", lan)
	}
	users := lan["users"].([]any)
	u := users[0].(map[string]any)
	if u["username"] != "mubox-test" || u["password"] != "secret-pass" {
		t.Fatalf("lan auth wrong: %v", u)
	}
}

func TestLANInboundNoAuthAndDisabled(t *testing.T) {
	in := lanInbounds(t, Options{MixedPort: 2080, LANEnabled: true})
	lan := in["lan-in"]
	if lan == nil || lan["listen_port"] != float64(2081) {
		t.Fatalf("免密 lan inbound must default to MixedPort+1: %v", lan)
	}
	if _, ok := lan["users"]; ok {
		t.Fatal("免密 mode must not write users")
	}
	in = lanInbounds(t, Options{MixedPort: 2080, LANEnabled: false,
		LANUsername: "u", LANPassword: "p"})
	if in["lan-in"] != nil {
		t.Fatal("LAN disabled must not listen on lan-in")
	}
	if _, err := Generate(testNode(t), Options{
		MixedPort: 2080, LANEnabled: true, LANPort: 2080,
	}); err == nil {
		t.Fatal("LAN port equal to mixed port must be rejected")
	}
}
