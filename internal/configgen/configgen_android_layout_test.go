package configgen

import (
	"strings"
	"testing"

	"mubox-win/internal/node"
)

func TestAndroidLayoutOptions(t *testing.T) {
	n, err := node.ParseLink("socks://user:pass@203.0.113.1:1080#exit")
	if err != nil {
		t.Fatal(err)
	}
	bypass := false
	cache := false
	cfg, err := Generate(n, Options{
		TUNEnabled: true, Smart: true, MixedPort: 2081,
		MixedListen: "0.0.0.0", DefaultRule: "direct",
		BypassLAN: &bypass, DNSCache: &cache,
		LocalDNS:  "https://223.5.5.5/dns-query",
		RemoteDNS: "https://8.8.8.8/custom",
		RuleSets:  DefaultRuleSets(nil), RuleSetInterval: "60m",
	})
	if err != nil {
		t.Fatal(err)
	}
	s := string(cfg)
	for _, want := range []string{
		`"listen": "0.0.0.0"`, `"listen_port": 2081`,
		`"final": "direct"`, `"disable_cache": true`,
		`"server": "8.8.8.8"`, `"path": "/custom"`,
		`"update_interval": "60m"`,
		"geosite-cn", "geoip-cn", "geosite-private",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("config missing %s", want)
		}
	}
	if strings.Contains(s, "ip_is_private") {
		t.Error("bypassLan off must drop private-direct rule")
	}
	// Default rule reject appends a reject rule in smart mode only.
	cfg, err = Generate(n, Options{Smart: true, DefaultRule: "reject"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(cfg), `"action": "reject"`) {
		t.Error("defaultRule reject missing")
	}
	cfg, err = Generate(n, Options{Smart: false, DefaultRule: "direct"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(cfg), `"final": "proxy"`) {
		t.Error("global mode must ignore defaultRule and stay proxy")
	}
}
