package configgen

import (
	"encoding/json"
	"testing"
)

func ruleSetDefsByTag(t *testing.T, raw []byte) map[string]map[string]any {
	t.Helper()
	var cfg map[string]any
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatal(err)
	}
	route := cfg["route"].(map[string]any)
	out := map[string]map[string]any{}
	for _, d := range route["rule_set"].([]any) {
		def := d.(map[string]any)
		out[def["tag"].(string)] = def
	}
	return out
}

func TestRuleSetLocalPaths(t *testing.T) {
	raw, err := Generate(testNode(t), Options{
		Smart:    true,
		RuleSets: DefaultRuleSets(nil),
		RuleSetLocalPaths: map[string]string{
			"geosite-cn": `C:\Users\u\AppData\Roaming\MuBox\rulesets\geosite-cn.srs`,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defs := ruleSetDefsByTag(t, raw)
	local := defs["geosite-cn"]
	if local["type"] != "local" || local["format"] != "binary" ||
		local["path"] != `C:\Users\u\AppData\Roaming\MuBox\rulesets\geosite-cn.srs` {
		t.Fatalf("geosite-cn must be local: %v", local)
	}
	if _, hasURL := local["url"]; hasURL {
		t.Fatalf("local rule set must not carry a url: %v", local)
	}
	// Tags without a local file keep the remote definition unchanged.
	remote := defs["geoip-cn"]
	if remote["type"] != "remote" || remote["format"] != "binary" ||
		remote["url"] == nil || remote["download_detour"] != "proxy" ||
		remote["update_interval"] == nil {
		t.Fatalf("geoip-cn must stay remote: %v", remote)
	}
	if len(defs) != 5 {
		t.Fatalf("want five rule sets, got %d", len(defs))
	}
}

func TestDefaultRuleSetsCarryKeys(t *testing.T) {
	want := map[string]string{ // key -> tag
		"geosite-cn":      "geosite-cn",
		"geoip-cn":        "geoip-cn",
		"geolocation-!cn": "geosite-geolocation-!cn",
		"ads":             "geosite-category-ads-all",
		"private":         "geosite-private",
	}
	all := DefaultRuleSets(nil)
	if len(all) != len(want) {
		t.Fatalf("want %d rule sets, got %d", len(want), len(all))
	}
	for _, rs := range all {
		if want[rs.Key] != rs.Tag {
			t.Fatalf("key %q -> tag %q, want %q", rs.Key, rs.Tag, want[rs.Key])
		}
		if rs.URL == "" || rs.Action == "" {
			t.Fatalf("incomplete rule set: %+v", rs)
		}
	}
}
