package configgen

import (
	"bytes"
	"strings"
	"testing"

	"mubox-win/internal/node"
)

func routeRules(t *testing.T, raw []byte) []map[string]any {
	t.Helper()
	cfg := decode(t, raw)
	var out []map[string]any
	for _, r := range cfg["route"].(map[string]any)["rules"].([]any) {
		out = append(out, r.(map[string]any))
	}
	return out
}

func dnsServers(t *testing.T, raw []byte) map[string]map[string]any {
	t.Helper()
	cfg := decode(t, raw)
	out := map[string]map[string]any{}
	for _, s := range cfg["dns"].(map[string]any)["servers"].([]any) {
		m := s.(map[string]any)
		out[m["tag"].(string)] = m
	}
	return out
}

func ruleIndex(rules []map[string]any, match func(map[string]any) bool) int {
	for i, r := range rules {
		if match(r) {
			return i
		}
	}
	return -1
}

func isICMPRule(r map[string]any) bool {
	nets, ok := r["network"].([]any)
	return ok && len(nets) == 1 && nets[0] == "icmp"
}

func processNames(r map[string]any) []string {
	var out []string
	if names, ok := r["process_name"].([]any); ok {
		for _, n := range names {
			out = append(out, n.(string))
		}
	}
	return out
}

func TestMirrorRuleSetURL(t *testing.T) {
	raw := "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-cn.srs"
	cases := []struct{ mirror, want string }{
		{"", raw},
		{"https://raw.githubusercontent.com/", raw},
		{"https://raw.githubusercontent.com", raw},
		{"https://cdn.jsdelivr.net/gh/",
			"https://cdn.jsdelivr.net/gh/SagerNet/sing-geosite@rule-set/geosite-cn.srs"},
		{"https://cdn.jsdelivr.net/",
			"https://cdn.jsdelivr.net/gh/SagerNet/sing-geosite@rule-set/geosite-cn.srs"},
		{"https://ghproxy.example/https://raw.githubusercontent.com/",
			"https://ghproxy.example/https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-cn.srs"},
		{"https://raw.gitmirror.example",
			"https://raw.gitmirror.example/SagerNet/sing-geosite/rule-set/geosite-cn.srs"},
	}
	for _, tc := range cases {
		if got := MirrorRuleSetURL(raw, tc.mirror); got != tc.want {
			t.Fatalf("MirrorRuleSetURL(mirror=%q) = %q, want %q", tc.mirror, got, tc.want)
		}
	}
	// Nested path under branch survives the jsDelivr transform.
	nested := "https://raw.githubusercontent.com/u/r/main/a/b/c.srs"
	if got := MirrorRuleSetURL(nested, "https://cdn.jsdelivr.net/gh/"); got !=
		"https://cdn.jsdelivr.net/gh/u/r@main/a/b/c.srs" {
		t.Fatalf("nested jsdelivr transform wrong: %q", got)
	}
	// Non-raw and too-short raw URLs are never mangled.
	if got := MirrorRuleSetURL("https://example.com/x.srs", "https://cdn.jsdelivr.net/gh/"); got != "https://example.com/x.srs" {
		t.Fatalf("non-raw URL must pass through: %q", got)
	}
	short := "https://raw.githubusercontent.com/onlyuser"
	if got := MirrorRuleSetURL(short, "https://cdn.jsdelivr.net/gh/"); got != short {
		t.Fatalf("short raw URL must pass through: %q", got)
	}
}

func TestICMPEchoRule(t *testing.T) {
	exit := testNode(t)
	// On, smart + default-rule reject: ICMP direct must sit after
	// DNS hijack, before process rules and before the reject rule,
	// otherwise ping would be blocked by the default rule.
	raw, err := Generate(exit, Options{
		TUNEnabled: true, Smart: true, ICMPEcho: true, DefaultRule: "reject",
		DirectProcesses: []string{"wechat.exe"},
	})
	if err != nil {
		t.Fatal(err)
	}
	rules := routeRules(t, raw)
	icmp := ruleIndex(rules, isICMPRule)
	hijack := ruleIndex(rules, func(r map[string]any) bool { return r["action"] == "hijack-dns" })
	proc := ruleIndex(rules, func(r map[string]any) bool { return len(processNames(r)) > 0 })
	reject := ruleIndex(rules, func(r map[string]any) bool {
		return r["action"] == "reject" && r["port"] == nil && r["protocol"] == nil
	})
	if icmp < 0 || rules[icmp]["outbound"] != "direct" {
		t.Fatalf("icmp direct rule missing: %v", rules)
	}
	if !(hijack < icmp && icmp < proc && icmp < reject) {
		t.Fatalf("icmp order wrong: hijack=%d icmp=%d proc=%d reject=%d", hijack, icmp, proc, reject)
	}
	// On in global mode too.
	raw, err = Generate(exit, Options{TUNEnabled: true, ICMPEcho: true})
	if err != nil {
		t.Fatal(err)
	}
	if ruleIndex(routeRules(t, raw), isICMPRule) < 0 {
		t.Fatal("global mode must carry icmp rule when enabled")
	}
	// Off: no icmp rule anywhere.
	raw, err = Generate(exit, Options{TUNEnabled: true, Smart: true})
	if err != nil {
		t.Fatal(err)
	}
	if ruleIndex(routeRules(t, raw), isICMPRule) >= 0 || strings.Contains(string(raw), `"icmp"`) {
		t.Fatal("icmp rule must be absent when toggle off")
	}
}

func TestGitHubMirrorInGenerate(t *testing.T) {
	exit := testNode(t)
	gen := func(mirror string) string {
		raw, err := Generate(exit, Options{
			TUNEnabled: true, Smart: true,
			RuleSets: DefaultRuleSets(nil), GitHubMirror: mirror,
		})
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	s := gen("https://cdn.jsdelivr.net/gh/")
	if !strings.Contains(s, "https://cdn.jsdelivr.net/gh/SagerNet/sing-geosite@rule-set/geosite-cn.srs") ||
		strings.Contains(s, "raw.githubusercontent.com") {
		t.Fatalf("jsdelivr mirror not applied to all rule sets: %s", s)
	}
	s = gen("https://mirror.example/raw/")
	if !strings.Contains(s, "https://mirror.example/raw/SagerNet/sing-geoip/rule-set/geoip-cn.srs") {
		t.Fatalf("custom mirror prefix not applied: %s", s)
	}
	s = gen("https://raw.githubusercontent.com/")
	if !strings.Contains(s, "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-cn.srs") {
		t.Fatalf("origin mirror must leave URLs unchanged: %s", s)
	}
}

func TestBackupDNS(t *testing.T) {
	exit := testNode(t)
	raw, err := Generate(exit, Options{
		TUNEnabled: true, BackupDNSEnabled: true,
		BackupDNS: "https://8.8.8.8/dns-query",
	})
	if err != nil {
		t.Fatal(err)
	}
	servers := dnsServers(t, raw)
	backup, ok := servers["backup-dns"]
	if !ok || backup["type"] != "https" || backup["server"] != "8.8.8.8" ||
		backup["path"] != "/dns-query" || backup["detour"] != "proxy" {
		t.Fatalf("backup-dns server wrong: %v", servers)
	}
	// Remote stays primary until the app switches it.
	if servers["remote-dns"]["server"] != "1.1.1.1" {
		t.Fatalf("remote-dns must stay primary: %v", servers["remote-dns"])
	}
	// Disabled: no backup-dns, and an invalid address is ignored.
	raw, err = Generate(exit, Options{
		TUNEnabled: true, BackupDNSEnabled: false, BackupDNS: "garbage",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := dnsServers(t, raw)["backup-dns"]; ok {
		t.Fatal("backup-dns must be absent when disabled")
	}
	// Enabled with illegal address: explicit error, no config.
	for _, bad := range []string{
		"", "8.8.8.8", "http://8.8.8.8/dns-query", "https://", "https:///dns-query",
	} {
		if _, err := Generate(exit, Options{
			TUNEnabled: true, BackupDNSEnabled: true, BackupDNS: bad,
		}); err == nil || !strings.Contains(err.Error(), "备用 DNS") {
			t.Fatalf("backup DNS %q must error explicitly, got %v", bad, err)
		}
	}
	// Custom path/port survive.
	raw, err = Generate(exit, Options{
		TUNEnabled: true, BackupDNSEnabled: true,
		BackupDNS: "https://dns.example:8443/custom-query",
	})
	if err != nil {
		t.Fatal(err)
	}
	backup = dnsServers(t, raw)["backup-dns"]
	if backup["server"] != "dns.example" || backup["path"] != "/custom-query" ||
		backup["server_port"] != float64(8443) {
		t.Fatalf("backup-dns custom address wrong: %v", backup)
	}
}

func TestEffectiveRemoteDNS(t *testing.T) {
	exit := testNode(t)
	raw, err := Generate(exit, Options{
		TUNEnabled: true,
		RemoteDNS:  "https://1.1.1.1/dns-query",
		// App health check switched to the backup:
		BackupDNSEnabled:   true,
		BackupDNS:          "https://8.8.8.8/dns-query",
		EffectiveRemoteDNS: "https://8.8.8.8/dns-query",
	})
	if err != nil {
		t.Fatal(err)
	}
	servers := dnsServers(t, raw)
	if servers["remote-dns"]["server"] != "8.8.8.8" ||
		servers["remote-dns"]["detour"] != "proxy" {
		t.Fatalf("effective remote DNS must override remote-dns: %v", servers["remote-dns"])
	}
	if _, ok := servers["backup-dns"]; !ok {
		t.Fatal("backup-dns declaration must remain while switched")
	}
	cfg := decode(t, raw)
	if cfg["dns"].(map[string]any)["final"] != "remote-dns" {
		t.Fatal("dns final must stay remote-dns")
	}
	// Invalid effective address errors instead of silently
	// falling back to the primary.
	if _, err := Generate(exit, Options{
		TUNEnabled: true, EffectiveRemoteDNS: "http://8.8.8.8/dns-query",
	}); err == nil || !strings.Contains(err.Error(), "有效远程 DNS") {
		t.Fatalf("invalid effective DNS must error, got %v", err)
	}
}

func TestDNSStrategy(t *testing.T) {
	exit := testNode(t)
	for _, strategy := range []string{"ipv4_only", "ipv6_only"} {
		raw, err := Generate(exit, Options{TUNEnabled: true, DNSStrategy: strategy})
		if err != nil {
			t.Fatal(err)
		}
		cfg := decode(t, raw)
		if got := cfg["dns"].(map[string]any)["strategy"]; got != strategy {
			t.Fatalf("dns.strategy = %v, want %s", got, strategy)
		}
		resolver := cfg["route"].(map[string]any)["default_domain_resolver"].(map[string]any)
		if resolver["strategy"] != strategy || resolver["server"] != "dns-bootstrap" {
			t.Fatalf("resolver must follow strategy %s: %v", strategy, resolver)
		}
	}
	// Empty = ipv4_only in both places (default 仅 IPv4).
	raw, err := Generate(exit, Options{TUNEnabled: true})
	if err != nil {
		t.Fatal(err)
	}
	cfg := decode(t, raw)
	resolver := cfg["route"].(map[string]any)["default_domain_resolver"].(map[string]any)
	if cfg["dns"].(map[string]any)["strategy"] != "ipv4_only" ||
		resolver["strategy"] != "ipv4_only" {
		t.Fatalf("default strategy must be ipv4_only everywhere: %v %v",
			cfg["dns"], resolver)
	}
	if _, err := Generate(exit, Options{TUNEnabled: true, DNSStrategy: "ipv5"}); err == nil ||
		!strings.Contains(err.Error(), "DNS 策略无效") {
		t.Fatalf("invalid strategy must error, got %v", err)
	}
	// ipv4_only (the default) must carry an explicit
	// first-position AAAA interception rule — empty NOERROR, ahead
	// of the smart geosite-cn direct rule — so no AAAA answer can
	// reach Windows. prefer_ipv6 stays deleted; prefer_ipv4 is
	// the internal dual-stack 自动 strategy and must not intercept.
	raw, err = Generate(exit, Options{
		TUNEnabled: true, Smart: true, DNSStrategy: "ipv4_only",
		RuleSets: DefaultRuleSets(nil),
	})
	if err != nil {
		t.Fatal(err)
	}
	dnsRules, _ := decode(t, raw)["dns"].(map[string]any)["rules"].([]any)
	if len(dnsRules) == 0 {
		t.Fatal("ipv4_only must emit DNS rules (AAAA interception)")
	}
	first := dnsRules[0].(map[string]any)
	qt, _ := first["query_type"].([]any)
	if len(qt) != 1 || qt[0] != "AAAA" || first["action"] != "predefined" || first["rcode"] != "NOERROR" {
		t.Fatalf("first DNS rule must intercept AAAA with empty NOERROR, got %v", first)
	}
	if _, err := Generate(exit, Options{TUNEnabled: true, DNSStrategy: "prefer_ipv6"}); err == nil {
		t.Fatal("deleted strategy prefer_ipv6 must error")
	}
	raw, err = Generate(exit, Options{TUNEnabled: true, DNSStrategy: "prefer_ipv4"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), `"AAAA"`) {
		t.Fatalf("dual-stack auto (prefer_ipv4) must not intercept AAAA: %s", raw)
	}
	if got := decode(t, raw)["dns"].(map[string]any)["strategy"]; got != "prefer_ipv4" {
		t.Fatalf("auto dns.strategy = %v, want prefer_ipv4", got)
	}
	// ipv6_only mirrors the interception for A queries.
	raw, err = Generate(exit, Options{TUNEnabled: true, DNSStrategy: "ipv6_only"})
	if err != nil {
		t.Fatal(err)
	}
	dnsRules, _ = decode(t, raw)["dns"].(map[string]any)["rules"].([]any)
	if len(dnsRules) != 1 {
		t.Fatalf("ipv6_only must emit exactly the A interception rule, got %v", dnsRules)
	}
	first = dnsRules[0].(map[string]any)
	qt, _ = first["query_type"].([]any)
	if len(qt) != 1 || qt[0] != "A" || first["action"] != "predefined" {
		t.Fatalf("ipv6_only first DNS rule must intercept A, got %v", first)
	}
	// 20s DNS timeout tier (Liu 2026-12-23) reaches both the DNS
	// exchange timeout and the remote/backup connect_timeout.
	raw, err = Generate(exit, Options{
		TUNEnabled: true, DNSTimeoutSec: 20,
		BackupDNSEnabled: true, BackupDNS: "https://8.8.8.8/dns-query",
	})
	if err != nil {
		t.Fatal(err)
	}
	dnsCfg := decode(t, raw)["dns"].(map[string]any)
	if dnsCfg["timeout"] != "20s" {
		t.Fatalf("dns.timeout = %v, want 20s", dnsCfg["timeout"])
	}
	for _, srv := range dnsCfg["servers"].([]any) {
		s := srv.(map[string]any)
		if s["tag"] == "remote-dns" || s["tag"] == "backup-dns" {
			if s["connect_timeout"] != "20s" {
				t.Fatalf("%s connect_timeout = %v, want 20s", s["tag"], s["connect_timeout"])
			}
		}
	}
}

func TestNoSystemProcessExclusion(t *testing.T) {
	// 排除系统进程已删除 (Liu: 打开后无法正常上网): no system-process
	// direct rule in either mode; user process rules still work.
	exit := testNode(t)
	for _, smart := range []bool{true, false} {
		raw, err := Generate(exit, Options{
			TUNEnabled: true, Smart: smart,
			DirectProcesses: []string{"wechat.exe"},
		})
		if err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{"svchost.exe", "lsass.exe", "csrss.exe", "msmpeng.exe"} {
			if strings.Contains(string(raw), name) {
				t.Fatalf("smart=%v: system process %q must not appear: %s", smart, name, raw)
			}
		}
		if smart && !strings.Contains(string(raw), "wechat.exe") {
			t.Fatal("user direct-process rule must survive")
		}
	}
}

func TestDelayTestURLInUrltest(t *testing.T) {
	exit := mustParse(t, "socks://u:p@203.0.113.1:1080#exit")
	front := mustParse(t, "socks://u:p@203.0.113.2:1080#front")
	front2 := mustParse(t, "socks://u:p@203.0.113.3:1080#front2")
	raw, err := Generate(exit, Options{
		TUNEnabled: true, Fronts: []*node.Node{front, front2},
		DelayTestURL: "https://example.com/generate_204",
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"url": "https://example.com/generate_204"`) {
		t.Fatalf("urltest must use custom delay URL: %s", raw)
	}
	raw, err = Generate(exit, Options{TUNEnabled: true, Fronts: []*node.Node{front, front2}})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"url": "https://www.gstatic.com/generate_204"`) {
		t.Fatalf("urltest must default to gstatic: %s", raw)
	}
}

func TestGenerateDelayTestWithURL(t *testing.T) {
	nodes := delayTestNodes(t)
	base, tags, err := GenerateDelayTest(nodes, 19090)
	if err != nil {
		t.Fatal(err)
	}
	// Valid custom URL: probe URL travels via clash_api, so the
	// config is byte-identical and tags are unchanged.
	custom, tags2, err := GenerateDelayTestWithURL(nodes, 19090, "https://example.com/generate_204")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(base, custom) || strings.Join(tags, ",") != strings.Join(tags2, ",") {
		t.Fatal("custom delay URL must not change delay-test config/tags")
	}
	// Invalid URL fails explicitly instead of timing out all nodes.
	for _, bad := range []string{"not-a-url", "ftp://example.com/x", "https://"} {
		if _, _, err := GenerateDelayTestWithURL(nodes, 19090, bad); err == nil ||
			!strings.Contains(err.Error(), "延迟测试地址无效") {
			t.Fatalf("delay URL %q must error, got %v", bad, err)
		}
	}
}
