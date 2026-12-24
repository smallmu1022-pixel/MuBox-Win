package configgen

import (
	"encoding/json"
	"strings"
	"testing"

	"mubox-win/internal/node"
)

func mustParse(t *testing.T, raw string) *node.Node {
	t.Helper()
	n, err := node.ParseLink(raw)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func decode(t *testing.T, raw []byte) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func TestChainDetourUrltest(t *testing.T) {
	exit := mustParse(t, "socks://u:p@203.0.113.1:1080#exit")
	f1 := mustParse(t, "socks://u:p@203.0.113.2:1080#front-a")
	f2 := mustParse(t, "socks://u:p@203.0.113.3:1080#front-b")
	raw, err := Generate(exit, Options{TUNEnabled: true, Fronts: []*node.Node{f1, f2}})
	if err != nil {
		t.Fatal(err)
	}
	s := string(raw)
	for _, want := range []string{`"detour": "detour-sel"`, `"type": "selector"`, `"default": "front"`, `"type": "urltest"`, `"front-0"`, `"front-1"`, `"interval": "5m"`} {
		if !strings.Contains(s, want) {
			t.Fatalf("chain config missing %s", want)
		}
	}
	if _, err := Generate(exit, Options{Fronts: []*node.Node{nil}}); err == nil {
		t.Fatal("nil front must error, never silent direct")
	}
	if _, err := Generate(exit, Options{Fronts: []*node.Node{exit}}); err == nil {
		t.Fatal("front == exit must error")
	}
}

func TestSmartProcessAndRuleSetsGlobalExcludes(t *testing.T) {
	exit := mustParse(t, "socks://u:p@203.0.113.1:1080#exit")
	pinned := mustParse(t, "socks://u:p@203.0.113.4:1080#pinned")
	opts := Options{
		TUNEnabled: true, Smart: true, BlockQUIC: true,
		DirectProcesses: []string{"wechat.exe"},
		ProcessExits:    []ProcessExit{{Process: "chrome.exe", Node: pinned}},
		RuleSets:        DefaultRuleSets(nil),
	}
	raw, err := Generate(exit, opts)
	if err != nil {
		t.Fatal(err)
	}
	s := string(raw)
	for _, want := range []string{
		`"process_name"`, "wechat.exe", "chrome.exe", `"exit-0"`,
		"geosite-cn", "geoip-cn", "geosite-private", "geosite-geolocation-!cn",
		"geosite-category-ads-all", `"update_interval": "24h"`,
		`"protocol": "quic"`, `"server": "direct-dns"`,
	} {
		if !strings.Contains(s, want) {
			t.Fatalf("smart config missing %s", want)
		}
	}
	// Global mode must NOT carry user process or rule-set rules
	// (Android). The one process rule allowed is MuBox's own
	// process direct (subscription pull must not exit via the
	// proxy node and eat a WAF 403).
	opts.Smart = false
	raw, err = Generate(exit, opts)
	if err != nil {
		t.Fatal(err)
	}
	s = string(raw)
	for _, banned := range []string{"wechat.exe", "chrome.exe", "geosite-cn", "rule_set"} {
		if strings.Contains(s, banned) {
			t.Fatalf("global config must not contain %s", banned)
		}
	}
	if !strings.Contains(s, `"mubox.exe"`) || !strings.Contains(s, `"MuBox.exe"`) {
		t.Fatal("global config missing MuBox.exe/mubox.exe self-direct rule (exe on disk is MuBox.exe)")
	}
}

func TestBrokenSpecifiedExitAndQuicOff(t *testing.T) {
	exit := mustParse(t, "socks://u:p@203.0.113.1:1080#exit")
	_, err := Generate(exit, Options{Smart: true, ProcessExits: []ProcessExit{{Process: "chrome.exe"}}})
	if err == nil || !strings.Contains(err.Error(), "chrome.exe") {
		t.Fatalf("broken specified exit must error explicitly: %v", err)
	}
	raw, err := Generate(exit, Options{TUNEnabled: true, BlockQUIC: false})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), `"protocol": "quic"`) {
		t.Fatal("QUIC rule must be absent when toggle off")
	}
	// DNS hijack + DoT reject always present.
	s := string(raw)
	if !strings.Contains(s, "hijack-dns") || !strings.Contains(s, `"port": 853`) {
		t.Fatal("DNS hijack / 853 reject missing")
	}
	if strings.Contains(s, "fakeip") && !strings.Contains(s, `"store_fakeip": false`) {
		t.Fatal("fake DNS must stay off")
	}
}

func TestServerIPOverrideKeepsSNI(t *testing.T) {
	exit := mustParse(t, "vless://00000000-0000-4000-8000-000000000000@exit.example.com:443?security=tls&sni=www.apple.com#exit")
	raw, err := Generate(exit, Options{
		TUNEnabled: true,
		ServerIP:   map[string]string{"exit": "203.0.113.8"},
	})
	if err != nil {
		t.Fatal(err)
	}
	s := string(raw)
	if !strings.Contains(s, `"server": "203.0.113.8"`) || !strings.Contains(s, `"server_name": "www.apple.com"`) {
		t.Fatalf("IP override must keep SNI: %s", s)
	}
}

func TestChainText(t *testing.T) {
	if got := ChainText("exit", "", nil); got != "" {
		t.Fatalf("no chain -> no line, got %q", got)
	}
	got := ChainText("exit", "front-a", []string{"front-a", "front-b"})
	if got != "链式：front-a → exit" {
		t.Fatalf("chain text wrong: %q", got)
	}
}

func outboundTags(t *testing.T, raw []byte) []string {
	t.Helper()
	m := decode(t, raw)
	var tags []string
	for _, o := range m["outbounds"].([]any) {
		tags = append(tags, o.(map[string]any)["tag"].(string))
	}
	return tags
}

func TestChainOutboundOrderFrontsBeforeExit(t *testing.T) {
	exit := mustParse(t, "socks://u:p@203.0.113.1:1080#exit")
	f1 := mustParse(t, "socks://u:p@203.0.113.2:1080#front-a")
	f2 := mustParse(t, "socks://u:p@203.0.113.3:1080#front-b")
	raw, err := Generate(exit, Options{TUNEnabled: true, Fronts: []*node.Node{f1, f2}})
	if err != nil {
		t.Fatal(err)
	}
	tags := outboundTags(t, raw)
	want := []string{"front-0", "front-1", "front", "detour-sel", "proxy", "direct"}
	if strings.Join(tags, ",") != strings.Join(want, ",") {
		t.Fatalf("chain order = %v want %v (fronts+urltest before exit)", tags, want)
	}
	// Single front: direct detour to front-0, no urltest group.
	raw, err = Generate(exit, Options{TUNEnabled: true, Fronts: []*node.Node{f1}})
	if err != nil {
		t.Fatal(err)
	}
	tags = outboundTags(t, raw)
	if strings.Join(tags, ",") != "front-0,proxy,direct" {
		t.Fatalf("single-front order = %v", tags)
	}
	if !strings.Contains(string(raw), `"detour": "front-0"`) || strings.Contains(string(raw), `"type": "urltest"`) {
		t.Fatalf("single front must detour front-0 without urltest: %s", raw)
	}
	// No fronts: no detour at all (direct exit).
	raw, err = Generate(exit, Options{TUNEnabled: true})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), `"detour": "front`) {
		t.Fatalf("no fronts must not detour: %s", raw)
	}
}

func TestSelfDirectTunOnlyAndCoreLogOutput(t *testing.T) {
	exit := mustParse(t, "socks://u:p@203.0.113.1:1080#exit")
	raw, err := Generate(exit, Options{TUNEnabled: true, LogLevel: "info", LogOutputPath: "core.log"})
	if err != nil {
		t.Fatal(err)
	}
	s := string(raw)
	// Own-direct must be tun-in scoped so mixed-inbound probes
	// (health/chain) really traverse the exit chain.
	if !strings.Contains(s, `"inbound": [
        "tun-in"
      ]`) && !strings.Contains(s, `"tun-in"`) {
		t.Fatal("self-direct rule not scoped to tun-in")
	}
	if !strings.Contains(s, `"output": "core.log"`) {
		t.Fatal("kernel log output path missing")
	}
	// Delay core with log path: info + output; without: warn, no output.
	raw2, _, err := GenerateDelayTestWithChainLog([]*node.Node{exit}, 19090, "", nil, nil, "core.log")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw2), `"output": "core.log"`) || !strings.Contains(string(raw2), `"level": "info"`) {
		t.Fatal("delay core log output missing")
	}
}

// VLESS encryption client half is in the Win kernel patch:
// encryption exit/front/delay configs generate with the field.
func TestEncryptionInGeneratedConfig(t *testing.T) {
	exit := mustParse(t, "socks://u:p@203.0.113.1:1080#uk-socks")
	hy2 := mustParse(t, "hysteria2://pass@example.com:443?sni=example.com#hy2-front")
	raw, err := Generate(exit, Options{TUNEnabled: true, Fronts: []*node.Node{hy2}})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), `"encryption"`) {
		t.Fatalf("encryption leaked into config: %s", raw)
	}
	enc := mustParse(t, "vless://00000000-1111-2222-3333-444444444444@example.com:443?encryption=mlkem768x25519plus.native.0rtt.AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8&security=tls&sni=example.com#enc")
	raw, err = Generate(enc, Options{})
	if err != nil || !strings.Contains(string(raw), `"encryption": "mlkem768x25519plus.native.0rtt.AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"`) {
		t.Fatalf("encryption exit config: %v %s", err, raw)
	}
	raw, err = Generate(exit, Options{Fronts: []*node.Node{enc}})
	if err != nil || !strings.Contains(string(raw), `"encryption"`) {
		t.Fatalf("encryption front config: %v %s", err, raw)
	}
	raw, _, err = GenerateDelayTest([]*node.Node{enc, hy2}, 19091)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"encryption"`) {
		t.Fatalf("encryption missing from delay config: %s", raw)
	}
}

// A domain remote-DoH host must resolve via the IP-literal
// bootstrap server, and a domain local-DoH host must not make
// the bootstrap server itself unresolvable (Liu: TUN DNS
// exchange timeout for mozilla.cloudflare-dns.com).
func TestDomainDoHHostsResolveViaBootstrap(t *testing.T) {
	exit := mustParse(t, "socks://u:p@203.0.113.1:1080#exit")
	raw, err := Generate(exit, Options{
		TUNEnabled: true,
		RemoteDNS:  "https://mozilla.cloudflare-dns.com/dns-query",
		LocalDNS:   "https://dns.alidns.com/dns-query",
	})
	if err != nil {
		t.Fatal(err)
	}
	s := string(raw)
	if !strings.Contains(s, `"server": "mozilla.cloudflare-dns.com"`) ||
		!strings.Contains(s, `"domain_resolver": "dns-bootstrap"`) {
		t.Fatalf("domain remote DoH must carry domain_resolver dns-bootstrap: %s", s)
	}
	if !strings.Contains(s, `"tag": "dns-bootstrap"`) ||
		!strings.Contains(s, `"server": "223.5.5.5"`) {
		t.Fatalf("bootstrap must fall back to an IP literal when local DoH is a domain: %s", s)
	}
}

// Global mode + chain: final stays proxy (chain exit) even when
// the smart DefaultRule is direct, remote DNS detours through the
// chain, and no smart rule-set/process rules leak in.
func TestGlobalChainConfig(t *testing.T) {
	exit := mustParse(t, "socks://u:p@203.0.113.1:1080#UK-SOCKS")
	f1 := mustParse(t, "socks://u:p@203.0.113.2:1080#JP01")
	f2 := mustParse(t, "socks://u:p@203.0.113.3:1080#JP02")
	raw, err := Generate(exit, Options{
		TUNEnabled: true, Smart: false, DefaultRule: "direct",
		Fronts: []*node.Node{f1, f2},
	})
	if err != nil {
		t.Fatal(err)
	}
	cfg := decode(t, raw)
	if cfg["route"].(map[string]any)["final"] != "proxy" {
		t.Fatalf("global final must be proxy chain exit: %s", raw)
	}
	s := string(raw)
	for _, want := range []string{`"detour": "detour-sel"`, `"tag": "remote-dns"`, `"detour": "proxy"`} {
		if !strings.Contains(s, want) {
			t.Fatalf("global chain config missing %s: %s", want, s)
		}
	}
	if strings.Contains(s, "rule_set") {
		t.Fatalf("global config must not carry smart rule sets: %s", s)
	}
}

// Own-process Cloudflare DoH (1.1.1.1/1.0.0.1:443) must reject
// fast BEFORE the MuBox.exe self-direct rule, scoped to tun-in +
// MuBox.exe only — other programs' DoH and the kernel remote-dns
// (detour proxy, never tun-in) stay untouched. Regression: 81
// direct 1.1.1.1 timeout ERRORs in one pre-resolve (2026-12-24).
func TestSelfCloudflareDoHRejectBeforeSelfDirect(t *testing.T) {
	exit := mustParse(t, "socks://u:p@203.0.113.1:1080#exit")
	for _, smart := range []bool{false, true} {
		raw, err := Generate(exit, Options{TUNEnabled: true, Smart: smart})
		if err != nil {
			t.Fatal(err)
		}
		m := decode(t, raw)
		rules := m["route"].(map[string]any)["rules"].([]any)
		rejectAt, directAt := -1, -1
		for i, r := range rules {
			rule := r.(map[string]any)
			procs, _ := rule["process_name"].([]any)
			isSelf := len(procs) == 2 && procs[0] == "MuBox.exe" && procs[1] == "mubox.exe"
			if !isSelf {
				continue
			}
			if rule["action"] == "reject" {
				rejectAt = i
				cidrs, _ := rule["ip_cidr"].([]any)
				if len(cidrs) != 2 || cidrs[0] != "1.1.1.1/32" || cidrs[1] != "1.0.0.1/32" {
					t.Fatalf("smart=%v reject ip_cidr=%v want CF /32 pair", smart, cidrs)
				}
				if rule["port"] != float64(443) {
					t.Fatalf("smart=%v reject port=%v want 443 (DoH only)", smart, rule["port"])
				}
				inb, _ := rule["inbound"].([]any)
				if len(inb) != 1 || inb[0] != "tun-in" {
					t.Fatalf("smart=%v reject inbound=%v want tun-in only", smart, inb)
				}
			}
			if rule["outbound"] == "direct" {
				directAt = i
			}
		}
		if rejectAt < 0 || directAt < 0 || rejectAt >= directAt {
			t.Fatalf("smart=%v reject must precede self-direct: reject=%d direct=%d", smart, rejectAt, directAt)
		}
		// Kernel remote-dns still 1.1.1.1 via proxy detour.
		servers := m["dns"].(map[string]any)["servers"].([]any)
		found := false
		for _, sv := range servers {
			s := sv.(map[string]any)
			if s["tag"] == "remote-dns" && s["server"] == "1.1.1.1" && s["detour"] == "proxy" {
				found = true
			}
		}
		if !found {
			t.Fatalf("smart=%v remote-dns 1.1.1.1 detour proxy must remain", smart)
		}
	}
}
