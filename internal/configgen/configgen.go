// Package configgen renders the sing-box configuration for MuBox-Win:
// global TUN or smart per-process routing, chain proxy (exit detour
// through a multi-front urltest), remote rule sets (smart only),
// DNS over HTTPS with hijack, fake DNS permanently off. Standard
// library only, so it is unit-testable without the kernel.
//
// Semantics carried from Android:
//   - Rule sets and per-process rules apply in smart mode only; global
//     mode routes everything to the exit (private IPs direct).
//   - A specified-exit or chain-front reference that does not resolve
//     is rejected before generation (settings package); generation
//     itself rejects nil nodes. Nothing falls back to direct silently.
//   - Switching global/smart requires a core restart (app layer).
package configgen

import (
	"encoding/json"
	"fmt"
	"strings"

	"mubox-win/internal/node"
)

// RuleSet is one remote rule set definition.
type RuleSet struct {
	Tag    string
	URL    string
	Action string // direct|proxy|reject
}

// DefaultRuleSets mirrors the Android five: cn (geosite+geoip) and
// private direct, geolocation-!cn proxy, ads blocked. Remote .srs
// from SagerNet, refreshed every 24h by the kernel.
func DefaultRuleSets(enabled map[string]bool) []RuleSet {
	all := []struct {
		key string
		rs  RuleSet
	}{
		{"ads", RuleSet{"geosite-category-ads-all", "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-category-ads-all.srs", "reject"}},
		{"private", RuleSet{"geosite-private", "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-private.srs", "direct"}},
		{"geosite-cn", RuleSet{"geosite-cn", "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-cn.srs", "direct"}},
		{"geoip-cn", RuleSet{"geoip-cn", "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-cn.srs", "direct"}},
		{"geolocation-!cn", RuleSet{"geosite-geolocation-!cn", "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-geolocation-!cn.srs", "proxy"}},
	}
	var out []RuleSet
	for _, e := range all {
		if enabled == nil || enabled[e.key] {
			out = append(out, e.rs)
		}
	}
	return out
}

// ProcessExit pins one process name to an exit node.
type ProcessExit struct {
	Process string
	Node    *node.Node
}

// Options controls the generated configuration.
type Options struct {
	MixedPort  int // default 2080
	TUNEnabled bool
	LogLevel   string // default warn; running log on -> info
	Smart      bool   // false = global
	BlockQUIC  bool
	// Fronts are chain-proxy front nodes; empty = no chain. The exit
	// outbound detours through a urltest group of these fronts.
	Fronts []*node.Node
	// DirectProcesses go direct in smart mode (local IP).
	DirectProcesses []string
	// ProcessExits pin processes to specific exits in smart mode.
	ProcessExits []ProcessExit
	// RuleSets apply in smart mode only.
	RuleSets []RuleSet
	// ServerIP overrides node server domains with pre-resolved IPs
	// (front IP cache), keyed by node name. TLS SNI is preserved.
	ServerIP map[string]string
	// ClashAPI enables the local clash_api controller used for traffic
	// counters and current-front display. Loopback only.
	ClashAPI        bool
	MixedListen     string // default 127.0.0.1; 0.0.0.0 when LAN allowed
	DefaultRule     string // smart-mode final: direct|proxy|reject
	BypassLAN       *bool  // nil = true (private IPs direct)
	LocalDNS        string // DoH URL for direct/bootstrap
	RemoteDNS       string // DoH URL via proxy
	DNSCache        *bool  // nil = true
	RuleSetInterval string // default 24h
}

func outboundFor(n *node.Node, tag string, opts Options) map[string]any {
	out := n.Outbound(tag)
	if ip, ok := opts.ServerIP[n.Name]; ok && ip != "" && ip != n.Server {
		out["server"] = ip
		delete(out, "domain_resolver")
		// Preserve TLS server name when the domain is replaced by IP.
		if tls, ok := out["tls"].(map[string]any); ok {
			if _, has := tls["server_name"]; !has {
				tls["server_name"] = n.Server
			}
		}
	}
	return out
}

// Generate builds the full sing-box config JSON for the exit node.
func Generate(exit *node.Node, opts Options) ([]byte, error) {
	if exit == nil {
		return nil, fmt.Errorf("未选择节点")
	}
	if exit.Transport == "xhttp" || exit.Transport == "splithttp" {
		return nil, fmt.Errorf("Win 版不支持 XHTTP，请改用 Vision/TCP/WS/gRPC 等节点")
	}
	for _, f := range opts.Fronts {
		if f == nil {
			return nil, fmt.Errorf("链式前置节点为空（引用已失效，不会静默直连）")
		}
		if f == exit {
			return nil, fmt.Errorf("链式前置不能与出口是同一节点: %s", f.Name)
		}
	}
	for _, pe := range opts.ProcessExits {
		if pe.Node == nil {
			return nil, fmt.Errorf("进程 %s 的指定出口节点为空（引用已失效，不会静默直连）", pe.Process)
		}
	}
	if opts.MixedPort == 0 {
		opts.MixedPort = 2080
	}
	if opts.LogLevel == "" {
		opts.LogLevel = "warn"
	}

	// Outbounds: exit (detour via front urltest when chained), fronts,
	// specified exits, direct.
	proxyOut := outboundFor(exit, "proxy", opts)
	outbounds := []map[string]any{}
	if len(opts.Fronts) > 0 {
		proxyOut["detour"] = "front"
		var frontTags []string
		for i, f := range opts.Fronts {
			tag := fmt.Sprintf("front-%d", i)
			frontTags = append(frontTags, tag)
			outbounds = append(outbounds, outboundFor(f, tag, opts))
		}
		outbounds = append(outbounds, map[string]any{
			"type":                        "urltest",
			"tag":                         "front",
			"outbounds":                   frontTags,
			"url":                         "https://www.gstatic.com/generate_204",
			"interval":                    "5m",
			"tolerance":                   50,
			"interrupt_exist_connections": false,
		})
	}
	outbounds = append([]map[string]any{proxyOut}, outbounds...)

	exitTagByNode := map[*node.Node]string{}
	if opts.Smart {
		for _, pe := range opts.ProcessExits {
			if _, ok := exitTagByNode[pe.Node]; ok {
				continue
			}
			tag := fmt.Sprintf("exit-%d", len(exitTagByNode))
			exitTagByNode[pe.Node] = tag
			o := outboundFor(pe.Node, tag, opts)
			if len(opts.Fronts) > 0 && pe.Node != exit {
				o["detour"] = "front"
			}
			outbounds = append(outbounds, o)
		}
	}
	outbounds = append(outbounds, map[string]any{"type": "direct", "tag": "direct"})

	inbounds := []map[string]any{{
		"type": "mixed", "tag": "mixed-in",
		"listen": mixedListen(opts), "listen_port": opts.MixedPort, "reuse_addr": true,
	}}
	if opts.TUNEnabled {
		inbounds = append([]map[string]any{{
			"type": "tun", "tag": "tun-in",
			"address": []string{"172.19.0.1/30", "fd00::1/126"},
			"mtu":     1400, "auto_route": true, "strict_route": true,
		}}, inbounds...)
	}

	// Route rules. Order: DNS hijack first (leak prevention), sniff,
	// DoT reject, QUIC block, then smart-only process/rule-set rules,
	// private direct, final proxy.
	rules := []map[string]any{
		{"inbound": []string{"tun-in"}, "port": 53, "action": "hijack-dns"},
		{"inbound": []string{"tun-in", "mixed-in"}, "action": "sniff", "timeout": "35ms", "sniffer": []string{"tls", "http", "quic"}},
		{"protocol": "dns", "action": "hijack-dns"},
		{"port": 853, "action": "reject"},
	}
	if opts.BlockQUIC {
		rules = append(rules, map[string]any{"protocol": "quic", "action": "reject"})
	}
	var ruleSetDefs []map[string]any
	if opts.Smart {
		if len(opts.DirectProcesses) > 0 {
			rules = append(rules, map[string]any{
				"process_name": opts.DirectProcesses, "outbound": "direct",
			})
		}
		for _, pe := range opts.ProcessExits {
			rules = append(rules, map[string]any{
				"process_name": []string{pe.Process},
				"outbound":     exitTagByNode[pe.Node],
			})
		}
		for _, rs := range opts.RuleSets {
			ruleSetDefs = append(ruleSetDefs, map[string]any{
				"type": "remote", "tag": rs.Tag, "format": "binary",
				"url": rs.URL, "download_detour": "proxy",
				"update_interval": ruleSetInterval(opts),
			})
			rule := map[string]any{"rule_set": []string{rs.Tag}}
			if rs.Action == "reject" {
				rule["action"] = "reject"
			} else {
				rule["outbound"] = rs.Action
			}
			rules = append(rules, rule)
		}
	}
	if opts.BypassLAN == nil || *opts.BypassLAN {
		rules = append(rules, map[string]any{"ip_is_private": true, "outbound": "direct"})
	}

	// DNS: remote DoH via proxy, direct DoH for direct names, bootstrap
	// for node domains. In smart mode cn names resolve direct so the
	// cn direct rule gets local answers; everything else remote.
	dnsRules := []map[string]any{}
	if opts.Smart {
		for _, rs := range opts.RuleSets {
			if rs.Tag == "geosite-cn" {
				dnsRules = append(dnsRules, map[string]any{
					"rule_set": []string{"geosite-cn"}, "server": "direct-dns",
				})
			}
		}
	}
	localHost, localPath := dohParts(opts.LocalDNS, "223.5.5.5")
	remoteHost, remotePath := dohParts(opts.RemoteDNS, "1.1.1.1")
	dns := map[string]any{
		"servers": []map[string]any{
			{"type": "https", "tag": "dns-bootstrap", "server": localHost, "path": localPath},
			{"type": "https", "tag": "remote-dns", "server": remoteHost, "path": remotePath, "detour": "proxy", "connect_timeout": "10s"},
			{"type": "https", "tag": "direct-dns", "server": localHost, "path": localPath},
		},
		"final": "remote-dns", "strategy": "prefer_ipv4",
		"disable_cache": opts.DNSCache != nil && !*opts.DNSCache, "timeout": "10s",
	}
	if len(dnsRules) > 0 {
		dns["rules"] = dnsRules
	}

	finalOut := "proxy"
	if opts.Smart && (opts.DefaultRule == "direct" || opts.DefaultRule == "reject") {
		if opts.DefaultRule == "reject" {
			rules = append(rules, map[string]any{"action": "reject"})
		} else {
			finalOut = "direct"
		}
	}
	route := map[string]any{
		"rules": rules, "final": finalOut,
		"auto_detect_interface":   true,
		"default_domain_resolver": map[string]any{"server": "dns-bootstrap", "strategy": "ipv4_only"},
	}
	if len(ruleSetDefs) > 0 {
		route["rule_set"] = ruleSetDefs
	}

	experimental := map[string]any{
		"cache_file": map[string]any{"enabled": true, "store_fakeip": false},
	}
	if opts.ClashAPI {
		experimental["clash_api"] = map[string]any{
			"external_controller": "127.0.0.1:9090",
		}
	}

	config := map[string]any{
		"log":          map[string]any{"level": opts.LogLevel, "timestamp": true},
		"dns":          dns,
		"inbounds":     inbounds,
		"outbounds":    outbounds,
		"route":        route,
		"experimental": experimental,
	}
	return json.MarshalIndent(config, "", "  ")
}

// DelayMixedPort is the loopback mixed inbound of the delay-test
// core. It is fixed (not 0) because sing-box listen_port 0 support
// is unverified; it must not collide with the main core's 2080.
const DelayMixedPort = 19091

// GenerateDelayTest builds a throwaway sing-box config used only for
// through-proxy latency tests: no TUN (never touches system routes,
// needs no admin), one outbound per node tagged test-i, a selector
// over all of them, and clash_api on 127.0.0.1:clashPort so the app
// can probe GET /proxies/test-i/delay. DNS mirrors Generate, with
// the remote DoH detouring through the selector; the app should
// point the selector at the node under test (clash_api PUT
// /proxies/select) if it wants that node's DNS path too. Fake DNS
// stays off and the cache file is disabled so the test core leaves
// no state behind. Returns the config and the tags in node order.
func GenerateDelayTest(nodes []*node.Node, clashPort int) ([]byte, []string, error) {
	if len(nodes) == 0 {
		return nil, nil, fmt.Errorf("延迟测试没有节点")
	}
	if clashPort < 1 || clashPort > 65535 {
		return nil, nil, fmt.Errorf("延迟测试 clash_api 端口无效: %d", clashPort)
	}
	tags := make([]string, 0, len(nodes))
	outbounds := make([]map[string]any, 0, len(nodes)+2)
	for i, n := range nodes {
		if n == nil {
			return nil, nil, fmt.Errorf("延迟测试节点为空（第 %d 个）", i)
		}
		if n.Transport == "xhttp" || n.Transport == "splithttp" {
			return nil, nil, fmt.Errorf("Win 版不支持 XHTTP，请改用 Vision/TCP/WS/gRPC 等节点: %s", n.Name)
		}
		tag := fmt.Sprintf("test-%d", i)
		tags = append(tags, tag)
		outbounds = append(outbounds, n.Outbound(tag))
	}
	outbounds = append(outbounds, map[string]any{
		"type":      "selector",
		"tag":       "select",
		"outbounds": tags,
		"default":   tags[0],
	})
	outbounds = append(outbounds, map[string]any{"type": "direct", "tag": "direct"})

	dns := map[string]any{
		"servers": []map[string]any{
			{"type": "https", "tag": "dns-bootstrap", "server": "223.5.5.5", "path": "/dns-query"},
			{"type": "https", "tag": "remote-dns", "server": "1.1.1.1", "path": "/dns-query", "detour": "select", "connect_timeout": "10s"},
			{"type": "https", "tag": "direct-dns", "server": "223.5.5.5", "path": "/dns-query"},
		},
		"final": "remote-dns", "strategy": "prefer_ipv4",
		"disable_cache": false, "timeout": "10s",
	}

	config := map[string]any{
		"log": map[string]any{"level": "warn", "timestamp": true},
		"dns": dns,
		"inbounds": []map[string]any{{
			"type": "mixed", "tag": "mixed-in",
			"listen": "127.0.0.1", "listen_port": DelayMixedPort, "reuse_addr": true,
		}},
		"outbounds": outbounds,
		"route": map[string]any{
			"rules": []map[string]any{
				{"inbound": []string{"mixed-in"}, "action": "sniff", "timeout": "35ms", "sniffer": []string{"tls", "http", "quic"}},
				{"protocol": "dns", "action": "hijack-dns"},
				{"port": 853, "action": "reject"},
			},
			"final":                   "select",
			"auto_detect_interface":   true,
			"default_domain_resolver": map[string]any{"server": "dns-bootstrap", "strategy": "ipv4_only"},
		},
		"experimental": map[string]any{
			"cache_file": map[string]any{"enabled": false, "store_fakeip": false},
			"clash_api": map[string]any{
				"external_controller": fmt.Sprintf("127.0.0.1:%d", clashPort),
			},
		},
	}
	raw, err := json.MarshalIndent(config, "", "  ")
	if err != nil {
		return nil, nil, err
	}
	return raw, tags, nil
}

// ChainText renders the small chain line under the connect button:
// shown only when chaining, no latency, follows the current front.
func ChainText(exitName, currentFront string, frontNames []string) string {
	if len(frontNames) == 0 {
		return ""
	}
	cur := strings.TrimSpace(currentFront)
	if cur == "" {
		cur = strings.Join(frontNames, " / ")
	}
	return fmt.Sprintf("链式：%s → %s", cur, exitName)
}

func mixedListen(opts Options) string {
	if opts.MixedListen != "" {
		return opts.MixedListen
	}
	return "127.0.0.1"
}

func ruleSetInterval(opts Options) string {
	if opts.RuleSetInterval != "" {
		return opts.RuleSetInterval
	}
	return "24h"
}

// dohParts splits a DoH URL into host and path for sing-box DNS
// server objects; unparsable values fall back to the default host.
func dohParts(rawURL, fallbackHost string) (string, string) {
	rawURL = strings.TrimSpace(rawURL)
	if rawURL == "" {
		return fallbackHost, "/dns-query"
	}
	rest := rawURL
	if i := strings.Index(rest, "://"); i >= 0 {
		rest = rest[i+3:]
	}
	host, path, _ := strings.Cut(rest, "/")
	if host == "" {
		return fallbackHost, "/dns-query"
	}
	if path == "" {
		return host, "/dns-query"
	}
	return host, "/" + path
}
