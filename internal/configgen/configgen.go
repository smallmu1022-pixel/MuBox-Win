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
	"net"
	"net/url"
	"strconv"
	"strings"

	"mubox-win/internal/node"
	"mubox-win/internal/rulevalidate"
)

// RuleSet is one remote rule set definition. Key is the settings
// key (geosite-cn/geoip-cn/geolocation-!cn/ads/private) the UI and
// settings.RuleSets use; Tag is the sing-box rule-set tag.
type RuleSet struct {
	Key    string
	Tag    string
	URL    string
	Action string // direct|proxy|reject
	Format string // binary|source; empty = binary (.srs)
}

// DefaultRuleSets mirrors the Android five: cn (geosite+geoip) and
// private direct, geolocation-!cn proxy, ads blocked. Remote .srs
// from SagerNet, refreshed every 24h by the kernel.
func DefaultRuleSets(enabled map[string]bool) []RuleSet {
	all := []struct {
		key string
		rs  RuleSet
	}{
		{"ads", RuleSet{Key: "ads", Tag: "geosite-category-ads-all", URL: "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-category-ads-all.srs", Action: "reject"}},
		{"private", RuleSet{Key: "private", Tag: "geosite-private", URL: "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-private.srs", Action: "direct"}},
		{"geosite-cn", RuleSet{Key: "geosite-cn", Tag: "geosite-cn", URL: "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-cn.srs", Action: "direct"}},
		{"geoip-cn", RuleSet{Key: "geoip-cn", Tag: "geoip-cn", URL: "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-cn.srs", Action: "direct"}},
		{"geolocation-!cn", RuleSet{Key: "geolocation-!cn", Tag: "geosite-geolocation-!cn", URL: "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-geolocation-!cn.srs", Action: "proxy"}},
	}
	var out []RuleSet
	for _, e := range all {
		if enabled == nil || enabled[e.key] {
			out = append(out, e.rs)
		}
	}
	return out
}

// rawGitHubPrefix is the origin prefix of every default rule-set URL.
const rawGitHubPrefix = "https://raw.githubusercontent.com/"

// DefaultDelayTestURL is the urltest/delay probe target used when
// Options.DelayTestURL is empty.
const DefaultDelayTestURL = "https://www.gstatic.com/generate_204"

// MirrorRuleSetURL rewrites a raw.githubusercontent.com rule-set URL
// through a GitHub mirror prefix, Android semantics:
//   - empty mirror or the origin prefix: URL unchanged;
//   - a jsDelivr mirror (prefix mentions jsdelivr):
//     https://raw.githubusercontent.com/{user}/{repo}/{branch}/{path}
//     becomes https://cdn.jsdelivr.net/gh/{user}/{repo}@{branch}/{path};
//   - any other mirror prefix replaces the origin prefix verbatim
//     (a missing trailing slash is added).
//
// Non-raw URLs and raw URLs too short to split into
// user/repo/branch/path are returned unchanged — never mangled.
func MirrorRuleSetURL(rawURL, mirror string) string {
	mirror = strings.TrimSpace(mirror)
	if mirror == "" || mirror == rawGitHubPrefix ||
		mirror == strings.TrimSuffix(rawGitHubPrefix, "/") {
		return rawURL
	}
	if !strings.HasPrefix(rawURL, rawGitHubPrefix) {
		return rawURL
	}
	rest := strings.TrimPrefix(rawURL, rawGitHubPrefix)
	if strings.Contains(strings.ToLower(mirror), "jsdelivr") {
		parts := strings.SplitN(rest, "/", 4)
		if len(parts) < 4 || parts[0] == "" || parts[1] == "" ||
			parts[2] == "" || parts[3] == "" {
			return rawURL
		}
		return "https://cdn.jsdelivr.net/gh/" + parts[0] + "/" + parts[1] +
			"@" + parts[2] + "/" + parts[3]
	}
	if !strings.HasSuffix(mirror, "/") {
		mirror += "/"
	}
	return mirror + rest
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
	// LogOutputPath, when set, sends kernel logs to this file
	// (running log on). Without it kernel logs go to stdout and
	// are lost in the GUI, so a SOCKS handshake failure left no
	// trace in the running log Liu exported.
	LogOutputPath string
	Smart         bool // false = global
	BlockQUIC     bool
	// Fronts are chain-proxy front nodes; empty = no chain. The exit
	// outbound detours through a urltest group of these fronts.
	Fronts []*node.Node
	// DirectProcesses go direct in smart mode (local IP).
	DirectProcesses []string
	// ProcessExits pin processes to specific exits in smart mode.
	ProcessExits []ProcessExit
	// RuleSets apply in smart mode only.
	RuleSets []RuleSet
	// RuleSetLocalPaths maps a rule-set tag to a locally downloaded
	// .srs file. A tag with a local path is generated as
	// {type:local, format:binary, path:...} so the kernel reads the
	// file the app downloaded (UpdateRuleSet) instead of fetching
	// remotely at startup; tags without one keep the remote
	// definition unchanged.
	RuleSetLocalPaths map[string]string
	// ServerIP overrides node server domains with pre-resolved IPs
	// (front IP cache), keyed by node name. TLS SNI is preserved.
	ServerIP map[string]string
	// ClashAPI enables the local clash_api controller used for traffic
	// counters and current-front display. Loopback only.
	ClashAPI bool
	// ClashSecret, when non-empty and ClashAPI is on, is written
	// as clash_api.secret: the loopback controller then requires
	// "Authorization: Bearer <secret>", so another local process
	// cannot read connections or switch the chain selector. The
	// app generates it per process start and never persists it.
	ClashSecret     string
	MixedListen     string // default 127.0.0.1; 0.0.0.0 when LAN allowed
	DefaultRule     string // smart-mode final: direct|proxy|reject
	BypassLAN       *bool  // nil = true (private IPs direct)
	LocalDNS        string // DoH URL for direct/bootstrap
	RemoteDNS       string // DoH URL via proxy
	DNSCache        *bool  // nil = true
	RuleSetInterval string // empty = omit update_interval (app scheduler owns auto-update)
	// ICMPEcho routes ICMP direct (允许 ICMP); off = no ICMP rule,
	// so ping follows the final outbound / default rule.
	ICMPEcho bool
	// GitHubMirror is the rule-set download mirror prefix; empty or
	// the raw.githubusercontent.com origin leaves URLs unchanged.
	GitHubMirror string
	// BackupDNSEnabled declares a backup-dns DoH server (detour
	// proxy). BackupDNS must then be a valid https DoH URL.
	BackupDNSEnabled bool
	BackupDNS        string
	// DNSStrategy: ipv4_only|ipv6_only, plus internal prefer_ipv4
	// (what 自动 resolves to: dual-stack IPv4+IPv6, v4 first;
	// 优先 IPv4/IPv6 UI options deleted, prefer_ipv6 rejected);
	// empty = ipv4_only. Applies to dns.strategy and the route
	// default_domain_resolver alike.
	DNSStrategy string
	// DelayTestURL is the front urltest probe URL; empty = gstatic
	// generate_204.
	DelayTestURL string
	// EffectiveRemoteDNS, when non-empty, replaces RemoteDNS as the
	// remote-dns server address. The app health check sets it to
	// the backup DNS when the primary remote DNS is failing; the
	// switch decision lives in the app layer, not here.
	EffectiveRemoteDNS string
	BlockProcesses     []string
	CustomRules        []CustomRule
	DNSTimeoutSec      int
	// TUN + throughput knobs (batch 3). Only the new sing-tun
	// stack exists: no "stack" field is ever written (the old
	// system stack option was deleted at Liu's direction).
	// TunMTU accepts 1280..1500 (manual档位 1280/1400/1500 or
	// an auto-probed value); 0/illegal = 1400, previous value.
	TunMTU int
	// TunStrictRoute writes strict_route:true. Default false:
	// Windows WFP strict routing blocked the core's own egress
	// on Liu's PC (2026-12-23); opt-in test档位 only.
	TunStrictRoute bool
	// TunUDPTimeoutSec -> udp_timeout (60|180|300|600;
	// 0/illegal = 300, the kernel 5m default).
	TunUDPTimeoutSec int
	// TunUDPNATMax -> udp_nat_max; 0 = omit (kernel auto
	// 4096..16384 by memory), else 4096|8192|16384.
	TunUDPNATMax int
	// TunUDPFiltering -> udp_filtering; udp_mapping is always
	// endpoint_independent. Illegal = endpoint_independent.
	TunUDPFiltering string
	// Hysteria2 congestion档位, filled only where the node
	// itself does not specify the field (node values win):
	// Hy2BBRProfile -> bbr_profile, Hy2Up/DownMbps ->
	// up_mbps/down_mbps (both >0 switches a bandwidth-less
	// node from BBR to Hysteria Brutal CC).
	Hy2BBRProfile string
	Hy2UpMbps     int
	Hy2DownMbps   int
}

// normalizeTunMTU bounds the TUN MTU: manual档位 and
// auto-probed values inside 1280..1500 pass, anything else
// falls back to 1400 (the previous hard-coded value).
func normalizeTunMTU(v int) int {
	if v >= 1280 && v <= 1500 {
		return v
	}
	return 1400
}

func normalizeUDPTimeoutSec(v int) int {
	switch v {
	case 60, 180, 600:
		return v
	default:
		return 300
	}
}

func normalizeUDPNATMax(v int) int {
	switch v {
	case 4096, 8192, 16384:
		return v
	default:
		return 0
	}
}

func normalizeUDPFiltering(v string) string {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "address_dependent", "address_and_port_dependent":
		return strings.ToLower(strings.TrimSpace(v))
	default:
		return "endpoint_independent"
	}
}

func normalizeHy2BBRProfile(v string) string {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "conservative", "standard", "aggressive":
		return strings.ToLower(strings.TrimSpace(v))
	default:
		return ""
	}
}

func clampHy2Mbps(v int) int {
	if v < 0 {
		return 0
	}
	if v > 10000 {
		return 10000
	}
	return v
}

// applyHy2Tuning fills the batch-3 HY2 congestion档位 into a
// hysteria2 outbound, only where the node itself left the
// field unset — a subscription/manual node value always wins
// over the global档位, and non-HY2 outbounds are untouched.
// bbr_profile is filled only when the final outbound carries
// no Brutal bandwidth: with up/down_mbps set the kernel uses
// Hysteria CC, so an inert bbr_profile would be a fake档位.
func applyHy2Tuning(n *node.Node, out map[string]any, opts Options) {
	if n == nil || n.Protocol != "hysteria2" {
		return
	}
	if _, has := out["up_mbps"]; !has {
		if up := clampHy2Mbps(opts.Hy2UpMbps); up > 0 {
			out["up_mbps"] = up
		}
	}
	if _, has := out["down_mbps"]; !has {
		if down := clampHy2Mbps(opts.Hy2DownMbps); down > 0 {
			out["down_mbps"] = down
		}
	}
	_, hasUp := out["up_mbps"]
	_, hasDown := out["down_mbps"]
	if !hasUp && !hasDown {
		if _, has := out["bbr_profile"]; !has {
			if profile := normalizeHy2BBRProfile(opts.Hy2BBRProfile); profile != "" {
				out["bbr_profile"] = profile
			}
		}
	}
}

// CustomRule mirrors settings.CustomRule (kept local to avoid import cycle).
type CustomRule struct {
	Type, Value, Outbound string
}

func outboundFor(n *node.Node, tag string, opts Options) map[string]any {
	out := n.Outbound(tag)
	applyHy2Tuning(n, out, opts)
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
	strategy := strings.ToLower(strings.TrimSpace(opts.DNSStrategy))
	if strategy == "" {
		strategy = "ipv4_only"
	}
	switch strategy {
	case "ipv4_only", "ipv6_only", "prefer_ipv4":
	default:
		return nil, fmt.Errorf("DNS 策略无效: %s（应为 ipv4_only/ipv6_only/prefer_ipv4(自动)）", opts.DNSStrategy)
	}
	// Backup / effective remote DNS are validated strictly: a typo
	// must surface here, not as a silently substituted resolver.
	var backupServer map[string]any
	if opts.BackupDNSEnabled {
		srv, err := dohServer("backup-dns", opts.BackupDNS, "proxy", dnsTimeout(opts.DNSTimeoutSec))
		if err != nil {
			return nil, fmt.Errorf("备用 DNS 地址无效: %s（须为 https DoH 地址，如 https://8.8.8.8/dns-query）", strings.TrimSpace(opts.BackupDNS))
		}
		backupServer = srv
	}
	var effectiveRemote map[string]any
	if strings.TrimSpace(opts.EffectiveRemoteDNS) != "" {
		srv, err := dohServer("remote-dns", opts.EffectiveRemoteDNS, "proxy", dnsTimeout(opts.DNSTimeoutSec))
		if err != nil {
			return nil, fmt.Errorf("有效远程 DNS 地址无效: %s（须为 https DoH 地址）", strings.TrimSpace(opts.EffectiveRemoteDNS))
		}
		effectiveRemote = srv
	}

	// Outbounds order is topological (Android expandDetourAutoGroups):
	// fronts and their urltest group MUST precede the exit owner.
	// sing-box creates/starts outbounds in list order; an exit listed
	// before its detour group dials through a not-yet-started group
	// and the chain fails / exit is wrong (Liu device report).
	// Single front detours directly to that front (no urltest),
	// matching Android single-select semantics.
	proxyOut := outboundFor(exit, "proxy", opts)
	outbounds := []map[string]any{}
	detourTag := ""
	if len(opts.Fronts) > 0 {
		var frontTags []string
		for i, f := range opts.Fronts {
			tag := fmt.Sprintf("front-%d", i)
			frontTags = append(frontTags, tag)
			frontOut := outboundFor(f, tag, opts)
			outbounds = append(outbounds, frontOut)
		}
		if len(frontTags) == 1 {
			detourTag = frontTags[0]
		} else {
			// Nested selector (Android v1.4.2 detour-sel): the exit
			// detours through a selector whose default member is the
			// urltest group. A urltest group is not a selector, so
			// when the first dials (remote DNS via proxy) pin to an
			// unchecked/broken front-0 before the initial urltest
			// check lands, nothing could move them — DNS exchange
			// timed out for 10s (mozilla.cloudflare-dns.com, Liu
			// 2026-12-23) while the group still showed the fronts.
			// The app chain probe now selects a working front-*
			// member on failure and returns to "front" (auto) after
			// a pin window.
			outbounds = append(outbounds, map[string]any{
				"type":                        "urltest",
				"tag":                         "front",
				"outbounds":                   frontTags,
				"url":                         delayTestURL(opts.DelayTestURL),
				"interval":                    "5m",
				"tolerance":                   50,
				"interrupt_exist_connections": false,
			})
			detourTag = "detour-sel"
			outbounds = append(outbounds, map[string]any{
				"type":      "selector",
				"tag":       "detour-sel",
				"outbounds": append([]string{"front"}, frontTags...),
				"default":   "front",
			})
		}
		proxyOut["detour"] = detourTag
	}
	outbounds = append(outbounds, proxyOut)

	exitTagByNode := map[*node.Node]string{}
	if opts.Smart {
		for _, pe := range opts.ProcessExits {
			if _, ok := exitTagByNode[pe.Node]; ok {
				continue
			}
			tag := fmt.Sprintf("exit-%d", len(exitTagByNode))
			exitTagByNode[pe.Node] = tag
			o := outboundFor(pe.Node, tag, opts)
			if detourTag != "" && pe.Node != exit {
				o["detour"] = detourTag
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
		tunIn := map[string]any{
			"type": "tun", "tag": "tun-in",
			// Stable unique adapter name: the sing-box default
			// (tun0) collides with other sing-box clients'
			// adapters/routes on the same PC, and a stale tun0
			// from a crashed session can leave auto_route
			// pointing at a dead adapter.
			// No "stack" field, ever: only the new sing-tun
			// stack remains (batch 3 deleted the old system
			// stack option). UDP NAT uses the real 1.14+ fields:
			// endpoint_independent_nat is a documented no-op
			// since 1.14, so mapping/filtering/timeout are
			// written explicitly instead of pretending it works.
			// strict_route defaults OFF on Windows: its WFP
			// filters block egress outside the TUN interface,
			// including the core's own bootstrap/node dials
			// when the exemption does not match — TUN then shows
			// connected while no webpage opens, even though the
			// same node works via system proxy (Liu 2026-12-23,
			// #87 still dead). It is an explicit opt-in档位
			// (TunStrictRoute) for leak testing, never a silent
			// new default. auto_route still captures the default
			// route and the hijack-dns rules below still own
			// DNS, so leak protection does not depend on it.
			"interface_name": "MuBox",
			"address":        []string{"172.19.0.1/30", "fd00::1/126"},
			"mtu":            normalizeTunMTU(opts.TunMTU),
			"auto_route":     true,
			"strict_route":   opts.TunStrictRoute,
			"udp_timeout":    fmt.Sprintf("%ds", normalizeUDPTimeoutSec(opts.TunUDPTimeoutSec)),
			"udp_mapping":    "endpoint_independent",
			"udp_filtering":  normalizeUDPFiltering(opts.TunUDPFiltering),
		}
		if natMax := normalizeUDPNATMax(opts.TunUDPNATMax); natMax > 0 {
			tunIn["udp_nat_max"] = natMax
		}
		inbounds = append([]map[string]any{tunIn}, inbounds...)
	}

	// Route rules. Order: DNS hijack first (leak prevention), sniff,
	// ICMP direct (when allowed), DoT reject, QUIC block, system
	// processes direct (when excluded), then smart-only user
	// process/rule-set rules, private direct, final proxy.
	rules := []map[string]any{
		{"inbound": []string{"tun-in"}, "port": 53, "action": "hijack-dns"},
		{"inbound": []string{"tun-in", "mixed-in"}, "action": "sniff", "timeout": "35ms", "sniffer": []string{"tls", "http", "quic"}},
		{"protocol": "dns", "action": "hijack-dns"},
	}
	if opts.ICMPEcho {
		// Android semantics: ICMP goes direct; without this rule it
		// follows the final outbound (proxy, or reject when the
		// smart default rule blocks).
		rules = append(rules, map[string]any{
			"network": []string{"icmp"}, "outbound": "direct",
		})
	}
	// MuBox's own HTTP (subscription pull, update check) goes
	// direct in both modes, ahead of every user rule. Connected
	// through TUN it would otherwise exit via the proxy node —
	// a datacenter/shared IP that airport WAFs 403 even with a
	// correct UA (Android retries direct on proxy 403; the app
	// process cannot bypass its own TUN, so the rule is the
	// equivalent). Core outbound dials never enter TUN inbound,
	// so node connections are unaffected.
	// The rule is scoped to tun-in ONLY: traffic the app sends
	// through the mixed inbound on purpose (health probe, chain
	// probe) must really traverse the proxy chain, otherwise a
	// dead SOCKS exit fake-passes as healthy (Liu log: chain
	// connected, SOCKS delay 503/504, nothing flagged it).
	rules = append(rules, map[string]any{
		"inbound": []string{"tun-in"},
		// The exe on disk is MuBox.exe; list both cases so the
		// self-direct rule matches whether the kernel's process
		// lookup preserves case or not.
		"process_name": []string{"MuBox.exe", "mubox.exe"}, "outbound": "direct",
	})
	rules = append(rules, map[string]any{"port": 853, "action": "reject"})
	if opts.BlockQUIC {
		rules = append(rules, map[string]any{"protocol": "quic", "action": "reject"})
	}
	var ruleSetDefs []map[string]any
	if opts.Smart {
		if len(opts.BlockProcesses) > 0 {
			rules = append(rules, map[string]any{
				"process_name": opts.BlockProcesses, "action": "reject",
			})
		}
		for _, cr := range opts.CustomRules {
			// Defense in depth: an invalid value that reached
			// generation (old settings file) is skipped, never
			// emitted for the kernel to reject the whole config.
			// Port parsing is strict ("80abc" is not 80).
			if rulevalidate.ValidateValue(cr.Type, cr.Value) != nil {
				continue
			}
			rule := map[string]any{}
			switch cr.Type {
			case "domain", "domain_suffix", "domain_keyword", "ip_cidr", "process_name":
				rule[cr.Type] = []string{cr.Value}
			case "port":
				p, err := rulevalidate.ParsePort(cr.Value)
				if err != nil {
					continue
				}
				rule["port"] = p
			default:
				continue
			}
			if cr.Outbound == "reject" {
				rule["action"] = "reject"
			} else if cr.Outbound == "direct" {
				rule["outbound"] = "direct"
			} else {
				rule["outbound"] = "proxy"
			}
			rules = append(rules, rule)
		}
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
			format := rs.Format
			if format != "source" {
				format = "binary"
			}
			if localPath := strings.TrimSpace(opts.RuleSetLocalPaths[rs.Tag]); localPath != "" {
				if strings.HasSuffix(strings.ToLower(localPath), ".json") {
					format = "source"
				}
				ruleSetDefs = append(ruleSetDefs, map[string]any{
					"type": "local", "tag": rs.Tag, "format": format,
					"path": localPath,
				})
			} else {
				def := map[string]any{
					"type": "remote", "tag": rs.Tag, "format": format,
					"url": MirrorRuleSetURL(rs.URL, opts.GitHubMirror), "download_detour": "proxy",
				}
				// Only carry update_interval when the caller
				// enabled automatic updates; empty means the
				// switch is off and the kernel must not
				// auto-update behind the user's back.
				if iv := strings.TrimSpace(opts.RuleSetInterval); iv != "" {
					def["update_interval"] = iv
				}
				ruleSetDefs = append(ruleSetDefs, def)
			}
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
	// Explicit AAAA interception for ipv4_only (the "auto"
	// strategy resolves to ipv4_only, see settings/dns_auto.go):
	// answer AAAA with an empty NOERROR before any other DNS
	// rule (incl. smart-mode geosite-cn direct) can route it.
	// dns.strategy=ipv4_only already makes the kernel client
	// reject AAAA, but that relies on the query reaching the
	// client with the default strategy; a first-position rule
	// is unconditional and visible in the running config, so
	// Windows never receives an IPv6 answer to steer Edge onto
	// a dead IPv6 egress (Liu log 2026-12-23, Edge retrying
	// [2620:1ec:33::11]:443). Empty NOERROR (not reject/drop)
	// makes the resolver fall back to the A answer immediately
	// instead of retrying. ipv6_only mirrors this for A.
	switch strategy {
	case "ipv4_only":
		dnsRules = append(dnsRules, map[string]any{
			"query_type": []string{"AAAA"}, "action": "predefined", "rcode": "NOERROR",
		})
	case "ipv6_only":
		dnsRules = append(dnsRules, map[string]any{
			"query_type": []string{"A"}, "action": "predefined", "rcode": "NOERROR",
		})
	}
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
	remoteServer := map[string]any{
		"type": "https", "tag": "remote-dns", "server": remoteHost, "path": remotePath,
		"detour": "proxy", "connect_timeout": dnsTimeout(opts.DNSTimeoutSec),
	}
	if !isIPLiteral(remoteHost) {
		// A domain remote-DoH host (e.g. mozilla.cloudflare-dns.com,
		// Liu's setting) must resolve through the IP-literal
		// bootstrap server, never through itself / the hijacked
		// system resolver inside TUN.
		remoteServer["domain_resolver"] = "dns-bootstrap"
	}
	if effectiveRemote != nil {
		// App health check switched remote DNS to the backup: the
		// remote-dns tag/final stay, only its address changes.
		remoteServer = effectiveRemote
	}
	// The bootstrap server must be dialable without any DNS: if
	// the configured local DoH host is a domain, bootstrap falls
	// back to the Ali IP literal and direct-dns resolves its
	// domain through bootstrap.
	bootstrapHost, bootstrapPath := localHost, localPath
	if !isIPLiteral(localHost) {
		bootstrapHost, bootstrapPath = "223.5.5.5", "/dns-query"
	}
	directServer := map[string]any{
		"type": "https", "tag": "direct-dns", "server": localHost, "path": localPath,
	}
	if !isIPLiteral(localHost) {
		directServer["domain_resolver"] = "dns-bootstrap"
	}
	dnsServers := []map[string]any{
		{"type": "https", "tag": "dns-bootstrap", "server": bootstrapHost, "path": bootstrapPath},
		remoteServer,
	}
	if backupServer != nil {
		dnsServers = append(dnsServers, backupServer)
	}
	dnsServers = append(dnsServers, directServer)
	dns := map[string]any{
		"servers": dnsServers,
		"final":   "remote-dns", "strategy": strategy,
		"disable_cache": opts.DNSCache != nil && !*opts.DNSCache, "timeout": dnsTimeout(opts.DNSTimeoutSec),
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
		"auto_detect_interface": true,
		// The resolver follows the same strategy as dns.strategy:
		// pinning it to ipv4_only would silently contradict an
		// ipv6_only setting for node-server domains (and break
		// v6-only node servers).
		"default_domain_resolver": map[string]any{"server": "dns-bootstrap", "strategy": strategy},
	}
	if len(ruleSetDefs) > 0 {
		route["rule_set"] = ruleSetDefs
	}

	experimental := map[string]any{
		"cache_file": map[string]any{"enabled": true, "store_fakeip": false},
	}
	if opts.ClashAPI {
		clashAPI := map[string]any{
			"external_controller": "127.0.0.1:9090",
		}
		if opts.ClashSecret != "" {
			clashAPI["secret"] = opts.ClashSecret
		}
		experimental["clash_api"] = clashAPI
	}

	config := map[string]any{
		"log":          logOptions(opts.LogLevel, opts.LogOutputPath),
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
	return GenerateDelayTestWithURL(nodes, clashPort, "")
}

// GenerateDelayTestWithURL is GenerateDelayTest with the user's
// delay-test URL (延迟测试地址). The probe URL itself never enters
// this config — clash_api receives it per request as the delay
// endpoint's url parameter (delay.Client.TestURL) — so the config
// bytes are identical for any valid URL. The parameter exists so
// the app passes its configured URL through one call site and an
// invalid URL fails here explicitly instead of timing out every
// node. Empty means DefaultDelayTestURL.
func GenerateDelayTestWithURL(nodes []*node.Node, clashPort int, testURL string) ([]byte, []string, error) {
	return GenerateDelayTestWithChain(nodes, clashPort, testURL, nil, nil)
}

// GenerateDelayTestWithChain additionally detours chain-exit nodes
// through their checked fronts (keyed by exit node name), so the
// measured delay is the real chained delay, not a direct dial to
// the exit (Liu: SOCKS exit showed 1257ms direct while the chain
// itself was fast). Fronts precede the exit outbound (topological
// order); single front detours directly, multiple via urltest.
// serverIP carries app-layer pre-resolved node/front server IPs
// (keyed by node name, SNI preserved): the delay core then never
// depends on its own bootstrap DoH dial, which the running TUN
// can capture and stall — every domain node timed out while the
// phone (local-DNS latency config + protected sockets) was fine.
func GenerateDelayTestWithChain(nodes []*node.Node, clashPort int, testURL string, chainFronts map[string][]*node.Node, serverIP map[string]string) ([]byte, []string, error) {
	return GenerateDelayTestWithChainLog(nodes, clashPort, testURL, chainFronts, serverIP, "")
}

// GenerateDelayTestWithChainLogSecret is
// GenerateDelayTestWithChainLog with a clash_api secret for the
// throwaway core and a caller-chosen mixed-inbound port, so
// concurrent/leftover cores never collide on fixed ports and no
// other local process can drive the delay controller. mixedPort
// <= 0 keeps DelayMixedPort.
func GenerateDelayTestWithChainLogSecret(nodes []*node.Node, clashPort, mixedPort int, testURL string, chainFronts map[string][]*node.Node, serverIP map[string]string, logOutputPath, secret string) ([]byte, []string, error) {
	return generateDelayTest(nodes, clashPort, mixedPort, testURL, chainFronts, serverIP, logOutputPath, secret)
}

// logOptions builds the kernel log block; output only when a path
// is given (running log on), otherwise stdout as before.
func logOptions(level, outputPath string) map[string]any {
	log := map[string]any{"level": level, "timestamp": true}
	if outputPath != "" {
		log["output"] = outputPath
	}
	return log
}

// GenerateDelayTestWithChainLog is GenerateDelayTestWithChain with
// kernel logs written to logOutputPath at info level, so a chain
// exit handshake failure (SOCKS auth/timeout) is visible in the
// running log instead of only clash_api 503/504.
func GenerateDelayTestWithChainLog(nodes []*node.Node, clashPort int, testURL string, chainFronts map[string][]*node.Node, serverIP map[string]string, logOutputPath string) ([]byte, []string, error) {
	return generateDelayTest(nodes, clashPort, DelayMixedPort, testURL, chainFronts, serverIP, logOutputPath, "")
}

func generateDelayTest(nodes []*node.Node, clashPort, mixedPort int, testURL string, chainFronts map[string][]*node.Node, serverIP map[string]string, logOutputPath, secret string) ([]byte, []string, error) {
	if mixedPort <= 0 {
		mixedPort = DelayMixedPort
	}
	if mixedPort > 65535 {
		return nil, nil, fmt.Errorf("延迟测试 mixed 端口无效: %d", mixedPort)
	}
	if u := strings.TrimSpace(testURL); u != "" {
		parsed, err := url.Parse(u)
		if err != nil || parsed.Host == "" ||
			(!strings.EqualFold(parsed.Scheme, "https") && !strings.EqualFold(parsed.Scheme, "http")) {
			return nil, nil, fmt.Errorf("延迟测试地址无效: %s", u)
		}
	}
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
		out := outboundFor(n, tag, Options{ServerIP: serverIP})
		if fronts := chainFronts[n.Name]; len(fronts) > 0 {
			var frontTags []string
			for j, f := range fronts {
				if f == nil || f == n {
					return nil, nil, fmt.Errorf("链式前置无效: %s", n.Name)
				}
				if f.Transport == "xhttp" || f.Transport == "splithttp" {
					return nil, nil, fmt.Errorf("Win 版不支持 XHTTP 前置: %s", f.Name)
				}
				ftag := fmt.Sprintf("test-%d-front-%d", i, j)
				frontTags = append(frontTags, ftag)
				outbounds = append(outbounds, outboundFor(f, ftag, Options{ServerIP: serverIP}))
			}
			if len(frontTags) == 1 {
				out["detour"] = frontTags[0]
			} else {
				// Nested selector like the main config: default is
				// the first checked front, urltest is a member.
				// Detouring straight into urltest made the first
				// clash delay dial depend on urltest history that
				// does not exist yet in a throwaway core (self-built
				// SOCKS/Vision chain delay stuck at 503/504 while
				// fronts TCP-pinged fine, Liu log 2026-12-23).
				gtag := fmt.Sprintf("test-%d-front", i)
				outbounds = append(outbounds, map[string]any{
					"type": "urltest", "tag": gtag, "outbounds": frontTags,
					"url": delayTestURL(testURL), "interval": "5m", "tolerance": 50,
					"interrupt_exist_connections": false,
				})
				stag := fmt.Sprintf("test-%d-front-sel", i)
				outbounds = append(outbounds, map[string]any{
					"type": "selector", "tag": stag,
					"outbounds": append([]string{frontTags[0], gtag}, frontTags[1:]...),
					"default":   frontTags[0],
				})
				out["detour"] = stag
			}
		}
		outbounds = append(outbounds, out)
	}
	outbounds = append(outbounds, map[string]any{"type": "direct", "tag": "direct"})

	// Android latency-config semantics: DNS final is the LOCAL
	// resolver, never a remote DoH detouring through a selector
	// node — one dead/slow first node must not poison probe-host
	// resolution for every node (all-timeout report, phone fine).
	dns := map[string]any{
		"servers": []map[string]any{
			{"type": "https", "tag": "dns-bootstrap", "server": "223.5.5.5", "path": "/dns-query"},
			{"type": "https", "tag": "direct-dns", "server": "223.5.5.5", "path": "/dns-query"},
		},
		"final": "direct-dns", "strategy": "ipv4_only",
		"disable_cache": false, "timeout": "10s",
	}

	config := map[string]any{
		"log": logOptions(delayLogLevel(logOutputPath), logOutputPath),
		"dns": dns,
		"inbounds": []map[string]any{{
			"type": "mixed", "tag": "mixed-in",
			"listen": "127.0.0.1", "listen_port": mixedPort, "reuse_addr": true,
		}},
		"outbounds": outbounds,
		"route": map[string]any{
			"rules": []map[string]any{
				{"inbound": []string{"mixed-in"}, "action": "sniff", "timeout": "35ms", "sniffer": []string{"tls", "http", "quic"}},
				{"protocol": "dns", "outbound": "direct"},
				{"port": 853, "action": "reject"},
			},
			"final":                   "direct",
			"auto_detect_interface":   true,
			"default_domain_resolver": map[string]any{"server": "dns-bootstrap", "strategy": "ipv4_only"},
		},
		"experimental": map[string]any{
			"cache_file": map[string]any{"enabled": false, "store_fakeip": false},
			"clash_api":  delayClashAPI(clashPort, secret),
		},
	}
	raw, err := json.MarshalIndent(config, "", "  ")
	if err != nil {
		return nil, nil, err
	}
	return raw, tags, nil
}

func delayClashAPI(clashPort int, secret string) map[string]any {
	m := map[string]any{
		"external_controller": fmt.Sprintf("127.0.0.1:%d", clashPort),
	}
	if secret != "" {
		m["secret"] = secret
	}
	return m
}

func delayLogLevel(logOutputPath string) string {
	if logOutputPath != "" {
		return "info"
	}
	return "warn"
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

func delayTestURL(raw string) string {
	if u := strings.TrimSpace(raw); u != "" {
		return u
	}
	return DefaultDelayTestURL
}

// dohServer builds a sing-box https DNS server object from a DoH
// URL, strictly: scheme must be https and a host must be present.
// Used for backup/effective DNS where a silent fallback would hide
// a misconfiguration; local/remote keep the lenient dohParts path.
func dohServer(tag, rawURL, detour, connectTimeout string) (map[string]any, error) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || !strings.EqualFold(u.Scheme, "https") || u.Hostname() == "" {
		return nil, fmt.Errorf("invalid DoH URL: %q", rawURL)
	}
	path := u.Path
	if path == "" {
		path = "/dns-query"
	}
	srv := map[string]any{
		"type": "https", "tag": tag, "server": u.Hostname(), "path": path,
		"connect_timeout": connectTimeout,
	}
	if detour != "" {
		srv["detour"] = detour
	}
	if !isIPLiteral(u.Hostname()) {
		srv["domain_resolver"] = "dns-bootstrap"
	}
	if p := u.Port(); p != "" {
		port, err := strconv.Atoi(p)
		if err != nil || port < 1 || port > 65535 {
			return nil, fmt.Errorf("invalid DoH port: %q", rawURL)
		}
		srv["server_port"] = port
	}
	return srv, nil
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

func dnsTimeout(sec int) string {
	switch sec {
	case 3, 5, 10, 20:
		return fmt.Sprintf("%ds", sec)
	}
	return "10s"
}

// isIPLiteral reports whether host is an IP literal (no DNS
// resolution needed before dialing it).
func isIPLiteral(host string) bool {
	return net.ParseIP(strings.Trim(host, "[]")) != nil
}
