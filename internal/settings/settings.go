// Package settings holds MuBox-Win user settings and resolves node
// references by name. A reference that no longer resolves (subscription
// renamed or deleted the node) is an explicit error, never a silent
// direct fallback — same semantics as Android.
package settings

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/url"
	"sort"
	"strings"

	"mubox-win/internal/node"
	"mubox-win/internal/rulevalidate"
)

const (
	ModeGlobal = "global"
	ModeSmart  = "smart"
)

// Defaults for the wiring-round settings. Default() and Normalize()
// share these so a fresh install and an upgraded settings file agree.
// Boolean defaults (BackupDNSEnabled=true, ICMPEcho=false,
// ICMPEcho=false) cannot be distinguished from an
// explicit false in an old file, so the app layer fills missing
// booleans from Default() when loading; Normalize never forces them.
const (
	DefaultLanguage         = "zh-CN"
	DefaultGitHubMirror     = "https://raw.githubusercontent.com/"
	DefaultSubUpdateTimeout = 30 // seconds, valid 1..120
	DefaultBackupDNS        = "https://8.8.8.8/dns-query"
	DefaultDNSStrategy      = "ipv4_only" // Liu 2026-12-23: 解析策略默认仅 IPv4
	DefaultDelayTestURL     = "https://www.gstatic.com/generate_204"
	LanguageZhCN            = "zh-CN"
	LanguageEnUS            = "en-US"
	// sing-box 1.15: sing-tun ships a new TCP/IP stack used when
	// the deprecated "stack" option is absent. Batch 3: only
	// the new stack remains — the old system stack
	// option/setting/code are deleted, and a stale tunStack
	// key in an old settings file is ignored on load (never
	// written back), so an old "system" value migrates to the
	// new stack without crashing.
	DefaultTunMTU        = 1400 // current TUN MTU
	DefaultTunUDPTimeout = 300  // seconds; kernel default udp_timeout 5m
	DefaultUDPFiltering  = "endpoint_independent"
	UDPFilteringEndpoint = "endpoint_independent"
	UDPFilteringAddress  = "address_dependent"
	UDPFilteringAddrPort = "address_and_port_dependent"
	Hy2BBRConservative   = "conservative"
	Hy2BBRStandard       = "standard"
	Hy2BBRAggressive     = "aggressive"
	MaxHy2Mbps           = 10000
	DNSStrategyAuto      = "auto"
	DNSStrategyIPv4Only  = "ipv4_only"
	DNSStrategyIPv6Only  = "ipv6_only"
)

// ProcessExit pins one process to a named exit node (smart mode only).
type ProcessExit struct {
	Process  string `json:"process"`
	NodeName string `json:"nodeName"`
}

// Settings is persisted as JSON in the per-user config directory.
// It is NOT part of backup (backup is nodes/subscriptions only).
type Settings struct {
	Mode        string   `json:"mode"` // global|smart
	ChainFronts []string `json:"chainFronts"`
	// ChainExit is the exit node ChainFronts belong to. Fronts apply
	// only to that exit; switching to another node must not inherit
	// the chain (Liu: 更换节点后无法启动). Empty = legacy, apply.
	ChainExit string `json:"chainExit"`
	// ChainFrontsByExit stores fronts PER exit node (Liu: SOCKS
	// chain失效 — editing VPS-Vision overwrote the single global
	// ChainExit/ChainFronts, so selecting UK-SOCKS afterwards
	// resolved no fronts and silently went direct). Legacy
	// ChainExit/ChainFronts mirror the last-edited exit and are
	// migrated into this map by Normalize.
	ChainFrontsByExit map[string][]string `json:"chainFrontsByExit"`
	DirectProcesses   []string            `json:"directProcesses"`
	// ManualProcesses: user-changed process rules; auto判定 never overwrites.
	ManualProcesses []string `json:"manualProcesses"`
	AutoDirectDone  bool     `json:"autoDirectDone"`
	// AutoDirectVersion: 2 = installed-app enumeration (not only
	// running processes); older settings re-run auto判定 once.
	AutoDirectVersion int             `json:"autoDirectVersion"`
	ProcessExits      []ProcessExit   `json:"processExits"`
	BlockQUIC         bool            `json:"blockQuic"`
	RuleSets          map[string]bool `json:"ruleSets"`
	RunningLog        bool            `json:"runningLog"` // default off
	// Android-layout settings (连接与启动/路由设置/DNS 设置/设置组).
	FollowSystem          bool   `json:"followSystem"`
	HideExitIP            bool   `json:"hideExitIp"`
	NodeSortMode          string `json:"nodeSortMode"` // delay|name|country|default
	NodeLayout            int    `json:"nodeLayout"`   // node list columns: 1|2|4 (Liu layout button)
	AutoConnect           bool   `json:"autoConnect"`
	CloseToTray           bool   `json:"closeToTray"`
	ProxyPort             int    `json:"proxyPort"`
	AllowLAN              bool   `json:"allowLan"`
	LatencyConcurrency    int    `json:"latencyConcurrency"`
	LatencyTimeout        int    `json:"latencyTimeout"` // ms
	DefaultRule           string `json:"defaultRule"`    // direct|proxy|reject
	BypassLAN             bool   `json:"bypassLan"`
	LocalDNS              string `json:"localDns"`
	RemoteDNS             string `json:"remoteDns"`
	DNSCache              bool   `json:"dnsCache"`
	RuleSetAutoUpdate     bool   `json:"ruleSetAutoUpdate"`
	RuleSetUpdateInterval int    `json:"ruleSetUpdateInterval"` // minutes
	AutoCheckUpdate       bool   `json:"autoCheckUpdate"`
	// Wiring-round settings (language/ICMP/mirror/backup DNS/...).
	Language            string `json:"language"` // zh-CN|en-US
	ICMPEcho            bool   `json:"icmpEcho"`
	GitHubMirror        string `json:"githubMirror"` // mirror prefix, default raw.githubusercontent.com
	SubUpdateTimeoutSec int    `json:"subUpdateTimeoutSec"`
	BackupDNSEnabled    bool   `json:"backupDnsEnabled"` // Android default on
	BackupDNS           string `json:"backupDns"`
	DNSStrategy         string `json:"dnsStrategy"` // auto|ipv4_only|ipv6_only
	DelayTestURL        string `json:"delayTestUrl"`
	// Alignment round (Android parity).
	TakeoverMode   string       `json:"takeoverMode"` // tun|proxy|system
	BlockProcesses []string     `json:"blockProcesses"`
	CustomRules    []CustomRule `json:"customRules"`
	DNSTimeoutSec  int          `json:"dnsTimeoutSec"` // 3|5|10|20
	AutoStart      bool         `json:"autoStart"`
	// AutoStartNoConnect: logon start via a highest-privilege
	// scheduled task (no UAC prompt), resident in tray, and never
	// auto-connect on that launch (Liu: 开机自启不连接). Implies
	// AutoStart; Normalize enforces the coupling.
	AutoStartNoConnect bool `json:"autoStartNoConnect"`
	StartMinimized     bool `json:"startMinimized"`
	// Remaining-projects round.
	CustomRuleSets     []CustomRuleSet `json:"customRuleSets"`
	Combos             []Combo         `json:"combos"`
	ActiveCombo        string          `json:"activeCombo"`
	FailoverEnabled    bool            `json:"failoverEnabled"`
	FailoverCandidates []string        `json:"failoverCandidates"`
	HealthIntervalSec  int             `json:"healthIntervalSec"`
	CollapsedGroups    []string        `json:"collapsedGroups"`
	// MergedSubscriptions: sidebar toggle (default off, existing
	// behaviour unchanged). On = node page gains a 合并机场 group
	// pooling every subscription group's nodes; chain-front
	// candidates gain the same merged view. Display only — nodes,
	// groups and subscription updates stay per-group.
	MergedSubscriptions bool `json:"mergedSubscriptions"`
	// TUN + throughput knobs (batch 3). Every default equals
	// the previous hard-coded behaviour exactly; each knob is
	// an opt-in A/B档位 and needs a reconnect to take effect.
	// TunMTU 1280|1400|1500 manual档位; TunMTUAuto probes the
	// physical interface MTU at connect time instead (default
	// OFF, fallback 1400, manual档位 untouched).
	TunMTU     int  `json:"tunMtu"` // 1280|1400|1500
	TunMTUAuto bool `json:"tunMtuAuto"`
	// TunStrictRoute writes strict_route:true (Windows WFP
	// anti-leak). Default OFF: on Liu's PC it blocked the
	// core's own egress (2026-12-23, connected but no
	// webpage), so it stays an explicit opt-in test档位,
	// never a new default.
	TunStrictRoute bool `json:"tunStrictRoute"`
	// TunUDPTimeoutSec is the TUN UDP NAT expiration
	// (udp_timeout): 60|180|300|600, default 300 = kernel 5m.
	TunUDPTimeoutSec int `json:"tunUdpTimeoutSec"`
	// TunUDPNATMax caps UDP NAT sessions (udp_nat_max);
	// 0 = kernel auto (4096..16384 by memory), else
	// 4096|8192|16384.
	TunUDPNATMax int `json:"tunUdpNatMax"`
	// TunUDPFiltering is udp_filtering; udp_mapping stays
	// endpoint_independent always (the old
	// endpoint_independent_nat flag is a no-op since 1.14).
	TunUDPFiltering string `json:"tunUdpFiltering"`
	// Hysteria2 congestion档位, applied only where the node
	// itself does not specify the field (node values win).
	// Hy2BBRProfile "" = node/kernel default (standard);
	// Hy2Up/DownMbps 0 = node value / BBR (setting both >0
	// switches nodes without bandwidth to Hysteria Brutal CC).
	Hy2BBRProfile string `json:"hy2BbrProfile"`
	Hy2UpMbps     int    `json:"hy2UpMbps"`
	Hy2DownMbps   int    `json:"hy2DownMbps"`
}

// CustomRuleSet is a user-added remote rule set (规则集中心).
type CustomRuleSet struct {
	Name    string `json:"name"`
	URL     string `json:"url"`
	Action  string `json:"action"` // direct|proxy|reject
	Enabled bool   `json:"enabled"`
}

// CustomRuleSetTag is the sing-box tag (and local file stem) for a
// custom rule set: a readable slug plus a short hash of the exact
// name. The slug alone collided — "a b" and "a-b" both became
// custom-a-b, and a Chinese-only name became plain "custom", so
// two sets silently shared one tag and one downloaded file. The
// hash suffix keeps distinct names on distinct tags/files while
// the same name always maps to the same tag.
func CustomRuleSetTag(name string) string {
	name = strings.TrimSpace(name)
	sum := sha256.Sum256([]byte(name))
	hash := hex.EncodeToString(sum[:])[:8]
	var b strings.Builder
	for _, r := range strings.ToLower(name) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteRune('-')
		}
	}
	slug := strings.Trim(b.String(), "-")
	if len(slug) > 32 {
		slug = strings.Trim(slug[:32], "-")
	}
	if slug == "" {
		return "custom-" + hash
	}
	return "custom-" + slug + "-" + hash
}

// LegacyCustomRuleSetTag is the pre-hash slug-only tag, kept so a
// file downloaded by an older build is still found (and used)
// until the next update writes the hashed name.
func LegacyCustomRuleSetTag(name string) string {
	var b strings.Builder
	b.WriteString("custom-")
	for _, r := range strings.ToLower(strings.TrimSpace(name)) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteRune('-')
		}
	}
	return strings.Trim(b.String(), "-")
}

// Combo is a custom combination config: exit + chain fronts + mode.
type Combo struct {
	Name     string   `json:"name"`
	ExitNode string   `json:"exitNode"`
	Fronts   []string `json:"fronts"`
	Mode     string   `json:"mode"` // smart|global
}

// CustomRule is one user routing rule (smart mode): Type is
// domain|domain_suffix|domain_keyword|ip_cidr|port|process_name,
// Outbound is direct|proxy|reject.
type CustomRule struct {
	Type     string `json:"type"`
	Value    string `json:"value"`
	Outbound string `json:"outbound"`
}

// ValidateCustomRules checks every custom routing rule value
// for save-time rejection: the first invalid rule is reported
// with its 1-based position so the user can fix that line
// instead of discovering it as a kernel connect failure.
// Completely empty entries are ignored (Normalize drops them).
func ValidateCustomRules(rules []CustomRule) error {
	for i, r := range rules {
		typ := strings.ToLower(strings.TrimSpace(r.Type))
		value := strings.TrimSpace(r.Value)
		if typ == "" && value == "" {
			continue
		}
		if err := rulevalidate.ValidateValue(typ, value); err != nil {
			return fmt.Errorf("第 %d 条自定义规则（%s:%s）无效：%w", i+1, typ, value, err)
		}
	}
	return nil
}

// Default mirrors Android defaults: global mode, QUIC blocked, all five
// rule sets on, running log off.
func Default() Settings {
	return Settings{
		Mode:      ModeSmart, // Android default: 智能分流
		BlockQUIC: true,
		RuleSets: map[string]bool{
			"geosite-cn": true, "geoip-cn": true, "cn": true,
			"private": true, "geolocation-!cn": true, "ads": true,
		},
		FollowSystem: true, CloseToTray: true, NodeSortMode: "default", NodeLayout: 2,
		ProxyPort: 2080, LatencyConcurrency: 5, LatencyTimeout: 5000,
		DefaultRule: "proxy", BypassLAN: true,
		LocalDNS:  "https://223.5.5.5/dns-query",
		RemoteDNS: "https://1.1.1.1/dns-query",
		DNSCache:  true, RuleSetAutoUpdate: true,
		RuleSetUpdateInterval: 1440, AutoCheckUpdate: true,
		Language: DefaultLanguage, ICMPEcho: false,
		GitHubMirror: DefaultGitHubMirror, SubUpdateTimeoutSec: DefaultSubUpdateTimeout,
		BackupDNSEnabled: true, BackupDNS: DefaultBackupDNS,
		DNSStrategy:  DefaultDNSStrategy,
		DelayTestURL: DefaultDelayTestURL,
		TakeoverMode: "tun", DNSTimeoutSec: 10,
		TunMTU: DefaultTunMTU, TunUDPTimeoutSec: DefaultTunUDPTimeout,
		TunUDPFiltering: DefaultUDPFiltering,
	}
}

// Clone returns a deep copy: every slice and map (including
// nested Combo.Fronts and ChainFrontsByExit values) is copied, so
// a caller mutating the returned settings — the frontend object
// behind GetSettings, or a SaveSettings argument — can never
// alias or corrupt the app's live settings.
func (s Settings) Clone() Settings {
	out := s
	out.ChainFronts = append([]string(nil), s.ChainFronts...)
	if s.ChainFrontsByExit != nil {
		out.ChainFrontsByExit = make(map[string][]string, len(s.ChainFrontsByExit))
		for k, v := range s.ChainFrontsByExit {
			out.ChainFrontsByExit[k] = append([]string(nil), v...)
		}
	}
	out.DirectProcesses = append([]string(nil), s.DirectProcesses...)
	out.ManualProcesses = append([]string(nil), s.ManualProcesses...)
	out.ProcessExits = append([]ProcessExit(nil), s.ProcessExits...)
	if s.RuleSets != nil {
		out.RuleSets = make(map[string]bool, len(s.RuleSets))
		for k, v := range s.RuleSets {
			out.RuleSets[k] = v
		}
	}
	out.BlockProcesses = append([]string(nil), s.BlockProcesses...)
	out.CustomRules = append([]CustomRule(nil), s.CustomRules...)
	out.CustomRuleSets = append([]CustomRuleSet(nil), s.CustomRuleSets...)
	if s.Combos != nil {
		out.Combos = make([]Combo, len(s.Combos))
		for i, c := range s.Combos {
			c.Fronts = append([]string(nil), c.Fronts...)
			out.Combos[i] = c
		}
	}
	out.FailoverCandidates = append([]string(nil), s.FailoverCandidates...)
	out.CollapsedGroups = append([]string(nil), s.CollapsedGroups...)
	return out
}

// Normalize fills defaults for zero values from older files and
// canonicalises process names (trimmed, lower-cased, de-duplicated).
func (s *Settings) Normalize() {
	if s.AutoStartNoConnect {
		s.AutoStart = true // 开机自启不连接 implies 开机自启
	}
	if s.Mode != ModeSmart {
		s.Mode = ModeGlobal
	}
	if s.RuleSets == nil {
		s.RuleSets = Default().RuleSets
	}
	// Legacy "cn" key covered geosite-cn+geoip-cn together.
	if v, ok := s.RuleSets["cn"]; ok {
		if _, has := s.RuleSets["geosite-cn"]; !has {
			s.RuleSets["geosite-cn"] = v
		}
		if _, has := s.RuleSets["geoip-cn"]; !has {
			s.RuleSets["geoip-cn"] = v
		}
	}
	if s.ProxyPort < 1 || s.ProxyPort > 65535 {
		s.ProxyPort = 2080
	}
	if s.LatencyConcurrency < 1 {
		s.LatencyConcurrency = 5
	}
	if s.LatencyConcurrency > 20 {
		s.LatencyConcurrency = 20
	}
	if s.LatencyTimeout < 500 {
		s.LatencyTimeout = 5000
	}
	if s.LatencyTimeout > 30000 { // core delay endpoint int16 bound
		s.LatencyTimeout = 30000
	}
	if s.DefaultRule != "direct" && s.DefaultRule != "reject" {
		s.DefaultRule = "proxy"
	}
	switch s.NodeSortMode {
	case "delay", "name", "country", "default":
	default:
		s.NodeSortMode = "default"
	}
	switch s.NodeLayout {
	case 1, 2, 4:
	default:
		s.NodeLayout = 2
	}
	if s.LocalDNS == "" {
		s.LocalDNS = "https://223.5.5.5/dns-query"
	}
	if s.RemoteDNS == "" {
		s.RemoteDNS = "https://1.1.1.1/dns-query"
	}
	if s.RuleSetUpdateInterval <= 0 {
		s.RuleSetUpdateInterval = 1440
	} else if s.RuleSetUpdateInterval < 15 {
		// Clamp to the minimum instead of silently resetting to
		// 1440: a user testing with e.g. 5 minutes must see 15
		// after restart, not the default (Liu 2026-12-27).
		s.RuleSetUpdateInterval = 15
	}
	// Wiring-round fields. Booleans are left alone here: an old file
	// missing backupDnsEnabled reads as false, indistinguishable
	// from an explicit off, so the app layer fills missing booleans
	// from Default() at load time instead of Normalize forcing them.
	s.Language = strings.TrimSpace(s.Language)
	if s.Language != LanguageZhCN && s.Language != LanguageEnUS && s.Language != "auto" {
		s.Language = DefaultLanguage
	}
	s.GitHubMirror = normalizeMirror(s.GitHubMirror)
	if s.SubUpdateTimeoutSec <= 0 {
		s.SubUpdateTimeoutSec = DefaultSubUpdateTimeout
	} else if s.SubUpdateTimeoutSec > 120 {
		s.SubUpdateTimeoutSec = 120
	}
	// An invalid non-empty backup DNS is kept, not silently reset:
	// configgen.Generate rejects it explicitly when enabled, so the
	// user sees their typo instead of a silent 8.8.8.8 substitution.
	s.BackupDNS = strings.TrimSpace(s.BackupDNS)
	if s.BackupDNS == "" {
		s.BackupDNS = DefaultBackupDNS
	}
	s.DNSStrategy = strings.ToLower(strings.TrimSpace(s.DNSStrategy))
	switch s.DNSStrategy {
	case DNSStrategyAuto, DNSStrategyIPv4Only, DNSStrategyIPv6Only:
	default:
		s.DNSStrategy = DefaultDNSStrategy
	}
	s.DelayTestURL = strings.TrimSpace(s.DelayTestURL)
	if !validHTTPURL(s.DelayTestURL) {
		s.DelayTestURL = DefaultDelayTestURL
	}
	switch s.TakeoverMode {
	case "tun", "proxy", "system":
	default:
		s.TakeoverMode = "tun"
	}
	// TUN/throughput knobs: old files lack the fields (zero
	// values; a stale tunStack key is simply not a field any
	// more) and any illegal value falls back to the previous
	// hard-coded behaviour, never to an untested档位.
	switch s.TunMTU {
	case 1280, 1400, 1500:
	default:
		s.TunMTU = DefaultTunMTU
	}
	switch s.TunUDPTimeoutSec {
	case 60, 180, 300, 600:
	default:
		s.TunUDPTimeoutSec = DefaultTunUDPTimeout
	}
	switch s.TunUDPNATMax {
	case 0, 4096, 8192, 16384:
	default:
		s.TunUDPNATMax = 0
	}
	s.TunUDPFiltering = strings.ToLower(strings.TrimSpace(s.TunUDPFiltering))
	switch s.TunUDPFiltering {
	case UDPFilteringEndpoint, UDPFilteringAddress, UDPFilteringAddrPort:
	default:
		s.TunUDPFiltering = DefaultUDPFiltering
	}
	s.Hy2BBRProfile = strings.ToLower(strings.TrimSpace(s.Hy2BBRProfile))
	switch s.Hy2BBRProfile {
	case "", Hy2BBRConservative, Hy2BBRStandard, Hy2BBRAggressive:
	default:
		s.Hy2BBRProfile = ""
	}
	s.Hy2UpMbps = clampHy2Mbps(s.Hy2UpMbps)
	s.Hy2DownMbps = clampHy2Mbps(s.Hy2DownMbps)
	switch s.DNSTimeoutSec {
	case 3, 5, 10, 20:
	default:
		s.DNSTimeoutSec = 10
	}
	if s.HealthIntervalSec < 10 || s.HealthIntervalSec > 3600 {
		s.HealthIntervalSec = 60
	}
	// Custom rule sets: valid http(s) URL, known action, unique
	// name and unique tag. A tag collision (or a name differing
	// only by case) would make two sets share one sing-box tag
	// and one local file, so the later entry is dropped here;
	// SaveCustomRuleSet rejects it explicitly at save time.
	{
		seen := map[string]bool{}
		seenTag := map[string]bool{}
		out := s.CustomRuleSets[:0]
		for _, r := range s.CustomRuleSets {
			r.Name = strings.TrimSpace(r.Name)
			r.URL = strings.TrimSpace(r.URL)
			r.Action = strings.ToLower(strings.TrimSpace(r.Action))
			tag := CustomRuleSetTag(r.Name)
			if r.Name == "" || seen[strings.ToLower(r.Name)] || seenTag[tag] || !validHTTPURL(r.URL) {
				continue
			}
			seenTag[tag] = true
			if r.Action != "direct" && r.Action != "reject" {
				r.Action = "proxy"
			}
			seen[strings.ToLower(r.Name)] = true
			out = append(out, r)
		}
		s.CustomRuleSets = out
	}
	{
		seen := map[string]bool{}
		out := s.Combos[:0]
		for _, c := range s.Combos {
			c.Name = strings.TrimSpace(c.Name)
			c.ExitNode = strings.TrimSpace(c.ExitNode)
			if c.Name == "" || c.ExitNode == "" || seen[c.Name] {
				continue
			}
			if c.Mode != ModeGlobal {
				c.Mode = ModeSmart
			}
			seenF := map[string]bool{}
			fronts := c.Fronts[:0]
			for _, f := range c.Fronts {
				f = strings.TrimSpace(f)
				if f == "" || f == c.ExitNode || seenF[f] {
					continue
				}
				seenF[f] = true
				fronts = append(fronts, f)
			}
			c.Fronts = fronts
			seen[c.Name] = true
			out = append(out, c)
		}
		s.Combos = out
		if !seen[s.ActiveCombo] {
			s.ActiveCombo = ""
		}
	}
	s.CollapsedGroups = normalizeNames(s.CollapsedGroups)
	s.FailoverCandidates = normalizeNames(s.FailoverCandidates)
	s.BlockProcesses = normalizeProcesses(s.BlockProcesses)
	rules := s.CustomRules[:0]
	for _, r := range s.CustomRules {
		r.Type = strings.ToLower(strings.TrimSpace(r.Type))
		r.Value = strings.TrimSpace(r.Value)
		r.Outbound = strings.ToLower(strings.TrimSpace(r.Outbound))
		switch r.Type {
		case "domain", "domain_suffix", "domain_keyword", "ip_cidr", "port", "process_name":
		default:
			continue
		}
		if r.Value == "" {
			continue
		}
		// A value the kernel would reject (bad CIDR/domain/port
		// from an old settings file) is dropped here so it
		// cannot drag the whole connection down; saving a new
		// one is rejected explicitly by ValidateCustomRules.
		if rulevalidate.ValidateValue(r.Type, r.Value) != nil {
			continue
		}
		if r.Outbound != "direct" && r.Outbound != "reject" {
			r.Outbound = "proxy"
		}
		rules = append(rules, r)
	}
	s.CustomRules = rules
	s.DirectProcesses = normalizeProcesses(s.DirectProcesses)
	s.ManualProcesses = normalizeProcesses(s.ManualProcesses)
	seen := map[string]bool{}
	exits := s.ProcessExits[:0]
	for _, e := range s.ProcessExits {
		e.Process = normalizeProcess(e.Process)
		e.NodeName = strings.TrimSpace(e.NodeName)
		if e.Process == "" || e.NodeName == "" || seen[e.Process] {
			continue
		}
		seen[e.Process] = true
		exits = append(exits, e)
	}
	s.ProcessExits = exits
	s.ChainFronts = normalizeNames(s.ChainFronts)
	s.ChainExit = strings.TrimSpace(s.ChainExit)
	if s.ChainFrontsByExit == nil {
		s.ChainFrontsByExit = map[string][]string{}
	}
	for exit, fronts := range s.ChainFrontsByExit {
		exit = strings.TrimSpace(exit)
		clean := normalizeNames(fronts)
		// An exit never fronts itself.
		kept := clean[:0]
		for _, f := range clean {
			if f != exit {
				kept = append(kept, f)
			}
		}
		if exit == "" || len(kept) == 0 {
			delete(s.ChainFrontsByExit, exit)
			continue
		}
		s.ChainFrontsByExit[exit] = kept
	}
	// Migrate the legacy single-exit chain into the per-exit map.
	if s.ChainExit != "" && len(s.ChainFronts) > 0 {
		if _, ok := s.ChainFrontsByExit[s.ChainExit]; !ok {
			s.ChainFrontsByExit[s.ChainExit] = append([]string(nil), s.ChainFronts...)
		}
	}
}

// EffectiveTunMTU returns the whitelisted manual TUN MTU.
func (s Settings) EffectiveTunMTU() int {
	switch s.TunMTU {
	case 1280, 1500:
		return s.TunMTU
	default:
		return DefaultTunMTU
	}
}

// EffectiveTunUDPTimeoutSec returns the whitelisted UDP NAT
// timeout even when Normalize has not run.
func (s Settings) EffectiveTunUDPTimeoutSec() int {
	switch s.TunUDPTimeoutSec {
	case 60, 180, 600:
		return s.TunUDPTimeoutSec
	default:
		return DefaultTunUDPTimeout
	}
}

// EffectiveTunUDPNATMax returns the whitelisted NAT session cap
// (0 = kernel auto).
func (s Settings) EffectiveTunUDPNATMax() int {
	switch s.TunUDPNATMax {
	case 4096, 8192, 16384:
		return s.TunUDPNATMax
	default:
		return 0
	}
}

// EffectiveTunUDPFiltering returns the whitelisted UDP NAT
// filtering behaviour.
func (s Settings) EffectiveTunUDPFiltering() string {
	switch strings.ToLower(strings.TrimSpace(s.TunUDPFiltering)) {
	case UDPFilteringAddress, UDPFilteringAddrPort:
		return strings.ToLower(strings.TrimSpace(s.TunUDPFiltering))
	default:
		return DefaultUDPFiltering
	}
}

// EffectiveHy2BBRProfile returns the whitelisted HY2 BBR
// profile ("" = node/kernel default).
func (s Settings) EffectiveHy2BBRProfile() string {
	switch strings.ToLower(strings.TrimSpace(s.Hy2BBRProfile)) {
	case Hy2BBRConservative, Hy2BBRStandard, Hy2BBRAggressive:
		return strings.ToLower(strings.TrimSpace(s.Hy2BBRProfile))
	default:
		return ""
	}
}

func clampHy2Mbps(v int) int {
	if v < 0 {
		return 0
	}
	if v > MaxHy2Mbps {
		return MaxHy2Mbps
	}
	return v
}

// EffectiveHy2UpMbps / EffectiveHy2DownMbps return the clamped
// HY2 bandwidth档位 (0 = node value / BBR).
func (s Settings) EffectiveHy2UpMbps() int   { return clampHy2Mbps(s.Hy2UpMbps) }
func (s Settings) EffectiveHy2DownMbps() int { return clampHy2Mbps(s.Hy2DownMbps) }

// FrontNamesFor returns the saved chain fronts for one exit node.
func (s Settings) FrontNamesFor(exitName string) []string {
	if fronts, ok := s.ChainFrontsByExit[exitName]; ok {
		return append([]string(nil), fronts...)
	}
	if s.ChainExit == exitName || s.ChainExit == "" {
		// Legacy settings not yet normalized/migrated; empty
		// ChainExit historically applied to the selected exit.
		return append([]string(nil), s.ChainFronts...)
	}
	return nil
}

// SetChainFronts saves fronts for one exit without touching any
// other exit's chain; legacy fields mirror this exit.
func (s *Settings) SetChainFronts(exitName string, fronts []string) {
	if s.ChainFrontsByExit == nil {
		s.ChainFrontsByExit = map[string][]string{}
	}
	clean := normalizeNames(fronts)
	if len(clean) == 0 {
		delete(s.ChainFrontsByExit, exitName)
	} else {
		s.ChainFrontsByExit[exitName] = clean
	}
	s.ChainExit = exitName
	s.ChainFronts = clean
}

// RenameChainNode follows a node rename in every exit's fronts,
// the per-exit map key, and the legacy mirror.
func (s *Settings) RenameChainNode(oldName, newName string) {
	if s.ChainFrontsByExit != nil {
		if fronts, ok := s.ChainFrontsByExit[oldName]; ok {
			delete(s.ChainFrontsByExit, oldName)
			s.ChainFrontsByExit[newName] = fronts
		}
		for exit, fronts := range s.ChainFrontsByExit {
			for i, f := range fronts {
				if f == oldName {
					fronts[i] = newName
				}
			}
			s.ChainFrontsByExit[exit] = fronts
		}
	}
	for i, f := range s.ChainFronts {
		if f == oldName {
			s.ChainFronts[i] = newName
		}
	}
	if s.ChainExit == oldName {
		s.ChainExit = newName
	}
}

// normalizeMirror canonicalises a GitHub mirror prefix: empty or
// host-less values fall back to the origin, a missing scheme gets
// https://, and the prefix always ends with "/" so it can replace
// "https://raw.githubusercontent.com/" directly.
func normalizeMirror(m string) string {
	m = strings.TrimSpace(m)
	if m == "" {
		return DefaultGitHubMirror
	}
	if !strings.Contains(m, "://") {
		m = "https://" + m
	}
	u, err := url.Parse(m)
	if err != nil || u.Host == "" ||
		(!strings.EqualFold(u.Scheme, "https") && !strings.EqualFold(u.Scheme, "http")) {
		return DefaultGitHubMirror
	}
	if !strings.HasSuffix(m, "/") {
		m += "/"
	}
	return m
}

func validHTTPURL(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && u.Host != "" &&
		(strings.EqualFold(u.Scheme, "https") || strings.EqualFold(u.Scheme, "http"))
}

func normalizeNames(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, v := range in {
		v = strings.TrimSpace(v)
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	return out
}

func normalizeProcess(p string) string {
	return strings.ToLower(strings.TrimSpace(p))
}

func normalizeProcesses(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, p := range in {
		p = normalizeProcess(p)
		if p == "" || seen[p] {
			continue
		}
		seen[p] = true
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

// FindNode resolves a node by exact name. Duplicate names are an error:
// guessing would silently route through the wrong exit.
func FindNode(nodes []*node.Node, name string) (*node.Node, error) {
	var found *node.Node
	for _, n := range nodes {
		if n.Name == name {
			if found != nil {
				return nil, fmt.Errorf("节点名重复，无法确定引用: %s（请改名或删除重复节点）", name)
			}
			found = n
		}
	}
	if found == nil {
		return nil, fmt.Errorf("引用的节点不存在: %s（订阅改名/删除后需重新选择，不会静默直连）", name)
	}
	return found, nil
}

// FindNodeRef resolves a stored node reference: new fingerprint
// ID first, then legacy sha256(Raw) ID, then legacy display name.
// Fingerprint matches are exact identity — the same node listed by
// two airports shares one fingerprint and resolves to the first
// copy (identical parameters). A name matching several different
// nodes is an error, never a guess.
func FindNodeRef(nodes []*node.Node, ref string) (*node.Node, error) {
	ref = strings.TrimSpace(ref)
	for _, n := range nodes {
		if ref != "" && ref == n.ID() {
			return n, nil
		}
	}
	for _, n := range nodes {
		if ref != "" && ref == n.LegacyID() {
			return n, nil
		}
	}
	return FindNode(nodes, ref)
}

// MigrateChainFrontRefs rewrites stored chain-front references
// (legacy names or legacy IDs) to new fingerprint IDs, in place,
// across the per-exit map, the legacy mirror and combos. Entries
// that no longer resolve are kept verbatim so connect still errors
// explicitly instead of silently dropping a checked front.
// Returns how many references were rewritten and how many of the
// total still resolve (勾选保留数 for the update log).
func (s *Settings) MigrateChainFrontRefs(nodes []*node.Node) (rewritten, kept, total int) {
	migrate := func(refs []string) []string {
		out := refs[:0]
		seen := map[string]bool{}
		for _, ref := range refs {
			total++
			next := ref
			if n, err := FindNodeRef(nodes, ref); err == nil {
				next = n.ID()
				kept++
				if next != ref {
					rewritten++
				}
			}
			if seen[next] {
				continue
			}
			seen[next] = true
			out = append(out, next)
		}
		return out
	}
	for exit, fronts := range s.ChainFrontsByExit {
		s.ChainFrontsByExit[exit] = migrate(append([]string(nil), fronts...))
	}
	s.ChainFronts = migrate(append([]string(nil), s.ChainFronts...))
	for i := range s.Combos {
		s.Combos[i].Fronts = migrate(append([]string(nil), s.Combos[i].Fronts...))
	}
	return rewritten, kept, total
}

// MigrateRefsByPairing rewrites stored references after a
// subscription update changed node parameters (and therefore
// fingerprints): pairing maps old fingerprint ID -> new fingerprint
// ID for unambiguously paired nodes (node.DiffSubscription), and
// renames maps old display name -> new display name. Every holder
// is covered — per-exit front lists and their exit-name keys, the
// legacy mirror, combos (fronts and exit name), process pinned
// exits and failover candidates — because a holder left behind
// breaks the chain exactly like a missing front. References not in
// the maps are kept verbatim so genuinely removed nodes still
// surface as stale references instead of being silently dropped or
// guessed onto another node. Returns how many references moved
// (the legacy mirror is rewritten but not counted: it duplicates
// the per-exit entry).
func (s *Settings) MigrateRefsByPairing(pairing, renames map[string]string) int {
	if len(pairing) == 0 && len(renames) == 0 {
		return 0
	}
	migrated := 0
	rewriteFronts := func(refs []string, count bool) []string {
		out := make([]string, 0, len(refs))
		seen := map[string]bool{}
		for _, ref := range refs {
			next := ref
			if nid, ok := pairing[strings.TrimSpace(ref)]; ok && nid != "" {
				next = nid
				if count && next != ref {
					migrated++
				}
			}
			if seen[next] {
				continue
			}
			seen[next] = true
			out = append(out, next)
		}
		return out
	}
	if len(s.ChainFrontsByExit) > 0 {
		next := make(map[string][]string, len(s.ChainFrontsByExit))
		for exit, fronts := range s.ChainFrontsByExit {
			name := exit
			if renamed, ok := renames[exit]; ok && renamed != "" {
				name = renamed
				migrated++
			}
			merged := append(append([]string(nil), next[name]...),
				rewriteFronts(fronts, true)...)
			// A renamed exit may land on an existing key: merge
			// with dedupe, never overwrite the other chain.
			seen := map[string]bool{}
			kept := merged[:0]
			for _, ref := range merged {
				if !seen[ref] {
					seen[ref] = true
					kept = append(kept, ref)
				}
			}
			next[name] = kept
		}
		s.ChainFrontsByExit = next
	}
	s.ChainFronts = rewriteFronts(s.ChainFronts, false)
	if renamed, ok := renames[s.ChainExit]; ok && renamed != "" {
		s.ChainExit = renamed
	}
	for i := range s.Combos {
		s.Combos[i].Fronts = rewriteFronts(s.Combos[i].Fronts, true)
		if renamed, ok := renames[s.Combos[i].ExitNode]; ok && renamed != "" {
			s.Combos[i].ExitNode = renamed
			migrated++
		}
	}
	for i := range s.ProcessExits {
		if renamed, ok := renames[s.ProcessExits[i].NodeName]; ok && renamed != "" {
			s.ProcessExits[i].NodeName = renamed
			migrated++
		}
	}
	for i, name := range s.FailoverCandidates {
		if renamed, ok := renames[name]; ok && renamed != "" {
			s.FailoverCandidates[i] = renamed
			migrated++
		}
	}
	return migrated
}

// MissingChainFrontRef is one checked front reference that no
// longer resolves to any node, with the exit it belongs to.
// Ref is a fingerprint ID or legacy name — never credentials.
type MissingChainFrontRef struct {
	Exit  string `json:"exit"`            // exit node name the fronts belong to
	Combo string `json:"combo,omitempty"` // combo name when the ref lives in a combo, else ""
	Ref   string `json:"ref"`
}

// MissingChainFrontRefs scans every stored chain-front reference
// (per-exit map, legacy mirror, combos) and returns the ones that
// no longer resolve, deduped by exit+combo+ref. Beta3: the
// only the selected exit's fronts were visible before, so a
// front invalidated on another exit (Liu log: kept 40/41 after a
// subscription update) was invisible until that exit was used.
// References are reported, never dropped.
func (s Settings) MissingChainFrontRefs(nodes []*node.Node) []MissingChainFrontRef {
	var out []MissingChainFrontRef
	seen := map[string]bool{}
	scan := func(exit, combo string, refs []string) {
		for _, ref := range refs {
			ref = strings.TrimSpace(ref)
			if ref == "" {
				continue
			}
			if _, err := FindNodeRef(nodes, ref); err == nil {
				continue
			}
			key := exit + "\x00" + combo + "\x00" + ref
			if seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, MissingChainFrontRef{Exit: exit, Combo: combo, Ref: ref})
		}
	}
	exits := make([]string, 0, len(s.ChainFrontsByExit))
	for exit := range s.ChainFrontsByExit {
		exits = append(exits, exit)
	}
	sort.Strings(exits)
	for _, exit := range exits {
		scan(exit, "", s.ChainFrontsByExit[exit])
	}
	// Legacy mirror duplicates the last-edited exit; dedupe by
	// exit+ref above keeps it from double-reporting.
	scan(s.ChainExit, "", s.ChainFronts)
	for _, c := range s.Combos {
		scan(c.ExitNode, c.Name, c.Fronts)
	}
	return out
}

// ClearMissingChainFrontRefs removes exactly the requested
// references, whitelist-validated against the current missing
// list: every target (exit+combo+ref) must really be a missing
// reference right now, otherwise nothing is removed and an error
// is returned — a resolvable (normal checked) front can never be
// cleared through this path. The chain picker red rows
// clear one ref or all of them; normal checks,
// nodes and subscriptions are untouched. A per-exit ref is
// removed from the per-exit map and, when it is the legacy
// mirror's exit, from the mirror too; a combo ref is removed
// only from that combo. Returns how many references were cleared.
func (s *Settings) ClearMissingChainFrontRefs(nodes []*node.Node, targets []MissingChainFrontRef) (int, error) {
	if len(targets) == 0 {
		return 0, fmt.Errorf("没有要清除的失效引用")
	}
	missing := map[string]bool{}
	for _, m := range s.MissingChainFrontRefs(nodes) {
		missing[m.Exit+"\x00"+m.Combo+"\x00"+m.Ref] = true
	}
	seen := map[string]bool{}
	var clean []MissingChainFrontRef
	for _, tgt := range targets {
		tgt.Exit = strings.TrimSpace(tgt.Exit)
		tgt.Combo = strings.TrimSpace(tgt.Combo)
		tgt.Ref = strings.TrimSpace(tgt.Ref)
		key := tgt.Exit + "\x00" + tgt.Combo + "\x00" + tgt.Ref
		if seen[key] {
			continue
		}
		seen[key] = true
		if !missing[key] {
			return 0, fmt.Errorf("引用不是当前失效引用，已拒绝清除: %s → %s", tgt.Exit, tgt.Ref)
		}
		clean = append(clean, tgt)
	}
	drop := func(refs []string, ref string) []string {
		out := refs[:0]
		for _, r := range refs {
			if strings.TrimSpace(r) != ref {
				out = append(out, r)
			}
		}
		return out
	}
	for _, tgt := range clean {
		if tgt.Combo != "" {
			for i := range s.Combos {
				if s.Combos[i].Name == tgt.Combo && s.Combos[i].ExitNode == tgt.Exit {
					s.Combos[i].Fronts = drop(append([]string(nil), s.Combos[i].Fronts...), tgt.Ref)
				}
			}
			continue
		}
		if fronts, ok := s.ChainFrontsByExit[tgt.Exit]; ok {
			fronts = drop(append([]string(nil), fronts...), tgt.Ref)
			if len(fronts) == 0 {
				delete(s.ChainFrontsByExit, tgt.Exit)
			} else {
				s.ChainFrontsByExit[tgt.Exit] = fronts
			}
		}
		if s.ChainExit == tgt.Exit {
			s.ChainFronts = drop(append([]string(nil), s.ChainFronts...), tgt.Ref)
		}
	}
	return len(clean), nil
}

// ResolveFronts resolves chain front references (fingerprint IDs;
// legacy names/IDs still accepted) to nodes, in saved order.
func (s Settings) ResolveFronts(nodes []*node.Node, exit *node.Node) ([]*node.Node, error) {
	names := s.ChainFronts
	if exit != nil {
		names = s.FrontNamesFor(exit.Name)
	}
	var fronts []*node.Node
	seen := map[string]bool{}
	for _, name := range names {
		n, err := FindNodeRef(nodes, name)
		if err != nil {
			return nil, fmt.Errorf("链式前置%s", err)
		}
		if exit != nil && n == exit {
			return nil, fmt.Errorf("链式前置不能与出口是同一节点: %s", n.Name)
		}
		if seen[n.ID()] {
			continue // same node checked via two airports: one front
		}
		seen[n.ID()] = true
		fronts = append(fronts, n)
	}
	return fronts, nil
}

// ResolvedExit is one process pinned to a resolved exit node.
type ResolvedExit struct {
	Process string
	Node    *node.Node
}

// ResolveProcessExits validates smart-mode process rules: a process
// cannot be both direct and pinned, and every pinned node must exist.
func (s Settings) ResolveProcessExits(nodes []*node.Node) ([]ResolvedExit, error) {
	direct := map[string]bool{}
	for _, p := range s.DirectProcesses {
		direct[p] = true
	}
	var out []ResolvedExit
	for _, e := range s.ProcessExits {
		if direct[e.Process] {
			return nil, fmt.Errorf("进程 %s 同时设置了直连和指定出口，请只保留一个", e.Process)
		}
		n, err := FindNode(nodes, e.NodeName)
		if err != nil {
			return nil, fmt.Errorf("进程 %s 的指定出口%s", e.Process, err)
		}
		out = append(out, ResolvedExit{Process: e.Process, Node: n})
	}
	return out, nil
}
