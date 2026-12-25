package agent

// Tier-2/3 pure logic: patrol state machine, pre-connect
// judgement, route explainer, diagnostic-report redaction.
// The app layer owns timers, sockets and dialogs; everything
// decidable without them lives here so it is unit-testable.

import (
	"fmt"
	"net"
	"regexp"
	"strings"
)

// --- 主动巡检 state machine -------------------------------------
// Default OFF (settings). While enabled AND connected, the app
// probes the whole chain every interval; only two consecutive
// failures notify (tray balloon), never auto-switch. A success
// resets the streak and re-arms notification.

type PatrolState struct {
	ConsecutiveFails int
	Notified         bool // already notified for this streak
}

// PatrolStep folds one probe outcome into the state and reports
// whether this outcome should raise a tray notification.
func PatrolStep(st PatrolState, ok bool) (PatrolState, bool) {
	if ok {
		return PatrolState{}, false
	}
	st.ConsecutiveFails++
	if st.ConsecutiveFails >= 2 && !st.Notified {
		st.Notified = true
		return st, true
	}
	return st, false
}

// ValidPatrolInterval whitelists 5/10/30 minutes.
func ValidPatrolInterval(min int) int {
	switch min {
	case 5, 10, 30:
		return min
	default:
		return 10
	}
}

// --- 连接前预检 --------------------------------------------------
// Facts are gathered by the app layer (selected node, checked
// fronts resolved?, exit fields complete?, DNS resolves the exit
// domain?, mixed port free?). Judgement is pure: severe issues
// block behind a themed confirm （仍要连接/取消）; warnings are
// shown in the same dialog; no issue = connect silently as before.

type PrecheckFacts struct {
	HasSelected    bool
	SelectedName   string
	SelectedOff    bool // group disabled
	FrontsChecked  int
	FrontsResolved int
	ExitComplete   bool   // server+port present
	ExitDomain     string // "" when exit server is an IP literal
	DNSKnown       bool   // DNS probe actually ran
	DNSOK          bool
	Port           int
	PortFreeKnown  bool
	PortFree       bool
}

type PrecheckResult struct {
	Severe   bool     `json:"severe"`
	Issues   []string `json:"issues"`
	Warnings []string `json:"warnings"`
}

func JudgePrecheck(f PrecheckFacts) PrecheckResult {
	var r PrecheckResult
	if !f.HasSelected {
		r.Issues = append(r.Issues, "尚未选择出口节点，连接必然失败。")
	} else {
		if f.SelectedOff {
			r.Issues = append(r.Issues, fmt.Sprintf("出口「%s」所属分组已禁用，连接会被拒绝。", f.SelectedName))
		}
		if !f.ExitComplete {
			r.Issues = append(r.Issues, fmt.Sprintf("出口「%s」配置不完整（缺服务器或端口）。", f.SelectedName))
		}
	}
	if f.FrontsChecked > 0 && f.FrontsResolved == 0 {
		r.Issues = append(r.Issues, fmt.Sprintf("勾选了 %d 个链式前置但全部失效（订阅改名/删除），连接会直连出口或失败，不再是链式代理。", f.FrontsChecked))
	} else if f.FrontsChecked > f.FrontsResolved {
		r.Warnings = append(r.Warnings, fmt.Sprintf("勾选前置 %d 个，其中 %d 个已失效，连接只会用剩下的 %d 个。", f.FrontsChecked, f.FrontsChecked-f.FrontsResolved, f.FrontsResolved))
	}
	if f.DNSKnown && !f.DNSOK && f.ExitDomain != "" {
		r.Warnings = append(r.Warnings, fmt.Sprintf("出口域名 %s 当前解析失败，连接可能卡在 DNS；若机场前置能解析仍可通。", f.ExitDomain))
	}
	if f.PortFreeKnown && !f.PortFree {
		r.Issues = append(r.Issues, fmt.Sprintf("混合代理端口 %d 已被其他程序占用，内核启动会失败。关掉占用程序，或到设置换端口。", f.Port))
	}
	r.Severe = len(r.Issues) > 0
	return r
}

// --- 路由解释器 --------------------------------------------------
// Explains, from settings alone, where a domain or process would
// go. Honest limits: geosite/geoip rule-set contents live in
// binary .srs files the advisor does not parse, so a domain that
// only matches via rule sets is reported as "由规则集判定" with
// the enabled sets and their actions listed — never a fabricated
// exact match. Custom rules and process rules ARE exact.

type RouteRule struct {
	Type     string // domain|domain_suffix|domain_keyword|ip_cidr|port|process_name
	Value    string
	Outbound string // direct|proxy|reject
}

type RouteContext struct {
	Mode            string // smart|global
	DefaultRule     string // direct|proxy|reject
	DirectProcesses []string
	BlockProcesses  []string
	ProcessExits    map[string]string // process -> exit name
	CustomRules     []RouteRule
	// EnabledRuleSets: key -> action (direct|proxy|reject),
	// e.g. geosite-cn->direct, ads->reject.
	EnabledRuleSets map[string]string
}

type RouteExplanation struct {
	Input   string `json:"input"`
	Kind    string `json:"kind"`    // domain|process|ip
	Verdict string `json:"verdict"` // direct|proxy|reject|ruleset
	Title   string `json:"title"`
	Detail  string `json:"detail"`
}

func outboundName(o string) string {
	switch o {
	case "direct":
		return "直连"
	case "reject":
		return "拦截"
	default:
		return "走代理（当前出口）"
	}
}

func ExplainRoute(input string, ctx RouteContext) RouteExplanation {
	in := strings.TrimSpace(strings.ToLower(input))
	// Strip scheme/path/port pasted from a browser address bar.
	if i := strings.Index(in, "://"); i >= 0 {
		in = in[i+3:]
	}
	if i := strings.IndexAny(in, "/?#"); i >= 0 {
		in = in[:i]
	}
	if host, _, err := net.SplitHostPort(in); err == nil {
		in = host
	}
	ex := RouteExplanation{Input: in}
	if in == "" {
		ex.Kind, ex.Verdict = "domain", "ruleset"
		ex.Title = "请输入域名或进程名"
		ex.Detail = "例如 youtube.com、baidu.com，或 chrome.exe。只按当前设置判定，不联网、不改配置。"
		return ex
	}
	isProcess := strings.HasSuffix(in, ".exe")
	isIP := net.ParseIP(in) != nil
	switch {
	case isProcess:
		ex.Kind = "process"
	case isIP:
		ex.Kind = "ip"
	default:
		ex.Kind = "domain"
	}
	if ctx.Mode == "global" {
		ex.Verdict = "proxy"
		ex.Title = in + " → 走代理（全局模式）"
		ex.Detail = "当前是全局代理：进程规则、自定义规则与规则集都不生效，全部流量走当前出口（链式前置照常）。想分流切智能分流并重连。"
		return ex
	}
	// Smart mode: process rules first for processes.
	if isProcess {
		for _, p := range ctx.BlockProcesses {
			if strings.EqualFold(p, in) {
				ex.Verdict = "reject"
				ex.Title = in + " → 拦截"
				ex.Detail = "命中分应用代理的拦截进程名单，智能分流下该进程流量被拒绝。"
				return ex
			}
		}
		if exit, ok := ctx.ProcessExits[in]; ok {
			ex.Verdict = "proxy"
			ex.Title = in + " → 指定出口「" + exit + "」"
			ex.Detail = "命中分应用代理的指定出口规则，该进程不走默认出口、走指定节点。"
			return ex
		}
		for _, p := range ctx.DirectProcesses {
			if strings.EqualFold(p, in) {
				ex.Verdict = "direct"
				ex.Title = in + " → 直连"
				ex.Detail = "命中分应用代理的直连进程名单（国内软件自动判定或手动勾选），不进代理、走本地网络。"
				return ex
			}
		}
	}
	// Custom rules are exact and outrank rule sets.
	for _, r := range ctx.CustomRules {
		if matchCustomRule(r, in, ex.Kind) {
			ex.Verdict = r.Outbound
			ex.Title = fmt.Sprintf("%s → %s", in, outboundName(r.Outbound))
			ex.Detail = fmt.Sprintf("命中自定义规则：%s = %s → %s。自定义规则优先于规则集。", r.Type, r.Value, outboundName(r.Outbound))
			return ex
		}
	}
	if isProcess {
		ex.Verdict = ctx.DefaultRule
		if ex.Verdict == "" {
			ex.Verdict = "proxy"
		}
		ex.Title = fmt.Sprintf("%s → %s（默认规则）", in, outboundName(ex.Verdict))
		ex.Detail = "该进程不在直连/拦截/指定出口名单里，智能分流下按默认规则走。想让它直连，到分应用代理勾选它。"
		return ex
	}
	// Domain/IP: rule-set contents are binary; report honestly.
	var sets []string
	for _, key := range []string{"ads", "private", "geosite-cn", "geoip-cn", "geolocation-!cn"} {
		if act, ok := ctx.EnabledRuleSets[key]; ok {
			sets = append(sets, key+"→"+outboundName(act))
		}
	}
	ex.Verdict = "ruleset"
	ex.Title = in + " → 由规则集判定"
	detail := "没有命中自定义规则。智能分流下域名/IP 由已启用规则集判定"
	if len(sets) > 0 {
		detail += "（" + strings.Join(sets, "，") + "）"
	}
	detail += "；规则集内容是二进制文件，顾问不逐条解析，所以不编造精确命中。都没命中时按默认规则：" + outboundName(ctx.DefaultRule) + "。"
	if isIP {
		detail += "IP 目标主要看 geoip-cn（国内 IP 直连）。"
	} else {
		detail += "国内域名通常命中 geosite-cn 直连，国外域名命中 geolocation-!cn 走代理，广告域名命中 ads 拦截。"
	}
	ex.Detail = detail
	return ex
}

func matchCustomRule(r RouteRule, in, kind string) bool {
	v := strings.ToLower(strings.TrimSpace(r.Value))
	switch r.Type {
	case "domain":
		return kind == "domain" && in == v
	case "domain_suffix":
		return kind == "domain" && (in == v || strings.HasSuffix(in, "."+strings.TrimPrefix(v, ".")))
	case "domain_keyword":
		return kind == "domain" && strings.Contains(in, v)
	case "ip_cidr":
		if kind != "ip" {
			return false
		}
		_, cidr, err := net.ParseCIDR(v)
		return err == nil && cidr.Contains(net.ParseIP(in))
	case "process_name":
		return kind == "process" && strings.EqualFold(in, v)
	}
	return false
}

// --- 诊断报告脱敏 ------------------------------------------------
// MaskText already strips UUIDs, URL userinfo and kv secrets.
// Reports additionally mask every IPv4/IPv6 literal (exit/front
// addresses) and any http(s) URL wholesale (subscription links),
// because a report is meant to be shareable for support.

var (
	reportURLRe = regexp.MustCompile(`(?i)\bhttps?://[^\s"'<>]+`)
	reportIPRe  = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?\b`)
	// IPv6 literal: must contain a hex letter or "::" so plain
	// times (15:04:05) in the report survive.
	reportV6Re = regexp.MustCompile(`(?i)\b(?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}\b`)
)

func RedactReportText(s string) string {
	s = reportURLRe.ReplaceAllString(s, "https://***")
	s = MaskText(s)
	s = reportIPRe.ReplaceAllString(s, "***.***.***.***")
	s = reportV6Re.ReplaceAllStringFunc(s, func(m string) string {
		if strings.Contains(m, "::") || strings.ContainsAny(strings.ToLower(m), "abcdef") {
			return "***"
		}
		return m // a time, not an address
	})
	return s
}
