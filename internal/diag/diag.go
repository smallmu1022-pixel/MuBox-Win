// Package diag holds the testable logic behind MuBox-Win's
// diagnostic app methods: backup-DNS health switching, subscription
// download timeout, update checking, route-test deduction and DNS
// leak detection. Network probes take injectable endpoints/clients
// so httptest servers can stand in; nothing here fabricates a
// success — every failure is returned verbatim.
package diag

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// ---------- DoH probe / backup DNS switching ----------

// ValidateDoHURL reports whether s is a usable DoH endpoint: an
// https URL with a host (plain http is accepted only for loopback,
// e.g. a local resolver or a test server).
func ValidateDoHURL(s string) error {
	s = strings.TrimSpace(s)
	if s == "" {
		return fmt.Errorf("地址为空")
	}
	u, err := url.Parse(s)
	if err != nil {
		return fmt.Errorf("无法解析: %v", err)
	}
	if u.Host == "" {
		return fmt.Errorf("缺少主机名")
	}
	switch u.Scheme {
	case "https":
	case "http":
		host := u.Hostname()
		if host != "localhost" && !net.ParseIP(host).IsLoopback() {
			return fmt.Errorf("DoH 地址必须使用 https://（明文 http 仅允许本机地址）")
		}
	default:
		return fmt.Errorf("DoH 地址必须以 https:// 开头")
	}
	return nil
}

// BuildDNSQuery builds a wire-format DNS query (RD set) for name.
func BuildDNSQuery(name string, qtype uint16) []byte {
	var buf bytes.Buffer
	var hdr [12]byte
	binary.BigEndian.PutUint16(hdr[0:2], 0x4d42) // "MB"
	binary.BigEndian.PutUint16(hdr[2:4], 0x0100) // RD
	binary.BigEndian.PutUint16(hdr[4:6], 1)      // QDCOUNT
	buf.Write(hdr[:])
	for _, label := range strings.Split(strings.TrimSuffix(name, "."), ".") {
		if label == "" {
			continue
		}
		buf.WriteByte(byte(len(label)))
		buf.WriteString(label)
	}
	buf.WriteByte(0)
	var tail [4]byte
	binary.BigEndian.PutUint16(tail[0:2], qtype)
	binary.BigEndian.PutUint16(tail[2:4], 1) // IN
	buf.Write(tail[:])
	return buf.Bytes()
}

func skipDNSName(msg []byte, off int) (int, error) {
	for {
		if off >= len(msg) {
			return 0, fmt.Errorf("DNS 响应截断（域名）")
		}
		l := int(msg[off])
		if l == 0 {
			return off + 1, nil
		}
		if l&0xc0 == 0xc0 { // compression pointer ends the name
			if off+2 > len(msg) {
				return 0, fmt.Errorf("DNS 响应截断（压缩指针）")
			}
			return off + 2, nil
		}
		off += 1 + l
	}
}

// ParseDNSAnswers extracts A/AAAA/TXT answer values from a wire
// response. A non-zero RCODE is an error, never an empty success.
func ParseDNSAnswers(msg []byte) ([]string, error) {
	if len(msg) < 12 {
		return nil, fmt.Errorf("DNS 响应过短（%d 字节）", len(msg))
	}
	if rcode := msg[3] & 0x0f; rcode != 0 {
		return nil, fmt.Errorf("DNS 服务器返回错误码 RCODE=%d", rcode)
	}
	qd := int(binary.BigEndian.Uint16(msg[4:6]))
	an := int(binary.BigEndian.Uint16(msg[6:8]))
	off := 12
	for i := 0; i < qd; i++ {
		var err error
		if off, err = skipDNSName(msg, off); err != nil {
			return nil, err
		}
		off += 4
		if off > len(msg) {
			return nil, fmt.Errorf("DNS 响应截断（问题段）")
		}
	}
	var out []string
	for i := 0; i < an; i++ {
		var err error
		if off, err = skipDNSName(msg, off); err != nil {
			return nil, err
		}
		if off+10 > len(msg) {
			return nil, fmt.Errorf("DNS 响应截断（回答头）")
		}
		rtype := binary.BigEndian.Uint16(msg[off : off+2])
		rdlen := int(binary.BigEndian.Uint16(msg[off+8 : off+10]))
		off += 10
		if off+rdlen > len(msg) {
			return nil, fmt.Errorf("DNS 响应截断（回答数据）")
		}
		rdata := msg[off : off+rdlen]
		switch rtype {
		case 1, 28: // A / AAAA
			if ip := net.IP(rdata); (rtype == 1 && rdlen == 4) || (rtype == 28 && rdlen == 16) {
				out = append(out, ip.String())
			}
		case 16: // TXT: length-prefixed strings
			var sb strings.Builder
			for j := 0; j < len(rdata); {
				n := int(rdata[j])
				j++
				if j+n > len(rdata) {
					return nil, fmt.Errorf("DNS TXT 记录截断")
				}
				sb.Write(rdata[j : j+n])
				j += n
			}
			out = append(out, sb.String())
		}
		off += rdlen
	}
	return out, nil
}

// directClient never honours proxy environment variables: probes
// must measure the direct path (the TUN route still applies when
// connected, which is exactly what leak detection wants to see).
func directClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout:   timeout,
		Transport: &http.Transport{Proxy: nil},
	}
}

// ProbeDoH sends a real DNS-over-HTTPS POST query for example.com A
// to serverURL and returns the answers plus measured latency. A nil
// client uses a direct (no env proxy) client with the given
// timeout. No answers is an error, not a success.
func ProbeDoH(client *http.Client, serverURL string, timeout time.Duration) ([]string, int64, error) {
	if err := ValidateDoHURL(serverURL); err != nil {
		return nil, 0, fmt.Errorf("DoH 地址不合法: %w", err)
	}
	if client == nil {
		client = directClient(timeout)
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		strings.TrimSpace(serverURL), bytes.NewReader(BuildDNSQuery("example.com", 1)))
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	start := time.Now()
	resp, err := client.Do(req)
	latency := time.Since(start).Milliseconds()
	if err != nil {
		return nil, latency, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return nil, latency, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, latency, fmt.Errorf("DoH 服务器返回 HTTP %d", resp.StatusCode)
	}
	answers, err := ParseDNSAnswers(body)
	if err != nil {
		return nil, latency, err
	}
	if len(answers) == 0 {
		return nil, latency, fmt.Errorf("DoH 查询无 A 记录回答")
	}
	return answers, latency, nil
}

// ResolveEffectiveRemoteDNS decides which remote DoH the core will
// use. Backup disabled: primary, unprobed. Backup enabled: the
// backup address is validated first (invalid = explicit error, do
// not connect), then the primary is probed directly; only when the
// primary probe fails and the backup probe succeeds does it switch
// (switched=true). Both probes failing does NOT block the
// connection: a direct probe can fail because direct traffic is
// blocked while the same DoH works through the proxy, so the
// primary is kept (still resolved through the proxy) and a warning
// is returned for the log/connect message. Only an invalid backup
// address is an explicit error.
func ResolveEffectiveRemoteDNS(primary, backup string, backupEnabled bool,
	probe func(serverURL string) error) (effective string, switched bool, err error) {
	effective, switched, _, err = ResolveEffectiveRemoteDNSWithWarning(
		primary, backup, backupEnabled, probe)
	return effective, switched, err
}

// ResolveEffectiveRemoteDNSWithWarning is ResolveEffectiveRemoteDNS
// plus the both-probes-failed warning text ("" otherwise).
func ResolveEffectiveRemoteDNSWithWarning(primary, backup string, backupEnabled bool,
	probe func(serverURL string) error) (effective string, switched bool, warning string, err error) {
	primary = strings.TrimSpace(primary)
	backup = strings.TrimSpace(backup)
	if !backupEnabled {
		return primary, false, "", nil
	}
	if verr := ValidateDoHURL(backup); verr != nil {
		return "", false, "", fmt.Errorf("备用 DNS 地址不合法（%s）: %v，已启用备用 DNS，未连接", backup, verr)
	}
	// Probe primary and backup concurrently: serial probing added up
	// to 2x timeout to every connect when direct DoH is blocked.
	type probeResult struct{ err error }
	pch := make(chan probeResult, 1)
	bch := make(chan probeResult, 1)
	go func() { pch <- probeResult{probe(primary)} }()
	go func() { bch <- probeResult{probe(backup)} }()
	perr := (<-pch).err
	berr := (<-bch).err
	if perr == nil {
		return primary, false, "", nil
	} else if berr == nil {
		return backup, true, "", nil
	} else {
		return primary, false, fmt.Sprintf(
			"备用 DNS 探测失败（主 %v；备用 %v），已用主 DNS 经代理连接；"+
				"直连探测失败也可能是直连被墙、经代理本可用的情况", perr, berr), nil
	}
}

// ---------- subscription download with timeout ----------

// FetchSubscriptionBody downloads a subscription body with a hard
// timeout (<=0 means 20s). A timeout error names the seconds so the
// user can see which setting fired.
func FetchSubscriptionBody(rawURL string, timeout time.Duration, userAgent string) ([]byte, http.Header, error) {
	rawURL = strings.TrimSpace(rawURL)
	u, err := url.Parse(rawURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, nil, fmt.Errorf("订阅地址必须以 http:// 或 https:// 开头")
	}
	if timeout <= 0 {
		timeout = 20 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, nil, err
	}
	if userAgent != "" {
		req.Header.Set("User-Agent", userAgent)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return nil, nil, fmt.Errorf("订阅下载超时（%g 秒），可在设置里调大订阅更新超时: %w",
				timeout.Seconds(), err)
		}
		return nil, nil, fmt.Errorf("订阅下载失败: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, nil, fmt.Errorf("订阅下载失败: HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return nil, nil, fmt.Errorf("订阅下载超时（%g 秒），可在设置里调大订阅更新超时: %w",
				timeout.Seconds(), err)
		}
		return nil, nil, fmt.Errorf("订阅读取失败: %w", err)
	}
	return body, resp.Header.Clone(), nil
}

// ---------- update check ----------

// UpdateResult is the CheckUpdate outcome shown in the UI.
type UpdateResult struct {
	CurrentVersion string `json:"currentVersion"`
	LatestVersion  string `json:"latestVersion"`
	HasUpdate      bool   `json:"hasUpdate"`
	Message        string `json:"message"`
	ReleaseURL     string `json:"releaseUrl"`
}

// CompareVersions compares two semver-ish versions ("v1.2.3",
// "1.2", "1.2.3-beta.1"): -1, 0 or 1. A release outranks its own
// prereleases; build metadata (+...) is ignored.
func CompareVersions(a, b string) (int, error) {
	pa, err := parseVersion(a)
	if err != nil {
		return 0, err
	}
	pb, err := parseVersion(b)
	if err != nil {
		return 0, err
	}
	for i := 0; i < 3; i++ {
		if pa.core[i] != pb.core[i] {
			if pa.core[i] < pb.core[i] {
				return -1, nil
			}
			return 1, nil
		}
	}
	if pa.pre == "" && pb.pre == "" {
		return 0, nil
	}
	if pa.pre == "" {
		return 1, nil
	}
	if pb.pre == "" {
		return -1, nil
	}
	ia, ib := strings.Split(pa.pre, "."), strings.Split(pb.pre, ".")
	for i := 0; i < len(ia) && i < len(ib); i++ {
		na, ea := strconv.Atoi(ia[i])
		nb, eb := strconv.Atoi(ib[i])
		switch {
		case ea == nil && eb == nil:
			if na != nb {
				if na < nb {
					return -1, nil
				}
				return 1, nil
			}
		case ea == nil: // numeric identifiers rank below alphanumeric
			return -1, nil
		case eb == nil:
			return 1, nil
		case ia[i] != ib[i]:
			if ia[i] < ib[i] {
				return -1, nil
			}
			return 1, nil
		}
	}
	switch {
	case len(ia) < len(ib):
		return -1, nil
	case len(ia) > len(ib):
		return 1, nil
	}
	return 0, nil
}

type parsedVersion struct {
	core [3]int
	pre  string
}

func parseVersion(v string) (parsedVersion, error) {
	var p parsedVersion
	s := strings.TrimSpace(v)
	s = strings.TrimPrefix(strings.TrimPrefix(s, "v"), "V")
	if i := strings.Index(s, "+"); i >= 0 {
		s = s[:i]
	}
	if i := strings.Index(s, "-"); i >= 0 {
		p.pre = s[i+1:]
		s = s[:i]
		if p.pre == "" {
			return p, fmt.Errorf("版本号不合法: %s", v)
		}
	}
	if s == "" {
		return p, fmt.Errorf("版本号不合法: %s", v)
	}
	parts := strings.Split(s, ".")
	if len(parts) > 3 {
		return p, fmt.Errorf("版本号不合法: %s", v)
	}
	for i, part := range parts {
		n, err := strconv.Atoi(part)
		if err != nil || n < 0 {
			return p, fmt.Errorf("版本号不合法: %s", v)
		}
		p.core[i] = n
	}
	return p, nil
}

// HasUpdate reports whether latest is strictly newer than current.
// Unparsable versions never claim an update.
func HasUpdate(current, latest string) bool {
	cmp, err := CompareVersions(latest, current)
	return err == nil && cmp > 0
}

// CheckUpdate queries a GitHub "latest release" API endpoint. A 404
// means no formal release exists yet and is reported as such with
// the current version; network/HTTP failures are reported verbatim
// in Message and never dressed up as "already latest".
func CheckUpdate(client *http.Client, apiURL, current string) UpdateResult {
	res := UpdateResult{CurrentVersion: current}
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	req, err := http.NewRequest(http.MethodGet, apiURL, nil)
	if err != nil {
		res.Message = "检查更新失败: " + err.Error()
		return res
	}
	req.Header.Set("User-Agent", "MuBox-Win/"+current)
	req.Header.Set("Accept", "application/vnd.github+json")
	resp, err := client.Do(req)
	if err != nil {
		res.Message = "检查更新失败: " + err.Error()
		return res
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		res.Message = fmt.Sprintf("暂无正式发布（GitHub Releases 还没有正式版），当前版本 v%s", current)
		res.ReleaseURL = "https://github.com/smallmu1022-pixel/MuBox-Win/releases"
		return res
	}
	if resp.StatusCode != http.StatusOK {
		res.Message = fmt.Sprintf("检查更新失败: GitHub API 返回 HTTP %d", resp.StatusCode)
		return res
	}
	var payload struct {
		TagName string `json:"tag_name"`
		HTMLURL string `json:"html_url"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&payload); err != nil {
		res.Message = "检查更新失败: 响应解析失败: " + err.Error()
		return res
	}
	latest := strings.TrimPrefix(strings.TrimSpace(payload.TagName), "v")
	if latest == "" {
		res.Message = "检查更新失败: 最新发布缺少版本号"
		return res
	}
	res.LatestVersion = latest
	res.ReleaseURL = payload.HTMLURL
	if HasUpdate(current, latest) {
		res.HasUpdate = true
		res.Message = fmt.Sprintf("有新版本 v%s（当前 v%s）", latest, current)
	} else {
		res.Message = fmt.Sprintf("已是最新版本 v%s", current)
	}
	return res
}

// ---------- route test deduction ----------

// ProcessExitRef pins one process to a named exit (smart mode).
type ProcessExitRef struct {
	Process  string
	NodeName string
}

// RouteInput is the settings snapshot a route deduction runs on.
type RouteInput struct {
	Mode                   string // global|smart
	DefaultRule            string // smart final: direct|proxy|reject
	BypassLAN              bool
	DirectProcesses        []string
	ProcessExits           []ProcessExitRef
	ExcludeSystemProcesses bool
	// SystemProcesses is the exclusion list (processlist package
	// owns it; passed in so there is one source of truth).
	SystemProcesses  []string
	GeositeCNEnabled bool
	ExitNodeName     string // current exit, for display
}

// RouteResult is one deduction outcome. Action is proxy|direct|reject.
type RouteResult struct {
	Target   string `json:"target"`
	Action   string `json:"action"`
	Outbound string `json:"outbound"`
	Rule     string `json:"rule"`
	Detail   string `json:"detail"`
}

// IsSystemProcess reports whether process is in the given
// system-process exclusion list (case-insensitive, directory
// prefix and missing .exe suffix tolerated).
func IsSystemProcess(process string, list []string) bool {
	proc := normalizeProcess(process)
	if proc == "" {
		return false
	}
	for _, name := range list {
		n := normalizeProcess(name)
		if proc == n || proc+".exe" == n {
			return true
		}
	}
	return false
}

func normalizeProcess(p string) string {
	p = strings.TrimSpace(strings.ReplaceAll(p, "\\", "/"))
	if i := strings.LastIndex(p, "/"); i >= 0 {
		p = p[i+1:]
	}
	return strings.ToLower(p)
}

// NormalizeTarget strips scheme/path/port from a user-entered
// target, returning a bare domain or IP.
func NormalizeTarget(target string) string {
	t := strings.TrimSpace(target)
	if i := strings.Index(t, "://"); i >= 0 {
		t = t[i+3:]
	}
	if i := strings.IndexAny(t, "/?#"); i >= 0 {
		t = t[:i]
	}
	if strings.HasPrefix(t, "[") { // [ipv6]:port
		if i := strings.Index(t, "]"); i >= 0 {
			t = t[1:i]
		}
	} else if host, _, err := net.SplitHostPort(t); err == nil {
		t = host
	}
	return strings.ToLower(strings.TrimSuffix(t, "."))
}

func isPrivateIP(ip net.IP) bool {
	return ip.IsPrivate() || ip.IsLoopback() ||
		ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsUnspecified()
}

// RouteTest deduces where a target would go under the given
// settings, mirroring configgen's rule order: system-process
// exclusion (both modes, ahead of user process rules), smart
// process rules, geosite-cn rule set (.cn suffix deduction — the
// real rule set content decides at runtime), private-IP bypass,
// then the mode's final rule. It performs no DNS resolution, so
// geoip rule sets can still change the outcome for domain targets;
// Detail says so where that matters.
func RouteTest(in RouteInput, target, process string) RouteResult {
	host := NormalizeTarget(target)
	res := RouteResult{Target: host}
	proxyOut := "proxy（出口节点）"
	if in.ExitNodeName != "" {
		proxyOut = in.ExitNodeName
	}
	if host == "" {
		res.Action, res.Outbound, res.Rule = "reject", "—", "输入校验"
		res.Detail = "请输入要测试的域名或 IP"
		return res
	}
	proc := normalizeProcess(process)
	ip := net.ParseIP(host)
	private := ip != nil && isPrivateIP(ip)

	if in.ExcludeSystemProcesses && proc != "" &&
		IsSystemProcess(proc, in.SystemProcesses) {
		res.Action, res.Outbound = "direct", "direct（直连）"
		res.Rule = "排除系统进程"
		res.Detail = fmt.Sprintf("%s 是 Windows 系统进程，已开启排除系统进程，走直连（全局/智能均生效）", proc)
		return res
	}
	if in.Mode == "smart" && proc != "" {
		for _, d := range in.DirectProcesses {
			if normalizeProcess(d) == proc {
				res.Action, res.Outbound = "direct", "direct（直连）"
				res.Rule = "进程直连（智能分流）"
				res.Detail = fmt.Sprintf("进程 %s 已设为直连，走本地 IP，不经代理", proc)
				return res
			}
		}
		for _, e := range in.ProcessExits {
			if normalizeProcess(e.Process) == proc {
				res.Action, res.Outbound = "proxy", e.NodeName
				res.Rule = "进程指定出口（智能分流）"
				res.Detail = fmt.Sprintf("进程 %s 指定出口为 %s", proc, e.NodeName)
				return res
			}
		}
	}

	if in.Mode != "smart" { // global
		if in.BypassLAN && private {
			res.Action, res.Outbound = "direct", "direct（直连）"
			res.Rule = "私有 IP 绕过（全局模式）"
			res.Detail = "局域网/私有 IP 不进代理"
			return res
		}
		res.Action, res.Outbound = "proxy", proxyOut
		res.Rule = "全局代理"
		res.Detail = "全局模式下除私有 IP 外全部走出口节点"
		if proc != "" {
			res.Detail += "；进程直连/指定出口仅在智能分流生效"
		}
		return res
	}

	// Smart mode, no process rule hit.
	if ip == nil && (strings.HasSuffix(host, ".cn") || host == "cn") && in.GeositeCNEnabled {
		res.Action, res.Outbound = "direct", "direct（直连）"
		res.Rule = "geosite-cn 规则集（推演）"
		res.Detail = ".cn 域名按 geosite-cn 规则集推演为直连，实际以规则集内容为准"
		return res
	}
	if in.BypassLAN && private {
		res.Action, res.Outbound = "direct", "direct（直连）"
		res.Rule = "私有 IP 绕过"
		res.Detail = "局域网/私有 IP 不进代理"
		return res
	}
	note := ""
	if ip == nil {
		note = "（域名未做 DNS 解析，geoip 规则集可能改变实际结果）"
		if strings.HasSuffix(host, ".cn") && !in.GeositeCNEnabled {
			note = "（geosite-cn 规则集未启用，.cn 域名不按国内直连推演）" + note
		}
	}
	switch in.DefaultRule {
	case "direct":
		res.Action, res.Outbound = "direct", "direct（直连）"
		res.Rule = "默认规则（智能分流）"
		res.Detail = "未命中进程/规则集，默认规则为直连" + note
	case "reject":
		res.Action, res.Outbound = "reject", "reject（拒绝）"
		res.Rule = "默认规则（智能分流）"
		res.Detail = "未命中进程/规则集，默认规则为拒绝" + note
	default:
		res.Action, res.Outbound = "proxy", proxyOut
		res.Rule = "默认规则（智能分流）"
		res.Detail = "未命中进程/规则集，默认规则为代理" + note
	}
	return res
}

// ---------- DNS leak detection ----------

// DNSCheck is one resolver probe outcome.
type DNSCheck struct {
	Name      string   `json:"name"`
	Server    string   `json:"server"`
	Answers   []string `json:"answers"`
	LatencyMs int64    `json:"latencyMs"`
	Error     string   `json:"error"`
}

// DNSLeakResult aggregates the system-resolver and DoH checks.
type DNSLeakResult struct {
	Connected bool       `json:"connected"`
	ExitIP    string     `json:"exitIp"`
	Checks    []DNSCheck `json:"checks"`
	Verdict   string     `json:"verdict"`
}

// LeakVerdict judges the system resolver's egress (whoami answer)
// against the proxy exit IP. Disagreement while connected is
// flagged as a leak risk, with the honest caveat that a remote DoH
// provider's egress legitimately differs from the node exit.
func LeakVerdict(connected bool, exitIP string, systemAnswers []string, systemErr string) string {
	if !connected {
		return "未连接：系统解析器出口为本地网络出口，连接后再检测才能判断是否泄露"
	}
	if systemErr != "" {
		return "无法判定：系统解析器查询失败（" + systemErr + "）"
	}
	if exitIP == "" {
		return "无法判定：已连接但未取得出口 IP，无法与系统解析器出口比对"
	}
	for _, a := range systemAnswers {
		if strings.TrimSpace(a) == exitIP {
			return "系统解析器出口与出口 IP 一致（" + exitIP + "），未见 DNS 泄露"
		}
	}
	return fmt.Sprintf("系统解析器出口（%s）与出口 IP（%s）不一致，存在 DNS 泄露风险；"+
		"也可能是远程 DoH 服务商出口与节点出口不同所致，请结合远程 DNS 检查结果判断",
		strings.Join(systemAnswers, ", "), exitIP)
}
