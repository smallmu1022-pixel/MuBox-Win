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
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"mubox-win/internal/ruleset"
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

// BuildDNSQuery builds a wire-format DNS query (RD set, class IN)
// for name.
func BuildDNSQuery(name string, qtype uint16) []byte {
	return BuildDNSQueryClass(name, qtype, 1)
}

// BuildDNSQueryClass is BuildDNSQuery with an explicit QCLASS
// (1=IN, 3=CH — whoami.cloudflare only answers CH TXT).
func BuildDNSQueryClass(name string, qtype, qclass uint16) []byte {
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
	binary.BigEndian.PutUint16(tail[2:4], qclass)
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

// DNSProbeCacheTTL is how long a backup-DNS probe verdict is
// reused across reconnects. Direct DoH is blocked in Liu's
// environment, so every uncached probe burns the full timeout
// and spams the log; the verdict (which DoH to use through the
// proxy) does not change minute to minute. A settings change
// invalidates via the caller's key.
const DNSProbeCacheTTL = 30 * time.Minute

// DNSProbeCacheValid reports whether a verdict probed at `at`
// may still be reused at `now`.
func DNSProbeCacheValid(at, now time.Time) bool {
	return !at.IsZero() && now.Sub(at) >= 0 && now.Sub(at) < DNSProbeCacheTTL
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
		_ = berr
		return primary, false,
			"DNS 直连探测未通（直连环境受限），已用主 DNS 经代理连接，不影响使用", nil
	}
}

// ---------- subscription download with timeout ----------

// FetchSubscriptionBody downloads a subscription body directly
// (no env/system proxy) with a hard timeout (<=0 means 20s).
// Errors are classified and never embed the subscription URL.
// Routed updates use FetchSubscriptionRouted instead.
func FetchSubscriptionBody(rawURL string, timeout time.Duration, userAgent string) ([]byte, http.Header, error) {
	if timeout <= 0 {
		timeout = 20 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	client := &http.Client{Transport: baseSubTransport()}
	defer client.CloseIdleConnections()
	return fetchBodyWithClient(ctx, client, rawURL, userAgent, timeout)
}

// ---------- update check ----------

// UpdateResult is the CheckUpdate outcome shown in the UI.
type UpdateResult struct {
	CurrentVersion string `json:"currentVersion"`
	LatestVersion  string `json:"latestVersion"`
	HasUpdate      bool   `json:"hasUpdate"`
	Message        string `json:"message"`
	ReleaseURL     string `json:"releaseUrl"`
	Notes          string `json:"notes"`
	DownloadURL    string `json:"downloadUrl"`
	// SHA256 is the expected installer digest (64 lowercase hex)
	// when version.json carries "sha256" or the GitHub API asset
	// carries a "sha256:..." digest; "" = not published, the
	// download then relies on the domain allowlist + size/MZ
	// checks only. Never fabricated.
	SHA256 string `json:"sha256,omitempty"`
}

// NormalizeSHA256 canonicalises a published digest: trims space,
// strips a "sha256:" prefix and lower-cases. Anything that is
// not exactly 64 hex chars becomes "" (unusable, treated as
// unpublished rather than a digest that can never match).
func NormalizeSHA256(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	s = strings.TrimPrefix(s, "sha256:")
	if len(s) != 64 {
		return ""
	}
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return ""
		}
	}
	return s
}

// CompareVersions compares two semver-ish versions ("v1.2.3",
// "1.2", "1.2.3-beta.1", "1.0.2Beta1"): -1, 0 or 1. Hyphen
// prereleases rank below their release (semver); build metadata
// (+...) is ignored.
//
// MuBox-Win preview builds carry a BetaN suffix on the CURRENT
// formal base instead of consuming a formal number (Liu
// 2026-12-25): formal v1.0.2 -> previews v1.0.2Beta1, Beta2, ...
// -> verified formal v1.0.3. So a BetaN suffix ranks ABOVE the
// same-core formal and below the next patch:
// 1.0.2 < 1.0.2Beta1 < 1.0.2Beta2 < 1.0.3. The suffix is matched
// case-insensitively and displayed normalised as "BetaN".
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
	// Same core: BetaN preview suffix outranks the plain formal of
	// the same core (see ordering note above); higher N wins. A
	// hyphen prerelease still ranks below both.
	if pa.beta != pb.beta {
		if pa.beta < pb.beta {
			return -1, nil
		}
		return 1, nil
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
	// beta is the preview number from a "BetaN" suffix on the core
	// (1.0.2Beta1 -> 1); 0 means a plain formal version.
	beta int
}

// NormalizeVersion returns the canonical display form of a version:
// "v1.0.2beta1" -> "1.0.2Beta1", "1.0" -> "1.0.0". Unparsable
// input is returned trimmed but otherwise untouched.
func NormalizeVersion(v string) string {
	p, err := parseVersion(v)
	if err != nil {
		return strings.TrimSpace(v)
	}
	out := fmt.Sprintf("%d.%d.%d", p.core[0], p.core[1], p.core[2])
	if p.beta > 0 {
		out += fmt.Sprintf("Beta%d", p.beta)
	}
	if p.pre != "" {
		out += "-" + p.pre
	}
	return out
}

// IsPreviewVersion reports whether v carries a BetaN preview suffix.
func IsPreviewVersion(v string) bool {
	p, err := parseVersion(v)
	return err == nil && p.beta > 0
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
	// Preview suffix "BetaN" glued to the core: 1.0.2Beta1. Matched
	// case-insensitively; N must be a positive integer with no
	// leading zeros so Beta01 cannot alias Beta1.
	if i := strings.Index(strings.ToLower(s), "beta"); i >= 0 {
		num := s[i+len("beta"):]
		s = s[:i]
		n, err := strconv.Atoi(num)
		if err != nil || n <= 0 || strconv.Itoa(n) != num {
			return p, fmt.Errorf("版本号不合法: %s", v)
		}
		p.beta = n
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

// applyUpdateVerdict fills HasUpdate/Message from the current vs
// latest comparison — the ONE place update wording is decided, so
// the API and version.json paths cannot drift. Preview builds
// (BetaN on the current formal base) are stated as previews, never
// "already latest" and never offered the older formal download;
// once the next formal ships (1.0.3 > 1.0.2BetaN) the same preview
// correctly sees an update. A plain current ahead of the latest
// formal is stated plainly too, with stale links cleared so the UI
// cannot offer installing an older formal build.
func applyUpdateVerdict(res *UpdateResult, current, latest string) {
	current, latest = NormalizeVersion(current), NormalizeVersion(latest)
	res.CurrentVersion, res.LatestVersion = current, latest
	cmp, err := CompareVersions(current, latest)
	switch {
	case err == nil && cmp < 0:
		res.HasUpdate = true
		res.Message = fmt.Sprintf("有新版本 v%s（当前 v%s）", latest, current)
	case err == nil && cmp > 0 && IsPreviewVersion(current):
		// Preview of the next formal, online formal is still the
		// base (or older): no update, no download button.
		res.Message = fmt.Sprintf("当前为预览版 v%s，线上最新正式版 v%s", current, latest)
		res.ReleaseURL, res.DownloadURL, res.SHA256 = "", "", ""
	case err == nil && cmp > 0:
		res.Message = fmt.Sprintf("当前版本 v%s，高于线上最新正式版 v%s，无需更新", current, latest)
		res.ReleaseURL, res.DownloadURL, res.SHA256 = "", "", ""
	default:
		res.Message = fmt.Sprintf("已是最新版本 v%s", current)
		res.ReleaseURL, res.DownloadURL, res.SHA256 = "", "", ""
	}
}

func hostOf(rawURL string) string {
	if u, err := url.Parse(rawURL); err == nil {
		return u.Hostname()
	}
	return ""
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
		res.Message = "检查更新失败：" + ruleset.ClassifyNetError(err, hostOf(apiURL)).Label
		return res
	}
	req.Header.Set("User-Agent", "MuBox-Win/"+current)
	req.Header.Set("Accept", "application/vnd.github+json")
	resp, err := client.Do(req)
	if err != nil {
		res.Message = "检查更新失败：" + ruleset.ClassifyNetError(err, hostOf(apiURL)).Label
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
		Body    string `json:"body"`
		Assets  []struct {
			Name   string `json:"name"`
			URL    string `json:"browser_download_url"`
			Digest string `json:"digest"`
		} `json:"assets"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&payload); err != nil {
		res.Message = "检查更新失败：响应解析失败"
		return res
	}
	latest := strings.TrimPrefix(strings.TrimSpace(payload.TagName), "v")
	if latest == "" {
		res.Message = "检查更新失败: 最新发布缺少版本号"
		return res
	}
	res.LatestVersion = latest
	res.ReleaseURL = payload.HTMLURL
	res.Notes = strings.TrimSpace(payload.Body)
	for _, a := range payload.Assets {
		if a.Name == "MuBox-Slim-Setup.exe" {
			res.DownloadURL = a.URL
			res.SHA256 = NormalizeSHA256(a.Digest)
		}
	}
	applyUpdateVerdict(&res, current, latest)
	return res
}

// CheckUpdateWithFallback follows the Android MuBox-Slim flow:
// the latest release's version.json asset first, anonymous GitHub
// API as fallback. version.json shape:
// {"version":"1.0.0","notes":"...","downloadUrl":"...","sha256":"<optional 64-hex>","releaseUrl":"..."}
func CheckUpdateWithFallback(client *http.Client, versionJSONURL, apiURL, current string) UpdateResult {
	if res, ok := checkVersionJSON(client, versionJSONURL, current); ok {
		return res
	}
	return CheckUpdate(client, apiURL, current)
}

func checkVersionJSON(client *http.Client, versionJSONURL, current string) (UpdateResult, bool) {
	res := UpdateResult{CurrentVersion: current}
	if versionJSONURL == "" {
		return res, false
	}
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	req, err := http.NewRequest(http.MethodGet, versionJSONURL, nil)
	if err != nil {
		return res, false
	}
	req.Header.Set("User-Agent", "MuBox-Win/"+current)
	resp, err := client.Do(req)
	if err != nil {
		return res, false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return res, false
	}
	var payload struct {
		Version     string `json:"version"`
		TagName     string `json:"tag_name"`
		Notes       string `json:"notes"`
		Body        string `json:"body"`
		DownloadURL string `json:"downloadUrl"`
		SHA256      string `json:"sha256"`
		URL         string `json:"url"`
		ReleaseURL  string `json:"releaseUrl"`
		HTMLURL     string `json:"html_url"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&payload); err != nil {
		return res, false
	}
	latest := strings.TrimPrefix(strings.TrimSpace(payload.Version), "v")
	if latest == "" {
		latest = strings.TrimPrefix(strings.TrimSpace(payload.TagName), "v")
	}
	if latest == "" {
		return res, false
	}
	res.LatestVersion = latest
	res.Notes = strings.TrimSpace(payload.Notes)
	if res.Notes == "" {
		res.Notes = strings.TrimSpace(payload.Body)
	}
	res.DownloadURL = payload.DownloadURL
	if res.DownloadURL == "" {
		res.DownloadURL = payload.URL
	}
	res.SHA256 = NormalizeSHA256(payload.SHA256)
	res.ReleaseURL = payload.ReleaseURL
	if res.ReleaseURL == "" {
		res.ReleaseURL = payload.HTMLURL
	}
	applyUpdateVerdict(&res, current, latest)
	return res, true
}

// ---------- route test deduction ----------

// ProcessExitRef pins one process to a named exit (smart mode).
type ProcessExitRef struct {
	Process  string
	NodeName string
}

// RouteInput is the settings snapshot a route deduction runs on.
type RouteInput struct {
	Mode             string // global|smart
	DefaultRule      string // smart final: direct|proxy|reject
	BypassLAN        bool
	DirectProcesses  []string
	ProcessExits     []ProcessExitRef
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
// settings, mirroring configgen's rule order: smart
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
	// Kind is the machine-readable check identity for UI
	// localisation (system|remote|local|backup|whoami); Name and
	// Server stay human strings for logs/older frontends.
	Kind string `json:"kind,omitempty"`
	// QueryName/Direct describe a whoami probe structurally so
	// the UI can label "via system resolver" vs "direct query"
	// in its own language instead of parsing ServerLabel.
	QueryName string `json:"queryName,omitempty"`
	Direct    bool   `json:"direct,omitempty"`
	// ErrorCode classifies backend-generated errors for UI
	// localisation (timeout|no-ip|not-run); raw transport errors
	// keep Error verbatim and leave this empty.
	ErrorCode string `json:"errorCode,omitempty"`
}

// DNSLeakResult aggregates the system-resolver and DoH checks.
type DNSLeakResult struct {
	Connected bool       `json:"connected"`
	ExitIP    string     `json:"exitIp"`
	Checks    []DNSCheck `json:"checks"`
	Verdict   string     `json:"verdict"`
	// VerdictLevel is AssessLeak's machine-readable level
	// (no-leak|leak-risk|evidence-no-leak|inconclusive|disconnected).
	// Additive: older frontends ignore it, older callers leave it "".
	VerdictLevel string `json:"verdictLevel,omitempty"`
	// Structured verdict parameters so the UI renders the verdict
	// in its own language; Verdict remains the Chinese sentence
	// for logs and older frontends.
	ResolverIPs []string   `json:"resolverIps,omitempty"`
	FailedCount int        `json:"failedCount,omitempty"`
	DoHOK       bool       `json:"dohOk,omitempty"`
	ViaTUN      bool       `json:"viaTun,omitempty"`
	Whoami      []DNSCheck `json:"whoami,omitempty"`
}

// ---------- multi-service whoami probing ----------

// DNS record type / class constants used by the whoami services.
const (
	QTypeA   uint16 = 1
	QTypeTXT uint16 = 16
	QClassIN uint16 = 1
	QClassCH uint16 = 3
)

// WhoamiService is one "what is my resolver egress" probe. An empty
// Server means the query goes through the OS system resolver (it
// reveals the egress of whatever resolver chain the system uses).
// A non-empty Server is queried directly over UDP/53, bypassing
// the system resolver: it reveals the egress of the plain-DNS path
// from this machine (through the TUN when connected and routed),
// which is a different — and labelled as such — measurement.
type WhoamiService struct {
	Name      string `json:"name"`
	QueryName string `json:"queryName"`
	QType     uint16 `json:"qType"`
	QClass    uint16 `json:"qClass"`
	Server    string `json:"server"` // "" = system resolver, else host:port
}

// ServerLabel describes the probe for the UI, honestly naming
// whether it uses the system resolver or a direct query.
func (s WhoamiService) ServerLabel() string {
	kind := "A"
	if s.QType == QTypeTXT {
		kind = "TXT"
	}
	if s.QClass == QClassCH {
		kind = "CH " + kind
	}
	if s.Server == "" {
		return fmt.Sprintf("%s %s（系统解析器）", s.QueryName, kind)
	}
	return fmt.Sprintf("%s %s @ %s（直查，不经系统解析器）", s.QueryName, kind, s.Server)
}

// DefaultWhoamiServices returns the whoami probes tried for leak
// detection, in preference order. A single service failing (e.g.
// whoami.akamai.net being blocked or timing out) must not make
// the whole verdict "无法判定" while another service can answer.
//
//   - Akamai / Google TXT go through the system resolver.
//   - Cloudflare's whoami only answers class-CH TXT and only on
//     Cloudflare's own resolvers, so it is a direct query to
//     1.1.1.1; the Go system resolver cannot send CH queries.
//   - OpenDNS myip is an A query that only OpenDNS resolvers
//     answer meaningfully, so it goes directly to
//     resolver1.opendns.com (208.67.222.222).
func DefaultWhoamiServices() []WhoamiService {
	return []WhoamiService{
		{Name: "Akamai whoami", QueryName: "whoami.akamai.net",
			QType: QTypeTXT, QClass: QClassIN},
		{Name: "Google whoami", QueryName: "o-o.myaddr.l.google.com",
			QType: QTypeTXT, QClass: QClassIN},
		{Name: "Cloudflare whoami", QueryName: "whoami.cloudflare",
			QType: QTypeTXT, QClass: QClassCH, Server: "1.1.1.1:53"},
		{Name: "OpenDNS myip", QueryName: "myip.opendns.com",
			QType: QTypeA, QClass: QClassIN, Server: "208.67.222.222:53"},
	}
}

// WhoamiTransport performs one whoami query and returns its raw
// answers. Injectable so tests never touch the network.
type WhoamiTransport func(ctx context.Context, svc WhoamiService) ([]string, error)

// DefaultWhoamiTransport queries via the system resolver (Server
// == "") or raw UDP to svc.Server, reusing BuildDNSQueryClass and
// ParseDNSAnswers for the wire format.
func DefaultWhoamiTransport(ctx context.Context, svc WhoamiService) ([]string, error) {
	if svc.Server == "" {
		if svc.QClass != QClassIN && svc.QClass != 0 {
			return nil, fmt.Errorf("系统解析器不支持 QCLASS=%d 查询", svc.QClass)
		}
		switch svc.QType {
		case QTypeTXT:
			return net.DefaultResolver.LookupTXT(ctx, svc.QueryName)
		case QTypeA:
			addrs, err := net.DefaultResolver.LookupIPAddr(ctx, svc.QueryName)
			if err != nil {
				return nil, err
			}
			out := make([]string, 0, len(addrs))
			for _, a := range addrs {
				out = append(out, a.IP.String())
			}
			return out, nil
		default:
			return nil, fmt.Errorf("系统解析器不支持 QTYPE=%d 查询", svc.QType)
		}
	}
	qclass := svc.QClass
	if qclass == 0 {
		qclass = QClassIN
	}
	var d net.Dialer
	conn, err := d.DialContext(ctx, "udp", svc.Server)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	return exchangeWhoamiQuery(ctx, conn, svc, qclass)
}

// exchangeWhoamiQuery writes one wire query on conn and parses the
// response. Split from the UDP dial so tests can drive it over
// net.Pipe where real UDP is unavailable.
func exchangeWhoamiQuery(ctx context.Context, conn net.Conn,
	svc WhoamiService, qclass uint16) ([]string, error) {
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	if _, err := conn.Write(BuildDNSQueryClass(svc.QueryName, svc.QType, qclass)); err != nil {
		return nil, err
	}
	buf := make([]byte, 2048)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, err
	}
	msg := buf[:n]
	if len(msg) < 12 || binary.BigEndian.Uint16(msg[0:2]) != 0x4d42 || msg[2]&0x80 == 0 {
		return nil, fmt.Errorf("%s 返回的不是有效的 DNS 响应", svc.Server)
	}
	return ParseDNSAnswers(msg)
}

// ProbeWhoami runs every service concurrently (each with its own
// timeout; <=0 means 4s) and returns one DNSCheck per service in
// the input order. A nil services slice means
// DefaultWhoamiServices; a nil transport means
// DefaultWhoamiTransport. A transport that ignores ctx cannot
// block the result past the timeout: that check is reported as
// timed out instead.
func ProbeWhoami(ctx context.Context, services []WhoamiService,
	transport WhoamiTransport, timeout time.Duration) []DNSCheck {
	if ctx == nil {
		ctx = context.Background()
	}
	if services == nil {
		services = DefaultWhoamiServices()
	}
	if transport == nil {
		transport = DefaultWhoamiTransport
	}
	if timeout <= 0 {
		timeout = 4 * time.Second
	}
	checks := make([]DNSCheck, len(services))
	done := make(chan int, len(services))
	for i, svc := range services {
		go func(i int, svc WhoamiService) {
			sctx, cancel := context.WithTimeout(ctx, timeout)
			defer cancel()
			type result struct {
				answers []string
				err     error
			}
			resCh := make(chan result, 1)
			start := time.Now()
			go func() {
				answers, err := transport(sctx, svc)
				resCh <- result{answers, err}
			}()
			check := DNSCheck{
				Name:      svc.Name,
				Server:    svc.ServerLabel(),
				Answers:   []string{},
				Kind:      "whoami",
				QueryName: svc.QueryName,
				Direct:    svc.Server != "",
			}
			select {
			case r := <-resCh:
				check.LatencyMs = time.Since(start).Milliseconds()
				if r.err != nil {
					check.Error = r.err.Error()
				} else {
					check.Answers = r.answers
				}
			case <-sctx.Done():
				check.LatencyMs = time.Since(start).Milliseconds()
				check.Error = fmt.Sprintf("查询超时（%s）", formatApproxSeconds(timeout))
				check.ErrorCode = "timeout"
			}
			checks[i] = check
			done <- i
		}(i, svc)
	}
	for range services {
		<-done
	}
	return checks
}

// ExtractIPs pulls the IP addresses out of whoami answers (TXT
// answers may carry surrounding text), normalised and deduped in
// first-seen order. Non-IP answers yield nothing, never a guess.
func ExtractIPs(answers []string) []string {
	var out []string
	seen := map[string]bool{}
	for _, a := range answers {
		for _, tok := range strings.FieldsFunc(a, func(r rune) bool {
			return r == ' ' || r == '\t' || r == ',' || r == ';' || r == '"'
		}) {
			ip := net.ParseIP(strings.TrimSpace(tok))
			if ip == nil {
				continue
			}
			s := ip.String()
			if !seen[s] {
				seen[s] = true
				out = append(out, s)
			}
		}
	}
	return out
}

// MergeWhoamiChecks collapses per-service whoami checks into the
// single "系统解析器" check shape existing callers already render:
// answers are every usable egress IP found, and Error is set only
// when every service failed (naming each failure). This alone
// upgrades a caller that still feeds checks[0] into LeakVerdict:
// one backup service succeeding is enough to judge.
func MergeWhoamiChecks(checks []DNSCheck) DNSCheck {
	merged := DNSCheck{Name: "系统解析器", Answers: []string{}, Kind: "system"}
	var servers, failures []string
	latencySet := false
	for _, c := range checks {
		servers = append(servers, c.Server)
		ips := ExtractIPs(c.Answers)
		if c.Error == "" && len(ips) > 0 {
			for _, ip := range ips {
				found := false
				for _, have := range merged.Answers {
					if have == ip {
						found = true
						break
					}
				}
				if !found {
					merged.Answers = append(merged.Answers, ip)
				}
			}
			if !latencySet || c.LatencyMs < merged.LatencyMs {
				merged.LatencyMs = c.LatencyMs
				latencySet = true
			}
			continue
		}
		reason := c.Error
		if reason == "" {
			reason = "回答中无可用 IP"
		}
		failures = append(failures, c.Name+"："+reason)
		if !latencySet && c.LatencyMs > merged.LatencyMs {
			merged.LatencyMs = c.LatencyMs
		}
	}
	merged.Server = strings.Join(servers, "；")
	if len(merged.Answers) == 0 {
		if len(failures) == 0 {
			merged.Error = "未执行 whoami 查询"
			merged.ErrorCode = "not-run"
		} else {
			merged.Error = strings.Join(failures, "；")
		}
	}
	return merged
}

// ---------- leak verdict ----------

// LeakEvidence is everything AssessLeak may judge from. DoHOK and
// SystemViaTUN are caller-asserted facts (remote DoH probe
// succeeded; system DNS queries are routed into the TUN/core) used
// only when every whoami probe failed — they never override a
// measured whoami answer.
type LeakEvidence struct {
	Connected    bool
	ExitIP       string
	Whoami       []DNSCheck // per-service results from ProbeWhoami
	DoHOK        bool
	SystemViaTUN bool
}

// LeakAssessment is a verdict plus its machine-readable level:
// "no-leak" (measured match), "leak-risk" (measured mismatch),
// "evidence-no-leak" (no measurement; inferred from DoH+TUN
// evidence only), "inconclusive", or "disconnected". The levels
// keep an evidence-based inference from ever being presented as a
// measured result.
type LeakAssessment struct {
	Level   string `json:"level"`
	Verdict string `json:"verdict"`
	// ResolverIPs/FailedCount are the structured parameters
	// behind Verdict, for UI localisation.
	ResolverIPs []string `json:"resolverIps,omitempty"`
	FailedCount int      `json:"failedCount,omitempty"`
}

func truncateRunes(s string, max int) string {
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max]) + "…"
}

// AssessLeak judges DNS leakage from whoami evidence. While
// connected: any whoami egress equal to the exit IP is a measured
// no-leak; measured egresses that all differ are a leak risk
// (with the remote-DoH-egress caveat); every whoami failing is
// inconclusive — unless the remote DoH probe succeeded and system
// DNS goes through the TUN, in which case it reports a clearly
// labelled evidence-based inference, not a measurement.
func AssessLeak(ev LeakEvidence) LeakAssessment {
	if !ev.Connected {
		return LeakAssessment{Level: "disconnected",
			Verdict: "未连接：系统解析器出口为本地网络出口，连接后再检测才能判断是否泄露"}
	}
	type success struct {
		name string
		ips  []string
	}
	var successes []success
	var failures []string
	for _, c := range ev.Whoami {
		ips := ExtractIPs(c.Answers)
		if c.Error == "" && len(ips) > 0 {
			successes = append(successes, success{c.Name, ips})
			continue
		}
		reason := c.Error
		if reason == "" {
			reason = "回答中无可用 IP"
		}
		failures = append(failures, c.Name+"（"+truncateRunes(reason, 120)+"）")
	}
	failDetail := "无 whoami 查询结果"
	if len(failures) > 0 {
		failDetail = strings.Join(failures, "；")
	}
	var resolverIPs []string
	seenIP := map[string]bool{}
	for _, s := range successes {
		for _, ip := range s.ips {
			if !seenIP[ip] {
				seenIP[ip] = true
				resolverIPs = append(resolverIPs, ip)
			}
		}
	}
	finish := func(level, verdict string) LeakAssessment {
		return LeakAssessment{Level: level, Verdict: verdict,
			ResolverIPs: resolverIPs, FailedCount: len(failures)}
	}

	exitIP := strings.TrimSpace(ev.ExitIP)
	if ip := net.ParseIP(exitIP); ip != nil {
		exitIP = ip.String()
	} else {
		exitIP = ""
	}
	if exitIP == "" {
		if len(successes) == 0 {
			return finish("inconclusive", fmt.Sprintf(
				"无法判定：已连接但未取得出口 IP，且 whoami 查询全部失败（%s）", failDetail))
		}
		var seen []string
		for _, s := range successes {
			seen = append(seen, s.name+"="+strings.Join(s.ips, ","))
		}
		return finish("inconclusive", fmt.Sprintf(
			"无法判定：已连接但未取得出口 IP，无法与解析器出口（%s）比对",
			strings.Join(seen, "；")))
	}

	var mismatched []string
	for _, s := range successes {
		for _, ip := range s.ips {
			if ip == exitIP {
				verdict := fmt.Sprintf("%s 出口与出口 IP 一致（%s），未见 DNS 泄露",
					s.name, exitIP)
				if len(mismatched) > 0 {
					verdict += fmt.Sprintf("；另有 %s 出口不同，多为远程 DoH 服务商出口与节点出口差异",
						strings.Join(mismatched, "；"))
				}
				if len(failures) > 0 {
					verdict += fmt.Sprintf("（%d 个 whoami 服务查询失败，不影响已测得的结论）",
						len(failures))
				}
				return finish("no-leak", verdict)
			}
		}
		mismatched = append(mismatched, s.name+"="+strings.Join(s.ips, ","))
	}
	if len(successes) > 0 {
		return finish("leak-risk", fmt.Sprintf(
			"解析器出口（%s）与出口 IP（%s）不一致，存在 DNS 泄露风险；"+
				"也可能是远程 DoH 服务商出口与节点出口不同所致，请结合远程 DNS 检查结果判断",
			strings.Join(mismatched, "；"), exitIP))
	}

	// Every whoami probe failed: no measurement exists. Only the
	// combination of a working remote DoH and system DNS routed
	// through the TUN supports even an inference, and it is
	// labelled as inference, never as a measured no-leak.
	if ev.DoHOK && ev.SystemViaTUN {
		return finish("evidence-no-leak", fmt.Sprintf(
			"无法直接判定：%d 个 whoami 服务全部失败（%s），没有实测到解析器出口；"+
				"但远程 DoH 查询正常、且系统 DNS 查询经 TUN 进入核心，"+
				"基于这两项证据推断未见泄露迹象——这是推断，不是 whoami 实测结论，"+
				"whoami 服务恢复后请复测确认",
			len(ev.Whoami), failDetail))
	}
	missing := []string{}
	if !ev.DoHOK {
		missing = append(missing, "远程 DoH 未确认正常")
	}
	if !ev.SystemViaTUN {
		missing = append(missing, "未确认系统 DNS 查询经 TUN")
	}
	return finish("inconclusive", fmt.Sprintf(
		"无法判定：%d 个 whoami 服务全部失败（%s），且%s，证据不足以推断是否泄露",
		len(ev.Whoami), failDetail, strings.Join(missing, "、")))
}

// LeakVerdictEvidence is AssessLeak's verdict text only.
func LeakVerdictEvidence(ev LeakEvidence) string {
	return AssessLeak(ev).Verdict
}

// LeakVerdict judges one system-resolver egress answer set against
// the proxy exit IP. Kept for existing callers; new callers should
// probe with ProbeWhoami and judge with AssessLeak so a single
// whoami service failing no longer forces "无法判定".
func LeakVerdict(connected bool, exitIP string, systemAnswers []string, systemErr string) string {
	return AssessLeak(LeakEvidence{
		Connected: connected,
		ExitIP:    exitIP,
		Whoami: []DNSCheck{{
			Name:    "系统解析器",
			Answers: systemAnswers,
			Error:   systemErr,
		}},
	}).Verdict
}
