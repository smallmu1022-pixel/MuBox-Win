// Package ruleset downloads sing-box binary rule sets (.srs) to a
// local file the kernel then loads as {type:local}. A download is
// validated (HTTP 200, SRS magic, size cap) before anything touches
// disk, and the file is replaced atomically, so a failed update
// always keeps the previous rule set — never a truncated or HTML
// error page where the kernel expects binary rules.
package ruleset

import (
	"bytes"
	"compress/zlib"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"mubox-win/internal/appinfo"
)

// Defaults for Download.
const (
	DefaultTimeout  = 30 * time.Second
	DefaultMaxBytes = 32 << 20 // 32 MiB; the largest default .srs is a few MiB
)

// Magic is the sing-box rule-set binary header.
var Magic = []byte("SRS")

// Options tunes Download; zero values take the defaults.
type Options struct {
	Client    *http.Client  // nil = http.DefaultClient
	Timeout   time.Duration // <=0 = DefaultTimeout; total budget across routes in DownloadRouted
	MaxBytes  int64         // <=0 = DefaultMaxBytes
	AllowJSON bool          // source-format .json rule set instead of .srs

	// clientForRoute overrides per-route clients in tests.
	clientForRoute func(Route) *http.Client
}

// Route is one download path for a rule set.
type Route string

const (
	RouteProxy  Route = "proxy"
	RouteDirect Route = "direct"
)

// Routes is the attempt order: while the engine runs, the mixed
// inbound proxy first (the app's own process is direct-routed by
// TUN self-rules, so a plain download bypasses the chain and raw
// GitHub gets reset on direct connections), direct as fallback;
// while disconnected, direct only.
func Routes(engineRunning bool, proxyPort int) []Route {
	if engineRunning && proxyPort > 0 && proxyPort <= 65535 {
		return []Route{RouteProxy, RouteDirect}
	}
	return []Route{RouteDirect}
}

// FetchError is a classified, sanitised download failure: category
// and a short Chinese label, never the URL, IP, port or raw
// English error text. Host (domain only) is kept for logs.
type FetchError struct {
	Category string // reset|timeout|dns|http|invalid|io|network
	Label    string
	Host     string
}

func (e *FetchError) Error() string { return "规则集下载失败：" + e.Label }

// Classify maps any Download error to its FetchError (wrapping
// unknown errors as network with a generic label).
func Classify(err error) *FetchError {
	var fe *FetchError
	if errors.As(err, &fe) {
		return fe
	}
	return &FetchError{Category: "network", Label: "网络错误"}
}

// ClassifyNetError maps a raw network error to a sanitised
// FetchError (category + Chinese label, host domain only).
func ClassifyNetError(err error, host string) *FetchError {
	return classifyNetErr(err, host)
}

func classifyNetErr(err error, host string) *FetchError {
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return &FetchError{Category: "dns", Label: "域名解析失败（DNS）", Host: host}
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return &FetchError{Category: "timeout", Label: "下载超时", Host: host}
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return &FetchError{Category: "timeout", Label: "下载超时", Host: host}
	}
	msg := strings.ToLower(err.Error())
	for _, marker := range []string{
		"forcibly closed", "connection reset", "broken pipe",
		"connection aborted", "unexpected eof", "eof",
	} {
		if strings.Contains(msg, marker) {
			return &FetchError{Category: "reset", Label: "连接被重置", Host: host}
		}
	}
	return &FetchError{Category: "network", Label: "网络错误", Host: host}
}

// Result is one rule set's update outcome for Summarize.
type Result struct {
	Name  string
	Route Route
	Err   error
}

// Summarize renders the user-facing update summary: counts plus
// failed names with classified reasons only — no URLs, IPs, ports
// or raw error text. Failed sets keep their previous file.
func Summarize(results []Result, engineRunning bool) string {
	succeeded := 0
	var failures []string
	for _, r := range results {
		if r.Err == nil {
			succeeded++
		} else {
			failures = append(failures, r.Name+"（"+Classify(r.Err).Label+"）")
		}
	}
	msg := fmt.Sprintf("规则集更新完成：成功 %d 个，失败 %d 个", succeeded, len(failures))
	if len(failures) > 0 {
		msg += "；失败：" + strings.Join(failures, "；")
		msg += "。失败项已保留旧规则集"
		if !engineRunning {
			msg += "；直连下载失败，可连接代理后重试"
		}
	}
	return msg
}

// ClientForRoute builds the HTTP client for one download route:
// proxy goes through the mixed inbound, direct never honours
// env/system proxy. Shared by rule-set, subscription-adjacent and
// update downloads so route behaviour cannot drift.
func ClientForRoute(route Route, proxyPort int) *http.Client {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = nil // direct never honours env/system proxy
	if route == RouteProxy {
		if proxyURL, err := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", proxyPort)); err == nil {
			tr.Proxy = http.ProxyURL(proxyURL)
		}
	}
	return &http.Client{Transport: tr}
}

// DownloadRouted downloads via Routes(engineRunning, proxyPort)
// in order, falling back to the next route on failure. It returns
// the route that succeeded, or the last route attempted with the
// classified error. Each attempt shares the total timeout budget.
func DownloadRouted(rawURL, destPath string, opts Options, engineRunning bool, proxyPort int) (Route, error) {
	routes := Routes(engineRunning, proxyPort)
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	perAttempt := timeout / time.Duration(len(routes))
	var lastErr error
	for _, route := range routes {
		attempt := opts
		attempt.Timeout = perAttempt
		if opts.clientForRoute != nil {
			attempt.Client = opts.clientForRoute(route)
		} else if opts.Client == nil {
			attempt.Client = ClientForRoute(route, proxyPort)
		}
		if err := Download(rawURL, destPath, attempt); err != nil {
			lastErr = err
			continue
		}
		return route, nil
	}
	return routes[len(routes)-1], lastErr
}

// Download fetches rawURL and atomically installs it at destPath
// (0600, parent directory created 0700). Any failure — bad URL,
// non-200 status, oversize body, missing SRS magic, timeout —
// leaves an existing destPath untouched and returns an explicit
// error naming the cause.
func Download(rawURL, destPath string, opts Options) error {
	rawURL = strings.TrimSpace(rawURL)
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" ||
		(!strings.EqualFold(u.Scheme, "https") && !strings.EqualFold(u.Scheme, "http")) {
		return &FetchError{Category: "invalid", Label: "下载地址无效"}
	}
	if strings.TrimSpace(destPath) == "" {
		return &FetchError{Category: "io", Label: "本地保存路径为空"}
	}
	host := u.Hostname()
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	maxBytes := opts.MaxBytes
	if maxBytes <= 0 {
		maxBytes = DefaultMaxBytes
	}
	client := opts.Client
	if client == nil {
		client = http.DefaultClient
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return &FetchError{Category: "invalid", Label: "下载地址无效", Host: host}
	}
	req.Header.Set("User-Agent", appinfo.UserAgent())
	resp, err := client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return &FetchError{Category: "timeout", Host: host,
				Label: fmt.Sprintf("下载超时（约%.1f秒）", timeout.Seconds())}
		}
		return classifyNetErr(err, host)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return &FetchError{Category: "http", Host: host,
			Label: fmt.Sprintf("HTTP %d 状态", resp.StatusCode)}
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		if ctx.Err() != nil {
			return &FetchError{Category: "timeout", Host: host,
				Label: fmt.Sprintf("下载超时（约%.1f秒）", timeout.Seconds())}
		}
		return classifyNetErr(err, host)
	}
	if int64(len(body)) > maxBytes {
		return &FetchError{Category: "invalid", Host: host,
			Label: fmt.Sprintf("文件过大（超过 %d MB 上限），已拒绝保存", maxBytes>>20)}
	}
	if err := ValidateContent(body, opts.AllowJSON); err != nil {
		fe := Classify(err)
		fe.Host = host
		return fe
	}
	if err := writeAtomic(destPath, body); err != nil {
		return &FetchError{Category: "io", Host: host, Label: "本地保存失败"}
	}
	return nil
}

// MaxSRSVersion is the highest binary rule-set version the
// pinned kernel (sing-box v1.15.0-beta.8) is known to load. A
// newer version byte means the file was built for a newer kernel:
// reject it at download time and keep the old file instead of
// letting the next connect fail inside the kernel.
const MaxSRSVersion = 4

// ValidateContent structurally validates a downloaded rule set
// before it replaces the previous file (trial load): a source
// (.json) set must strictly parse as one JSON object carrying a
// rules array (no trailing garbage, sane version when present);
// a binary (.srs) set must carry the SRS magic, a supported
// version byte, and a zlib payload that fully decompresses
// (checksum included) within a sane size. Anything else — HTML
// error pages, truncated bodies, corrupt payloads — is rejected
// and the caller keeps the old file.
func ValidateContent(body []byte, allowJSON bool) error {
	if allowJSON {
		return validateJSONContent(body)
	}
	return validateSRSContent(body)
}

func validateJSONContent(body []byte) error {
	invalid := func(label string) error {
		return &FetchError{Category: "invalid", Label: label}
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	var doc map[string]json.RawMessage
	if err := dec.Decode(&doc); err != nil || doc == nil {
		return invalid("下载内容不是有效的 JSON 规则集")
	}
	// Strict: nothing but whitespace may follow the object.
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return invalid("下载内容不是有效的 JSON 规则集（尾部有多余数据）")
	}
	if raw, ok := doc["version"]; ok {
		var version float64
		if err := json.Unmarshal(raw, &version); err != nil ||
			version != float64(int(version)) || version < 1 || version > MaxSRSVersion {
			return invalid("JSON 规则集版本不受支持")
		}
	}
	raw, ok := doc["rules"]
	if !ok {
		return invalid("JSON 规则集缺少 rules 字段")
	}
	var rules []json.RawMessage
	if err := json.Unmarshal(raw, &rules); err != nil {
		return invalid("JSON 规则集 rules 字段不是数组")
	}
	for _, rule := range rules {
		var obj map[string]json.RawMessage
		if err := json.Unmarshal(rule, &obj); err != nil || obj == nil {
			return invalid("JSON 规则集 rules 条目不是对象")
		}
	}
	return nil
}

func validateSRSContent(body []byte) error {
	invalid := func(label string) error {
		return &FetchError{Category: "invalid", Label: label}
	}
	if !bytes.HasPrefix(body, Magic) {
		return invalid("下载内容不是有效的规则集（缺少 SRS 头）")
	}
	// Header is magic + one version byte, then the zlib payload.
	if len(body) < len(Magic)+3 {
		return invalid("下载内容不是有效的规则集（文件过短）")
	}
	if version := body[len(Magic)]; version < 1 || version > MaxSRSVersion {
		return invalid("规则集版本不受当前内核支持")
	}
	zr, err := zlib.NewReader(bytes.NewReader(body[len(Magic)+1:]))
	if err != nil {
		return invalid("下载内容不是有效的规则集（数据损坏）")
	}
	defer zr.Close()
	// Trial-decompress fully (verifies the zlib checksum) with a
	// cap so a zip bomb cannot expand without bound.
	n, err := io.Copy(io.Discard, io.LimitReader(zr, (256<<20)+1))
	if err != nil || n == 0 || n > 256<<20 {
		return invalid("下载内容不是有效的规则集（数据损坏）")
	}
	return nil
}

// writeAtomic writes data to a temp file in the destination
// directory (0600) and renames it over destPath, so readers never
// see a half-written rule set.
func writeAtomic(destPath string, data []byte) error {
	dir := filepath.Dir(destPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("规则集目录创建失败: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".ruleset-*.tmp")
	if err != nil {
		return fmt.Errorf("规则集临时文件创建失败: %w", err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName) // no-op after a successful rename
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return fmt.Errorf("规则集文件权限设置失败: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return fmt.Errorf("规则集写入失败: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return fmt.Errorf("规则集写入失败: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("规则集写入失败: %w", err)
	}
	if err := replaceFile(tmpName, destPath); err != nil {
		return fmt.Errorf("规则集保存失败: %w", err)
	}
	return nil
}
