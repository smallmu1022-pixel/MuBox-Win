package diag

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

// IPv6 leak detection. Three evidence channels, and the verdict
// never claims more than they support:
//
//   - the machine's global IPv6 addresses (no global address =
//     no native IPv6 surface to leak through);
//   - a native IPv6 egress probe (forced tcp6, no proxy). MuBox
//     itself has an own-process direct rule inside the TUN, so in
//     TUN mode this probe succeeding measures the app's own direct
//     egress, NOT other apps leaking — AssessIPv6 must not call
//     that a leak;
//   - a through-proxy IPv6 egress probe (mixed inbound). Under the
//     default ipv4_only DNS strategy the core answers AAAA with an
//     empty NOERROR, so this probe fails by design: that is the
//     protection working, neither a leak nor proof the exit lacks
//     IPv6.

// IPv6Check is one egress probe result. ErrorCode classifies the
// failure for UI localisation: dns|connect|timeout|http|not-v6|
// not-connected|no-endpoint. Error keeps the raw detail.
type IPv6Check struct {
	Kind      string `json:"kind"` // native|proxy
	Address   string `json:"address,omitempty"`
	LatencyMs int64  `json:"latencyMs"`
	Error     string `json:"error,omitempty"`
	ErrorCode string `json:"errorCode,omitempty"`
}

// IPv6LeakResult is the diagnostics-page IPv6 card payload. Level
// is machine-readable (no-surface|no-leak|evidence-no-leak|
// leak-risk|broken-v6|inconclusive|disconnected); Verdict is the
// Chinese sentence for logs/older frontends, the UI renders its
// own language from Level plus the structured fields.
type IPv6LeakResult struct {
	Connected         bool      `json:"connected"`
	Level             string    `json:"level"`
	Verdict           string    `json:"verdict"`
	TakeoverMode      string    `json:"takeoverMode"`
	EffectiveStrategy string    `json:"effectiveStrategy"`
	StrictRoute       bool      `json:"strictRoute"`
	GlobalAddresses   []string  `json:"globalAddresses"`
	Native            IPv6Check `json:"native"`
	Proxy             IPv6Check `json:"proxy"`
}

// IPv6Evidence is everything AssessIPv6 may judge from.
type IPv6Evidence struct {
	Connected         bool
	TakeoverMode      string // tun|proxy|system
	EffectiveStrategy string // ipv4_only|ipv6_only|prefer_ipv4
	StrictRoute       bool
	GlobalAddresses   []string
	Native            IPv6Check
	Proxy             IPv6Check
}

// IPv6EchoEndpoints are IPv6-only address-echo services tried in
// order. A reply only counts when it parses as an IPv6 address.
var IPv6EchoEndpoints = []string{
	"https://api6.ipify.org",
	"https://ipv6.icanhazip.com",
}

// ProbeIPv6Echo queries echo endpoints with client until one
// returns a bare IPv6 address. The caller supplies the transport
// (forced-tcp6 direct for native, mixed-inbound proxy for the
// through-proxy probe); this function only validates the answer.
func ProbeIPv6Echo(ctx context.Context, kind string, client *http.Client,
	endpoints []string, timeout time.Duration) IPv6Check {
	check := IPv6Check{Kind: kind}
	if client == nil || len(endpoints) == 0 {
		check.ErrorCode = "no-endpoint"
		check.Error = "没有可用的 IPv6 查询地址"
		return check
	}
	if timeout <= 0 {
		timeout = 6 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	start := time.Now()
	var lastErr error
	var lastCode string
	for _, ep := range endpoints {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, ep, nil)
		if err != nil {
			lastErr, lastCode = err, "connect"
			continue
		}
		resp, err := client.Do(req)
		if err != nil {
			lastErr, lastCode = err, classifyProbeError(err)
			if ctx.Err() != nil {
				break
			}
			continue
		}
		body, rerr := io.ReadAll(io.LimitReader(resp.Body, 128))
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			lastErr = fmt.Errorf("%s 返回 HTTP %d", ep, resp.StatusCode)
			lastCode = "http"
			continue
		}
		if rerr != nil {
			lastErr, lastCode = rerr, "connect"
			continue
		}
		ip := net.ParseIP(strings.TrimSpace(string(body)))
		if ip == nil || ip.To4() != nil {
			lastErr = fmt.Errorf("%s 返回的不是 IPv6 地址", ep)
			lastCode = "not-v6"
			continue
		}
		check.Address = ip.String()
		check.LatencyMs = time.Since(start).Milliseconds()
		return check
	}
	check.LatencyMs = time.Since(start).Milliseconds()
	check.ErrorCode = lastCode
	if lastErr != nil {
		check.Error = truncateRunes(lastErr.Error(), 160)
	}
	return check
}

// classifyProbeError buckets a transport error. DNS failures are
// distinguished because under ipv4_only a through-proxy DNS
// failure is the AAAA interception working, not a broken exit.
func classifyProbeError(err error) string {
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return "dns"
	}
	if strings.Contains(err.Error(), "no such host") ||
		strings.Contains(err.Error(), "server misbehaving") {
		return "dns"
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return "timeout"
	}
	if strings.Contains(err.Error(), "deadline exceeded") ||
		strings.Contains(err.Error(), "i/o timeout") {
		return "timeout"
	}
	return "connect"
}

// AssessIPv6 judges IPv6 leakage from the evidence. See the
// package comment for what each probe can and cannot prove.
func AssessIPv6(ev IPv6Evidence) (level, verdict string) {
	if len(ev.GlobalAddresses) == 0 {
		return "no-surface",
			"本机没有全局 IPv6 地址，没有原生 IPv6 泄漏面"
	}
	if !ev.Connected {
		v := "未连接：连接后再检测才能判断 IPv6 是否泄露"
		if ev.Native.Address != "" {
			v += fmt.Sprintf("（当前原生 IPv6 出口 %s）", ev.Native.Address)
		}
		return "disconnected", v
	}
	if ev.TakeoverMode != "tun" {
		// System-proxy / proxy-only takeover: apps that ignore
		// the proxy use the native stack, so a measured native
		// IPv6 egress while connected is a real leak surface.
		if ev.Native.Address != "" {
			return "leak-risk", fmt.Sprintf(
				"当前接管模式不是 TUN，未走代理的应用可经原生 IPv6（%s）直连，存在 IPv6 泄露风险；切换 TUN 接管可捕获 IPv6 流量",
				ev.Native.Address)
		}
		return "inconclusive",
			"无法判定：本机有全局 IPv6 地址但原生 IPv6 探针未成功（端点可能不可达），不能证明未走代理的应用不会经 IPv6 直连"
	}
	// TUN takeover: IPv6 traffic from other apps enters the TUN
	// (fd00::1/126 + auto_route). The native probe only measures
	// MuBox's own direct egress and is never leak evidence here.
	if ev.Proxy.Address != "" {
		if ev.Native.Address != "" && ev.Proxy.Address == ev.Native.Address {
			return "leak-risk", fmt.Sprintf(
				"代理 IPv6 出口与原生 IPv6 出口相同（%s），IPv6 可能未真正经节点出口，请检查链路",
				ev.Proxy.Address)
		}
		return "no-leak", fmt.Sprintf(
			"IPv6 经代理出口（%s），未见 IPv6 泄露", ev.Proxy.Address)
	}
	if ev.EffectiveStrategy == "ipv4_only" {
		return "evidence-no-leak",
			"解析策略为仅 IPv4：AAAA 查询被拦截、应用拿不到 IPv6 地址，字面 IPv6 流量由 TUN 捕获；基于配置证据推断未见 IPv6 泄露（代理 IPv6 探针因此无法实测，这不是泄漏）"
	}
	if ev.Native.Address != "" {
		return "broken-v6",
			"IPv6 地址已放行但代理 IPv6 出口不通（原生 IPv6 可达）：IPv6 目标会失败或重试，这不是泄漏；可将解析策略切为仅 IPv4 避免等待"
	}
	return "inconclusive",
		"无法判定：原生与代理 IPv6 探针均未成功（端点可能不可达），证据不足以判断 IPv6 出口状态"
}
