package delay

// TCP ping latency, aligned with Android's AUTO method
// (LatencyRoutePolicy): TCP-based protocols (VLESS/Trojan/AnyTLS/
// SOCKS/HTTP) measure a physical TCP connect to the node server,
// while Hysteria2 (UDP) and VLESS/Trojan over QUIC transport keep
// the through-proxy core URL test — a TCP connect to a UDP port
// would always time out. Chain-exit nodes also stay on the core
// path (app layer): pinging the exit directly would report the
// direct latency, not the real chained one.
//
// Caliber matches Android LatencyProbe.tcpPing: name resolution
// is not counted, only the connect handshake; IPv4 addresses are
// tried first; every resolved address is tried in turn inside one
// shared timeout budget; the result is at least 1ms.

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Method is the automatically judged delay-test method for a
// node (Liu, 2026-12-23: 自动判定协议测速通用 — one auto rule for
// every protocol, no manual method choice).
type Method int

const (
	// MethodTCPPing measures a physical TCP connect (Android AUTO
	// caliber for TCP-based protocols).
	MethodTCPPing Method = iota
	// MethodCoreURL measures the real through-proxy path with the
	// core URL test.
	MethodCoreURL
)

// Traits carries everything the auto judgement looks at. The app
// layer fills it from the parsed node; delay stays node-agnostic.
type Traits struct {
	Protocol    string
	Transport   string
	HTTPVersion int      // http outbound version pin (3 = HTTP/3/QUIC)
	Network     []string // outbound network list, e.g. ["udp"]
	Chain       bool     // chain exit with checked fronts
}

// Classify judges the delay method for any of the six protocols:
//
//   - hysteria2 (UDP/QUIC): core — TCP connect to a UDP port
//     always times out.
//   - QUIC transport (vless/trojan): core, same reason.
//   - HTTP version 3 (HTTP/3 over QUIC): core.
//   - UDP-only network list: core — no TCP listener to ping.
//   - Chain exit: core — pinging the exit directly reports the
//     direct latency, not the real chained one.
//   - Unknown protocol: core — a real through-proxy result beats
//     a fake-fast TCP connect to something unrecognised.
//   - Everything else (vless/trojan/anytls/socks/http over TCP):
//     TCP ping, Android AUTO caliber.
//
// A TCP-ping failure still gets one core retry in the app layer,
// so a node whose server does not answer bare TCP connects
// (UDP-only, port-knocking, anycast) is judged by the real path
// instead of being written off as timeout.
func Classify(t Traits) Method {
	protocol := strings.ToLower(strings.TrimSpace(t.Protocol))
	transport := strings.ToLower(strings.TrimSpace(t.Transport))
	if t.Chain {
		return MethodCoreURL
	}
	switch protocol {
	case "hysteria2", "hy2":
		return MethodCoreURL
	case "vless", "trojan", "anytls", "socks", "http":
	default:
		return MethodCoreURL
	}
	if transport == "quic" {
		return MethodCoreURL
	}
	if protocol == "http" && t.HTTPVersion == 3 {
		return MethodCoreURL
	}
	if len(t.Network) > 0 {
		hasTCP := false
		for _, item := range t.Network {
			if strings.EqualFold(strings.TrimSpace(item), "tcp") {
				hasTCP = true
			}
		}
		if !hasTCP {
			return MethodCoreURL
		}
	}
	return MethodTCPPing
}

// NeedsCoreTest is the protocol+transport shorthand for Classify
// (Android LatencyRoutePolicy.requiresUrlTestForTcpPing).
func NeedsCoreTest(protocol, transport string) bool {
	return Classify(Traits{Protocol: protocol, Transport: transport}) == MethodCoreURL
}

// TcpTarget is one node endpoint for TCP ping. Host may be a
// pre-resolved IP (app layer resolves server domains before the
// test, so a running TUN cannot capture the lookup) or a domain.
type TcpTarget struct {
	ID   string
	Name string
	Host string
	Port int
}

// clampTimeoutMs bounds a probe timeout the Android way:
// coerceIn(1, MAX_CORE_TIMEOUT_MS); <=0 means the package default.
func clampTimeoutMs(timeoutMs int) int {
	if timeoutMs <= 0 {
		return TimeoutMs
	}
	if timeoutMs > MaxTimeoutMs {
		return MaxTimeoutMs
	}
	return timeoutMs
}

// isConnRefused reports a refused connect on every platform.
// errors.Is(err, syscall.ECONNREFUSED) alone is not enough on
// Windows: there syscall.ECONNREFUSED is an invented
// APPLICATION_ERROR value, while a real refused connectex fails
// with WSAECONNREFUSED (10061) — CI #66 caught exactly that, the
// raw English error leaked through instead of 连接被拒绝.
func isConnRefused(err error) bool {
	if errors.Is(err, syscall.ECONNREFUSED) {
		return true
	}
	var errno syscall.Errno
	if errors.As(err, &errno) && int(errno) == 10061 { // WSAECONNREFUSED
		return true
	}
	msg := err.Error()
	return strings.Contains(msg, "actively refused") ||
		strings.Contains(msg, "connection refused")
}

// TcpPing measures one TCP connect handshake to host:port.
// On failure it returns -1 and an error that keeps the cause
// （域名解析失败 / 连接被拒绝 / 超时 / 已取消）, never a fabricated
// delay.
func TcpPing(ctx context.Context, host string, port, timeoutMs int) (int, error) {
	host = strings.TrimSpace(host)
	if host == "" || port < 1 || port > 65535 {
		return -1, fmt.Errorf("节点地址无效")
	}
	timeout := time.Duration(clampTimeoutMs(timeoutMs)) * time.Millisecond

	// Resolution is not counted (Android caliber). A pre-resolved
	// IP skips it entirely.
	var ips []net.IP
	if ip := net.ParseIP(host); ip != nil {
		ips = []net.IP{ip}
	} else {
		addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
		if err != nil {
			if ctx.Err() != nil {
				return -1, fmt.Errorf("已取消: %w", ctx.Err())
			}
			return -1, fmt.Errorf("域名解析失败: %w", err)
		}
		for _, a := range addrs {
			ips = append(ips, a.IP)
		}
		if len(ips) == 0 {
			return -1, fmt.Errorf("域名解析失败: 无可用地址")
		}
		// IPv4 first, matching the core's prefer_ipv4 caliber.
		sort.SliceStable(ips, func(i, j int) bool {
			return ips[i].To4() != nil && ips[j].To4() == nil
		})
	}

	deadline := time.Now().Add(timeout)
	sawRefusal := false
	var lastErr error
	for _, ip := range ips {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			break
		}
		// Bind to a physical interface so a running TUN
		// cannot answer the handshake locally (<1ms fake
		// delay while connected, Liu 2026-12-23).
		dialer, bound, tunUp := bindDialer(ip, remaining)
		started := time.Now()
		conn, err := dialer.DialContext(ctx, "tcp",
			net.JoinHostPort(ip.String(), fmt.Sprint(port)))
		if err == nil {
			elapsed := time.Since(started).Milliseconds()
			conn.Close()
			if fakeLocalAnswer(elapsed, bound, tunUp, ip) {
				return -1, fmt.Errorf("连接中测速被 TUN 本地应答，无法测真实延迟")
			}
			if elapsed < 1 {
				elapsed = 1
			}
			return int(elapsed), nil
		}
		if ctx.Err() != nil {
			return -1, fmt.Errorf("已取消: %w", ctx.Err())
		}
		if isConnRefused(err) {
			sawRefusal = true
		}
		lastErr = err
	}
	if sawRefusal {
		return -1, fmt.Errorf("连接被拒绝")
	}
	if lastErr != nil {
		var nerr net.Error
		if errors.As(lastErr, &nerr) && nerr.Timeout() {
			return -1, fmt.Errorf("连接超时")
		}
		return -1, lastErr
	}
	return -1, fmt.Errorf("连接超时")
}

// TestTcpAll TCP-pings every target with at most concurrency in
// flight (same bounds as Client.TestAll). Results come back in
// input order; progress calls are serialized and fire once per
// finished node, cancelled ones included.
func TestTcpAll(ctx context.Context, targets []TcpTarget,
	concurrency, timeoutMs int,
	progress func(done, total int, r Result)) []Result {
	results := make([]Result, len(targets))
	if len(targets) == 0 {
		return results
	}
	if concurrency <= 0 {
		concurrency = DefaultConcurrency
	}
	if concurrency > 50 { // TCP connects are cheap; core URL tests stay capped at 20
		concurrency = 50
	}
	if concurrency > len(targets) {
		concurrency = len(targets)
	}

	var mu sync.Mutex
	done := 0
	report := func(r Result) {
		mu.Lock()
		done++
		d := done
		if progress != nil {
			progress(d, len(targets), r)
		}
		mu.Unlock()
	}

	jobs := make(chan int)
	var wg sync.WaitGroup
	for w := 0; w < concurrency; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				t := targets[i]
				r := Result{ID: t.ID, Name: t.Name}
				if ctx.Err() != nil {
					r.DelayMs = -1
					r.Error = fmt.Sprintf("已取消: %v", ctx.Err())
					r.ErrKind = ErrKindCancelled
				} else if ms, err := TcpPing(ctx, t.Host, t.Port, timeoutMs); err != nil {
					r.DelayMs = -1
					r.Error = err.Error()
					r.ErrKind = ClassifyDelayError(err)
				} else {
					r.DelayMs = ms
				}
				results[i] = r
				report(r)
			}
		}()
	}
	for i := range targets {
		jobs <- i
	}
	close(jobs)
	wg.Wait()
	return results
}
