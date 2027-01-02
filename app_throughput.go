package main

// Batch 3 throughput: MTU auto-probe, manual front-bandwidth
// measurement, and shared HTTP connection pools.
//
// Defaults are unchanged: MTU auto-probe and front bandwidth
// measurement only run when Liu explicitly enables/triggers
// them, and measurement never switches fronts by itself — it
// reports and recommends, restoring urltest auto afterwards.

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// ---------- shared HTTP pools (connection reuse) ----------

// One transport per destination class, reused for the whole
// process: the 1s traffic poll, clash_api reads/switches,
// exit-IP lookups and chain probes previously built a fresh
// client (and for proxy probes a fresh Transport) per call, so
// every request paid a new TCP (+TLS through the chain)
// handshake and idle connections were thrown away. Bodies are
// drained before close at every call site so connections
// actually return to these pools.
var (
	clashTransport = &http.Transport{
		MaxIdleConns:        8,
		MaxIdleConnsPerHost: 4,
		IdleConnTimeout:     90 * time.Second,
	}
	directTransport = &http.Transport{
		Proxy:               http.ProxyFromEnvironment,
		MaxIdleConns:        8,
		MaxIdleConnsPerHost: 4,
		IdleConnTimeout:     90 * time.Second,
	}
	proxyTransportsMu sync.Mutex
	proxyTransports   = map[int]*http.Transport{}
)

// proxyTransport returns the shared transport for the local
// mixed inbound on port (chain probes, exit IP, bandwidth).
func proxyTransport(port int) *http.Transport {
	proxyTransportsMu.Lock()
	defer proxyTransportsMu.Unlock()
	if tr, ok := proxyTransports[port]; ok {
		return tr
	}
	proxyURL, _ := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", port))
	tr := &http.Transport{
		Proxy:               http.ProxyURL(proxyURL),
		MaxIdleConns:        8,
		MaxIdleConnsPerHost: 4,
		IdleConnTimeout:     90 * time.Second,
	}
	proxyTransports[port] = tr
	return tr
}

func clashHTTPClient(timeout time.Duration) *http.Client {
	return &http.Client{Timeout: timeout, Transport: clashTransport}
}

// drainClose reads a bounded remainder and closes the body so
// the connection returns to its pool for reuse.
func drainClose(body io.ReadCloser, limit int64) {
	_, _ = io.Copy(io.Discard, io.LimitReader(body, limit))
	_ = body.Close()
}

// ---------- MTU auto-probe ----------

type ifaceMTU struct {
	Name     string
	MTU      int
	Up       bool
	Loopback bool
}

// chooseAutoTunMTU picks the TUN MTU from physical interfaces:
// the largest up, non-loopback, non-MuBox interface MTU minus
// 100 bytes of proxy encapsulation headroom, clamped to
// 1280..1500. On a standard 1500 link this yields 1400 —
// exactly the previous default, so enabling auto-probe on a
// normal network changes nothing; on a 1492 PPPoE link it
// yields 1392 instead of fragmenting at 1400. No usable
// interface (or only our own TUN) falls back to 1400. The
// second return names the interface used, "" on fallback.
func chooseAutoTunMTU(ifaces []ifaceMTU) (int, string) {
	bestMTU, bestName := 0, ""
	for _, iface := range ifaces {
		if !iface.Up || iface.Loopback || iface.MTU < 1280 {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(iface.Name), "MuBox") {
			continue // our own TUN adapter, not the physical link
		}
		if iface.MTU > bestMTU {
			bestMTU, bestName = iface.MTU, iface.Name
		}
	}
	if bestMTU == 0 {
		return 1400, ""
	}
	mtu := bestMTU - 100
	if mtu < 1280 {
		mtu = 1280
	}
	if mtu > 1500 {
		mtu = 1500
	}
	return mtu, bestName
}

// probeAutoTunMTU reads the OS interface list and applies
// chooseAutoTunMTU; any OS error falls back to 1400.
func probeAutoTunMTU() (int, string) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return 1400, ""
	}
	list := make([]ifaceMTU, 0, len(ifaces))
	for _, iface := range ifaces {
		list = append(list, ifaceMTU{
			Name:     iface.Name,
			MTU:      iface.MTU,
			Up:       iface.Flags&net.FlagUp != 0,
			Loopback: iface.Flags&net.FlagLoopback != 0,
		})
	}
	return chooseAutoTunMTU(list)
}

// ---------- front bandwidth measurement ----------

// frontBandwidthBytes caps one front's download sample;
// frontBandwidthTimeout bounds it. 8 MiB is enough to separate
// a rate-limited front (tens of Mbps) from a healthy one
// without burning much airport traffic per manual run.
const (
	frontBandwidthBytes   = 8 << 20
	frontBandwidthTimeout = 20 * time.Second
	frontBandwidthURL     = "https://speed.cloudflare.com/__down?bytes=8388608"
)

// FrontBandwidthResult is one front's measured download rate.
type FrontBandwidthResult struct {
	Name  string  `json:"name"`
	Mbps  float64 `json:"mbps"`
	Bytes int64   `json:"bytes"`
	Ms    int64   `json:"ms"`
	Error string  `json:"error,omitempty"`
}

// FrontBandwidthReport is the manual measurement outcome:
// per-front rates plus a recommendation. Nothing is switched
// automatically; urltest auto is restored before returning.
type FrontBandwidthReport struct {
	Results     []FrontBandwidthResult `json:"results"`
	Recommended string                 `json:"recommended"`
	Message     string                 `json:"message"`
}

// recommendFront returns the fastest successfully measured
// front, or "" when nothing measured. Ties keep list order.
func recommendFront(results []FrontBandwidthResult) string {
	best, bestMbps := "", 0.0
	for _, r := range results {
		if r.Error == "" && r.Mbps > bestMbps {
			best, bestMbps = r.Name, r.Mbps
		}
	}
	return best
}

// measureDownload downloads up to maxBytes through client and
// reports the achieved rate. A short/failed sample is an
// error, never a fabricated rate.
func measureDownload(client *http.Client, rawURL string, maxBytes int64) (int64, time.Duration, error) {
	start := time.Now()
	resp, err := client.Get(rawURL)
	if err != nil {
		return 0, time.Since(start), err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		drainClose(resp.Body, 4096)
		return 0, time.Since(start), fmt.Errorf("测速下载 HTTP %d", resp.StatusCode)
	}
	n, err := io.Copy(io.Discard, io.LimitReader(resp.Body, maxBytes))
	elapsed := time.Since(start)
	if err != nil && n < 256<<10 {
		return n, elapsed, err
	}
	if n < 256<<10 {
		return n, elapsed, fmt.Errorf("测速样本太小（%d 字节），结果不可靠", n)
	}
	return n, elapsed, nil
}

func mbpsOf(bytes int64, elapsed time.Duration) float64 {
	if bytes <= 0 || elapsed <= 0 {
		return 0
	}
	return float64(bytes) * 8 / elapsed.Seconds() / 1e6
}

// MeasureFrontBandwidth manually measures download throughput
// through each active chain front in turn (selector pinned per
// front, then restored to urltest auto) so a rate-limited
// front can be spotted and avoided by choice. It never
// switches the running chain on its own. Requires a connected
// chain; a single front is measured as-is.
func (a *App) MeasureFrontBandwidth() FrontBandwidthReport {
	if !a.frontBWmu.TryLock() {
		return FrontBandwidthReport{Message: "前置带宽测速正在进行，请等它完成"}
	}
	defer a.frontBWmu.Unlock()

	a.mu.Lock()
	running := a.engine.Running()
	fronts := append([]string(nil), a.activeChain...)
	port := a.settings.ProxyPort
	gen := a.connectGen
	secret := a.clashSecret
	a.mu.Unlock()
	if !running {
		return FrontBandwidthReport{Message: "未连接：先连接链式代理再测前置带宽"}
	}
	if len(fronts) == 0 {
		return FrontBandwidthReport{Message: "当前不是链式代理（无前置节点），无需测前置带宽"}
	}

	client := &http.Client{
		Timeout:   frontBandwidthTimeout,
		Transport: proxyTransport(port),
	}
	results := make([]FrontBandwidthResult, 0, len(fronts))
	for i, name := range fronts {
		a.mu.Lock()
		still := gen == a.connectGen && a.engine.Running()
		a.mu.Unlock()
		if !still {
			return FrontBandwidthReport{
				Results: results,
				Message: "连接已切换，测速中止（已测结果仅供参考）",
			}
		}
		if len(fronts) > 1 {
			if err := selectDetourMember(fmt.Sprintf("front-%d", i), secret); err != nil {
				results = append(results, FrontBandwidthResult{
					Name: name, Error: "切换到该前置失败: " + err.Error(),
				})
				continue
			}
		}
		n, elapsed, err := measureDownload(client, frontBandwidthURL, frontBandwidthBytes)
		r := FrontBandwidthResult{Name: name, Bytes: n, Ms: elapsed.Milliseconds()}
		if err != nil {
			r.Error = err.Error()
		} else {
			r.Mbps = mbpsOf(n, elapsed)
		}
		results = append(results, r)
		a.chainLog("front_bandwidth front=%s mbps=%.1f bytes=%d ms=%d err=%v",
			name, r.Mbps, n, r.Ms, err)
	}
	if len(fronts) > 1 {
		// Always hand the chain back to urltest auto: measuring
		// must not leave a front pinned by side effect.
		a.mu.Lock()
		still := gen == a.connectGen && a.engine.Running()
		a.mu.Unlock()
		if still {
			_ = selectDetourMember("front", secret)
		}
	}
	recommended := recommendFront(results)
	msg := "测速完成，已恢复自动选前置（未自动切换）"
	if recommended != "" {
		msg = fmt.Sprintf("测速完成，推荐前置：%s（已恢复自动选前置，未自动切换；限速前置可在编辑出口时取消勾选）", recommended)
	}
	return FrontBandwidthReport{Results: results, Recommended: recommended, Message: msg}
}
