package main

// Wired-up diagnostic/settings methods (接通轮 B): backup-DNS health
// switching, update check, route test, DNS leak test, traffic
// clearing and delay persistence. Pure/network logic lives in
// internal/diag so it is unit-testable without Wails.

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"mubox-win/internal/appinfo"
	"mubox-win/internal/diag"
	"mubox-win/internal/settings"
)

// GetAppInfo returns the product metadata (name/company/version/
// licence) for the About page. Single source: internal/appinfo,
// version injected by CI from wails.json productVersion.
func (a *App) GetAppInfo() appinfo.Info { return appinfo.Get() }

const updateAPIURL = "https://api.github.com/repos/smallmu1022-pixel/MuBox-Win/releases/latest"

// version.json asset of the latest release, checked first like
// Android MuBox-Slim; anonymous API is the fallback.
const updateVersionJSONURL = "https://github.com/smallmu1022-pixel/MuBox-Win/releases/latest/download/version.json"

// backupDNSProbeTimeout bounds each direct DoH probe before connect.
// 500ms is plenty for a direct DoH answer; when direct is
// blocked the probe only decides primary-vs-backup for the
// proxied path, so a longer wait just delays every connect.
const backupDNSProbeTimeout = 500 * time.Millisecond

// effectiveRemoteDNSLocked resolves the remote DoH for this
// connection. With backup DNS enabled it validates the backup
// address, probes the primary directly (HTTPS POST, example.com),
// and switches to the backup only when the primary probe fails and
// the backup probe succeeds; both failing is an explicit error and
// the caller must not connect. The switch is logged and surfaced in
// the connect message via a.dnsNote.
func (a *App) effectiveRemoteDNSLocked() (string, error) {
	a.dnsNote = ""
	// Reconnects within the cache TTL reuse the last probe verdict:
	// direct DoH blocked means every probe burns the full
	// 1.2s timeout (Liu log 2026-12-23, config_ms=3702 each
	// reconnect). Settings change invalidates via the key.
	probeKey := a.settings.RemoteDNS + "|" + a.settings.BackupDNS
	if a.settings.BackupDNSEnabled && a.dnsProbeKey == probeKey &&
		diag.DNSProbeCacheValid(a.dnsProbeAt, time.Now()) && a.dnsProbeDNS != "" {
		if a.dnsProbeSwitched {
			a.dnsNote = "已切换备用 DNS"
		}
		return a.dnsProbeDNS, nil
	}
	effective, switched, warning, err := diag.ResolveEffectiveRemoteDNSWithWarning(
		a.settings.RemoteDNS, a.settings.BackupDNS, a.settings.BackupDNSEnabled,
		func(serverURL string) error {
			_, _, perr := diag.ProbeDoH(nil, serverURL, backupDNSProbeTimeout)
			return perr
		})
	if err != nil {
		a.logLocked("backup dns check failed: " + err.Error())
		return "", err
	}
	if warning != "" {
		// Direct-probe failure is not a connection failure (the DoH
		// still runs through the proxy): log only, never surface as
		// a scary failure line under a working connection (Liu).
		a.logLocked(warning)
	}
	if a.settings.BackupDNSEnabled {
		a.dnsProbeKey, a.dnsProbeAt = probeKey, time.Now()
		a.dnsProbeDNS, a.dnsProbeSwitched = effective, switched
	}
	if switched {
		a.dnsNote = "已切换备用 DNS"
		a.logLocked("备用 DNS 已切换: " + a.settings.RemoteDNS +
			" -> " + effective +
			"（主 DoH 直连探测失败，可能是直连被墙而经代理可用；备用仍经代理）")
	}
	return effective, nil
}

// subTimeoutSec returns the configured subscription download
// timeout in seconds (settings.SubUpdateTimeoutSec).
func (a *App) subTimeoutSec() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.settings.SubUpdateTimeoutSec <= 0 {
		return 20
	}
	return a.settings.SubUpdateTimeoutSec
}

// CheckUpdate queries GitHub for the latest MuBox-Win release on
// the routed clients (proxy first while connected, direct
// fallback; direct only while disconnected — see app_update.go).
// 404 (no formal release yet) is reported as such; failures are
// classified summaries, never "already latest".
func (a *App) CheckUpdate() diag.UpdateResult {
	return a.checkUpdateRouted()
}

// RouteTest deduces where target (domain/IP) from process would go
// under the current settings. See diag.RouteTest for the rule order
// and its stated limits (no DNS resolution, .cn suffix deduction).
func (a *App) RouteTest(target, process string) diag.RouteResult {
	a.mu.Lock()
	defer a.mu.Unlock()
	in := diag.RouteInput{
		Mode:             a.settings.Mode,
		DefaultRule:      a.settings.DefaultRule,
		BypassLAN:        a.settings.BypassLAN,
		DirectProcesses:  a.settings.DirectProcesses,
		GeositeCNEnabled: geositeCNEnabled(a.settings),
	}
	for _, e := range a.settings.ProcessExits {
		in.ProcessExits = append(in.ProcessExits,
			diag.ProcessExitRef{Process: e.Process, NodeName: e.NodeName})
	}
	if a.selected >= 0 && a.selected < len(a.nodes) {
		in.ExitNodeName = a.nodes[a.selected].Name
	}
	return diag.RouteTest(in, target, process)
}

// geositeCNEnabled mirrors configgen.DefaultRuleSets: nil map means
// all on; the legacy "cn" key covers geosite-cn when the specific
// key is absent.
func geositeCNEnabled(s settings.Settings) bool {
	if s.RuleSets == nil {
		return true
	}
	if v, ok := s.RuleSets["geosite-cn"]; ok {
		return v
	}
	return s.RuleSets["cn"]
}

// DNSLeakTest really queries: the system resolver (TXT
// whoami.akamai.net, reporting the resolver egress), and DoH
// example.com A against the remote/local settings values plus the
// backup when enabled. Every check reports answers, latency or its
// verbatim error; the verdict compares the system resolver egress
// with the exit IP when connected.
func (a *App) DNSLeakTest() diag.DNSLeakResult {
	a.mu.Lock()
	connected := a.engine.Running()
	viaTUN := connected && a.settings.TakeoverMode == "tun"
	remoteDNS := a.settings.RemoteDNS
	localDNS := a.settings.LocalDNS
	backupEnabled := a.settings.BackupDNSEnabled
	backupDNS := a.settings.BackupDNS
	a.mu.Unlock()

	exitIP := ""
	if connected {
		if ip := a.ExitIP(); !strings.HasPrefix(ip, "查询失败") {
			exitIP = ip
		}
	}

	type job struct {
		kind, name, server string
		run                func() ([]string, int64, error)
	}
	jobs := []job{
		{"system", "系统解析器", "多 whoami 服务", func() ([]string, int64, error) {
			return nil, 0, nil // replaced by ProbeWhoami below
		}},
		{"remote", "远程 DNS", remoteDNS, func() ([]string, int64, error) {
			return diag.ProbeDoH(nil, remoteDNS, 4*time.Second)
		}},
		{"local", "本地 DNS", localDNS, func() ([]string, int64, error) {
			return diag.ProbeDoH(nil, localDNS, 4*time.Second)
		}},
	}
	if backupEnabled {
		jobs = append(jobs, job{"backup", "备用 DNS", backupDNS, func() ([]string, int64, error) {
			return diag.ProbeDoH(nil, backupDNS, 4*time.Second)
		}})
	}

	checks := make([]diag.DNSCheck, len(jobs))
	var wg sync.WaitGroup
	for i, j := range jobs {
		wg.Add(1)
		go func(i int, j job) {
			defer wg.Done()
			answers, latency, err := j.run()
			check := diag.DNSCheck{
				Name: j.name, Server: j.server, Kind: j.kind,
				Answers: []string{}, LatencyMs: latency,
			}
			if err != nil {
				check.Error = err.Error()
			} else {
				check.Answers = answers
			}
			checks[i] = check
		}(i, j)
	}
	wg.Wait()
	// Multi-service whoami: akamai/google via system resolver,
	// cloudflare CH + opendns direct. One success is enough to
	// judge; akamai alone failing no longer blocks the verdict.
	whoami := diag.ProbeWhoami(context.Background(), nil, nil, 4*time.Second)
	checks[0] = diag.MergeWhoamiChecks(whoami)
	dohOK := len(checks) > 1 && checks[1].Error == ""
	assessment := diag.AssessLeak(diag.LeakEvidence{
		Connected: connected, ExitIP: exitIP, Whoami: whoami,
		DoHOK: dohOK, SystemViaTUN: viaTUN,
	})
	return diag.DNSLeakResult{
		Connected: connected,
		ExitIP:    exitIP,
		Checks:    checks,
		Verdict:   assessment.Verdict, VerdictLevel: assessment.Level,
		ResolverIPs: assessment.ResolverIPs,
		FailedCount: assessment.FailedCount,
		DoHOK:       dohOK, ViaTUN: viaTUN,
		Whoami: whoami,
	}
}

// IPv6LeakTest probes native and through-proxy IPv6 egress plus
// the machine's global IPv6 addresses, then judges with
// diag.AssessIPv6. The native probe forces tcp6 with no proxy: in
// TUN mode it measures MuBox's own direct egress (own-process
// rule), which the verdict wording never presents as other apps
// leaking. The proxy probe goes through the mixed inbound so it
// really traverses the selected exit/chain.
func (a *App) IPv6LeakTest() diag.IPv6LeakResult {
	a.mu.Lock()
	connected := a.engine.Running()
	takeover := a.settings.TakeoverMode
	strategy := a.settings.EffectiveDNSStrategy()
	strict := a.settings.TunStrictRoute
	port := a.settings.ProxyPort
	gen := a.connectGen
	a.mu.Unlock()

	global := settings.GlobalIPv6Addresses()
	if global == nil {
		global = []string{}
	}
	nativeClient := &http.Client{Transport: &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "tcp6", addr)
		},
	}}
	var native, proxy diag.IPv6Check
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		native = diag.ProbeIPv6Echo(context.Background(), "native",
			nativeClient, diag.IPv6EchoEndpoints, 6*time.Second)
	}()
	if connected && port > 0 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			proxy = diag.ProbeIPv6Echo(context.Background(), "proxy",
				&http.Client{Transport: proxyTransport(port)},
				diag.IPv6EchoEndpoints, 6*time.Second)
		}()
	} else {
		proxy = diag.IPv6Check{Kind: "proxy", ErrorCode: "not-connected",
			Error: "未连接，未测代理 IPv6 出口"}
	}
	wg.Wait()

	a.mu.Lock()
	switched := gen != a.connectGen
	a.mu.Unlock()
	level, verdict := diag.AssessIPv6(diag.IPv6Evidence{
		Connected: connected, TakeoverMode: takeover,
		EffectiveStrategy: strategy, StrictRoute: strict,
		GlobalAddresses: global, Native: native, Proxy: proxy,
	})
	if switched {
		level = "inconclusive"
		verdict = "无法判定：检测期间连接已切换，请重新检测"
	}
	return diag.IPv6LeakResult{
		Connected: connected, Level: level, Verdict: verdict,
		TakeoverMode: takeover, EffectiveStrategy: strategy,
		StrictRoute: strict, GlobalAddresses: global,
		Native: native, Proxy: proxy,
	}
}

// ClearTraffic zeroes today's traffic counters and persists the
// cleared state, so a restart does not resurrect them.
func (a *App) ClearTraffic() Status {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.traffic.Clear()
	a.saveTrafficLocked()
	return a.statusLocked("今日流量统计已清零")
}

// ---------- delay persistence (delays.json) ----------

// saveDelaysLocked persists measured delays so they survive a
// restart. Caller holds a.mu.
func (a *App) saveDelaysLocked() {
	path, err := configFilePath("delays.json")
	if err != nil {
		return
	}
	if data, err := json.Marshal(a.delays); err == nil {
		writeFile600(path, data)
	}
}

// clearDelaysFileLocked removes delays.json (清空延迟 must not
// resurrect on restart). If removal fails it overwrites with an
// empty map instead. Caller holds a.mu.
func (a *App) clearDelaysFileLocked() {
	path, err := configFilePath("delays.json")
	if err != nil {
		return
	}
	// Remove the .bak mirror too, or loadDelays would
	// resurrect the cleared delays from the backup.
	_ = os.Remove(path + ".bak")
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		writeFile600(path, []byte("{}"))
	}
}

// loadDelays restores persisted delays at startup. A missing file
// (never measured, or cleared) leaves delays empty.
func (a *App) loadDelays() {
	path, err := configFilePath("delays.json")
	if err != nil {
		return
	}
	valid := func(data []byte) bool {
		var m map[string]int
		return json.Unmarshal(data, &m) == nil && m != nil
	}
	data, recovered, bothCorrupt, ok := readStateWithBackup(path, valid)
	if recovered {
		a.stateRecoveryNote += "delays.json 主文件损坏，已从备份恢复；"
	} else if bothCorrupt {
		a.stateRecoveryNote += "delays.json 主文件与备份均损坏，已使用默认状态；"
	}
	if !ok {
		return
	}
	var stored map[string]int
	if json.Unmarshal(data, &stored) != nil {
		return
	}
	if a.delays == nil {
		a.delays = map[string]int{}
	}
	for id, ms := range stored {
		if ms != 0 { // 0 means untested; never persist/restore it
			a.delays[id] = ms
		}
	}
}
