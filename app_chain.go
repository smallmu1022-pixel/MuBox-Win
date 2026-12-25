package main

// Chain front failover (Android v1.4.2 nested-selector semantics).
//
// Multi-front exits detour through selector "detour-sel" whose
// default member is the urltest group "front" (configgen). The
// urltest group alone cannot be switched by the app, and its
// initial check races the first dials: remote DNS (detour proxy)
// pinned to an unchecked front-0 and every exchange timed out
// (mozilla.cloudflare-dns.com, 10s, Liu log 2026-12-23, smart
// mode — where the old chain probe did not even run).
//
// After connect, in every mode whose final outbound is the proxy,
// probe through the mixed inbound. On failure with 2+ fronts,
// select each front-* member in turn and re-probe; the first
// working front is pinned for 10 minutes, then selection returns
// to "front" (urltest auto). All fronts failing restores auto and
// logs the real error — never a fake "connected".

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"mubox-win/internal/agent"
)

const chainFrontPinWindow = 10 * time.Minute

// selectDetourMember switches the nested selector via clash_api.
func selectDetourMember(member string) error {
	body, _ := json.Marshal(map[string]string{"name": member})
	req, err := http.NewRequest(http.MethodPut,
		"http://127.0.0.1:9090/proxies/detour-sel", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	client := &http.Client{Timeout: 2 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("clash_api select %s: HTTP %d", member, resp.StatusCode)
	}
	return nil
}

// chainStillActive reports whether the connection that launched
// this probe is still the running one: same connect generation
// (user disconnect/switch/reconnect all bump it) and same fronts.
func (a *App) chainStillActive(gen uint64, frontNames []string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if gen != a.connectGen || !a.engine.Running() || len(a.activeChain) != len(frontNames) {
		return false
	}
	for i := range frontNames {
		if a.activeChain[i] != frontNames[i] {
			return false
		}
	}
	return true
}

func (a *App) chainLog(format string, args ...any) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.logLocked(fmt.Sprintf(format, args...))
}

// chainFrontName maps a clash_api outbound tag (front-N) back to
// the front node name; anything else (empty, out of range, the
// urltest group tag itself) yields "".
func chainFrontName(tag string, frontNames []string) string {
	var idx int
	if _, err := fmt.Sscanf(tag, "front-%d", &idx); err == nil &&
		idx >= 0 && idx < len(frontNames) {
		return frontNames[idx]
	}
	return ""
}

// currentChainFront resolves which front is actually carrying the
// chain right now, for the probe log line: probe ok/FAILED used to
// name only the exit, so a multi-front log never showed which
// front urltest had picked (or whether one was pinned). Modes:
// single (one front, no selector), auto (urltest group in
// charge), pinned (detour-sel fixed on one front-*), unknown
// (clash_api did not answer yet — logged as such, never guessed).
func currentChainFront(frontNames []string) (name, mode string) {
	if len(frontNames) == 1 {
		return frontNames[0], "single"
	}
	now := clashNow("detour-sel")
	if now == "front" || now == "" {
		if name := chainFrontName(clashNow("front"), frontNames); name != "" {
			return name, "auto"
		}
		return "unknown", "unknown"
	}
	if name := chainFrontName(now, frontNames); name != "" {
		return name, "pinned"
	}
	return "unknown", "unknown"
}

// chainProbeAsync runs the post-connect discriminating probe and,
// for multi-front chains, the front failover described above.
// pinnedHosts non-empty means this connection pinned pre-resolved
// IPs (DNS 覆写): a final probe failure then triggers the one-shot
// domain-dialing fallback (app_dns_pin.go). pinFallback marks the
// probe of that fallback rebuild itself: success logs recovered,
// failure logs still_failed and never loops. With no fronts this
// is the single-node pinned probe (only launched when pinned or
// fallback, so 覆写-off single nodes keep zero extra probes).
func (a *App) chainProbeAsync(port int, testURL, exitName string, frontNames, frontLabels []string, gen uint64, pinnedHosts []string, pinFallback bool) {
	// label renders a front for logs: name（source·fp8） when the
	// parallel labels slice is present, plain name otherwise.
	label := func(name string) string {
		for i, n := range frontNames {
			if n == name && i < len(frontLabels) {
				return frontLabels[i]
			}
		}
		return name
	}
	start := time.Now()
	err := probeViaProxyErr(port, testURL)
	if len(frontNames) == 0 {
		// Single node probe (pinned-IP check, fallback rebuild,
		// or v1.0.4Beta1 advisor evidence on final-is-proxy
		// connections). Verdict goes to memory either way so the
		// unreachable card fires without the log switch.
		a.recordNodeProbeByName(exitName, err == nil)
		if err == nil {
			a.chainLog("node probe ok exit=%s ms=%d", exitName, time.Since(start).Milliseconds())
			if pinFallback {
				a.chainLog("dns_pin_fallback recovered exit=%s (domain dialing works)", exitName)
			}
			return
		}
		a.chainLog("node probe FAILED exit=%s err=%v", exitName, err)
		if pinFallback {
			a.chainLog("dns_pin_fallback still_failed exit=%s err=%v (pinned IP and domain both failed)", exitName, err)
		} else {
			a.maybePinFallback(gen, pinnedHosts, exitName)
		}
		return
	}
	frontName, frontMode := currentChainFront(frontNames)
	a.recordChainEvent(agent.ChainEvent{Exit: exitName, Front: frontName, HotMs: time.Since(start).Milliseconds(), OK: err == nil, Source: "connect"})
	if err == nil {
		a.recordChainProbeResult(exitName, false, time.Since(start).Milliseconds())
		a.recordNodeProbeByName(exitName, true)
		a.chainLog("chain probe ok exit=%s front=%s front_mode=%s ms=%d",
			exitName, label(frontName), frontMode, time.Since(start).Milliseconds())
		if pinFallback {
			a.chainLog("dns_pin_fallback recovered exit=%s (domain dialing works)", exitName)
		}
		return
	}
	if len(frontNames) < 2 {
		a.recordChainProbeResult(exitName, true, 0)
		a.chainLog("chain probe FAILED exit=%s front=%s front_mode=%s err=%v",
			exitName, label(frontName), frontMode, err)
		if pinFallback {
			a.chainLog("dns_pin_fallback still_failed exit=%s err=%v (pinned IP and domain both failed)", exitName, err)
		} else {
			a.maybePinFallback(gen, pinnedHosts, exitName)
		}
		return
	}
	a.chainLog("chain probe FAILED exit=%s front=%s front_mode=%s err=%v (trying %d fronts)",
		exitName, label(frontName), frontMode, err, len(frontNames))
	lastErr := err
	var failedFronts []string
	for i, name := range frontNames {
		if !a.chainStillActive(gen, frontNames) {
			return
		}
		member := fmt.Sprintf("front-%d", i)
		if serr := selectDetourMember(member); serr != nil {
			lastErr = serr
			continue
		}
		probeStart := time.Now()
		if perr := probeViaProxyErrTimeout(port, testURL, 5*time.Second); perr == nil {
			a.recordChainProbeResult(exitName, false, time.Since(probeStart).Milliseconds())
			a.recordNodeProbeByName(exitName, true)
			a.recordFrontSwitch()
			a.chainLog("chain front switched exit=%s front=%s ms=%d (pinned %s, then auto)",
				exitName, label(name), time.Since(probeStart).Milliseconds(), chainFrontPinWindow)
			if pinFallback {
				a.chainLog("dns_pin_fallback recovered exit=%s (domain dialing works)", exitName)
			}
			// Return to urltest auto after the pin window, unless
			// the user disconnected or reconnected another chain.
			time.AfterFunc(chainFrontPinWindow, func() {
				if a.chainStillActive(gen, frontNames) {
					if serr := selectDetourMember("front"); serr == nil {
						name, mode := currentChainFront(frontNames)
						a.chainLog("chain front returned to auto exit=%s front=%s front_mode=%s",
							exitName, label(name), mode)
					}
				}
			})
			return
		} else {
			lastErr = perr
			// Defer failure history until the final verdict: if
			// every front fails but all fronts measure OK, the
			// exit is the suspect and fronts must not be blamed.
			failedFronts = append(failedFronts, name)
			a.chainLog("chain front failed exit=%s front=%s err=%v", exitName, label(name), perr)
		}
	}
	if a.chainStillActive(gen, frontNames) {
		_ = selectDetourMember("front")
	}
	a.recordChainProbeResult(exitName, true, 0)
	if a.frontBlameSuppressed(frontNames) {
		// DNS mismatch / parse-failure majority / unknown or
		// all-OK evidence: the fault is not proven to be the
		// fronts, so they collect no failure history.
		a.chainLog("chain probe FAILED exit=%s all %d fronts failed, front blame suppressed (dns/exit/unknown evidence): front failure history not recorded err=%v",
			exitName, len(frontNames), lastErr)
	} else {
		for _, name := range failedFronts {
			a.recordFrontFailure(name, exitName, "probe_failed")
		}
		a.chainLog("chain probe FAILED exit=%s all %d fronts failed err=%v",
			exitName, len(frontNames), lastErr)
	}
	// Front failover exhausted: only now may a pinned-IP failure
	// fall back to domain dialing (once, generation-checked), so
	// front switching never storms into rebuilds.
	if pinFallback {
		a.chainLog("dns_pin_fallback still_failed exit=%s err=%v (pinned IP and domain both failed)", exitName, lastErr)
	} else {
		a.maybePinFallback(gen, pinnedHosts, exitName)
	}
}

// clashNow returns the "now" member of a clash_api proxy group.
func clashNow(group string) string {
	client := &http.Client{Timeout: 800 * time.Millisecond}
	resp, err := client.Get("http://127.0.0.1:9090/proxies/" + group)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	var body struct {
		Now string `json:"now"`
	}
	if json.NewDecoder(resp.Body).Decode(&body) != nil {
		return ""
	}
	return strings.TrimSpace(body.Now)
}
