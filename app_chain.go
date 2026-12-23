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

func (a *App) chainStillActive(frontNames []string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.engine.Running() || len(a.activeChain) != len(frontNames) {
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

// chainProbeAsync runs the post-connect discriminating probe and,
// for multi-front chains, the front failover described above.
func (a *App) chainProbeAsync(port int, testURL, exitName string, frontNames []string) {
	start := time.Now()
	err := probeViaProxyErr(port, testURL)
	if err == nil {
		a.chainLog("chain probe ok exit=%s ms=%d", exitName, time.Since(start).Milliseconds())
		return
	}
	if len(frontNames) < 2 {
		a.chainLog("chain probe FAILED exit=%s err=%v", exitName, err)
		return
	}
	a.chainLog("chain probe FAILED exit=%s err=%v (trying %d fronts)", exitName, err, len(frontNames))
	lastErr := err
	for i, name := range frontNames {
		if !a.chainStillActive(frontNames) {
			return
		}
		member := fmt.Sprintf("front-%d", i)
		if serr := selectDetourMember(member); serr != nil {
			lastErr = serr
			continue
		}
		probeStart := time.Now()
		if perr := probeViaProxyErrTimeout(port, testURL, 5*time.Second); perr == nil {
			a.chainLog("chain front switched exit=%s front=%s ms=%d (pinned %s, then auto)",
				exitName, name, time.Since(probeStart).Milliseconds(), chainFrontPinWindow)
			// Return to urltest auto after the pin window, unless
			// the user disconnected or reconnected another chain.
			time.AfterFunc(chainFrontPinWindow, func() {
				if a.chainStillActive(frontNames) {
					if serr := selectDetourMember("front"); serr == nil {
						a.chainLog("chain front returned to auto exit=%s", exitName)
					}
				}
			})
			return
		} else {
			lastErr = perr
			a.chainLog("chain front failed exit=%s front=%s err=%v", exitName, name, perr)
		}
	}
	if a.chainStillActive(frontNames) {
		_ = selectDetourMember("front")
	}
	a.chainLog("chain probe FAILED exit=%s all %d fronts failed err=%v",
		exitName, len(frontNames), lastErr)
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
