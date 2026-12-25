package main

// DNS pin fallback (Beta3 item 10, Liu: 预解析阿里优先 + 钉IP失败
// 自动回退域名，两个都做).
//
// With DNS 覆写 on, buildConfigLocked pins the pre-resolved server
// IP into the outbound instead of the domain. Pre-resolution now
// prefers Ali DoH for reachability, but a domestic resolver can
// return a blocked/wrong IP for airport server domains; pinned,
// that IP makes every dial fail with no recovery. The protection:
// the post-connect probe (chain or single-node) failing on a
// pinned connection triggers exactly one automatic rebuild with
// domain dialing (same node/fronts/mode), the suspect cache
// entries are invalidated, and the fallback probe logs recovered /
// still_failed for the advisor. 覆写 off (pinned=0) never triggers
// and adds no probe. Manual 测整链 failures never trigger it —
// only the post-connect probe of that connection generation.

import (
	"fmt"
	"time"
)

// shouldPinFallback is the pure gate: same connection generation
// (user disconnect/switch/reconnect supersede), core still
// running, something was actually pinned, and the once-per-user-
// connect cap not yet spent.
func shouldPinFallback(gen, currentGen uint64, running bool, pinned int, used bool) bool {
	return gen == currentGen && running && pinned > 0 && !used
}

// maybePinFallback performs the one-shot domain rebuild. It holds
// a.mu for the whole rebuild (config build + disconnect + start),
// so user operations queue behind it instead of racing; a probe
// that waited on the lock while the user disconnected/switched
// sees a generation mismatch and does nothing.
func (a *App) maybePinFallback(gen uint64, pinnedHosts []string, exitName string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !shouldPinFallback(gen, a.connectGen, a.engine.Running(), len(pinnedHosts), a.pinFallbackUsed) {
		return
	}
	a.pinFallbackUsed = true
	// The pinned answers are suspect (blocked/wrong IP): drop
	// them so the next pre-resolution re-queries instead of
	// re-pinning the same bad IP. Nodes/selections untouched.
	a.fronts.Invalidate(pinnedHosts)
	a.logLocked(fmt.Sprintf("dns_pin_fallback reason=probe_failed pinned=%d exit=%s (rebuilding with domain dialing, cache invalidated)",
		len(pinnedHosts), exitName))
	connectStart := time.Now()
	cfg, frontNames, _, err := a.buildConfigLockedOpts(true)
	if err != nil {
		// Old pinned core keeps running; advisor reads the
		// still_failed marker as pinned+domain both failed.
		a.logLocked(fmt.Sprintf("dns_pin_fallback still_failed exit=%s err=%v (domain rebuild config failed)", exitName, err))
		return
	}
	_ = a.disconnectLocked()
	// pinFallback=true: startLocked keeps pinFallbackUsed spent
	// and launches the verifying probe that logs recovered /
	// still_failed. Front selection returns to urltest auto.
	_ = a.startLocked(cfg, frontNames, nil, true, connectStart)
}
