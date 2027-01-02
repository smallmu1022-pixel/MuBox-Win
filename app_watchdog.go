package main

import (
	"context"
	"fmt"
	"net"
	"os"
	"strconv"
	"time"

	"github.com/wailsapp/wails/v2/pkg/runtime"

	"mubox-win/internal/tray"
	"mubox-win/internal/winreg"
)

// Disconnect watchdog (batch A): while a connection is supposed to
// be up, probe the core's mixed inbound every 3s. Three
// consecutive failures (~9s) mean the core died or wedged without
// the UI noticing: restore the system proxy (only our own value,
// via ClearSystemProxyIfOurs), stop the engine, mark disconnected
// and pop a dialog so the user is not left browsing through a dead
// proxy port in silence.
//
// This is NOT a kill switch and must never be described as one:
// between the core dying and the third failed probe there is a
// ~9s window (3 probes x 3s, plus up to 1s dial timeout each) in
// which system-proxy traffic fails against the dead port, and
// after the restore that traffic goes direct. Nothing blocks
// traffic in that window; the watchdog only bounds how long the
// broken state lasts and makes it visible.
const (
	watchdogInterval     = 3 * time.Second
	watchdogFailLimit    = 3
	watchdogDialTimeout  = time.Second
	watchdogWindowSecond = 9 // 3 probes x 3s, stated to the user verbatim
)

// core.log cap/rotation (batch A): the kernel appends to core.log
// directly (info level when the running log is on), so without a
// cap a long session grows it without bound. Over coreLogMaxBytes
// it rotates to core.log.1 (one generation kept, total on disk
// bounded by ~2x the cap) and a fresh core.log starts. Rotation
// runs before core start (rename always works then) and on every
// watchdog tick while running; while the core holds the file open
// Windows may refuse the rename, in which case the file is capped
// in place to its last coreLogKeepBytes instead (same best-effort
// truncate ClearRunningLog already does), and a failure of both is
// retried on the next tick and logged once, not every 3s.
const (
	coreLogMaxBytes  = 8 << 20
	coreLogKeepBytes = 1 << 20
)

// watchdogProbe / watchdogRestoreProxy are vars so tests can drive
// the tick logic without a real core or registry.
var watchdogProbe = func(port int) bool {
	if port <= 0 {
		return false
	}
	conn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), watchdogDialTimeout)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

var watchdogRestoreProxy = winreg.ClearSystemProxyIfOurs

func (a *App) watchdogLoop() {
	ticker := time.NewTicker(watchdogInterval)
	defer ticker.Stop()
	for range ticker.C {
		a.watchdogTick()
	}
}

// watchdogTick is one probe round. It also carries the periodic
// core.log cap so no second timer wakes the process.
func (a *App) watchdogTick() {
	a.maybeRotateCoreLog()
	a.mu.Lock()
	if a.quitting || a.activeMode == "" {
		a.watchdogFails = 0
		a.mu.Unlock()
		return
	}
	gen := a.connectGen
	port := a.activeProxyPort
	if port <= 0 {
		port = a.settings.ProxyPort
	}
	running := a.engine.Running()
	a.mu.Unlock()

	// Probe outside mu: a wedged core must not stall node clicks
	// behind the app lock for the dial timeout. The generation
	// guard below discards a result that belongs to a connection
	// the user already replaced/disconnected while we probed
	// (restart holds mu across disconnect+start, so a probe that
	// raced it re-locks only after the new gen is in place).
	alive := running && watchdogProbe(port)

	a.mu.Lock()
	if a.quitting || a.activeMode == "" || a.connectGen != gen {
		a.mu.Unlock()
		return
	}
	if alive {
		a.watchdogFails = 0
		a.mu.Unlock()
		return
	}
	a.watchdogFails++
	fails := a.watchdogFails
	a.logLocked(fmt.Sprintf("watchdog probe failed count=%d/%d port=%d engine_running=%v", fails, watchdogFailLimit, port, running))
	if fails < watchdogFailLimit {
		a.mu.Unlock()
		return
	}
	a.watchdogFails = 0
	st, ctx := a.watchdogDisconnectLocked(port)
	a.mu.Unlock()
	if ctx != nil {
		// Bring the window forward: a dialog queued behind a
		// tray-hidden window would leave the disconnect silent,
		// which is the exact failure this watchdog exists to end.
		a.showWindow()
		runtime.EventsEmit(ctx, "connection-watchdog", map[string]any{
			"status":        st,
			"windowSeconds": watchdogWindowSecond,
		})
	}
}

// watchdogDisconnectLocked tears the dead connection down in the
// same order as disconnectLocked (proxy restore first, so browsers
// stop pointing at the dead port even if engine Stop hangs) and
// returns the disconnected status for the popup. Caller holds mu.
func (a *App) watchdogDisconnectLocked(port int) (Status, context.Context) {
	a.stopTrafficPoll()
	restoreErr := watchdogRestoreProxy(port)
	stopErr := a.engine.Stop()
	tray.SetConnected(false)
	a.connectGen++ // cancel pending pin-fallback / probes of the dead connection
	a.pinnedHosts = nil
	a.frontNameCache, a.frontNameAt = "", time.Time{}
	a.activeMode = ""
	a.activeChain = nil
	a.activeProxyPort = 0
	a.speedUp, a.speedDown, a.lastPoll = 0, 0, time.Time{}
	a.connectedAt = 0
	a.exitIP = ""
	a.saveTrafficLocked()
	// Always recorded, even with the running-log switch off: this
	// is the evidence line for "it disconnected by itself". The
	// window wording is deliberate — not a kill switch.
	a.logErrorLocked(fmt.Sprintf("watchdog: core unreachable %d probes x %ds (~%ds window, not a kill switch: traffic in that window may have failed against the dead port and goes direct after restore); system proxy restored err=%v engine_stop err=%v",
		watchdogFailLimit, int(watchdogInterval/time.Second), watchdogWindowSecond, restoreErr, stopErr))
	msg := fmt.Sprintf("连接已断开：内核连续 %d 次探活失败（约 %d 秒窗口），已恢复系统代理。这不是 kill switch，窗口内流量可能已直连，请重新连接。",
		watchdogFailLimit, watchdogWindowSecond)
	if restoreErr != nil {
		msg += " 系统代理恢复失败: " + restoreErr.Error()
	}
	return a.statusLocked(msg), a.ctx
}

// maybeRotateCoreLog caps core.log on the watchdog tick. Logging
// is transition-only: one line when a rotation/cap lands, one
// line when both rename and in-place cap fail (retried silently
// on later ticks until it succeeds or the file shrinks).
func (a *App) maybeRotateCoreLog() {
	path, err := configFilePath("core.log")
	if err != nil {
		return
	}
	outcome, size := rotateCoreLog(path)
	a.mu.Lock()
	defer a.mu.Unlock()
	switch outcome {
	case "rotated", "capped":
		a.coreLogRotateFailLogged = false
		a.logLocked(fmt.Sprintf("core.log %s size_before=%d cap=%d", outcome, size, coreLogMaxBytes))
	case "failed":
		if !a.coreLogRotateFailLogged {
			a.coreLogRotateFailLogged = true
			a.logErrorLocked(fmt.Sprintf("core.log over cap size=%d cap=%d but rotate/cap failed (core holds the file?); retrying each tick, next core start rotates before opening", size, coreLogMaxBytes))
		}
	default: // under cap / missing
		a.coreLogRotateFailLogged = false
	}
}

// rotateCoreLog bounds one log file: over coreLogMaxBytes it
// renames path to path+".1" (replacing the previous generation)
// and starts a fresh empty file; if the rename is refused (the
// running core holds it open on Windows) it caps in place to the
// last coreLogKeepBytes. Returns the outcome ("", "rotated",
// "capped", "failed") and the size seen.
func rotateCoreLog(path string) (string, int64) {
	info, err := os.Stat(path)
	if err != nil || info.Size() <= coreLogMaxBytes {
		return "", 0
	}
	size := info.Size()
	_ = os.Remove(path + ".1")
	if err := os.Rename(path, path+".1"); err == nil {
		if err := os.WriteFile(path, nil, 0o600); err == nil {
			return "rotated", size
		}
		// Fresh file could not be created; the core recreates it
		// on next start, and .1 holds the old content either way.
		return "rotated", size
	}
	tail := readLogTail(path, coreLogKeepBytes)
	if err := os.WriteFile(path, []byte(tail), 0o600); err == nil {
		if after, serr := os.Stat(path); serr == nil && after.Size() <= coreLogKeepBytes {
			return "capped", size
		}
	}
	return "failed", size
}
