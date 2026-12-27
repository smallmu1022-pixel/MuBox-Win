package main

// 猫猫顾问三梯队 app layer (Liu 2026-12-25): capped local history
// persistence, patrol loop, pre-connect check, route explainer,
// redacted report export, undo + persistent ignore. Bottom lines
// unchanged: fully local, no LLM, no auto execution — patrol only
// measures and notifies, adoption still needs confirmation, and
// no credential/URL/address ever enters history or the report.

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/wailsapp/wails/v2/pkg/runtime"

	"mubox-win/internal/agent"
	"mubox-win/internal/delay"
	"mubox-win/internal/appinfo"
	"mubox-win/internal/diag"
	"mubox-win/internal/group"
	"mubox-win/internal/node"
	"mubox-win/internal/settings"
	"mubox-win/internal/tray"
)

// ---------- history persistence (advisor-history.json) ----------

func (a *App) loadAdvisorHistory() {
	path, err := configFilePath("advisor-history.json")
	if err != nil {
		return
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return // first run: empty history, trend rules stay silent
	}
	var h agent.History
	if json.Unmarshal(data, &h) == nil {
		h.Trim()
		a.advisorHist = h
	}
}

// saveAdvisorHistoryLocked trims caps and persists. Caller holds a.mu.
func (a *App) saveAdvisorHistoryLocked() {
	a.advisorHist.Trim()
	path, err := configFilePath("advisor-history.json")
	if err != nil {
		return
	}
	if data, err := json.Marshal(a.advisorHist); err == nil {
		writeFile600(path, data)
	}
}

// recordDelayEvidenceLocked stamps measurement time and failure
// category for recorded delay results. Called from recordDelays
// (single save point per speed test) with RecordableResults only:
// cancelled rows never reach here, so a cancelled test leaves the
// previous delay/DelayAt/ErrKind untouched. Success clears any
// previous ErrKind.
func (a *App) recordDelayEvidenceLocked(results []delay.Result) {
	if a.advisorHist.DelayAt == nil {
		a.advisorHist.DelayAt = map[string]int64{}
	}
	if a.advisorHist.DelayErrKind == nil {
		a.advisorHist.DelayErrKind = map[string]string{}
	}
	now := time.Now().Unix()
	for _, r := range results {
		a.advisorHist.DelayAt[r.ID] = now
		if r.DelayMs > 0 || r.ErrKind == "" {
			delete(a.advisorHist.DelayErrKind, r.ID)
		} else {
			a.advisorHist.DelayErrKind[r.ID] = r.ErrKind
		}
	}
	a.saveAdvisorHistoryLocked()
}

func (a *App) recordSubEvent(ev agent.SubEvent) {
	a.mu.Lock()
	defer a.mu.Unlock()
	ev.At = time.Now().Unix()
	ev.Name = agent.MaskText(ev.Name)
	a.advisorHist.Subs = append(a.advisorHist.Subs, ev)
	a.saveAdvisorHistoryLocked()
}

// resolveFrontIDLocked maps a front display name to its node
// fingerprint id, preferring the selected exit's checked fronts
// (duplicate names across airports resolve to the checked one).
// Caller holds a.mu.
func (a *App) resolveFrontIDLocked(name string) string {
	if name == "" || name == "unknown" {
		return ""
	}
	if a.selected >= 0 && a.selected < len(a.nodes) {
		for _, ref := range a.settings.FrontNamesFor(a.nodes[a.selected].Name) {
			if fn, err := settings.FindNodeRef(a.nodes, ref); err == nil && fn.Name == name {
				return fn.ID()
			}
		}
	}
	for _, n := range a.nodes {
		if n.Name == name {
			return n.ID()
		}
	}
	return ""
}

func (a *App) recordChainEvent(ev agent.ChainEvent) {
	a.mu.Lock()
	defer a.mu.Unlock()
	ev.At = time.Now().Unix()
	if ev.FrontID == "" {
		ev.FrontID = a.resolveFrontIDLocked(ev.Front)
	}
	a.advisorHist.Chain = append(a.advisorHist.Chain, ev)
	a.saveAdvisorHistoryLocked()
}

func (a *App) recordFrontFailure(front, exit, kind string) {
	if front == "" || front == "unknown" {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.advisorHist.FrontFails = append(a.advisorHist.FrontFails, agent.FrontFailure{
		Front: front, FrontID: a.resolveFrontIDLocked(front),
		Exit: exit, At: time.Now().Unix(), Kind: kind,
	})
	if a.curSession != nil {
		a.curSession.Failures++
	}
	a.saveAdvisorHistoryLocked()
}

func (a *App) recordFrontSwitch() {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.curSession != nil {
		a.curSession.Switches++
	}
}

// emitAdvisorRefresh tells the frontend a probe verdict landed so
// the badge/cards update without the user reopening the panel
// (the old flow refreshed 600ms after connect, before the probe
// finished, then never again — failures were invisible).
func (a *App) emitAdvisorRefresh() {
	if a.ctx != nil {
		runtime.EventsEmit(a.ctx, "advisor-refresh", true)
	}
}

// recordNodeProbeResult stores the latest single-node probe
// verdict in memory (log-switch independent). Success clears a
// previous failure for the same node; failure is timestamped so
// a newer successful speed test supersedes it in the snapshot.
func (a *App) recordNodeProbeResult(nodeID string, ok bool) {
	if nodeID == "" {
		return
	}
	a.mu.Lock()
	if ok {
		if a.lastNodeProbeFailID == nodeID {
			a.lastNodeProbeFailID, a.lastNodeProbeFailAt = "", 0
		}
	} else {
		a.lastNodeProbeFailID, a.lastNodeProbeFailAt = nodeID, time.Now().Unix()
	}
	a.mu.Unlock()
	a.emitAdvisorRefresh()
}

// recordNodeProbeByName resolves the probed exit name to a node
// id (selected node preferred on duplicate names) and records.
func (a *App) recordNodeProbeByName(exitName string, ok bool) {
	a.mu.Lock()
	id := ""
	if a.selected >= 0 && a.selected < len(a.nodes) && a.nodes[a.selected].Name == exitName {
		id = a.nodes[a.selected].ID()
	} else {
		for _, n := range a.nodes {
			if n.Name == exitName {
				id = n.ID()
				break
			}
		}
	}
	a.mu.Unlock()
	a.recordNodeProbeResult(id, ok)
}

// recordChainProbeResult stores the latest whole-chain verdict
// (connect probe / manual 测整链 / patrol) in memory.
func (a *App) recordChainProbeResult(exitName string, failed bool, ms int64) {
	a.mu.Lock()
	a.lastChainProbeKnown = true
	a.lastChainProbeFail = failed
	a.lastChainProbeMs = ms
	a.lastChainProbeExit = exitName
	a.mu.Unlock()
	a.emitAdvisorRefresh()
}

// frontBlameSuppressed is the app-side half of the single
// failure-history gate (agent.FrontBlameSuppressed): it snapshots
// the named active fronts with their fresh delay evidence,
// disabled state, DNS strategy and address families, so connect
// probe / manual 测整链 / patrol all judge blame identically.
// DNS mismatch, DNS-majority parse failures and unknown/mixed
// evidence suppress recording — fronts must not collect failure
// history for a DNS-layer or exit-layer fault.
func (a *App) frontBlameSuppressed(frontNames []string) bool {
	known, has4, has6 := localIPFamilies()
	a.mu.Lock()
	defer a.mu.Unlock()
	snap := agent.Snapshot{
		DNSStrategy: a.settings.DNSStrategy,
		IPFamilyKnown: known, HasIPv4: has4, HasIPv6: has6,
		NowUnix: time.Now().Unix(),
	}
	// Prefer the selected exit's checked fronts on duplicate
	// names (same resolution as recordFrontFailure).
	byName := map[string]agent.FrontInfo{}
	if a.selected >= 0 && a.selected < len(a.nodes) {
		for _, ref := range a.settings.FrontNamesFor(a.nodes[a.selected].Name) {
			fn, err := settings.FindNodeRef(a.nodes, ref)
			if err != nil {
				continue
			}
			if _, dup := byName[fn.Name]; !dup {
				byName[fn.Name] = a.frontInfoLocked(fn)
			}
		}
	}
	for _, name := range frontNames {
		if fi, ok := byName[name]; ok {
			snap.Fronts = append(snap.Fronts, fi)
			continue
		}
		found := false
		for _, n := range a.nodes {
			if n.Name == name {
				snap.Fronts = append(snap.Fronts, a.frontInfoLocked(n))
				found = true
				break
			}
		}
		if !found {
			snap.Fronts = append(snap.Fronts, agent.FrontInfo{Ref: name})
		}
	}
	return agent.FrontBlameSuppressed(snap)
}

// frontInfoLocked builds one front's delay evidence. Caller
// holds a.mu.
func (a *App) frontInfoLocked(n *node.Node) agent.FrontInfo {
	delayMs, known := a.delays[n.ID()]
	return agent.FrontInfo{
		Ref: n.ID(), Resolved: true, ID: n.ID(), Name: n.Name,
		Country: node.CountryCode(n.Name),
		Disabled: a.nodeDisabledLocked(n),
		DelayMs: delayMs, DelayKnown: known,
		DelayAt: a.advisorHist.DelayAt[n.ID()],
		DelayErrKind: a.advisorHist.DelayErrKind[n.ID()],
	}
}

// recordBackupDone stamps a successful backup export so the
// security reminder can age it. Called from ExportBackupToFile.
func (a *App) recordBackupDone() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.advisorHist.LastBackupAt = time.Now().Unix()
	a.saveAdvisorHistoryLocked()
}

// ---------- connection sessions （断线复盘） ----------

// sessionStartLocked opens a session record. Caller holds a.mu.
func (a *App) sessionStartLocked(frontNames []string) {
	exit := ""
	if a.selected >= 0 && a.selected < len(a.nodes) {
		exit = a.nodes[a.selected].Name
	}
	a.curSession = &agent.Session{
		Start: time.Now().Unix(), Exit: exit,
		Fronts: append([]string(nil), frontNames...),
	}
}

// sessionEndLocked closes and persists the session. Caller holds a.mu.
func (a *App) sessionEndLocked() {
	if a.curSession == nil {
		return
	}
	reason := a.sessionClose
	if reason == "" {
		reason = "manual"
	}
	a.sessionClose = ""
	a.curSession.End = time.Now().Unix()
	a.curSession.Reason = reason
	a.advisorHist.Sessions = append(a.advisorHist.Sessions, *a.curSession)
	a.curSession = nil
	a.saveAdvisorHistoryLocked()
	a.appendLogLine(fmt.Sprintf("advisor session recorded reason=%s", reason))
}

// ---------- 主动巡检 patrol ----------

// patrolStartLocked (re)starts the patrol loop when enabled.
// Caller holds a.mu. The loop only measures the chain and
// notifies; it never switches fronts or reconnects.
func (a *App) patrolStartLocked() {
	a.patrolStopLocked()
	if !a.settings.AdvisorPatrolEnabled {
		return
	}
	stop := make(chan struct{})
	a.patrolStop = stop
	interval := time.Duration(agent.ValidPatrolInterval(a.settings.AdvisorPatrolIntervalMin)) * time.Minute
	a.appendLogLine(fmt.Sprintf("advisor patrol started interval_min=%d", int(interval/time.Minute)))
	go a.patrolLoop(stop, interval)
}

func (a *App) patrolStopLocked() {
	if a.patrolStop != nil {
		close(a.patrolStop)
		a.patrolStop = nil
	}
	a.patrolState = agent.PatrolState{}
}

func (a *App) patrolLoop(stop chan struct{}, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-stop:
			return
		case <-ticker.C:
			a.patrolProbeOnce()
		}
	}
}

// patrolProbeOnce runs one whole-chain measurement if still
// connected with an eligible chain; results enter chain history
// and the two-consecutive-failures notification rule.
func (a *App) patrolProbeOnce() {
	a.mu.Lock()
	enabled := a.settings.AdvisorPatrolEnabled
	snap := agent.Snapshot{
		Connected: a.engine.Running(), Mode: a.settings.Mode,
		ActiveMode: a.activeMode, ActiveFrontCount: len(a.activeChain),
		DefaultRule: a.settings.DefaultRule,
	}
	port, testURL := a.settings.ProxyPort, a.settings.DelayTestURL
	exitName := ""
	if a.selected >= 0 && a.selected < len(a.nodes) {
		exitName = a.nodes[a.selected].Name
	}
	frontNames := append([]string(nil), a.activeChain...)
	a.mu.Unlock()
	if !enabled {
		return
	}
	if ok, _ := agent.ChainTestEligibility(snap); !ok {
		return // disconnected / no chain: patrol stays silent
	}
	if a.ctx != nil {
		runtime.EventsEmit(a.ctx, "advisor-patrol", map[string]any{"measuring": true})
	}
	coldMs, hotMs, err := diag.ProbeTwiceViaProxy(port, testURL, 8*time.Second)
	if a.ctx != nil {
		runtime.EventsEmit(a.ctx, "advisor-patrol", map[string]any{"measuring": false})
	}
	frontName, _ := currentChainFront(frontNames)
	ok := err == nil
	a.recordChainProbeResult(exitName, !ok, hotMs)
	a.recordChainEvent(agent.ChainEvent{
		Exit: exitName, Front: frontName, ColdMs: coldMs, HotMs: hotMs,
		OK: ok, Source: "patrol",
	})
	a.mu.Lock()
	var notify bool
	a.patrolState, notify = agent.PatrolStep(a.patrolState, ok)
	fails := a.patrolState.ConsecutiveFails
	a.mu.Unlock()
	if ok {
		a.appendLogLine(fmt.Sprintf("advisor patrol ok exit=%s front=%s cold_ms=%d hot_ms=%d", exitName, frontName, coldMs, hotMs))
		return
	}
	if !a.frontBlameSuppressed(frontNames) {
		a.recordFrontFailure(frontName, exitName, "probe_failed")
	}
	a.appendLogLine(fmt.Sprintf("advisor patrol FAILED exit=%s front=%s consecutive=%d err=%s",
		exitName, frontName, fails, agent.ClassifyProbeError(err.Error())))
	if notify {
		tray.Notify("猫猫顾问：整链巡检连续失败",
			fmt.Sprintf("前置「%s」→ 出口「%s」连续 %d 次测整链失败。点开 MuBox 看顾问建议；巡检只通知、不会自动切换。", frontName, exitName, fails))
		a.appendLogLine("advisor patrol notified tray consecutive=" + fmt.Sprint(fails))
	}
}

// AdvisorExtras is the panel tools state (patrol/undo/ignored).
type AdvisorExtras struct {
	PatrolEnabled     bool   `json:"patrolEnabled"`
	PatrolIntervalMin int    `json:"patrolIntervalMin"`
	CanUndo           bool   `json:"canUndo"`
	UndoLabel         string `json:"undoLabel"`
}

func (a *App) GetAdvisorExtras() AdvisorExtras {
	a.mu.Lock()
	defer a.mu.Unlock()
	ex := AdvisorExtras{
		PatrolEnabled:     a.settings.AdvisorPatrolEnabled,
		PatrolIntervalMin: agent.ValidPatrolInterval(a.settings.AdvisorPatrolIntervalMin),
	}
	if ad := a.advisorHist.LastAdoption; ad != nil && !ad.Undone {
		ex.CanUndo, ex.UndoLabel = true, ad.Label
	}
	return ex
}

// SetAdvisorPatrol persists the patrol switch/interval and
// applies it immediately when connected. Default remains off
// until the user turns it on here.
func (a *App) SetAdvisorPatrol(enabled bool, intervalMin int) string {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.settings.AdvisorPatrolEnabled = enabled
	a.settings.AdvisorPatrolIntervalMin = agent.ValidPatrolInterval(intervalMin)
	a.saveSettingsLocked()
	if enabled && a.engine.Running() {
		a.patrolStartLocked()
	} else {
		a.patrolStopLocked()
	}
	a.appendLogLine(fmt.Sprintf("advisor patrol setting enabled=%v interval_min=%d", enabled, a.settings.AdvisorPatrolIntervalMin))
	if enabled {
		return fmt.Sprintf("主动巡检已开启：连接时每 %d 分钟测一次整链，连续 2 次失败托盘通知，只通知不自动切换", a.settings.AdvisorPatrolIntervalMin)
	}
	return "主动巡检已关闭"
}

// SetAdvisorIgnored persists/restores one ignored advice card
// across restarts (tier-1 忽略记忆）.
func (a *App) SetAdvisorIgnored(id string, ignored bool) string {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.advisorHist.Ignored == nil {
		a.advisorHist.Ignored = map[string]int64{}
	}
	if ignored {
		a.advisorHist.Ignored[id] = time.Now().Unix()
	} else {
		delete(a.advisorHist.Ignored, id)
	}
	a.saveAdvisorHistoryLocked()
	a.appendLogLine(fmt.Sprintf("advisor ignore id=%s ignored=%v", id, ignored))
	if ignored {
		return "已忽略，重启后仍生效；顾问页底部可恢复"
	}
	return "已恢复该建议"
}

// snapshotAdoptionLocked records the pre-adoption state for undo.
// Caller holds a.mu, before mutating selection/fronts.
func (a *App) snapshotAdoptionLocked(kind, adviceID, label string) {
	ad := &agent.Adoption{
		At: time.Now().Unix(), Kind: kind, AdviceID: adviceID, Label: label,
	}
	if a.selected >= 0 && a.selected < len(a.nodes) {
		ad.PrevSelectedID = a.nodes[a.selected].ID()
		ad.ExitName = a.nodes[a.selected].Name
		ad.PrevFrontRefs = append([]string(nil), a.settings.FrontNamesFor(ad.ExitName)...)
	}
	a.advisorHist.LastAdoption = ad
	a.saveAdvisorHistoryLocked()
}

// UndoAdvisorAdoption is the Wails entry point; the wrapper
// guarantees a real Status even on the failure paths, whose zero
// value used to fake a missing kernel (see withAgentStatus).
func (a *App) UndoAdvisorAdoption() AgentActionResult {
	return a.withAgentStatus(a.undoAdvisorAdoption())
}

// undoAdvisorAdoption restores the selection/fronts captured
// before the latest advisor adoption. One level only, targets
// re-validated, reconnects when running (same as adoption).
func (a *App) undoAdvisorAdoption() AgentActionResult {
	a.mu.Lock()
	ad := a.advisorHist.LastAdoption
	if ad == nil || ad.Undone {
		a.mu.Unlock()
		return AgentActionResult{OK: false, Message: "没有可撤销的采纳记录"}
	}
	// Restore fronts for the recorded exit first (refs may have
	// been invalidated by a subscription update since: keep them
	// verbatim, the missing-ref card will report any dead ones).
	if ad.ExitName != "" {
		a.settings.SetChainFronts(ad.ExitName, append([]string(nil), ad.PrevFrontRefs...))
	}
	idx := a.indexByIDLocked(ad.PrevSelectedID)
	if ad.PrevSelectedID != "" && idx < 0 {
		a.mu.Unlock()
		return AgentActionResult{OK: false, Message: "撤销失败：采纳前的节点已不存在（订阅可能已更新），前置勾选已恢复、选中节点未动"}
	}
	if idx >= 0 {
		a.selected = idx
	}
	ad.Undone = true
	a.saveSettingsLocked()
	a.saveAdvisorHistoryLocked()
	var st Status
	if a.engine.Running() {
		st = a.restartLocked()
	} else {
		st = a.statusLocked("已撤销上次采纳：" + ad.Label)
	}
	a.mu.Unlock()
	a.appendLogLine("advisor undo ok label=" + agent.MaskText(ad.Label))
	return AgentActionResult{OK: true, Message: "已撤销上次采纳：" + ad.Label, Status: st}
}

// ---------- 连接前预检 ----------

// PrecheckConnect gathers facts and judges them. Read-only: it
// never changes selection/settings. The frontend shows a themed
// confirm only when Severe or warnings exist; otherwise connect
// proceeds exactly as before.
func (a *App) PrecheckConnect() agent.PrecheckResult {
	a.mu.Lock()
	f := agent.PrecheckFacts{Port: a.settings.ProxyPort}
	if a.selected >= 0 && a.selected < len(a.nodes) {
		sel := a.nodes[a.selected]
		f.HasSelected = true
		f.SelectedName = sel.Name
		f.SelectedOff = a.nodeDisabledLocked(sel)
		f.ExitComplete = sel.Server != "" && sel.Port > 0
		if net.ParseIP(sel.Server) == nil {
			f.ExitDomain = sel.Server
		}
		refs := a.settings.FrontNamesFor(sel.Name)
		f.FrontsChecked = len(refs)
		for _, ref := range refs {
			if _, err := settings.FindNodeRef(a.nodes, ref); err == nil {
				f.FrontsResolved++
			}
		}
	}
	running := a.engine.Running()
	a.mu.Unlock()

	if !running {
		// Mixed port must be bindable before the kernel starts.
		ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", f.Port))
		f.PortFreeKnown = true
		if err == nil {
			f.PortFree = true
			_ = ln.Close()
		}
	}
	if f.ExitDomain != "" {
		// Short DNS probe; failure is a warning only (the front
		// may resolve it remotely). Skipped when TUN is up because
		// system DNS then rides the core itself.
		if !running {
			f.DNSKnown = true
			ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
			_, err := net.DefaultResolver.LookupHost(ctx, f.ExitDomain)
			cancel()
			f.DNSOK = err == nil
		}
	}
	res := agent.JudgePrecheck(f)
	a.appendLogLine(fmt.Sprintf("advisor precheck severe=%v issues=%d warnings=%d", res.Severe, len(res.Issues), len(res.Warnings)))
	return res
}

// ---------- 路由解释器 ----------

func (a *App) ExplainRoute(input string) agent.RouteExplanation {
	a.mu.Lock()
	ctx := agent.RouteContext{
		Mode: a.settings.Mode, DefaultRule: a.settings.DefaultRule,
		DirectProcesses: append([]string(nil), a.settings.DirectProcesses...),
		BlockProcesses:  append([]string(nil), a.settings.BlockProcesses...),
		ProcessExits:    map[string]string{},
		EnabledRuleSets: map[string]string{},
	}
	for _, pe := range a.settings.ProcessExits {
		ctx.ProcessExits[strings.ToLower(pe.Process)] = pe.NodeName
	}
	for _, r := range a.settings.CustomRules {
		ctx.CustomRules = append(ctx.CustomRules, agent.RouteRule{Type: r.Type, Value: r.Value, Outbound: r.Outbound})
	}
	for key, on := range a.settings.RuleSets {
		if !on {
			continue
		}
		action := "proxy"
		switch key {
		case "ads":
			action = "reject"
		case "private", "geosite-cn", "geoip-cn":
			action = "direct"
		}
		ctx.EnabledRuleSets[key] = action
	}
	a.mu.Unlock()
	return agent.ExplainRoute(input, ctx)
}

// ---------- 脱敏诊断报告 ----------

// ExportAdvisorReport writes a shareable redacted text report via
// the native save dialog: version, settings summary, current
// diagnosis, history trend summary, recent log key lines. Every
// line passes RedactReportText (URLs/IPs/UUIDs/secrets masked).
func (a *App) ExportAdvisorReport() string {
	if a.ctx == nil {
		return "窗口未就绪，无法导出"
	}
	report := a.buildAdvisorReport()
	name := "mubox_advisor_report_" + time.Now().Format("20060102_1504") + ".txt"
	path, err := runtime.SaveFileDialog(a.ctx, runtime.SaveDialogOptions{
		Title:           "导出脱敏诊断报告",
		DefaultFilename: name,
		Filters:         []runtime.FileFilter{{DisplayName: "文本报告 (*.txt)", Pattern: "*.txt"}},
	})
	if err != nil {
		return "打开保存对话框失败: " + err.Error()
	}
	if strings.TrimSpace(path) == "" {
		return "已取消导出"
	}
	if !strings.HasSuffix(strings.ToLower(path), ".txt") {
		path += ".txt"
	}
	if err := os.WriteFile(path, []byte(report), 0o600); err != nil {
		return "写入报告失败: " + err.Error()
	}
	a.appendLogLine("advisor report exported file=" + filepath.Base(path))
	return "脱敏诊断报告已导出：" + filepath.Base(path) + "（订阅链接、出口地址、凭据、UUID 均已打码）"
}

func (a *App) buildAdvisorReport() string {
	rep := a.GetAdvisorSuggestions()
	a.mu.Lock()
	var b strings.Builder
	fmt.Fprintf(&b, "MuBox 猫猫顾问脱敏诊断报告\n生成时间：%s\n版本：%s\n", time.Now().Format("2006-01-02 15:04:05"), appinfo.Version)
	fmt.Fprintf(&b, "模式：%s 接管：%s 已连接：%v 出口：%s 当前前置：%s\n",
		a.settings.Mode, a.settings.TakeoverMode, a.engine.Running(), rep.ExitName, rep.CurrentFront)
	fmt.Fprintf(&b, "吞吐档位：tun_stack=%s tun_mtu=%d 巡检：%v/%d分钟 局域网共享：%v\n",
		a.settings.EffectiveTunStack(), a.settings.EffectiveTunMTU(),
		a.settings.AdvisorPatrolEnabled, a.settings.AdvisorPatrolIntervalMin, a.settings.AllowLAN)
	fmt.Fprintf(&b, "节点总数：%d 分组数：%d 诊断：需注意 %d 项 · 正常 %d 项\n\n",
		len(a.nodes), len(a.groups), rep.WarningCount, rep.InfoCount)
	b.WriteString("== 诊断卡 ==\n")
	for _, ad := range rep.Advices {
		fmt.Fprintf(&b, "[%s] %s\n  证据：%s\n  建议：%s\n", ad.Severity, ad.Title, ad.Evidence, ad.Recommendation)
	}
	h := a.advisorHist
	fmt.Fprintf(&b, "\n== 历史趋势摘要 ==\n订阅更新记录 %d 条，前置失败 %d 条，整链测量 %d 条，会话 %d 次，已忽略建议 %d 条\n",
		len(h.Subs), len(h.FrontFails), len(h.Chain), len(h.Sessions), len(h.Ignored))
	for i := len(h.Chain) - 1; i >= 0 && i >= len(h.Chain)-5; i-- {
		e := h.Chain[i]
		fmt.Fprintf(&b, "整链 %s 前置=%s 出口=%s ok=%v cold_ms=%d hot_ms=%d 来源=%s\n",
			time.Unix(e.At, 0).Format("01-02 15:04"), e.Front, e.Exit, e.OK, e.ColdMs, e.HotMs, e.Source)
	}
	for i := len(h.Sessions) - 1; i >= 0 && i >= len(h.Sessions)-3; i-- {
		s := h.Sessions[i]
		fmt.Fprintf(&b, "会话 %s→%s 出口=%s 切换=%d 失败=%d 结束=%s\n",
			time.Unix(s.Start, 0).Format("01-02 15:04"), time.Unix(s.End, 0).Format("15:04"),
			s.Exit, s.Switches, s.Failures, s.Reason)
	}
	a.mu.Unlock()
	// Recent log key lines (already masked in snapshot building;
	// redact again wholesale below).
	b.WriteString("\n== 近期日志关键行 ==\n")
	if path, err := configFilePath("running.log"); err == nil {
		tail := readLogTail(path, 64<<10)
		lines := strings.Split(tail, "\n")
		kept := 0
		for i := len(lines) - 1; i >= 0 && kept < 40; i-- {
			line := strings.TrimSpace(lines[i])
			if line == "" {
				continue
			}
			if strings.Contains(line, "advisor") || strings.Contains(line, "chain probe") ||
				strings.Contains(line, "subscription") || strings.Contains(line, "connected") ||
				strings.Contains(line, "agent_action") || strings.Contains(line, "FAILED") {
				b.WriteString(line + "\n")
				kept++
			}
		}
		if kept == 0 {
			b.WriteString("（无匹配日志行；运行日志可能未开启）\n")
		}
	}
	return agent.RedactReportText(b.String())
}

// subInfoSnapshot builds masked subscription health entries.
// Caller holds a.mu.
func (a *App) subInfoSnapshotLocked() []agent.SubInfo {
	var out []agent.SubInfo
	for _, g := range a.groups {
		if g.Kind != group.KindSubscription {
			continue
		}
		scheme := ""
		if u, err := url.Parse(g.URL); err == nil {
			scheme = strings.ToLower(u.Scheme)
		}
		count := 0
		for _, n := range a.nodes {
			if n.GroupID == g.ID {
				count++
			}
		}
		out = append(out, agent.SubInfo{
			ID: g.ID, Name: g.Name, Enabled: g.Enabled, Scheme: scheme,
			UpdatedAt: g.UpdatedAt, Expire: g.Expire, Upload: g.Upload,
			Download: g.Download, Total: g.Total, NodeCount: count,
		})
	}
	return out
}
