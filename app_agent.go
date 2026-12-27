package main

// 智能顾问 M1+M2 app layer: builds the masked snapshot under the
// existing state lock, runs the pure local rules (internal/agent),
// and executes manual-adoption actions only after frontend
// confirmation, re-validating every target against current state.
// No LLM, no auto execution, no polling: GetAdvisorSuggestions runs
// only when the frontend asks (dashboard entry points / panel open
// / manual re-diagnose).

import (
	"fmt"
	"net"
	"os"
	"strings"
	"time"

	"mubox-win/internal/agent"
	"mubox-win/internal/diag"
	"mubox-win/internal/group"
	"mubox-win/internal/node"
	"mubox-win/internal/settings"
)

// GetAdvisorSuggestions returns the current local diagnosis report.
func (a *App) GetAdvisorSuggestions() agent.Report {
	return agent.Evaluate(a.agentSnapshot())
}

func (a *App) agentSnapshot() agent.Snapshot {
	a.mu.Lock()
	snap := agent.Snapshot{
		Connected:           a.engine.Running(),
		Mode:                a.settings.Mode,
		ActiveMode:          a.activeMode,
		Takeover:            a.settings.TakeoverMode,
		FailoverEnabled:     a.settings.FailoverEnabled,
		DNSBackupEnabled:    a.settings.BackupDNSEnabled,
		DNSStrategy:         a.settings.DNSStrategy,
		DirectProcessCount:  len(a.settings.DirectProcesses),
		ProcessExitCount:    len(a.settings.ProcessExits),
		BlockProcessCount:   len(a.settings.BlockProcesses),
		MergedSubscriptions: a.settings.MergedSubscriptions,
		ActiveFrontCount:    len(a.activeChain),
		DefaultRule:         a.settings.DefaultRule,
		LogEnabled:          a.settings.RunningLog,
		GeneratedAt:         time.Now().Format("2006-01-02 15:04:05"),
		NowUnix:             time.Now().Unix(),
		AllowLAN:            a.settings.AllowLAN,
		History:             a.advisorHist,
	}
	snap.Subscriptions = a.subInfoSnapshotLocked()
	// Rule-set freshness evidence (Beta4 stale/failure card):
	// same catalog/enabled/mtime source as ListRuleSets, plus the
	// scheduler switch/interval and the in-memory auto-update
	// failure record. Stat under the lock like ListRuleSets does.
	for _, rs := range ruleSetCatalog() {
		info := agent.RuleSetInfo{
			Key: rs.Key, Enabled: a.ruleSetEnabledLocked(rs.Key),
			AutoUpdate:  a.settings.RuleSetAutoUpdate,
			IntervalMin: a.settings.RuleSetUpdateInterval,
		}
		if path, err := ruleSetFilePath(rs.Tag); err == nil {
			if st, err := os.Stat(path); err == nil && st.Size() > 0 {
				info.UpdatedAt = st.ModTime().Unix()
			}
		}
		if at, ok := a.ruleSetAutoLastAttempt[rs.Key]; ok {
			info.AutoFailAt = at.Unix()
			info.AutoFailKind = a.ruleSetAutoFailKind[rs.Key]
		}
		snap.RuleSets = append(snap.RuleSets, info)
	}
	// DNS probe evidence only counts while the cache entry matches
	// the current remote/backup pair; a settings change since the
	// probe makes it unknown again, never a stale verdict.
	probeKey := a.settings.RemoteDNS + "|" + a.settings.BackupDNS
	if a.dnsProbeKey == probeKey && a.dnsProbeDNS != "" {
		snap.DNSProbeKnown = true
		snap.DNSProbeSwitched = a.dnsProbeSwitched
	}
	groupName := map[string]string{}
	groupKind := map[string]string{}
	for _, g := range a.groups {
		groupName[g.ID] = g.Name
		groupKind[g.ID] = g.Kind
	}
	var selected *node.Node
	for _, n := range a.nodes {
		delay, known := a.delays[n.ID()]
		info := agent.NodeInfo{
			ID: n.ID(), Name: n.Name, GroupID: n.GroupID,
			GroupName: groupName[n.GroupID], Protocol: n.Protocol,
			Country:      node.CountryCode(n.Name),
			Disabled:     a.nodeDisabledLocked(n),
			Subscription: groupKind[n.GroupID] == group.KindSubscription,
			DelayMs:      delay, DelayKnown: known,
			DelayAt:      a.advisorHist.DelayAt[n.ID()],
			DelayErrKind: a.advisorHist.DelayErrKind[n.ID()],
		}
		if info.GroupName == "" {
			info.GroupName = n.Source
		}
		snap.Nodes = append(snap.Nodes, info)
	}
	if a.selected >= 0 && a.selected < len(a.nodes) {
		selected = a.nodes[a.selected]
		snap.SelectedID = selected.ID()
		// In-memory node probe failure, unless a newer successful
		// speed test (DelayAt after the failure) superseded it.
		if a.lastNodeProbeFailID == selected.ID() &&
			a.advisorHist.DelayAt[selected.ID()] <= a.lastNodeProbeFailAt {
			snap.SelectedProbeFailed = true
		}
		for _, ref := range a.settings.FrontNamesFor(selected.Name) {
			front := agent.FrontInfo{Ref: ref}
			if fn, err := settings.FindNodeRef(a.nodes, ref); err == nil {
				delay, known := a.delays[fn.ID()]
				front.Resolved = true
				front.ID = fn.ID()
				front.Name = fn.Name
				front.Country = node.CountryCode(fn.Name)
				front.Disabled = a.nodeDisabledLocked(fn)
				front.DelayMs = delay
				front.DelayKnown = known
				front.DelayAt = a.advisorHist.DelayAt[fn.ID()]
				front.DelayErrKind = a.advisorHist.DelayErrKind[fn.ID()]
			}
			snap.Fronts = append(snap.Fronts, front)
		}
	}
	for _, m := range a.settings.MissingChainFrontRefs(a.nodes) {
		snap.MissingFrontRefs = append(snap.MissingFrontRefs,
			agent.MissingFrontRef{Exit: m.Exit, Combo: m.Combo, Ref: m.Ref})
	}
	for _, ref := range a.settings.FailoverCandidates {
		cand := agent.CandidateInfo{Ref: ref}
		if cn, err := settings.FindNodeRef(a.nodes, ref); err == nil {
			delay, known := a.delays[cn.ID()]
			cand.Resolved = true
			cand.Disabled = a.nodeDisabledLocked(cn)
			cand.DelayMs = delay
			cand.DelayKnown = known
		}
		snap.FailoverCandidates = append(snap.FailoverCandidates, cand)
	}
	// Current front from cache/active chain only — no clash_api call
	// here, the advisor must not stall behind the state lock.
	if snap.Connected && len(a.activeChain) > 0 {
		if len(a.activeChain) == 1 {
			snap.CurrentFront = a.activeChain[0]
		} else if time.Since(a.frontNameAt) < 30*time.Second {
			snap.CurrentFront = a.frontNameCache
		}
	}
	memChainKnown, memChainFail := a.lastChainProbeKnown, a.lastChainProbeFail
	memChainMs, memChainExit := a.lastChainProbeMs, a.lastChainProbeExit
	selectedName := ""
	if selected != nil {
		selectedName = selected.Name
	}
	a.mu.Unlock()

	// Log tail (masked, capped) for probe + repeated-error rules.
	var lines []string
	for _, name := range []string{"running.log", "core.log"} {
		if path, err := configFilePath(name); err == nil {
			if tail := readLogTail(path, 64<<10); tail != "" {
				lines = append(lines, strings.Split(tail, "\n")...)
			}
		}
	}
	if len(lines) > 500 {
		lines = lines[len(lines)-500:]
	}
	for i := range lines {
		lines[i] = agent.MaskText(lines[i])
	}
	snap.LogLines = lines
	for _, line := range lines {
		if strings.TrimSpace(line) != "" {
			snap.LogHasData = true
			break
		}
	}
	snap.ChainProbeKnown, snap.ChainProbeFailed, snap.ChainProbeMs, snap.FrontFailCount =
		agent.ParseChainProbe(lines)
	// In-memory verdict wins over the log (which is off by
	// default); a verdict for a different exit suppresses the
	// stale log line instead of blaming the current chain.
	if memChainKnown {
		if memChainExit == selectedName {
			snap.ChainProbeKnown = true
			snap.ChainProbeFailed = memChainFail
			snap.ChainProbeMs = int(memChainMs)
		} else {
			snap.ChainProbeKnown, snap.ChainProbeFailed, snap.ChainProbeMs = false, false, 0
		}
	}
	snap.DNSPinFallback = agent.ParseDNSPinFallback(lines)

	snap.IPFamilyKnown, snap.HasIPv4, snap.HasIPv6 = localIPFamilies()
	// One deduped evidence line per change (no addresses): the
	// next "card did not fire" report can be judged from the log
	// alone — strategy vs family evidence, nothing private.
	logLine := fmt.Sprintf("advisor snapshot dns_strategy=%s ip_family_known=%v has_ipv4=%v has_ipv6=%v",
		snap.DNSStrategy, snap.IPFamilyKnown, snap.HasIPv4, snap.HasIPv6)
	a.mu.Lock()
	changed := a.lastAdvisorSnapshotLog != logLine
	a.lastAdvisorSnapshotLog = logLine
	a.mu.Unlock()
	if changed {
		a.appendLogLine(logLine)
	}
	return snap
}

// ipFamilyEvidence classifies one interface address as usable
// IPv4/IPv6 evidence for the DNS-strategy rule. Pure function
// (unit-tested): MuBox's own TUN interface never counts — its
// config hardcodes 172.19.0.1 + fd00::1, so counting it made
// HasIPv6 permanently true while connected and the mismatch
// card could never fire on a v4-only network (Liu 2026-12-25).
// IPv6 counts only global unicast non-private addresses: ULA
// (fc00::/7, incl. fd00::1), link-local and loopback are not
// evidence of a v6-capable network. IPv4 private LAN addresses
// do count (usable behind NAT), except the TUN address itself.
func ipFamilyEvidence(ifaceName string, ip net.IP) (counts4, counts6 bool) {
	if strings.EqualFold(ifaceName, "MuBox") || ip == nil ||
		ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
		return false, false
	}
	if ip4 := ip.To4(); ip4 != nil {
		if ip4.Equal(net.IPv4(172, 19, 0, 1)) {
			return false, false // TUN address on a renamed interface
		}
		return true, false
	}
	// 2001:db8::/32 is the documentation prefix: Go reports it
	// global-unicast and not private, but it is never a real
	// interface address on a v6-capable network. Teredo
	// 2001:0000::/32 and 6to4 2002::/16 are transition tunnels:
	// their presence proves an IPv4 path, not native IPv6
	// connectivity, so they must not suppress the mismatch card.
	ip16 := ip.To16()
	if ip16 == nil {
		return false, false
	}
	teredo := ip16[0] == 0x20 && ip16[1] == 0x01 && ip16[2] == 0x00 && ip16[3] == 0x00
	sixTo4 := ip16[0] == 0x20 && ip16[1] == 0x02
	docNet := net.IPNet{IP: net.ParseIP("2001:db8::"), Mask: net.CIDRMask(32, 128)}
	if ip.IsGlobalUnicast() && !ip.IsPrivate() && !docNet.Contains(ip) && !teredo && !sixTo4 {
		return false, true
	}
	return false, false
}

// localIPFamilies reports usable IPv4/IPv6 presence from
// physical interface addresses. No network traffic.
func localIPFamilies() (known, has4, has6 bool) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return false, false, false
	}
	known = true
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			ipnet, ok := addr.(*net.IPNet)
			if !ok {
				continue
			}
			c4, c6 := ipFamilyEvidence(iface.Name, ipnet.IP)
			has4 = has4 || c4
			has6 = has6 || c6
		}
	}
	return known, has4, has6
}

// AgentActionRequest is one confirmed manual-adoption action.
type AgentActionRequest struct {
	Kind      string   `json:"kind"`
	AdviceID  string   `json:"adviceId"`
	TargetID  string   `json:"targetId"`
	TargetIDs []string `json:"targetIds"`
	GroupID   string   `json:"groupId"`
	Page      string   `json:"page"`
}

// AgentActionResult reports execution outcome; Status carries the
// refreshed connection state when the action changed it.
type AgentActionResult struct {
	OK      bool   `json:"ok"`
	Message string `json:"message"`
	Status  Status `json:"status"`
}

// withAgentStatus fills res.Status with the real current status.
// Several advisor paths (rejection, goto_page, delay/chain tests,
// refresh_subs, undo failure) return no Status; the Go zero value
// serialized kernelBuiltIn:false and the frontend popped the
// "no sing-box core" warning on a healthy formal build while
// connected (Liu 2026-12-27, v1.0.5). Every advisor result now
// exits through here so Status can never be a zero value again.
// Callers must not hold a.mu (all return sites release it first).
func (a *App) withAgentStatus(res AgentActionResult) AgentActionResult {
	a.mu.Lock()
	res.Status = a.statusLocked(res.Status.Message)
	a.mu.Unlock()
	return res
}

// RequestAgentAction is the Wails entry point; the wrapper
// guarantees a real Status on every outcome (see withAgentStatus).
func (a *App) RequestAgentAction(req AgentActionRequest) AgentActionResult {
	return a.withAgentStatus(a.requestAgentAction(req))
}

// requestAgentAction executes one whitelist action after the
// frontend confirmation dialog. Targets are re-validated against
// current state (a node deleted/disabled since diagnosis is
// refused, never silently substituted), failures are reported
// once with no automatic retry, and every attempt is audit-logged
// as an agent_action line without credentials.
func (a *App) requestAgentAction(req AgentActionRequest) AgentActionResult {
	fail := func(msg string) AgentActionResult {
		a.agentAudit(req, "rejected: "+msg)
		return AgentActionResult{OK: false, Message: msg}
	}
	if err := agent.ValidateActionKind(req.Kind); err != nil {
		return fail(err.Error())
	}

	switch req.Kind {
	case agent.ActionGotoPage:
		if err := agent.ValidatePage(req.Page); err != nil {
			return fail(err.Error())
		}
		a.agentAudit(req, "ok page="+req.Page)
		return AgentActionResult{OK: true, Message: "已打开对应页面"}

	case agent.ActionSelectNode:
		a.mu.Lock()
		idx := a.indexByIDLocked(req.TargetID)
		if idx < 0 {
			a.mu.Unlock()
			return fail("推荐节点已不存在（订阅可能已更新），请重新诊断")
		}
		if a.nodeDisabledLocked(a.nodes[idx]) {
			name := a.nodes[idx].Name
			a.mu.Unlock()
			return fail("推荐节点「" + name + "」所属分组已禁用，已拒绝切换")
		}
		targetName := a.nodes[idx].Name
		a.snapshotAdoptionLocked(req.Kind, req.AdviceID, "切换节点到「"+targetName+"」")
		a.mu.Unlock()
		st := a.SelectNodeByID(req.TargetID)
		a.agentAudit(req, "ok select="+st.NodeName)
		return AgentActionResult{OK: true, Message: st.Message, Status: st}

	case agent.ActionApplyFronts:
		if len(req.TargetIDs) == 0 {
			return fail("推荐前置组合为空，已拒绝")
		}
		a.mu.Lock()
		if a.selected < 0 || a.selected >= len(a.nodes) {
			a.mu.Unlock()
			return fail("当前没有选中出口节点，无法应用前置组合")
		}
		exit := a.nodes[a.selected]
		names := make([]string, 0, len(req.TargetIDs))
		for _, id := range req.TargetIDs {
			idx := a.indexByIDLocked(id)
			if idx < 0 {
				a.mu.Unlock()
				return fail("推荐前置中已有节点不存在（订阅可能已更新），请重新诊断")
			}
			if a.nodes[idx] == exit {
				a.mu.Unlock()
				return fail("推荐前置不能与出口是同一节点，已拒绝")
			}
			if a.nodeDisabledLocked(a.nodes[idx]) {
				name := a.nodes[idx].Name
				a.mu.Unlock()
				return fail("推荐前置「" + name + "」所属分组已禁用，已拒绝")
			}
			names = append(names, a.nodes[idx].Name)
		}
		a.snapshotAdoptionLocked(req.Kind, req.AdviceID, "采纳推荐前置组合（出口「"+exit.Name+"」）")
		a.settings.SetChainFronts(exit.Name, append([]string(nil), req.TargetIDs...))
		a.saveSettingsLocked()
		var st Status
		if a.engine.Running() {
			st = a.restartLocked()
		} else {
			st = a.statusLocked("已采纳推荐前置组合：" + strings.Join(names, "、"))
		}
		a.mu.Unlock()
		a.agentAudit(req, "ok fronts="+strings.Join(names, ","))
		return AgentActionResult{OK: true, Message: st.Message, Status: st}

	case agent.ActionTestDelays:
		results := a.TestGroupDelays(req.GroupID)
		okCount := 0
		for _, r := range results {
			if r.DelayMs > 0 {
				okCount++
			}
		}
		msg := fmt.Sprintf("测速完成：%d/%d 个节点可用", okCount, len(results))
		a.agentAudit(req, fmt.Sprintf("ok tested=%d usable=%d", len(results), okCount))
		return AgentActionResult{OK: true, Message: msg}

	case agent.ActionTestChain:
		return a.agentTestChain(req)

	case agent.ActionRefreshSubs:
		summary := a.UpdateAllSubscriptions()
		msg := summary.Message
		if len(summary.Details) > 0 {
			// Same presentation as the dashboard summary dialog:
			// per-airport lines, ⚠ warnings, one folded
			// unsupported line — no duplicated header line.
			msg = strings.Join(summary.Details, "\n")
		}
		if summary.SkippedLine != "" {
			msg += "\n" + summary.SkippedLine
		}
		ok := len(summary.Errors) == 0
		result := "ok "
		if !ok {
			result = "partial_failed "
		}
		a.agentAudit(req, result+agent.MaskText(summary.Message))
		return AgentActionResult{OK: ok, Message: msg}

	case agent.ActionRefreshRuleSets:
		st, _, failed := a.updateAllRuleSets()
		result := "ok "
		if failed > 0 {
			result = "partial_failed "
		}
		a.agentAudit(req, result+agent.MaskText(st.Message))
		return AgentActionResult{OK: failed == 0, Message: st.Message, Status: st}
	}
	return fail("未知动作，已拒绝")
}

// agentAudit writes one credential-free audit line. appendLogLine
// lands even when the running-log switch is off, so advisor
// actions are always traceable.
func (a *App) agentAudit(req AgentActionRequest, result string) {
	targets := req.TargetID
	if len(req.TargetIDs) > 0 {
		targets = strings.Join(req.TargetIDs, ",")
	}
	a.appendLogLine(agent.MaskText(fmt.Sprintf(
		"agent_action kind=%s advice=%s targets=%s group=%s result=%s",
		req.Kind, req.AdviceID, targets, req.GroupID, result)))
}

// agentTestChain runs the manual cold+hot end-to-end chain probe through
// the mixed inbound (front -> exit), reusing the same probe and
// log-line format as the post-connect chainProbeAsync so advisor
// re-diagnosis reads the fresh value. Measurement only: unlike
// chainProbeAsync it never selects another front, never changes
// checks and never reconnects on failure. Preconditions are
// re-validated against the RUNNING chain (connected, active
// fronts present, running mode final outbound is the proxy);
// anything else is refused plainly instead of fake-succeeding.
func (a *App) agentTestChain(req AgentActionRequest) AgentActionResult {
	fail := func(msg string) AgentActionResult {
		a.agentAudit(req, "rejected: "+msg)
		return AgentActionResult{OK: false, Message: msg}
	}
	a.mu.Lock()
	snap := agent.Snapshot{
		Connected:        a.engine.Running(),
		Mode:             a.settings.Mode,
		ActiveMode:       a.activeMode,
		ActiveFrontCount: len(a.activeChain),
		DefaultRule:      a.settings.DefaultRule,
	}
	if a.selected >= 0 && a.selected < len(a.nodes) {
		for _, ref := range a.settings.FrontNamesFor(a.nodes[a.selected].Name) {
			snap.Fronts = append(snap.Fronts, agent.FrontInfo{Ref: ref})
		}
	}
	port, testURL := a.settings.ProxyPort, a.settings.DelayTestURL
	exitName := ""
	if a.selected >= 0 && a.selected < len(a.nodes) {
		exitName = a.nodes[a.selected].Name
	}
	frontNames := append([]string(nil), a.activeChain...)
	frontLabels := append([]string(nil), a.activeChainLabels...)
	a.mu.Unlock()

	if ok, reason := agent.ChainTestEligibility(snap); !ok {
		return fail("测整链不可用：" + reason)
	}
	label := func(name string) string {
		for i, n := range frontNames {
			if n == name && i < len(frontLabels) {
				return frontLabels[i]
			}
		}
		return name
	}
	// Cold + hot double probe over one client: cold pays the
	// full handshake chain, hot reuses the connection and is
	// close to everyday browsing. Measurement only either way.
	coldMs, hotMs, err := diag.ProbeTwiceViaProxy(port, testURL, 8*time.Second)
	frontName, frontMode := currentChainFront(frontNames)
	frontName0, _ := currentChainFront(frontNames)
	a.recordChainProbeResult(exitName, err != nil, hotMs)
	a.recordChainEvent(agent.ChainEvent{Exit: exitName, Front: frontName0, ColdMs: coldMs, HotMs: hotMs, OK: err == nil, Source: "manual"})
	if err != nil {
		if !a.frontBlameSuppressed(frontNames) {
			a.recordFrontFailure(frontName0, exitName, "probe_failed")
		}
		a.chainLog("chain probe FAILED exit=%s front=%s front_mode=%s cold_ms=%d err=%v",
			exitName, label(frontName), frontMode, coldMs, err)
		msg := agent.ChainTestMessageColdHot(coldMs, hotMs, frontName, err.Error())
		a.agentAudit(req, "probe_failed category="+agent.ClassifyProbeError(err.Error())+" front="+frontName)
		// OK=true: the measurement itself completed; the chain
		// result is in Message. Frontend refreshes diagnosis so
		// cards read the fresh chain probe log line.
		return AgentActionResult{OK: true, Message: msg}
	}
	// ms= keeps the hot value so existing log searches and the
	// advisor's ParseChainProbe read the browsing-like number.
	a.chainLog("chain probe ok exit=%s front=%s front_mode=%s ms=%d cold_ms=%d hot_ms=%d",
		exitName, label(frontName), frontMode, hotMs, coldMs, hotMs)
	a.agentAudit(req, fmt.Sprintf("ok cold_ms=%d hot_ms=%d front=%s", coldMs, hotMs, frontName))
	return AgentActionResult{OK: true, Message: agent.ChainTestMessageColdHot(coldMs, hotMs, frontName, "")}
}
