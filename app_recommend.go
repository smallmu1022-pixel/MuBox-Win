package main

// 猫猫顾问全机场流畅度推荐 (Liu 2026-12-25, Beta5).
//
// Latency alone does not mean smooth browsing: a front can ping
// fast while its downlink is throttled (良心云日本高速01: delay
// fine, downlink 19 Mbps). Flow, exactly as Liu confirmed:
// advisor measures ALL airport subscription nodes, latency-filters
// to the top 12, then measures each through the real exit chain
// (downlink throughput + jitter + hot latency), ranks by the
// composite 吞吐60%+抖动25%+热延迟15%, recommends 6 fronts with
// diversity limits, and only the user's 确定 replaces the checked
// set. The kernel urltest still picks within the 6; the advisor
// never auto-switches.
//
// Measurement runs in a throwaway core (configgen
// GenerateFluencyTest: exit detours through a selector of the 12
// candidates, own loopback ports). That measures the identical
// path 电脑->候选前置->出口->测试服务器 without touching the
// live connection, the checked set, or the user's traffic —
// stopping the test core and re-selecting its original member is
// the restore step, and it runs on completion, cancel, failure
// and abort alike. Traffic cap: 12 candidates x 1 MiB download
// plus small hot probes, <= ~12.5 MB; per-candidate timeout 25s.

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/wailsapp/wails/v2/pkg/runtime"

	"mubox-win/internal/agent"
	"mubox-win/internal/configgen"
	"mubox-win/internal/core"
	"mubox-win/internal/group"
	"mubox-win/internal/node"
	"mubox-win/internal/settings"
)

const (
	fluencyPhase1Top      = 12
	fluencyDownloadBytes  = 1 << 20 // 1 MiB per candidate
	fluencyMinValidBytes  = 512 << 10
	fluencyCandidateLimit = 25 * time.Second
	// Download endpoint: Cloudflare speed test __down returns
	// exactly the requested byte count; reached through the
	// chain exit, so every candidate faces the same target.
	fluencyDownloadURL = "https://speed.cloudflare.com/__down?bytes=1048576"
)

// FluencyResult is the recommendation card payload for the UI.
type FluencyResult struct {
	OK             bool                     `json:"ok"`
	Message        string                   `json:"message"`
	ExitName       string                   `json:"exitName"`
	Candidates     []agent.FluencyCandidate `json:"candidates"`  // ranked, measured set
	Recommended    []agent.FluencyCandidate `json:"recommended"` // up to 6
	CurrentChecked int                      `json:"currentChecked"`
	CurrentAvg     float64                  `json:"currentAvg"` // avg score of checked among measured, -1 = no data
	RecommendAvg   float64                  `json:"recommendAvg"`
	Shortfall      string                   `json:"shortfall,omitempty"`
}

// fluencyEligible is the pure candidate filter: subscription
// nodes only (manual/exit nodes excluded by caller identity),
// enabled group, one of the six protocols, no XHTTP transport
// (Win has none — never silently downgrade).
func fluencyEligible(protocol, transport, groupKind string, groupEnabled bool) bool {
	if groupKind != group.KindSubscription || !groupEnabled {
		return false
	}
	switch strings.ToLower(protocol) {
	case "vless", "trojan", "hysteria2", "anytls", "socks", "http":
	default:
		return false
	}
	switch strings.ToLower(transport) {
	case "xhttp", "splithttp":
		return false
	}
	return true
}

// fluencyAvailabilityLocked explains whether the button may run.
// Caller holds a.mu. Reasons are user-facing and exact.
func (a *App) fluencyAvailabilityLocked() (bool, string) {
	if a.fluencyRunning {
		return false, "流畅度测速正在进行"
	}
	if !a.engine.Running() {
		return false, "未连接：先连接链式代理再测流畅度（要走当前出口整链实测）"
	}
	if a.selected < 0 || a.selected >= len(a.nodes) {
		return false, "没有选中出口节点"
	}
	if len(a.activeChain) == 0 {
		return false, "当前不是链式连接：先给出口勾选前置并连接，再测流畅度推荐"
	}
	if n := len(a.fluencyCandidatesLocked(a.nodes[a.selected])); n < 2 {
		return false, fmt.Sprintf("可用机场候选只有 %d 个（需至少 2 个）：检查订阅分组是否启用", n)
	}
	return true, ""
}

// fluencyCandidatesLocked collects eligible airport nodes,
// deduped by fingerprint id (merged subscriptions can list the
// same node twice), exit itself excluded. Caller holds a.mu.
func (a *App) fluencyCandidatesLocked(exit *node.Node) []*node.Node {
	seen := map[string]bool{}
	var out []*node.Node
	for _, n := range a.nodes {
		if n == exit || n.ID() == exit.ID() {
			continue
		}
		g, ok := a.groupByIDLocked(n.GroupID)
		if !ok || !fluencyEligible(n.Protocol, n.Transport, g.Kind, g.Enabled) {
			continue
		}
		if seen[n.ID()] {
			continue
		}
		seen[n.ID()] = true
		out = append(out, n)
	}
	return out
}

func (a *App) fluencyProgress(phase string, done, total int, name, message string) {
	if a.ctx == nil {
		return
	}
	runtime.EventsEmit(a.ctx, "advisor-fluency", map[string]any{
		"phase": phase, "done": done, "total": total,
		"name": name, "message": message,
	})
}

// CancelAdvisorFluency aborts a running fluency measurement; the
// measure loop restores the test core selection and stops it, and
// the live connection/checked set were never touched.
func (a *App) CancelAdvisorFluency() {
	a.mu.Lock()
	cancel := a.fluencyCancel
	a.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	a.CancelDelayTest() // phase 1 shares the delay sweep cancel
}

// RunAdvisorFluency executes the full recommendation flow
// synchronously (frontend awaits; progress via advisor-fluency
// events, cancel via CancelAdvisorFluency). It never changes the
// checked set — ApplyAdvisorFluency does that after user confirm.
func (a *App) RunAdvisorFluency() FluencyResult {
	a.mu.Lock()
	if ok, reason := a.fluencyAvailabilityLocked(); !ok {
		a.mu.Unlock()
		return FluencyResult{OK: false, Message: reason, CurrentAvg: -1}
	}
	exit := a.nodes[a.selected]
	candidates := a.fluencyCandidatesLocked(exit)
	checkedRefs := a.settings.FrontNamesFor(exit.Name)
	delayTestURL := a.settings.DelayTestURL
	gen := a.connectGen
	ctx, cancel := context.WithCancel(context.Background())
	a.fluencyRunning = true
	a.fluencyCancel = cancel
	a.mu.Unlock()
	defer func() {
		cancel()
		a.mu.Lock()
		a.fluencyRunning = false
		a.fluencyCancel = nil
		a.mu.Unlock()
	}()

	checkedIDs := map[string]bool{}
	for _, ref := range checkedRefs {
		if n, err := settings.FindNodeRef(a.nodesSnapshot(), ref); err == nil {
			checkedIDs[n.ID()] = true
		}
	}
	a.appendLogLine(fmt.Sprintf("advisor fluency start exit=%s candidates=%d", exit.Name, len(candidates)))

	// Phase 1: real latency sweep over every airport node
	// (existing two-stage delay logic; measured now, not cached),
	// keep the fastest 12 with a usable delay.
	a.fluencyProgress("delay", 0, len(candidates), "",
		fmt.Sprintf("初筛：测全部 %d 个机场节点延迟，取最快 %d 个…", len(candidates), fluencyPhase1Top))
	results := a.runDelayTest(candidates)
	if ctx.Err() != nil {
		a.appendLogLine("advisor fluency cancelled phase=delay")
		return FluencyResult{OK: false, Message: "已取消流畅度测速，当前连接与勾选未变", ExitName: exit.Name, CurrentAvg: -1}
	}
	type scored struct {
		n       *node.Node
		delayMs int
	}
	var usable []scored
	for i, r := range results {
		if i < len(candidates) && r.DelayMs > 0 {
			usable = append(usable, scored{candidates[i], r.DelayMs})
		}
	}
	sort.Slice(usable, func(i, j int) bool { return usable[i].delayMs < usable[j].delayMs })
	if len(usable) > fluencyPhase1Top {
		usable = usable[:fluencyPhase1Top]
	}
	if len(usable) < 2 {
		a.appendLogLine(fmt.Sprintf("advisor fluency abort usable=%d", len(usable)))
		return FluencyResult{OK: false, ExitName: exit.Name, CurrentAvg: -1,
			Message: fmt.Sprintf("初筛后可用节点只有 %d 个（延迟测速大多失败），无法推荐；检查机场订阅与网络后重试", len(usable))}
	}
	top := make([]*node.Node, len(usable))
	cands := make([]agent.FluencyCandidate, len(usable))
	for i, u := range usable {
		top[i] = u.n
		groupName := u.n.Source
		a.mu.Lock()
		if g, ok := a.groupByIDLocked(u.n.GroupID); ok {
			groupName = g.Name
		}
		a.mu.Unlock()
		cands[i] = agent.FluencyCandidate{
			ID: u.n.ID(), Name: u.n.Name, Group: groupName,
			Country: node.CountryCode(u.n.Name), DelayMs: u.delayMs,
			Checked: checkedIDs[u.n.ID()],
		}
	}

	// Phase 2: throwaway core, pin each candidate in turn.
	serverIP := a.preResolveDelayServersCtx(ctx, []*node.Node{exit},
		map[string][]*node.Node{exit.Name: top})
	cfg, err := configgen.GenerateFluencyTest(exit, top, delayTestURL, serverIP)
	if err != nil {
		return FluencyResult{OK: false, ExitName: exit.Name, CurrentAvg: -1,
			Message: "生成流畅度测速配置失败：" + err.Error()}
	}
	engine := core.New()
	if err := engine.Start(cfg); err != nil {
		return FluencyResult{OK: false, ExitName: exit.Name, CurrentAvg: -1,
			Message: "流畅度测速核心启动失败：" + err.Error() + "（当前连接不受影响）"}
	}
	defer engine.Stop()
	if !waitClashReady(configgen.FluencyClashPort, 5*time.Second) {
		return FluencyResult{OK: false, ExitName: exit.Name, CurrentAvg: -1,
			Message: "流畅度测速核心未就绪（clash_api 无响应），当前连接不受影响"}
	}

	stillValid := func() bool {
		a.mu.Lock()
		defer a.mu.Unlock()
		if gen != a.connectGen || !a.engine.Running() {
			return false
		}
		// Subscription update mid-run replaces node objects; the
		// exit and every candidate must still resolve by id.
		if a.indexByIDLocked(exit.ID()) < 0 {
			return false
		}
		for _, n := range top {
			if a.indexByIDLocked(n.ID()) < 0 {
				return false
			}
		}
		return true
	}
	pin := func(idx int) error {
		if len(top) < 2 {
			return nil // single candidate: direct detour, no selector
		}
		return selectClashMember(configgen.FluencyClashPort,
			"test-0-front-sel", fmt.Sprintf("test-0-front-%d", idx))
	}
	restore := func() error {
		if len(top) < 2 {
			return nil
		}
		return selectClashMember(configgen.FluencyClashPort,
			"test-0-front-sel", "test-0-front-0")
	}
	measure := func(mctx context.Context, idx int, cand agent.FluencyCandidate) agent.FluencyCandidate {
		return measureFluencyCandidate(mctx, cand, delayTestURL)
	}
	progress := func(done, total int, name string) {
		a.fluencyProgress("measure", done, total, name,
			fmt.Sprintf("整链实测 %d/%d：%s", done, total, name))
	}
	measured, loopErr := runFluencyMeasureLoop(ctx, cands, pin, restore, measure, progress, stillValid)
	if loopErr != nil {
		a.appendLogLine("advisor fluency abort err=" + agent.ClassifyProbeError(loopErr.Error()))
		msg := "流畅度测速已中止：" + loopErr.Error() + "。当前连接与勾选未变"
		if ctx.Err() != nil {
			msg = "已取消流畅度测速，当前连接与勾选未变"
		}
		return FluencyResult{OK: false, Message: msg, ExitName: exit.Name, CurrentAvg: -1}
	}

	ranked := agent.RankFluency(measured)
	recommended := agent.SelectFluency(ranked, agent.FluencyMaxRecommended, agent.FluencyMaxPerGroup)
	okCount := 0
	for _, c := range ranked {
		if c.OK {
			okCount++
		}
	}
	if len(recommended) == 0 {
		a.appendLogLine(fmt.Sprintf("advisor fluency done ok=0/%d", len(ranked)))
		return FluencyResult{OK: false, ExitName: exit.Name, Candidates: ranked, CurrentAvg: -1,
			Message: fmt.Sprintf("实测 %d 个候选全部失败（整链吞吐/热请求未通），无法推荐；当前勾选未变。看运行日志 advisor fluency 行分类", len(ranked))}
	}
	shortfall := ""
	if len(recommended) < agent.FluencyMaxRecommended {
		shortfall = fmt.Sprintf("只选出 %d 个（实测可用 %d 个，且同机场最多 %d 个的多样性限制），不足 %d 个如实少选",
			len(recommended), okCount, agent.FluencyMaxPerGroup, agent.FluencyMaxRecommended)
	}
	currentAvg, checkedMeasured := -1.0, 0
	sum := 0.0
	for _, c := range ranked {
		if c.OK && c.Checked {
			sum += c.Score
			checkedMeasured++
		}
	}
	if checkedMeasured > 0 {
		currentAvg = sum / float64(checkedMeasured)
	}
	recSum := 0.0
	recNames := make([]string, len(recommended))
	for i, c := range recommended {
		recSum += c.Score
		recNames[i] = c.Name
	}
	recAvg := recSum / float64(len(recommended))

	// History: numbers and names only, no server/credential/URL.
	a.mu.Lock()
	a.advisorHist.Fluency = append(a.advisorHist.Fluency, agent.FluencyRun{
		At: time.Now().Unix(), Exit: exit.Name,
		Candidates: ranked, Recommended: recNames,
	})
	a.saveAdvisorHistoryLocked()
	a.mu.Unlock()
	a.appendLogLine(fmt.Sprintf("advisor fluency done exit=%s measured=%d ok=%d recommended=%d",
		exit.Name, len(ranked), okCount, len(recommended)))
	a.fluencyProgress("done", len(ranked), len(ranked), "", "流畅度实测完成")
	return FluencyResult{
		OK: true, ExitName: exit.Name, Candidates: ranked,
		Recommended: recommended, CurrentChecked: len(checkedRefs),
		CurrentAvg: currentAvg, RecommendAvg: recAvg, Shortfall: shortfall,
		Message: fmt.Sprintf("实测 %d 个候选（可用 %d），推荐 %d 个前置；点「确定使用」才替换勾选，取消不变",
			len(ranked), okCount, len(recommended)),
	}
}

// nodesSnapshot copies the node slice under lock (pointers are
// immutable after parse; subscription updates swap the slice).
func (a *App) nodesSnapshot() []*node.Node {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]*node.Node(nil), a.nodes...)
}

// runFluencyMeasureLoop pins and measures each candidate in turn.
// Restore ALWAYS runs (completion, cancel, pin/measure failure,
// validity abort) so the test core never stays pinned on a
// candidate; a restore failure is reported, never swallowed.
// stillValid=false aborts before the next candidate (disconnect,
// reconnect or subscription update mid-run).
func runFluencyMeasureLoop(
	ctx context.Context,
	cands []agent.FluencyCandidate,
	pin func(idx int) error,
	restore func() error,
	measure func(ctx context.Context, idx int, cand agent.FluencyCandidate) agent.FluencyCandidate,
	progress func(done, total int, name string),
	stillValid func() bool,
) (out []agent.FluencyCandidate, err error) {
	defer func() {
		if rerr := restore(); rerr != nil && err == nil {
			err = fmt.Errorf("恢复测速核心原选择失败: %w", rerr)
		}
	}()
	out = append([]agent.FluencyCandidate(nil), cands...)
	for i, cand := range out {
		if ctx.Err() != nil {
			return out, ctx.Err()
		}
		if stillValid != nil && !stillValid() {
			return out, fmt.Errorf("连接状态已变化（断开/重连/订阅更新），已中止")
		}
		if progress != nil {
			progress(i+1, len(out), cand.Name)
		}
		if perr := pin(i); perr != nil {
			out[i].OK = false
			out[i].ErrKind = "切换被测前置失败"
			continue
		}
		mctx, cancel := context.WithTimeout(ctx, fluencyCandidateLimit)
		out[i] = measure(mctx, i, cand)
		cancel()
	}
	return out, nil
}

// measureFluencyCandidate measures one pinned candidate through
// the fluency core mixed inbound: 1 warmup + 3 hot requests to
// the delay URL (hot median + jitter = max-median), then a 1 MiB
// download timed from first byte (total time would bury fast
// fronts under RTT; first-byte timing still includes TCP slow
// start, so absolute Mbps is conservative — ranking is the
// point, and the card says 整链实测).
func measureFluencyCandidate(ctx context.Context, cand agent.FluencyCandidate, delayTestURL string) agent.FluencyCandidate {
	if strings.TrimSpace(delayTestURL) == "" {
		delayTestURL = configgen.DefaultDelayTestURL
	}
	proxyURL, err := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", configgen.FluencyMixedPort))
	if err != nil {
		cand.ErrKind = "测速代理地址无效"
		return cand
	}
	tr := &http.Transport{Proxy: http.ProxyURL(proxyURL), DisableKeepAlives: false}
	client := &http.Client{Transport: tr}
	defer client.CloseIdleConnections()

	hotOnce := func() (int64, error) {
		rctx, cancel := context.WithTimeout(ctx, 6*time.Second)
		defer cancel()
		req, err := http.NewRequestWithContext(rctx, http.MethodGet, delayTestURL, nil)
		if err != nil {
			return 0, err
		}
		start := time.Now()
		resp, err := client.Do(req)
		if err != nil {
			return 0, err
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		if resp.StatusCode < 200 || resp.StatusCode >= 400 {
			return 0, fmt.Errorf("probe HTTP %d", resp.StatusCode)
		}
		return time.Since(start).Milliseconds(), nil
	}
	if _, err := hotOnce(); err != nil { // warmup pays handshake
		cand.ErrKind = agent.ClassifyProbeError(err.Error())
		return cand
	}
	var samples []int64
	for i := 0; i < 3; i++ {
		ms, err := hotOnce()
		if err != nil {
			cand.ErrKind = agent.ClassifyProbeError(err.Error())
			return cand
		}
		samples = append(samples, ms)
	}
	cand.HotMs = agent.MedianMs(samples)
	cand.JitterMs = agent.JitterMs(samples)

	dctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(dctx, http.MethodGet, fluencyDownloadURL, nil)
	if err != nil {
		cand.ErrKind = "下载测速地址无效"
		return cand
	}
	resp, err := client.Do(req)
	if err != nil {
		cand.ErrKind = agent.ClassifyProbeError(err.Error())
		return cand
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		cand.ErrKind = fmt.Sprintf("下载测速 HTTP %d", resp.StatusCode)
		return cand
	}
	buf := make([]byte, 32<<10)
	var total int64
	var firstByte time.Time
	for total < fluencyDownloadBytes {
		n, rerr := resp.Body.Read(buf)
		if n > 0 {
			if firstByte.IsZero() {
				firstByte = time.Now()
			}
			total += int64(n)
		}
		if rerr != nil {
			if rerr != io.EOF && total < fluencyMinValidBytes {
				cand.ErrKind = agent.ClassifyProbeError(rerr.Error())
				return cand
			}
			break
		}
	}
	elapsed := time.Since(firstByte)
	if total < fluencyMinValidBytes || firstByte.IsZero() {
		cand.ErrKind = "下载量不足（整链吞吐测不出）"
		return cand
	}
	if elapsed < 10*time.Millisecond {
		elapsed = 10 * time.Millisecond // avoid absurd Mbps on tiny samples
	}
	cand.ThroughputMbps = float64(total) * 8 / elapsed.Seconds() / 1e6
	cand.OK = true
	return cand
}

// selectClashMember switches a selector on a clash_api port.
func selectClashMember(clashPort int, groupTag, member string) error {
	body, _ := json.Marshal(map[string]string{"name": member})
	req, err := http.NewRequest(http.MethodPut,
		fmt.Sprintf("http://127.0.0.1:%d/proxies/%s", clashPort, groupTag),
		bytes.NewReader(body))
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

func waitClashReady(clashPort int, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		resp, err := (&http.Client{Timeout: time.Second}).Get(
			fmt.Sprintf("http://127.0.0.1:%d/proxies", clashPort))
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return true
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	return false
}

// ApplyAdvisorFluency replaces the current exit's checked fronts
// with the recommended ids after the user's confirm dialog.
// Ids are re-validated against the latest fluency run (only what
// was actually measured/recommended can be applied), nodes must
// still exist and be enabled, and the pre-apply set is snapshotted
// for the advisor undo. Reconnects when running so the kernel
// urltest immediately picks within the new 6.
func (a *App) ApplyAdvisorFluency(ids []string) AgentActionResult {
	fail := func(msg string) AgentActionResult {
		return AgentActionResult{OK: false, Message: msg}
	}
	if len(ids) == 0 {
		return fail("推荐前置为空，已拒绝")
	}
	a.mu.Lock()
	if a.selected < 0 || a.selected >= len(a.nodes) {
		a.mu.Unlock()
		return fail("当前没有选中出口节点，无法应用推荐前置")
	}
	exit := a.nodes[a.selected]
	// Whitelist: ids must come from the latest recommendation.
	allowed := map[string]bool{}
	if n := len(a.advisorHist.Fluency); n > 0 {
		last := a.advisorHist.Fluency[n-1]
		if last.Exit != exit.Name {
			a.mu.Unlock()
			return fail("推荐是针对出口「" + last.Exit + "」测的，当前出口已变，请重新测流畅度")
		}
		for _, c := range last.Candidates {
			if c.OK {
				allowed[c.ID] = true
			}
		}
	}
	names := make([]string, 0, len(ids))
	seen := map[string]bool{}
	for _, id := range ids {
		if seen[id] {
			continue
		}
		seen[id] = true
		if !allowed[id] {
			a.mu.Unlock()
			return fail("推荐列表已过期或包含未实测节点，请重新测流畅度")
		}
		idx := a.indexByIDLocked(id)
		if idx < 0 {
			a.mu.Unlock()
			return fail("推荐前置中已有节点不存在（订阅可能已更新），请重新测流畅度")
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
	a.snapshotAdoptionLocked("fluency_recommend", "fluency_recommend",
		fmt.Sprintf("采纳流畅度推荐 %d 个前置（出口「%s」）", len(names), exit.Name))
	a.settings.SetChainFronts(exit.Name, append([]string(nil), ids...))
	a.saveSettingsLocked()
	if n := len(a.advisorHist.Fluency); n > 0 {
		a.advisorHist.Fluency[n-1].Adopted = true
		a.saveAdvisorHistoryLocked()
	}
	var st Status
	if a.engine.Running() {
		st = a.restartLocked()
	} else {
		st = a.statusLocked("已采纳流畅度推荐前置：" + strings.Join(names, "、"))
	}
	a.mu.Unlock()
	a.appendLogLine(fmt.Sprintf("advisor recommend applied exit=%s fronts=%d names=%s",
		exit.Name, len(names), strings.Join(names, ",")))
	return AgentActionResult{OK: true, Message: st.Message, Status: st}
}
