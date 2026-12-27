package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/wailsapp/wails/v2/pkg/runtime"

	"mubox-win/internal/agent"
	"mubox-win/internal/appinfo"
	"mubox-win/internal/backup"
	"mubox-win/internal/configgen"
	"mubox-win/internal/core"
	"mubox-win/internal/frontcache"
	"mubox-win/internal/group"
	"mubox-win/internal/lifecycle"
	"mubox-win/internal/node"
	"mubox-win/internal/processlist"
	"mubox-win/internal/settings"
	"mubox-win/internal/traffic"
	"mubox-win/internal/tray"
	"mubox-win/internal/winreg"
)

// Status is the connection state shown in the UI. It never claims a
// connection the kernel did not confirm.
type Status struct {
	Connected     bool     `json:"connected"`
	NodeName      string   `json:"nodeName"`
	KernelBuiltIn bool     `json:"kernelBuiltIn"`
	Message       string   `json:"message"`
	Mode          string   `json:"mode"`        // configured mode
	ActiveMode    string   `json:"activeMode"`  // mode the running core uses
	ChainText     string   `json:"chainText"`   // "" when not chaining
	ChainFronts   []string `json:"chainFronts"` // current front, or all fronts until urltest reports
	TrafficUp     int64    `json:"trafficUp"`
	TrafficDown   int64    `json:"trafficDown"`
	SelectedID    string   `json:"selectedId"`
	SelectedGroup string   `json:"selectedGroup"` // group name of selected node (home config capsule)
	NodeProtocol  string   `json:"nodeProtocol"`
	NodeDelayMs   int      `json:"nodeDelayMs"`
	SpeedUp       int64    `json:"speedUp"`
	SpeedDown     int64    `json:"speedDown"`
	ExitIP        string   `json:"exitIp"`
	ConnectedAt   int64    `json:"connectedAt"`
}

// ImportSummary reports an import outcome without echoing credentials.
type ImportSummary struct {
	Added   int      `json:"added"`
	Skipped int      `json:"skipped"`
	Errors  []string `json:"errors"`
	Total   int      `json:"total"`
	Message string   `json:"message"`
	// Details carries one human line per subscription group for
	// update summaries (route, node count, or classified
	// failure) so the UI toast/dialog can name each airport.
	Details []string `json:"details,omitempty"`
	// SkippedLine is the one-line fold of unsupported nodes
	// skipped during this import/update ("跳过不支持节点 6 个
	// （XHTTP 3、OpenVPN 3），明细见日志"), aggregated in the
	// backend from structured parse records; empty when none.
	// Itemised names/reasons go to the running log only.
	SkippedLine string `json:"skippedLine,omitempty"`
	// skippedNodes carries the structured records inside the
	// process (UpdateAll aggregation); never sent to the UI.
	skippedNodes []node.SkippedNode
}

// App holds application state and exposes methods to the frontend.
type App struct {
	ctx         context.Context
	mu          sync.Mutex
	nodes       []*node.Node
	groups      []group.Group
	subs        []string
	delays      map[string]int
	delayCancel context.CancelFunc
	speedUp     int64
	speedDown   int64
	lastUp      int64
	lastDown    int64
	lastPoll    time.Time
	lastSave    time.Time // traffic.json 落盘节流（采集1秒、落盘5秒）
	exitIP      string
	connectedAt int64
	selected    int
	engine      core.Engine
	settings    settings.Settings
	activeMode  string
	activeChain []string
	// activeChainLabels parallels activeChain for logs only:
	// "name（source·fp8）" so a switch line identifies which
	// airport's node carried the chain. UI keeps plain names.
	activeChainLabels []string
	dnsNote           string // backup-DNS switch note for the connect message
	dnsProbeKey       string // remote|backup|enabled of last backup-DNS probe
	dnsProbeAt        time.Time
	dnsProbeDNS       string
	dnsProbeSwitched  bool
	traffic           *traffic.Tracker
	fronts            *frontcache.Cache
	stopPoll          chan struct{}
	quitting          bool
	windowHidden      bool           // hidden to tray: frontend polling must stop
	exitArmed         atomic.Bool    // real-exit watchdog armed (CAS, never consumed silently)
	quitOnce          sync.Once      // real-exit body runs once, however many paths ask
	logMu             sync.Mutex     // serializes running.log appends, independent of mu
	pendingImp        *pendingImport // fetched import awaiting save confirmation
	autoStartApplied  string         // last synced autostart mode|exe (avoid schtasks on every save)
	saveMu            sync.Mutex     // orders async nodes.json writes
	saveGen           uint64
	saveWritten       uint64
	frontNameCache    string // clash_api current-front cache (status poll)
	frontNameAt       time.Time
	// DNS pin fallback (Beta3): connectGen increments on every
	// start/disconnect so a post-connect probe from a superseded
	// connection can never trigger a fallback rebuild against the
	// user's newer connection. pinnedHosts are the server domains
	// whose pre-resolved IP was pinned into the running config
	// (DNS 覆写 on); empty when 覆写 off. pinFallbackUsed caps the
	// automatic domain rebuild at once per user-initiated connect.
	connectGen      uint64
	pinnedHosts     []string
	pinFallbackUsed bool
	// Advisor three-tier state (app_advisor.go): capped local
	// history, patrol streak, current connection session.
	advisorHist  agent.History
	patrolState  agent.PatrolState
	patrolStop   chan struct{}
	curSession   *agent.Session
	sessionClose string // reason for next disconnectLocked: manual|restart
	// In-memory probe evidence for the advisor (v1.0.4Beta1):
	// the running log is off by default, so log-parsed evidence
	// alone meant chain/node failures never surfaced. These hold
	// only the latest verdict; snapshot prefers them over the log.
	lastNodeProbeFailID string
	lastNodeProbeFailAt int64 // unix seconds
	lastChainProbeKnown bool
	lastChainProbeFail  bool
	lastChainProbeMs    int64
	lastChainProbeExit  string
	// lastAdvisorSnapshotLog dedupes the advisor snapshot
	// evidence log line (dns_strategy/ip_family_known/has_ipv4/
	// has_ipv6) to one line per change.
	lastAdvisorSnapshotLog string
	// Pending verified update installer awaiting the user's
	// confirm-to-install (download first, disconnect+quit only
	// after confirmation). Path never comes from the frontend.
	pendingUpdatePath    string
	pendingUpdateVersion string
	// ruleSetAutoLastAttempt backs off failed automatic
	// rule-set updates (in-memory; a restart retries once).
	ruleSetAutoLastAttempt map[string]time.Time
	// ruleSetAutoFailKind is the classified category of the
	// latest failed automatic update per set (advisor card
	// evidence; no URL/host). Cleared on any success.
	ruleSetAutoFailKind map[string]string
}

func NewApp() *App {
	return &App{
		selected: -1, engine: core.New(),
		settings: settings.Default(), traffic: traffic.New(),
		fronts: frontcache.New(), delays: map[string]int{}, groups: []group.Group{group.ManualGroup()},
	}
}

func (a *App) startup(ctx context.Context) {
	a.ctx = ctx
	a.loadState()
	// Proof of which build actually ran (a stale resident process
	// from before an upgrade install otherwise looks exactly like
	// "the fix does not work") and whether the Job Object bound.
	a.appendLogLine(fmt.Sprintf("start version=%s pid=%d job_bound=%v", appinfo.Version, os.Getpid(), winreg.JobBound()))
	a.restoreWindowState(ctx)
	tray.SetConnected(false) // grey-ring cat until a connect succeeds
	go a.runTray()
	go a.autoUpdateLoop()
	go a.ruleSetAutoUpdateLoop()
	go a.healthLoop()
	go a.midnightTrafficLoop()
	// Autostart sync shells out to schtasks even when off (query +
	// delete): never block first paint on it (Liu: 启动慢).
	go func() { a.mu.Lock(); _ = a.applyAutoStartLocked(); a.mu.Unlock() }()
	// Scheduled-task logon launch (--autostart): resident in tray,
	// never auto-connect, even if 自动连接 is on (Liu: 开机自启不连接).
	autoStartLaunch := launchedByAutoStart()
	if (a.settings.StartMinimized || autoStartLaunch) && a.ctx != nil {
		runtime.WindowHide(a.ctx)
		a.setWindowHidden(true)
	}
	if a.settings.AutoCheckUpdate {
		go func() {
			res := a.CheckUpdate()
			if a.ctx != nil {
				runtime.EventsEmit(a.ctx, "update-check", res)
			}
		}()
	}
	if a.settings.AutoConnect && !autoStartLaunch && a.selected >= 0 {
		go func() { _ = a.Connect() }()
	}
}

// setWindowHidden records tray-hidden state and tells the
// frontend, whose 1s status poll / 1s duration timer must stop
// while hidden: WebView2 does not reliably report document.hidden
// for a host-hidden window, so the renderer kept waking (and
// GetStatus kept triggering front DNS warmup) after "closing"
// (Liu 2026-12-23: 软件关闭，系统进程还在后台活跃）.
func (a *App) setWindowHidden(hidden bool) {
	a.mu.Lock()
	a.windowHidden = hidden
	ctx := a.ctx
	a.mu.Unlock()
	if ctx != nil {
		runtime.EventsEmit(ctx, "window-visibility", hidden)
	}
	if hidden {
		trimMemoryAsync()
	}
}

// WindowHidden lets the frontend learn the initial state when the
// app starts minimized/autostart-hidden, before any event fires.
func (a *App) WindowHidden() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.windowHidden
}

// showWindow is the one tray-restore path: unhide and resume
// frontend polling immediately.
func (a *App) showWindow() {
	if a.ctx == nil {
		return
	}
	runtime.WindowUnminimise(a.ctx)
	runtime.WindowShow(a.ctx)
	a.setWindowHidden(false)
}

// beforeClose intercepts the window X button. Auto判定
// (lifecycle.DecideClose): connected + close-to-tray on hides to
// tray so the proxy stays up; disconnected (or close-to-tray off)
// truly exits, so no MuBox/WebView2 process group lingers in
// Task Manager after the user closed the app.
func (a *App) beforeClose(ctx context.Context) bool {
	a.mu.Lock()
	action := lifecycle.DecideClose(a.settings.CloseToTray, a.engine.Running(), a.quitting)
	if action == lifecycle.Quit {
		a.quitting = true
	}
	a.mu.Unlock()
	if action == lifecycle.Quit {
		// requestQuit owns the exit (bounded disconnect, tray icon
		// removal, WebView2 group kill, os.Exit). Prevent the
		// Wails close so shutdown cannot race it or hang the
		// main thread in a second Disconnect.
		a.requestQuit()
		return true
	}
	runtime.WindowHide(ctx)
	a.setWindowHidden(true)
	return true // prevent close: minimized to tray, connection untouched
}

// trimMemoryAsync returns idle Go heap to the OS after the window
// hides to tray or the core disconnects, so task manager does not
// keep showing the peak RSS (Liu: 212 MB group). Async: the forced
// GC never blocks the UI/tray action that triggered it.
func trimMemoryAsync() {
	go debug.FreeOSMemory()
}

// HideToTray is called directly by the self-drawn titlebar X
// (frameless window). Same auto判定 as beforeClose
// (lifecycle.DecideClose): connected hides to tray with the
// connection untouched; disconnected truly exits instead of
// leaving the process group resident. This does not rely on
// OnBeforeClose firing for runtime.WindowClose, which Liu's
// device showed exiting instead of hiding.
func (a *App) HideToTray() {
	a.mu.Lock()
	action := lifecycle.DecideClose(a.settings.CloseToTray, a.engine.Running(), a.quitting)
	a.mu.Unlock()
	if a.ctx == nil {
		return
	}
	if action == lifecycle.Quit {
		a.requestQuit()
		return
	}
	runtime.WindowHide(a.ctx)
	a.setWindowHidden(true)
}

// requestQuit is the one real-exit entry (tray 退出, window X while
// disconnected, or X with close-to-tray off). It returns
// immediately: the watchdog is armed synchronously, then the exit
// body runs in its own goroutine so the tray message loop / Wails
// binding thread that asked for quit is never the thread that has
// to finish it. Liu confirmed tray quit still left background
// processes after the #112 exit-time killtree fix (2026-12-23), so
// this round does not rely on exit-time enumeration alone: the
// WebView2 group is born inside a KILL_ON_JOB_CLOSE Job Object
// (main.go), the sweep below is only the fallback, and every step
// leaves an unconditional log line that does not need a.mu — the
// old proof line sat behind TryLock and could silently not write.
func (a *App) requestQuit() {
	a.armExitWatchdog()
	a.appendLogLine(fmt.Sprintf("quit: requested pid=%d version=%s job_bound=%v", os.Getpid(), appinfo.Version, winreg.JobBound()))
	go a.quitBody()
}

func (a *App) quitBody() {
	a.quitOnce.Do(func() {
		if a.mu.TryLock() {
			a.quitting = true
			a.mu.Unlock()
		}
		done := make(chan struct{})
		go func() {
			defer close(done)
			a.Disconnect()
		}()
		select {
		case <-done:
		case <-time.After(1500 * time.Millisecond):
		}
		tray.RemoveIcon()
		killed := winreg.KillWebViewChildren()
		a.appendLogLine(fmt.Sprintf("quit: exit process group webview_killed=%d", killed))
		winreg.TerminateSelf()
	})
}

// armExitWatchdog guarantees process death within 3s of a quit
// request even if Disconnect, the tray loop or the Wails shutdown
// hangs. CAS-armed instead of sync.Once: a Once consumed by an
// earlier path can never fire again, while the atomic flag makes
// the armed state explicit and testable.
// tryArmExitWatchdog claims the watchdog slot exactly once;
// split out so the claim logic is testable without spawning the
// goroutine that terminates the process.
func (a *App) tryArmExitWatchdog() bool {
	return a.exitArmed.CompareAndSwap(false, true)
}

func (a *App) armExitWatchdog() {
	if !a.tryArmExitWatchdog() {
		return
	}
	go func() {
		time.Sleep(3 * time.Second)
		winreg.KillWebViewChildren()
		winreg.TerminateSelf()
	}()
}

func (a *App) shutdown(ctx context.Context) {
	a.stopTrafficPoll()
	_ = a.engine.Stop()
	a.saveTraffic()
}

// ---------- import / nodes ----------

// ImportText parses pasted share links or a base64 subscription body.
func (a *App) ImportText(text string) ImportSummary {
	return a.importText(text, "")
}

func (a *App) importText(text, source string) ImportSummary {
	return a.importTextToGroup(text, source, group.ManualGroupID)
}

// importTextToGroup imports node links into the chosen target group
// (single-node import group choice); unknown group is an explicit
// error, never a silent fall-back to 自建节点.
func (a *App) importTextToGroup(text, source, groupID string) ImportSummary {
	res := node.ParseImport(text)
	a.mu.Lock()
	defer a.mu.Unlock()
	a.ensureManualLocked()
	if _, ok := a.groupByIDLocked(groupID); !ok {
		return ImportSummary{Errors: []string{"目标分组不存在，请重新选择分组"}, Total: len(a.nodes)}
	}
	added := 0
	for _, n := range res.Nodes {
		n.Source = source
		n.GroupID = groupID
		if a.nodeExistsLocked(n.ID(), groupID) {
			res.Skipped++
			continue
		}
		a.nodes = append(a.nodes, n)
		added++
	}
	res.Nodes = res.Nodes[:added]
	if a.selected < 0 && len(a.nodes) > 0 {
		a.selected = 0
	}
	a.saveNodesLocked()
	a.logSkippedNodes("import", "", res.SkippedNodes)
	return ImportSummary{
		Added: len(res.Nodes), Skipped: res.Skipped,
		Errors: res.Errors, Total: len(a.nodes),
		SkippedLine:  node.SkippedSummaryLine(res.SkippedNodes),
		skippedNodes: res.SkippedNodes,
	}
}

// FetchSubscription is the legacy entry: adds/updates a subscription
// group named after the host. See AddSubscription.
func (a *App) FetchSubscription(rawURL string) ImportSummary {
	return a.AddSubscription("", rawURL)
}

// ListNodes returns credential-free node summaries (with source group).
func (a *App) ListNodes() []node.Summary {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := make([]node.Summary, 0, len(a.nodes))
	for i, n := range a.nodes {
		sum := n.Summary()
		sum.Index = i
		if g, ok := a.groupByIDLocked(n.GroupID); ok {
			sum.GroupName = g.Name
			sum.Disabled = !g.Enabled
		} else {
			sum.GroupName = "自建节点"
		}
		sum.DelayMs = a.delays[n.ID()]
		sum.Selected = i == a.selected
		out = append(out, sum)
	}
	return out
}

// NodeDetail returns the masked detail view for one node.
func (a *App) NodeDetail(index int) node.Detail {
	a.mu.Lock()
	defer a.mu.Unlock()
	if index < 0 || index >= len(a.nodes) {
		return node.Detail{}
	}
	return a.nodes[index].Detail()
}

// SelectNode marks the exit node used by the next Connect.
func (a *App) SelectNode(index int) Status {
	a.mu.Lock()
	defer a.mu.Unlock()
	if index >= 0 && index < len(a.nodes) {
		if a.nodeDisabledLocked(a.nodes[index]) {
			return a.statusLocked("该节点所属分组已禁用，请先启用分组")
		}
		a.selected = index
		a.saveNodesLocked()
		if a.engine.Running() {
			return a.restartLocked()
		}
	}
	return a.statusLocked("")
}

// DeleteNode removes a node. Chain/process references to it are kept
// and will error explicitly at connect time (never silent direct).
func (a *App) DeleteNode(index int) Status {
	a.mu.Lock()
	defer a.mu.Unlock()
	if index < 0 || index >= len(a.nodes) {
		return a.statusLocked("节点不存在")
	}
	a.nodes = append(a.nodes[:index], a.nodes[index+1:]...)
	if index < a.selected {
		a.selected--
	}
	if a.selected >= len(a.nodes) {
		a.selected = len(a.nodes) - 1
	}
	a.saveNodesLocked()
	return a.statusLocked("已删除节点")
}

// ---------- settings ----------

// GetSettings returns current settings.
func (a *App) GetSettings() settings.Settings {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.settings
}

// SaveSettings persists settings. While connected, changes that need a
// core restart (mode/chain/process/rules/QUIC) are saved as pending and
// the message says so — they do not pretend to apply live.
func (a *App) SaveSettings(s settings.Settings) Status {
	s.Normalize()
	a.mu.Lock()
	defer a.mu.Unlock()
	// ChainFronts are owned by the manual-node editor (EditManualNode),
	// never by generic settings saves: a stale frontend settings object
	// must not wipe checked fronts (Liu: 勾选前置后出口不对).
	s.ChainFronts = a.settings.ChainFronts
	s.ChainExit = a.settings.ChainExit
	s.ChainFrontsByExit = a.settings.ChainFrontsByExit
	if s.AutoDirectVersion < a.settings.AutoDirectVersion {
		s.AutoDirectVersion = a.settings.AutoDirectVersion
	}
	a.settings = s
	a.saveSettingsLocked()
	if err := a.applyAutoStartLocked(); err != nil {
		return a.statusLocked("开机自启设置失败：" + err.Error())
	}
	// No bottom status text on save (Liu: 清除底部字样); pending
	// changes still take effect on reconnect, the dashboard shows the
	// reconnect button when the mode differs from the running core.
	return a.statusLocked("")
}

// AutoSelectDomesticProcesses auto-checks domestic apps as direct
// (smart mode), enumerating installed software (Start-menu shortcuts,
// registry uninstall entries, common install dirs) merged with
// running processes — an installed-but-not-open domestic app is
// checked too (Liu: 不会主动获取电脑内软件). Manual choices are
// never overwritten.
func (a *App) AutoSelectDomesticProcesses() Status {
	names, _ := processlist.ListAll()
	a.mu.Lock()
	defer a.mu.Unlock()
	added := a.settings.ApplyAutoDirect(names)
	a.saveSettingsLocked()
	return a.statusLocked(fmt.Sprintf("已扫描 %d 个已安装/运行进程，自动勾选 %d 个国内进程直连", len(names), added))
}

// ListProcesses returns installed-app + running process names for
// the smart-mode picker, so apps need not be open to be picked.
func (a *App) ListProcesses() []string {
	names, err := processlist.ListAll()
	if err != nil {
		return []string{}
	}
	return names
}

// ---------- connect ----------

// buildConfigLocked builds the config for the current selection,
// pinning pre-resolved IPs where DNS 覆写 is on. The third return
// lists the server domains actually pinned (empty when 覆写 off or
// resolution missed) so the post-connect probe can fall back to
// domain dialing if a pinned IP turns out blocked/wrong.
func (a *App) buildConfigLocked() ([]byte, []string, []string, error) {
	return a.buildConfigLockedOpts(false)
}

// buildConfigLockedOpts with noPin=true never pins: every outbound
// keeps its domain and the kernel bootstrap resolver dials fresh.
// Used only by the pin-fallback rebuild (app_dns_pin.go).
func (a *App) buildConfigLockedOpts(noPin bool) ([]byte, []string, []string, error) {
	if a.selected < 0 || a.selected >= len(a.nodes) {
		return nil, nil, nil, fmt.Errorf("请先导入并选择节点")
	}
	exit := a.nodes[a.selected]
	if a.nodeDisabledLocked(exit) {
		return nil, nil, nil, fmt.Errorf("当前节点所属分组已禁用，请先启用分组或改选节点")
	}
	fronts, err := a.settings.ResolveFronts(a.nodes, exit)
	if err == nil {
		for _, f := range fronts {
			if a.nodeDisabledLocked(f) {
				return nil, nil, nil, fmt.Errorf("链式前置 %s 所属分组已禁用（不会静默直连）", f.Name)
			}
		}
	}
	if err != nil {
		return nil, nil, nil, err
	}
	smart := a.settings.Mode == settings.ModeSmart
	var direct []string
	var exits []configgen.ProcessExit
	if smart {
		direct = a.settings.DirectProcesses
		resolved, err := a.settings.ResolveProcessExits(a.nodes)
		if err != nil {
			return nil, nil, nil, err
		}
		for _, r := range resolved {
			if a.nodeDisabledLocked(r.Node) {
				return nil, nil, nil, fmt.Errorf("进程 %s 的指定出口 %s 所属分组已禁用（不会静默直连）", r.Process, r.Node.Name)
			}
			exits = append(exits, configgen.ProcessExit{Process: r.Process, Node: r.Node})
		}
	}
	// Pre-resolve front/exit domains via each node's subscription
	// options: resolution uses the chosen DoH server, and the IP is
	// written into the generated config only when that subscription
	// has DNS 覆写 on (otherwise the domain + bootstrap resolver
	// stay, exactly as the Android dialog promises).
	serverIP := map[string]string{}
	var frontNames []string
	a.activeChainLabels = nil
	for _, f := range fronts {
		frontNames = append(frontNames, f.Name)
		src := f.Source
		if g, ok := a.groupByIDLocked(f.GroupID); ok {
			src = g.Name
		}
		fp := f.ID()
		if len(fp) > 8 {
			fp = fp[:8]
		}
		label := f.Name + " fp=" + fp
		if src != "" {
			label = f.Name + "（" + src + "·fp=" + fp + "）"
		}
		a.activeChainLabels = append(a.activeChainLabels, label)
	}
	hitExit := a.fronts.Cached(exit.Server)
	// Pre-resolution jobs: only DNS 覆写 groups pin the resolved
	// IP into the outbound (SNI preserved by configgen); 预解析
	// alone warms the cache in the background and the domain
	// dials via the kernel bootstrap resolver. See collect()
	// below for why pinning on pre-resolve alone was reverted
	// (WS 404, then 良心云 stale-IP failures in #112).
	type resolveJob struct {
		n        *node.Node
		serverIP string
	}
	var jobs []resolveJob
	seen := map[string]bool{}
	warm := map[string][]string{} // DoH server IP -> hosts to pre-resolve (cache warm only)
	collect := func(n *node.Node) {
		if seen[n.Name] {
			return
		}
		seen[n.Name] = true
		preResolve, serverIPAddr, pin := true, "1.1.1.1", false
		if g, ok := a.groupByIDLocked(n.GroupID); ok {
			preResolve, serverIPAddr, pin = g.PreResolveEnabled(), g.PreResolveServerIP(), g.PinServerIP()
		}
		// Pinning semantics (group.PinServerIP): only DNS 覆写
		// writes the pre-resolved IP into the outbound. With
		// 覆写 off, DNS 预解析 only warms the cache and the
		// domain stays — the kernel bootstrap (Ali DoH IP
		// literal, own-process direct) resolves it fresh at
		// dial time and can try every returned IP. Pinning on
		// pre-resolve alone first broke WS nodes (404 from a
		// far CDN edge, Liu log 2026-12-23) and then 良心云
		// TCP nodes in #112: all pinned a cached IP
		// (cache_hit=true, pinned=1/1, 覆写 off) and died
		// forcibly-closed / first-record, while the one node
		// whose pre-resolution missed dialed by domain and
		// worked. Airport IPs rotate and the cache outlived
		// the DNS TTL, so a pinned IP is a stale-IP bet.
		if pin && !noPin {
			jobs = append(jobs, resolveJob{n, serverIPAddr})
		} else if preResolve {
			warm[serverIPAddr] = append(warm[serverIPAddr], n.Server)
		}
	}
	for _, f := range fronts {
		collect(f)
	}
	collect(exit)
	for _, e := range exits {
		collect(e.Node)
	}
	// Pre-resolve warm-up runs off the connect path: it only
	// refreshes the cache (delay tests / a later 覆写 connect),
	// it must not tax node switching with the DoH race.
	for serverIPAddr, hosts := range warm {
		go a.fronts.PreResolveVia(serverIPAddr, hosts)
	}
	// Backup-DNS direct probe runs concurrently with the
	// pre-resolution race below: serially they added 2.5s +
	// 1.2s to every connect on a network where direct DoH is
	// blocked (config_ms=3702, Liu log 2026-12-23).
	type dnsResult struct {
		dns string
		err error
	}
	dnsCh := make(chan dnsResult, 1)
	go func() {
		dns, derr := a.effectiveRemoteDNSLocked()
		dnsCh <- dnsResult{dns, derr}
	}()
	if len(jobs) > 0 {
		var wg sync.WaitGroup
		var mu sync.Mutex
		for _, job := range jobs {
			wg.Add(1)
			go func(job resolveJob) {
				defer wg.Done()
				// Never pin a stale-fallback IP: an expired
				// entry served because DoH failed is exactly
				// the rotated-away address that killed
				// 良心云 nodes. Domain fallback instead.
				if ip, stale, err := a.fronts.ResolveVia(job.serverIP, job.n.Server); err == nil && !stale {
					mu.Lock()
					serverIP[job.n.Name] = ip
					mu.Unlock()
				}
			}(job)
		}
		wg.Wait()
	}
	exitOverride := false
	if g, ok := a.groupByIDLocked(exit.GroupID); ok {
		exitOverride = g.DNSOverrideEnabled()
	}
	// WS field presence only (path length, never the path itself):
	// a 404 upgrade with ws_path_len=0/ws_host=false points at
	// lost subscription fields, with both present at the vhost.
	wsDiag := ""
	if exit.Transport == "ws" {
		wsDiag = fmt.Sprintf(" ws_path_len=%d ws_host=%v ws_max_early_data=%d", len(exit.Path), exit.Host != "", exit.MaxEarlyData)
	}
	// Front field presence (flow/enc/fp/alpn/sni, never values
	// beyond the flow/fp spellings): the exit line alone could
	// not show whether a 良心云 front lost its encryption or
	// flow, which is exactly what a garbage SOCKS version byte
	// through the chain points at.
	nodeDiag := func(n *node.Node) string {
		return fmt.Sprintf("%s/%s/flow=%s/enc=%v/fp=%s/alpn=%v/sni=%v",
			n.Transport, n.Security, n.Flow, n.HasVLESSEncryption(),
			n.FP, n.ALPN, n.SNI != "")
	}
	frontDiag := make([]string, 0, len(fronts))
	for _, f := range fronts {
		frontDiag = append(frontDiag, nodeDiag(f))
	}
	a.logLocked(fmt.Sprintf("chain connect exit=%s fronts=%v transport=%s security=%s enc=%v exit_fields=%s front_fields=%v dns_preresolve cache_hit=%v dns_override=%v pinned_server_ip=%d/%d%s", exit.Name, a.activeChainLabels, exit.Transport, exit.Security, exit.HasVLESSEncryption(), nodeDiag(exit), frontDiag, hitExit, exitOverride, len(serverIP), len(jobs), wsDiag))
	// Kernel log always lands in core.log: info level when the
	// running-log switch is on, warn level (errors only) when it
	// is off. Gating the file on the switch meant a core that
	// refused to start left no log to send back at all (Liu
	// 2026-12-23: cannot start, cannot send a log).
	logLevel := "warn"
	logOutputPath := ""
	if a.settings.RunningLog {
		logLevel = "info"
	}
	if p, perr := configFilePath("core.log"); perr == nil {
		logOutputPath = p
		_ = os.MkdirAll(filepath.Dir(p), 0o700)
		// Kernel log is append-only; cap it before the core
		// starts so it cannot grow to hundreds of MB and make
		// the log page unreadable.
		capLogFile(p, 8<<20, 1<<20)
	}
	mixedListen := "127.0.0.1"
	if a.settings.AllowLAN {
		mixedListen = "0.0.0.0"
	}
	// Empty = no kernel update_interval: the app-level
	// scheduler (ruleSetAutoUpdateLoop) owns automatic
	// updates, and with the switch off nothing auto-updates.
	interval := ""
	if a.settings.RuleSetAutoUpdate && a.settings.RuleSetUpdateInterval >= 15 {
		interval = fmt.Sprintf("%dm", a.settings.RuleSetUpdateInterval)
	}
	dnsRes := <-dnsCh
	effectiveRemoteDNS := dnsRes.dns
	if dnsRes.err != nil {
		return nil, nil, nil, dnsRes.err
	}
	var pinnedHosts []string
	pinnedSeen := map[string]bool{}
	for _, job := range jobs {
		if serverIP[job.n.Name] != "" && !pinnedSeen[job.n.Server] {
			pinnedSeen[job.n.Server] = true
			pinnedHosts = append(pinnedHosts, job.n.Server)
		}
	}
	cfg, err := configgen.Generate(exit, configgen.Options{
		MixedPort:       a.settings.ProxyPort,
		MixedListen:     mixedListen,
		DefaultRule:     a.settings.DefaultRule,
		BypassLAN:       &a.settings.BypassLAN,
		LocalDNS:        a.settings.LocalDNS,
		RemoteDNS:       a.settings.RemoteDNS,
		DNSCache:        &a.settings.DNSCache,
		RuleSetInterval: interval,
		TUNEnabled:      a.settings.TakeoverMode == "tun",
		Smart:           smart,
		BlockQUIC:       a.settings.BlockQUIC,
		Fronts:          fronts,
		DirectProcesses: direct,
		ProcessExits:    exits,
		RuleSets:        append(configgen.DefaultRuleSets(a.settings.RuleSets), customRuleSetsForConfig(a.settings.CustomRuleSets)...),
		// Locally downloaded rule sets load from disk; the rest
		// keep their remote definitions.
		RuleSetLocalPaths: a.localRuleSetPathsLocked(),
		ServerIP:          serverIP,
		ClashAPI:          true,
		LogLevel:          logLevel,
		LogOutputPath:     logOutputPath,
		// 接通轮 settings, passed through verbatim (A 路 configgen
		// owns their config semantics).
		ICMPEcho:           a.settings.ICMPEcho,
		GitHubMirror:       a.settings.GitHubMirror,
		BackupDNSEnabled:   a.settings.BackupDNSEnabled,
		BackupDNS:          a.settings.BackupDNS,
		DNSStrategy:        a.settings.EffectiveDNSStrategy(),
		DelayTestURL:       a.settings.DelayTestURL,
		EffectiveRemoteDNS: effectiveRemoteDNS,
		BlockProcesses:     a.settings.BlockProcesses,
		CustomRules:        customRulesForConfig(a.settings.CustomRules),
		DNSTimeoutSec:      a.settings.DNSTimeoutSec,
		TunStack:           a.settings.EffectiveTunStack(),
		TunMTU:             a.settings.EffectiveTunMTU(),
	})
	return cfg, frontNames, pinnedHosts, err
}

// Connect starts the embedded kernel with the current settings. Any
// failure (broken chain front, broken specified exit, no admin rights)
// is reported verbatim and the state stays disconnected.
func (a *App) Connect() Status {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.connectLocked()
}

func (a *App) connectLocked() Status {
	if a.engine.Running() {
		return a.statusLocked("已连接")
	}
	connectStart := time.Now()
	cfg, frontNames, pinnedHosts, err := a.buildConfigLocked()
	a.logLocked(fmt.Sprintf("connect timing config_ms=%d", time.Since(connectStart).Milliseconds()))
	if err != nil {
		tray.SetConnected(false)
		a.logErrorLocked("connect config error: " + err.Error())
		return a.statusLocked(err.Error())
	}
	return a.startLocked(cfg, frontNames, pinnedHosts, false, connectStart)
}

// restartLocked switches the running core to the current selection:
// the new config (incl. DNS pre-resolution) is built BEFORE the old
// core stops, so pre-resolution can still ride the live proxy
// instead of paying the full direct-DoH timeout after TUN teardown
// on every node click (Liu: 节点切换卡顿), and a config error
// leaves the old connection alive instead of disconnect-then-fail.
func (a *App) restartLocked() Status {
	connectStart := time.Now()
	cfg, frontNames, pinnedHosts, err := a.buildConfigLocked()
	a.logLocked(fmt.Sprintf("connect timing config_ms=%d", time.Since(connectStart).Milliseconds()))
	if err != nil {
		a.logErrorLocked("connect config error: " + err.Error())
		return a.statusLocked(err.Error())
	}
	a.sessionClose = "restart"
	_ = a.disconnectLocked()
	return a.startLocked(cfg, frontNames, pinnedHosts, false, connectStart)
}

// startLocked starts the core. pinnedHosts records which server
// domains the running config pinned to a pre-resolved IP;
// pinFallback marks the automatic domain rebuild after a pinned
// probe failure, which must not reset the once-per-connect cap.
func (a *App) startLocked(cfg []byte, frontNames, pinnedHosts []string, pinFallback bool, connectStart time.Time) Status {
	if err := a.engine.Start(cfg); err != nil {
		tray.SetConnected(false)
		a.logErrorLocked("connect error: " + err.Error())
		return a.statusLocked(err.Error())
	}
	if a.settings.TakeoverMode == "system" {
		if err := winreg.SetSystemProxy(a.settings.ProxyPort); err != nil {
			_ = a.engine.Stop()
			tray.SetConnected(false)
			return a.statusLocked("系统代理写入失败: " + err.Error())
		}
	} else {
		// TUN/pure-proxy takeover must not inherit a leftover
		// system proxy from an earlier system-proxy session:
		// disconnect only clears it while the mode is still
		// "system", so switching takeover while connected (or
		// a crash in system mode) left Edge pointing at the
		// mixed inbound and TUN looked broken while system
		// proxy worked. Only our own value is cleared.
		_ = winreg.ClearSystemProxyIfOurs(a.settings.ProxyPort)
	}
	if a.settings.TakeoverMode == "tun" {
		// System DNS now hijacks into the core; drop answers
		// cached from the physical network / earlier failures.
		winreg.FlushDNSCache()
	}
	tray.SetConnected(true)
	a.connectGen++
	gen := a.connectGen
	a.pinnedHosts = pinnedHosts
	if !pinFallback {
		a.pinFallbackUsed = false
	}
	a.frontNameCache, a.frontNameAt = "", time.Time{}
	a.activeMode = a.settings.Mode
	a.activeChain = frontNames
	a.connectedAt = time.Now().Unix()
	a.sessionStartLocked(frontNames)
	a.patrolStartLocked()
	a.exitIP = "" // frontend auto-fetches the new exit IP after connect
	a.startTrafficPollLocked()
	modeName := "全局"
	if a.activeMode == settings.ModeSmart {
		modeName = "智能分流"
	}
	// Throughput A/B档位 in the connect line so Liu's speed-test
	// runs can be matched to the exact stack/MTU档位.
	a.logLocked(fmt.Sprintf("connected mode=%s takeover=%s total_ms=%d tun_stack=%s tun_mtu=%d", a.activeMode, a.settings.TakeoverMode, time.Since(connectStart).Milliseconds(), a.settings.EffectiveTunStack(), a.settings.EffectiveTunMTU()))
	if a.settings.TakeoverMode == "proxy" {
		// Pure proxy only listens on the mixed port: browsers
		// show no traffic in core.log until pointed at it.
		// Liu's 2026-12-23 log looked dead for exactly this.
		a.logLocked(fmt.Sprintf("takeover=proxy 纯代理：仅监听 127.0.0.1:%d，浏览器不会自动走代理（需切 TUN/系统代理或手动指向该端口）", a.settings.ProxyPort))
	}
	// Discriminating chain check in every mode whose final
	// outbound is the proxy (global, and smart with default rule
	// proxy — Liu's smart-mode chain never probed before, so a
	// dead front showed only as DNS exchange timeouts). Probe
	// through the mixed inbound (own-direct rule is tun-in only,
	// so this really traverses front -> exit); multi-front
	// failure switches fronts via the nested selector
	// (app_chain.go). Smart with default direct/reject would not
	// traverse the chain, so it is not probed.
	// Pinned-IP connections always probe (even single-node and
	// smart-default-direct, where the mixed-inbound probe still
	// traverses the node): a blocked/wrong pinned IP must be
	// caught here so it can fall back to domain dialing once.
	// v1.0.4Beta1: single-node connections probe too (same
	// final-is-proxy gate) — otherwise a node whose stored delay
	// is an old positive value but which has since died produced
	// no failure evidence and the advisor stayed silent. One
	// small request per connect; smart-default-direct unpinned
	// still skips (probe would not reflect real traffic).
	if (a.activeMode != settings.ModeSmart || a.settings.DefaultRule == "proxy") ||
		len(pinnedHosts) > 0 || pinFallback {
		port, testURL, exitName := a.settings.ProxyPort, a.settings.DelayTestURL, ""
		if a.selected >= 0 && a.selected < len(a.nodes) {
			exitName = a.nodes[a.selected].Name
		}
		go a.chainProbeAsync(port, testURL, exitName, frontNames, a.activeChainLabels, gen, pinnedHosts, pinFallback)
	}
	takeover := "TUN"
	if a.settings.TakeoverMode == "proxy" {
		takeover = "纯代理"
	} else if a.settings.TakeoverMode == "system" {
		takeover = "系统代理"
	}
	msg := "已连接（" + modeName + " " + takeover + "）"
	if a.dnsNote != "" {
		msg += "；" + a.dnsNote
	}
	return a.statusLocked(msg)
}

// Disconnect stops the kernel and restores system routing.
func (a *App) Disconnect() Status {
	a.mu.Lock()
	st := a.disconnectLocked()
	a.mu.Unlock()
	// Core stopped: its heap (rule sets, connection buffers) is now
	// idle; hand it back instead of holding peak RSS. Not in
	// disconnectLocked, so Reconnect does not pay a GC mid-restart.
	trimMemoryAsync()
	return st
}

func (a *App) disconnectLocked() Status {
	a.patrolStopLocked()
	a.sessionEndLocked()
	a.stopTrafficPoll()
	if a.settings.TakeoverMode == "system" {
		_ = winreg.ClearSystemProxy()
	} else {
		_ = winreg.ClearSystemProxyIfOurs(a.settings.ProxyPort)
	}
	if a.settings.TakeoverMode == "tun" {
		winreg.FlushDNSCache()
	}
	if err := a.engine.Stop(); err != nil {
		tray.SetConnected(a.engine.Running())
		return a.statusLocked("断开时出错: " + err.Error())
	}
	tray.SetConnected(false)
	a.connectGen++ // cancel any pending pin-fallback from the old connection
	a.pinnedHosts = nil
	a.frontNameCache, a.frontNameAt = "", time.Time{}
	a.activeMode = ""
	a.activeChain = nil
	a.lastChainProbeKnown, a.lastChainProbeFail = false, false
	a.lastChainProbeMs, a.lastChainProbeExit = 0, ""
	a.speedUp, a.speedDown, a.lastPoll = 0, 0, time.Time{}
	a.connectedAt = 0
	a.exitIP = ""
	a.saveTrafficLocked()
	a.logLocked("disconnected")
	return a.statusLocked("已断开")
}

// Reconnect restarts the core so pending settings take effect.
func (a *App) Reconnect() Status {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.engine.Running() {
		return a.restartLocked()
	}
	return a.connectLocked()
}

// GetStatus returns the current connection state. Polling it also
// triggers debounced front warmup (wake recovery, no background timer).
func (a *App) GetStatus() Status {
	a.mu.Lock()
	hosts := []string{}
	frontNames := map[string]bool{}
	for _, fronts := range a.settings.ChainFrontsByExit {
		for _, name := range fronts {
			frontNames[name] = true
		}
	}
	for _, name := range a.settings.ChainFronts {
		frontNames[name] = true
	}
	for name := range frontNames {
		if n, err := settings.FindNodeRef(a.nodes, name); err == nil {
			hosts = append(hosts, n.Server)
		}
	}
	if a.selected >= 0 && a.selected < len(a.nodes) {
		hosts = append(hosts, a.nodes[a.selected].Server)
	}
	a.mu.Unlock()
	if len(hosts) > 0 {
		go a.fronts.Warmup(hosts)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.statusLocked("")
}

func (a *App) statusLocked(message string) Status {
	up, down := a.traffic.Today()
	st := Status{
		Connected:     a.engine.Running(),
		KernelBuiltIn: a.engine.BuiltIn(),
		Message:       message,
		Mode:          a.settings.Mode,
		ActiveMode:    a.activeMode,
		TrafficUp:     up,
		TrafficDown:   down,
	}
	st.SpeedUp, st.SpeedDown, st.ExitIP = a.speedUp, a.speedDown, a.exitIP
	st.ConnectedAt = a.connectedAt
	if a.selected >= 0 && a.selected < len(a.nodes) {
		sel := a.nodes[a.selected]
		st.NodeName = sel.Name
		st.SelectedID = sel.ID()
		if g, ok := a.groupByIDLocked(sel.GroupID); ok {
			st.SelectedGroup = g.Name
		} else if sel.Source != "" {
			st.SelectedGroup = sel.Source
		} else {
			st.SelectedGroup = "自建节点"
		}
		st.NodeProtocol = sel.Protocol
		if sel.Flow != "" {
			st.NodeProtocol += " · " + sel.Flow
		}
		st.NodeDelayMs = a.delays[sel.ID()]
	}
	if st.Connected && len(a.activeChain) > 0 {
		cur := a.currentFront()
		st.ChainText = configgen.ChainText(st.NodeName, cur, a.activeChain)
		if cur != "" {
			st.ChainFronts = []string{cur}
		} else {
			st.ChainFronts = append([]string(nil), a.activeChain...)
		}
	}
	return st
}

// currentFront asks clash_api which front the urltest group picked.
// Failure returns "" and the UI shows the front list instead.
func (a *App) currentFront() string {
	// statusLocked runs under a.mu on every 2s poll; two clash_api
	// HTTP calls (800ms timeout each) there stall node clicks
	// waiting for the lock. Cache 3s; connect/disconnect invalidate.
	if time.Since(a.frontNameAt) < 3*time.Second {
		return a.frontNameCache
	}
	defer func() { a.frontNameAt = time.Now() }()
	// Nested selector: a pinned front-* wins; "front" means the
	// urltest group is in charge, so ask it. Single-front chains
	// have neither group and fall through to "".
	now := clashNow("detour-sel")
	if now == "front" || now == "" {
		now = clashNow("front")
	}
	// clash_api reports the outbound tag (front-N); map back to name.
	var idx int
	if _, err := fmt.Sscanf(now, "front-%d", &idx); err == nil &&
		idx >= 0 && idx < len(a.activeChain) {
		a.frontNameCache = a.activeChain[idx]
		return a.frontNameCache
	}
	a.frontNameCache = ""
	return ""
}

// ExitIP queries the public exit IP. When connected it MUST go
// through the mixed inbound: a plain request from MuBox.exe hits
// the own-process direct rule inside TUN and exits locally (or is
// refused outright on Liu's network — api.ipify.org direct was
// actively refused, exit IP stayed blank while the proxy itself
// carried DNS fine, log 2026-12-23 13:44). The own-process rule
// is scoped to tun-in, so mixed-inbound traffic truly traverses
// the selected exit/chain. Disconnected: direct system route.
func (a *App) ExitIP() string {
	a.mu.Lock()
	running := a.engine.Running()
	port := a.settings.ProxyPort
	// Capture which exit this observation belongs to before the
	// fetch: a node switch mid-fetch must not attribute the old
	// exit's IP to the new node (manual switches never report).
	gen := a.connectGen
	exitID, exitName := "", ""
	if running && a.selected >= 0 && a.selected < len(a.nodes) {
		exitID, exitName = a.nodes[a.selected].ID(), a.nodes[a.selected].Name
	}
	a.mu.Unlock()
	client := &http.Client{Timeout: 10 * time.Second}
	if running && port > 0 {
		if proxyURL, perr := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", port)); perr == nil {
			client.Transport = &http.Transport{Proxy: http.ProxyURL(proxyURL)}
		}
	}
	resp, err := client.Get("https://api.ipify.org")
	if err != nil {
		return "查询失败: " + err.Error()
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 128))
	if err != nil {
		return "查询失败: " + err.Error()
	}
	ip := strings.TrimSpace(string(body))
	a.mu.Lock()
	a.exitIP = ip
	// Beta4 exit-IP change reminder: only connected observations
	// count (disconnected = local IP), only for the same exit
	// and connection generation the fetch started under, and
	// only a parseable IP. The IP itself never enters the log.
	changed := false
	if running && exitID != "" && gen == a.connectGen &&
		a.engine.Running() && net.ParseIP(ip) != nil &&
		a.selected >= 0 && a.selected < len(a.nodes) &&
		a.nodes[a.selected].ID() == exitID {
		changed = agent.RecordExitIPObservation(&a.advisorHist, exitID, exitName, ip, time.Now().Unix())
		a.saveAdvisorHistoryLocked()
	}
	a.mu.Unlock()
	if changed {
		a.appendLogLine("exit ip changed exit=" + exitName + " (advisor card, hourly cap)")
		if a.ctx != nil {
			runtime.EventsEmit(a.ctx, "advisor-refresh", true)
		}
	}
	return ip
}

// ---------- backup (nodes/subscriptions only) ----------

// ExportBackup returns the nodes-only backup JSON (v2, grouping
// preserved) for download: subscription groups, custom manual
// groups (e.g. a hand-made 「英国」 exit group) and the built-in
// manual nodes. Settings/rules/theme and chain-front selections
// are never included.
func (a *App) ExportBackup() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	var manual []string
	var groups, manualGroups []backup.GroupBackup
	for _, g := range a.groups {
		gb := backup.GroupBackup{Name: g.Name, URL: g.URL}
		for _, n := range a.nodes {
			if n.GroupID == g.ID {
				gb.Nodes = append(gb.Nodes, n.Raw)
			}
		}
		switch {
		case g.Kind == group.KindSubscription:
			groups = append(groups, gb)
		case g.Kind == group.KindManual && g.ID != group.ManualGroupID:
			gb.URL = ""
			manualGroups = append(manualGroups, gb)
		}
	}
	for _, n := range a.nodes {
		if n.GroupID == group.ManualGroupID || n.GroupID == "" {
			manual = append(manual, n.Raw)
		}
	}
	data, err := backup.ExportAll(manual, manualGroups, groups)
	if err != nil {
		return ""
	}
	return string(data)
}

// ImportBackup replaces nodes/subscriptions/groups from a backup
// file. Settings, rules and theme are untouched.
func (a *App) ImportBackup(text string) ImportSummary {
	res, err := backup.Import([]byte(text))
	if err != nil {
		return ImportSummary{Errors: []string{err.Error()}}
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.engine.Running() {
		return ImportSummary{Errors: []string{"已连接时不能恢复备份，请先断开"}}
	}
	a.groups = []group.Group{group.ManualGroup()}
	a.nodes = nil
	for _, n := range res.Nodes {
		n.GroupID = group.ManualGroupID
		a.nodes = append(a.nodes, n)
	}
	// Custom manual groups restore as manual groups with their
	// nodes; a group named like the built-in merges into it.
	manualName := group.ManualGroup().Name
	for _, gr := range res.ManualGroups {
		gid := group.ManualGroupID
		if gr.Name != "" && gr.Name != manualName {
			g := group.Group{ID: group.NewID(), Name: gr.Name, Kind: group.KindManual, Enabled: true}
			a.groups = append(a.groups, g)
			gid = g.ID
		}
		for _, n := range gr.Nodes {
			n.GroupID = gid
			if gid != group.ManualGroupID {
				n.Source = gr.Name
			}
			a.nodes = append(a.nodes, n)
		}
	}
	seenURL := map[string]bool{}
	for _, gr := range res.Groups {
		g := group.Group{
			ID: group.NewID(), Name: gr.Name, Kind: group.KindSubscription,
			URL: gr.URL, Enabled: true,
		}
		if g.Name == "" {
			g.Name = gr.URL
		}
		a.groups = append(a.groups, g)
		seenURL[gr.URL] = true
		for _, n := range gr.Nodes {
			n.GroupID = g.ID
			n.Source = g.Name
			a.nodes = append(a.nodes, n)
		}
	}
	for _, u := range res.Subscriptions {
		if seenURL[u] {
			continue
		}
		name := u
		if parsed, perr := url.Parse(u); perr == nil && parsed.Host != "" {
			name = parsed.Host
		}
		a.groups = append(a.groups, group.Group{
			ID: group.NewID(), Name: name, Kind: group.KindSubscription,
			URL: u, Enabled: true,
		})
	}
	a.selected = -1
	if len(a.nodes) > 0 {
		a.selected = 0
	}
	a.saveNodesLocked()
	return ImportSummary{
		Added: len(a.nodes), Skipped: res.Skipped,
		Errors: res.Errors, Total: len(a.nodes),
		Message: "备份已恢复（节点与全部分组；设置与链式勾选不在备份内）",
	}
}

// GetRunningLog returns the tail of the running log plus the
// kernel log. Reading is never gated on the RunningLog switch:
// the switch controls recording, and gating the read made an
// existing log unreadable the moment the switch was off (Liu:
// 日志读取不了). Files are tail-read by seek, never loaded whole:
// core.log at info level grows unbounded between clears, and
// reading it entire before truncating to 96 KB hung the log page
// exactly when the log was needed most.
func (a *App) GetRunningLog() string {
	a.mu.Lock()
	enabled := a.settings.RunningLog
	a.mu.Unlock()
	var b strings.Builder
	hasContent := false
	if !enabled {
		b.WriteString("（运行日志记录未开启，以下为此前已记录的内容；开启开关后重新连接会继续记录）\n")
	}
	if path, err := configFilePath("running.log"); err == nil {
		if tail := readLogTail(path, 64<<10); tail != "" {
			hasContent = true
			b.WriteString(tail)
		}
	}
	// Kernel logs (core.log) carry the actual dial/handshake
	// errors; without them a dead chain showed only "connected"
	// in the app log.
	if corePath, cerr := configFilePath("core.log"); cerr == nil {
		if tail := readLogTail(corePath, 64<<10); tail != "" {
			hasContent = true
			b.WriteString("\n--- 内核日志 core.log ---\n")
			b.WriteString(tail)
		}
	}
	if crashPath, cerr := configFilePath("crash.log"); cerr == nil {
		if tail := readLogTail(crashPath, 32<<10); tail != "" {
			hasContent = true
			b.WriteString("\n--- 启动崩溃 crash.log ---\n")
			b.WriteString(tail)
		}
	}
	if !hasContent {
		return b.String() + "暂无日志（开启运行日志开关后重新连接，再点查看）"
	}
	return b.String()
}

// readLogTail returns at most maxBytes from the end of path,
// dropping a partial first line. Missing/unreadable file = "".
func readLogTail(path string, maxBytes int64) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || info.Size() == 0 {
		return ""
	}
	start := info.Size() - maxBytes
	if start < 0 {
		start = 0
	}
	if _, err := f.Seek(start, io.SeekStart); err != nil {
		return ""
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes))
	if err != nil {
		return ""
	}
	if start > 0 {
		if i := strings.IndexByte(string(data), '\n'); i >= 0 {
			data = data[i+1:]
		}
	}
	return string(data)
}

// capLogFile keeps a log file from growing without bound: over
// maxBytes it is rewritten to its last keepBytes. Best-effort.
func capLogFile(path string, maxBytes, keepBytes int64) {
	info, err := os.Stat(path)
	if err != nil || info.Size() <= maxBytes {
		return
	}
	tail := readLogTail(path, keepBytes)
	_ = os.WriteFile(path, []byte(tail), 0o600)
}

// logErrorLocked records a failure line even when the running-log
// switch is off: the switch controls routine recording, but a
// connect that cannot start must always leave evidence in
// running.log for the log page / export.
func (a *App) logErrorLocked(line string) {
	a.writeLogLocked(line)
}

func (a *App) logLocked(line string) {
	if !a.settings.RunningLog {
		return
	}
	a.writeLogLocked(line)
}

// appendLogLine writes one running.log line without needing a.mu,
// for exit/startup proof lines that must land even while another
// goroutine holds mu (connect, node switch) or the log switch is
// off.
func (a *App) appendLogLine(line string) {
	a.writeLogLocked(line)
}

func (a *App) writeLogLocked(line string) {
	a.logMu.Lock()
	defer a.logMu.Unlock()
	path, err := configFilePath("running.log")
	if err != nil {
		return
	}
	_ = os.MkdirAll(filepath.Dir(path), 0o700)
	capLogFile(path, 2<<20, 512<<10)
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	_, _ = fmt.Fprintf(f, "%s %s\n", time.Now().Format("2006-01-02 15:04:05"), line)
}

// midnightTrafficLoop proactively zeroes today's traffic at local
// midnight (Liu: 今日流量凌晨归零), even while disconnected or
// hidden to tray where no status poll / traffic observation would
// trigger the lazy rollover. The reset is persisted and logged so
// the morning log proves it fired; after system sleep the timer
// fires late on wake and the date compare still clears. The
// visible UI picks the zero up on its next 1s status poll (or
// immediately on tray show).
func (a *App) midnightTrafficLoop() {
	for {
		timer := time.NewTimer(time.Until(traffic.NextMidnight(time.Now())) + time.Second)
		<-timer.C
		a.mu.Lock()
		up, down := a.traffic.Today() // rollover clears the old day
		a.saveTrafficLocked()
		a.logLocked(fmt.Sprintf("traffic midnight reset day=%s up=%d down=%d",
			time.Now().Format("2006-01-02"), up, down))
		a.mu.Unlock()
	}
}

// ---------- traffic poll (clash_api counters) ----------

// trafficPollInterval：连接时 1 秒采集一次 clash_api 累计计数，
// 实时速度与前端 1 秒刷新/曲线采样对齐真实显示（刘 2026-12-27）。
// 轮询只在连接后启动、断开即停（disconnectLocked），断开不空转。
const trafficPollInterval = time.Second

func (a *App) startTrafficPollLocked() {
	a.stopTrafficPoll()
	stop := make(chan struct{})
	a.stopPoll = stop
	go func() {
		ticker := time.NewTicker(trafficPollInterval)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				return
			case <-ticker.C:
				a.pollTrafficOnce()
			}
		}
	}()
}

func (a *App) stopTrafficPoll() {
	if a.stopPoll != nil {
		close(a.stopPoll)
		a.stopPoll = nil
	}
}

func (a *App) pollTrafficOnce() {
	client := &http.Client{Timeout: 2 * time.Second}
	resp, err := client.Get("http://127.0.0.1:9090/connections")
	if err != nil {
		return
	}
	defer resp.Body.Close()
	var body struct {
		UploadTotal   int64                `json:"uploadTotal"`
		DownloadTotal int64                `json:"downloadTotal"`
		Connections   []traffic.Connection `json:"connections"`
	}
	if json.NewDecoder(resp.Body).Decode(&body) != nil {
		return
	}
	upTotal, downTotal := body.UploadTotal, body.DownloadTotal
	a.mu.Lock()
	now := time.Now()
	if !a.lastPoll.IsZero() && upTotal >= a.lastUp && downTotal >= a.lastDown {
		secs := now.Sub(a.lastPoll).Seconds()
		if secs > 0 {
			a.speedUp = int64(float64(upTotal-a.lastUp) / secs)
			a.speedDown = int64(float64(downTotal-a.lastDown) / secs)
		}
	}
	a.lastUp, a.lastDown, a.lastPoll = upTotal, downTotal, now
	a.traffic.Observe(upTotal, downTotal)
	a.traffic.ObserveConnections(body.Connections)
	// 采集 1 秒但落盘节流到 5 秒，避免 traffic.json 每秒写盘；
	// 断开时 disconnectLocked 另有最终落盘，不丢尾数。
	saveDue := now.Sub(a.lastSave) >= 5*time.Second
	if saveDue {
		a.lastSave = now
	}
	a.mu.Unlock()
	if saveDue {
		a.saveTraffic()
	}
}

// ---------- tray ----------

const (
	trayShow       = 1001
	trayConnect    = 1002
	trayDisconnect = 1003
	trayModeGlobal = 1004
	trayModeSmart  = 1005
	trayQuit       = 1006
	trayNodeBase   = 2000
	trayReset      = 1007
)

func (a *App) runTray() {
	_ = tray.Run(tray.Callbacks{
		Menu: func() []tray.MenuItem {
			a.mu.Lock()
			defer a.mu.Unlock()
			nodeItems := make([]tray.MenuItem, 0, len(a.nodes))
			for i, n := range a.nodes {
				nodeItems = append(nodeItems, tray.MenuItem{
					ID: trayNodeBase + i, Label: n.Name, Checked: i == a.selected,
				})
			}
			if len(nodeItems) == 0 {
				nodeItems = append(nodeItems, tray.MenuItem{ID: 0, Label: "（无节点）"})
			}
			connectLabel := "连接"
			if a.engine.Running() {
				connectLabel = "已连接：" + a.statusLocked("").NodeName
			}
			return []tray.MenuItem{
				{ID: trayShow, Label: "显示 MuBox"},
				{ID: trayConnect, Label: connectLabel},
				{ID: trayDisconnect, Label: "断开"},
				{ID: trayReset, Label: "重置连接"},
				{Label: "-"},
				{ID: 0, Label: "模式", Sub: []tray.MenuItem{
					{ID: trayModeGlobal, Label: "全局代理", Checked: a.settings.Mode == settings.ModeGlobal},
					{ID: trayModeSmart, Label: "智能分流", Checked: a.settings.Mode == settings.ModeSmart},
				}},
				{ID: 0, Label: "出口节点", Sub: nodeItems},
				{Label: "-"},
				{ID: trayQuit, Label: "退出"},
			}
		},
		OnSelect: func(id int) {
			switch {
			case id == trayShow:
				a.showWindow()
			case id == trayConnect:
				a.Connect()
			case id == trayDisconnect:
				a.Disconnect()
			case id == trayReset:
				a.Reconnect()
			case id == trayModeGlobal || id == trayModeSmart:
				a.mu.Lock()
				if id == trayModeGlobal {
					a.settings.Mode = settings.ModeGlobal
				} else {
					a.settings.Mode = settings.ModeSmart
				}
				a.saveSettingsLocked()
				running := a.engine.Running()
				a.mu.Unlock()
				if running {
					a.Reconnect() // mode switch restarts the core
				}
			case id >= trayNodeBase:
				a.mu.Lock()
				idx := id - trayNodeBase
				if idx >= 0 && idx < len(a.nodes) {
					a.selected = idx
				}
				running := a.engine.Running()
				a.mu.Unlock()
				if running {
					a.Reconnect() // tray node switch truly changes exit
				}
			case id == trayQuit:
				a.requestQuit()
			}
		},
		OnDoubleClick: func() {
			a.showWindow()
		},
		OnBalloonClick: func() {
			// Patrol balloon click: show window + open advisor page.
			a.showWindow()
			if a.ctx != nil {
				runtime.EventsEmit(a.ctx, "open-advisor", true)
			}
		},
	})
}

// ---------- persistence ----------

func configFilePath(name string) (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "MuBox", name), nil
}

type storedNode struct {
	Raw     string `json:"raw"`
	Source  string `json:"source"`
	GroupID string `json:"groupId"`
}

type storedState struct {
	Nodes        []storedNode  `json:"nodes"`
	Subs         []string      `json:"subs"` // legacy, derived from groups
	Groups       []group.Group `json:"groups"`
	SelectedName string        `json:"selectedName"`
	// SelectedID is the fingerprint of the selected node;
	// rename-proof restore, name kept as legacy fallback.
	SelectedID string `json:"selectedId"`
}

func writeFile600(path string, data []byte) {
	_ = os.MkdirAll(filepath.Dir(path), 0o700)
	_ = os.WriteFile(path, data, 0o600)
}

func (a *App) saveNodesLocked() {
	path, err := configFilePath("nodes.json")
	if err != nil {
		return
	}
	a.ensureManualLocked()
	a.syncSubsLocked()
	st := storedState{Subs: a.subs, Groups: a.groups}
	if a.selected >= 0 && a.selected < len(a.nodes) {
		st.SelectedName = a.nodes[a.selected].Name
		st.SelectedID = a.nodes[a.selected].ID()
	}
	for _, n := range a.nodes {
		st.Nodes = append(st.Nodes, storedNode{
			Raw: n.Raw, Source: n.Source, GroupID: n.GroupID,
		})
	}
	if data, err := json.Marshal(st); err == nil {
		// Write off the lock: every node click persists selection,
		// and a synchronous file write under a.mu stalls the switch.
		// Generation ordering keeps a slow older write from
		// reverting a newer selection.
		a.saveGen++
		gen := a.saveGen
		go func() {
			a.saveMu.Lock()
			defer a.saveMu.Unlock()
			if gen < a.saveWritten {
				return
			}
			a.saveWritten = gen
			writeFile600(path, data)
		}()
	}
}

func (a *App) saveSettingsLocked() {
	path, err := configFilePath("settings.json")
	if err != nil {
		return
	}
	if data, err := json.Marshal(a.settings); err == nil {
		writeFile600(path, data)
	}
}

func (a *App) saveTraffic() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.saveTrafficLocked()
}

func (a *App) saveTrafficLocked() {
	path, err := configFilePath("traffic.json")
	if err != nil {
		return
	}
	if data, err := a.traffic.Marshal(); err == nil {
		writeFile600(path, data)
	}
}

func (a *App) loadState() {
	a.groups = []group.Group{group.ManualGroup()}
	selectedName := ""
	selectedID := ""
	if path, err := configFilePath("nodes.json"); err == nil {
		if data, err := os.ReadFile(path); err == nil {
			var st storedState
			if json.Unmarshal(data, &st) == nil && st.Nodes != nil {
				selectedName = st.SelectedName
				selectedID = st.SelectedID
				if len(st.Groups) > 0 {
					a.groups = st.Groups
				} else {
					// Pre-group format: rebuild subscription groups
					// from saved URLs, matched to nodes by source host.
					for _, subURL := range st.Subs {
						name := subURL
						if u, uerr := url.Parse(subURL); uerr == nil && u.Host != "" {
							name = u.Host
						}
						a.groups = append(a.groups, group.Group{
							ID: group.NewID(), Name: name,
							Kind: group.KindSubscription, URL: subURL,
							Enabled: true,
						})
					}
				}
				a.ensureManualLocked()
				bySource := map[string]string{}
				for _, g := range a.groups {
					if g.Kind == group.KindSubscription {
						bySource[g.Name] = g.ID
						if u, uerr := url.Parse(g.URL); uerr == nil {
							bySource[u.Host] = g.ID
						}
					}
				}
				for _, sn := range st.Nodes {
					if n, perr := node.ParseLink(sn.Raw); perr == nil && !node.IsInfoNode(n) {
						n.Source = sn.Source
						n.GroupID = sn.GroupID
						if n.GroupID == "" {
							if gid, ok := bySource[sn.Source]; ok {
								n.GroupID = gid
							} else {
								n.GroupID = group.ManualGroupID
							}
						}
						a.nodes = append(a.nodes, n)
					}
				}
			} else {
				// Phase-1 format: plain []string of links.
				var raws []string
				if json.Unmarshal(data, &raws) == nil {
					for _, raw := range raws {
						if n, perr := node.ParseLink(raw); perr == nil && !node.IsInfoNode(n) {
							n.GroupID = group.ManualGroupID
							a.nodes = append(a.nodes, n)
						}
					}
				}
			}
		}
	}
	a.syncSubsLocked()
	a.selected = -1
	if selectedID != "" {
		if idx := a.indexByIDLocked(selectedID); idx >= 0 {
			a.selected = idx
		}
	}
	if a.selected < 0 {
		for i, n := range a.nodes {
			if n.Name == selectedName && selectedName != "" {
				a.selected = i
				break
			}
		}
	}
	if a.selected < 0 && len(a.nodes) > 0 {
		a.selected = 0
	}
	if path, err := configFilePath("settings.json"); err == nil {
		if data, err := os.ReadFile(path); err == nil {
			var s settings.Settings
			if json.Unmarshal(data, &s) == nil {
				// Fill defaults for keys older files do not have
				// (booleans would otherwise read as false).
				var raw map[string]json.RawMessage
				_ = json.Unmarshal(data, &raw)
				d := settings.Default()
				if _, ok := raw["followSystem"]; !ok {
					s.FollowSystem = d.FollowSystem
				}
				if _, ok := raw["closeToTray"]; !ok {
					s.CloseToTray = d.CloseToTray
				}
				if _, ok := raw["bypassLan"]; !ok {
					s.BypassLAN = d.BypassLAN
				}
				if _, ok := raw["dnsCache"]; !ok {
					s.DNSCache = d.DNSCache
				}
				if _, ok := raw["ruleSetAutoUpdate"]; !ok {
					s.RuleSetAutoUpdate = d.RuleSetAutoUpdate
				}
				if _, ok := raw["autoCheckUpdate"]; !ok {
					s.AutoCheckUpdate = d.AutoCheckUpdate
				}
				if _, ok := raw["backupDnsEnabled"]; !ok {
					s.BackupDNSEnabled = true
				}
				s.Normalize()
				a.settings = s
			}
		}
	}
	if path, err := configFilePath("traffic.json"); err == nil {
		if data, err := os.ReadFile(path); err == nil {
			_ = a.traffic.Unmarshal(data)
		}
	}
	a.loadDelays()
	a.loadAdvisorHistory()
	a.migrateIdentityLocked()
}

// migrateIdentityLocked upgrades pre-1.0.2 references in place:
// chain-front checks stored as names/legacy IDs become new
// fingerprint IDs, and delay records keyed by legacy ID move to
// the new ID. Unresolvable entries are kept (explicit error at
// connect, never silent drop). Runs once at startup; idempotent.
func (a *App) migrateIdentityLocked() {
	if rewritten, _, _ := a.settings.MigrateChainFrontRefs(a.nodes); rewritten > 0 {
		a.saveSettingsLocked()
	}
	changed := false
	for _, n := range a.nodes {
		if ms, ok := a.delays[n.LegacyID()]; ok {
			if _, has := a.delays[n.ID()]; !has {
				a.delays[n.ID()] = ms
				if a.advisorHist.DelayAt == nil {
					a.advisorHist.DelayAt = map[string]int64{}
				}
				if a.advisorHist.DelayErrKind == nil {
					a.advisorHist.DelayErrKind = map[string]string{}
				}
				if at, hasAt := a.advisorHist.DelayAt[n.LegacyID()]; hasAt {
					a.advisorHist.DelayAt[n.ID()] = at
				}
				if kind, hasKind := a.advisorHist.DelayErrKind[n.LegacyID()]; hasKind {
					a.advisorHist.DelayErrKind[n.ID()] = kind
				}
			}
			delete(a.delays, n.LegacyID())
			delete(a.advisorHist.DelayAt, n.LegacyID())
			delete(a.advisorHist.DelayErrKind, n.LegacyID())
			changed = true
		}
	}
	if changed {
		a.saveDelaysLocked()
		a.saveAdvisorHistoryLocked()
	}
}

// ---------- window size/position persistence ----------

type windowState struct {
	Width  int `json:"width"`
	Height int `json:"height"`
	X      int `json:"x"`
	Y      int `json:"y"`
}

// SaveWindowState records only the window position for the next launch.
// The window size is fixed at 800x600 (Liu); any size the
// frontend reports is ignored so an old window.json cannot resize it.
func (a *App) SaveWindowState(width, height, x, y int) {
	width, height = 800, 600
	path, err := configFilePath("window.json")
	if err != nil {
		return
	}
	if data, err := json.Marshal(windowState{width, height, x, y}); err == nil {
		writeFile600(path, data)
	}
}

func (a *App) restoreWindowState(ctx context.Context) {
	path, err := configFilePath("window.json")
	if err != nil {
		return
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return
	}
	var ws windowState
	if json.Unmarshal(data, &ws) != nil {
		return
	}
	// Fixed size: force 800x600 regardless of any size saved by
	// older builds; only the position is restored.
	runtime.WindowSetSize(ctx, 800, 600)
	if ws.X != 0 || ws.Y != 0 {
		runtime.WindowSetPosition(ctx, ws.X, ws.Y)
	}
}
