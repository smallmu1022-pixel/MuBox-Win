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
	"strings"
	"sync"
	"time"

	"github.com/wailsapp/wails/v2/pkg/runtime"

	"mubox-win/internal/backup"
	"mubox-win/internal/configgen"
	"mubox-win/internal/core"
	"mubox-win/internal/frontcache"
	"mubox-win/internal/node"
	"mubox-win/internal/processlist"
	"mubox-win/internal/settings"
	"mubox-win/internal/traffic"
	"mubox-win/internal/tray"
)

// Status is the connection state shown in the UI. It never claims a
// connection the kernel did not confirm.
type Status struct {
	Connected     bool   `json:"connected"`
	NodeName      string `json:"nodeName"`
	KernelBuiltIn bool   `json:"kernelBuiltIn"`
	Message       string `json:"message"`
	Mode          string `json:"mode"`       // configured mode
	ActiveMode    string `json:"activeMode"` // mode the running core uses
	ChainText     string `json:"chainText"`  // "" when not chaining
	TrafficUp     int64  `json:"trafficUp"`
	TrafficDown   int64  `json:"trafficDown"`
}

// ImportSummary reports an import outcome without echoing credentials.
type ImportSummary struct {
	Added   int      `json:"added"`
	Skipped int      `json:"skipped"`
	Errors  []string `json:"errors"`
	Total   int      `json:"total"`
}

// App holds application state and exposes methods to the frontend.
type App struct {
	ctx         context.Context
	mu          sync.Mutex
	nodes       []*node.Node
	subs        []string
	selected    int
	engine      core.Engine
	settings    settings.Settings
	activeMode  string
	activeChain []string
	traffic     *traffic.Tracker
	fronts      *frontcache.Cache
	stopPoll    chan struct{}
}

func NewApp() *App {
	return &App{
		selected: -1, engine: core.New(),
		settings: settings.Default(), traffic: traffic.New(),
		fronts: frontcache.New(),
	}
}

func (a *App) startup(ctx context.Context) {
	a.ctx = ctx
	a.loadState()
	go a.runTray()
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
	res := node.ParseImport(text)
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, n := range res.Nodes {
		n.Source = source
		a.nodes = append(a.nodes, n)
	}
	if a.selected < 0 && len(a.nodes) > 0 {
		a.selected = 0
	}
	a.saveNodesLocked()
	return ImportSummary{
		Added: len(res.Nodes), Skipped: res.Skipped,
		Errors: res.Errors, Total: len(a.nodes),
	}
}

// FetchSubscription downloads a subscription URL and imports its nodes,
// remembering the URL for backup (nodes/subscriptions only).
func (a *App) FetchSubscription(rawURL string) ImportSummary {
	rawURL = strings.TrimSpace(rawURL)
	u, err := url.Parse(rawURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return ImportSummary{Errors: []string{"订阅地址必须以 http:// 或 https:// 开头"}}
	}
	client := &http.Client{Timeout: 20 * time.Second}
	req, err := http.NewRequest(http.MethodGet, rawURL, nil)
	if err != nil {
		return ImportSummary{Errors: []string{err.Error()}}
	}
	req.Header.Set("User-Agent", "MuBox-Win/0.2")
	resp, err := client.Do(req)
	if err != nil {
		return ImportSummary{Errors: []string{"订阅下载失败: " + err.Error()}}
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return ImportSummary{Errors: []string{fmt.Sprintf("订阅下载失败: HTTP %d", resp.StatusCode)}}
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return ImportSummary{Errors: []string{"订阅读取失败: " + err.Error()}}
	}
	sum := a.importText(string(body), u.Host)
	a.mu.Lock()
	found := false
	for _, s := range a.subs {
		if s == rawURL {
			found = true
		}
	}
	if !found {
		a.subs = append(a.subs, rawURL)
	}
	a.saveNodesLocked()
	a.mu.Unlock()
	return sum
}

// ListNodes returns credential-free node summaries (with source group).
func (a *App) ListNodes() []node.Summary {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := make([]node.Summary, 0, len(a.nodes))
	for _, n := range a.nodes {
		out = append(out, n.Summary())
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
		a.selected = index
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
	a.settings = s
	a.saveSettingsLocked()
	if a.engine.Running() {
		return a.statusLocked("设置已保存，需断开重连后生效（切换全局/智能需重启核心）")
	}
	return a.statusLocked("设置已保存")
}

// ListProcesses returns running process names for the smart-mode picker.
func (a *App) ListProcesses() []string {
	names, err := processlist.List()
	if err != nil {
		return []string{}
	}
	return names
}

// ---------- connect ----------

func (a *App) buildConfigLocked() ([]byte, []string, error) {
	if a.selected < 0 || a.selected >= len(a.nodes) {
		return nil, nil, fmt.Errorf("请先导入并选择节点")
	}
	exit := a.nodes[a.selected]
	fronts, err := a.settings.ResolveFronts(a.nodes, exit)
	if err != nil {
		return nil, nil, err
	}
	smart := a.settings.Mode == settings.ModeSmart
	var direct []string
	var exits []configgen.ProcessExit
	if smart {
		direct = a.settings.DirectProcesses
		resolved, err := a.settings.ResolveProcessExits(a.nodes)
		if err != nil {
			return nil, nil, err
		}
		for _, r := range resolved {
			exits = append(exits, configgen.ProcessExit{Process: r.Process, Node: r.Node})
		}
	}
	// Pre-resolve front/exit domains (race + cache + stale fallback).
	serverIP := map[string]string{}
	var frontNames []string
	for _, f := range fronts {
		frontNames = append(frontNames, f.Name)
		if ip, _, err := a.fronts.Resolve(f.Server); err == nil {
			serverIP[f.Name] = ip
		}
	}
	if ip, _, err := a.fronts.Resolve(exit.Server); err == nil {
		serverIP[exit.Name] = ip
	}
	logLevel := "warn"
	if a.settings.RunningLog {
		logLevel = "info"
	}
	cfg, err := configgen.Generate(exit, configgen.Options{
		TUNEnabled:      true,
		Smart:           smart,
		BlockQUIC:       a.settings.BlockQUIC,
		Fronts:          fronts,
		DirectProcesses: direct,
		ProcessExits:    exits,
		RuleSets:        configgen.DefaultRuleSets(a.settings.RuleSets),
		ServerIP:        serverIP,
		ClashAPI:        true,
		LogLevel:        logLevel,
	})
	return cfg, frontNames, err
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
	cfg, frontNames, err := a.buildConfigLocked()
	if err != nil {
		a.logLocked("connect config error: " + err.Error())
		return a.statusLocked(err.Error())
	}
	if err := a.engine.Start(cfg); err != nil {
		a.logLocked("connect error: " + err.Error())
		return a.statusLocked(err.Error())
	}
	a.activeMode = a.settings.Mode
	a.activeChain = frontNames
	a.startTrafficPollLocked()
	modeName := "全局"
	if a.activeMode == settings.ModeSmart {
		modeName = "智能分流"
	}
	a.logLocked("connected mode=" + a.activeMode)
	return a.statusLocked("已连接（" + modeName + " TUN）")
}

// Disconnect stops the kernel and restores system routing.
func (a *App) Disconnect() Status {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.disconnectLocked()
}

func (a *App) disconnectLocked() Status {
	a.stopTrafficPoll()
	if err := a.engine.Stop(); err != nil {
		return a.statusLocked("断开时出错: " + err.Error())
	}
	a.activeMode = ""
	a.activeChain = nil
	a.saveTrafficLocked()
	a.logLocked("disconnected")
	return a.statusLocked("已断开")
}

// Reconnect restarts the core so pending settings take effect.
func (a *App) Reconnect() Status {
	a.mu.Lock()
	defer a.mu.Unlock()
	_ = a.disconnectLocked()
	return a.connectLocked()
}

// GetStatus returns the current connection state. Polling it also
// triggers debounced front warmup (wake recovery, no background timer).
func (a *App) GetStatus() Status {
	a.mu.Lock()
	hosts := []string{}
	for _, name := range a.settings.ChainFronts {
		if n, err := settings.FindNode(a.nodes, name); err == nil {
			hosts = append(hosts, n.Server)
		}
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
	if a.selected >= 0 && a.selected < len(a.nodes) {
		st.NodeName = a.nodes[a.selected].Name
	}
	if st.Connected && len(a.activeChain) > 0 {
		st.ChainText = configgen.ChainText(st.NodeName, a.currentFront(), a.activeChain)
	}
	return st
}

// currentFront asks clash_api which front the urltest group picked.
// Failure returns "" and the UI shows the front list instead.
func (a *App) currentFront() string {
	client := &http.Client{Timeout: 800 * time.Millisecond}
	resp, err := client.Get("http://127.0.0.1:9090/proxies/front")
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
	// clash_api reports the outbound tag (front-N); map back to name.
	var idx int
	if _, err := fmt.Sscanf(body.Now, "front-%d", &idx); err == nil &&
		idx >= 0 && idx < len(a.activeChain) {
		return a.activeChain[idx]
	}
	return ""
}

// ExitIP queries the public exit IP through the current system route.
func (a *App) ExitIP() string {
	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Get("https://api.ipify.org")
	if err != nil {
		return "查询失败: " + err.Error()
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 128))
	if err != nil {
		return "查询失败: " + err.Error()
	}
	return strings.TrimSpace(string(body))
}

// TCPLatency measures a plain TCP connect to the node server.
func (a *App) TCPLatency(index int) int {
	a.mu.Lock()
	if index < 0 || index >= len(a.nodes) {
		a.mu.Unlock()
		return -1
	}
	target := net.JoinHostPort(a.nodes[index].Server, fmt.Sprint(a.nodes[index].Port))
	a.mu.Unlock()
	start := time.Now()
	conn, err := net.DialTimeout("tcp", target, 5*time.Second)
	if err != nil {
		return -1
	}
	_ = conn.Close()
	return int(time.Since(start).Milliseconds())
}

// ---------- backup (nodes/subscriptions only) ----------

// ExportBackup returns the nodes-only backup JSON for download.
func (a *App) ExportBackup() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	raws := make([]string, 0, len(a.nodes))
	for _, n := range a.nodes {
		raws = append(raws, n.Raw)
	}
	data, err := backup.Export(raws, a.subs)
	if err != nil {
		return ""
	}
	return string(data)
}

// ImportBackup replaces nodes/subscriptions from a backup file.
// Settings, rules and theme are untouched (they are not in the file).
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
	a.nodes = res.Nodes
	a.subs = res.Subscriptions
	a.selected = -1
	if len(a.nodes) > 0 {
		a.selected = 0
	}
	a.saveNodesLocked()
	return ImportSummary{
		Added: len(res.Nodes), Skipped: res.Skipped,
		Errors: res.Errors, Total: len(a.nodes),
	}
}

// GetRunningLog returns the running log when enabled (default off).
func (a *App) GetRunningLog() string {
	a.mu.Lock()
	enabled := a.settings.RunningLog
	a.mu.Unlock()
	if !enabled {
		return "运行日志未开启（设置里开启后，连接/断开/错误会记录到本地）"
	}
	path, err := configFilePath("running.log")
	if err != nil {
		return ""
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return "暂无日志"
	}
	if len(data) > 64<<10 {
		data = data[len(data)-(64<<10):]
	}
	return string(data)
}

func (a *App) logLocked(line string) {
	if !a.settings.RunningLog {
		return
	}
	path, err := configFilePath("running.log")
	if err != nil {
		return
	}
	_ = os.MkdirAll(filepath.Dir(path), 0o700)
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	_, _ = fmt.Fprintf(f, "%s %s\n", time.Now().Format("2006-01-02 15:04:05"), line)
}

// ---------- traffic poll (clash_api counters) ----------

func (a *App) startTrafficPollLocked() {
	a.stopTrafficPoll()
	stop := make(chan struct{})
	a.stopPoll = stop
	go func() {
		ticker := time.NewTicker(5 * time.Second)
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
		UploadTotal   int64 `json:"uploadTotal"`
		DownloadTotal int64 `json:"downloadTotal"`
	}
	if json.NewDecoder(resp.Body).Decode(&body) != nil {
		return
	}
	a.mu.Lock()
	a.traffic.Observe(body.UploadTotal, body.DownloadTotal)
	a.mu.Unlock()
	a.saveTraffic()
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
				if a.ctx != nil {
					runtime.WindowShow(a.ctx)
				}
			case id == trayConnect:
				a.Connect()
			case id == trayDisconnect:
				a.Disconnect()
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
				if a.ctx != nil {
					runtime.Quit(a.ctx)
				}
			}
		},
		OnDoubleClick: func() {
			if a.ctx != nil {
				runtime.WindowShow(a.ctx)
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
	Raw    string `json:"raw"`
	Source string `json:"source"`
}

type storedState struct {
	Nodes []storedNode `json:"nodes"`
	Subs  []string     `json:"subs"`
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
	st := storedState{Subs: a.subs}
	for _, n := range a.nodes {
		st.Nodes = append(st.Nodes, storedNode{Raw: n.Raw, Source: n.Source})
	}
	if data, err := json.Marshal(st); err == nil {
		writeFile600(path, data)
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
	if path, err := configFilePath("nodes.json"); err == nil {
		if data, err := os.ReadFile(path); err == nil {
			var st storedState
			if json.Unmarshal(data, &st) == nil && st.Nodes != nil {
				a.subs = st.Subs
				for _, sn := range st.Nodes {
					if n, perr := node.ParseLink(sn.Raw); perr == nil && !node.IsInfoNode(n) {
						n.Source = sn.Source
						a.nodes = append(a.nodes, n)
					}
				}
			} else {
				// Phase-1 format: plain []string of links.
				var raws []string
				if json.Unmarshal(data, &raws) == nil {
					for _, raw := range raws {
						if n, perr := node.ParseLink(raw); perr == nil && !node.IsInfoNode(n) {
							a.nodes = append(a.nodes, n)
						}
					}
				}
			}
		}
	}
	if len(a.nodes) > 0 {
		a.selected = 0
	}
	if path, err := configFilePath("settings.json"); err == nil {
		if data, err := os.ReadFile(path); err == nil {
			var s settings.Settings
			if json.Unmarshal(data, &s) == nil {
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
}
