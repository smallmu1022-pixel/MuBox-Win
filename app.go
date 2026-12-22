package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"mubox-win/internal/configgen"
	"mubox-win/internal/core"
	"mubox-win/internal/node"
)

// Status is the connection state shown in the UI. It never claims a
// connection the kernel did not confirm.
type Status struct {
	Connected     bool   `json:"connected"`
	NodeName      string `json:"nodeName"`
	KernelBuiltIn bool   `json:"kernelBuiltIn"`
	Message       string `json:"message"`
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
	ctx      context.Context
	mu       sync.Mutex
	nodes    []*node.Node
	selected int
	engine   core.Engine
}

func NewApp() *App {
	return &App{selected: -1, engine: core.New()}
}

func (a *App) startup(ctx context.Context) {
	a.ctx = ctx
	a.loadNodes()
}

func (a *App) shutdown(ctx context.Context) {
	_ = a.engine.Stop()
}

// ImportText parses pasted share links or a base64 subscription body.
func (a *App) ImportText(text string) ImportSummary {
	res := node.ParseImport(text)
	a.mu.Lock()
	defer a.mu.Unlock()
	a.nodes = append(a.nodes, res.Nodes...)
	if a.selected < 0 && len(a.nodes) > 0 {
		a.selected = 0
	}
	a.saveNodesLocked()
	return ImportSummary{
		Added: len(res.Nodes), Skipped: res.Skipped,
		Errors: res.Errors, Total: len(a.nodes),
	}
}

// FetchSubscription downloads a subscription URL and imports its nodes.
func (a *App) FetchSubscription(url string) ImportSummary {
	url = strings.TrimSpace(url)
	if !strings.HasPrefix(url, "http://") && !strings.HasPrefix(url, "https://") {
		return ImportSummary{Errors: []string{"订阅地址必须以 http:// 或 https:// 开头"}}
	}
	client := &http.Client{Timeout: 20 * time.Second}
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return ImportSummary{Errors: []string{err.Error()}}
	}
	req.Header.Set("User-Agent", "MuBox-Win/0.1")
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
	return a.ImportText(string(body))
}

// ListNodes returns credential-free node summaries.
func (a *App) ListNodes() []node.Summary {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := make([]node.Summary, 0, len(a.nodes))
	for _, n := range a.nodes {
		out = append(out, n.Summary())
	}
	return out
}

// SelectNode marks the node used by the next Connect.
func (a *App) SelectNode(index int) Status {
	a.mu.Lock()
	defer a.mu.Unlock()
	if index >= 0 && index < len(a.nodes) {
		a.selected = index
	}
	return a.statusLocked("")
}

// Connect generates the global-TUN config for the selected node and
// starts the embedded kernel. Any failure is reported verbatim and the
// state stays disconnected — never a silent direct fallback.
func (a *App) Connect() Status {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.engine.Running() {
		return a.statusLocked("已连接")
	}
	if a.selected < 0 || a.selected >= len(a.nodes) {
		return a.statusLocked("请先导入并选择节点")
	}
	cfg, err := configgen.Generate(a.nodes[a.selected], configgen.Options{TUNEnabled: true})
	if err != nil {
		return a.statusLocked("配置生成失败: " + err.Error())
	}
	if err := a.engine.Start(cfg); err != nil {
		return a.statusLocked(err.Error())
	}
	return a.statusLocked("已连接（全局 TUN）")
}

// Disconnect stops the kernel and restores system routing.
func (a *App) Disconnect() Status {
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := a.engine.Stop(); err != nil {
		return a.statusLocked("断开时出错: " + err.Error())
	}
	return a.statusLocked("已断开")
}

// GetStatus returns the current connection state.
func (a *App) GetStatus() Status {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.statusLocked("")
}

func (a *App) statusLocked(message string) Status {
	st := Status{
		Connected:     a.engine.Running(),
		KernelBuiltIn: a.engine.BuiltIn(),
		Message:       message,
	}
	if a.selected >= 0 && a.selected < len(a.nodes) {
		st.NodeName = a.nodes[a.selected].Name
	}
	return st
}

// ExitIP queries the public exit IP through the current system route.
// Connected via TUN it must show the node IP; disconnected it shows the
// local IP. That difference is the discriminating global-mode test.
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

// TCPLatency measures a plain TCP connect to the node server. It proves
// reachability only, not that the proxy handshake works.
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

// Persistence: node links (with credentials) stay on this machine only,
// in the per-user config directory with owner-only permissions.

func nodesFilePath() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "MuBox", "nodes.json"), nil
}

func (a *App) saveNodesLocked() {
	path, err := nodesFilePath()
	if err != nil {
		return
	}
	raws := make([]string, 0, len(a.nodes))
	for _, n := range a.nodes {
		raws = append(raws, n.Raw)
	}
	data, err := json.Marshal(raws)
	if err != nil {
		return
	}
	_ = os.MkdirAll(filepath.Dir(path), 0o700)
	_ = os.WriteFile(path, data, 0o600)
}

func (a *App) loadNodes() {
	path, err := nodesFilePath()
	if err != nil {
		return
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return
	}
	var raws []string
	if json.Unmarshal(data, &raws) != nil {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, raw := range raws {
		if n, perr := node.ParseLink(raw); perr == nil && !node.IsInfoNode(n) {
			a.nodes = append(a.nodes, n)
		}
	}
	if len(a.nodes) > 0 {
		a.selected = 0
	}
}
