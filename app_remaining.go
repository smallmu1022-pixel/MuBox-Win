package main

// Remaining-projects round: 规则集中心+自定义规则集、自定义组合配置、
// 出口自动故障切换/健康监测、流量明细排行、应用内下载安装更新、
// 分组折叠持久化.

import (
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"mubox-win/internal/configgen"
	"mubox-win/internal/ruleset"
	"mubox-win/internal/settings"
)

// ---------- group collapse ----------

func (a *App) SetCollapsedGroups(ids []string) Status {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.settings.CollapsedGroups = append([]string(nil), ids...)
	a.settings.Normalize()
	a.saveSettingsLocked()
	return a.statusLocked("")
}

// ---------- rule-set center / custom rule sets ----------

func customRuleSetTag(name string) string {
	var b strings.Builder
	b.WriteString("custom-")
	for _, r := range strings.ToLower(name) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteRune('-')
		}
	}
	return strings.Trim(b.String(), "-")
}

func customRuleSetsForConfig(in []settings.CustomRuleSet) []configgen.RuleSet {
	var out []configgen.RuleSet
	for _, r := range in {
		if !r.Enabled {
			continue
		}
		format := "binary"
		if strings.HasSuffix(strings.ToLower(strings.Split(r.URL, "?")[0]), ".json") {
			format = "source"
		}
		out = append(out, configgen.RuleSet{
			Key: "custom:" + r.Name, Tag: customRuleSetTag(r.Name),
			URL: r.URL, Action: r.Action, Format: format,
		})
	}
	return out
}

type CustomRuleSetView struct {
	settings.CustomRuleSet
	Tag       string `json:"tag"`
	UpdatedAt int64  `json:"updatedAt"`
}

func (a *App) ListCustomRuleSets() []CustomRuleSetView {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := []CustomRuleSetView{}
	for _, r := range a.settings.CustomRuleSets {
		v := CustomRuleSetView{CustomRuleSet: r, Tag: customRuleSetTag(r.Name)}
		ext := ".srs"
		if strings.HasSuffix(strings.ToLower(strings.Split(r.URL, "?")[0]), ".json") {
			ext = ".json"
		}
		if path, err := configFilePath(filepath.Join("rulesets", v.Tag+ext)); err == nil {
			if info, err := os.Stat(path); err == nil {
				v.UpdatedAt = info.ModTime().Unix()
			}
		}
		out = append(out, v)
	}
	return out
}

func (a *App) SaveCustomRuleSet(name, rawURL, action string, enabled bool) Status {
	a.mu.Lock()
	defer a.mu.Unlock()
	name, rawURL = strings.TrimSpace(name), strings.TrimSpace(rawURL)
	if name == "" {
		return a.statusLocked("规则集名称不能为空")
	}
	if u, err := url.Parse(rawURL); err != nil || u.Host == "" ||
		(u.Scheme != "https" && u.Scheme != "http") {
		return a.statusLocked("规则集地址须为 http(s) 链接（.srs 或 .json）")
	}
	if action != "direct" && action != "reject" {
		action = "proxy"
	}
	found := false
	for i := range a.settings.CustomRuleSets {
		if a.settings.CustomRuleSets[i].Name == name {
			a.settings.CustomRuleSets[i] = settings.CustomRuleSet{Name: name, URL: rawURL, Action: action, Enabled: enabled}
			found = true
		}
	}
	if !found {
		a.settings.CustomRuleSets = append(a.settings.CustomRuleSets,
			settings.CustomRuleSet{Name: name, URL: rawURL, Action: action, Enabled: enabled})
	}
	a.settings.Normalize()
	a.saveSettingsLocked()
	return a.statusLocked("自定义规则集已保存")
}

func (a *App) DeleteCustomRuleSet(name string) Status {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := a.settings.CustomRuleSets[:0]
	for _, r := range a.settings.CustomRuleSets {
		if r.Name != name {
			out = append(out, r)
		}
	}
	a.settings.CustomRuleSets = out
	a.saveSettingsLocked()
	return a.statusLocked("自定义规则集已删除")
}

func (a *App) UpdateCustomRuleSet(name string) Status {
	a.mu.Lock()
	var target *settings.CustomRuleSet
	for i := range a.settings.CustomRuleSets {
		if a.settings.CustomRuleSets[i].Name == name {
			r := a.settings.CustomRuleSets[i]
			target = &r
		}
	}
	mirror := a.settings.GitHubMirror
	proxyPort := a.settings.ProxyPort
	running := a.engine.Running()
	a.mu.Unlock()
	if target == nil {
		a.mu.Lock()
		defer a.mu.Unlock()
		return a.statusLocked("自定义规则集不存在: " + name)
	}
	ext := ".srs"
	if strings.HasSuffix(strings.ToLower(strings.Split(target.URL, "?")[0]), ".json") {
		ext = ".json"
	}
	path, err := configFilePath(filepath.Join("rulesets", customRuleSetTag(name)+ext))
	if err != nil {
		a.mu.Lock()
		defer a.mu.Unlock()
		return a.statusLocked(err.Error())
	}
	ruleSetUpdateMu.Lock()
	route, err := ruleset.DownloadRouted(configgen.MirrorRuleSetURL(target.URL, mirror), path,
		ruleset.Options{Timeout: 30 * time.Second, AllowJSON: ext == ".json"}, running, proxyPort)
	ruleSetUpdateMu.Unlock()
	a.logRuleSetResult(name, route, err)
	a.mu.Lock()
	defer a.mu.Unlock()
	if err != nil {
		return a.statusLocked(a.ruleSetFailMessageLocked(name, err))
	}
	return a.statusLocked("规则集已更新")
}

// ---------- custom combination configs ----------

func (a *App) SaveCombo(name, exitNode string, fronts []string, mode string) Status {
	a.mu.Lock()
	defer a.mu.Unlock()
	name = strings.TrimSpace(name)
	if name == "" || strings.TrimSpace(exitNode) == "" {
		return a.statusLocked("组合名称和出口节点不能为空")
	}
	if _, err := settings.FindNode(a.nodes, exitNode); err != nil {
		return a.statusLocked("组合出口" + err.Error())
	}
	for _, f := range fronts {
		if _, err := settings.FindNodeRef(a.nodes, f); err != nil {
			return a.statusLocked("组合前置" + err.Error())
		}
	}
	combo := settings.Combo{Name: name, ExitNode: exitNode, Fronts: append([]string(nil), fronts...), Mode: mode}
	found := false
	for i := range a.settings.Combos {
		if a.settings.Combos[i].Name == name {
			a.settings.Combos[i] = combo
			found = true
		}
	}
	if !found {
		a.settings.Combos = append(a.settings.Combos, combo)
	}
	a.settings.Normalize()
	a.saveSettingsLocked()
	return a.statusLocked("组合配置已保存")
}

func (a *App) DeleteCombo(name string) Status {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := a.settings.Combos[:0]
	for _, c := range a.settings.Combos {
		if c.Name != name {
			out = append(out, c)
		}
	}
	a.settings.Combos = out
	if a.settings.ActiveCombo == name {
		a.settings.ActiveCombo = ""
	}
	a.saveSettingsLocked()
	return a.statusLocked("组合配置已删除")
}

// ApplyCombo selects exit/fronts/mode and reconnects when connected.
func (a *App) ApplyCombo(name string) Status {
	a.mu.Lock()
	defer a.mu.Unlock()
	var combo *settings.Combo
	for i := range a.settings.Combos {
		if a.settings.Combos[i].Name == name {
			c := a.settings.Combos[i]
			combo = &c
		}
	}
	if combo == nil {
		return a.statusLocked("组合配置不存在: " + name)
	}
	exit, err := settings.FindNode(a.nodes, combo.ExitNode)
	if err != nil {
		return a.statusLocked("组合出口" + err.Error())
	}
	for i, n := range a.nodes {
		if n == exit {
			a.selected = i
		}
	}
	a.settings.SetChainFronts(combo.ExitNode, combo.Fronts)
	a.settings.Mode = combo.Mode
	a.settings.ActiveCombo = name
	a.settings.Normalize()
	// Normalize may clear ActiveCombo if combo list changed; restore.
	a.settings.ActiveCombo = name
	a.saveSettingsLocked()
	a.saveNodesLocked()
	if a.engine.Running() {
		_ = a.disconnectLocked()
		return a.connectLocked()
	}
	return a.statusLocked("组合「" + name + "」已应用")
}

// ---------- exit health / failover ----------

var healthFailures int
var healthLastSwitch time.Time

func (a *App) healthLoop() {
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	var lastProbe time.Time
	for range ticker.C {
		a.mu.Lock()
		enabled := a.settings.FailoverEnabled && a.engine.Running()
		interval := time.Duration(a.settings.HealthIntervalSec) * time.Second
		if interval < 10*time.Second {
			interval = 60 * time.Second
		}
		port := a.settings.ProxyPort
		testURL := a.settings.DelayTestURL
		a.mu.Unlock()
		if !enabled || time.Since(lastProbe) < interval {
			continue
		}
		lastProbe = time.Now()
		if probeViaProxy(port, testURL) {
			healthFailures = 0
			continue
		}
		healthFailures++
		a.mu.Lock()
		a.logLocked(fmt.Sprintf("health probe failed count=%d", healthFailures))
		a.mu.Unlock()
		if healthFailures >= 3 && time.Since(healthLastSwitch) > 2*time.Minute {
			healthFailures = 0
			healthLastSwitch = time.Now()
			a.failoverNow()
		}
	}
}

func probeViaProxy(port int, testURL string) bool {
	return probeViaProxyErr(port, testURL) == nil
}

// probeViaProxyErr probes through the mixed inbound and returns
// the real dial error (chain probe log). The own-process direct
// rule is scoped to tun-in, so this traffic truly goes through
// the selected exit chain.
func probeViaProxyErr(port int, testURL string) error {
	return probeViaProxyErrTimeout(port, testURL, 8*time.Second)
}

func probeViaProxyErrTimeout(port int, testURL string, timeout time.Duration) error {
	if testURL == "" {
		testURL = "https://www.gstatic.com/generate_204"
	}
	proxyURL, err := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", port))
	if err != nil {
		return err
	}
	client := &http.Client{
		Timeout:   timeout,
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)},
	}
	resp, err := client.Get(testURL)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode >= 400 {
		return fmt.Errorf("probe HTTP %d", resp.StatusCode)
	}
	return nil
}

// failoverNow switches to the lowest-delay candidate (configured
// candidates, else same-group nodes) and reconnects. Explicit log.
func (a *App) failoverNow() {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.engine.Running() || a.selected < 0 {
		return
	}
	current := a.nodes[a.selected]
	var candidates []int
	if len(a.settings.FailoverCandidates) > 0 {
		for _, name := range a.settings.FailoverCandidates {
			// Disabled-group and known-dead (delay -1) candidates
			// are not candidates: UI and runtime must agree,
			// otherwise failover switches into a disabled group.
			if n, err := settings.FindNodeRef(a.nodes, name); err == nil && n != current &&
				!a.nodeDisabledLocked(n) && a.delays[n.ID()] >= 0 {
				for i, x := range a.nodes {
					if x == n {
						candidates = append(candidates, i)
					}
				}
			}
		}
	} else {
		for i, n := range a.nodes {
			if n.GroupID == current.GroupID && n != current && !a.nodeDisabledLocked(n) &&
				a.delays[n.ID()] >= 0 {
				candidates = append(candidates, i)
			}
		}
	}
	if len(candidates) == 0 {
		a.logLocked("health failover: no candidate, staying on " + current.Name)
		return
	}
	sort.Slice(candidates, func(i, j int) bool {
		di, dj := a.delays[a.nodes[candidates[i]].ID()], a.delays[a.nodes[candidates[j]].ID()]
		if di <= 0 {
			di = 1 << 30
		}
		if dj <= 0 {
			dj = 1 << 30
		}
		return di < dj
	})
	next := candidates[0]
	a.logLocked(fmt.Sprintf("health failover: %s -> %s", current.Name, a.nodes[next].Name))
	a.selected = next
	// Fronts are stored per exit: the old exit keeps its chain for
	// when it is selected again, and the failover candidate uses
	// its own saved fronts (never the old exit's).
	a.saveSettingsLocked()
	a.saveNodesLocked()
	_ = a.disconnectLocked()
	_ = a.connectLocked()
}

// ---------- traffic ranking ----------

type TrafficRank struct {
	Key      string `json:"key"`
	Upload   int64  `json:"upload"`
	Download int64  `json:"download"`
	Total    int64  `json:"total"`
}

func (a *App) TrafficRanking() []TrafficRank {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := []TrafficRank{}
	rankings := a.traffic.Ranking(20)
	for _, r := range rankings.Processes {
		if r.Name != "未知" {
			out = append(out, TrafficRank{Key: r.Name, Upload: r.Upload, Download: r.Download, Total: r.Total})
		}
	}
	if len(out) == 0 {
		for _, r := range rankings.Domains {
			out = append(out, TrafficRank{Key: r.Name, Upload: r.Upload, Download: r.Download, Total: r.Total})
		}
	}
	return out
}
