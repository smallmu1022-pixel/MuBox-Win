package main

// Alignment round (对齐安卓版所有功能): subscription auto-update,
// manual creation of all six protocols, masked running-config export,
// DNS query diagnostic. Deleted Android-only/Win-duplicate items stay
// deleted; XHTTP stays unsupported on Windows.

import (
	"context"
	"fmt"
	"net"
	"os"
	"regexp"
	"strings"
	"time"

	"mubox-win/internal/configgen"
	"mubox-win/internal/node"
	"mubox-win/internal/settings"
	"mubox-win/internal/winreg"
)

// CreateManualNode adds a hand-created node of any supported
// protocol (Android manual creation covers all six, not just SOCKS).
func (a *App) CreateManualNode(fields node.EditFields, frontNames []string) ImportSummary {
	n, err := node.NewManualNode(fields)
	if err != nil {
		return ImportSummary{Errors: []string{err.Error()}}
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.ensureManualLocked()
	n.GroupID = "manual"
	for _, existing := range a.nodes {
		if existing.Name == n.Name {
			return ImportSummary{Errors: []string{"已存在同名节点「" + n.Name + "」，请改名"}}
		}
	}
	a.nodes = append(a.nodes, n)
	if len(frontNames) > 0 {
		a.settings.ChainFronts = frontNames
		a.saveSettingsLocked()
	}
	a.saveNodesLocked()
	return ImportSummary{Added: 1, Total: len(a.nodes), Message: "已添加节点「" + n.Name + "」"}
}

// SetGroupAutoUpdate toggles background auto-update for one
// subscription (interval minutes, minimum 15, Android default 1440).
func (a *App) SetGroupAutoUpdate(id string, enabled bool, intervalMin int) Status {
	a.mu.Lock()
	defer a.mu.Unlock()
	if intervalMin < 15 {
		intervalMin = 15
	}
	for i := range a.groups {
		if a.groups[i].ID == id {
			a.groups[i].AutoUpdate = enabled
			a.groups[i].UpdateIntervalMin = intervalMin
			a.saveNodesLocked()
			if enabled {
				return a.statusLocked(fmt.Sprintf("订阅「%s」已开启自动更新（每 %d 分钟）", a.groups[i].Name, intervalMin))
			}
			return a.statusLocked("订阅「" + a.groups[i].Name + "」已关闭自动更新")
		}
	}
	return a.statusLocked("订阅分组不存在")
}

// autoUpdateLoop checks once a minute for due subscriptions and
// refreshes them in the background (no polling of the network when
// nothing is due).
func (a *App) autoUpdateLoop() {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for range ticker.C {
		now := time.Now().Unix()
		a.mu.Lock()
		var due []string
		for _, g := range a.groups {
			if !g.AutoUpdate || !g.Enabled || g.Kind != "subscription" {
				continue
			}
			interval := int64(g.UpdateIntervalMin) * 60
			if interval < 15*60 {
				interval = 1440 * 60
			}
			if g.UpdatedAt == 0 || now-g.UpdatedAt >= interval {
				due = append(due, g.ID)
			}
		}
		a.mu.Unlock()
		for _, id := range due {
			sum := a.UpdateSubscription(id)
			a.mu.Lock()
			if len(sum.Errors) > 0 {
				a.logLocked("auto-update " + id + " failed: " + strings.Join(sum.Errors, "; "))
			} else {
				a.logLocked("auto-update " + id + " ok")
			}
			a.mu.Unlock()
		}
	}
}

var secretJSONRe = regexp.MustCompile(`(?i)("(?:uuid|password|username|public_key|short_id)"\s*:\s*")[^"]*(")`)

// ExportRunningConfig returns the generated sing-box config with
// credentials masked, for diagnostics (Android 查看运行配置）.
func (a *App) ExportRunningConfig() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	cfg, _, err := a.buildConfigLocked()
	if err != nil {
		return "无法生成配置: " + err.Error()
	}
	return secretJSONRe.ReplaceAllString(string(cfg), "${1}***${2}")
}

// DNSQueryDiag resolves one hostname with the system resolver and
// reports the answers + elapsed time (Android DNS 查询诊断）.
func (a *App) DNSQueryDiag(host string) string {
	host = strings.TrimSpace(host)
	if host == "" {
		return "请输入域名"
	}
	start := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupHost(ctx, host)
	elapsed := time.Since(start).Milliseconds()
	if err != nil {
		return fmt.Sprintf("解析失败（%d ms）: %v", elapsed, err)
	}
	return fmt.Sprintf("%s → %s（%d ms）", host, strings.Join(addrs, ", "), elapsed)
}

// applyAutoStartLocked syncs the HKCU Run entry with the setting.
func (a *App) applyAutoStartLocked() {
	exe, err := os.Executable()
	if err != nil {
		return
	}
	if err := winreg.SetAutoStart(a.settings.AutoStart, exe); err != nil {
		a.logLocked("autostart registry error: " + err.Error())
	}
}

func customRulesForConfig(in []settings.CustomRule) []configgen.CustomRule {
	out := make([]configgen.CustomRule, 0, len(in))
	for _, r := range in {
		out = append(out, configgen.CustomRule{Type: r.Type, Value: r.Value, Outbound: r.Outbound})
	}
	return out
}

// SetGroupDNSPreResolve toggles per-subscription DNS pre-resolution
// (Android ProfileImportDialogs toggle, default on).
func (a *App) SetGroupDNSPreResolve(id string, enabled bool) Status {
	a.mu.Lock()
	for i := range a.groups {
		if a.groups[i].ID == id {
			v := enabled
			a.groups[i].DNSPreResolve = &v
			a.saveNodesLocked()
			name := a.groups[i].Name
			msg := "订阅「" + name + "」已关闭 DNS 预解析"
			if enabled {
				msg = "订阅「" + name + "」已开启 DNS 预解析，正在后台预解析节点域名"
			}
			st := a.statusLocked(msg)
			a.mu.Unlock()
			if enabled {
				go a.preResolveGroup(id)
			}
			return st
		}
	}
	st := a.statusLocked("订阅分组不存在")
	a.mu.Unlock()
	return st
}

// preResolveGroup pre-resolves every node domain in one group into
// the frontcache (best-effort background, never blocks import), and
// logs the hit count so the running log can prove it ran.
func (a *App) preResolveGroup(id string) {
	a.mu.Lock()
	var hosts []string
	name := ""
	enabled := false
	for _, g := range a.groups {
		if g.ID == id {
			name, enabled = g.Name, g.PreResolveEnabled()
		}
	}
	if enabled {
		for _, n := range a.nodes {
			if n.GroupID == id {
				hosts = append(hosts, n.Server)
			}
		}
	}
	a.mu.Unlock()
	if !enabled || len(hosts) == 0 {
		return
	}
	ok, total := a.fronts.PreResolve(hosts)
	a.mu.Lock()
	a.logLocked(fmt.Sprintf("dns_preresolve group=%s ok=%d/%d", name, ok, total))
	a.mu.Unlock()
}
