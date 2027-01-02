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
	"mubox-win/internal/group"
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
		// Store checks by fingerprint ID (legacy names resolve).
		refs := []string{}
		seen := map[string]bool{}
		for _, ref := range frontNames {
			if front, err := settings.FindNodeRef(a.nodes, ref); err == nil && front != n && !seen[front.ID()] {
				seen[front.ID()] = true
				refs = append(refs, front.ID())
			}
		}
		a.settings.SetChainFronts(n.Name, refs)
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
			// UpdateSubscription itself logs one
			// subscription updated/failed line per group
			// (route, nodes, changed, classified error);
			// no second line here, and never the raw error
			// join (it once risked carrying the URL).
			_ = a.UpdateSubscription(id)
		}
	}
}

var secretJSONRe = regexp.MustCompile(`(?i)("(?:uuid|password|username|public_key|short_id|secret)"\s*:\s*")[^"]*(")`)

// ExportRunningConfig returns the generated sing-box config with
// credentials masked, for diagnostics (Android 查看运行配置）.
func (a *App) ExportRunningConfig() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	cfg, _, _, err := a.buildConfigLocked()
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

// launchedByAutoStart reports a scheduled-task logon launch
// (--autostart): tray-resident, never auto-connect.
func launchedByAutoStart() bool {
	for _, arg := range os.Args[1:] {
		if arg == winreg.AutoStartArg {
			return true
		}
	}
	return false
}

// applyAutoStartLocked syncs logon start with the settings:
//   - 开机自启不连接 on: highest-privilege scheduled task (no UAC
//     at logon, tray, no auto-connect), HKCU Run entry removed so
//     the two never double-launch.
//   - only 开机自启 on: plain HKCU Run entry (UAC prompt at logon,
//     the manifest requires administrator for TUN), task removed.
//   - both off: task and Run entry removed.
//
// Unchanged state is skipped so generic settings saves do not
// shell out to schtasks every time; the first call after launch
// always syncs, so an upgraded/moved exe repoints the task.
func (a *App) applyAutoStartLocked() error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	mode := "off"
	switch {
	case a.settings.AutoStartNoConnect:
		mode = "task"
	case a.settings.AutoStart:
		mode = "run"
	}
	key := mode + "|" + exe
	if key == a.autoStartApplied {
		return nil
	}
	switch mode {
	case "task":
		if err := winreg.SetAutoStartTask(true, exe); err != nil {
			a.logLocked("autostart task error: " + err.Error())
			return err
		}
		if err := winreg.SetAutoStart(false, exe); err != nil {
			a.logLocked("autostart registry error: " + err.Error())
			return err
		}
	case "run":
		if err := winreg.SetAutoStartTask(false, exe); err != nil {
			a.logLocked("autostart task error: " + err.Error())
			return err
		}
		if err := winreg.SetAutoStart(true, exe); err != nil {
			a.logLocked("autostart registry error: " + err.Error())
			return err
		}
	default:
		if err := winreg.SetAutoStartTask(false, exe); err != nil {
			a.logLocked("autostart task error: " + err.Error())
			return err
		}
		if err := winreg.SetAutoStart(false, exe); err != nil {
			a.logLocked("autostart registry error: " + err.Error())
			return err
		}
	}
	a.autoStartApplied = key
	return nil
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
			a.groups[i].SetPreResolveEnabled(enabled)
			a.saveNodesLocked()
			name := a.groups[i].Name
			msg := "订阅「" + name + "」已关闭 DNS 预解析"
			if enabled {
				msg = "DNS 预解析已开启"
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

// SetGroupOptions saves the Android subscription-options dialog
// state for one group: 自动更新 / DNS 预解析+服务器三选一 / DNS 覆写.
// Confirming with pre-resolve on re-runs it via the chosen server.
func (a *App) SetGroupOptions(id string, autoUpdate, dnsPreResolve bool, dnsServer string, dnsOverride bool) Status {
	a.mu.Lock()
	for i := range a.groups {
		if a.groups[i].ID == id {
			g := &a.groups[i]
			g.AutoUpdate = autoUpdate
			if g.UpdateIntervalMin < 15 {
				g.UpdateIntervalMin = 1440
			}
			g.SetPreResolveEnabled(dnsPreResolve)
			g.DNSPreResolveServer = group.NormalizePreResolveServer(dnsServer)
			g.SetDNSOverride(dnsOverride)
			a.saveNodesLocked()
			msg := "订阅选项已保存"
			st := a.statusLocked(msg)
			a.mu.Unlock()
			if dnsPreResolve {
				go a.preResolveGroup(id)
			}
			return st
		}
	}
	st := a.statusLocked("订阅分组不存在")
	a.mu.Unlock()
	return st
}

func onOff(v bool) string {
	if v {
		return "开"
	}
	return "关"
}

// preResolveServerOrder is the Beta3 fallback order for group
// pre-resolution: Ali 223.5.5.5 first, Cloudflare 1.1.1.1 backup
// for whatever Ali missed (direct 1.1.1.1 is unreachable on Liu's
// network — Beta2 log pre-resolve ok=0/28 via Cloudflare). An
// explicit Google choice still leads, then Ali/Cloudflare back it
// up. The per-server circuit breaker in frontcache gates dead
// legs. This changes pre-resolution only — subscription fetch
// routes and kernel DNS config are untouched.
func preResolveServerOrder(choice string) []string {
	if choice == group.PreResolveGoogle {
		return []string{"8.8.8.8", "223.5.5.5", "1.1.1.1"}
	}
	return []string{"223.5.5.5", "1.1.1.1"}
}

func preResolveServerLabel(ip string) string {
	switch ip {
	case "223.5.5.5":
		return "阿里 DNS (223.5.5.5)"
	case "8.8.8.8":
		return "Google (8.8.8.8)"
	default:
		return "Cloudflare (1.1.1.1)"
	}
}

// preResolveGroup pre-resolves every node domain in one group into
// the frontcache (best-effort background, never blocks import), and
// logs the hit count per actual server so the running log can
// prove which resolver worked.
func (a *App) preResolveGroup(id string) {
	a.mu.Lock()
	var hosts []string
	name, choice := "", group.PreResolveCloudflare
	enabled := false
	for _, g := range a.groups {
		if g.ID == id {
			name, enabled = g.Name, g.PreResolveEnabled()
			choice = g.PreResolveServerChoice()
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
	ok, total, attempts := a.fronts.PreResolveFallback(preResolveServerOrder(choice), hosts)
	parts := make([]string, 0, len(attempts))
	for _, at := range attempts {
		parts = append(parts, fmt.Sprintf("%s:%d/%d", preResolveServerLabel(at.ServerIP), at.OK, at.Total))
	}
	a.mu.Lock()
	a.logLocked(fmt.Sprintf("dns_preresolve group=%s server=%s ok=%d/%d",
		name, strings.Join(parts, "+"), ok, total))
	a.mu.Unlock()
}
