package main

// Subscription group management and delay testing.
//
// Delay caliber aligns with Android AUTO (Liu, 2026-12-23:
// 电脑版本也这样试试): TCP-based protocols (VLESS/Trojan/AnyTLS/
// SOCKS/HTTP) measure a TCP ping to the node server; Hysteria2
// and VLESS/Trojan-over-QUIC keep the through-proxy core URL test
// (throwaway sing-box instance probed via clash_api delay), since
// a TCP connect to a UDP port always times out. A chain-exit node
// also stays on the core path so its number is the real chained
// delay, never a direct ping to the exit.

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/wailsapp/wails/v2/pkg/runtime"

	"mubox-win/internal/configgen"
	"mubox-win/internal/core"
	"mubox-win/internal/delay"
	"mubox-win/internal/diag"
	"mubox-win/internal/group"
	"mubox-win/internal/node"
)

// GroupView is the credential-free group card shown in 配置管理.
type GroupView struct {
	ID                  string `json:"id"`
	Name                string `json:"name"`
	Kind                string `json:"kind"`
	URL                 string `json:"url"`
	Enabled             bool   `json:"enabled"`
	NodeCount           int    `json:"nodeCount"`
	UpdatedAt           int64  `json:"updatedAt"`
	TrafficText         string `json:"trafficText"`
	ExpireText          string `json:"expireText"`
	RemainingDays       int    `json:"remainingDays"`
	AutoUpdate          bool   `json:"autoUpdate"`
	UpdateIntervalMin   int    `json:"updateIntervalMin"`
	DNSPreResolve       bool   `json:"dnsPreResolve"`
	DNSPreResolveServer string `json:"dnsPreResolveServer"`
	DNSOverride         bool   `json:"dnsOverride"`
}

func (a *App) ensureManualLocked() {
	for _, g := range a.groups {
		if g.ID == group.ManualGroupID {
			return
		}
	}
	a.groups = append(a.groups, group.ManualGroup())
}

func (a *App) groupByIDLocked(id string) (group.Group, bool) {
	for _, g := range a.groups {
		if g.ID == id {
			return g, true
		}
	}
	return group.Group{}, false
}

func (a *App) nodeDisabledLocked(n *node.Node) bool {
	g, ok := a.groupByIDLocked(n.GroupID)
	return ok && !g.Enabled
}

func (a *App) nodeExistsLocked(id, groupID string) bool {
	for _, n := range a.nodes {
		if n.ID() == id && n.GroupID == groupID {
			return true
		}
	}
	return false
}

func (a *App) syncSubsLocked() {
	a.subs = nil
	for _, g := range a.groups {
		if g.Kind == group.KindSubscription && g.URL != "" {
			a.subs = append(a.subs, g.URL)
		}
	}
}

// ListGroups returns subscription/manual groups for 配置管理 and the
// node page grouping.
func (a *App) ListGroups() []GroupView {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.ensureManualLocked()
	out := make([]GroupView, 0, len(a.groups))
	for _, g := range a.groups {
		count := 0
		for _, n := range a.nodes {
			if n.GroupID == g.ID {
				count++
			}
		}
		out = append(out, GroupView{
			ID: g.ID, Name: g.Name, Kind: g.Kind, URL: g.URL,
			Enabled: g.Enabled, NodeCount: count, UpdatedAt: g.UpdatedAt,
			TrafficText: g.TrafficText(), ExpireText: g.ExpireText(), RemainingDays: g.RemainingDays(),
			AutoUpdate: g.AutoUpdate, UpdateIntervalMin: g.UpdateIntervalMin, DNSPreResolve: g.PreResolveEnabled(),
			DNSPreResolveServer: g.PreResolveServerChoice(), DNSOverride: g.DNSOverrideEnabled(),
		})
	}
	return out
}

type fetchedSub struct {
	nodes     []*node.Node
	skipped   int
	errors    []string
	info      group.UserInfo
	name      string // airport name recognised from response headers
	userAgent string // UA family that succeeded (log/diagnosis only)
}

// fetchSubscription downloads and parses one subscription with the
// configured timeout (settings.SubUpdateTimeoutSec, seconds); a
// timeout error names the seconds that fired.
//
// UA rotation aligned with Android (diag.FetchSubscriptionRotated):
// panels/WAFs 403 unknown UAs — the old first attempt sent
// "MuBox-Win/<ver>" and returned the 403 immediately, so a
// subscription the phone pulled fine failed on Windows. If no UA
// yields nodes the fetch errors and callers keep the existing
// group untouched — an update must never wipe a group to zero.
func fetchSubscription(rawURL string, timeoutSec int) (*fetchedSub, error) {
	timeout := time.Duration(timeoutSec) * time.Second
	var res node.ImportResult
	body, header, ua, err := diag.FetchSubscriptionRotated(rawURL, timeout,
		func(b []byte) bool {
			res = node.ParseImport(string(b))
			return len(res.Nodes) > 0
		})
	if err != nil {
		return nil, err
	}
	info := group.ParseUserInfo(header.Get("subscription-userinfo"))
	info = group.MergeInfo(info, group.ParseInfoFromBody(body))
	if info.Total == 0 && info.Expire == 0 {
		// Traffic/expiry still missing: peek at the remaining UA
		// families for the header only. Nodes stay from this
		// response unless a peek parses at least as well.
		userAgents := diag.SubscriptionUserAgents(time.Now())
		if len(userAgents) > diag.MaxSubscriptionUAAttempts {
			userAgents = userAgents[:diag.MaxSubscriptionUAAttempts]
		}
		seen := false
		for _, ua2 := range userAgents {
			if ua2 == ua {
				seen = true
				continue
			}
			if !seen {
				continue
			}
			b2, h2, err2 := diag.FetchSubscriptionBody(rawURL, timeout, ua2)
			if err2 != nil {
				continue
			}
			info2 := group.ParseUserInfo(h2.Get("subscription-userinfo"))
			if info2.Total > 0 || info2.Expire > 0 {
				info = group.MergeInfo(info, info2)
				if res2 := node.ParseImport(string(b2)); len(res2.Nodes) >= len(res.Nodes) {
					res, header = res2, h2
				}
				break
			}
		}
	}
	// Recognised airport name only: ProfileName's host fallback is
	// cleared here so AddSubscription can prefer an existing group
	// name over the bare domain (user name > recognised > existing
	// > host).
	recognised := group.ProfileName(header, rawURL)
	if u, uerr := url.Parse(rawURL); uerr == nil && recognised == u.Hostname() {
		recognised = ""
	}
	return &fetchedSub{
		nodes: res.Nodes, skipped: res.Skipped, errors: res.Errors,
		info: info, name: recognised, userAgent: ua,
	}, nil
}

// pendingImport is a fetched subscription (or clipboard node links)
// held in memory until the user confirms saving it. Nothing is
// persisted while it is pending, so the DNS 预解析 checkbox shown
// before saving is a real pre-save choice.
type pendingImport struct {
	token   string
	kind    string // "subscription" | "text"
	name    string
	rawURL  string
	text    string
	fetched *fetchedSub
}

// ImportPreview is what the confirm-before-save dialog shows.
type ImportPreview struct {
	Token               string   `json:"token"`
	Kind                string   `json:"kind"`
	Name                string   `json:"name"`
	NodeCount           int      `json:"nodeCount"`
	Skipped             int      `json:"skipped"`
	Errors              []string `json:"errors"`
	Existing            bool     `json:"existing"`
	DNSPreResolve       bool     `json:"dnsPreResolve"` // checkbox initial state
	AutoUpdate          bool     `json:"autoUpdate"`
	DNSPreResolveServer string   `json:"dnsPreResolveServer"`
	DNSOverride         bool     `json:"dnsOverride"`
}

// subscriptionOptions is the Android subscription-options dialog
// state: 自动更新 / DNS 预解析+服务器 / DNS 覆写.
type subscriptionOptions struct {
	autoUpdate  bool
	preResolve  bool
	server      string
	dnsOverride bool
}

// subscriptionDisplayName applies the naming priority: user-typed,
// then recognised airport name, then existing group, then host.
func subscriptionDisplayName(name string, fetched *fetchedSub, existing, rawURL string) string {
	switch {
	case strings.TrimSpace(name) != "":
		return strings.TrimSpace(name)
	case fetched != nil && fetched.name != "":
		return fetched.name
	case existing != "":
		return existing
	default:
		if u, err := url.Parse(rawURL); err == nil {
			return u.Host
		}
		return rawURL
	}
}

// PreviewSubscription fetches a subscription without saving it, so
// the UI can show the confirm dialog (with the DNS 预解析 checkbox,
// default checked; an existing group keeps its saved choice).
func (a *App) PreviewSubscription(name, rawURL string) ImportPreview {
	rawURL = strings.TrimSpace(rawURL)
	fetched, err := fetchSubscription(rawURL, a.subTimeoutSec())
	if err != nil {
		return ImportPreview{Errors: []string{err.Error()}}
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.ensureManualLocked()
	existingName, existing := "", false
	opts := subscriptionOptions{preResolve: true, server: group.PreResolveCloudflare}
	for _, g := range a.groups {
		if g.Kind == group.KindSubscription && g.URL == rawURL {
			existingName, existing = g.Name, true
			opts = subscriptionOptions{g.AutoUpdate, g.PreResolveEnabled(), g.PreResolveServerChoice(), g.DNSOverrideEnabled()}
			break
		}
	}
	display := subscriptionDisplayName(name, fetched, existingName, rawURL)
	token := group.NewID()
	a.pendingImp = &pendingImport{token: token, kind: "subscription", name: name, rawURL: rawURL, fetched: fetched}
	return ImportPreview{
		Token: token, Kind: "subscription", Name: display,
		NodeCount: len(fetched.nodes), Skipped: fetched.skipped,
		Errors: fetched.errors, Existing: existing, DNSPreResolve: opts.preResolve,
		AutoUpdate: opts.autoUpdate, DNSPreResolveServer: opts.server, DNSOverride: opts.dnsOverride,
	}
}

// RenameGroup renames any group, including the built-in 自建节点
// group and custom groups (Liu: 订阅分组包括自建节点都可以改名）.
func (a *App) RenameGroup(id, name string) Status {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.ensureManualLocked()
	out, err := group.RenameGroup(a.groups, id, name)
	if err != nil {
		return a.statusLocked(err.Error())
	}
	a.groups = out
	// Keep node Source labels in step with the new group name.
	if g, ok := a.groupByIDLocked(id); ok {
		for _, n := range a.nodes {
			if n.GroupID == id && n.Source != "" {
				n.Source = g.Name
			}
		}
		return a.statusLocked("分组已改名为「" + g.Name + "」")
	}
	return a.statusLocked("分组不存在")
}

// PreviewImportText previews pasted node links without saving, so
// the confirm dialog can offer the target-group choice (existing
// group or a new group) before anything persists.
func (a *App) PreviewImportText(text string) ImportPreview {
	text = strings.TrimSpace(text)
	if text == "" {
		return ImportPreview{Errors: []string{"请先粘贴节点链接"}}
	}
	res := node.ParseImport(text)
	if len(res.Nodes) == 0 {
		msg := "没有可导入的节点"
		if len(res.Errors) > 0 {
			msg += "：" + strings.Join(res.Errors, "；")
		}
		return ImportPreview{Errors: []string{msg}}
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.ensureManualLocked()
	opts := subscriptionOptions{preResolve: true, server: group.PreResolveCloudflare}
	manualName := "自建节点"
	for _, g := range a.groups {
		if g.ID == group.ManualGroupID {
			manualName = g.Name
			opts = subscriptionOptions{g.AutoUpdate, g.PreResolveEnabled(), g.PreResolveServerChoice(), g.DNSOverrideEnabled()}
		}
	}
	token := fmt.Sprintf("imp-%d", time.Now().UnixNano())
	a.pendingImp = &pendingImport{token: token, kind: "text", name: manualName, text: text}
	return ImportPreview{
		Token: token, Kind: "text", Name: manualName,
		NodeCount: len(res.Nodes), Skipped: res.Skipped, Errors: res.Errors,
		DNSPreResolve: opts.preResolve, AutoUpdate: opts.autoUpdate,
		DNSPreResolveServer: opts.server, DNSOverride: opts.dnsOverride,
	}
}

// ConfirmImportPreview saves a previewed import with the user's
// DNS 预解析 choice: checked saves the per-subscription toggle on
// and pre-resolves all node domains in the background; unchecked
// saves it off (the 配置管理 group menu reflects the same state).
func (a *App) ConfirmImportPreview(token string, autoUpdate, dnsPreResolve bool, dnsServer string, dnsOverride bool, targetGroupID, newGroupName string) ImportSummary {
	opts := subscriptionOptions{autoUpdate, dnsPreResolve, group.NormalizePreResolveServer(dnsServer), dnsOverride}
	a.mu.Lock()
	pending := a.pendingImp
	if pending == nil || pending.token != token {
		a.mu.Unlock()
		return ImportSummary{Errors: []string{"导入预览已失效，请重新导入"}}
	}
	a.pendingImp = nil
	if pending.kind == "text" {
		// Node links land in the group chosen in the confirm dialog:
		// an existing group, or a newly created custom group when
		// newGroupName is set. Empty target = built-in manual group
		// (legacy callers). The options choice is stored on the
		// target group and honoured immediately.
		a.ensureManualLocked()
		targetID := strings.TrimSpace(targetGroupID)
		if strings.TrimSpace(newGroupName) != "" {
			ng, err := group.NewCustomGroup(a.groups, newGroupName)
			if err != nil {
				a.mu.Unlock()
				return ImportSummary{Errors: []string{err.Error()}}
			}
			a.groups = append(a.groups, ng)
			targetID = ng.ID
		}
		if targetID == "" {
			targetID = group.ManualGroupID
		}
		target, ok := a.groupByIDLocked(targetID)
		if !ok {
			a.mu.Unlock()
			return ImportSummary{Errors: []string{"目标分组不存在，请重新选择分组"}}
		}
		for i := range a.groups {
			if a.groups[i].ID == targetID {
				a.groups[i].SetPreResolveEnabled(opts.preResolve)
				a.groups[i].DNSPreResolveServer = opts.server
				a.groups[i].SetDNSOverride(opts.dnsOverride)
			}
		}
		a.saveNodesLocked()
		a.mu.Unlock()
		sum := a.importTextToGroup(pending.text, "", targetID)
		if sum.Added > 0 {
			sum.Message = fmt.Sprintf("导入完成：成功 %d 个节点到分组「%s」", sum.Added, target.Name)
			if sum.Skipped > 0 {
				sum.Message += fmt.Sprintf("，跳过 %d 个（重复/信息节点）", sum.Skipped)
			}
			if opts.preResolve {
				go a.preResolveGroup(targetID)
			}
		} else if len(sum.Errors) == 0 {
			sum.Message = "导入失败：没有可导入的节点"
		}
		return sum
	}
	sum := a.saveSubscriptionLocked(pending.name, pending.rawURL, pending.fetched, &opts)
	a.mu.Unlock()
	return sum
}

// CancelImportPreview drops a previewed import without saving.
func (a *App) CancelImportPreview(token string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.pendingImp != nil && a.pendingImp.token == token {
		a.pendingImp = nil
	}
}

// AddSubscription creates a subscription group (or updates the group
// with the same URL) and imports its nodes into that group only.
// Legacy direct-save entry: a new group defaults DNS 预解析 on, an
// existing group keeps its saved choice.
func (a *App) AddSubscription(name, rawURL string) ImportSummary {
	rawURL = strings.TrimSpace(rawURL)
	fetched, err := fetchSubscription(rawURL, a.subTimeoutSec())
	if err != nil {
		return ImportSummary{Errors: []string{err.Error()}}
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.saveSubscriptionLocked(name, rawURL, fetched, nil)
}

// saveSubscriptionLocked persists a fetched subscription. A non-nil
// opts is the explicit pre-save options-dialog choice and is
// stored on the group; nil preserves the existing/default state.
// Caller holds a.mu.
func (a *App) saveSubscriptionLocked(name, rawURL string, fetched *fetchedSub, opts *subscriptionOptions) ImportSummary {
	a.ensureManualLocked()
	var g *group.Group
	for i := range a.groups {
		if a.groups[i].Kind == group.KindSubscription && a.groups[i].URL == rawURL {
			g = &a.groups[i]
			break
		}
	}
	created := false
	if g == nil {
		ng := group.Group{
			ID: group.NewID(), Kind: group.KindSubscription,
			URL: rawURL, Enabled: true,
		}
		a.groups = append(a.groups, ng)
		g = &a.groups[len(a.groups)-1]
		created = true
	}
	g.Name = subscriptionDisplayName(name, fetched, g.Name, rawURL)
	if opts != nil {
		g.AutoUpdate = opts.autoUpdate
		if g.UpdateIntervalMin < 15 {
			g.UpdateIntervalMin = 1440
		}
		g.SetPreResolveEnabled(opts.preResolve)
		g.DNSPreResolveServer = group.NormalizePreResolveServer(opts.server)
		g.SetDNSOverride(opts.dnsOverride)
	}
	msg := a.replaceGroupNodesLocked(g, fetched)
	a.saveNodesLocked()
	if g.PreResolveEnabled() {
		go a.preResolveGroup(g.ID) // DNS 预解析：后台 best-effort，不阻塞导入
	}
	verb := "订阅「" + g.Name + "」已更新"
	if created {
		verb = "订阅「" + g.Name + "」已添加"
	}
	if opts != nil {
		if opts.preResolve {
			verb += "，DNS 预解析已开启（" + g.PreResolveServerLabel() + "）"
		} else {
			verb += "，DNS 预解析已关闭"
		}
	}
	if msg != "" {
		verb += "；" + msg
	}
	return ImportSummary{
		Added: len(fetched.nodes), Skipped: fetched.skipped,
		Errors: fetched.errors, Total: len(a.nodes), Message: verb,
	}
}

// UpdateSubscription re-downloads one subscription group, replacing
// only its nodes. The selected node is preserved by name; if it
// disappeared the selection is cleared with an explicit message.
func (a *App) UpdateSubscription(id string) ImportSummary {
	a.mu.Lock()
	g, ok := a.groupByIDLocked(id)
	a.mu.Unlock()
	if !ok || g.Kind != group.KindSubscription {
		return ImportSummary{Errors: []string{"订阅分组不存在"}}
	}
	fetched, err := fetchSubscription(g.URL, a.subTimeoutSec())
	if err != nil {
		return ImportSummary{Errors: []string{err.Error()}}
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	for i := range a.groups {
		if a.groups[i].ID == id {
			msg := a.replaceGroupNodesLocked(&a.groups[i], fetched)
			a.saveNodesLocked()
			go a.preResolveGroup(id) // DNS 预解析 after subscription update
			m := "订阅「" + a.groups[i].Name + "」已更新"
			if msg != "" {
				m += "；" + msg
			}
			return ImportSummary{
				Added: len(fetched.nodes), Skipped: fetched.skipped,
				Errors: fetched.errors, Total: len(a.nodes), Message: m,
			}
		}
	}
	return ImportSummary{Errors: []string{"订阅分组不存在"}}
}

// replaceGroupNodesLocked swaps a group's nodes for freshly fetched
// ones, preserving the selected node by name. Returns a warning when
// the previously selected node vanished.
func (a *App) replaceGroupNodesLocked(g *group.Group, fetched *fetchedSub) string {
	selectedName := ""
	selectedInGroup := false
	if a.selected >= 0 && a.selected < len(a.nodes) {
		selectedName = a.nodes[a.selected].Name
		selectedInGroup = a.nodes[a.selected].GroupID == g.ID
	}
	kept := a.nodes[:0]
	for _, n := range a.nodes {
		if n.GroupID != g.ID {
			kept = append(kept, n)
		}
	}
	a.nodes = kept
	for _, n := range fetched.nodes {
		n.GroupID = g.ID
		n.Source = g.Name
		if !a.nodeExistsLocked(n.ID(), g.ID) {
			a.nodes = append(a.nodes, n)
		}
	}
	g.UpdatedAt = time.Now().Unix()
	g.Upload, g.Download = fetched.info.Upload, fetched.info.Download
	g.Total, g.Expire = fetched.info.Total, fetched.info.Expire
	// Restore selection by name (same group first, then anywhere).
	a.selected = -1
	for i, n := range a.nodes {
		if n.Name == selectedName && n.GroupID == g.ID {
			a.selected = i
			break
		}
	}
	if a.selected < 0 {
		for i, n := range a.nodes {
			if n.Name == selectedName {
				a.selected = i
				break
			}
		}
	}
	if a.selected < 0 && len(a.nodes) > 0 && !selectedInGroup {
		a.selected = 0
	}
	if selectedInGroup && !group.PreserveSelection(selectedName, fetched.nodes) {
		return "原选中节点「" + selectedName + "」已不在订阅中，请重新选择（不会静默直连）"
	}
	return ""
}

// EditSubscription renames a group and/or changes its URL (no fetch;
// use 更新 to pull nodes from the new URL).
func (a *App) EditSubscription(id, name, rawURL string) ImportSummary {
	a.mu.Lock()
	defer a.mu.Unlock()
	for i := range a.groups {
		if a.groups[i].ID == id && a.groups[i].Kind == group.KindSubscription {
			if strings.TrimSpace(name) != "" {
				a.groups[i].Name = strings.TrimSpace(name)
			}
			if strings.TrimSpace(rawURL) != "" {
				a.groups[i].URL = strings.TrimSpace(rawURL)
			}
			a.saveNodesLocked()
			return ImportSummary{Total: len(a.nodes), Message: "订阅已保存，点更新拉取节点"}
		}
	}
	return ImportSummary{Errors: []string{"订阅分组不存在"}}
}

// SetGroupEnabled disables/enables a whole group. Disabled nodes
// cannot be selected, tested or connected through.
func (a *App) SetGroupEnabled(id string, enabled bool) Status {
	a.mu.Lock()
	defer a.mu.Unlock()
	for i := range a.groups {
		if a.groups[i].ID == id {
			a.groups[i].Enabled = enabled
			a.saveNodesLocked()
			if enabled {
				return a.statusLocked("分组「" + a.groups[i].Name + "」已启用")
			}
			return a.statusLocked("分组「" + a.groups[i].Name + "」已禁用，其节点不可选/不可测速")
		}
	}
	return a.statusLocked("分组不存在")
}

// DeleteGroup removes a subscription group and its nodes. The manual
// group cannot be deleted (delete its nodes one by one).
func (a *App) DeleteGroup(id string) Status {
	a.mu.Lock()
	defer a.mu.Unlock()
	if id == group.ManualGroupID {
		return a.statusLocked("自建节点分组不能删除，请在节点页逐个删除")
	}
	idx := -1
	for i, g := range a.groups {
		if g.ID == id {
			idx = i
		}
	}
	if idx < 0 {
		return a.statusLocked("分组不存在")
	}
	name := a.groups[idx].Name
	selectedName := ""
	if a.selected >= 0 && a.selected < len(a.nodes) &&
		a.nodes[a.selected].GroupID != id {
		selectedName = a.nodes[a.selected].Name
	}
	kept := a.nodes[:0]
	for _, n := range a.nodes {
		if n.GroupID != id {
			kept = append(kept, n)
		}
	}
	a.nodes = kept
	a.groups = append(a.groups[:idx], a.groups[idx+1:]...)
	a.selected = -1
	for i, n := range a.nodes {
		if n.Name == selectedName {
			a.selected = i
			break
		}
	}
	if a.selected < 0 && len(a.nodes) > 0 {
		a.selected = 0
	}
	a.saveNodesLocked()
	return a.statusLocked("已删除分组「" + name + "」")
}

// ---------- selection by id / fastest ----------

func (a *App) indexByIDLocked(id string) int {
	for i, n := range a.nodes {
		if n.ID() == id {
			return i
		}
	}
	return -1
}

// SelectNodeByID selects the exit node by stable id.
func (a *App) SelectNodeByID(id string) Status {
	a.mu.Lock()
	defer a.mu.Unlock()
	idx := a.indexByIDLocked(id)
	if idx < 0 {
		return a.statusLocked("节点不存在")
	}
	if a.nodeDisabledLocked(a.nodes[idx]) {
		return a.statusLocked("该节点所属分组已禁用，请先启用分组")
	}
	a.selected = idx
	a.saveNodesLocked()
	if a.engine.Running() {
		return a.restartLocked()
	}
	return a.statusLocked("已选择 " + a.nodes[idx].Name)
}

// DeleteNodeByID removes one node by stable id.
func (a *App) DeleteNodeByID(id string) Status {
	a.mu.Lock()
	idx := a.indexByIDLocked(id)
	a.mu.Unlock()
	if idx < 0 {
		a.mu.Lock()
		defer a.mu.Unlock()
		return a.statusLocked("节点不存在")
	}
	return a.DeleteNode(idx)
}

// SelectFastest picks the enabled node with the lowest measured
// measured delay. Untested/timeout nodes never win.
func (a *App) SelectFastest() Status { return a.SelectFastestInGroup("") }

// SelectFastestInGroup picks fastest within the current group only,
// matching the group-scoped delay test.
func (a *App) SelectFastestInGroup(groupID string) Status {
	a.mu.Lock()
	defer a.mu.Unlock()
	var results []delay.Result
	for _, n := range a.nodesInGroupLocked(groupID) {
		results = append(results, delay.Result{
			ID: n.ID(), Name: n.Name, DelayMs: a.delays[n.ID()],
		})
	}
	fastest := delay.Fastest(results)
	if fastest == "" {
		return a.statusLocked("还没有测速结果，请先一键测速")
	}
	idx := a.indexByIDLocked(fastest)
	a.selected = idx
	a.saveNodesLocked()
	return a.statusLocked(fmt.Sprintf("已选最快：%s（%d ms）",
		a.nodes[idx].Name, a.delays[fastest]))
}

// ---------- delay test (TCP ping + core URL test) ----------

const delayClashPort = 19090

// nodesInGroupLocked returns enabled nodes of one group only.
// Manual group id "manual" also covers legacy nodes with empty
// GroupID. Empty groupID = all groups (compat).
func (a *App) nodesInGroupLocked(groupID string) []*node.Node {
	var nodes []*node.Node
	for _, n := range a.nodes {
		if a.nodeDisabledLocked(n) {
			continue
		}
		if groupID != "" {
			gid := n.GroupID
			if gid == "" {
				gid = group.ManualGroupID
			}
			if gid != groupID {
				continue
			}
		}
		nodes = append(nodes, n)
	}
	return nodes
}

// TestGroupDelays measures only the currently selected group's
// nodes (Liu: 自建 1 个只测 1 个，良心云 48 只测 48), never all.
func (a *App) TestGroupDelays(groupID string) []delay.Result {
	return a.testDelays(groupID)
}

// TestAllDelays kept for compatibility; frontend uses TestGroupDelays.
func (a *App) TestAllDelays() []delay.Result {
	return a.testDelays("")
}

func (a *App) testDelays(groupID string) []delay.Result {
	a.mu.Lock()
	nodes := a.nodesInGroupLocked(groupID)
	// Selected node first: the delay config's selector (used for
	// remote DNS) defaults to the first outbound, so a known-live
	// node there avoids a dead first node poisoning DNS for all.
	if a.selected >= 0 && a.selected < len(a.nodes) {
		sel := a.nodes[a.selected]
		for i, n := range nodes {
			if n == sel && i > 0 {
				nodes[0], nodes[i] = nodes[i], nodes[0]
			}
		}
	}
	a.mu.Unlock()
	return a.runDelayTest(nodes)
}

// TestNodeDelay measures one node's delay (TCP ping or core).
func (a *App) TestNodeDelay(id string) delay.Result {
	a.mu.Lock()
	idx := a.indexByIDLocked(id)
	if idx < 0 {
		a.mu.Unlock()
		return delay.Result{ID: id, DelayMs: -1, Error: "节点不存在"}
	}
	n := a.nodes[idx]
	disabled := a.nodeDisabledLocked(n)
	a.mu.Unlock()
	if disabled {
		return delay.Result{ID: id, Name: n.Name, DelayMs: -1,
			Error: "所属分组已禁用"}
	}
	results := a.runDelayTest([]*node.Node{n})
	if len(results) == 0 {
		return delay.Result{ID: id, Name: n.Name, DelayMs: -1, Error: "测速失败"}
	}
	return results[0]
}

// CancelDelayTest aborts a running delay test.
func (a *App) CancelDelayTest() {
	a.mu.Lock()
	cancel := a.delayCancel
	a.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

// preResolveDelayServers resolves test-node/front server domains in
// the app layer (parallel, cached race) so the delay core dials IPs
// directly instead of depending on its bootstrap DoH while the main
// TUN is up. Best-effort: unresolved names keep domain+bootstrap.
func (a *App) preResolveDelayServers(nodes []*node.Node, chainFronts map[string][]*node.Node) map[string]string {
	seen := map[string]bool{}
	var targets []*node.Node
	add := func(n *node.Node) {
		if n == nil || seen[n.Name] {
			return
		}
		seen[n.Name] = true
		targets = append(targets, n)
	}
	for _, n := range nodes {
		add(n)
	}
	for _, fronts := range chainFronts {
		for _, f := range fronts {
			add(f)
		}
	}
	serverIP := map[string]string{}
	sem := make(chan struct{}, 8)
	var wg sync.WaitGroup
	var mu sync.Mutex
	for _, n := range targets {
		wg.Add(1)
		go func(n *node.Node) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			if ip, _, err := a.fronts.Resolve(n.Server); err == nil && ip != "" && ip != n.Server {
				mu.Lock()
				serverIP[n.Name] = ip
				mu.Unlock()
			}
		}(n)
	}
	wg.Wait()
	a.mu.Lock()
	a.logLocked(fmt.Sprintf("delay test pre-resolved %d/%d server domains", len(serverIP), len(targets)))
	a.mu.Unlock()
	return serverIP
}

func (a *App) runDelayTest(nodes []*node.Node) []delay.Result {
	failAll := func(msg string) []delay.Result {
		out := make([]delay.Result, 0, len(nodes))
		for _, n := range nodes {
			out = append(out, delay.Result{
				ID: n.ID(), Name: n.Name, DelayMs: -1, Error: msg,
			})
		}
		a.recordDelays(out)
		return out
	}
	if len(nodes) == 0 {
		return []delay.Result{}
	}
	a.mu.Lock()
	delayTestURL := a.settings.DelayTestURL
	timeoutMs := a.settings.LatencyTimeout
	concurrency := a.settings.LatencyConcurrency
	// Chain exit in the test set measures through its checked
	// fronts (real chained delay), never a direct dial to the exit.
	chainFronts := map[string][]*node.Node{}
	// Per-node pre-errors (e.g. all checked fronts are VLESS
	// Encryption): only that exit fails, the rest of the group
	// still measures — failAll here killed the whole group.
	preErr := map[int]string{}
	for i, n := range nodes {
		if len(a.settings.FrontNamesFor(n.Name)) == 0 {
			continue
		}
		fronts, ferr := a.settings.ResolveFronts(a.nodes, n)
		if ferr != nil {
			preErr[i] = ferr.Error()
			continue
		}
		if len(fronts) > 0 {
			chainFronts[n.Name] = fronts
		}
	}
	a.mu.Unlock()

	// Split by Android AUTO caliber: HY2 / QUIC-transport / chain
	// exit go through the core URL test, every other TCP protocol
	// TCP-pings its server. mubox.exe itself is direct-routed in
	// the generated config, so a running TUN cannot capture the
	// ping and distort it (Android dials the physical network).
	var tcpIdx, coreIdx []int
	for i, n := range nodes {
		if _, bad := preErr[i]; bad {
			continue
		}
		needsCore := delay.Classify(delay.Traits{
			Protocol: n.Protocol, Transport: n.Transport,
			HTTPVersion: n.HTTPVersion, Network: n.Network,
			Chain: len(chainFronts[n.Name]) > 0,
		}) == delay.MethodCoreURL
		if needsCore {
			coreIdx = append(coreIdx, i)
		} else {
			tcpIdx = append(tcpIdx, i)
		}
	}
	if len(coreIdx) > 0 && len(tcpIdx) == 0 && !core.New().BuiltIn() {
		return failAll("此构建未包含 sing-box 内核，无法测速")
	}
	// Mixed set without a kernel: TCP-ping nodes still measure,
	// core nodes fail explicitly below.

	serverIP := a.preResolveDelayServers(nodes, chainFronts)

	ctx, cancel := context.WithCancel(context.Background())
	a.mu.Lock()
	a.delayCancel = cancel
	a.mu.Unlock()
	defer func() {
		cancel()
		a.mu.Lock()
		a.delayCancel = nil
		a.mu.Unlock()
	}()

	results := make([]delay.Result, len(nodes))
	var progMu sync.Mutex
	doneCount := 0
	// emit records one finished node and reports unified progress
	// across both phases; count=false for the domain-retry pass so
	// the bar never runs backwards or past total.
	emit := func(r delay.Result, count bool) {
		a.recordDelays([]delay.Result{r})
		progMu.Lock()
		if count && doneCount < len(nodes) {
			doneCount++
		}
		done := doneCount
		progMu.Unlock()
		if a.ctx != nil {
			runtime.EventsEmit(a.ctx, "delay-progress", map[string]any{
				"done": done, "total": len(nodes),
				"id": r.ID, "delayMs": r.DelayMs,
			})
		}
	}

	for i, msg := range preErr {
		r := delay.Result{ID: nodes[i].ID(), Name: nodes[i].Name, DelayMs: -1, Error: msg}
		results[i] = r
		emit(r, true)
	}

	// TCP ping phase (pre-resolved IP when available: resolution
	// is not counted, Android caliber).
	if len(tcpIdx) > 0 {
		targets := make([]delay.TcpTarget, len(tcpIdx))
		for j, i := range tcpIdx {
			host := nodes[i].Server
			if ip := serverIP[nodes[i].Name]; ip != "" {
				host = ip
			}
			targets[j] = delay.TcpTarget{
				ID: nodes[i].ID(), Name: nodes[i].Name,
				Host: host, Port: nodes[i].Port,
			}
		}
		// Hold TCP failures back from progress/UI: each gets one
		// core URL-test retry below (auto judgement fallback), and
		// only the final verdict is emitted/counted.
		tcpResults := delay.TestTcpAll(ctx, targets, concurrency,
			timeoutMs, func(_, _ int, r delay.Result) {
				if r.DelayMs > 0 {
					emit(r, true)
				}
			})
		for j, i := range tcpIdx {
			results[i] = tcpResults[j]
			if tcpResults[j].DelayMs <= 0 &&
				!strings.Contains(tcpResults[j].Error, "已取消") {
				coreIdx = append(coreIdx, i)
			} else if tcpResults[j].DelayMs <= 0 {
				emit(tcpResults[j], true) // cancelled: final
			}
		}
	}

	// Chain exits measure the WHOLE chain (front handshake +
	// exit handshake + TLS to probe): the plain 5s latency
	// timeout cut that off as 503/504 even when every front
	// TCP-pinged at ~60ms (Liu self-built group, 2026-12-23).
	// Floor the core timeout at 15s when any chain exit is in
	// the set; single-node tests keep the configured timeout.
	if len(chainFronts) > 0 && timeoutMs < 15000 {
		timeoutMs = 15000
	}
	// Core URL-test phase (HY2 / QUIC / chain exit only).
	if len(coreIdx) > 0 {
		coreNodes := make([]*node.Node, len(coreIdx))
		for j, i := range coreIdx {
			coreNodes[j] = nodes[i]
		}
		if !core.New().BuiltIn() {
			for _, i := range coreIdx {
				msg := "此构建未包含 sing-box 内核，无法测速"
				if results[i].Error != "" {
					msg = results[i].Error // TCP verdict stands
				}
				r := delay.Result{ID: nodes[i].ID(), Name: nodes[i].Name,
					DelayMs: -1, Error: msg}
				results[i] = r
				emit(r, true)
			}
		} else {
			coreResults, errMsg := a.runDelayCore(ctx, coreNodes,
				chainFronts, serverIP, delayTestURL, timeoutMs,
				concurrency, func(r delay.Result) { emit(r, true) })
			if errMsg != "" {
				for _, i := range coreIdx {
					msg := errMsg
					if results[i].Error != "" {
						msg = results[i].Error + "；内核复测: " + errMsg
					}
					r := delay.Result{ID: nodes[i].ID(),
						Name: nodes[i].Name, DelayMs: -1, Error: msg}
					results[i] = r
					emit(r, true)
				}
			} else {
				for j, i := range coreIdx {
					results[i] = coreResults[j]
				}
				// Domain retry: pinning a pre-resolved IP can break
				// core-tested nodes (CDN edge chosen by a foreign
				// resolver, dead first A record, WS Host routing).
				// Failed pinned nodes get one more pass dialing the
				// domain via bootstrap DNS.
				pinned := make([]bool, len(coreNodes))
				for j, n := range coreNodes {
					if serverIP[n.Name] != "" {
						pinned[j] = true
						continue
					}
					for _, f := range chainFronts[n.Name] {
						if serverIP[f.Name] != "" {
							pinned[j] = true
						}
					}
				}
				if retryIdx := delay.DomainRetryIndexes(coreResults, pinned); len(retryIdx) > 0 {
					retryNodes := make([]*node.Node, 0, len(retryIdx))
					var retryFronts map[string][]*node.Node
					for _, j := range retryIdx {
						retryNodes = append(retryNodes, coreNodes[j])
						if fronts := chainFronts[coreNodes[j].Name]; len(fronts) > 0 {
							if retryFronts == nil {
								retryFronts = map[string][]*node.Node{}
							}
							retryFronts[coreNodes[j].Name] = fronts
						}
					}
					retryResults, retryErr := a.runDelayCore(ctx,
						retryNodes, retryFronts, nil, delayTestURL,
						timeoutMs, concurrency,
						func(r delay.Result) { emit(r, false) })
					recovered := 0
					if retryErr == "" {
						for k, j := range retryIdx {
							if retryResults[k].DelayMs > 0 {
								recovered++
							}
							coreResults[j] = retryResults[k]
							results[coreIdx[j]] = retryResults[k]
						}
					}
					a.mu.Lock()
					a.logLocked(fmt.Sprintf(
						"delay test domain retry: %d pinned failures retried by domain, %d recovered",
						len(retryIdx), recovered))
					a.mu.Unlock()
				}
			}
			// Per-front whole-chain retry: a multi-front exit
			// measures through the selector default (first
			// front); if that front is dead the whole chain
			// showed timeout even though other checked fronts
			// work. Retry each checked front alone (real whole
			// chain each time) until one passes.
			for j, n := range coreNodes {
				fronts := chainFronts[n.Name]
				if len(fronts) < 2 || coreResults[j].DelayMs > 0 {
					continue
				}
				for _, f := range fronts {
					one := map[string][]*node.Node{n.Name: {f}}
					r, rerr := a.runDelayCore(ctx, []*node.Node{n}, one,
						serverIP, delayTestURL, timeoutMs, 1,
						func(res delay.Result) { emit(res, false) })
					if rerr == "" && len(r) == 1 && r[0].DelayMs > 0 {
						coreResults[j] = r[0]
						results[coreIdx[j]] = r[0]
						a.mu.Lock()
						a.logLocked(fmt.Sprintf(
							"delay test chain retry: %s ok via front %s (%dms)",
							n.Name, f.Name, r[0].DelayMs))
						a.mu.Unlock()
						break
					}
				}
			}
		}
	}
	a.mu.Lock()
	a.logLocked(fmt.Sprintf(
		"delay test method: tcp-ping=%d core-url=%d (auto-judged per protocol, TCP failures retried via core)",
		len(tcpIdx), len(coreIdx)))
	a.mu.Unlock()
	a.logDelaySummary(nodes, results)
	a.recordDelays(results)
	return results
}

// runDelayCore runs one throwaway delay-test core pass for the
// core-tested subset (HY2 / QUIC / chain exit). serverIP nil
// means dial server domains via bootstrap DNS. onResult, when
// non-nil, fires once per finished node; the caller owns unified
// progress counting across the TCP-ping and core phases.
func (a *App) runDelayCore(ctx context.Context, nodes []*node.Node,
	chainFronts map[string][]*node.Node, serverIP map[string]string,
	delayTestURL string, timeoutMs, concurrency int,
	onResult func(delay.Result),
) ([]delay.Result, string) {
	engine := core.New()
	a.mu.Lock()
	runningLog := a.settings.RunningLog
	a.mu.Unlock()
	// Delay core logs to its OWN file: sharing core.log meant the
	// main core's next start truncated/overwrote the delay errors,
	// so a self-built chain 503 left no cause in the exported log
	// (Liu log 2026-12-23: only clash_api 503, no kernel error).
	logOutputPath := ""
	if runningLog {
		if p, perr := configFilePath("delay-core.log"); perr == nil {
			logOutputPath = p
			_ = os.MkdirAll(filepath.Dir(p), 0o700)
			_ = os.WriteFile(p, nil, 0o600)
		}
	}
	cfg, tags, err := configgen.GenerateDelayTestWithChainLog(nodes, delayClashPort, delayTestURL, chainFronts, serverIP, logOutputPath)
	if err != nil {
		return nil, err.Error()
	}
	if err := engine.Start(cfg); err != nil {
		return nil, "测速核心启动失败: " + err.Error()
	}
	defer engine.Stop()

	client := &delay.Client{
		BaseURL:           fmt.Sprintf("http://127.0.0.1:%d", delayClashPort),
		TimeoutMsOverride: timeoutMs,
		TestURL:           delayTestURL,
	}
	ready := false
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		resp, herr := (&http.Client{Timeout: time.Second}).Get(
			client.BaseURL + "/proxies")
		if herr == nil {
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				ready = true
				break
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !ready {
		return nil, "测速核心未就绪（clash_api 无响应）"
	}

	refs := make([]delay.TagRef, len(nodes))
	for i, n := range nodes {
		refs[i] = delay.TagRef{ID: n.ID(), Name: n.Name, Tag: tags[i]}
	}
	results := client.TestAll(ctx, refs, concurrency,
		func(_, _ int, r delay.Result) {
			if onResult != nil {
				onResult(r)
			}
		})
	a.logDelayCoreErrors(logOutputPath, results)
	return results, ""
}

// logDelayCoreErrors copies the last kernel ERROR lines from the
// delay core into the running log when any core-tested node
// failed, so the exported log carries the real dial/handshake
// cause instead of only clash_api 503/504. Lines are kernel log
// text (outbound tags, destinations, errors) — no credentials.
func (a *App) logDelayCoreErrors(path string, results []delay.Result) {
	if path == "" {
		return
	}
	failed := false
	for _, r := range results {
		if r.DelayMs <= 0 {
			failed = true
		}
	}
	if !failed {
		return
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return
	}
	if len(data) > 256<<10 {
		data = data[len(data)-(256<<10):]
	}
	var errs []string
	for _, line := range strings.Split(string(data), "\n") {
		if strings.Contains(line, "ERROR") {
			errs = append(errs, strings.TrimSpace(line))
		}
	}
	if len(errs) > 12 {
		errs = errs[len(errs)-12:]
	}
	a.mu.Lock()
	for _, line := range errs {
		a.logLocked("delay core: " + line)
	}
	a.mu.Unlock()
}

// logDelaySummary records per-protocol pass/fail counts and one
// sample error per failing protocol in the running log, so a
// "VLESS all timeout" report carries its cause instead of only
// the timeout label. Node names only, never credentials.
func (a *App) logDelaySummary(nodes []*node.Node, results []delay.Result) {
	type stat struct{ ok, fail int }
	stats := map[string]*stat{}
	var order []string
	sample := map[string]string{}
	for i, r := range results {
		proto := ""
		if i < len(nodes) && nodes[i] != nil {
			proto = nodes[i].Protocol
		}
		st, seen := stats[proto]
		if !seen {
			st = &stat{}
			stats[proto] = st
			order = append(order, proto)
		}
		if r.DelayMs > 0 {
			st.ok++
		} else {
			st.fail++
			if sample[proto] == "" && r.Error != "" {
				sample[proto] = r.Name + ": " + r.Error
			}
		}
	}
	var parts []string
	for _, proto := range order {
		st := stats[proto]
		part := fmt.Sprintf("%s ok=%d fail=%d", proto, st.ok, st.fail)
		if sample[proto] != "" {
			part += " (" + sample[proto] + ")"
		}
		parts = append(parts, part)
	}
	a.mu.Lock()
	a.logLocked("delay test summary: " + strings.Join(parts, "; "))
	a.mu.Unlock()
}

func (a *App) recordDelays(results []delay.Result) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.delays == nil {
		a.delays = map[string]int{}
	}
	for _, r := range results {
		a.delays[r.ID] = r.DelayMs
	}
	a.saveDelaysLocked()
}

// ClearDelays forgets all measured delays （清空延迟） and deletes
// the persisted delays.json so a restart does not resurrect them.
func (a *App) ClearDelays() Status {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.delays = map[string]int{}
	a.clearDelaysFileLocked()
	return a.statusLocked("延迟已清空")
}

// ClearRunningLog truncates the running log file.
func (a *App) ClearRunningLog() string {
	path, err := configFilePath("running.log")
	if err != nil {
		return "清空失败"
	}
	_ = os.MkdirAll(filepath.Dir(path), 0o700)
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		return "清空失败: " + err.Error()
	}
	if corePath, cerr := configFilePath("core.log"); cerr == nil {
		_ = os.WriteFile(corePath, nil, 0o600)
	}
	return "运行日志已清空"
}

// UpdateAllSubscriptions refreshes every enabled subscription group
// （仪表盘底栏 更新订阅）.
func (a *App) UpdateAllSubscriptions() ImportSummary {
	a.mu.Lock()
	var ids []string
	for _, g := range a.groups {
		if g.Kind == group.KindSubscription && g.Enabled {
			ids = append(ids, g.ID)
		}
	}
	a.mu.Unlock()
	if len(ids) == 0 {
		return ImportSummary{Message: "没有可更新的订阅"}
	}
	total := ImportSummary{}
	for _, id := range ids {
		sum := a.UpdateSubscription(id)
		total.Added += sum.Added
		total.Skipped += sum.Skipped
		total.Errors = append(total.Errors, sum.Errors...)
	}
	a.mu.Lock()
	total.Total = len(a.nodes)
	a.mu.Unlock()
	total.Message = fmt.Sprintf("已更新 %d 个订阅", len(ids))
	return total
}
