package main

// Subscription group management and delay testing.
//
// Delay caliber (Liu, 2026-12-23: 所有节点 TCP 测速; Beta3
// 2026-12-25 两段式): pass 1 every node measures a plain TCP
// connect to its own server:port — airport, HY2 and chain-exit
// nodes alike, fast sweep. Pass 2 rescues only pass-1 failures:
// non-HY2 one low-concurrency TCP retry (longer timeout, host
// form swapped IP<->domain), HY2 failures one throwaway-core
// urltest (UDP port may never answer TCP). A chain exit's number
// is still its direct connect, not the whole chained path.

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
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
	nodes   []*node.Node
	skipped int
	errors  []string
	// skippedNodes: unsupported/reminder entries structured by
	// category for the one-line summary fold + log detail.
	skippedNodes []node.SkippedNode
	info         group.UserInfo
	name         string // airport name recognised from response headers
	userAgent    string // UA family that succeeded (log/diagnosis only)
	route        diag.SubscriptionRoute
	// routeMemory: hit|miss|updated vs the group's remembered
	// route, for the subscription updated log line.
	routeMemory string
}

// logSkippedNodes writes the itemised skipped-node detail to the
// running log (searchable "subscription skipped" / "import
// skipped"): one aggregate line plus one line per entry with
// name/category/reason, never credentials or links. The UI
// summary only shows the folded count line. Reminder entries
// (VPN Gate notices) are logged but excluded from the fold count.
func (a *App) logSkippedNodes(prefix, groupName string, skipped []node.SkippedNode) {
	if len(skipped) == 0 {
		return
	}
	reminders := 0
	for _, sn := range skipped {
		if sn.Category == "reminder" {
			reminders++
		}
	}
	a.appendLogLine(fmt.Sprintf("%s skipped group=%s count=%d reminder=%d summary=%s",
		prefix, groupName, len(skipped)-reminders, reminders,
		node.SkippedSummaryLine(skipped)))
	for _, sn := range skipped {
		a.appendLogLine(fmt.Sprintf("%s skipped group=%s category=%s name=%s reason=%s",
			prefix, groupName, sn.Category, sn.Name, sn.Reason))
	}
}

// fetchSubscription downloads and parses one subscription.
// Route order (diag.FetchSubscriptionRouted): direct -> DoH
// direct (panel domain resolved via Ali/Cloudflare DoH, dialled
// direct with original SNI/Host) -> mixed-inbound proxy, the
// last only while the engine is running. Beta1 used system DNS
// direct only: disconnected, panel domains that fail system
// resolution made update silently do nothing (Liu device
// evidence); connected, TUN remote DoH masked it. The
// subscription timeout setting is the total budget across
// routes (40/30/30 split inside diag).
//
// UA rotation aligned with Android: panels/WAFs 403 unknown
// UAs. If no route/UA yields nodes the fetch errors and callers
// keep the existing group untouched — an update must never
// wipe a group to zero. Errors never embed the subscription
// URL or its query token.
// rememberedRoute returns the stored last-successful fetch
// route for the subscription group with this URL, if any.
func (a *App) rememberedRoute(rawURL string) diag.SubscriptionRoute {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, g := range a.groups {
		if g.Kind == group.KindSubscription && g.URL == rawURL {
			return diag.SubscriptionRoute(g.LastRoute)
		}
	}
	return ""
}

func (a *App) fetchSubscription(rawURL string, preferred diag.SubscriptionRoute) (*fetchedSub, error) {
	a.mu.Lock()
	timeoutSec := a.settings.SubUpdateTimeoutSec
	proxyEnabled := a.engine.Running()
	proxyPort := a.settings.ProxyPort
	a.mu.Unlock()
	if timeoutSec <= 0 {
		timeoutSec = 20
	}
	timeout := time.Duration(timeoutSec) * time.Second
	var res node.ImportResult
	result, err := diag.FetchSubscriptionRouted(rawURL, diag.SubscriptionFetchOptions{
		Timeout:        timeout,
		ProxyEnabled:   proxyEnabled,
		ProxyPort:      proxyPort,
		PreferredRoute: preferred,
	}, func(b []byte) bool {
		res = node.ParseImport(string(b))
		return len(res.Nodes) > 0
	})
	if err != nil {
		return nil, err
	}
	defer result.Close()
	body, header, ua := result.Body, result.Header, result.UA
	info := group.ParseUserInfo(header.Get("subscription-userinfo"))
	info = group.MergeInfo(info, group.ParseInfoFromBody(body))
	if info.Total == 0 && info.Expire == 0 {
		// Traffic/expiry still missing: peek at the remaining UA
		// families on the SAME route for the header only. Peek
		// merges info exclusively (group.MergePeekUserInfo takes
		// no node list): Beta1 replaced the node set when a peek
		// parsed at least as many nodes, which could swap fresh
		// nodes back to another UA family's stale cached format.
		userAgents := diag.SubscriptionUserAgents(time.Now())
		if len(userAgents) > diag.MaxSubscriptionUAAttempts {
			userAgents = userAgents[:diag.MaxSubscriptionUAAttempts]
		}
		peekTimeout := timeout / 3
		if peekTimeout > 5*time.Second {
			peekTimeout = 5 * time.Second
		}
		if peekTimeout < time.Second {
			peekTimeout = time.Second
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
			ctx, cancel := context.WithTimeout(context.Background(), peekTimeout)
			b2, h2, err2 := diag.FetchSubscriptionBodyWithClient(ctx, result.Client, rawURL, ua2)
			cancel()
			if err2 != nil {
				continue
			}
			merged := group.MergePeekUserInfo(info, h2, b2)
			if merged.Total > 0 || merged.Expire > 0 {
				info = merged
				break
			}
		}
	}
	// Recognised airport name only: ProfileName's host fallback is
	// cleared here so saving can prefer an existing group
	// name over the bare domain (user name > recognised > existing
	// > host).
	recognised := group.ProfileName(header, rawURL)
	if u, uerr := url.Parse(rawURL); uerr == nil && recognised == u.Hostname() {
		recognised = ""
	}
	return &fetchedSub{
		nodes: res.Nodes, skipped: res.Skipped, errors: res.Errors,
		skippedNodes: res.SkippedNodes,
		info:         info, name: recognised, userAgent: ua, route: result.Route,
		routeMemory: result.MemoryOutcome(),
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
	SkippedLine         string   `json:"skippedLine,omitempty"`
	Existing            bool     `json:"existing"`
	ExistingGroupID     string   `json:"existingGroupId"` // same-URL group, dialog default target
	DNSPreResolve       bool     `json:"dnsPreResolve"`   // checkbox initial state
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
	fetched, err := a.fetchSubscription(rawURL, a.rememberedRoute(rawURL))
	if err != nil {
		return ImportPreview{Errors: []string{err.Error()}}
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.ensureManualLocked()
	existingName, existing, existingID := "", false, ""
	opts := subscriptionOptions{preResolve: true, server: group.PreResolveCloudflare}
	for _, g := range a.groups {
		if g.Kind == group.KindSubscription && g.URL == rawURL {
			existingName, existing, existingID = g.Name, true, g.ID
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
		Errors: fetched.errors, SkippedLine: node.SkippedSummaryLine(fetched.skippedNodes),
		Existing: existing, ExistingGroupID: existingID, DNSPreResolve: opts.preResolve,
		AutoUpdate: opts.autoUpdate, DNSPreResolveServer: opts.server, DNSOverride: opts.dnsOverride,
	}
}

// reorderGroupsByIDs returns groups in the requested id order;
// unknown ids are ignored and groups missing from ids keep their
// relative order at the end (forward-compatible with stale UIs).
func reorderGroupsByIDs(groups []group.Group, ids []string) []group.Group {
	byID := make(map[string]group.Group, len(groups))
	for _, g := range groups {
		byID[g.ID] = g
	}
	out := make([]group.Group, 0, len(groups))
	seen := make(map[string]bool, len(ids))
	for _, id := range ids {
		if g, ok := byID[id]; ok && !seen[id] {
			out = append(out, g)
			seen[id] = true
		}
	}
	for _, g := range groups {
		if !seen[g.ID] {
			out = append(out, g)
		}
	}
	return out
}

// ReorderGroups persists the user's capsule drag order. Group order
// is the a.groups slice order, saved in nodes.json and restored on
// startup, so the new order survives restarts.
func (a *App) ReorderGroups(ids []string) Status {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.ensureManualLocked()
	a.groups = reorderGroupsByIDs(a.groups, ids)
	a.saveNodesLocked()
	return a.statusLocked("")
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
		// Persist: groups + node Source live in nodes.json; a
		// rename that only changed memory reverted on restart.
		a.saveNodesLocked()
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
		if line := node.SkippedSummaryLine(res.SkippedNodes); line != "" {
			msg += "；" + line
		}
		a.logSkippedNodes("import", "", res.SkippedNodes)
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
		SkippedLine:   node.SkippedSummaryLine(res.SkippedNodes),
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
	sum := a.saveSubscriptionToLocked(pending.name, pending.rawURL, pending.fetched, &opts,
		strings.TrimSpace(targetGroupID), strings.TrimSpace(newGroupName))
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

// saveSubscriptionLocked persists a fetched subscription. A non-nil
// opts is the explicit pre-save options-dialog choice and is
// stored on the group; nil preserves the existing/default state.
// Caller holds a.mu.
func (a *App) saveSubscriptionLocked(name, rawURL string, fetched *fetchedSub, opts *subscriptionOptions) ImportSummary {
	return a.saveSubscriptionToLocked(name, rawURL, fetched, opts, "", "")
}

// saveSubscriptionToLocked honours the confirm dialog's target-group
// choice: newGroupName forces a fresh subscription group with that
// name; targetID lands the nodes in the chosen existing group (a
// subscription group is updated in place and takes over the URL, a
// manual/custom group just receives the nodes merged in, keeping its
// identity); neither keeps the legacy same-URL-or-create behaviour.
func (a *App) saveSubscriptionToLocked(name, rawURL string, fetched *fetchedSub, opts *subscriptionOptions, targetID, newGroupName string) ImportSummary {
	a.ensureManualLocked()
	var g *group.Group
	created := false
	if newGroupName != "" {
		ng := group.Group{
			ID: group.NewID(), Name: newGroupName, Kind: group.KindSubscription,
			URL: rawURL, Enabled: true,
		}
		a.groups = append(a.groups, ng)
		g = &a.groups[len(a.groups)-1]
		created = true
	} else if targetID != "" {
		for i := range a.groups {
			if a.groups[i].ID == targetID {
				g = &a.groups[i]
				break
			}
		}
		if g == nil {
			return ImportSummary{Errors: []string{"目标分组不存在，请重新选择分组"}}
		}
		if g.Kind != group.KindSubscription {
			// Manual/custom target: merge nodes in, never convert the
			// group or drop its existing nodes.
			if opts != nil {
				g.SetPreResolveEnabled(opts.preResolve)
				g.DNSPreResolveServer = group.NormalizePreResolveServer(opts.server)
				g.SetDNSOverride(opts.dnsOverride)
			}
			added := 0
			for _, n := range fetched.nodes {
				n.GroupID = g.ID
				n.Source = g.Name
				if !a.nodeExistsLocked(n.ID(), g.ID) {
					a.nodes = append(a.nodes, n)
					added++
				}
			}
			a.saveNodesLocked()
			if g.PreResolveEnabled() {
				go a.preResolveGroup(g.ID)
			}
			a.logSkippedNodes("subscription", g.Name, fetched.skippedNodes)
			return ImportSummary{
				Added: added, Skipped: fetched.skipped + (len(fetched.nodes) - added),
				Errors: fetched.errors, Total: len(a.nodes),
				Message:      fmt.Sprintf("导入完成：成功 %d 个节点到分组「%s」", added, g.Name),
				SkippedLine:  node.SkippedSummaryLine(fetched.skippedNodes),
				skippedNodes: fetched.skippedNodes,
			}
		}
		g.URL = rawURL
		g.Enabled = true
	} else {
		for i := range a.groups {
			if a.groups[i].Kind == group.KindSubscription && a.groups[i].URL == rawURL {
				g = &a.groups[i]
				break
			}
		}
		if g == nil {
			ng := group.Group{
				ID: group.NewID(), Kind: group.KindSubscription,
				URL: rawURL, Enabled: true,
			}
			a.groups = append(a.groups, ng)
			g = &a.groups[len(a.groups)-1]
			created = true
		}
	}
	if newGroupName == "" {
		g.Name = subscriptionDisplayName(name, fetched, g.Name, rawURL)
	}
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
	g.LastRoute = string(fetched.route) // route memory: latest success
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
	a.logSkippedNodes("subscription", g.Name, fetched.skippedNodes)
	return ImportSummary{
		Added: len(fetched.nodes), Skipped: fetched.skipped,
		Errors: fetched.errors, Total: len(a.nodes), Message: verb,
		SkippedLine:  node.SkippedSummaryLine(fetched.skippedNodes),
		skippedNodes: fetched.skippedNodes,
	}
}

// UpdateSubscription re-downloads one subscription group, replacing
// only its nodes. The selected node is preserved by fingerprint;
// if it disappeared the selection is cleared with an explicit
// message. Every outcome leaves one log line (appendLogLine, so
// it lands even with the running-log switch off — Beta1 failures
// were invisible in both UI and log):
//
//	subscription updated group=<name> route=direct|doh-direct|proxy route_memory=hit|miss|updated nodes=N changed=true|false chain_fronts_kept=x/y
//	subscription update failed group=<name> err=<category>: <route failures>
//
// The subscription URL and its query token are never logged.
// tryBeginSubUpdate claims the per-group single-flight gate;
// false means an update for this group is already in flight.
func (a *App) tryBeginSubUpdate(id string) bool {
	a.subUpdateMu.Lock()
	defer a.subUpdateMu.Unlock()
	if a.subUpdating == nil {
		a.subUpdating = map[string]bool{}
	}
	if a.subUpdating[id] {
		return false
	}
	a.subUpdating[id] = true
	return true
}

func (a *App) endSubUpdate(id string) {
	a.subUpdateMu.Lock()
	defer a.subUpdateMu.Unlock()
	delete(a.subUpdating, id)
}

func (a *App) UpdateSubscription(id string) ImportSummary {
	// Per-group single-flight: a manual update, UpdateAll and
	// the background auto-update racing the same group would
	// fetch twice and the staler writeback could win.
	if !a.tryBeginSubUpdate(id) {
		line := "该订阅正在更新中，请稍候再试"
		return ImportSummary{Errors: []string{line}, Details: []string{line}}
	}
	defer a.endSubUpdate(id)
	a.mu.Lock()
	g, ok := a.groupByIDLocked(id)
	var oldNodes []*node.Node
	if ok {
		for _, n := range a.nodes {
			if n.GroupID == id {
				oldNodes = append(oldNodes, n)
			}
		}
	}
	a.mu.Unlock()
	if !ok || g.Kind != group.KindSubscription {
		return ImportSummary{Errors: []string{"订阅分组不存在"}}
	}
	fetched, err := a.fetchSubscription(g.URL, diag.SubscriptionRoute(g.LastRoute))
	if err != nil {
		a.appendLogLine(fmt.Sprintf("subscription update failed group=%s err=%s: %s",
			g.Name, diag.ClassifySubscriptionError(err), err.Error()))
		line := "订阅「" + g.Name + "」更新失败：" + err.Error()
		return ImportSummary{Errors: []string{line}, Details: []string{line}}
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	for i := range a.groups {
		if a.groups[i].ID == id {
			// The URL may have been edited while the fetch was
			// in flight; writing nodes fetched from the old URL
			// into the edited group would silently mix panels.
			if a.groups[i].URL != g.URL {
				a.appendLogLine(fmt.Sprintf(
					"subscription update discarded group=%s reason=url_changed_during_fetch",
					a.groups[i].Name))
				line := "订阅「" + a.groups[i].Name + "」地址已在更新期间变更，已放弃本次拉取结果，请重新更新"
				return ImportSummary{Errors: []string{line}, Details: []string{line}}
			}
			// Re-read the group's current nodes under the lock:
			// the pre-fetch snapshot may be stale if nodes were
			// edited while the fetch was in flight. Diff and
			// pairing must describe the actual replacement.
			oldNodes = oldNodes[:0]
			for _, n := range a.nodes {
				if n.GroupID == id {
					oldNodes = append(oldNodes, n)
				}
			}
			changed := node.FingerprintSetChanged(oldNodes, fetched.nodes)
			diff := node.DiffSubscription(oldNodes, dedupeFetchedNodes(fetched.nodes))
			msg := a.replaceGroupNodesPairedLocked(&a.groups[i], fetched, diff.Pairing)
			a.groups[i].LastRoute = string(fetched.route)
			// Anti-breakage migration: nodes whose parameters
			// changed (new fingerprint) but paired unambiguously
			// carry every stored reference to the successor, so
			// checked chain fronts survive an airport rotating
			// ports/UUIDs. Unpaired references stay verbatim and
			// surface as stale below — never guessed.
			pairingIDs := make(map[string]string, len(diff.Pairing))
			for oldID, successor := range diff.Pairing {
				pairingIDs[oldID] = successor.ID()
				// The old delay measured the old parameters;
				// keeping it would fake a tested node. Delete
				// it so the successor shows as untested.
				if _, ok := a.delays[oldID]; ok {
					delete(a.delays, oldID)
					defer a.saveDelaysLocked()
				}
			}
			migrated := a.settings.MigrateRefsByPairing(pairingIDs, diff.Renames)
			// Fingerprint refs survive renames; migrate any
			// legacy name/ID refs and report 勾选保留数.
			_, kept, total := a.settings.MigrateChainFrontRefs(a.nodes)
			a.saveSettingsLocked()
			a.appendLogLine(fmt.Sprintf(
				"subscription updated group=%s route=%s route_memory=%s nodes=%d changed=%v chain_fronts_kept=%d/%d added=%d removed=%d renamed=%d param_changed=%d migrated_refs=%d",
				a.groups[i].Name, fetched.route, fetched.routeMemory, len(fetched.nodes), changed, kept, total,
				len(diff.Added), len(diff.Removed), len(diff.Renamed), len(diff.ParamChanged), migrated))
			a.saveNodesLocked()
			go a.preResolveGroup(id) // DNS 预解析 after subscription update
			changeText := "内容无变化"
			if changed {
				changeText = "内容有变化"
			}
			line := fmt.Sprintf("订阅「%s」已更新：%d 个节点（%s拉取，%s）",
				a.groups[i].Name, len(fetched.nodes), fetched.route.Label(), changeText)
			details := []string{line}
			if diffLine := subDiffSummaryLine(diff, migrated); diffLine != "" {
				details = append(details, diffLine)
			}
			m := line
			if msg != "" {
				m += "；" + msg
			}
			// Beta3: checked fronts invalidated by this update
			// (kept<total, Liu log 40/41) must be visible in the
			// summary dialog and log with their exit — never
			// silently dropped. Refs are fingerprint IDs/names,
			// no credentials.
			if missing := a.settings.MissingChainFrontRefs(a.nodes); len(missing) > 0 {
				exits := []string{}
				seenExit := map[string]bool{}
				parts := []string{}
				for _, mf := range missing {
					if mf.Exit != "" && !seenExit[mf.Exit] {
						seenExit[mf.Exit] = true
						exits = append(exits, mf.Exit)
					}
					part := mf.Ref
					if mf.Exit != "" {
						part = mf.Exit + " → " + mf.Ref
					}
					if mf.Combo != "" {
						part += "（组合「" + mf.Combo + "」）"
					}
					parts = append(parts, part)
				}
				warn := fmt.Sprintf("⚠ %d 个已勾选前置已失效（出口：%s），请在出口的链式前置中重新选择；失效引用不会被自动删除",
					len(missing), strings.Join(exits, "、"))
				details = append(details, warn)
				m += "；" + warn
				a.appendLogLine(fmt.Sprintf(
					"subscription chain fronts missing group=%s count=%d refs=%s",
					a.groups[i].Name, len(missing), strings.Join(parts, ",")))
			}
			a.logSkippedNodes("subscription", a.groups[i].Name, fetched.skippedNodes)
			return ImportSummary{
				Added: len(fetched.nodes), Skipped: fetched.skipped,
				Errors: fetched.errors, Total: len(a.nodes), Message: m,
				Details:      details,
				SkippedLine:  node.SkippedSummaryLine(fetched.skippedNodes),
				skippedNodes: fetched.skippedNodes,
			}
		}
	}
	return ImportSummary{Errors: []string{"订阅分组不存在"}}
}

// dedupeFetchedNodes drops duplicate fingerprints (first wins),
// mirroring replaceGroupNodesLocked, so diff counts describe the
// node set that will actually be stored.
func dedupeFetchedNodes(nodes []*node.Node) []*node.Node {
	seen := map[string]bool{}
	out := make([]*node.Node, 0, len(nodes))
	for _, n := range nodes {
		if n == nil || seen[n.ID()] {
			continue
		}
		seen[n.ID()] = true
		out = append(out, n)
	}
	return out
}

// subDiffSummaryLine renders the change summary for the update
// dialog: counts first, then capped name lists for removals and
// parameter changes. Field names only — never parameter values or
// credentials. Empty when nothing changed (the main line already
// says 内容无变化）.
func subDiffSummaryLine(diff node.SubDiff, migrated int) string {
	if !diff.Changed() {
		return ""
	}
	parts := []string{}
	if len(diff.Added) > 0 {
		parts = append(parts, fmt.Sprintf("新增 %d", len(diff.Added)))
	}
	if len(diff.Removed) > 0 {
		parts = append(parts, fmt.Sprintf("删除 %d（%s）",
			len(diff.Removed), cappedChangeNames(diff.Removed, 5)))
	}
	if len(diff.Renamed) > 0 {
		parts = append(parts, fmt.Sprintf("改名 %d", len(diff.Renamed)))
	}
	if len(diff.ParamChanged) > 0 {
		parts = append(parts, fmt.Sprintf("参数变更 %d（%s）",
			len(diff.ParamChanged), cappedParamChanges(diff.ParamChanged, 5)))
	}
	if diff.Kept > 0 {
		parts = append(parts, fmt.Sprintf("未变 %d", diff.Kept))
	}
	line := "变更摘要：" + strings.Join(parts, " · ")
	if migrated > 0 {
		line += fmt.Sprintf("；已迁移引用 %d 处，勾选前置不断链", migrated)
	}
	return line
}

func cappedChangeNames(changes []node.NodeChange, max int) string {
	names := make([]string, 0, len(changes))
	for _, c := range changes {
		names = append(names, c.Name)
	}
	if len(names) > max {
		return strings.Join(names[:max], "、") +
			fmt.Sprintf(" 等 %d 个", len(names))
	}
	return strings.Join(names, "、")
}

func cappedParamChanges(changes []node.NodeChange, max int) string {
	items := make([]string, 0, len(changes))
	for _, c := range changes {
		item := c.Name
		if len(c.Fields) > 0 {
			item += " 改 " + strings.Join(c.Fields, "/")
		}
		items = append(items, item)
	}
	if len(items) > max {
		return strings.Join(items[:max], "、") +
			fmt.Sprintf(" 等 %d 个", len(items))
	}
	return strings.Join(items, "、")
}

// replaceGroupNodesLocked swaps a group's nodes for freshly fetched
// ones, preserving the selected node by name. Returns a warning when
// the previously selected node vanished.
func (a *App) replaceGroupNodesLocked(g *group.Group, fetched *fetchedSub) string {
	return a.replaceGroupNodesPairedLocked(g, fetched, nil)
}

// replaceGroupNodesPairedLocked is replaceGroupNodesLocked plus the
// subscription pairing: a selected node whose parameters changed
// (new fingerprint, maybe new name) is restored to its successor
// instead of being reported vanished.
func (a *App) replaceGroupNodesPairedLocked(g *group.Group, fetched *fetchedSub, pairing map[string]*node.Node) string {
	selectedName := ""
	selectedID := ""
	selectedInGroup := false
	if a.selected >= 0 && a.selected < len(a.nodes) {
		selectedName = a.nodes[a.selected].Name
		selectedID = a.nodes[a.selected].ID()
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
	// subscription-userinfo is route/UA/format dependent: the same
	// panel may omit the header (and embed no info nodes) on the
	// fetch that succeeds for nodes. Zero there means "not
	// reported", not "quota reset to zero" — overwriting wiped the
	// stored traffic/expiry and the node page head lost its
	// 已用/总量/剩余/到期 line (Liu Beta1/2: only 良心云·订阅 left,
	// traffic visible nowhere on the node page). Merge instead:
	// a reported Total makes upload/download/total authoritative
	// (including a genuine used=0 after a cycle reset), a reported
	// Expire updates expiry; missing parts keep the previous
	// panel-reported values until a fetch reports fresh ones.
	if fetched.info.Total > 0 {
		g.Upload, g.Download, g.Total = fetched.info.Upload, fetched.info.Download, fetched.info.Total
	} else if g.Total > 0 {
		a.appendLogLine(fmt.Sprintf(
			"subscription userinfo missing group=%s kept previous traffic total=%d", g.Name, g.Total))
	}
	if fetched.info.Expire > 0 {
		g.Expire = fetched.info.Expire
	}
	// Restore selection by fingerprint first (rename-proof),
	// then by pairing successor (parameter change), then by name
	// (same group first, then anywhere).
	selectedPaired := false
	a.selected = -1
	if successor, ok := pairing[selectedID]; ok && successor != nil {
		for i, n := range a.nodes {
			if n.ID() == successor.ID() && n.GroupID == g.ID {
				a.selected = i
				selectedPaired = true
				break
			}
		}
	}
	if a.selected < 0 {
		for i, n := range a.nodes {
			if selectedID != "" && n.ID() == selectedID && n.GroupID == g.ID {
				a.selected = i
				break
			}
		}
	}
	if a.selected < 0 {
		for i, n := range a.nodes {
			if selectedID != "" && n.ID() == selectedID {
				a.selected = i
				break
			}
		}
	}
	if a.selected < 0 {
		for i, n := range a.nodes {
			if n.Name == selectedName && n.GroupID == g.ID {
				a.selected = i
				break
			}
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
	if selectedInGroup && !selectedPaired && !group.PreserveSelection(selectedName, fetched.nodes) {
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
			if strings.TrimSpace(rawURL) != "" &&
				strings.TrimSpace(rawURL) != a.groups[i].URL {
				a.groups[i].URL = strings.TrimSpace(rawURL)
				a.groups[i].LastRoute = "" // new panel: relearn route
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
	// Legacy fingerprint (pre-1.0.2 sha256(Raw)) still resolves.
	for i, n := range a.nodes {
		if id != "" && n.LegacyID() == id {
			return i
		}
	}
	return -1
}

// MergedGroupID is the virtual 合并机场 group: every subscription
// group's nodes pooled for display/test/fastest. It is never a
// stored group; manual/self-built nodes (e.g. the UK exit) are
// excluded, disabled groups stay excluded.
const MergedGroupID = "__merged__"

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

// snapshotNodes deep-copies nodes (JSON round-trip: every Node
// field is exported) so a delay test measures the nodes as they
// were when it started — a concurrent subscription update /
// edit mutating the live nodes cannot change targets mid-test
// or race the test goroutines. Caller holds a.mu.
func snapshotNodes(nodes []*node.Node) []*node.Node {
	out := make([]*node.Node, 0, len(nodes))
	for _, n := range nodes {
		if n == nil {
			continue
		}
		data, err := json.Marshal(n)
		if err != nil {
			cp := *n
			out = append(out, &cp)
			continue
		}
		var cp node.Node
		if json.Unmarshal(data, &cp) != nil {
			shallow := *n
			out = append(out, &shallow)
			continue
		}
		out = append(out, &cp)
	}
	return out
}

// allocateFreeLoopbackPort reserves-then-releases an ephemeral
// loopback port for the throwaway delay core, so it never
// collides with a leftover/concurrent core on a fixed port.
// The tiny TOCTOU window is covered by runDelayCore retrying
// engine start on a fresh port.
func allocateFreeLoopbackPort() (int, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port, nil
}

// nodesInGroupLocked returns enabled nodes of one group only.
// Manual group id "manual" also covers legacy nodes with empty
// GroupID. Empty groupID = all groups (compat).
func (a *App) nodesInGroupLocked(groupID string) []*node.Node {
	var nodes []*node.Node
	seenMerged := map[string]bool{}
	for _, n := range a.nodes {
		if a.nodeDisabledLocked(n) {
			continue
		}
		if groupID == MergedGroupID {
			g, ok := a.groupByIDLocked(n.GroupID)
			if !ok || g.Kind != group.KindSubscription {
				continue
			}
			// Same node listed by two airports shares one
			// fingerprint: test/pick it once. Display keeps
			// both cards (source label tells them apart).
			if seenMerged[n.ID()] {
				continue
			}
			seenMerged[n.ID()] = true
			nodes = append(nodes, n)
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
	nodes = snapshotNodes(nodes)
	a.mu.Unlock()
	return a.runDelayTest(nodes)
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
func (a *App) preResolveDelayServersCtx(ctx context.Context, nodes []*node.Node, chainFronts map[string][]*node.Node) map[string]string {
	seen := map[string]bool{}
	var targets []*node.Node
	add := func(n *node.Node) {
		if n == nil || seen[n.Server] {
			return
		}
		seen[n.Server] = true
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
	sem := make(chan struct{}, 32)
	var wg sync.WaitGroup
	var mu sync.Mutex
	for _, n := range targets {
		wg.Add(1)
		go func(n *node.Node) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				return
			}
			defer func() { <-sem }()
			if ctx.Err() != nil {
				return
			}
			if ip, stale, err := a.fronts.Resolve(n.Server); err == nil && !stale && ip != "" && ip != n.Server {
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
	if len(nodes) == 0 {
		return []delay.Result{}
	}
	// Single-flight: a second concurrent test would overwrite
	// delayCancel, double-emit progress and race recordDelays.
	// Reject it explicitly (results are NOT recorded, so stored
	// delays survive) instead of queueing a stale test behind
	// the running one.
	if !a.delayRunMu.TryLock() {
		results := make([]delay.Result, len(nodes))
		for i, n := range nodes {
			results[i] = delay.Result{ID: n.ID(), Name: n.Name, DelayMs: -1,
				Error: "已有测速正在进行，请等待完成或先取消"}
		}
		return results
	}
	defer a.delayRunMu.Unlock()
	a.mu.Lock()
	timeoutMs := a.settings.LatencyTimeout
	concurrency := a.settings.LatencyConcurrency
	delayTestURL := a.settings.DelayTestURL
	a.mu.Unlock()
	// Liu 2026-12-23: 所有节点 TCP 测速 — pass 1 every node
	// (airport, HY2, chain exit alike) measures a plain TCP
	// connect to its own server:port. TCP connects are cheap, so
	// concurrency floors at 50 and the per-node timeout caps at
	// 3s; user settings above the floor still win. Beta3 pass 2
	// (below) only rescues pass-1 failures, so the sweep stays
	// fast and zero failures means zero extra time.
	if concurrency < 50 {
		concurrency = 50
	}
	if timeoutMs <= 0 || timeoutMs > 3000 {
		timeoutMs = 3000
	}
	// Arm cancellation BEFORE pre-resolution: resolving dozens
	// of server domains can take seconds, and a cancel pressed
	// in that window used to do nothing because delayCancel was
	// only set afterwards (Liu: 分组测速取消按钮).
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
	serverIP := a.preResolveDelayServersCtx(ctx, nodes, nil)
	if ctx.Err() != nil {
		a.mu.Lock()
		a.logLocked("delay test cancelled during pre-resolve")
		a.mu.Unlock()
		results := make([]delay.Result, len(nodes))
		for i, n := range nodes {
			results[i] = delay.Result{ID: n.ID(), Name: n.Name, DelayMs: -1, Error: "已取消", ErrKind: delay.ErrKindCancelled}
		}
		return results
	}
	targets := make([]delay.TcpTarget, len(nodes))
	usedPreIP := make([]bool, len(nodes))
	for i, n := range nodes {
		host := n.Server
		if ip := serverIP[n.Name]; ip != "" {
			host = ip
			usedPreIP[i] = true
		}
		targets[i] = delay.TcpTarget{ID: n.ID(), Name: n.Name, Host: host, Port: n.Port}
	}
	// emitResult mirrors one finished node into memory + UI.
	// Memory only per node; one disk save at the end (per-node
	// delays.json writes slowed big groups).
	emitResult := func(done, total int, r delay.Result) {
		// Cancelled rows never write the delay table: the
		// previous stored delay/evidence survives a cancel.
		if r.ErrKind != delay.ErrKindCancelled {
			a.mu.Lock()
			if a.delays == nil {
				a.delays = map[string]int{}
			}
			a.delays[r.ID] = r.DelayMs
			a.mu.Unlock()
		}
		if a.ctx != nil {
			runtime.EventsEmit(a.ctx, "delay-progress", map[string]any{
				"done": done, "total": total,
				"id": r.ID, "delayMs": r.DelayMs,
			})
		}
	}
	results := delay.TestTcpAll(ctx, targets, concurrency, timeoutMs,
		func(done, _ int, r delay.Result) {
			emitResult(done, len(nodes), r)
		})

	// Pass 2 (Beta3): rescue pass-1 failures only. Non-HY2 get
	// one TCP retry at concurrency 10 / 3000ms with the host form
	// swapped (pre-resolved IP <-> domain); HY2 failures get one
	// throwaway-core urltest at concurrency 5 / 5000ms (real QUIC
	// path — a UDP port may never answer TCP). Worst-case extra
	// wall time is delay.RetryWorstCaseSeconds; zero failures
	// skip both batches entirely. Cancel (ctx) covers both
	// batches and never overwrites a success (MergeRetryResults).
	protocols := make([]string, len(nodes))
	for i, n := range nodes {
		protocols[i] = n.Protocol
	}
	plan := delay.PlanRetry(protocols, results)
	rescued := 0
	retryTotal := len(plan.TCPIndexes) + len(plan.CoreIndexes)
	if retryTotal > 0 && ctx.Err() == nil {
		retryDone := 0
		emitRetry := func(r delay.Result) {
			retryDone++
			emitResult(len(nodes)+retryDone, len(nodes)+retryTotal, r)
		}
		if len(plan.TCPIndexes) > 0 {
			retryTargets := make([]delay.TcpTarget, len(plan.TCPIndexes))
			for k, idx := range plan.TCPIndexes {
				n := nodes[idx]
				retryTargets[k] = delay.TcpTarget{
					ID: n.ID(), Name: n.Name, Port: n.Port,
					Host: delay.RetryHost(n.Server, serverIP[n.Name], usedPreIP[idx]),
				}
			}
			retryResults := delay.TestTcpAll(ctx, retryTargets, 10, 3000,
				func(_, _ int, r delay.Result) { emitRetry(r) })
			var n int
			results, n = delay.MergeRetryResults(results, plan.TCPIndexes, retryResults)
			rescued += n
		}
		if len(plan.CoreIndexes) > 0 && ctx.Err() == nil {
			hy2Nodes := make([]*node.Node, len(plan.CoreIndexes))
			for k, idx := range plan.CoreIndexes {
				hy2Nodes[k] = nodes[idx]
			}
			coreResults, coreErr := a.runDelayCore(ctx, hy2Nodes, nil, serverIP,
				delayTestURL, 5000, 5, emitRetry)
			if coreErr != "" {
				// Core could not run: keep pass-1 failures as-is,
				// log why instead of silently calling HY2 dead.
				a.mu.Lock()
				a.logLocked("delay test HY2 core retry unavailable: " + coreErr)
				a.mu.Unlock()
				for range plan.CoreIndexes {
					retryDone++
				}
			} else {
				var n int
				results, n = delay.MergeRetryResults(results, plan.CoreIndexes, coreResults)
				rescued += n
			}
		}
	}
	a.mu.Lock()
	a.logLocked(fmt.Sprintf(
		"delay test method: tcp-ping=%d (concurrency=%d timeout=%dms) retry=%d (concurrency=10 timeout=3000ms) core-url=%d (HY2 concurrency=5 timeout=5000ms) rescued=%d",
		len(nodes), concurrency, timeoutMs,
		len(plan.TCPIndexes), len(plan.CoreIndexes), rescued))
	a.mu.Unlock()
	a.logDelaySummary(nodes, results, rescued)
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
	// Fresh secret per throwaway core: its clash_api requires
	// the Bearer token, like the main core's.
	secret, serr := newClashSecret()
	if serr != nil {
		return nil, "生成测速核心密钥失败: " + serr.Error()
	}
	// Dynamic clash+mixed ports (never the old fixed
	// 19090/19091): a leftover core or another app holding the
	// fixed port used to fail every HY2 rescue. Start is
	// retried on fresh ports to cover the allocate-then-bind
	// race.
	var engine core.Engine
	var tags []string
	var clashPort int
	var startErr error
	for attempt := 0; attempt < 3; attempt++ {
		var mixedPort int
		clashPort, startErr = allocateFreeLoopbackPort()
		if startErr != nil {
			break
		}
		mixedPort, startErr = allocateFreeLoopbackPort()
		if startErr != nil {
			break
		}
		if mixedPort == clashPort {
			continue
		}
		var cfg []byte
		cfg, tags, startErr = configgen.GenerateDelayTestWithChainLogSecret(
			nodes, clashPort, mixedPort, delayTestURL, chainFronts, serverIP, logOutputPath, secret)
		if startErr != nil {
			return nil, startErr.Error()
		}
		engine = core.New()
		if startErr = engine.Start(cfg); startErr == nil {
			break
		}
		_ = engine.Stop()
		engine = nil
	}
	if engine == nil {
		if startErr == nil {
			startErr = fmt.Errorf("无法分配测速端口")
		}
		return nil, "测速核心启动失败: " + startErr.Error()
	}
	defer engine.Stop()

	client := &delay.Client{
		BaseURL:           fmt.Sprintf("http://127.0.0.1:%d", clashPort),
		Secret:            secret,
		TimeoutMsOverride: timeoutMs,
		TestURL:           delayTestURL,
	}
	ready := false
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		req, rerr := clashRequest(http.MethodGet, client.BaseURL+"/proxies", secret, nil)
		if rerr == nil {
			resp, herr := clashHTTPClient(time.Second).Do(req)
			if herr == nil {
				drainClose(resp.Body, 4096)
				if resp.StatusCode == http.StatusOK {
					ready = true
					break
				}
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
func (a *App) logDelaySummary(nodes []*node.Node, results []delay.Result, rescued int) {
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
				fp := r.ID
				if len(fp) > 8 {
					fp = fp[:8]
				}
				sample[proto] = r.Name + " fp=" + fp + ": " + r.Error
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
	a.logLocked(fmt.Sprintf("delay test summary: rescued=%d; %s",
		rescued, strings.Join(parts, "; ")))
	a.mu.Unlock()
}

func (a *App) recordDelays(results []delay.Result) {
	// Cancelled rows are dropped before any write: the delay
	// table keeps its previous values.
	recordable := delay.RecordableResults(results)
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.delays == nil {
		a.delays = map[string]int{}
	}
	for _, r := range recordable {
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
	if corePath, cerr := configFilePath("core.log.1"); cerr == nil {
		_ = os.Remove(corePath)
	}
	return "运行日志已清空"
}

// UpdateAllSubscriptions refreshes every enabled subscription group
// （仪表盘底栏 更新订阅）. The summary carries one detail line per
// group (success with route/node count, or the classified
// failure) so the UI can show exactly which airport failed and
// why instead of a bare count.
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
	okCount := 0
	for _, id := range ids {
		sum := a.UpdateSubscription(id)
		total.Added += sum.Added
		total.Skipped += sum.Skipped
		total.Errors = append(total.Errors, sum.Errors...)
		total.Details = append(total.Details, sum.Details...)
		total.skippedNodes = append(total.skippedNodes, sum.skippedNodes...)
		if len(sum.Errors) == 0 {
			okCount++
		}
	}
	// One folded line across all airports, not one per group.
	total.SkippedLine = node.SkippedSummaryLine(total.skippedNodes)
	a.mu.Lock()
	total.Total = len(a.nodes)
	a.mu.Unlock()
	if okCount == len(ids) {
		total.Message = fmt.Sprintf("已更新全部 %d 个订阅", len(ids))
	} else {
		total.Message = fmt.Sprintf("订阅更新完成：成功 %d/%d 个，失败 %d 个",
			okCount, len(ids), len(ids)-okCount)
	}
	return total
}
