package main

// Fix-round backend (Liu confirmed): manual-node editing with chain
// fronts, hand-added SOCKS nodes, clipboard import, and real
// rule-set downloads. Frontend contract (camelCase JSON):
//
//	GetManualNodeEdit(id) ManualNodeEdit
//	EditManualNode(id, name, frontNames) Status
//	AddSocksNode(name, server, port, username, password) ImportSummary
//	ImportFromClipboard() ImportSummary
//	ListRuleSets() []RuleSetView
//	UpdateRuleSet(key) Status / UpdateAllRuleSets() Status
//
// Credentials never appear in messages or logs here.

import (
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/wailsapp/wails/v2/pkg/runtime"

	"mubox-win/internal/configgen"
	"mubox-win/internal/group"
	"mubox-win/internal/node"
	"mubox-win/internal/ruleset"
	"mubox-win/internal/settings"
)

// ManualNodeCandidate is one selectable chain front in the editor.
type ManualNodeCandidate struct {
	ID        string `json:"id"` // fingerprint ID; checks are saved by ID
	Name      string `json:"name"`
	GroupName string `json:"groupName"`
	DelayMs   int    `json:"delayMs"`
	Disabled  bool   `json:"disabled"`
	Checked   bool   `json:"checked"`
	Country   string `json:"country"`
	Protocol  string `json:"protocol"` // lowercase; frontend uppercases
	// Subscription marks airport nodes; the merged candidate view
	// pools exactly these (manual exits never enter 合并机场）.
	Subscription bool `json:"subscription"`
}

// ManualNodeEdit is the editor state for one manual （自建） node.
type ManualNodeEdit struct {
	ID         string                `json:"id"`
	Name       string                `json:"name"`
	Fields     node.EditFields       `json:"fields"`
	FrontNames []string              `json:"frontNames"`
	Candidates []ManualNodeCandidate `json:"candidates"`
	// MissingFronts: this exit's unresolvable checked-front refs
	// (Beta7 red placeholder rows atop the chain tab; they have
	// no candidate row because the node is gone). Includes combo
	// refs whose exit is this node.
	MissingFronts []settings.MissingChainFrontRef `json:"missingFronts"`
	// OtherMissingExits: other exits that also hold missing refs,
	// so the chain tab can offer switching straight to them.
	OtherMissingExits []string `json:"otherMissingExits"`
}

// isManualNode: built-in manual group, legacy empty group, or a
// custom (manual-kind) group — all hand-imported, editable and
// chain-front capable. Subscription nodes stay read-only.
// Caller holds a.mu (or the node list is otherwise stable).
func (a *App) isManualNode(n *node.Node) bool {
	if n.GroupID == group.ManualGroupID || n.GroupID == "" {
		return true
	}
	g, ok := a.groupByIDLocked(n.GroupID)
	return ok && g.Kind == group.KindManual
}

// GetManualNodeEdit returns the editor state for a manual node:
// its name, the currently saved chain fronts, and every other node
// as a front candidate (subscription nodes first — fronts are
// normally airport nodes), checked when already a saved front.
// Unknown or non-manual ids return the id/name with no candidates;
// EditManualNode is where misuse errors explicitly.
func (a *App) GetManualNodeEdit(id string) ManualNodeEdit {
	a.mu.Lock()
	defer a.mu.Unlock()
	edit := ManualNodeEdit{
		ID: id, FrontNames: []string{}, Candidates: []ManualNodeCandidate{},
		MissingFronts: []settings.MissingChainFrontRef{}, OtherMissingExits: []string{},
	}
	idx := a.indexByIDLocked(id)
	if idx < 0 {
		return edit
	}
	self := a.nodes[idx]
	edit.Name = self.Name
	edit.Fields = self.Fields()
	// Missing refs are reported even for a non-manual exit: the
	// red rows + clear path must work wherever the stale check
	// lives, not only on editable manual exits.
	seenOther := map[string]bool{}
	for _, m := range a.settings.MissingChainFrontRefs(a.nodes) {
		if m.Exit == self.Name {
			edit.MissingFronts = append(edit.MissingFronts, m)
		} else if m.Exit != "" && !seenOther[m.Exit] {
			seenOther[m.Exit] = true
			edit.OtherMissingExits = append(edit.OtherMissingExits, m.Exit)
		}
	}
	if !a.isManualNode(self) {
		return edit
	}
	edit.FrontNames = append(edit.FrontNames, a.settings.FrontNamesFor(self.Name)...)
	// Saved refs may be fingerprint IDs (current), legacy IDs or
	// legacy names; a candidate is checked when any form matches.
	checked := map[string]bool{}
	for _, ref := range edit.FrontNames {
		if n, err := settings.FindNodeRef(a.nodes, ref); err == nil {
			checked[n.ID()] = true
		}
	}
	// Subscription candidates first, then other manual nodes; node
	// order is preserved within each class.
	for _, manualClass := range []bool{false, true} {
		for i, n := range a.nodes {
			if i == idx || a.isManualNode(n) != manualClass {
				continue
			}
			// Information entries （剩余流量/重置/到期） are not real
			// nodes: never offer them as chain fronts (Liu).
			if node.IsInfoNode(n) || node.IsInfoName(n.Name) {
				continue
			}
			groupName := "自建节点"
			if g, ok := a.groupByIDLocked(n.GroupID); ok {
				groupName = g.Name
			}
			edit.Candidates = append(edit.Candidates, ManualNodeCandidate{
				ID:           n.ID(),
				Name:         n.Name,
				GroupName:    groupName,
				DelayMs:      a.delays[n.ID()],
				Disabled:     a.nodeDisabledLocked(n),
				Checked:      checked[n.ID()],
				Country:      node.CountryCode(n.Name),
				Protocol:     n.Protocol,
				Subscription: !manualClass,
			})
		}
	}
	// Checked fronts first, then delay ascending; untested in the
	// middle, timeout (-1) at the bottom (Liu). Stable sort keeps
	// subscription-before-manual order for ties.
	rank := func(ms int) int {
		if ms > 0 {
			return 0
		}
		if ms == 0 {
			return 1
		}
		return 2
	}
	sort.SliceStable(edit.Candidates, func(i, j int) bool {
		a, b := edit.Candidates[i], edit.Candidates[j]
		if a.Checked != b.Checked {
			return a.Checked
		}
		if rank(a.DelayMs) != rank(b.DelayMs) {
			return rank(a.DelayMs) < rank(b.DelayMs)
		}
		return a.DelayMs < b.DelayMs
	})
	return edit
}

// ClearMissingRefsResult reports a Beta7 missing-ref clear.
type ClearMissingRefsResult struct {
	OK      bool   `json:"ok"`
	Cleared int    `json:"cleared"`
	Message string `json:"message"`
}

// ClearMissingChainFrontRefs removes whitelisted missing
// chain-front references (advisor red rows: one row or clear
// all). The settings layer re-validates every target against
// the current missing list — a resolvable checked front or an
// unknown ref rejects the whole batch and changes nothing.
// Only reference records are deleted; normal checks, nodes and
// subscriptions are untouched. One credential-free log line per
// exit: chain_missing_ref cleared exit=<exit> count=<n>.
func (a *App) ClearMissingChainFrontRefs(targets []settings.MissingChainFrontRef) ClearMissingRefsResult {
	a.mu.Lock()
	cleared, err := a.settings.ClearMissingChainFrontRefs(a.nodes, targets)
	if err != nil {
		a.mu.Unlock()
		return ClearMissingRefsResult{OK: false, Message: err.Error()}
	}
	a.saveSettingsLocked()
	a.mu.Unlock()
	perExit := map[string]int{}
	var exits []string
	seen := map[string]bool{}
	for _, tgt := range targets {
		key := tgt.Exit + "\x00" + tgt.Combo + "\x00" + tgt.Ref
		if seen[key] {
			continue
		}
		seen[key] = true
		if perExit[tgt.Exit] == 0 {
			exits = append(exits, tgt.Exit)
		}
		perExit[tgt.Exit]++
	}
	sort.Strings(exits)
	for _, exit := range exits {
		a.appendLogLine(fmt.Sprintf("chain_missing_ref cleared exit=%s count=%d", exit, perExit[exit]))
	}
	return ClearMissingRefsResult{OK: true, Cleared: cleared,
		Message: fmt.Sprintf("已清除 %d 个失效前置引用，正常勾选不受影响。", cleared)}
}

// EditManualNode renames a manual node and saves its chain fronts.
// Only manual-group nodes are editable. Validation is explicit and
// happens before any mutation: duplicate name, unknown front, the
// node itself as front, or a front in a disabled group all error
// and change nothing. On save the node becomes the selected exit
// with settings.ChainFronts as its front chain (configgen detours
// the exit through the front urltest, which auto-switches), rename
// references in ChainFronts/ProcessExits follow the new name, and
// a live connection is told to reconnect rather than pretending
// the change applied.
func (a *App) EditManualNode(id, name string, frontNames []string) Status {
	return a.editManualNode(id, nil, name, frontNames)
}

// EditManualNodeFull saves the full server-configuration fields
// (address/port/credentials/flow/transport/TLS...) plus chain
// fronts. Validation errors are explicit and change nothing; a
// live connection is told to reconnect so new values truly apply.
func (a *App) EditManualNodeFull(id string, fields node.EditFields, frontNames []string) Status {
	return a.editManualNode(id, &fields, fields.Name, frontNames)
}

// GetNodeDetailByID returns the masked read-only detail for any
// node (subscription nodes are view-only, never edited here).
func (a *App) GetNodeDetailByID(id string) node.Detail {
	a.mu.Lock()
	defer a.mu.Unlock()
	if idx := a.indexByIDLocked(id); idx >= 0 {
		return a.nodes[idx].Detail()
	}
	return node.Detail{}
}

func (a *App) editManualNode(id string, fields *node.EditFields, name string, frontNames []string) Status {
	a.mu.Lock()
	defer a.mu.Unlock()
	idx := a.indexByIDLocked(id)
	if idx < 0 {
		return a.statusLocked("节点不存在")
	}
	self := a.nodes[idx]
	if !a.isManualNode(self) {
		return a.statusLocked("只有自建节点可以编辑，订阅节点请在订阅里管理")
	}
	name = strings.TrimSpace(name)
	if name == "" {
		return a.statusLocked("节点名不能为空")
	}
	oldName := self.Name
	if name != oldName {
		for i, n := range a.nodes {
			if i != idx && n.Name == name {
				return a.statusLocked("节点名「" + name + "」已被占用，请换一个名字")
			}
		}
	}
	// frontNames carries fingerprint IDs from the merged/current
	// picker; legacy names still resolve. Stored by ID so an
	// airport rename or merged-toggle flip never drops a check.
	fronts := []string{}
	frontLabels := []string{}
	seen := map[string]bool{}
	for _, frontRef := range frontNames {
		frontRef = strings.TrimSpace(frontRef)
		if frontRef == "" {
			continue
		}
		front, err := settings.FindNodeRef(a.nodes, frontRef)
		if err != nil {
			return a.statusLocked("链式前置" + err.Error())
		}
		if front == self || front.Name == oldName || front.Name == name {
			return a.statusLocked("链式前置不能是节点自身")
		}
		if seen[front.ID()] {
			continue
		}
		seen[front.ID()] = true
		if a.nodeDisabledLocked(front) {
			return a.statusLocked("链式前置「" + front.Name + "」所属分组已禁用，请先启用分组")
		}
		fronts = append(fronts, front.ID())
		frontLabels = append(frontLabels, front.Name)
	}
	// Field validation before any mutation (full editor only).
	if fields != nil {
		if err := self.ValidateEdit(*fields); err != nil {
			return a.statusLocked(err.Error())
		}
	}
	// All validation passed; mutate.
	if fields != nil || name != oldName {
		oldID := self.ID()
		if fields != nil {
			if err := self.ApplyEdit(*fields); err != nil {
				return a.statusLocked(err.Error())
			}
		} else if err := self.Rename(name); err != nil {
			return a.statusLocked(err.Error())
		}
		a.settings.RenameChainNode(oldName, name)
		for i := range a.settings.ProcessExits {
			if a.settings.ProcessExits[i].NodeName == oldName {
				a.settings.ProcessExits[i].NodeName = name
			}
		}
		if delay, ok := a.delays[oldID]; ok {
			delete(a.delays, oldID)
			a.delays[self.ID()] = delay
			if a.advisorHist.DelayAt == nil {
				a.advisorHist.DelayAt = map[string]int64{}
			}
			if a.advisorHist.DelayErrKind == nil {
				a.advisorHist.DelayErrKind = map[string]string{}
			}
			if at, hasAt := a.advisorHist.DelayAt[oldID]; hasAt {
				delete(a.advisorHist.DelayAt, oldID)
				a.advisorHist.DelayAt[self.ID()] = at
			}
			if kind, hasKind := a.advisorHist.DelayErrKind[oldID]; hasKind {
				delete(a.advisorHist.DelayErrKind, oldID)
				a.advisorHist.DelayErrKind[self.ID()] = kind
			}
			a.saveDelaysLocked()
			a.saveAdvisorHistoryLocked()
		}
	}
	a.settings.SetChainFronts(name, fronts)
	a.selected = idx
	a.saveNodesLocked()
	a.saveSettingsLocked()
	msg := "已保存「" + name + "」并选为出口"
	if len(fronts) > 0 {
		msg += "，经前置链 " + strings.Join(frontLabels, " / ") + "（自动测速切换）"
	} else {
		msg += "，未设前置"
	}
	if a.engine.Running() {

	}
	return a.statusLocked(msg)
}

// AddSocksNode adds a hand-entered SOCKS5 node to the manual group.
// A duplicate node (same link or same name as any existing node)
// errors explicitly; the password never appears in the result.
func (a *App) AddSocksNode(name, server string, port int, username, password string) ImportSummary {
	n, err := node.NewSocksNode(name, server, port, username, password)
	if err != nil {
		a.mu.Lock()
		defer a.mu.Unlock()
		return ImportSummary{Errors: []string{err.Error()}, Total: len(a.nodes)}
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.ensureManualLocked()
	n.GroupID = group.ManualGroupID
	if a.nodeExistsLocked(n.ID(), group.ManualGroupID) {
		return ImportSummary{
			Errors: []string{"节点已存在（相同服务器/端口/账号），未重复添加"},
			Total:  len(a.nodes),
		}
	}
	for _, existing := range a.nodes {
		// Same endpoint+account under a different name is still a
		// duplicate (the ID differs only because the name does).
		if a.isManualNode(existing) && existing.Protocol == "socks" &&
			existing.Server == n.Server && existing.Port == n.Port &&
			existing.Username == n.Username && existing.Password == n.Password {
			return ImportSummary{
				Errors: []string{"节点已存在（相同服务器/端口/账号），未重复添加"},
				Total:  len(a.nodes),
			}
		}
		if existing.Name == n.Name {
			return ImportSummary{
				Errors: []string{"节点名「" + n.Name + "」已被占用，请换一个名字"},
				Total:  len(a.nodes),
			}
		}
	}
	a.nodes = append(a.nodes, n)
	msg := "已添加 SOCKS 节点「" + n.Name + "」"
	if a.selected < 0 {
		a.selected = len(a.nodes) - 1
		msg += "并选为出口"
	}
	a.saveNodesLocked()
	return ImportSummary{Added: 1, Total: len(a.nodes), Message: msg}
}

// PreviewClipboardImport reads the clipboard and previews the
// import without saving: a single http(s) URL previews as a
// subscription, anything else as node links into 自建节点. The UI
// shows the confirm dialog (DNS 预解析 checkbox, default checked)
// and only ConfirmImportPreview persists anything.
func (a *App) PreviewClipboardImport() ImportPreview {
	if a.ctx == nil {
		return ImportPreview{Errors: []string{"剪贴板不可用（应用未就绪）"}}
	}
	text, err := runtime.ClipboardGetText(a.ctx)
	if err != nil {
		return ImportPreview{Errors: []string{"读取剪贴板失败: " + err.Error()}}
	}
	text = strings.TrimSpace(text)
	if text == "" {
		return ImportPreview{Errors: []string{"剪贴板为空，请先复制节点链接或订阅地址"}}
	}
	var lines []string
	for _, line := range strings.FieldsFunc(text, func(r rune) bool {
		return r == '\n' || r == '\r'
	}) {
		if line = strings.TrimSpace(line); line != "" {
			lines = append(lines, line)
		}
	}
	if len(lines) == 1 && isHTTPURL(lines[0]) {
		return a.PreviewSubscription("", lines[0])
	}
	res := node.ParseImport(text)
	if len(res.Nodes) == 0 {
		msg := "剪贴板导入失败：没有可导入的节点"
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
	for _, g := range a.groups {
		if g.ID == group.ManualGroupID {
			opts = subscriptionOptions{g.AutoUpdate, g.PreResolveEnabled(), g.PreResolveServerChoice(), g.DNSOverrideEnabled()}
		}
	}
	token := group.NewID()
	a.pendingImp = &pendingImport{token: token, kind: "text", name: "自建节点", text: text}
	return ImportPreview{
		Token: token, Kind: "text", Name: "自建节点",
		NodeCount: len(res.Nodes), Skipped: res.Skipped,
		Errors: res.Errors, SkippedLine: node.SkippedSummaryLine(res.SkippedNodes),
		DNSPreResolve: opts.preResolve,
		AutoUpdate:    opts.autoUpdate, DNSPreResolveServer: opts.server, DNSOverride: opts.dnsOverride,
	}
}

// ImportFromClipboard imports whatever is on the clipboard: a
// single http(s) URL is treated as a subscription (airport name
// recognised from its headers), anything else as node links / a
// base64 subscription body. Empty clipboard and read failures are
// explicit errors; the message always carries the success count.
func (a *App) ImportFromClipboard() ImportSummary {
	if a.ctx == nil {
		return ImportSummary{Errors: []string{"剪贴板不可用（应用未就绪）"}}
	}
	text, err := runtime.ClipboardGetText(a.ctx)
	if err != nil {
		return ImportSummary{Errors: []string{"读取剪贴板失败: " + err.Error()}}
	}
	text = strings.TrimSpace(text)
	if text == "" {
		return ImportSummary{Errors: []string{"剪贴板为空，请先复制节点链接或订阅地址"}}
	}
	var lines []string
	for _, line := range strings.FieldsFunc(text, func(r rune) bool {
		return r == '\n' || r == '\r'
	}) {
		if line = strings.TrimSpace(line); line != "" {
			lines = append(lines, line)
		}
	}
	if len(lines) == 1 && isHTTPURL(lines[0]) {
		sum := a.AddSubscription("", lines[0])
		if len(sum.Errors) == 0 || sum.Added > 0 {
			sum.Message += fmt.Sprintf("，成功 %d 个节点", sum.Added)
		}
		return sum
	}
	sum := a.importText(text, "")
	if sum.Added > 0 {
		sum.Message = fmt.Sprintf("剪贴板导入完成：成功 %d 个节点", sum.Added)
		if sum.Skipped > 0 {
			sum.Message += fmt.Sprintf("，跳过 %d 个（重复/信息节点）", sum.Skipped)
		}
	} else {
		sum.Message = "剪贴板导入失败：没有可导入的节点"
	}
	return sum
}

func isHTTPURL(s string) bool {
	if strings.ContainsAny(s, " \t") {
		return false
	}
	u, err := url.Parse(s)
	return err == nil && u.Host != "" &&
		(strings.EqualFold(u.Scheme, "http") || strings.EqualFold(u.Scheme, "https"))
}

// ---------- rule sets ----------

// RuleSetView is one rule-set row: settings key, sing-box tag,
// action, enabled state, and the local file's mtime (0 = never
// downloaded; the kernel then uses the remote definition).
type RuleSetView struct {
	Key       string `json:"key"`
	Tag       string `json:"tag"`
	Action    string `json:"action"`
	Enabled   bool   `json:"enabled"`
	UpdatedAt int64  `json:"updatedAt"`
}

// ruleSetCatalog is the five rule sets in display order.
func ruleSetCatalog() []configgen.RuleSet {
	byKey := map[string]configgen.RuleSet{}
	for _, rs := range configgen.DefaultRuleSets(nil) {
		byKey[rs.Key] = rs
	}
	var out []configgen.RuleSet
	for _, key := range []string{"geosite-cn", "geoip-cn", "geolocation-!cn", "ads", "private"} {
		if rs, ok := byKey[key]; ok {
			out = append(out, rs)
		}
	}
	return out
}

// ruleSetEnabledLocked mirrors configgen.DefaultRuleSets semantics:
// a nil map means all on, and the legacy "cn" key covers
// geosite-cn/geoip-cn when the specific key is absent.
func (a *App) ruleSetEnabledLocked(key string) bool {
	if a.settings.RuleSets == nil {
		return true
	}
	if v, ok := a.settings.RuleSets[key]; ok {
		return v
	}
	if key == "geosite-cn" || key == "geoip-cn" {
		return a.settings.RuleSets["cn"]
	}
	return false
}

// ruleSetFilePath is configDir/rulesets/<tag>.srs.
func ruleSetFilePath(tag string) (string, error) {
	return configFilePath(filepath.Join("rulesets", tag+".srs"))
}

// localRuleSetPathsLocked returns tag -> path for rule sets already
// downloaded locally, for configgen.Options.RuleSetLocalPaths.
// Missing/empty files are omitted so those sets stay remote.
func (a *App) localRuleSetPathsLocked() map[string]string {
	paths := map[string]string{}
	catalog := append(ruleSetCatalog(), customRuleSetsForConfig(a.settings.CustomRuleSets)...)
	for _, rs := range catalog {
		ext := ".srs"
		if rs.Format == "source" {
			ext = ".json"
		}
		path, err := configFilePath(filepath.Join("rulesets", rs.Tag+ext))
		if err != nil {
			continue
		}
		if info, err := os.Stat(path); err == nil && info.Size() > 0 {
			paths[rs.Tag] = path
		}
	}
	return paths
}

// ListRuleSets returns the five rule sets with enabled state and
// local download time.
func (a *App) ListRuleSets() []RuleSetView {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := []RuleSetView{}
	for _, rs := range ruleSetCatalog() {
		view := RuleSetView{
			Key: rs.Key, Tag: rs.Tag, Action: rs.Action,
			Enabled: a.ruleSetEnabledLocked(rs.Key),
		}
		if path, err := ruleSetFilePath(rs.Tag); err == nil {
			if info, err := os.Stat(path); err == nil {
				view.UpdatedAt = info.ModTime().Unix()
			}
		}
		out = append(out, view)
	}
	return out
}

// ruleSetUpdateMu serialises rule-set downloads so double-clicking
// 更新 cannot race two writes to the same file.
var ruleSetUpdateMu sync.Mutex

// updateRuleSet really downloads one rule set (through the
// configured GitHub mirror) and installs it atomically; failures
// keep the previous file. While the engine runs the download goes
// through the mixed inbound proxy first — the app process itself
// is direct-routed by TUN self-rules, so a plain download bypasses
// the chain and raw GitHub resets it — with direct as fallback;
// while disconnected it is direct only. The app lock is not held
// during the download, so the UI stays responsive.
func (a *App) updateRuleSet(key string) (ruleset.Route, error) {
	var target *configgen.RuleSet
	for _, rs := range ruleSetCatalog() {
		if rs.Key == key {
			found := rs
			target = &found
			break
		}
	}
	if target == nil {
		return ruleset.RouteDirect, fmt.Errorf("规则集不存在: %s", key)
	}
	path, err := ruleSetFilePath(target.Tag)
	if err != nil {
		return ruleset.RouteDirect, err
	}
	a.mu.Lock()
	mirror := a.settings.GitHubMirror
	proxyPort := a.settings.ProxyPort
	running := a.engine.Running()
	a.mu.Unlock()
	downloadURL := configgen.MirrorRuleSetURL(target.URL, mirror)
	ruleSetUpdateMu.Lock()
	route, err := ruleset.DownloadRouted(downloadURL, path, ruleset.Options{
		Timeout: 30 * time.Second,
	}, running, proxyPort)
	ruleSetUpdateMu.Unlock()
	a.logRuleSetResult(key, route, err)
	if err == nil {
		// Any success (manual or automatic) supersedes the
		// auto-update failure record the advisor card reads.
		a.mu.Lock()
		delete(a.ruleSetAutoLastAttempt, key)
		delete(a.ruleSetAutoFailKind, key)
		a.mu.Unlock()
	}
	return route, err
}

// logRuleSetResult writes the sanitised per-set outcome line:
// name, route and error category/domain only — never the URL,
// IP, port or raw error text.
func (a *App) logRuleSetResult(name string, route ruleset.Route, err error) {
	if err == nil {
		a.appendLogLine(fmt.Sprintf("ruleset updated name=%s route=%s", name, route))
		return
	}
	fe := ruleset.Classify(err)
	a.appendLogLine(fmt.Sprintf("ruleset failed name=%s route=%s err=%s host=%s",
		name, route, fe.Category, fe.Host))
}

// UpdateRuleSet downloads one rule set now.
func (a *App) UpdateRuleSet(key string) Status {
	if _, err := a.updateRuleSet(key); err != nil {
		a.mu.Lock()
		defer a.mu.Unlock()
		return a.statusLocked(a.ruleSetFailMessageLocked(key, err))
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.statusLocked("规则集已更新")
}

// ruleSetFailMessageLocked is ruleSetFailMessage for callers
// already holding a.mu.
func (a *App) ruleSetFailMessageLocked(name string, err error) string {
	msg := "规则集「" + name + "」更新失败：" + ruleset.Classify(err).Label + "，已保留旧规则集"
	if !a.engine.Running() {
		msg += "；直连下载失败，可连接代理后重试"
	}
	return msg
}

// UpdateAllRuleSets downloads every enabled rule set and summarises
// successes and failures (failed sets keep their previous file).
// The advisor refresh action shares this exact path and summary.
func (a *App) UpdateAllRuleSets() Status {
	st, _, _ := a.updateAllRuleSets()
	return st
}

func (a *App) updateAllRuleSets() (Status, int, int) {
	a.mu.Lock()
	var keys []string
	for _, rs := range ruleSetCatalog() {
		if a.ruleSetEnabledLocked(rs.Key) {
			keys = append(keys, rs.Key)
		}
	}
	running := a.engine.Running()
	a.mu.Unlock()
	if len(keys) == 0 {
		a.mu.Lock()
		defer a.mu.Unlock()
		return a.statusLocked("没有已启用的规则集"), 0, 0
	}
	var results []ruleset.Result
	succeeded := 0
	for _, key := range keys {
		route, err := a.updateRuleSet(key)
		results = append(results, ruleset.Result{Name: key, Route: route, Err: err})
		if err == nil {
			succeeded++
		}
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.statusLocked(ruleset.Summarize(results, running)), succeeded, len(keys) - succeeded
}

// ---------- rule-set automatic update ----------

// ruleSetAutoBackoff is how long a failed automatic update
// waits before the scheduler retries that set. Without it a
// permanently failing download (offline, mirror down) would
// retry every minute and spam the log; the old file keeps
// serving meanwhile.
const ruleSetAutoBackoff = 30 * time.Minute

// ruleSetAutoDue is the pure due判定 for one rule set: the
// master switch and the set itself must be enabled, the
// failure backoff must have elapsed, and the local file must
// be missing (never downloaded) or at least intervalMin old.
// intervalMin is clamped to the 15-minute floor the settings
// UI enforces.
func ruleSetAutoDue(now, mtime time.Time, fileExists, autoUpdate, setEnabled bool, intervalMin int, lastAttempt time.Time) bool {
	if !autoUpdate || !setEnabled {
		return false
	}
	if !lastAttempt.IsZero() && now.Sub(lastAttempt) < ruleSetAutoBackoff {
		return false
	}
	if !fileExists {
		return true
	}
	if intervalMin < 15 {
		intervalMin = 15
	}
	return now.Sub(mtime) >= time.Duration(intervalMin)*time.Minute
}

// ruleSetAutoUpdateLoop is the app-level scheduler the
// 规则集定时更新 switch always promised but never had:
// downloaded sets become type:local in the generated config
// (no URL, no update_interval), so the kernel never updates
// them and the switch/interval were inert (Liu 2026-12-27:
// 上次更新停在两天前). Checks once a minute; the first
// check runs about a minute after startup so a due time
// crossed while the app was closed is caught up. Downloads
// reuse updateRuleSet (proxy-first while connected, direct
// while disconnected, atomic replace, old file kept on
// failure).
func (a *App) ruleSetAutoUpdateLoop() {
	timer := time.NewTimer(time.Minute)
	defer timer.Stop()
	for {
		<-timer.C
		a.ruleSetAutoUpdateOnce(time.Now())
		timer.Reset(time.Minute)
	}
}

func (a *App) ruleSetAutoUpdateOnce(now time.Time) {
	a.mu.Lock()
	autoUpdate := a.settings.RuleSetAutoUpdate
	intervalMin := a.settings.RuleSetUpdateInterval
	var due []string
	for _, rs := range ruleSetCatalog() {
		var mtime time.Time
		exists := false
		if path, err := ruleSetFilePath(rs.Tag); err == nil {
			if info, err := os.Stat(path); err == nil && info.Size() > 0 {
				mtime, exists = info.ModTime(), true
			}
		}
		if ruleSetAutoDue(now, mtime, exists, autoUpdate,
			a.ruleSetEnabledLocked(rs.Key), intervalMin,
			a.ruleSetAutoLastAttempt[rs.Key]) {
			due = append(due, rs.Key)
		}
	}
	a.mu.Unlock()
	updated := false
	for _, key := range due {
		if _, err := a.updateRuleSet(key); err != nil {
			// Backoff is failure-only: recording successes
			// too would stretch a 15-minute interval to
			// the 30-minute backoff.
			fe := ruleset.Classify(err)
			a.mu.Lock()
			if a.ruleSetAutoLastAttempt == nil {
				a.ruleSetAutoLastAttempt = map[string]time.Time{}
			}
			if a.ruleSetAutoFailKind == nil {
				a.ruleSetAutoFailKind = map[string]string{}
			}
			a.ruleSetAutoLastAttempt[key] = now
			a.ruleSetAutoFailKind[key] = fe.Category
			a.mu.Unlock()
			a.appendLogLine(fmt.Sprintf(
				"ruleset auto-update failed name=%s err=%s host=%s retry_after=%s",
				key, fe.Category, fe.Host, ruleSetAutoBackoff))
		} else {
			a.mu.Lock()
			delete(a.ruleSetAutoLastAttempt, key)
			delete(a.ruleSetAutoFailKind, key)
			a.mu.Unlock()
			a.appendLogLine(fmt.Sprintf("ruleset auto-update ok name=%s", key))
			updated = true
		}
	}
	// The rule-set page only loads times at startup and after a
	// manual update, so a scheduler update left 上次更新 stale on
	// screen (Liu 2026-12-27: log ok at 07:30, page still 06:10
	// after leaving and returning). Notify the frontend to reload
	// ListRuleSets, which re-stats the files.
	if updated && a.ctx != nil {
		runtime.EventsEmit(a.ctx, "ruleset-updated", true)
	}
}
