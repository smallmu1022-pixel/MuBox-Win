package agent

// Tier-1 data foundation (Liu 2026-12-25 three-tier advisor):
// capped local history so diagnosis can speak from trends, not
// single snapshots. Everything here is display/diagnosis data
// only — node names, counts, timings. No server, credential,
// UUID, subscription URL or token ever enters History. Sole
// exception (Beta4, Liu selected): the observed exit IP per
// exit node, needed to detect same-exit IP changes; it stays in
// the local 0600 history file and the exported report redacts
// IPs wholesale. The app layer persists History to
// advisor-history.json (0600); old installs simply start empty.

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

// History caps: rolling, oldest dropped first. Sized so the file
// stays a few hundred KB even after months of patrol probes.
const (
	MaxSubEvents    = 300
	MaxFrontFails   = 500
	MaxChainEvents  = 300
	MaxSessions     = 50
	MaxDelayStamps  = 2000
	MaxExitIPChange = 50
	delayStaleAfter = 24 * 3600 // seconds; older delay = 过期
)

// SubInfo is one subscription group's masked health snapshot.
type SubInfo struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Enabled   bool   `json:"enabled"`
	Scheme    string `json:"scheme"` // http|https|"" — never the URL
	UpdatedAt int64  `json:"updatedAt"`
	Expire    int64  `json:"expire"`
	Upload    int64  `json:"upload"`
	Download  int64  `json:"download"`
	Total     int64  `json:"total"`
	NodeCount int    `json:"nodeCount"`
}

// SubEvent is one subscription update outcome.
type SubEvent struct {
	GroupID string `json:"groupId"`
	Name    string `json:"name"`
	At      int64  `json:"at"`
	OK      bool   `json:"ok"`
	Nodes   int    `json:"nodes,omitempty"`
	Route   string `json:"route,omitempty"` // direct|doh-direct|proxy
	Changed bool   `json:"changed,omitempty"`
	ErrKind string `json:"errKind,omitempty"` // classified, no URL
}

// FrontFailure is one front probe failure / switch-away.
type FrontFailure struct {
	Front string `json:"front"`
	// FrontID is the node fingerprint id at record time; trend
	// matching and advice IDs use it so subscription renames
	// (flag/emoji/name changes) neither resurrect ignored cards
	// nor orphan history. Empty on pre-Beta1 records: name match.
	FrontID string `json:"frontId,omitempty"`
	Exit    string `json:"exit"`
	At      int64  `json:"at"`
	Kind    string `json:"kind"` // probe_failed|switched_away|chain_failed
}

// ChainEvent is one whole-chain measurement (manual 测整链,
// patrol, or post-connect probe).
type ChainEvent struct {
	At    int64  `json:"at"`
	Exit  string `json:"exit"`
	Front string `json:"front"`
	// FrontID: see FrontFailure.FrontID.
	FrontID string `json:"frontId,omitempty"`
	ColdMs  int64  `json:"coldMs,omitempty"`
	HotMs   int64  `json:"hotMs,omitempty"`
	OK      bool   `json:"ok"`
	Source  string `json:"source"` // manual|patrol|connect
}

// Session is one connection session for 断线复盘.
type Session struct {
	Start    int64    `json:"start"`
	End      int64    `json:"end,omitempty"` // 0 = still running when saved
	Exit     string   `json:"exit"`
	Fronts   []string `json:"fronts,omitempty"`
	Switches int      `json:"switches,omitempty"`
	Failures int      `json:"failures,omitempty"`
	Reason   string   `json:"reason,omitempty"` // manual|restart|error|unknown
}

// Adoption is the undo snapshot taken before an advisor action
// changes selection/fronts. Only the latest adoption is undoable.
type Adoption struct {
	At             int64    `json:"at"`
	Kind           string   `json:"kind"`
	AdviceID       string   `json:"adviceId"`
	Label          string   `json:"label"`
	PrevSelectedID string   `json:"prevSelectedId,omitempty"`
	ExitName       string   `json:"exitName,omitempty"`
	PrevFrontRefs  []string `json:"prevFrontRefs,omitempty"`
	Undone         bool     `json:"undone,omitempty"`
}

// ExitIPRecord is the last observed exit IP for one exit node
// (keyed by node fingerprint id in History.LastExitIP).
type ExitIPRecord struct {
	IP   string `json:"ip"`
	At   int64  `json:"at"`
	Name string `json:"name,omitempty"`
}

// ExitIPChange is one same-exit IP change event (hourly cap per
// exit enforced at record time). Manual node switches key to a
// different exit and never create these.
type ExitIPChange struct {
	ExitID   string `json:"exitId"`
	ExitName string `json:"exitName,omitempty"`
	OldIP    string `json:"oldIp"`
	NewIP    string `json:"newIp"`
	At       int64  `json:"at"`
}

// History is the whole persisted advisor history.
type History struct {
	DelayAt      map[string]int64 `json:"delayAt,omitempty"`
	// DelayErrKind is the failure category of the -1 delay at
	// DelayAt[id] (dns|timeout|refused|cancelled). Absent on
	// success and on pre-Beta4 records: unknown, not guessed.
	DelayErrKind map[string]string `json:"delayErrKind,omitempty"`
	Subs         []SubEvent       `json:"subs,omitempty"`
	FrontFails   []FrontFailure   `json:"frontFails,omitempty"`
	Chain        []ChainEvent     `json:"chain,omitempty"`
	Sessions     []Session        `json:"sessions,omitempty"`
	Ignored      map[string]int64 `json:"ignored,omitempty"` // advice ID -> ignored at
	LastAdoption *Adoption        `json:"lastAdoption,omitempty"`
	LastBackupAt int64            `json:"lastBackupAt,omitempty"`
	// LastExitIP/ExitIPChanges: Beta4 exit-IP change reminder.
	LastExitIP    map[string]ExitIPRecord `json:"lastExitIp,omitempty"`
	ExitIPChanges []ExitIPChange          `json:"exitIpChanges,omitempty"`
}

// Trim enforces every cap in place (oldest first). Called by the
// app layer before each save so the file can never grow unbounded.
func (h *History) Trim() {
	if len(h.Subs) > MaxSubEvents {
		h.Subs = h.Subs[len(h.Subs)-MaxSubEvents:]
	}
	if len(h.FrontFails) > MaxFrontFails {
		h.FrontFails = h.FrontFails[len(h.FrontFails)-MaxFrontFails:]
	}
	if len(h.Chain) > MaxChainEvents {
		h.Chain = h.Chain[len(h.Chain)-MaxChainEvents:]
	}
	if len(h.Sessions) > MaxSessions {
		h.Sessions = h.Sessions[len(h.Sessions)-MaxSessions:]
	}
	if len(h.ExitIPChanges) > MaxExitIPChange {
		h.ExitIPChanges = h.ExitIPChanges[len(h.ExitIPChanges)-MaxExitIPChange:]
	}
	// ErrKind rows without a timestamp are orphans (cleared or
	// pre-Beta4 partial writes): drop them first so the cap below
	// only ever trims timestamped pairs.
	for id := range h.DelayErrKind {
		if _, ok := h.DelayAt[id]; !ok {
			delete(h.DelayErrKind, id)
		}
	}
	if len(h.DelayAt) > MaxDelayStamps {
		type kv struct {
			id string
			at int64
		}
		all := make([]kv, 0, len(h.DelayAt))
		for id, at := range h.DelayAt {
			all = append(all, kv{id, at})
		}
		sort.Slice(all, func(i, j int) bool { return all[i].at < all[j].at })
		for _, e := range all[:len(all)-MaxDelayStamps] {
			delete(h.DelayAt, e.id)
			delete(h.DelayErrKind, e.id)
		}
	}
}

// --- trend / health / security / session rules -----------------
// Appended by Evaluate; each stays silent without evidence.

func trendAdvices(s Snapshot, sel *NodeInfo) []Advice {
	var out []Advice
	now := s.NowUnix
	if now == 0 {
		return nil
	}
	// 延迟过期：only with a real timestamp (DelayAt>0).
	if sel != nil && sel.DelayKnown && sel.DelayMs > 0 && sel.DelayAt > 0 &&
		now-sel.DelayAt > delayStaleAfter {
		out = append(out, Advice{ID: "delay_stale", Rule: "DELAY_STALE", Severity: SeverityWarning,
			Title: "当前节点延迟已过期",
			Evidence: fmt.Sprintf("已选节点「%s」延迟 %d ms 测于 %s（%s前），超过 24 小时。机场线路时段变化大，旧延迟选前置会选到「延迟低带宽小」的线。",
				sel.Name, sel.DelayMs, time.Unix(sel.DelayAt, 0).Format("01-02 15:04"), ageText(now-sel.DelayAt)),
			Recommendation: "重新测速后再决定是否切换，顾问的推荐才有新依据。",
			Action:         testAction(s, "立即测速")})
	}
	// Trend cards only speak about the CURRENT exit and its
	// CURRENTLY checked, enabled fronts. History grouped by
	// exit|front alone kept warning about a front the user had
	// already unchecked/replaced (Liu 2026-12-25: switched to
	// 顺畅 fronts, normal 测整链, old 良心云 slow card stayed
	// because the new measurement landed in a different group).
	// Unchecking a bad front is the user acting on the advice;
	// the card must then disappear, not nag for 24h.
	checkedIDs := map[string]bool{}
	checkedNames := map[string]bool{}
	nameByID := map[string]string{}
	for _, f := range s.Fronts {
		if f.Resolved && !f.Disabled {
			if f.ID != "" {
				checkedIDs[f.ID] = true
				nameByID[f.ID] = f.Name
			}
			if f.Name != "" {
				checkedNames[f.Name] = true
			}
		}
	}
	selName := ""
	if sel != nil {
		selName = sel.Name
	}
	// isChecked matches by fingerprint id when the record has
	// one (rename-proof), by name only for legacy records.
	isChecked := func(frontID, frontName string) bool {
		if frontID != "" {
			return checkedIDs[frontID]
		}
		return checkedNames[frontName]
	}
	// trendAdviceID is stable across renames (fingerprint based).
	// If the user ignored the legacy name-based ID, keep that ID
	// so the ignore (and its restore entry) keeps working
	// instead of the card resurrecting under a new ID.
	trendAdviceID := func(prefix, frontID, frontName string) string {
		if frontID == "" {
			return prefix + frontName
		}
		legacy := prefix + frontName
		if _, ignoredLegacy := s.History.Ignored[legacy]; ignoredLegacy {
			if _, ignoredNew := s.History.Ignored[prefix+frontID]; !ignoredNew {
				return legacy
			}
		}
		return prefix + frontID
	}
	displayName := func(frontID, frontName string) string {
		if n := nameByID[frontID]; n != "" {
			return n
		}
		return frontName
	}
	// 前置 24h 失败多次（仅当前出口 + 当前勾选前置，按指纹匹配）。
	type fc struct {
		id, name, legacyName string
		n                    int
	}
	failByFront := map[string]*fc{}
	for _, f := range s.History.FrontFails {
		if now-f.At <= 24*3600 && f.Front != "" &&
			f.Exit == selName && isChecked(f.FrontID, f.Front) {
			key := f.FrontID
			if key == "" {
				key = "name:" + f.Front
			}
			e := failByFront[key]
			if e == nil {
				e = &fc{id: f.FrontID, name: displayName(f.FrontID, f.Front), legacyName: f.Front}
				failByFront[key] = e
			}
			e.n++
		}
	}
	var fails []*fc
	for _, e := range failByFront {
		if e.n >= 3 {
			fails = append(fails, e)
		}
	}
	sort.Slice(fails, func(i, j int) bool { return fails[i].n > fails[j].n })
	for _, f := range fails {
		out = append(out, Advice{ID: trendAdviceID("front_fail_trend_", f.id, f.legacyName), Rule: "FRONT_FAIL_TREND", Severity: SeverityWarning,
			Title:          "前置「" + f.name + "」近 24 小时反复失败",
			Evidence:       fmt.Sprintf("历史记录：该前置近 24 小时探测失败/被自动切走 %d 次。继续勾选它只会让每次连接先撞一次失败再切换。", f.n),
			Recommendation: "建议到链式前置里取消勾选它，或换同地区其他机场的前置；顾问不会自动取消。",
			Action:         gotoAction("nodes", "打开节点列表", "打开节点列表页调整链式前置勾选，不会自动修改。")})
	}
	// 整链热连接显著变慢：latest vs own median of previous ≥3.
	byKey := map[string][]ChainEvent{}
	for _, e := range s.History.Chain {
		if e.OK && e.HotMs > 0 && e.Front != "" &&
			e.Exit == selName && isChecked(e.FrontID, e.Front) {
			key := e.FrontID
			if key == "" {
				key = "name:" + e.Front
			}
			byKey[key] = append(byKey[key], e)
		}
	}
	for _, evs := range byKey {
		if len(evs) < 4 {
			continue
		}
		latest := evs[len(evs)-1]
		if now-latest.At > 24*3600 {
			continue // stale latest proves nothing about now
		}
		prev := make([]int64, 0, len(evs)-1)
		for _, e := range evs[:len(evs)-1] {
			prev = append(prev, e.HotMs)
		}
		med := median(prev)
		if med > 0 && latest.HotMs > med*2 && latest.HotMs > med+300 {
			out = append(out, Advice{ID: trendAdviceID("chain_slow_trend_", latest.FrontID, latest.Front), Rule: "CHAIN_SLOW_TREND", Severity: SeverityWarning,
				Title: "整链热连接明显变慢",
				Evidence: fmt.Sprintf("前置「%s」→ 出口「%s」最近热连接 %d ms，它自己此前 %d 次的中位是 %d ms（慢了一倍以上）。延迟好看但带宽被掐的前置就是这个样子。",
					displayName(latest.FrontID, latest.Front), latest.Exit, latest.HotMs, len(prev), med),
				Recommendation: "换一个机场的前置再测整链对比；恢复即是该前置限速/拥堵，不用改配置。",
				Action:         chainTestActionIfEligible(s)})
		}
	}
	return out
}

func subscriptionHealthAdvices(s Snapshot) []Advice {
	var out []Advice
	now := s.NowUnix
	if now == 0 {
		return nil
	}
	// Per-group event tails.
	byGroup := map[string][]SubEvent{}
	for _, e := range s.History.Subs {
		byGroup[e.GroupID] = append(byGroup[e.GroupID], e)
	}
	for _, sub := range s.Subscriptions {
		if !sub.Enabled {
			continue
		}
		evs := byGroup[sub.ID]
		// 到期 / 流量。
		if sub.Expire > 0 {
			left := sub.Expire - now
			if left < 0 {
				out = append(out, Advice{ID: "sub_expired_" + sub.ID, Rule: "SUB_HEALTH", Severity: SeverityCritical,
					Title:          "订阅「" + sub.Name + "」已到期",
					Evidence:       "机场返回的到期时间是 " + time.Unix(sub.Expire, 0).Format("2006-01-02") + "，已过期。节点可能随时被机场停用。",
					Recommendation: "去机场面板续费，或确认该订阅是否已弃用；顾问不会自动删除。",
					Action:         gotoAction("nodes", "打开节点列表", "打开节点列表页查看该订阅分组，不会自动修改。")})
			} else if left <= 7*24*3600 {
				out = append(out, Advice{ID: "sub_expiring_" + sub.ID, Rule: "SUB_HEALTH", Severity: SeverityWarning,
					Title:          "订阅「" + sub.Name + "」即将到期",
					Evidence:       fmt.Sprintf("机场返回到期 %s，还剩 %s。", time.Unix(sub.Expire, 0).Format("2006-01-02"), ageText(left)),
					Recommendation: "提前续费避免断线；链式前置依赖该机场时尤其要提前。",
					Action:         gotoAction("nodes", "打开节点列表", "打开节点列表页查看该订阅分组，不会自动修改。")})
			}
		}
		if sub.Total > 0 {
			used := sub.Upload + sub.Download
			if used*10 >= sub.Total*9 {
				out = append(out, Advice{ID: "sub_traffic_" + sub.ID, Rule: "SUB_HEALTH", Severity: SeverityWarning,
					Title:          "订阅「" + sub.Name + "」流量快用完",
					Evidence:       fmt.Sprintf("已用 %.1f GB / 共 %.1f GB（%d%%）。", float64(used)/1e9, float64(sub.Total)/1e9, used*100/sub.Total),
					Recommendation: "去机场面板看剩余流量与重置日，必要时加购或换前置机场。",
					Action:         gotoAction("nodes", "打开节点列表", "打开节点列表页查看该订阅分组，不会自动修改。")})
			}
		}
		if len(evs) == 0 {
			continue
		}
		// 连续失败 ≥3。
		consecFail := 0
		for i := len(evs) - 1; i >= 0 && !evs[i].OK; i-- {
			consecFail++
		}
		if consecFail >= 3 {
			out = append(out, Advice{ID: "sub_fail_streak_" + sub.ID, Rule: "SUB_HEALTH", Severity: SeverityWarning,
				Title:          "订阅「" + sub.Name + "」连续更新失败",
				Evidence:       fmt.Sprintf("历史记录：最近 %d 次更新全部失败（最近一次 %s，原因分类 %s）。节点表停留在旧版本，机场换线路时前置引用会失效。", consecFail, time.Unix(evs[len(evs)-1].At, 0).Format("01-02 15:04"), evs[len(evs)-1].ErrKind),
				Recommendation: "连接状态下点刷新订阅（可经代理拉取）；仍失败多半是机场面板被墙或链接已重置，去面板换新链接。",
				Action: &Action{Kind: ActionRefreshSubs, Label: "刷新订阅",
					ConfirmText: "立即刷新全部订阅？自建节点与链式勾选保留，失效引用不会被静默删除。"}})
			continue
		}
		// 节点数骤降：last two successes.
		var okEvs []SubEvent
		for _, e := range evs {
			if e.OK {
				okEvs = append(okEvs, e)
			}
		}
		if len(okEvs) >= 2 {
			prev, cur := okEvs[len(okEvs)-2], okEvs[len(okEvs)-1]
			if prev.Nodes >= 10 && cur.Nodes*10 < prev.Nodes*7 && prev.Nodes-cur.Nodes >= 5 {
				out = append(out, Advice{ID: "sub_node_drop_" + sub.ID, Rule: "SUB_HEALTH", Severity: SeverityWarning,
					Title:          "订阅「" + sub.Name + "」节点数骤降",
					Evidence:       fmt.Sprintf("上次成功更新 %d 个节点，这次只剩 %d 个。机场可能在维护/下线线路，勾选的前置若在消失名单里会变成失效引用。", prev.Nodes, cur.Nodes),
					Recommendation: "先看顾问的失效引用卡；过段时间再刷新一次，恢复即是机场临时调整。",
					Action: &Action{Kind: ActionRefreshSubs, Label: "刷新订阅",
						ConfirmText: "立即刷新全部订阅？自建节点与链式勾选保留，失效引用不会被静默删除。"}})
			}
		}
		// 长期只能代理拉取：last 3 successes all proxy.
		if len(okEvs) >= 3 {
			last3 := okEvs[len(okEvs)-3:]
			allProxy := true
			for _, e := range last3 {
				if e.Route != "proxy" {
					allProxy = false
				}
			}
			if allProxy {
				out = append(out, Advice{ID: "sub_proxy_only_" + sub.ID, Rule: "SUB_HEALTH", Severity: SeverityInfo,
					Title:          "订阅「" + sub.Name + "」只能经代理更新",
					Evidence:       "最近 3 次成功更新都是经代理拉取，直连与 DoH 直连都不通（机场面板域名在本地网络不可达）。断开状态下它更新不了，这是网络环境问题、不是软件故障。",
					Recommendation: "保持连接时更新即可；路线记忆已记住代理路线，连接后更新会优先走它。"})
			}
		}
		// 长期未成功更新（有历史且 >14 天）。
		if len(okEvs) > 0 {
			lastOK := okEvs[len(okEvs)-1].At
			if now-lastOK > 14*24*3600 && consecFail < 3 {
				out = append(out, Advice{ID: "sub_stale_" + sub.ID, Rule: "SUB_HEALTH", Severity: SeverityInfo,
					Title:          "订阅「" + sub.Name + "」很久没更新成功",
					Evidence:       fmt.Sprintf("上次成功更新是 %s（%s前）。节点表可能已与机场现状脱节。", time.Unix(lastOK, 0).Format("01-02"), ageText(now-lastOK)),
					Recommendation: "点刷新订阅拉一次最新节点表。",
					Action: &Action{Kind: ActionRefreshSubs, Label: "刷新订阅",
						ConfirmText: "立即刷新全部订阅？自建节点与链式勾选保留，失效引用不会被静默删除。"}})
			}
		}
	}
	return out
}

func securityAdvices(s Snapshot) []Advice {
	var out []Advice
	var httpSubs []string
	for _, sub := range s.Subscriptions {
		if sub.Enabled && sub.Scheme == "http" {
			httpSubs = append(httpSubs, sub.Name)
		}
	}
	if len(httpSubs) > 0 {
		out = append(out, Advice{ID: "security_http_sub", Rule: "SECURITY", Severity: SeverityWarning,
			Title:          "订阅链接是明文 HTTP",
			Evidence:       "「" + strings.Join(httpSubs, "」「") + "」的订阅地址走 http://，拉取时链接与节点凭据在网络上明文可见，运营商或中间人能看到并篡改节点表。",
			Recommendation: "去机场面板换 https:// 订阅链接重新添加；换不了的机场至少只在连接状态下经代理更新。",
			Action:         gotoAction("nodes", "打开节点列表", "打开节点列表页查看订阅分组，不会自动修改。")})
	}
	if s.AllowLAN {
		out = append(out, Advice{ID: "security_allow_lan", Rule: "SECURITY", Severity: SeverityInfo,
			Title:          "局域网共享已开启",
			Evidence:       "混合代理端口对局域网开放，同网设备可直接用你的出口上网（消耗机场与出口流量），公共 Wi-Fi 下尤其危险。",
			Recommendation: "不用共享就到设置里关掉「允许局域网连接」；要用也只在自家网络开。",
			Action:         gotoAction("connect", "打开连接设置", "打开连接与启动页查看局域网共享开关，不会自动修改。")})
	}
	if s.NowUnix > 0 {
		last := s.History.LastBackupAt
		if last == 0 {
			out = append(out, Advice{ID: "security_no_backup", Rule: "SECURITY", Severity: SeverityInfo,
				Title:          "还没有导出过备份",
				Evidence:       "顾问历史里没有备份记录。自建节点（出口）不在任何订阅里，换机或数据损坏时只能靠备份恢复。",
				Recommendation: "到备份与恢复导出一份备份文件存好；导出后这条提醒自动消失。",
				Action:         gotoAction("backup", "打开备份与恢复", "打开备份与恢复页，不会自动导出。")})
		} else if s.NowUnix-last > 30*24*3600 {
			out = append(out, Advice{ID: "security_old_backup", Rule: "SECURITY", Severity: SeverityInfo,
				Title:          "备份已超过 30 天",
				Evidence:       fmt.Sprintf("上次导出备份是 %s（%s前），之后新增/修改的节点不在旧备份里。", time.Unix(last, 0).Format("2006-01-02"), ageText(s.NowUnix-last)),
				Recommendation: "重新导出一份备份覆盖旧的。",
				Action:         gotoAction("backup", "打开备份与恢复", "打开备份与恢复页，不会自动导出。")})
		}
	}
	return out
}

func sessionReviewAdvice(s Snapshot) []Advice {
	if s.Connected || s.NowUnix == 0 {
		return nil
	}
	var last *Session
	for i := len(s.History.Sessions) - 1; i >= 0; i-- {
		if s.History.Sessions[i].End > 0 {
			last = &s.History.Sessions[i]
			break
		}
	}
	if last == nil || s.NowUnix-last.End > 24*3600 {
		return nil
	}
	if last.Switches == 0 && last.Failures == 0 {
		return nil // clean manual session: nothing to review
	}
	dur := last.End - last.Start
	reason := map[string]string{
		"manual": "手动断开", "restart": "重连/切换节点", "error": "异常结束",
	}[last.Reason]
	if reason == "" {
		reason = "原因未记录"
	}
	ev := fmt.Sprintf("上次会话 %s → %s（%s），出口「%s」，结束方式：%s。期间前置自动切换 %d 次、探测失败 %d 次。",
		time.Unix(last.Start, 0).Format("01-02 15:04"), time.Unix(last.End, 0).Format("15:04"),
		ageText(dur), last.Exit, reason, last.Switches, last.Failures)
	if len(last.Fronts) > 0 {
		ev += "勾选前置：" + strings.Join(last.Fronts, "、") + "。"
	}
	rec := "切换/失败多说明当时前置不稳；结合前置失败趋势卡决定是否取消勾选问题前置。"
	return []Advice{{ID: "session_review", Rule: "SESSION_REVIEW", Severity: SeverityInfo,
		Title: "上次连接复盘", Evidence: ev, Recommendation: rec}}
}

func median(vals []int64) int64 {
	if len(vals) == 0 {
		return 0
	}
	cp := append([]int64(nil), vals...)
	sort.Slice(cp, func(i, j int) bool { return cp[i] < cp[j] })
	n := len(cp)
	if n%2 == 1 {
		return cp[n/2]
	}
	return (cp[n/2-1] + cp[n/2]) / 2
}

// ageText renders a duration in plain Chinese units.
func ageText(sec int64) string {
	switch {
	case sec < 60:
		return fmt.Sprintf("%d 秒", sec)
	case sec < 3600:
		return fmt.Sprintf("%d 分钟", sec/60)
	case sec < 24*3600:
		return fmt.Sprintf("%d 小时", sec/3600)
	default:
		return fmt.Sprintf("%d 天", sec/(24*3600))
	}
}
