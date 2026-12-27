package agent

// Beta4 advisor additions (Liu 2026-12-27 selected top three):
// rule-set stale/auto-update-failure card, front quality-score
// recommendation, exit-IP change reminder. All local, all
// evidence-gated: insufficient evidence stays silent or says so,
// never a hard judgement. Recommendation only — nothing here
// switches fronts or nodes by itself.

import (
	"fmt"
	"strings"
	"time"
)

// ---------- 1. 规则集过期 / 自动更新失败 ----------

// ruleSetStaleAdvice fires when an enabled rule set's local file
// is older than twice the configured auto-update interval (the
// scheduler should have refreshed it at least twice by then), or
// when the latest automatic update failed after the last success.
// A missing file (UpdatedAt=0) is NOT stale evidence: the kernel
// then uses the remote definition, and age is unknown — silent.
// Age judgement needs the auto-update switch on; with it off the
// user chose manual updates, only a recorded failure still speaks.
func ruleSetStaleAdvice(s Snapshot) *Advice {
	if s.NowUnix == 0 || len(s.RuleSets) == 0 {
		return nil
	}
	var lines []string
	for _, rs := range s.RuleSets {
		if !rs.Enabled {
			continue
		}
		intervalMin := rs.IntervalMin
		if intervalMin < 15 {
			intervalMin = 15
		}
		failed := rs.AutoFailAt > 0 && rs.AutoFailAt > rs.UpdatedAt
		stale := rs.AutoUpdate && rs.UpdatedAt > 0 &&
			s.NowUnix-rs.UpdatedAt > int64(intervalMin)*60*2
		if !failed && !stale {
			continue
		}
		age := "本地文件时间未知"
		if rs.UpdatedAt > 0 {
			age = fmt.Sprintf("上次更新 %s（%s前）",
				time.Unix(rs.UpdatedAt, 0).Format("01-02 15:04"),
				ageText(s.NowUnix-rs.UpdatedAt))
		}
		line := fmt.Sprintf("「%s」%s，自动更新间隔 %d 分钟", rs.Key, age, intervalMin)
		if stale {
			line += "，已超过间隔的 2 倍"
		}
		if failed {
			line += fmt.Sprintf("；最近一次自动更新在 %s 失败",
				time.Unix(rs.AutoFailAt, 0).Format("01-02 15:04"))
			if rs.AutoFailKind != "" {
				line += "（" + rs.AutoFailKind + "）"
			}
			line += "，旧文件继续生效"
		}
		lines = append(lines, line)
	}
	if len(lines) == 0 {
		return nil
	}
	return &Advice{ID: "ruleset_stale", Rule: "RULESET_STALE", Severity: SeverityWarning,
		Title: "规则集过期或自动更新失败",
		Evidence: strings.Join(lines, "；") +
			"。规则集太旧会让分流判定跟不上（新域名走错路、广告规则失效）。",
		Recommendation: "点「立即更新」手动刷新全部已启用规则集；若反复失败，到规则集页看定时更新开关与间隔，连接代理后再更新成功率更高。",
		Action: &Action{Kind: ActionRefreshRuleSets, Label: "立即更新",
			ConfirmText: "立即下载更新全部已启用规则集？失败的规则集保留旧文件，更新后重连生效。"},
		SecondaryAction: gotoAction("route", "打开规则集页",
			"打开路由/规则集页查看每个规则集的上次更新时间与定时更新设置，不会自动修改。")}
}

// ---------- 2. 前置质量分推荐 ----------

// Front quality score (Liu 2026-12-27): delay 40 + whole-chain
// hot latency 40 + 24h stability 20. Recommend only when the
// current front trails the best checked alternative by >15
// points; the card shows both totals and every component so the
// judgement is checkable. Delay is required evidence on both
// sides — without it the card says 数据不足 instead of guessing.
// A missing hot measurement scores a neutral 20 and is labelled
// as such, never presented as measured.
const frontQualityGap = 15.0

type frontScore struct {
	front     FrontInfo
	delay     float64
	hot       float64
	hotKnown  bool
	hotMs     int64
	stability float64
	fails24h  int
	total     float64
}

func delayScore(ms int) float64 {
	switch {
	case ms < 0:
		return 0 // measured timeout/failure
	case ms <= 100:
		return 40
	case ms <= 300:
		return 40 - float64(ms-100)/200*20
	case ms <= 500:
		return 20 - float64(ms-300)/200*20
	default:
		return 0
	}
}

func hotScore(ms int64) float64 {
	switch {
	case ms <= 500:
		return 40
	case ms <= 1500:
		return 40 - float64(ms-500)/1000*20
	case ms <= 3000:
		return 20 - float64(ms-1500)/1500*20
	default:
		return 0
	}
}

func stabilityScore(fails24h int) float64 {
	v := 20 - float64(fails24h)*5
	if v < 0 {
		return 0
	}
	return v
}

// scoreFront builds one front's score from snapshot + history.
// Hot latency is the latest successful whole-chain measurement
// for this exit+front within 24h; older proves nothing about now.
func scoreFront(s Snapshot, selName string, f FrontInfo) frontScore {
	fs := frontScore{front: f, delay: delayScore(f.DelayMs), hot: 20}
	var latestAt int64
	for _, e := range s.History.Chain {
		if !e.OK || e.HotMs <= 0 || e.Exit != selName {
			continue
		}
		match := (e.FrontID != "" && f.ID != "" && e.FrontID == f.ID) ||
			(e.FrontID == "" && e.Front == f.Name)
		if match && e.At > latestAt && s.NowUnix-e.At <= 24*3600 {
			latestAt, fs.hotMs, fs.hotKnown = e.At, e.HotMs, true
		}
	}
	if fs.hotKnown {
		fs.hot = hotScore(fs.hotMs)
	}
	for _, fl := range s.History.FrontFails {
		if fl.Exit != selName || s.NowUnix-fl.At > 24*3600 {
			continue
		}
		if (fl.FrontID != "" && f.ID != "" && fl.FrontID == f.ID) ||
			(fl.FrontID == "" && fl.Front == f.Name) {
			fs.fails24h++
		}
	}
	fs.stability = stabilityScore(fs.fails24h)
	fs.total = fs.delay + fs.hot + fs.stability
	return fs
}

func (fs frontScore) describe() string {
	hot := "整链热延迟未测（按中性 20 分计）"
	if fs.hotKnown {
		hot = fmt.Sprintf("整链热延迟 %d ms 得 %.0f 分", fs.hotMs, fs.hot)
	}
	return fmt.Sprintf("总分 %.0f（延迟 %d ms 得 %.0f 分，%s，近 24 小时失败 %d 次稳定性得 %.0f 分）",
		fs.total, fs.front.DelayMs, fs.delay, hot, fs.fails24h, fs.stability)
}

func frontQualityAdvice(s Snapshot, sel *NodeInfo) *Advice {
	if !s.Connected || sel == nil || s.NowUnix == 0 || s.CurrentFront == "" {
		return nil
	}
	var checked []FrontInfo
	var current *FrontInfo
	for i, f := range s.Fronts {
		if !f.Resolved || f.Disabled {
			continue
		}
		checked = append(checked, f)
		if f.Name == s.CurrentFront {
			current = &s.Fronts[i]
		}
	}
	if len(checked) < 2 || current == nil {
		return nil
	}
	insufficient := func(why string) *Advice {
		return &Advice{ID: "front_quality_insufficient", Rule: "FRONT_QUALITY",
			Severity: SeverityInfo, Title: "前置质量分数据不足",
			Evidence: "当前前置「" + current.Name + "」" + why +
				"，顾问不硬判哪个前置更好。",
			Recommendation: "对勾选前置测速、再测一次整链，数据齐了顾问才会按质量分推荐。",
			Action:         testAction(s, "立即测速"),
			SecondaryAction: chainTestActionIfEligible(s)}
	}
	if !current.DelayKnown || current.DelayMs == 0 {
		return insufficient("没有可用延迟记录")
	}
	cur := scoreFront(s, sel.Name, *current)
	var best *frontScore
	for _, f := range checked {
		if f.Name == current.Name || !f.DelayKnown || f.DelayMs == 0 {
			continue
		}
		sc := scoreFront(s, sel.Name, f)
		if best == nil || sc.total > best.total {
			copied := sc
			best = &copied
		}
	}
	if best == nil {
		return insufficient("的备选前置都没有可用延迟记录")
	}
	if best.total-cur.total <= frontQualityGap {
		return nil
	}
	return &Advice{ID: "front_quality_recommend", Rule: "FRONT_QUALITY",
		Severity: SeverityWarning,
		Title:    "有质量分明显更高的前置可换",
		Evidence: fmt.Sprintf("当前前置「%s」%s；勾选备选「%s」%s，高 %.0f 分（超过 %.0f 分才推荐）。质量分=延迟 40+整链热延迟 40+近 24 小时稳定性 20，延迟低但带宽被掐的前置会在整链热延迟上露馅。",
			cur.front.Name, cur.describe(), best.front.Name, best.describe(),
			best.total-cur.total, frontQualityGap),
		Recommendation: fmt.Sprintf("推荐手动把前置换到「%s」或优先勾选它；这是推荐，顾问不会自动切换，内核 urltest 故障切换保持不变。换完测一次整链对比热延迟确认。",
			best.front.Name),
		Action: gotoAction("nodes", "打开节点列表",
			"打开节点列表页手动调整链式前置勾选，不会自动切换前置。"),
		SecondaryAction: chainTestActionIfEligible(s)}
}

// ---------- 3. 出口 IP 变化提醒 ----------

// RecordExitIPObservation folds one observed exit IP (queried
// through the proxy while connected) into history, keyed by the
// selected node's fingerprint id. First sighting of an exit is
// only a baseline. A different IP for the SAME exit records a
// change event — at most one per exit per hour; suppressed
// changes still move the baseline so the next comparison is
// against the newest IP. Manual node switching lands on a
// different key and never reports. Returns true when a change
// event was recorded.
func RecordExitIPObservation(h *History, exitID, exitName, ip string, now int64) bool {
	if exitID == "" || ip == "" || now == 0 {
		return false
	}
	if h.LastExitIP == nil {
		h.LastExitIP = map[string]ExitIPRecord{}
	}
	prev, seen := h.LastExitIP[exitID]
	h.LastExitIP[exitID] = ExitIPRecord{IP: ip, At: now, Name: exitName}
	if !seen || prev.IP == "" || prev.IP == ip {
		return false
	}
	for i := len(h.ExitIPChanges) - 1; i >= 0; i-- {
		if h.ExitIPChanges[i].ExitID == exitID {
			if now-h.ExitIPChanges[i].At < 3600 {
				return false // hourly cap per exit
			}
			break
		}
	}
	h.ExitIPChanges = append(h.ExitIPChanges, ExitIPChange{
		ExitID: exitID, ExitName: exitName,
		OldIP: prev.IP, NewIP: ip, At: now,
	})
	return true
}

// exitIPChangeAdvice surfaces the latest recorded change for the
// currently selected exit within 24h. The card ID carries the
// event time so ignoring it silences this change only, not every
// future one.
func exitIPChangeAdvice(s Snapshot, sel *NodeInfo) *Advice {
	if sel == nil || s.NowUnix == 0 {
		return nil
	}
	var latest *ExitIPChange
	for i := range s.History.ExitIPChanges {
		c := &s.History.ExitIPChanges[i]
		if c.ExitID == sel.ID && (latest == nil || c.At > latest.At) {
			latest = c
		}
	}
	if latest == nil || s.NowUnix-latest.At > 24*3600 {
		return nil
	}
	return &Advice{
		ID:       fmt.Sprintf("exit_ip_changed_%s_%d", sel.ID, latest.At),
		Rule:     "EXIT_IP_CHANGED",
		Severity: SeverityWarning,
		Title:    "出口 IP 发生变化",
		Evidence: fmt.Sprintf("同一出口「%s」的出口 IP 在 %s 由 %s 变为 %s（手动换节点不会触发这条）。固定出口 IP 本应不变，变化可能意味着机场/出口侧换了落地，或链路被切到了别的出口。",
			sel.Name, time.Unix(latest.At, 0).Format("01-02 15:04"),
			latest.OldIP, latest.NewIP),
		Recommendation: "回主界面刷新出口 IP 确认当前值；若账号绑定固定 IP，先确认新 IP 可用再继续登录敏感账号。不需要提醒可忽略本卡（只忽略这一次变化）。",
		Action: gotoAction("dashboard", "回主界面看出口 IP",
			"回主界面查看/刷新出口 IP，不会自动切换节点。")}
}
