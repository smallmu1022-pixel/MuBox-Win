package agent

// Beta4 top-three判定锁定 (Liu 2026-12-27): rule-set stale /
// auto-update failure, front quality score, exit-IP change.
// Each rule must stay silent on insufficient evidence.

import (
	"strings"
	"testing"
)

func TestRuleSetStaleAdvice(t *testing.T) {
	now := int64(1798200000)
	base := func() Snapshot {
		s := baseSnapshot()
		s.NowUnix = now
		s.RuleSets = []RuleSetInfo{
			{Key: "geosite-cn", Enabled: true, UpdatedAt: now - 3600,
				AutoUpdate: true, IntervalMin: 1440},
		}
		return s
	}
	// Fresh file: silent.
	if a := ruleSetStaleAdvice(base()); a != nil {
		t.Fatalf("fresh rule set carded: %+v", a)
	}
	// Age > interval*2: warning with set/age/interval + actions.
	s := base()
	s.RuleSets[0].UpdatedAt = now - 49*3600
	a := ruleSetStaleAdvice(s)
	if a == nil || a.Severity != SeverityWarning ||
		!strings.Contains(a.Evidence, "geosite-cn") ||
		!strings.Contains(a.Evidence, "1440") ||
		a.Action == nil || a.Action.Kind != ActionRefreshRuleSets ||
		a.SecondaryAction == nil || a.SecondaryAction.Page != "route" {
		t.Fatalf("stale rule set not carded correctly: %+v", a)
	}
	// Exactly 2x is not over: silent.
	s = base()
	s.RuleSets[0].UpdatedAt = now - 48*3600
	if a := ruleSetStaleAdvice(s); a != nil {
		t.Fatalf("exactly 2x interval carded: %+v", a)
	}
	// Auto-update off: age alone never cards (manual by choice).
	s = base()
	s.RuleSets[0].UpdatedAt = now - 100*3600
	s.RuleSets[0].AutoUpdate = false
	if a := ruleSetStaleAdvice(s); a != nil {
		t.Fatalf("auto off age carded: %+v", a)
	}
	// Missing file: age unknown, evidence insufficient, silent.
	s = base()
	s.RuleSets[0].UpdatedAt = 0
	if a := ruleSetStaleAdvice(s); a != nil {
		t.Fatalf("missing file carded: %+v", a)
	}
	// Disabled set: silent even when ancient.
	s = base()
	s.RuleSets[0].UpdatedAt = now - 100*3600
	s.RuleSets[0].Enabled = false
	if a := ruleSetStaleAdvice(s); a != nil {
		t.Fatalf("disabled set carded: %+v", a)
	}
	// Failure after last success cards even when file is fresh.
	s = base()
	s.RuleSets[0].AutoFailAt = now - 600
	s.RuleSets[0].AutoFailKind = "timeout"
	a = ruleSetStaleAdvice(s)
	if a == nil || !strings.Contains(a.Evidence, "失败") ||
		!strings.Contains(a.Evidence, "timeout") {
		t.Fatalf("auto-update failure not carded: %+v", a)
	}
	// Failure superseded by a later success: silent.
	s = base()
	s.RuleSets[0].AutoFailAt = s.RuleSets[0].UpdatedAt - 600
	if a := ruleSetStaleAdvice(s); a != nil {
		t.Fatalf("superseded failure carded: %+v", a)
	}
}

func qualitySnapshot() Snapshot {
	s := baseSnapshot()
	s.CurrentFront = "慢前置"
	s.Fronts = []FrontInfo{
		{Ref: "a", Resolved: true, ID: "frontA", Name: "慢前置",
			DelayMs: 450, DelayKnown: true},
		{Ref: "b", Resolved: true, ID: "frontB", Name: "快前置",
			DelayMs: 60, DelayKnown: true},
	}
	s.History.Chain = []ChainEvent{
		{At: s.NowUnix - 600, Exit: "UK-VPS-Vision", Front: "慢前置",
			FrontID: "frontA", HotMs: 2600, OK: true, Source: "manual"},
		{At: s.NowUnix - 600, Exit: "UK-VPS-Vision", Front: "快前置",
			FrontID: "frontB", HotMs: 420, OK: true, Source: "manual"},
	}
	return s
}

func TestFrontQualityRecommend(t *testing.T) {
	s := qualitySnapshot()
	sel := selectedNode(s)
	a := frontQualityAdvice(s, sel)
	if a == nil || a.ID != "front_quality_recommend" ||
		a.Severity != SeverityWarning {
		t.Fatalf("quality gap not recommended: %+v", a)
	}
	// Both totals + components shown; recommendation, no switch action.
	for _, want := range []string{"慢前置", "快前置", "总分", "整链热延迟", "稳定性", "不会自动切换"} {
		if !strings.Contains(a.Evidence+a.Recommendation, want) {
			t.Fatalf("quality card missing %q: %+v", want, a)
		}
	}
	if a.Action == nil || a.Action.Kind != ActionGotoPage {
		t.Fatalf("quality action must be manual goto, got %+v", a.Action)
	}
	// Small gap (<=15): silent.
	s = qualitySnapshot()
	s.Fronts[0].DelayMs = 80
	s.History.Chain[0].HotMs = 600
	if a := frontQualityAdvice(s, sel); a != nil {
		t.Fatalf("small gap carded: %+v", a)
	}
	// Current delay unknown: 数据不足 info, never a hard judgement.
	s = qualitySnapshot()
	s.Fronts[0].DelayKnown, s.Fronts[0].DelayMs = false, 0
	a = frontQualityAdvice(s, sel)
	if a == nil || a.ID != "front_quality_insufficient" ||
		a.Severity != SeverityInfo || !strings.Contains(a.Evidence, "不硬判") {
		t.Fatalf("missing current delay not insufficient-info: %+v", a)
	}
	// No alternative with delay: insufficient too.
	s = qualitySnapshot()
	s.Fronts[1].DelayKnown, s.Fronts[1].DelayMs = false, 0
	if a := frontQualityAdvice(s, sel); a == nil ||
		a.ID != "front_quality_insufficient" {
		t.Fatalf("missing alternative delay not insufficient: %+v", a)
	}
	// Missing hot measurement: neutral 20, labelled, still judges
	// on delay+stability when the gap is decisive.
	s = qualitySnapshot()
	s.History.Chain = nil
	a = frontQualityAdvice(s, sel)
	if a == nil || a.ID != "front_quality_recommend" ||
		!strings.Contains(a.Evidence, "中性 20") {
		t.Fatalf("missing hot not neutral-labelled: %+v", a)
	}
	// Stability: 4 failures in 24h zero the stability component.
	if got := stabilityScore(4); got != 0 {
		t.Fatalf("stabilityScore(4)=%v want 0", got)
	}
	if got := delayScore(100); got != 40 {
		t.Fatalf("delayScore(100)=%v want 40", got)
	}
	if got := delayScore(-1); got != 0 {
		t.Fatalf("delayScore(-1)=%v want 0", got)
	}
	if got := hotScore(500); got != 40 {
		t.Fatalf("hotScore(500)=%v want 40", got)
	}
	// Single front / disconnected / unknown current: silent.
	s = qualitySnapshot()
	s.Fronts = s.Fronts[:1]
	if a := frontQualityAdvice(s, sel); a != nil {
		t.Fatalf("single front carded: %+v", a)
	}
	s = qualitySnapshot()
	s.Connected = false
	if a := frontQualityAdvice(s, sel); a != nil {
		t.Fatalf("disconnected carded: %+v", a)
	}
	s = qualitySnapshot()
	s.CurrentFront = ""
	if a := frontQualityAdvice(s, sel); a != nil {
		t.Fatalf("unknown current front carded: %+v", a)
	}
}

func TestExitIPChangeRecordAndAdvice(t *testing.T) {
	now := int64(1798200000)
	var h History
	// First sighting: baseline only.
	if RecordExitIPObservation(&h, "exit1", "UK-VPS-Vision", "1.2.3.4", now) {
		t.Fatal("first sighting recorded as change")
	}
	// Same IP again: nothing.
	if RecordExitIPObservation(&h, "exit1", "UK-VPS-Vision", "1.2.3.4", now+600) {
		t.Fatal("same IP recorded as change")
	}
	// Manual switch to another node: baseline only, never reports.
	if RecordExitIPObservation(&h, "exit2", "机场节点", "5.6.7.8", now+700) {
		t.Fatal("manual switch recorded as change")
	}
	// Same exit, new IP: change recorded.
	if !RecordExitIPObservation(&h, "exit1", "UK-VPS-Vision", "9.9.9.9", now+800) {
		t.Fatal("same-exit IP change not recorded")
	}
	// Hourly cap: another change within the hour is suppressed
	// but the baseline moves.
	if RecordExitIPObservation(&h, "exit1", "UK-VPS-Vision", "8.8.8.8", now+900) {
		t.Fatal("hourly cap not enforced")
	}
	if h.LastExitIP["exit1"].IP != "8.8.8.8" {
		t.Fatalf("baseline did not move: %+v", h.LastExitIP["exit1"])
	}
	// After the hour, a further change records again.
	if !RecordExitIPObservation(&h, "exit1", "UK-VPS-Vision", "7.7.7.7", now+800+3601) {
		t.Fatal("post-hour change not recorded")
	}
	if len(h.ExitIPChanges) != 2 {
		t.Fatalf("changes=%d want 2", len(h.ExitIPChanges))
	}

	s := baseSnapshot()
	s.NowUnix = now + 800 + 3601
	s.History = h
	sel := selectedNode(s)
	a := exitIPChangeAdvice(s, sel)
	if a == nil || a.Severity != SeverityWarning ||
		!strings.Contains(a.Evidence, "8.8.8.8") ||
		!strings.Contains(a.Evidence, "7.7.7.7") {
		t.Fatalf("exit IP change card wrong: %+v", a)
	}
	// Card ID is per-event so ignore silences only this change.
	if !strings.HasPrefix(a.ID, "exit_ip_changed_exit1_") {
		t.Fatalf("card ID not per-event: %s", a.ID)
	}
	// Change older than 24h: silent.
	s.NowUnix = now + 800 + 3601 + 25*3600
	if a := exitIPChangeAdvice(s, sel); a != nil {
		t.Fatalf("stale change carded: %+v", a)
	}
	// Different selected exit: silent.
	s = baseSnapshot()
	s.NowUnix = now + 900
	s.History = h
	s.SelectedID = "hk1"
	if a := exitIPChangeAdvice(s, selectedNode(s)); a != nil {
		t.Fatalf("other exit carded: %+v", a)
	}
	// Trim caps the change list.
	h2 := History{}
	for i := 0; i < MaxExitIPChange+10; i++ {
		h2.ExitIPChanges = append(h2.ExitIPChanges, ExitIPChange{At: int64(i)})
	}
	h2.Trim()
	if len(h2.ExitIPChanges) != MaxExitIPChange {
		t.Fatalf("trim cap=%d want %d", len(h2.ExitIPChanges), MaxExitIPChange)
	}
}
