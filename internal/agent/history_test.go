package agent

import (
	"strings"
	"testing"
)

const testNow = int64(1766700000) // fixed anchor

func baseSnap() Snapshot {
	return Snapshot{
		Connected: true, Mode: "global", ActiveMode: "global",
		SelectedID: "exit1", NowUnix: testNow,
		Nodes: []NodeInfo{{ID: "exit1", Name: "UK-VPS", GroupName: "自建", DelayMs: 180, DelayKnown: true, DelayAt: testNow - 3600}},
	}
}

func findAdvicePrefix(rep Report, idPrefix string) *Advice {
	for i := range rep.Advices {
		if strings.HasPrefix(rep.Advices[i].ID, idPrefix) {
			return &rep.Advices[i]
		}
	}
	return nil
}

func TestDelayStaleOnlyWithTimestamp(t *testing.T) {
	s := baseSnap()
	s.Nodes[0].DelayAt = testNow - 25*3600
	if findAdvicePrefix(Evaluate(s), "delay_stale") == nil {
		t.Fatal("25h-old delay must be flagged stale")
	}
	s.Nodes[0].DelayAt = 0 // pre-timestamp measurement: never guess age
	if findAdvicePrefix(Evaluate(s), "delay_stale") != nil {
		t.Fatal("delay without timestamp must not be called stale")
	}
	s.Nodes[0].DelayAt = testNow - 3600
	if findAdvicePrefix(Evaluate(s), "delay_stale") != nil {
		t.Fatal("1h-old delay is fresh")
	}
}

func TestFrontFailTrendAndChainSlowTrend(t *testing.T) {
	s := baseSnap()
	s.Fronts = []FrontInfo{{Ref: "jp1", Resolved: true, ID: "jp1", Name: "日本高速01", Country: "JP"}}
	for i := 0; i < 3; i++ {
		s.History.FrontFails = append(s.History.FrontFails,
			FrontFailure{Front: "日本高速01", Exit: "UK-VPS", At: testNow - int64(i*3600), Kind: "probe_failed"})
	}
	// 4 chain events: median 280, latest 900 (>2x and >+300).
	for _, hot := range []int64{270, 280, 290, 900} {
		s.History.Chain = append(s.History.Chain, ChainEvent{
			At: testNow - 600, Exit: "UK-VPS", Front: "日本高速01", HotMs: hot, OK: true, Source: "manual"})
	}
	rep := Evaluate(s)
	if findAdvicePrefix(rep, "front_fail_trend_") == nil {
		t.Fatal("3 front failures in 24h must warn")
	}
	slow := findAdvicePrefix(rep, "chain_slow_trend_")
	if slow == nil || !strings.Contains(slow.Evidence, "900") {
		t.Fatalf("chain slowdown trend missing/wrong: %+v", slow)
	}
	// Two failures only: silent.
	s.History.FrontFails = s.History.FrontFails[:2]
	if findAdvicePrefix(Evaluate(s), "front_fail_trend_") != nil {
		t.Fatal("2 failures must not warn")
	}
}

func TestSubscriptionHealth(t *testing.T) {
	s := baseSnap()
	s.Subscriptions = []SubInfo{
		{ID: "g1", Name: "机场A", Enabled: true, Scheme: "https", Expire: testNow + 3*24*3600, Total: 100, Upload: 60, Download: 35},
		{ID: "g2", Name: "机场B", Enabled: true, Scheme: "http"},
	}
	for i := 0; i < 3; i++ {
		s.History.Subs = append(s.History.Subs, SubEvent{GroupID: "g2", Name: "机场B", At: testNow - int64(i*3600), OK: false, ErrKind: "timeout"})
	}
	// Node drop for g1: 65 -> 40.
	s.History.Subs = append(s.History.Subs,
		SubEvent{GroupID: "g1", At: testNow - 86400, OK: true, Nodes: 65, Route: "direct"},
		SubEvent{GroupID: "g1", At: testNow - 3600, OK: true, Nodes: 40, Route: "direct"})
	rep := Evaluate(s)
	for _, id := range []string{"sub_expiring_g1", "sub_traffic_g1", "sub_node_drop_g1", "sub_fail_streak_g2", "security_http_sub"} {
		if findAdvicePrefix(rep, id) == nil {
			t.Fatalf("missing advice %s in %+v", id, rep.Advices)
		}
	}
}

func TestSecurityAndSessionReview(t *testing.T) {
	s := baseSnap()
	s.Connected = false
	s.AllowLAN = true
	s.History.LastBackupAt = testNow - 40*24*3600
	s.History.Sessions = []Session{{Start: testNow - 7200, End: testNow - 3600, Exit: "UK-VPS",
		Fronts: []string{"日本01"}, Switches: 2, Failures: 1, Reason: "manual"}}
	rep := Evaluate(s)
	for _, id := range []string{"security_allow_lan", "security_old_backup", "session_review"} {
		if findAdvicePrefix(rep, id) == nil {
			t.Fatalf("missing advice %s", id)
		}
	}
	// Clean session: no review card.
	s.History.Sessions[0].Switches, s.History.Sessions[0].Failures = 0, 0
	if findAdvicePrefix(Evaluate(s), "session_review") != nil {
		t.Fatal("clean session must not produce review card")
	}
}

func TestIgnoredFilteringAndUndoFlag(t *testing.T) {
	s := baseSnap()
	s.AllowLAN = true
	s.History.Ignored = map[string]int64{"security_allow_lan": testNow}
	s.History.LastAdoption = &Adoption{At: testNow, Kind: ActionSelectNode, Label: "切换节点到「X」"}
	rep := Evaluate(s)
	if findAdvicePrefix(rep, "security_allow_lan") != nil {
		t.Fatal("ignored card must be filtered")
	}
	if len(rep.Ignored) != 1 || rep.Ignored[0].Title == "" {
		t.Fatalf("ignored list must carry title for restore: %+v", rep.Ignored)
	}
	if !rep.CanUndo || rep.UndoLabel == "" {
		t.Fatal("undo flag/label missing")
	}
	s.History.LastAdoption.Undone = true
	if Evaluate(s).CanUndo {
		t.Fatal("undone adoption must not offer undo again")
	}
}

func TestHistoryTrimCaps(t *testing.T) {
	h := History{DelayAt: map[string]int64{}}
	for i := 0; i < MaxSubEvents+50; i++ {
		h.Subs = append(h.Subs, SubEvent{At: int64(i)})
	}
	for i := 0; i < MaxDelayStamps+10; i++ {
		h.DelayAt[string(rune(i%26+97))+string(rune(i))] = int64(i)
	}
	h.Trim()
	if len(h.Subs) != MaxSubEvents || h.Subs[0].At != 50 {
		t.Fatalf("sub cap wrong: len=%d first=%d", len(h.Subs), h.Subs[0].At)
	}
	if len(h.DelayAt) > MaxDelayStamps {
		t.Fatalf("delay stamp cap wrong: %d", len(h.DelayAt))
	}
}

func TestPatrolStateMachine(t *testing.T) {
	st := PatrolState{}
	var notify bool
	st, notify = PatrolStep(st, false)
	if notify {
		t.Fatal("first failure must not notify")
	}
	st, notify = PatrolStep(st, false)
	if !notify {
		t.Fatal("second consecutive failure must notify")
	}
	st, notify = PatrolStep(st, false)
	if notify {
		t.Fatal("same streak must not re-notify")
	}
	st, _ = PatrolStep(st, true)
	st, notify = PatrolStep(st, false)
	if notify || st.ConsecutiveFails != 1 {
		t.Fatal("success must reset streak and re-arm")
	}
	if ValidPatrolInterval(7) != 10 || ValidPatrolInterval(30) != 30 {
		t.Fatal("interval whitelist wrong")
	}
}

func TestJudgePrecheck(t *testing.T) {
	ok := JudgePrecheck(PrecheckFacts{HasSelected: true, SelectedName: "UK", ExitComplete: true,
		FrontsChecked: 3, FrontsResolved: 3, Port: 2080, PortFreeKnown: true, PortFree: true})
	if ok.Severe || len(ok.Issues) != 0 || len(ok.Warnings) != 0 {
		t.Fatalf("healthy facts must pass silently: %+v", ok)
	}
	bad := JudgePrecheck(PrecheckFacts{HasSelected: true, SelectedName: "UK", ExitComplete: true,
		FrontsChecked: 2, FrontsResolved: 0, Port: 2080, PortFreeKnown: true, PortFree: false,
		ExitDomain: "exit.example.com", DNSKnown: true, DNSOK: false})
	if !bad.Severe || len(bad.Issues) != 2 || len(bad.Warnings) != 1 {
		t.Fatalf("dead fronts + busy port = 2 issues, DNS = warning: %+v", bad)
	}
	partial := JudgePrecheck(PrecheckFacts{HasSelected: true, ExitComplete: true, FrontsChecked: 3, FrontsResolved: 2})
	if partial.Severe || len(partial.Warnings) != 1 {
		t.Fatalf("partial fronts = warning only: %+v", partial)
	}
}

func TestExplainRoute(t *testing.T) {
	ctx := RouteContext{Mode: "smart", DefaultRule: "proxy",
		DirectProcesses: []string{"wechat.exe"}, BlockProcesses: []string{"ads.exe"},
		ProcessExits:    map[string]string{"chrome.exe": "UK-VPS"},
		CustomRules:     []RouteRule{{Type: "domain_suffix", Value: "example.com", Outbound: "direct"}},
		EnabledRuleSets: map[string]string{"geosite-cn": "direct", "geolocation-!cn": "proxy", "ads": "reject"}}
	cases := []struct{ in, verdict string }{
		{"wechat.exe", "direct"}, {"ads.exe", "reject"}, {"chrome.exe", "proxy"},
		{"www.example.com", "direct"}, {"https://youtube.com/watch?v=1", "ruleset"},
		{"unknown.exe", "proxy"},
	}
	for _, c := range cases {
		if got := ExplainRoute(c.in, ctx); got.Verdict != c.verdict {
			t.Fatalf("ExplainRoute(%q)=%s want %s (%+v)", c.in, got.Verdict, c.verdict, got)
		}
	}
	ctx.Mode = "global"
	if got := ExplainRoute("wechat.exe", ctx); got.Verdict != "proxy" {
		t.Fatal("global mode must explain everything proxies")
	}
}

func TestRedactReportText(t *testing.T) {
	in := "exit 86.53.180.55:9800 sub https://panel.example.com/api/v1/client/subscribe?token=SECRET123 " +
		"uuid=123e4567-e89b-12d3-a456-426614174000 time 2026-12-25 15:04:05 v6 2400:3200::1 password=hunter2"
	out := RedactReportText(in)
	for _, leak := range []string{"86.53.180.55", "panel.example.com", "SECRET123", "123e4567", "2400:3200", "hunter2"} {
		if strings.Contains(out, leak) {
			t.Fatalf("report leaked %q: %s", leak, out)
		}
	}
	if !strings.Contains(out, "15:04:05") {
		t.Fatalf("time must survive redaction: %s", out)
	}
}

// v1.0.4Beta1 item 7 (Liu device): after switching checked fronts
// to another airport and measuring a normal whole chain, the old
// front's slow-trend card must disappear; same front measured
// normal again also clears; same front still slow still warns.
func TestChainSlowTrendScopedToCheckedFronts(t *testing.T) {
	mk := func(checked string, extraHot int64) Snapshot {
		s := baseSnap() // selected exit UK-VPS
		s.Fronts = []FrontInfo{{Ref: "f1", Resolved: true, ID: "f1", Name: checked}}
		// Old front history: median 280, latest 6286 (Liu's numbers).
		for i, hot := range []int64{270, 280, 290, 280, 275, 285, 6286} {
			s.History.Chain = append(s.History.Chain, ChainEvent{
				At: testNow - int64(3600-i*60), Exit: "UK-VPS",
				Front: "🇯🇵日本高速04|BGP|CUCM", HotMs: hot, OK: true, Source: "patrol"})
		}
		if extraHot > 0 {
			s.History.Chain = append(s.History.Chain, ChainEvent{
				At: testNow - 60, Exit: "UK-VPS", Front: checked,
				HotMs: extraHot, OK: true, Source: "manual"})
		}
		return s
	}
	// Switched to a 顺畅 front + normal manual measurement: no card.
	if a := findAdvicePrefix(Evaluate(mk("🇭🇰香港高速01", 260)), "chain_slow_trend_"); a != nil {
		t.Fatalf("old unchecked front slow card must disappear: %+v", a)
	}
	// Same front still checked and still slow: card stays.
	if a := findAdvicePrefix(Evaluate(mk("🇯🇵日本高速04|BGP|CUCM", 0)), "chain_slow_trend_"); a == nil {
		t.Fatal("checked front still slow must warn")
	}
	// Same front checked but newest measurement normal: card clears.
	if a := findAdvicePrefix(Evaluate(mk("🇯🇵日本高速04|BGP|CUCM", 285)), "chain_slow_trend_"); a != nil {
		t.Fatalf("new normal measurement must clear slow card: %+v", a)
	}
	// Different selected exit: old exit history must not warn.
	s := mk("🇯🇵日本高速04|BGP|CUCM", 0)
	s.Nodes[0].Name = "UK-SOCKS"
	if a := findAdvicePrefix(Evaluate(s), "chain_slow_trend_"); a != nil {
		t.Fatalf("other exit history must not warn: %+v", a)
	}
	// Front-fail trend likewise scoped to checked fronts.
	s = baseSnap()
	s.Fronts = []FrontInfo{{Ref: "f1", Resolved: true, ID: "f1", Name: "香港高速01"}}
	for i := 0; i < 3; i++ {
		s.History.FrontFails = append(s.History.FrontFails,
			FrontFailure{Front: "日本高速01", Exit: "UK-VPS", At: testNow - int64(i*3600), Kind: "probe_failed"})
	}
	if a := findAdvicePrefix(Evaluate(s), "front_fail_trend_"); a != nil {
		t.Fatalf("unchecked front fail trend must not warn: %+v", a)
	}
}

// v1.0.4Beta1 item 7 expanded (Liu device): Japan 02 / United
// States 03 fail-trend cards resurfaced after switching checked
// fronts to 顺畅 and after ignoring them. Trend cards must match
// the checked set by fingerprint id (rename-proof), carry stable
// IDs, and an ignore must keep the same front's card away.
func TestTrendCardsStableIDAndIgnore(t *testing.T) {
	mk := func() Snapshot {
		s := baseSnap() // selected exit UK-VPS
		// Checked front renamed by subscription update: same
		// fingerprint id, new display name.
		s.Fronts = []FrontInfo{{Ref: "fp-jp02", Resolved: true, ID: "fp-jp02", Name: "Japan 02（新名）"}}
		for i := 0; i < 3; i++ {
			s.History.FrontFails = append(s.History.FrontFails, FrontFailure{
				Front: "🇯🇵Japan 02", FrontID: "fp-jp02", Exit: "UK-VPS",
				At: testNow - int64(i*3600), Kind: "probe_failed"})
		}
		return s
	}
	// Checked (by id, despite rename) + 3 real failures: card with
	// stable fingerprint ID and current display name.
	a := findAdvicePrefix(Evaluate(mk()), "front_fail_trend_")
	if a == nil || a.ID != "front_fail_trend_fp-jp02" ||
		!strings.Contains(a.Title, "Japan 02（新名）") {
		t.Fatalf("checked renamed front must warn with stable ID: %+v", a)
	}
	// Ignored by stable ID: re-diagnosis must not resurrect.
	s := mk()
	s.History.Ignored = map[string]int64{"front_fail_trend_fp-jp02": testNow}
	if findAdvicePrefix(Evaluate(s), "front_fail_trend_") != nil {
		t.Fatal("ignored stable-ID card must stay away")
	}
	// Ignored under the legacy name-based ID (pre-Beta1): also stays.
	s = mk()
	s.History.Ignored = map[string]int64{"front_fail_trend_🇯🇵Japan 02": testNow}
	if findAdvicePrefix(Evaluate(s), "front_fail_trend_") != nil {
		t.Fatal("legacy ignored card must stay away")
	}
	// Front unchecked (switched airport): no card even unignored.
	s = mk()
	s.Fronts = []FrontInfo{{Ref: "fp-hk", Resolved: true, ID: "fp-hk", Name: "香港高速01"}}
	if findAdvicePrefix(Evaluate(s), "front_fail_trend_") != nil {
		t.Fatal("unchecked old front fail card must disappear")
	}
	// Chain slow trend: stable ID + ignore likewise.
	s = baseSnap()
	s.Fronts = []FrontInfo{{Ref: "fp-jp04", Resolved: true, ID: "fp-jp04", Name: "日本高速04（新名）"}}
	for i, hot := range []int64{270, 280, 290, 6286} {
		s.History.Chain = append(s.History.Chain, ChainEvent{
			At: testNow - int64(3600-i*60), Exit: "UK-VPS",
			Front: "🇯🇵日本高速04|BGP|CUCM", FrontID: "fp-jp04",
			HotMs: hot, OK: true, Source: "patrol"})
	}
	a = findAdvicePrefix(Evaluate(s), "chain_slow_trend_")
	if a == nil || a.ID != "chain_slow_trend_fp-jp04" {
		t.Fatalf("slow trend must carry stable ID: %+v", a)
	}
	s.History.Ignored = map[string]int64{"chain_slow_trend_fp-jp04": testNow}
	if findAdvicePrefix(Evaluate(s), "chain_slow_trend_") != nil {
		t.Fatal("ignored slow-trend card must stay away")
	}
}
