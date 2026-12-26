package agent

import (
	"encoding/json"
	"strings"
	"testing"
)

func node(id, name, group, country string, delay int) NodeInfo {
	return NodeInfo{ID: id, Name: name, GroupID: group, GroupName: group,
		Protocol: "vless", Country: country, Subscription: group != "manual",
		DelayMs: delay, DelayKnown: delay != 0}
}

func baseSnapshot() Snapshot {
	return Snapshot{
		Connected: true, Mode: "smart", ActiveMode: "smart", Takeover: "tun",
		SelectedID: "exit1",
		Nodes: []NodeInfo{
			node("exit1", "UK-VPS-Vision", "manual", "GB", 180),
			node("hk1", "香港高速01", "airport", "HK", 40),
			node("hk2", "香港高速02", "airport", "HK", 55),
			node("jp1", "日本高速04", "airport", "JP", 70),
			node("sg1", "新加坡01", "airport", "SG", 90),
		},
		DNSBackupEnabled: true, DNSProbeKnown: true,
		DNSStrategy: "ipv4_only", IPFamilyKnown: true, HasIPv4: true,
		LogEnabled: true, LogHasData: true,
		NowUnix: 1798200000,
	}
}

func findAdvice(r Report, id string) *Advice {
	for i := range r.Advices {
		if r.Advices[i].ID == id {
			return &r.Advices[i]
		}
	}
	return nil
}

func TestHealthySnapshotNoWarnings(t *testing.T) {
	r := Evaluate(baseSnapshot())
	if r.WarningCount != 0 {
		t.Fatalf("healthy snapshot: warnings=%d advices=%+v", r.WarningCount, r.Advices)
	}
	if findAdvice(r, "dns_ok") == nil || findAdvice(r, "process_route_entry") == nil {
		t.Fatalf("info cards missing: %+v", r.Advices)
	}
	// Refresh adoption actions must be reachable from cards, not dead code.
	if a := findAdvice(r, "subscription_maintenance"); a == nil || a.Action == nil || a.Action.Kind != ActionRefreshSubs {
		t.Fatalf("refresh-subscriptions action unreachable: %+v", a)
	}
	if a := findAdvice(r, "dns_ok"); a.Action == nil || a.Action.Kind != ActionRefreshRuleSets {
		t.Fatalf("info cards missing: %+v", r.Advices)
	}
}

func TestSelectedUnreachableAndDisabled(t *testing.T) {
	s := baseSnapshot()
	s.Nodes[0].DelayMs = -1
	r := Evaluate(s)
	a := findAdvice(r, "selected_unreachable")
	if a == nil || a.Severity != SeverityCritical || a.Action == nil || a.Action.Kind != ActionSelectNode {
		t.Fatalf("unreachable advice wrong: %+v", a)
	}
	s = baseSnapshot()
	s.Nodes[0].Disabled = true
	r = Evaluate(s)
	if findAdvice(r, "selected_disabled") == nil {
		t.Fatalf("disabled advice missing: %+v", r.Advices)
	}
	// No selected node at all.
	s = baseSnapshot()
	s.SelectedID = ""
	if findAdvice(Evaluate(s), "no_selected") == nil {
		t.Fatal("no_selected advice missing")
	}
}

func TestHighLatencyNeedsMaterialAlternative(t *testing.T) {
	s := baseSnapshot()
	s.Nodes[0].GroupID, s.Nodes[0].GroupName = "airport", "airport"
	s.Nodes[0].DelayMs = 600
	r := Evaluate(s)
	a := findAdvice(r, "selected_high_latency")
	if a == nil || a.Action.Kind != ActionSelectNode || a.Action.TargetID != "hk1" {
		t.Fatalf("high latency advice wrong: %+v", a)
	}
	// Alternative only slightly faster: advice stays, action is test.
	s.Nodes[1].DelayMs = 520
	s.Nodes[2].DelayMs = 540
	s.Nodes[3].DelayMs = 560
	s.Nodes[4].DelayMs = 580
	a = findAdvice(Evaluate(s), "selected_high_latency")
	if a == nil || a.Action.Kind != ActionTestDelays {
		t.Fatalf("immaterial alternative must not propose switch: %+v", a)
	}
	// Under threshold: no advice.
	s.Nodes[0].DelayMs = 200
	if findAdvice(Evaluate(s), "selected_high_latency") != nil {
		t.Fatal("200ms must not trigger high-latency advice")
	}
}

func TestDelayMissingNeverClaimsStale(t *testing.T) {
	s := baseSnapshot()
	s.MergedSubscriptions = true
	s.Nodes[0].DelayMs, s.Nodes[0].DelayKnown = 0, false
	// One OTHER untested node: evidence must say 另有 1 个, not
	// count the selected node itself (Liu 2026-12-25).
	s.Nodes[1].DelayMs, s.Nodes[1].DelayKnown = 0, false
	r := Evaluate(s)
	a := findAdvice(r, "delay_unknown")
	if a == nil || a.Severity != SeverityWarning {
		t.Fatalf("delay_unknown must be warning: %+v", a)
	}
	if r.WarningCount == 0 {
		t.Fatalf("delay_unknown must count toward badge: %+v", r)
	}
	if !strings.Contains(a.Evidence, "另有 1 个") || !strings.Contains(a.Evidence, "旧记录无测速时间戳") || strings.Contains(a.Title, "过期") {
		t.Fatalf("count/timestamp wording wrong: %+v", a)
	}
	// Manual exit tests the manual group even with merged
	// subscriptions on — never hijacked to __merged__.
	if a.Action == nil || a.Action.GroupID != "manual" {
		t.Fatalf("delay test must target manual group: %+v", a.Action)
	}
	// With DelayAt the evidence cites the time instead, and a
	// recent ok chain probe is noted as link-healthy.
	s.Nodes[0].DelayAt = 1798200000
	s.ChainProbeKnown, s.ChainProbeFailed, s.ChainProbeMs = true, false, 280
	a = findAdvice(Evaluate(s), "delay_unknown")
	if a == nil || !strings.Contains(a.Evidence, "上次测速时间为") ||
		strings.Contains(a.Evidence, "旧记录无测速时间戳") ||
		!strings.Contains(a.Evidence, "整链探测正常（280 ms）") {
		t.Fatalf("DelayAt/chain-ok wording wrong: %+v", a)
	}
}

func TestSelectedCardsTestOwnGroupNotMerged(t *testing.T) {
	// Unreachable card (no faster alternative to switch to).
	s := baseSnapshot()
	s.MergedSubscriptions = true
	s.Nodes[0].DelayMs, s.Nodes[0].DelayKnown = -1, true
	for i := 1; i < len(s.Nodes); i++ {
		s.Nodes[i].DelayMs, s.Nodes[i].DelayKnown = 0, false
	}
	a := findAdvice(Evaluate(s), "selected_unreachable")
	if a == nil || a.Action == nil || a.Action.GroupID != "manual" {
		t.Fatalf("unreachable test must target manual group: %+v", a)
	}
	// High-latency card without a material alternative.
	s = baseSnapshot()
	s.MergedSubscriptions = true
	s.Nodes[0].DelayMs = 600
	for i := 1; i < len(s.Nodes); i++ {
		s.Nodes[i].DelayMs = 560
	}
	a = findAdvice(Evaluate(s), "selected_high_latency")
	if a == nil || a.Action == nil || a.Action.GroupID != "manual" {
		t.Fatalf("high-latency test must target manual group: %+v", a)
	}
	// Selected airport node tests its airport group, not merged.
	s.Nodes[0].GroupID, s.Nodes[0].GroupName = "airport", "良心云"
	a = findAdvice(Evaluate(s), "selected_high_latency")
	if a == nil || a.Action == nil || a.Action.GroupID != "airport" {
		t.Fatalf("high-latency test must target selected group: %+v", a)
	}
}

func TestFailoverCandidates(t *testing.T) {
	s := baseSnapshot()
	s.FailoverEnabled = true
	s.FailoverCandidates = []CandidateInfo{{Ref: "gone", Resolved: false}, {Ref: "hk1", Resolved: true, DelayMs: -1, DelayKnown: true}}
	if findAdvice(Evaluate(s), "failover_no_candidate") == nil {
		t.Fatal("all-dead configured candidates must warn")
	}
	// One usable candidate: quiet.
	s.FailoverCandidates = append(s.FailoverCandidates, CandidateInfo{Ref: "jp1", Resolved: true, DelayMs: 70, DelayKnown: true})
	if findAdvice(Evaluate(s), "failover_no_candidate") != nil {
		t.Fatal("usable candidate must not warn")
	}
	// No configured candidates but same-group fallback exists: quiet.
	s = baseSnapshot()
	s.FailoverEnabled = true
	s.Nodes[0].GroupID = "airport"
	if findAdvice(Evaluate(s), "failover_no_candidate") != nil {
		t.Fatal("same-group fallback must not warn")
	}
	// Manual exit alone in its group, no candidates: warn.
	s = baseSnapshot()
	s.FailoverEnabled = true
	if findAdvice(Evaluate(s), "failover_no_candidate") == nil {
		t.Fatal("lone manual exit with failover on must warn")
	}
	// Failover off: never warn.
	s.FailoverEnabled = false
	if findAdvice(Evaluate(s), "failover_no_candidate") != nil {
		t.Fatal("failover off must not warn")
	}
}

func TestChainMissingRefAndSameRegion(t *testing.T) {
	s := baseSnapshot()
	s.Fronts = []FrontInfo{
		{Ref: "hk1", Resolved: true, ID: "hk1", Name: "香港高速01", Country: "HK", DelayMs: 40, DelayKnown: true},
		{Ref: "hk2", Resolved: true, ID: "hk2", Name: "香港高速02", Country: "HK", DelayMs: 55, DelayKnown: true},
		{Ref: "deadbeefdeadbeef", Resolved: false},
	}
	r := Evaluate(s)
	if findAdvice(r, "chain_missing_ref") == nil {
		t.Fatalf("missing ref advice absent: %+v", r.Advices)
	}
	a := findAdvice(r, "chain_same_region")
	if a == nil || a.Action == nil || a.Action.Kind != ActionApplyFronts {
		t.Fatalf("same-region advice wrong: %+v", a)
	}
	// Recommendation: distinct countries, wording separates 已勾选/推荐.
	countries := map[string]bool{}
	byID := map[string]NodeInfo{}
	for _, n := range s.Nodes {
		byID[n.ID] = n
	}
	for _, id := range a.Action.TargetIDs {
		countries[byID[id].Country] = true
	}
	if len(countries) < 2 {
		t.Fatalf("recommended fronts not diverse: %v", a.Action.TargetIDs)
	}
	if !strings.Contains(a.Evidence, "已勾选") || !strings.Contains(a.Recommendation, "推荐组合（尚未采纳）") {
		t.Fatalf("selected vs recommended wording unclear: %+v", a)
	}
	// Diverse fronts already: quiet.
	s.Fronts = []FrontInfo{
		{Ref: "hk1", Resolved: true, ID: "hk1", Name: "香港高速01", Country: "HK", DelayMs: 40, DelayKnown: true},
		{Ref: "jp1", Resolved: true, ID: "jp1", Name: "日本高速04", Country: "JP", DelayMs: 70, DelayKnown: true},
	}
	if findAdvice(Evaluate(s), "chain_same_region") != nil {
		t.Fatal("diverse fronts must not warn")
	}
}

func TestChainBrokenLayering(t *testing.T) {
	const now = 1798200000
	front := func(id string, ms int, kind string, at int64) FrontInfo {
		return FrontInfo{Ref: id, Resolved: true, ID: id, Country: "HK",
			DelayMs: ms, DelayKnown: ms != 0, DelayAt: at, DelayErrKind: kind}
	}
	mk := func(fronts []FrontInfo) Snapshot {
		s := baseSnapshot()
		s.Fronts = fronts
		s.ChainProbeKnown, s.ChainProbeFailed = true, true
		return s
	}
	// All fronts fresh-failed, non-DNS -> front layer.
	a := findAdvice(Evaluate(mk([]FrontInfo{
		front("hk1", -1, DelayErrTimeout, now), front("jp1", -1, DelayErrRefused, now),
	})), "chain_broken")
	if a == nil || !strings.Contains(a.Evidence, "前置层") || a.Rule != "CHAIN_BROKEN_FRONT" {
		t.Fatalf("front-layer localisation wrong: %+v", a)
	}
	// All fronts fresh-OK -> exit layer.
	a = findAdvice(Evaluate(mk([]FrontInfo{front("hk1", 40, "", now)})), "chain_broken")
	if a == nil || !strings.Contains(a.Evidence, "出口层") {
		t.Fatalf("exit-layer localisation wrong: %+v", a)
	}
	// Liu ipv6_only case: 7 fronts -1, all parse failures -> DNS
	// layer first, title/recommendation must not say swap fronts.
	var dnsFronts []FrontInfo
	for i := 0; i < 7; i++ {
		dnsFronts = append(dnsFronts, front("f"+string(rune('a'+i)), -1, DelayErrDNS, now))
	}
	s := mk(dnsFronts)
	s.DNSStrategy, s.HasIPv6 = "ipv6_only", true // address exists, parse still fails
	a = findAdvice(Evaluate(s), "chain_broken")
	if a == nil || a.Rule != "CHAIN_BROKEN_DNS" ||
		!strings.Contains(a.Title, "DNS") ||
		!strings.Contains(a.Evidence, "7/7") ||
		!strings.Contains(a.Recommendation, "仅 IPv4") ||
		!strings.Contains(a.Recommendation, "不要换前置") ||
		a.Action == nil || a.Action.Page != "dns" {
		t.Fatalf("dns-majority must localise to DNS layer: %+v", a)
	}
	// Strategy/address mismatch alone also wins over front blame,
	// even with non-DNS failures.
	s = mk([]FrontInfo{front("hk1", -1, DelayErrTimeout, now)})
	s.DNSStrategy, s.HasIPv6 = "ipv6_only", false
	a = findAdvice(Evaluate(s), "chain_broken")
	if a == nil || a.Rule != "CHAIN_BROKEN_DNS" {
		t.Fatalf("strategy mismatch must localise to DNS layer: %+v", a)
	}
	// DNS minority (1/3) with all failed -> still front layer.
	a = findAdvice(Evaluate(mk([]FrontInfo{
		front("a", -1, DelayErrDNS, now), front("b", -1, DelayErrTimeout, now),
		front("c", -1, DelayErrTimeout, now),
	})), "chain_broken")
	if a == nil || a.Rule != "CHAIN_BROKEN_FRONT" {
		t.Fatalf("dns minority must stay front layer: %+v", a)
	}
	// Mixed OK/bad -> uncertain with explicit counts.
	a = findAdvice(Evaluate(mk([]FrontInfo{
		front("a", 40, "", now), front("b", -1, DelayErrTimeout, now),
		front("c", 0, "", 0),
	})), "chain_broken")
	if a == nil || !strings.Contains(a.Evidence, "不确定") ||
		!strings.Contains(a.Evidence, "正常 1、失败 1、未测/过期 1") {
		t.Fatalf("mixed evidence must be uncertain with counts: %+v", a)
	}
	// Stale (>24h) and pre-Beta4 (no DelayAt) records are untested,
	// never proof: all-stale-failed must not blame fronts.
	a = findAdvice(Evaluate(mk([]FrontInfo{
		front("a", -1, DelayErrTimeout, now-25*3600), front("b", -1, "", 0),
	})), "chain_broken")
	if a == nil || !strings.Contains(a.Evidence, "不确定") ||
		!strings.Contains(a.Evidence, "未测/过期 2") {
		t.Fatalf("stale/no-timestamp must be uncertain: %+v", a)
	}
	// Disabled fronts leave the denominator: 1 enabled OK + 1
	// disabled failed -> exit layer, total counts enabled only.
	dis := front("b", -1, DelayErrTimeout, now)
	dis.Disabled = true
	a = findAdvice(Evaluate(mk([]FrontInfo{front("a", 40, "", now), dis})), "chain_broken")
	if a == nil || !strings.Contains(a.Evidence, "出口层") ||
		!strings.Contains(a.Evidence, "启用前置 1 个") {
		t.Fatalf("disabled front must not enter denominator: %+v", a)
	}
	// No delay evidence -> uncertain, never guessed.
	a = findAdvice(Evaluate(mk([]FrontInfo{
		{Ref: "hk1", Resolved: true, ID: "hk1", Country: "HK"},
	})), "chain_broken")
	if a == nil || !strings.Contains(a.Evidence, "不确定") {
		t.Fatalf("insufficient evidence must say uncertain: %+v", a)
	}
}

func TestFrontBlameSuppressedGate(t *testing.T) {
	const now = 1798200000
	front := func(ms int, kind string, at int64) FrontInfo {
		return FrontInfo{Ref: "x", Resolved: true, ID: "x",
			DelayMs: ms, DelayKnown: ms != 0, DelayAt: at, DelayErrKind: kind}
	}
	cases := []struct {
		name   string
		mutate func(*Snapshot)
		want   bool // suppressed
	}{
		{"all fresh non-dns failed: blame", func(s *Snapshot) {
			s.Fronts = []FrontInfo{front(-1, DelayErrTimeout, now), front(-1, DelayErrRefused, now)}
		}, false},
		{"dns majority: suppress", func(s *Snapshot) {
			s.Fronts = []FrontInfo{front(-1, DelayErrDNS, now), front(-1, DelayErrDNS, now), front(-1, DelayErrTimeout, now)}
		}, true},
		{"strategy mismatch: suppress", func(s *Snapshot) {
			s.DNSStrategy, s.HasIPv6 = "ipv6_only", false
			s.Fronts = []FrontInfo{front(-1, DelayErrTimeout, now)}
		}, true},
		{"all ok exit suspect: suppress", func(s *Snapshot) {
			s.Fronts = []FrontInfo{front(40, "", now)}
		}, true},
		{"mixed: suppress", func(s *Snapshot) {
			s.Fronts = []FrontInfo{front(40, "", now), front(-1, DelayErrTimeout, now)}
		}, true},
		{"unknown: suppress", func(s *Snapshot) {
			s.Fronts = []FrontInfo{front(0, "", 0)}
		}, true},
		{"stale: suppress", func(s *Snapshot) {
			s.Fronts = []FrontInfo{front(-1, DelayErrTimeout, now-25*3600)}
		}, true},
		{"no fronts: suppress", func(s *Snapshot) { s.Fronts = nil }, true},
	}
	for _, c := range cases {
		s := baseSnapshot()
		c.mutate(&s)
		if got := FrontBlameSuppressed(s); got != c.want {
			t.Errorf("%s: FrontBlameSuppressed=%v want %v", c.name, got, c.want)
		}
	}
}

func TestDNSFunctionalTrigger(t *testing.T) {
	const now = 1798200000
	// Has a global IPv6 address but fresh parse failures exist:
	// functional evidence must still fire the card.
	s := baseSnapshot()
	s.DNSStrategy, s.HasIPv6 = "ipv6_only", true
	s.Nodes[1].DelayMs, s.Nodes[1].DelayKnown = -1, true
	s.Nodes[1].DelayAt, s.Nodes[1].DelayErrKind = now, DelayErrDNS
	s.Nodes[2].DelayMs, s.Nodes[2].DelayKnown = -1, true
	s.Nodes[2].DelayAt, s.Nodes[2].DelayErrKind = now, DelayErrDNS
	a := findAdvice(Evaluate(s), "dns_strategy_mismatch")
	if a == nil || !strings.Contains(a.Evidence, "2 个启用节点解析失败") ||
		!strings.Contains(a.Evidence, "有地址不等于有 IPv6 连通") ||
		!strings.Contains(a.Recommendation, "不要先换前置") {
		t.Fatalf("functional dns trigger wrong: %+v", a)
	}
	// No global address + parse failures: both evidences cited.
	s.HasIPv6 = false
	a = findAdvice(Evaluate(s), "dns_strategy_mismatch")
	if a == nil || !strings.Contains(a.Evidence, "没有全局 IPv6 地址") ||
		!strings.Contains(a.Evidence, "互相印证") {
		t.Fatalf("no-address + parse failure wording wrong: %+v", a)
	}
	// Stale parse failures do not trigger when address exists.
	s.HasIPv6 = true
	s.Nodes[1].DelayAt, s.Nodes[2].DelayAt = now-25*3600, now-25*3600
	if findAdvice(Evaluate(s), "dns_strategy_mismatch") != nil {
		t.Fatal("stale parse failures must not trigger functional card")
	}
	// Timeout failures are not parse evidence.
	s.Nodes[1].DelayAt, s.Nodes[1].DelayErrKind = now, DelayErrTimeout
	s.Nodes[2].DelayAt, s.Nodes[2].DelayErrKind = now, DelayErrTimeout
	if findAdvice(Evaluate(s), "dns_strategy_mismatch") != nil {
		t.Fatal("timeout failures must not trigger dns card")
	}
}

func TestChainFrontSlow(t *testing.T) {
	s := baseSnapshot()
	s.Fronts = []FrontInfo{{Ref: "jp1", Resolved: true, ID: "jp1", Name: "日本高速04", Country: "JP", DelayMs: 70, DelayKnown: true}}
	s.CurrentFront = "日本高速04"
	s.ChainProbeKnown, s.ChainProbeMs = true, 3905
	a := findAdvice(Evaluate(s), "chain_front_slow")
	if a == nil || !strings.Contains(a.Evidence, "3905") {
		t.Fatalf("slow probe advice wrong: %+v", a)
	}
	s.ChainProbeMs = 630
	if findAdvice(Evaluate(s), "chain_front_slow") != nil {
		t.Fatal("630ms probe must not warn")
	}
	s.FrontFailCount = 3
	if findAdvice(Evaluate(s), "chain_front_slow") == nil {
		t.Fatal("repeated front failures must warn")
	}
}

func TestDNSRules(t *testing.T) {
	s := baseSnapshot()
	s.DNSProbeSwitched = true
	if findAdvice(Evaluate(s), "dns_backup_active") == nil {
		t.Fatal("backup takeover must warn")
	}
	// Probe unknown: no DNS advice either way.
	s = baseSnapshot()
	s.DNSProbeKnown = false
	r := Evaluate(s)
	if findAdvice(r, "dns_backup_active") != nil || findAdvice(r, "dns_ok") != nil {
		t.Fatal("unknown probe must produce no DNS verdict")
	}
	// Strategy mismatch only with interface evidence.
	s = baseSnapshot()
	s.DNSStrategy = "ipv6_only"
	s.HasIPv6 = false
	if findAdvice(Evaluate(s), "dns_strategy_mismatch") == nil {
		t.Fatal("ipv6_only without IPv6 must warn")
	}
	s.HasIPv6 = true
	if findAdvice(Evaluate(s), "dns_strategy_mismatch") != nil {
		t.Fatal("ipv6_only with IPv6 must not warn")
	}
	s.HasIPv6 = false
	s.IPFamilyKnown = false
	if findAdvice(Evaluate(s), "dns_strategy_mismatch") != nil {
		t.Fatal("unknown interface evidence must not warn")
	}
}

func TestSettingsConflicts(t *testing.T) {
	s := baseSnapshot()
	s.Mode, s.ActiveMode = "global", "global"
	s.DirectProcessCount = 12
	if findAdvice(Evaluate(s), "settings_global_process_rules") == nil {
		t.Fatal("global mode + process rules must warn")
	}
	s.Mode, s.ActiveMode = "smart", "global"
	r := Evaluate(s)
	if findAdvice(r, "settings_global_process_rules") != nil {
		t.Fatal("smart mode process rules are effective, no warning")
	}
	if findAdvice(r, "settings_mode_pending") == nil {
		t.Fatal("mode changed without reconnect must warn")
	}
}

func TestLogErrorClassification(t *testing.T) {
	s := baseSnapshot()
	s.LogLines = []string{
		"2026-12-25 00:01:00 dial tcp: i/o timeout",
		"2026-12-25 00:02:00 dial tcp: i/o timeout",
		"2026-12-25 00:03:00 dial tcp: i/o timeout password=hunter2",
		"2026-12-25 00:04:00 connection refused",
	}
	a := findAdvice(Evaluate(s), "log_repeated_errors")
	if a == nil || !strings.Contains(a.Evidence, "连接超时 3 次") || !strings.Contains(a.Evidence, "2026-12-25 00:03:00") {
		t.Fatalf("log classification wrong: %+v", a)
	}
	if strings.Contains(a.Evidence, "hunter2") {
		t.Fatal("secret leaked into evidence")
	}
	if !strings.Contains(a.Evidence, "脱敏示例：") || a.Action == nil ||
		a.Action.Kind != ActionGotoPage || a.Action.Page != "agent-log" || a.Action.Search != "timeout" {
		t.Fatalf("log card must carry masked sample + log search action: %+v", a)
	}
	// Single transient timeout: quiet.
	s.LogLines = []string{"2026-12-25 00:01:00 dial tcp: i/o timeout"}
	if findAdvice(Evaluate(s), "log_repeated_errors") != nil {
		t.Fatal("single timeout must not alarm")
	}
	// Kernel start failure: immediate critical.
	s.LogLines = []string{"2026-12-25 00:01:00 FATAL start service error"}
	a = findAdvice(Evaluate(s), "log_repeated_errors")
	if a == nil || a.Severity != SeverityCritical {
		t.Fatalf("kernel failure must be critical: %+v", a)
	}
}

func TestReportCountsDeterministic(t *testing.T) {
	s := baseSnapshot()
	s.Nodes[0].DelayMs = -1
	s.Mode, s.ActiveMode = "global", "global"
	s.DirectProcessCount = 3
	r1, r2 := Evaluate(s), Evaluate(s)
	if r1.WarningCount != 2 || r1.WarningCount != r2.WarningCount || r1.InfoCount != r2.InfoCount {
		t.Fatalf("counts wrong: warnings=%d infos=%d", r1.WarningCount, r1.InfoCount)
	}
}

func TestMaskingAndSerialization(t *testing.T) {
	secretUUID := "11111111-2222-4333-8444-555555555555"
	line := "dial vless://" + secretUUID + "@example.com:443 password=hunter2 token=abc123 user=alice"
	masked := MaskText(line)
	for _, secret := range []string{secretUUID, "hunter2", "abc123", "alice"} {
		if strings.Contains(masked, secret) {
			t.Fatalf("MaskText leaked %q: %s", secret, masked)
		}
	}
	s := baseSnapshot()
	s.LogLines = []string{
		"2026-12-25 00:01:00 FATAL " + line,
	}
	raw, err := json.Marshal(Evaluate(s))
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{secretUUID, "hunter2", "abc123"} {
		if strings.Contains(string(raw), secret) {
			t.Fatalf("report JSON leaked %q", secret)
		}
	}
}

func TestPolicyWhitelist(t *testing.T) {
	for kind := range AllowedActionKinds {
		if err := ValidateActionKind(kind); err != nil {
			t.Fatalf("allowed kind rejected: %s", kind)
		}
	}
	for _, kind := range []string{"shell", "disconnect", "save_settings", "open_url", "write_file", ""} {
		if err := ValidateActionKind(kind); err == nil {
			t.Fatalf("forbidden kind allowed: %q", kind)
		}
	}
	if err := ValidatePage("agent"); err == nil {
		t.Fatal("non-app page must be rejected")
	}
	if err := ValidatePage("dns"); err != nil {
		t.Fatal("app page rejected")
	}
}

func TestParseChainProbe(t *testing.T) {
	known, failed, ms, fails := ParseChainProbe([]string{
		"2026-12-25 00:01:00 chain probe ok exit=UK front=日本04 ms=630",
		"2026-12-25 00:02:00 chain front failed exit=UK front=日本04 err=timeout",
		"2026-12-25 00:03:00 chain probe FAILED exit=UK all 2 fronts failed err=timeout",
	})
	if !known || !failed || fails != 1 {
		t.Fatalf("parse wrong: known=%v failed=%v ms=%d fails=%d", known, failed, ms, fails)
	}
	known, failed, ms, _ = ParseChainProbe([]string{
		"chain probe FAILED exit=UK err=x",
		"chain front switched exit=UK front=新加坡01 ms=4180 (pinned 10m0s, then auto)",
	})
	if !known || failed || ms != 4180 {
		t.Fatalf("switch parse wrong: known=%v failed=%v ms=%d", known, failed, ms)
	}
	known, _, _, _ = ParseChainProbe([]string{"unrelated line"})
	if known {
		t.Fatal("no probe line must be unknown")
	}
}

func TestInsufficientEvidenceNoWarning(t *testing.T) {
	s := baseSnapshot()
	s.DNSProbeKnown = false
	s.IPFamilyKnown = false
	s.DNSStrategy = "ipv6_only"
	s.LogLines = []string{"single i/o timeout"}
	r := Evaluate(s)
	if r.WarningCount != 0 {
		t.Fatalf("insufficient evidence must not warn: warnings=%d advices=%+v", r.WarningCount, r.Advices)
	}
}

func TestDNSDirectLimitedIsInfoNotWarning(t *testing.T) {
	// Liu log 2026-12-24: direct probes blocked, primary DoH kept
	// through the proxy and resolving fine. Info card only, never
	// counts toward the badge, never the old warning card.
	s := baseSnapshot()
	s.DNSProbeKnown = false
	s.LogLines = []string{"2026-12-24 23:39:38 DNS 直连探测未通（直连环境受限），已用主 DNS 经代理连接，不影响使用"}
	r := Evaluate(s)
	a := findAdvice(r, "dns_direct_limited")
	if a == nil || a.Severity != SeverityInfo {
		t.Fatalf("direct-limited must be info card: %+v", r.Advices)
	}
	if findAdvice(r, "dns_remote_failed") != nil {
		t.Fatal("direct-limited must not produce the warning card")
	}
	for _, adv := range r.Advices {
		if adv.ID == "dns_direct_limited" && adv.Severity != SeverityInfo {
			t.Fatal("direct-limited counted as warning")
		}
	}
	// Later switch marker supersedes.
	s.LogLines = append(s.LogLines, "2026-12-24 23:40:00 备用 DNS 已切换: https://1.1.1.1/dns-query -> https://8.8.8.8/dns-query")
	if findAdvice(Evaluate(s), "dns_direct_limited") != nil {
		t.Fatal("superseded direct-limited marker must not show")
	}
}

func TestDNSBackupCheckFailedWarns(t *testing.T) {
	// Invalid backup address blocks the connect: real failure.
	s := baseSnapshot()
	s.DNSProbeKnown = false
	s.LogLines = []string{"2026-12-25 00:01:00 backup dns check failed: 备用 DNS 地址不合法"}
	r := Evaluate(s)
	a := findAdvice(r, "dns_remote_failed")
	if a == nil || a.Severity != SeverityWarning {
		t.Fatalf("backup check failed must warn: %+v", r.Advices)
	}
	if findAdvice(r, "dns_direct_limited") != nil {
		t.Fatal("backup failure must not be downgraded to info")
	}
}

func TestDNSBackupActiveStillWarns(t *testing.T) {
	s := baseSnapshot()
	s.DNSProbeKnown, s.DNSProbeSwitched = true, true
	r := Evaluate(s)
	a := findAdvice(r, "dns_backup_active")
	if a == nil || a.Severity != SeverityWarning {
		t.Fatalf("backup takeover must stay warning: %+v", r.Advices)
	}
}

func TestNotConnectedAdvice(t *testing.T) {
	s := baseSnapshot()
	s.Connected = false
	s.ActiveMode = ""
	if findAdvice(Evaluate(s), "not_connected") == nil {
		t.Fatal("not_connected advice missing")
	}
}

func TestLogInsufficientEvidenceCard(t *testing.T) {
	s := baseSnapshot()
	s.LogEnabled, s.LogHasData = false, false
	s.LogLines = []string{"i/o timeout", "i/o timeout", "i/o timeout"}
	r := Evaluate(s)
	a := findAdvice(r, "log_insufficient")
	if a == nil || a.Severity != SeverityInfo || a.Action == nil || a.Action.Page != "agent-log" {
		t.Fatalf("log-off must show info insufficient card: %+v", a)
	}
	if findAdvice(r, "log_repeated_errors") != nil {
		t.Fatal("log-off must not classify errors")
	}
	if r.WarningCount != 0 {
		t.Fatalf("insufficient card must not count toward badge: %d", r.WarningCount)
	}
	s.LogEnabled, s.LogHasData = true, false
	if findAdvice(Evaluate(s), "log_insufficient") == nil {
		t.Fatal("log on but empty must show insufficient card")
	}
}

func TestChainTestEligibility(t *testing.T) {
	okSnap := baseSnapshot()
	okSnap.ActiveFrontCount = 2
	okSnap.DefaultRule = "proxy"
	if ok, reason := ChainTestEligibility(okSnap); !ok || reason != "" {
		t.Fatalf("smart+proxy+active fronts must be eligible: ok=%v reason=%q", ok, reason)
	}
	global := okSnap
	global.Mode, global.ActiveMode, global.DefaultRule = "global", "global", "direct"
	if ok, _ := ChainTestEligibility(global); !ok {
		t.Fatal("global mode must be eligible regardless of default rule")
	}
	cases := []struct {
		name   string
		mutate func(*Snapshot)
		want   string
	}{
		{"not connected", func(s *Snapshot) { s.Connected = false }, "未连接"},
		{"no fronts at all", func(s *Snapshot) { s.ActiveFrontCount = 0 }, "未启用链式前置"},
		{"checked not reconnected", func(s *Snapshot) {
			s.ActiveFrontCount = 0
			s.Fronts = []FrontInfo{{Ref: "jp1", Resolved: true, ID: "jp1"}}
		}, "需重连"},
		{"smart default direct", func(s *Snapshot) { s.DefaultRule = "direct" }, "默认规则不是代理"},
		{"smart default reject", func(s *Snapshot) { s.DefaultRule = "reject" }, "默认规则不是代理"},
	}
	for _, c := range cases {
		s := okSnap
		c.mutate(&s)
		ok, reason := ChainTestEligibility(s)
		if ok || !strings.Contains(reason, c.want) {
			t.Fatalf("%s: ok=%v reason=%q, want containing %q", c.name, ok, reason, c.want)
		}
		if r := Evaluate(s); r.ChainTestAvailable || !strings.Contains(r.ChainTestReason, c.want) {
			t.Fatalf("%s: report must carry disabled reason: %+v", c.name, r)
		}
	}
	if r := Evaluate(okSnap); !r.ChainTestAvailable || r.ChainTestReason != "" {
		t.Fatalf("eligible report wrong: %+v", r)
	}
	if err := ValidateActionKind(ActionTestChain); err != nil {
		t.Fatalf("test_chain must be whitelisted: %v", err)
	}
	act := ChainTestAction()
	if act.Kind != ActionTestChain || act.Label != "测整链" ||
		!strings.Contains(act.ConfirmText, "不会自动换前置") ||
		!strings.Contains(act.ConfirmText, "不改勾选") ||
		!strings.Contains(act.ConfirmText, "不重连") {
		t.Fatalf("chain test action/confirm wrong: %+v", act)
	}
}

func TestChainCardsCarryTestChainEntry(t *testing.T) {
	s := baseSnapshot()
	s.Fronts = []FrontInfo{{Ref: "jp1", Resolved: true, ID: "jp1", Name: "日本高速04", Country: "JP", DelayMs: 70, DelayKnown: true}}
	s.ActiveFrontCount, s.DefaultRule = 1, "proxy"
	s.ChainProbeKnown, s.ChainProbeFailed = true, true
	a := findAdvice(Evaluate(s), "chain_broken")
	if a == nil || a.SecondaryAction == nil || a.SecondaryAction.Kind != ActionTestChain {
		t.Fatalf("chain_broken must carry 测整链 secondary entry: %+v", a)
	}
	s.ChainProbeFailed, s.ChainProbeMs = false, 3905
	a = findAdvice(Evaluate(s), "chain_front_slow")
	if a == nil || a.SecondaryAction == nil || a.SecondaryAction.Kind != ActionTestChain {
		t.Fatalf("chain_front_slow must carry 测整链 secondary entry: %+v", a)
	}
	// Ineligible (smart default direct): no dead button on cards.
	s.DefaultRule = "direct"
	a = findAdvice(Evaluate(s), "chain_front_slow")
	if a == nil || a.SecondaryAction != nil {
		t.Fatalf("ineligible chain card must not offer 测整链: %+v", a)
	}
}

func TestChainTestMessageAndClassify(t *testing.T) {
	if got := ChainTestMessage(630, "日本高速04", ""); got != "整链正常：630 ms（当前前置：日本高速04）" {
		t.Fatalf("success message wrong: %q", got)
	}
	coldHot := ChainTestMessageColdHot(1890, 412, "日本高速01", "")
	if !strings.Contains(coldHot, "冷 1890 ms / 热 412 ms") ||
		!strings.Contains(coldHot, "热连接接近日常浏览") {
		t.Fatalf("cold/hot message wrong: %q", coldHot)
	}
	if got := ChainTestMessageColdHot(1890, 900, "日本高速01", "i/o timeout"); !strings.Contains(got, "冷连接 1890 ms 成功，热连接失败：超时") ||
		!strings.Contains(got, "未换前置") {
		t.Fatalf("hot-failure message wrong: %q", got)
	}
	if got := ChainTestMessageColdHot(0, 0, "unknown", "connection refused"); !strings.Contains(got, "整链失败：连接被拒绝") {
		t.Fatalf("cold-failure message wrong: %q", got)
	}
	if got := ChainTestMessage(0, "unknown", "dial tcp: i/o timeout"); !strings.Contains(got, "整链失败：超时") || !strings.Contains(got, "未知") || !strings.Contains(got, "未换前置") {
		t.Fatalf("failure message wrong: %q", got)
	}
	for errText, want := range map[string]string{
		"context deadline exceeded":        "超时",
		"connect: connection refused":      "连接被拒绝",
		"dial tcp: lookup x: no such host": "DNS 解析失败",
		"probe HTTP 503":                   "探测目标返回异常状态",
		"read: connection reset by peer":   "连接被重置",
		"something else":                   "其他错误",
	} {
		if got := ClassifyProbeError(errText); got != want {
			t.Fatalf("ClassifyProbeError(%q)=%q want %q", errText, got, want)
		}
	}
}

// Beta3: a front invalidated on a NON-selected exit (selected
// exit's fronts all resolve) must still raise the missing-ref
// card, naming the exit it belongs to.
func TestChainMissingRefOtherExit(t *testing.T) {
	s := baseSnapshot()
	s.Fronts = []FrontInfo{
		{Ref: "jp1", Resolved: true, ID: "jp1", Name: "日本高速01", Country: "JP", DelayMs: 60, DelayKnown: true},
	}
	s.MissingFrontRefs = []MissingFrontRef{
		{Exit: "英国Vision", Ref: "cafebabecafebabe"},
		{Exit: "英国Vision", Combo: "组合A", Ref: "cafebabecafebabe"},
	}
	a := findAdvice(Evaluate(s), "chain_missing_ref")
	if a == nil {
		t.Fatal("other-exit missing ref must raise chain_missing_ref")
	}
	if !strings.Contains(a.Evidence, "英国Vision → cafebabecafebabe") ||
		!strings.Contains(a.Evidence, "组合「组合A」") {
		t.Fatalf("evidence must name exit/combo: %q", a.Evidence)
	}
	if a.Severity != SeverityCritical {
		t.Fatalf("severity = %q, want critical (counts toward badge)", a.Severity)
	}
	// Beta7: the button must carry the first affected exit and
	// every missing ref so the frontend opens that exit's
	// chain-front tab (red rows) instead of the generic list.
	if a.Action == nil || a.Action.ExitName != "英国Vision" ||
		len(a.Action.MissingRefs) != 2 ||
		!strings.Contains(a.Action.Label, "英国Vision") {
		t.Fatalf("action must target the affected exit with all refs: %+v", a.Action)
	}
}

func TestParseDNSPinFallback(t *testing.T) {
	seq := []string{
		"2026-12-25 03:50:00 dns_pin_fallback reason=probe_failed pinned=2 exit=UK",
		"2026-12-25 03:50:01 disconnected",
		"2026-12-25 03:50:02 connected mode=global takeover=tun total_ms=900",
		"2026-12-25 03:50:04 chain probe ok exit=UK front=JP ms=300",
		"2026-12-25 03:50:04 dns_pin_fallback recovered exit=UK (domain dialing works)",
	}
	if got := ParseDNSPinFallback(seq); got != "recovered" {
		t.Fatalf("fallback own disconnect/connect must not clear recovered: %q", got)
	}
	if got := ParseDNSPinFallback(append(seq,
		"2026-12-25 04:00:00 connected mode=global takeover=tun total_ms=800")); got != "" {
		t.Fatalf("newer user connect supersedes: %q", got)
	}
	if got := ParseDNSPinFallback([]string{
		"dns_pin_fallback still_failed exit=UK err=timeout (pinned IP and domain both failed)",
	}); got != "failed" {
		t.Fatalf("still_failed: %q", got)
	}
	if got := ParseDNSPinFallback([]string{"unrelated"}); got != "" {
		t.Fatalf("none: %q", got)
	}
}

func TestDNSPinFallbackCards(t *testing.T) {
	s := baseSnapshot()
	s.DNSPinFallback = "recovered"
	r := Evaluate(s)
	a := findAdvice(r, "dns_pin_fallback_recovered")
	if a == nil || a.Severity != SeverityInfo {
		t.Fatalf("recovered must be info card: %+v", a)
	}
	if findAdvice(r, "dns_pin_fallback_failed") != nil {
		t.Fatal("recovered must not raise failed card")
	}
	s.DNSPinFallback = "failed"
	s.Fronts = []FrontInfo{{Ref: "jp1", Resolved: true, ID: "jp1", Name: "日本高速01", Country: "JP", DelayMs: 60, DelayKnown: true}}
	s.ChainProbeKnown, s.ChainProbeFailed = true, true
	r = Evaluate(s)
	a = findAdvice(r, "dns_pin_fallback_failed")
	if a == nil || a.Severity != SeverityWarning {
		t.Fatalf("failed must be warning card: %+v", a)
	}
	broken := findAdvice(r, "chain_broken")
	if broken == nil || !strings.Contains(broken.Evidence, "钉 IP 与域名两种方式均不通") {
		t.Fatalf("chain_broken evidence must note both failed: %+v", broken)
	}
}

// v1.0.4Beta1: in-memory probe failure must surface even when the
// stored delay is an old positive value (Liu device test: timed-out
// node selected while connected, advisor silent).
func TestSelectedProbeFailedEvidence(t *testing.T) {
	s := baseSnapshot()
	s.SelectedProbeFailed = true
	a := findAdvice(Evaluate(s), "selected_unreachable")
	if a == nil || a.Severity != SeverityCritical {
		t.Fatalf("probe-failed evidence must raise unreachable card: %+v", a)
	}
	if !strings.Contains(a.Evidence, "探测失败") {
		t.Fatalf("evidence must cite probe failure, not stale delay: %+v", a)
	}
	// Disabled selected node: disabled card wins, no double card.
	s.Nodes[0].Disabled = true
	if findAdvice(Evaluate(s), "selected_unreachable") != nil {
		t.Fatal("disabled node must not also raise unreachable")
	}
}

// v1.0.4Beta1: checked fronts in disabled groups were invisible.
func TestChainFrontDisabled(t *testing.T) {
	s := baseSnapshot()
	s.Fronts = []FrontInfo{
		{Ref: "hk1", Resolved: true, ID: "hk1", Name: "香港高速01", Country: "HK", Disabled: true, DelayMs: 40, DelayKnown: true},
		{Ref: "jp1", Resolved: true, ID: "jp1", Name: "日本高速04", Country: "JP", DelayMs: 70, DelayKnown: true},
	}
	a := findAdvice(Evaluate(s), "chain_front_disabled")
	if a == nil || a.Severity != SeverityWarning {
		t.Fatalf("partial disabled fronts must warn: %+v", a)
	}
	s.Fronts[1].Disabled = true
	a = findAdvice(Evaluate(s), "chain_front_disabled")
	if a == nil || a.Severity != SeverityCritical {
		t.Fatalf("all fronts disabled must be critical: %+v", a)
	}
	s.Fronts[0].Disabled, s.Fronts[1].Disabled = false, false
	if findAdvice(Evaluate(s), "chain_front_disabled") != nil {
		t.Fatal("enabled fronts must not warn")
	}
}

// v1.0.4Beta1: same-group fallback excludes known-dead nodes and
// untested candidates are "unconfirmed", never silently usable.
func TestFailoverDelayAware(t *testing.T) {
	// Same group, every other node timed out: no candidate.
	s := baseSnapshot()
	s.FailoverEnabled = true
	s.Nodes[0].GroupID = "airport"
	for i := 1; i < len(s.Nodes); i++ {
		s.Nodes[i].DelayMs, s.Nodes[i].DelayKnown = -1, true
	}
	if findAdvice(Evaluate(s), "failover_no_candidate") == nil {
		t.Fatal("same-group all timed out must warn no candidate")
	}
	// Same group, others untested: unconfirmed card, not silence.
	for i := 1; i < len(s.Nodes); i++ {
		s.Nodes[i].DelayMs, s.Nodes[i].DelayKnown = 0, false
	}
	r := Evaluate(s)
	if findAdvice(r, "failover_candidates_untested") == nil ||
		findAdvice(r, "failover_no_candidate") != nil {
		t.Fatalf("untested same-group fallback must be unconfirmed card: %+v", r.Advices)
	}
	// One measured-usable same-group node: quiet.
	s.Nodes[1].DelayMs, s.Nodes[1].DelayKnown = 40, true
	r = Evaluate(s)
	if findAdvice(r, "failover_candidates_untested") != nil ||
		findAdvice(r, "failover_no_candidate") != nil {
		t.Fatal("one proven candidate must be quiet")
	}
	// Configured candidates all untested: unconfirmed.
	s = baseSnapshot()
	s.FailoverEnabled = true
	s.FailoverCandidates = []CandidateInfo{
		{Ref: "hk1", Resolved: true},
		{Ref: "jp1", Resolved: true, Disabled: true, DelayMs: 70, DelayKnown: true},
	}
	if findAdvice(Evaluate(s), "failover_candidates_untested") == nil {
		t.Fatal("configured untested candidates must be unconfirmed")
	}
}

func TestHistoryTrimDelayErrKind(t *testing.T) {
	h := History{
		DelayAt:      map[string]int64{"a": 100, "b": 200},
		DelayErrKind: map[string]string{"a": DelayErrDNS, "orphan": DelayErrTimeout},
	}
	h.Trim()
	if h.DelayErrKind["a"] != DelayErrDNS {
		t.Fatalf("timestamped errkind must survive trim: %+v", h.DelayErrKind)
	}
	if _, ok := h.DelayErrKind["orphan"]; ok {
		t.Fatalf("orphan errkind without DelayAt must be dropped: %+v", h.DelayErrKind)
	}
}
