package health

import (
	"testing"
	"time"
)

var t0 = time.Date(2026, 12, 23, 12, 0, 0, 0, time.Local)

func cands() []Candidate {
	return []Candidate{
		{ID: "uk", DelayMs: 180},
		{ID: "hk", DelayMs: 60},
		{ID: "jp", DelayMs: 90},
		{ID: "unknown-delay", DelayMs: 0},
	}
}

func TestThresholdAndPickLowestDelay(t *testing.T) {
	m := New(DefaultConfig(), "uk")
	if m.State() != StateHealthy || !m.Healthy() {
		t.Fatalf("initial state wrong: %v", m.State())
	}
	d := m.ReportFailure(t0, cands())
	if d.Failover || d.Reason != ReasonBelowThreshold || d.ConsecutiveFailures != 1 || m.State() != StateDegraded {
		t.Fatalf("1st failure must not switch: %+v state=%v", d, m.State())
	}
	d = m.ReportFailure(t0.Add(10*time.Second), cands())
	if d.Failover || d.ConsecutiveFailures != 2 {
		t.Fatalf("2nd failure must not switch: %+v", d)
	}
	d = m.ReportFailure(t0.Add(20*time.Second), cands())
	if !d.Failover || d.From != "uk" || d.To != "hk" || d.Reason != ReasonThreshold || d.ConsecutiveFailures != 3 {
		t.Fatalf("3rd failure must switch uk->hk (lowest delay): %+v", d)
	}
	if m.Current() != "hk" || m.State() != StateRecovering || m.Healthy() {
		t.Fatalf("after switch: current=%s state=%v healthy=%v", m.Current(), m.State(), m.Healthy())
	}
	// Failed exit excluded for Exclusion (5m in DefaultConfig,
	// counted from the switch at t0+20s), eligible after.
	if m.IsEligible("uk", t0.Add(30*time.Second)) || m.IsEligible("uk", t0.Add(20*time.Second+61*time.Second)) {
		t.Fatal("failed exit must stay excluded past the anti-flap cooldown")
	}
	if !m.IsEligible("uk", t0.Add(20*time.Second+5*time.Minute)) {
		t.Fatal("failed exit must be eligible after exclusion expires")
	}
	if got := m.Excluded(t0.Add(30 * time.Second)); len(got) != 1 || got["uk"].IsZero() {
		t.Fatalf("excluded map wrong: %v", got)
	}
}

func TestSuccessResetsStreakAndRecoveryJudgement(t *testing.T) {
	m := New(DefaultConfig(), "uk")
	m.ReportFailure(t0, cands())
	m.ReportFailure(t0, cands())
	// One success resets the failure streak: no switch on next failure.
	d := m.ReportSuccess(t0)
	if d.Failover || m.ConsecutiveFailures() != 0 {
		t.Fatalf("success must reset failure streak: %+v", d)
	}
	d = m.ReportFailure(t0, cands())
	if d.Failover || d.ConsecutiveFailures != 1 {
		t.Fatalf("streak must restart after success: %+v", d)
	}
	// Degraded but never declared unhealthy: still Healthy().
	if !m.Healthy() || m.State() != StateDegraded {
		t.Fatalf("below-threshold state wrong: %v healthy=%v", m.State(), m.Healthy())
	}

	// After a failover, recovery needs SuccessThreshold (2)
	// consecutive successes; a failure in between restarts proof.
	m2 := New(DefaultConfig(), "uk")
	for i := 0; i < 3; i++ {
		m2.ReportFailure(t0, cands())
	}
	if m2.Current() != "hk" {
		t.Fatalf("setup switch failed: %s", m2.Current())
	}
	d = m2.ReportSuccess(t0.Add(time.Minute))
	if d.Reason != ReasonSuccessStreak || m2.Healthy() || m2.State() != StateRecovering {
		t.Fatalf("one success must not yet recover: %+v state=%v", d, m2.State())
	}
	m2.ReportFailure(t0.Add(time.Minute), cands()) // breaks proof streak
	d = m2.ReportSuccess(t0.Add(time.Minute))
	if m2.Healthy() {
		t.Fatal("proof streak must restart after failure")
	}
	d = m2.ReportSuccess(t0.Add(time.Minute))
	if d.Reason != ReasonRecovered || !m2.Healthy() || m2.State() != StateHealthy {
		t.Fatalf("two consecutive successes must recover: %+v state=%v", d, m2.State())
	}
}

func TestCooldownSuppressesThenAllows(t *testing.T) {
	cfg := Config{FailureThreshold: 2, SuccessThreshold: 1, Cooldown: time.Minute, Exclusion: 5 * time.Minute}
	m := New(cfg, "uk")
	m.ReportFailure(t0, cands())
	d := m.ReportFailure(t0, cands()) // switch uk->hk at t0
	if !d.Failover || d.To != "hk" {
		t.Fatalf("setup switch wrong: %+v", d)
	}
	// hk now fails too, but cooldown suppresses another switch.
	m.ReportFailure(t0.Add(10*time.Second), cands())
	d = m.ReportFailure(t0.Add(20*time.Second), cands())
	if d.Failover || d.Reason != ReasonCooldown || m.State() != StateUnhealthy {
		t.Fatalf("cooldown must suppress failover: %+v state=%v", d, m.State())
	}
	if got := m.CooldownRemaining(t0.Add(20 * time.Second)); got != 40*time.Second {
		t.Fatalf("cooldown remaining wrong: %v", got)
	}
	// uk is still excluded, so the post-cooldown switch picks jp
	// (next lowest delay), not back to uk.
	d = m.ReportFailure(t0.Add(61*time.Second), cands())
	if !d.Failover || d.From != "hk" || d.To != "jp" {
		t.Fatalf("post-cooldown switch wrong: %+v", d)
	}
}

func TestNoCandidateAndMarkRecovered(t *testing.T) {
	cfg := Config{FailureThreshold: 1, SuccessThreshold: 2, Cooldown: time.Minute}
	m := New(cfg, "uk")
	// Only itself / empty ids offered: nowhere to go.
	d := m.ReportFailure(t0, []Candidate{{ID: "uk", DelayMs: 10}, {ID: "", DelayMs: 1}})
	if d.Failover || d.Reason != ReasonNoCandidate || m.State() != StateUnhealthy || m.Current() != "uk" {
		t.Fatalf("no-candidate handling wrong: %+v state=%v", d, m.State())
	}
	// A candidate appears: next failure switches (no cooldown was
	// started by the failed attempt).
	d = m.ReportFailure(t0.Add(time.Second), cands())
	if !d.Failover || d.To != "hk" {
		t.Fatalf("retry with candidate wrong: %+v", d)
	}
	// Standby probe success readmits uk before cooldown expiry.
	m.MarkRecovered("uk")
	if !m.IsEligible("uk", t0.Add(2*time.Second)) {
		t.Fatal("MarkRecovered must readmit the exit")
	}
}

func TestPickNextOrdering(t *testing.T) {
	// Unknown delay last, ties keep caller order, current/excluded/
	// empty skipped, duplicates keep lowest known delay.
	got, ok := PickNext("cur", []Candidate{
		{ID: "cur", DelayMs: 1},
		{ID: "excluded", DelayMs: 2},
		{ID: "", DelayMs: 3},
		{ID: "unknown", DelayMs: -1},
		{ID: "tie-a", DelayMs: 50},
		{ID: "tie-b", DelayMs: 50},
	}, map[string]bool{"excluded": true})
	if !ok || got.ID != "tie-a" {
		t.Fatalf("pick wrong: %+v ok=%v", got, ok)
	}
	got, ok = PickNext("cur", []Candidate{
		{ID: "dup", DelayMs: 0},
		{ID: "other", DelayMs: 80},
		{ID: "dup", DelayMs: 30},
	}, nil)
	if !ok || got.ID != "dup" || got.DelayMs != 30 {
		t.Fatalf("duplicate handling wrong: %+v ok=%v", got, ok)
	}
	// All unknown delay: first eligible in caller order.
	got, ok = PickNext("cur", []Candidate{{ID: "x"}, {ID: "y"}}, nil)
	if !ok || got.ID != "x" {
		t.Fatalf("all-unknown pick wrong: %+v ok=%v", got, ok)
	}
	if _, ok := PickNext("cur", nil, nil); ok {
		t.Fatal("empty candidates must not pick")
	}
}

func TestNoCurrentAndManualSwitchAndDefaults(t *testing.T) {
	// Zero config: thresholds default (3/2), no cooldown.
	m := New(Config{}, "")
	d := m.ReportFailure(t0, cands())
	if !d.Failover || d.From != "" || d.To != "hk" || d.Reason != ReasonNoCurrent {
		t.Fatalf("no-current must adopt best candidate: %+v", d)
	}
	// No cooldown in zero config: threshold failures switch again
	// immediately, and the just-failed exit is not excluded.
	for i := 0; i < 2; i++ {
		d = m.ReportFailure(t0, cands())
		if d.Failover {
			t.Fatalf("default threshold 3 not honoured at failure %d: %+v", i+1, d)
		}
	}
	d = m.ReportFailure(t0, cands())
	if !d.Failover || d.From != "hk" || d.To != "jp" {
		t.Fatalf("zero-config switch wrong: %+v", d)
	}
	if !m.IsEligible("hk", t0) {
		t.Fatal("zero cooldown must not exclude the failed exit")
	}

	// Manual switch: healthy immediately, exclusion cleared,
	// cooldown restarted so automation does not fight the user.
	m2 := New(DefaultConfig(), "uk")
	for i := 0; i < 3; i++ {
		m2.ReportFailure(t0, cands())
	}
	m2.SetCurrent("uk", t0.Add(10*time.Second))
	if m2.Current() != "uk" || !m2.Healthy() || m2.State() != StateHealthy || !m2.IsEligible("hk", t0) {
		t.Fatalf("manual switch state wrong: %s %v", m2.Current(), m2.State())
	}
	for i := 0; i < 3; i++ {
		d = m2.ReportFailure(t0.Add(20*time.Second), cands())
	}
	if d.Failover || d.Reason != ReasonCooldown {
		t.Fatalf("manual pick must be protected by cooldown: %+v", d)
	}
	// Report() wrapper routes both ways.
	d = m2.Report(t0.Add(80*time.Second), true, cands())
	if d.Failover || m2.ConsecutiveFailures() != 0 {
		t.Fatalf("Report(success) wrong: %+v", d)
	}
}
