// Package health is the pure decision logic for exit health
// monitoring and automatic failover （出口健康监测/故障切换）.
//
// It performs no I/O and starts no goroutines: the caller probes the
// current exit on its own schedule, reports each result with the
// current time and the candidate exits (with their latest measured
// delays), and acts on the returned Decision. All time is supplied by
// the caller, so behaviour is fully deterministic in tests.
//
// Rules:
//   - FailureThreshold consecutive failures of the current exit
//     declare it unhealthy and trigger a failover. A single success
//     resets the failure streak, so isolated blips never switch.
//   - The replacement is the eligible candidate with the lowest
//     measured delay (unknown delay sorts last; ties keep the
//     caller's order). The current exit and exits still in their
//     post-failure exclusion window are not eligible.
//   - After a failover, Cooldown suppresses the next automatic
//     failover (anti-flap), and the failed exit stays out of the
//     candidate pool for Exclusion. Failures during cooldown still
//     count, so the first failure after cooldown expires switches
//     immediately.
//   - Recovery is judged by SuccessThreshold consecutive successes:
//     a degraded exit that recovers before the failure threshold
//     never switches, and a freshly switched-to exit is only
//     reported Healthy once it proves itself. An excluded exit
//     becomes eligible again when its exclusion expires, or earlier
//     via MarkRecovered if a standby probe succeeds.
package health

import "time"

// Config tunes a Monitor. Zero values: FailureThreshold and
// SuccessThreshold fall back to 3 and 2; Cooldown 0 means no
// anti-flap window (use DefaultConfig for the recommended values).
type Config struct {
	// FailureThreshold is the number of consecutive probe failures
	// that declares the current exit unhealthy. Default 3.
	FailureThreshold int
	// SuccessThreshold is the number of consecutive probe successes
	// that judges an exit recovered/healthy. Default 2.
	SuccessThreshold int
	// Cooldown is the minimum interval between automatic failovers
	// (anti-flap). 0 disables it.
	Cooldown time.Duration
	// Exclusion is how long a failed exit stays out of the
	// candidate pool after a failover. 0 means "same as Cooldown";
	// set it longer than Cooldown to keep a flaky exit out while
	// still allowing switches among the remaining exits.
	Exclusion time.Duration
}

// DefaultConfig returns the recommended settings: 3 consecutive
// failures to switch, 2 consecutive successes to recover, 60s
// anti-flap cooldown, failed exit excluded for 5 minutes.
func DefaultConfig() Config {
	return Config{FailureThreshold: 3, SuccessThreshold: 2, Cooldown: 60 * time.Second, Exclusion: 5 * time.Minute}
}

func (c Config) normalized() Config {
	if c.FailureThreshold <= 0 {
		c.FailureThreshold = 3
	}
	if c.SuccessThreshold <= 0 {
		c.SuccessThreshold = 2
	}
	if c.Cooldown < 0 {
		c.Cooldown = 0
	}
	if c.Exclusion <= 0 {
		c.Exclusion = c.Cooldown
	}
	return c
}

// Candidate is one exit that could take over. DelayMs is its latest
// measured delay; <= 0 means unknown/unmeasured and sorts after any
// measured delay. Candidates with an empty ID are ignored, and a
// duplicated ID keeps its lowest measured delay.
type Candidate struct {
	ID      string
	DelayMs int64
}

// State is the monitor's view of the current exit.
type State int

const (
	// StateHealthy: no failure streak, recovery confirmed (or never
	// degraded).
	StateHealthy State = iota
	// StateDegraded: failures seen but below the threshold.
	StateDegraded
	// StateUnhealthy: threshold reached and no failover has (yet)
	// replaced the exit — no candidate, or cooldown suppressing.
	StateUnhealthy
	// StateRecovering: just switched to this exit; awaiting
	// SuccessThreshold consecutive successes to call it healthy.
	StateRecovering
)

func (s State) String() string {
	switch s {
	case StateDegraded:
		return "degraded"
	case StateUnhealthy:
		return "unhealthy"
	case StateRecovering:
		return "recovering"
	default:
		return "healthy"
	}
}

// Reason explains a Decision.
type Reason string

const (
	ReasonNone           Reason = ""
	ReasonBelowThreshold Reason = "below-threshold"
	ReasonThreshold      Reason = "failure-threshold"
	ReasonCooldown       Reason = "cooldown"
	ReasonNoCandidate    Reason = "no-candidate"
	ReasonNoCurrent      Reason = "no-current"
	ReasonRecovered      Reason = "recovered"
	ReasonSuccessStreak  Reason = "success-streak"
)

// Decision is the outcome of reporting one probe result. When
// Failover is true the caller should switch the exit from From to To
// (the Monitor has already adopted To as its current exit).
type Decision struct {
	Failover            bool
	From                string
	To                  string
	Reason              Reason
	ConsecutiveFailures int
	State               State
}

// Monitor tracks one current exit. Not goroutine-safe; the caller
// serializes probe reports (typically a single monitoring loop).
type Monitor struct {
	cfg     Config
	current string

	consecFail    int
	consecSuccess int
	healthy       bool // recovery confirmed; starts true
	awaitingProof bool // switched to current, not yet proven
	lastFailover  time.Time
	excludedUntil map[string]time.Time
}

// New returns a Monitor watching current (may be "" if no exit is
// selected yet; the first failure report then picks the best
// candidate immediately instead of waiting for the threshold).
func New(cfg Config, current string) *Monitor {
	return &Monitor{cfg: cfg.normalized(), current: current, healthy: true}
}

// Current returns the exit the monitor currently watches.
func (m *Monitor) Current() string { return m.current }

// State returns the current exit's health state.
func (m *Monitor) State() State {
	switch {
	case m.awaitingProof && !m.healthy:
		return StateRecovering
	case !m.healthy:
		return StateUnhealthy
	case m.consecFail > 0:
		return StateDegraded
	default:
		return StateHealthy
	}
}

// Healthy reports whether the current exit is judged recovered
// (StateHealthy or merely StateDegraded, i.e. not declared
// unhealthy and not awaiting proof after a switch).
func (m *Monitor) Healthy() bool { return m.healthy }

// ConsecutiveFailures returns the current failure streak.
func (m *Monitor) ConsecutiveFailures() int { return m.consecFail }

// ConsecutiveSuccesses returns the current success streak.
func (m *Monitor) ConsecutiveSuccesses() int { return m.consecSuccess }

// CooldownRemaining returns how long automatic failover stays
// suppressed, or 0 if it is allowed now.
func (m *Monitor) CooldownRemaining(now time.Time) time.Duration {
	if m.cfg.Cooldown <= 0 || m.lastFailover.IsZero() {
		return 0
	}
	if d := m.cfg.Cooldown - now.Sub(m.lastFailover); d > 0 {
		return d
	}
	return 0
}

// IsEligible reports whether id may be picked as a failover target at
// now: not the current exit and not inside its exclusion window.
func (m *Monitor) IsEligible(id string, now time.Time) bool {
	if id == "" || id == m.current {
		return false
	}
	until, ok := m.excludedUntil[id]
	return !ok || !now.Before(until)
}

// Excluded returns a copy of the exits still in their exclusion
// window at now, mapped to when each becomes eligible again.
func (m *Monitor) Excluded(now time.Time) map[string]time.Time {
	out := make(map[string]time.Time)
	for id, until := range m.excludedUntil {
		if now.Before(until) {
			out[id] = until
		}
	}
	return out
}

// MarkRecovered clears id's exclusion early, e.g. after a successful
// standby probe of a previously failed exit. It does not switch to
// id; it only makes it eligible for the next failover decision.
func (m *Monitor) MarkRecovered(id string) {
	delete(m.excludedUntil, id)
}

// SetCurrent adopts id as the current exit after a manual switch by
// the user: streaks reset, id is treated as healthy and any
// exclusion on it is cleared. The anti-flap cooldown restarts at now
// so automation does not immediately fight the manual choice; a
// genuinely dead manual pick still fails over once cooldown expires
// and the failure threshold is met.
func (m *Monitor) SetCurrent(id string, now time.Time) {
	m.current = id
	m.consecFail, m.consecSuccess = 0, 0
	m.healthy = true
	m.awaitingProof = false
	delete(m.excludedUntil, id)
	m.lastFailover = now
}

// PickNext chooses the failover target: the eligible candidate with
// the lowest measured delay. Eligible means ID non-empty, not
// current, and not in excluded. Unknown delay (<= 0) sorts after any
// measured delay; equal delays keep the caller's order. It is a pure
// helper so the caller can preview or reuse the choice.
func PickNext(current string, candidates []Candidate, excluded map[string]bool) (Candidate, bool) {
	seen := make(map[string]int, len(candidates)) // id -> index in deduped
	deduped := make([]Candidate, 0, len(candidates))
	for _, c := range candidates {
		if c.ID == "" || c.ID == current || excluded[c.ID] {
			continue
		}
		if i, dup := seen[c.ID]; dup {
			// Keep the best (lowest known) delay for a repeated id.
			if c.DelayMs > 0 && (deduped[i].DelayMs <= 0 || c.DelayMs < deduped[i].DelayMs) {
				deduped[i].DelayMs = c.DelayMs
			}
			continue
		}
		seen[c.ID] = len(deduped)
		deduped = append(deduped, c)
	}
	if len(deduped) == 0 {
		return Candidate{}, false
	}
	best := deduped[0]
	for _, c := range deduped[1:] {
		if betterDelay(c.DelayMs, best.DelayMs) {
			best = c
		}
	}
	return best, true
}

// betterDelay reports whether delay a beats b: any measured delay
// beats unknown; lower measured wins; unknown never beats unknown
// (caller order is kept).
func betterDelay(a, b int64) bool {
	switch {
	case a <= 0:
		return false
	case b <= 0:
		return true
	default:
		return a < b
	}
}

func (m *Monitor) decision(failover bool, from, to string, reason Reason) Decision {
	return Decision{
		Failover:            failover,
		From:                from,
		To:                  to,
		Reason:              reason,
		ConsecutiveFailures: m.consecFail,
		State:               m.State(),
	}
}

// ReportSuccess records one successful probe of the current exit. It
// resets the failure streak immediately; the exit is judged
// recovered (Healthy) after SuccessThreshold consecutive successes.
// The returned Decision never requests a failover; Reason is
// ReasonRecovered on the report that completes recovery,
// ReasonSuccessStreak while the streak is still building (or when
// already healthy).
func (m *Monitor) ReportSuccess(now time.Time) Decision {
	m.consecFail = 0
	m.consecSuccess++
	if !m.healthy && m.consecSuccess >= m.cfg.SuccessThreshold {
		m.healthy = true
		m.awaitingProof = false
		return m.decision(false, m.current, m.current, ReasonRecovered)
	}
	return m.decision(false, m.current, m.current, ReasonSuccessStreak)
}

// ReportFailure records one failed probe of the current exit and
// decides whether to fail over to a candidate (see package rules).
// candidates should list every exit that could take over, with
// latest delays; the current exit may be included and is ignored.
func (m *Monitor) ReportFailure(now time.Time, candidates []Candidate) Decision {
	m.consecSuccess = 0
	m.consecFail++

	// No exit selected yet: nothing to protect with a threshold,
	// adopt the best candidate straight away.
	if m.current == "" {
		return m.failover(now, candidates, ReasonNoCurrent)
	}
	if m.consecFail < m.cfg.FailureThreshold {
		return m.decision(false, m.current, m.current, ReasonBelowThreshold)
	}
	// Threshold reached: current exit is unhealthy from here on,
	// whether or not a replacement is available right now.
	m.healthy = false
	m.awaitingProof = false
	if m.CooldownRemaining(now) > 0 {
		return m.decision(false, m.current, m.current, ReasonCooldown)
	}
	return m.failover(now, candidates, ReasonThreshold)
}

// Report records one probe result; a convenience wrapper so a
// monitoring loop needs a single call site.
func (m *Monitor) Report(now time.Time, ok bool, candidates []Candidate) Decision {
	if ok {
		return m.ReportSuccess(now)
	}
	return m.ReportFailure(now, candidates)
}

// failover picks a replacement and, on success, adopts it: the old
// exit enters its exclusion window, streaks reset, and the new exit
// must prove itself with SuccessThreshold consecutive successes
// before it counts as healthy.
func (m *Monitor) failover(now time.Time, candidates []Candidate, reason Reason) Decision {
	excluded := make(map[string]bool, len(m.excludedUntil))
	for id, until := range m.excludedUntil {
		if now.Before(until) {
			excluded[id] = true
		}
	}
	next, ok := PickNext(m.current, candidates, excluded)
	if !ok {
		if m.current != "" {
			m.healthy = false
			m.awaitingProof = false
		}
		return m.decision(false, m.current, m.current, ReasonNoCandidate)
	}
	from := m.current
	if from != "" && m.cfg.Exclusion > 0 {
		if m.excludedUntil == nil {
			m.excludedUntil = make(map[string]time.Time)
		}
		m.excludedUntil[from] = now.Add(m.cfg.Exclusion)
	}
	m.current = next.ID
	triggerFailures := m.consecFail
	m.consecFail, m.consecSuccess = 0, 0
	m.healthy = false
	m.awaitingProof = true
	m.lastFailover = now
	d := m.decision(true, from, next.ID, reason)
	d.ConsecutiveFailures = triggerFailures // streak that caused the switch
	return d
}
