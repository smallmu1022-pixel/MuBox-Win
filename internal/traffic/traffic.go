// Package traffic tracks today's proxy traffic only, cleared at local
// midnight — same semantics as Android. The app feeds it cumulative
// kernel counters (clash_api /connections totals); direct traffic is
// not fed in and therefore never counted.
package traffic

import (
	"encoding/json"
	"time"
)

// Tracker accumulates byte deltas for the current local day.
type Tracker struct {
	Day      string `json:"day"` // 2006-01-02 local
	Upload   int64  `json:"upload"`
	Download int64  `json:"download"`

	lastUp   int64
	lastDown int64
	hasLast  bool
	now      func() time.Time
}

// New returns a tracker using the real clock.
func New() *Tracker { return &Tracker{now: time.Now} }

// NewWithClock is for tests.
func NewWithClock(now func() time.Time) *Tracker { return &Tracker{now: now} }

func (t *Tracker) today() string {
	now := t.now
	if now == nil { // zero-value Tracker: fall back to the real clock
		now = time.Now
	}
	return now().Format("2006-01-02")
}

// rollover clears counters when the local day changed.
func (t *Tracker) rollover() {
	if t.Day != t.today() {
		t.Day = t.today()
		t.Upload, t.Download = 0, 0
		t.hasLast = false
	}
}

// Observe feeds cumulative kernel totals. The first observation after
// start/rollover only sets the baseline (traffic from before this app
// session is not attributed to today). A counter going backwards
// (kernel restarted) resets the baseline without subtracting.
func (t *Tracker) Observe(totalUp, totalDown int64) {
	t.rollover()
	if !t.hasLast {
		t.lastUp, t.lastDown, t.hasLast = totalUp, totalDown, true
		return
	}
	if totalUp >= t.lastUp {
		t.Upload += totalUp - t.lastUp
	}
	if totalDown >= t.lastDown {
		t.Download += totalDown - t.lastDown
	}
	t.lastUp, t.lastDown = totalUp, totalDown
}

// Clear zeroes today's counters (手动清除今日流量). The baseline is
// dropped (hasLast=false), so the next Observe only re-baselines at
// the current cumulative kernel totals instead of adding all
// pre-clear traffic back in.
func (t *Tracker) Clear() {
	t.Day = t.today()
	t.Upload, t.Download = 0, 0
	t.lastUp, t.lastDown = 0, 0
	t.hasLast = false
}

// Today returns today's upload/download bytes, clearing first if the
// day rolled over since the last observation.
func (t *Tracker) Today() (up, down int64) {
	t.rollover()
	return t.Upload, t.Download
}

// Marshal persists day + totals (baseline is session-local).
func (t *Tracker) Marshal() ([]byte, error) {
	t.rollover()
	type disk struct {
		Day      string `json:"day"`
		Upload   int64  `json:"upload"`
		Download int64  `json:"download"`
	}
	return json.Marshal(disk{t.Day, t.Upload, t.Download})
}

// Unmarshal restores persisted totals; a stale day is cleared.
func (t *Tracker) Unmarshal(data []byte) error {
	var d struct {
		Day      string `json:"day"`
		Upload   int64  `json:"upload"`
		Download int64  `json:"download"`
	}
	if err := json.Unmarshal(data, &d); err != nil {
		return err
	}
	t.Day, t.Upload, t.Download = d.Day, d.Upload, d.Download
	t.hasLast = false
	t.rollover()
	return nil
}
