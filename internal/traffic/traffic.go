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

	// Today's ranking buckets and live-connection baselines; see
	// ranking.go. Nil until first use (zero-value Tracker works).
	byDomain   map[string]Bucket
	byProcess  map[string]Bucket
	byOutbound map[string]Bucket
	connSeen   map[string]connBaseline
}

// KernelTotals maps clash_api /connections totals to user-facing
// upload/download. Device-verified (Liu, v1.0.5): the kernel's
// uploadTotal grows with bytes delivered TO the client and
// downloadTotal with bytes sent FROM the client on this TUN path,
// i.e. the labels are reversed from the user's perspective, so
// realtime speed and today's traffic both displayed swapped.
// Swap once here at ingestion; everything downstream (status,
// today totals, ranking, chart) then uses true directions:
// up = upload (client -> remote), down = download (remote -> client).
func KernelTotals(uploadTotal, downloadTotal int64) (up, down int64) {
	return downloadTotal, uploadTotal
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
		t.clearRanking()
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

// Clear zeroes today's counters and ranking buckets (手动清除今日流量).
// The baseline is
// dropped (hasLast=false), so the next Observe only re-baselines at
// the current cumulative kernel totals instead of adding all
// pre-clear traffic back in.
func (t *Tracker) Clear() {
	t.Day = t.today()
	t.Upload, t.Download = 0, 0
	t.lastUp, t.lastDown = 0, 0
	t.hasLast = false
	t.clearRanking()
}

// Today returns today's upload/download bytes, clearing first if the
// day rolled over since the last observation.
func (t *Tracker) Today() (up, down int64) {
	t.rollover()
	return t.Upload, t.Download
}

// NextMidnight returns the next local midnight strictly after now —
// when today's traffic must reset to zero (Liu: 今日流量凌晨归零).
// The app arms a timer for it so the reset happens proactively at
// 00:00 even while disconnected or hidden to tray, instead of only
// lazily on the next status poll / traffic observation.
func NextMidnight(now time.Time) time.Time {
	y, m, d := now.Date()
	return time.Date(y, m, d+1, 0, 0, 0, 0, now.Location())
}

// Marshal persists day + totals + ranking buckets (baselines are
// session-local: after a restart, live connections re-baseline on
// first sight instead of double-counting into the restored buckets).
// Empty rankings are omitted, so a tracker with no ranking data
// marshals byte-identically to the pre-ranking format.
func (t *Tracker) Marshal() ([]byte, error) {
	t.rollover()
	type disk struct {
		DirV2     bool              `json:"dirV2,omitempty"` // upload/download stored in true direction
		Day       string            `json:"day"`
		Upload    int64             `json:"upload"`
		Download  int64             `json:"download"`
		Domains   map[string]Bucket `json:"domains,omitempty"`
		Processes map[string]Bucket `json:"processes,omitempty"`
		Outbounds map[string]Bucket `json:"outbounds,omitempty"`
	}
	return json.Marshal(disk{
		DirV2: true,
		Day:   t.Day, Upload: t.Upload, Download: t.Download,
		Domains: t.byDomain, Processes: t.byProcess, Outbounds: t.byOutbound,
	})
}

// Unmarshal restores persisted totals and ranking buckets; a stale
// day is cleared (buckets included). The pre-ranking format (no
// domains/processes/outbounds fields) loads with empty rankings.
func (t *Tracker) Unmarshal(data []byte) error {
	var d struct {
		DirV2     bool              `json:"dirV2"`
		Day       string            `json:"day"`
		Upload    int64             `json:"upload"`
		Download  int64             `json:"download"`
		Domains   map[string]Bucket `json:"domains"`
		Processes map[string]Bucket `json:"processes"`
		Outbounds map[string]Bucket `json:"outbounds"`
	}
	if err := json.Unmarshal(data, &d); err != nil {
		return err
	}
	t.Day, t.Upload, t.Download = d.Day, d.Upload, d.Download
	t.byDomain, t.byProcess, t.byOutbound = d.Domains, d.Processes, d.Outbounds
	if !d.DirV2 {
		// Pre-fix file: upload/download were stored reversed
		// (see KernelTotals). Swap once so today's totals and
		// ranking buckets read in the true direction; Marshal
		// then stamps dirV2 and this never runs again.
		t.Upload, t.Download = t.Download, t.Upload
		for _, m := range []map[string]Bucket{t.byDomain, t.byProcess, t.byOutbound} {
			for k, b := range m {
				b.Upload, b.Download = b.Download, b.Upload
				m[k] = b
			}
		}
	}
	t.connSeen = nil
	t.hasLast = false
	t.rollover()
	return nil
}
