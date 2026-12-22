package traffic

import (
	"testing"
	"time"
)

func TestClearZeroesAndRebaselines(t *testing.T) {
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.Local)
	tr := NewWithClock(func() time.Time { return now })
	tr.Observe(1000, 2000) // baseline
	tr.Observe(1500, 2600)
	if up, down := tr.Today(); up != 500 || down != 600 {
		t.Fatalf("pre-clear delta wrong: %d %d", up, down)
	}
	tr.Clear()
	if up, down := tr.Today(); up != 0 || down != 0 {
		t.Fatalf("clear must zero today: %d %d", up, down)
	}
	// Same cumulative totals after clear: only re-baseline, the
	// pre-clear traffic must NOT come back.
	tr.Observe(1500, 2600)
	if up, down := tr.Today(); up != 0 || down != 0 {
		t.Fatalf("observe after clear must only re-baseline: %d %d", up, down)
	}
	tr.Observe(1700, 3000)
	if up, down := tr.Today(); up != 200 || down != 400 {
		t.Fatalf("post-clear delta wrong: %d %d", up, down)
	}
	// Clear again, then kernel restarts (counters drop): still no
	// negative or resurrected traffic.
	tr.Clear()
	tr.Observe(10, 20)
	tr.Observe(60, 120)
	if up, down := tr.Today(); up != 50 || down != 100 {
		t.Fatalf("clear+restart delta wrong: %d %d", up, down)
	}
	// Persisted state after clear is zero for today.
	raw, err := tr.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	tr.Clear()
	raw, err = tr.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if string(raw) != `{"day":"2026-12-23","upload":0,"download":0}` {
		t.Fatalf("marshal after clear wrong: %s", raw)
	}
}
