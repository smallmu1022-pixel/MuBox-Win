package traffic

import (
	"testing"
	"time"
)

func TestTodayMidnightClearAndBaseline(t *testing.T) {
	now := time.Date(2026, 12, 22, 23, 59, 0, 0, time.Local)
	tr := NewWithClock(func() time.Time { return now })
	tr.Observe(1000, 2000) // baseline only
	if up, down := tr.Today(); up != 0 || down != 0 {
		t.Fatalf("baseline must not count: %d %d", up, down)
	}
	tr.Observe(1500, 2600)
	if up, down := tr.Today(); up != 500 || down != 600 {
		t.Fatalf("delta wrong: %d %d", up, down)
	}
	now = time.Date(2026, 12, 23, 0, 1, 0, 0, time.Local)
	if up, down := tr.Today(); up != 0 || down != 0 {
		t.Fatalf("midnight must clear: %d %d", up, down)
	}
	tr.Observe(9000, 9000) // new day baseline
	tr.Observe(9100, 9300)
	if up, down := tr.Today(); up != 100 || down != 300 {
		t.Fatalf("new day delta wrong: %d %d", up, down)
	}
}

func TestNextMidnight(t *testing.T) {
	for _, c := range []struct{ now, want time.Time }{
		{time.Date(2026, 12, 23, 23, 59, 59, 0, time.Local), time.Date(2026, 12, 24, 0, 0, 0, 0, time.Local)},
		{time.Date(2026, 12, 23, 0, 0, 0, 0, time.Local), time.Date(2026, 12, 24, 0, 0, 0, 0, time.Local)},
		{time.Date(2026, 12, 31, 12, 0, 0, 0, time.Local), time.Date(2027, 1, 1, 0, 0, 0, 0, time.Local)},
	} {
		if got := NextMidnight(c.now); !got.Equal(c.want) {
			t.Errorf("NextMidnight(%v) = %v, want %v", c.now, got, c.want)
		}
	}
}

func TestCounterResetNoSubtract(t *testing.T) {
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.Local)
	tr := NewWithClock(func() time.Time { return now })
	tr.Observe(1000, 1000)
	tr.Observe(1200, 1300)
	tr.Observe(10, 10) // kernel restarted
	tr.Observe(60, 110)
	if up, down := tr.Today(); up != 250 || down != 400 {
		t.Fatalf("reset handling wrong: %d %d", up, down)
	}
}

