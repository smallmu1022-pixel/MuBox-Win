package main

import "testing"

// Pin fallback gate: only a pinned, still-current, running
// connection that has not spent its one fallback may rebuild.
func TestShouldPinFallback(t *testing.T) {
	cases := []struct {
		name         string
		gen, current uint64
		running      bool
		pinned       int
		used         bool
		want         bool
	}{
		{"pinned probe failed triggers", 3, 3, true, 2, false, true},
		{"pinned=0 never triggers (覆写 off)", 3, 3, true, 0, false, false},
		{"already used does not loop", 3, 3, true, 2, true, false},
		{"user switched node (gen moved) cancels", 3, 4, true, 2, false, false},
		{"user disconnected cancels", 3, 4, false, 2, false, false},
		{"core stopped cancels", 3, 3, false, 2, false, false},
	}
	for _, c := range cases {
		if got := shouldPinFallback(c.gen, c.current, c.running, c.pinned, c.used); got != c.want {
			t.Errorf("%s: shouldPinFallback=%v want %v", c.name, got, c.want)
		}
	}
}
