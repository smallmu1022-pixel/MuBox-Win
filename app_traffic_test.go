package main

import (
	"testing"
	"time"
)

// Liu 2026-12-27: real-time speed must be real 1s display —
// backend counter poll, frontend GetStatus and chart sampling
// all align at 1s (was 5s/2s/1s, chart stepped).
func TestTrafficPollIntervalOneSecond(t *testing.T) {
	if trafficPollInterval != time.Second {
		t.Fatalf("trafficPollInterval = %v, want 1s", trafficPollInterval)
	}
}
