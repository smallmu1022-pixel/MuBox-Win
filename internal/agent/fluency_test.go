package agent

import "testing"

func fluCand(id, group, country string, mbps float64, jitter, hot int64) FluencyCandidate {
	return FluencyCandidate{ID: id, Name: id, Group: group, Country: country,
		ThroughputMbps: mbps, JitterMs: jitter, HotMs: hot, OK: true}
}

// Liu's blind spot: low delay but throttled downlink must rank
// below a slightly higher-latency front with real throughput.
func TestRankFluencyThroughputDominates(t *testing.T) {
	ranked := RankFluency([]FluencyCandidate{
		fluCand("throttled", "A", "JP", 19, 10, 220),
		fluCand("fast", "B", "HK", 120, 30, 280),
		fluCand("mid", "C", "SG", 60, 20, 250),
		{ID: "dead", Name: "dead", OK: false, ErrKind: "超时"},
	})
	if ranked[0].ID != "fast" || ranked[1].ID != "mid" || ranked[2].ID != "throttled" {
		t.Fatalf("order = %s,%s,%s want fast,mid,throttled",
			ranked[0].ID, ranked[1].ID, ranked[2].ID)
	}
	if ranked[3].ID != "dead" || ranked[3].Score != 0 {
		t.Fatalf("failed candidate must sort last with score 0: %+v", ranked[3])
	}
	// Weights: fast = 60 (best throughput) + 0 jitter + 0 hot = 60.
	if ranked[0].Score < 59.9 || ranked[0].Score > 60.1 {
		t.Fatalf("fast score = %.2f want ~60", ranked[0].Score)
	}
	// throttled = 0 + 25 + 15 = 40.
	if ranked[2].Score < 39.9 || ranked[2].Score > 40.1 {
		t.Fatalf("throttled score = %.2f want ~40", ranked[2].Score)
	}
}

func TestRankFluencyTiesFullMarks(t *testing.T) {
	ranked := RankFluency([]FluencyCandidate{
		fluCand("a", "A", "JP", 50, 10, 200),
		fluCand("b", "B", "HK", 50, 10, 200),
	})
	for _, c := range ranked {
		if c.Score != 100 {
			t.Fatalf("tied candidate %s score %.1f want 100", c.ID, c.Score)
		}
	}
}

func TestSelectFluencyDiversity(t *testing.T) {
	// Airport A owns the top scores; cap 2 per airport and
	// country preference must still fill 6 from B/C/D.
	var cands []FluencyCandidate
	cands = append(cands,
		fluCand("a1", "A", "JP", 200, 5, 200),
		fluCand("a2", "A", "JP", 190, 5, 200),
		fluCand("a3", "A", "JP", 180, 5, 200),
		fluCand("a4", "A", "HK", 170, 5, 200),
		fluCand("b1", "B", "HK", 160, 5, 200),
		fluCand("b2", "B", "SG", 150, 5, 200),
		fluCand("c1", "C", "TW", 140, 5, 200),
		fluCand("c2", "C", "US", 130, 5, 200),
		fluCand("d1", "D", "JP", 120, 5, 200),
	)
	picked := SelectFluency(RankFluency(cands), 6, 2)
	if len(picked) != 6 {
		t.Fatalf("picked %d want 6: %+v", len(picked), picked)
	}
	perGroup := map[string]int{}
	countries := map[string]bool{}
	for _, c := range picked {
		perGroup[c.Group]++
		if perGroup[c.Group] > 2 {
			t.Fatalf("airport %s picked %d > 2", c.Group, perGroup[c.Group])
		}
		countries[c.Country] = true
	}
	if len(countries) < 4 {
		t.Fatalf("countries = %v, want diverse", countries)
	}
	// Score order preserved in the recommendation.
	for i := 1; i < len(picked); i++ {
		if picked[i].Score > picked[i-1].Score {
			t.Fatalf("picked not score-ordered at %d", i)
		}
	}
}

func TestSelectFluencyShortfallHonest(t *testing.T) {
	// One airport only: hard cap 2 means 2 picked, never 6 stacked.
	cands := []FluencyCandidate{
		fluCand("a1", "A", "JP", 200, 5, 200),
		fluCand("a2", "A", "HK", 190, 5, 200),
		fluCand("a3", "A", "SG", 180, 5, 200),
		{ID: "dead", Name: "dead", Group: "B", OK: false},
	}
	picked := SelectFluency(RankFluency(cands), 6, 2)
	if len(picked) != 2 {
		t.Fatalf("picked %d want 2 (cap hard, dead excluded)", len(picked))
	}
}

func TestFluencyMedianJitter(t *testing.T) {
	if got := MedianMs([]int64{300, 220, 240}); got != 240 {
		t.Fatalf("median %d want 240", got)
	}
	if got := JitterMs([]int64{220, 240, 600}); got != 360 {
		t.Fatalf("jitter %d want 360 (max-median)", got)
	}
	if JitterMs([]int64{220}) != 0 || MedianMs(nil) != 0 {
		t.Fatal("single/empty samples must be 0")
	}
}

func TestHistoryFluencyTrim(t *testing.T) {
	h := History{}
	for i := 0; i < MaxFluencyRuns+5; i++ {
		h.Fluency = append(h.Fluency, FluencyRun{At: int64(i)})
	}
	h.Trim()
	if len(h.Fluency) != MaxFluencyRuns || h.Fluency[0].At != 5 {
		t.Fatalf("fluency cap wrong: len=%d first=%d", len(h.Fluency), h.Fluency[0].At)
	}
}
