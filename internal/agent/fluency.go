package agent

// 全机场流畅度推荐 (Liu 2026-12-25, Beta5): latency alone does
// not mean smooth browsing — a front can ping fast while its
// downlink is throttled/congested. The advisor therefore measures
// the top latency candidates through the real chain (downlink
// throughput + jitter + hot latency), ranks them by the composite
// Liu picked (throughput 60% + jitter 25% + hot latency 15%),
// and recommends up to 6 fronts with diversity limits. Nothing
// here switches anything: the user confirms before the checked
// set changes, and the kernel urltest still picks within the 6.

import "sort"

// FluencyCandidate is one measured candidate front. Display and
// history data only: name/group/country/numbers, never server,
// credential or subscription URL. ID is the node fingerprint id
// (hash of connection params), used to apply the recommendation.
type FluencyCandidate struct {
	ID             string  `json:"id"`
	Name           string  `json:"name"`
	Group          string  `json:"group"`             // 机场名
	Country        string  `json:"country,omitempty"` // ISO code, "" = unknown
	DelayMs        int     `json:"delayMs"`           // phase-1 latency
	ThroughputMbps float64 `json:"throughputMbps"`
	JitterMs       int64   `json:"jitterMs"` // max hot - median hot
	HotMs          int64   `json:"hotMs"`    // median of 3 hot requests
	Score          float64 `json:"score"`    // 0-100 composite
	OK             bool    `json:"ok"`
	ErrKind        string  `json:"errKind,omitempty"` // classified, no raw error
	Checked        bool    `json:"checked,omitempty"` // in current checked set
}

// FluencyRun is one recommendation run kept in history.
type FluencyRun struct {
	At          int64              `json:"at"`
	Exit        string             `json:"exit"`
	Candidates  []FluencyCandidate `json:"candidates,omitempty"`
	Recommended []string           `json:"recommended,omitempty"` // node names
	Adopted     bool               `json:"adopted,omitempty"`
}

// Composite weights (Liu picked 综合分 2026-12-25).
const (
	FluencyWeightThroughput = 0.60
	FluencyWeightJitter     = 0.25
	FluencyWeightHot        = 0.15
	FluencyMaxRecommended   = 6
	FluencyMaxPerGroup      = 2
)

// RankFluency scores OK candidates in place (0-100) and returns
// them sorted best-first. Each dimension is min-max normalised
// across the OK set; throughput higher is better, jitter and hot
// latency lower is better. A dimension where everyone ties gives
// full marks to all (no fake spread). Failed candidates keep
// Score 0 and sort last.
func RankFluency(cands []FluencyCandidate) []FluencyCandidate {
	out := append([]FluencyCandidate(nil), cands...)
	var okIdx []int
	for i, c := range out {
		if c.OK {
			okIdx = append(okIdx, i)
		}
	}
	if len(okIdx) > 0 {
		minMax := func(get func(FluencyCandidate) float64) (float64, float64) {
			lo, hi := get(out[okIdx[0]]), get(out[okIdx[0]])
			for _, i := range okIdx[1:] {
				v := get(out[i])
				if v < lo {
					lo = v
				}
				if v > hi {
					hi = v
				}
			}
			return lo, hi
		}
		tLo, tHi := minMax(func(c FluencyCandidate) float64 { return c.ThroughputMbps })
		jLo, jHi := minMax(func(c FluencyCandidate) float64 { return float64(c.JitterMs) })
		hLo, hHi := minMax(func(c FluencyCandidate) float64 { return float64(c.HotMs) })
		norm := func(v, lo, hi float64, higherBetter bool) float64 {
			if hi <= lo {
				return 1
			}
			x := (v - lo) / (hi - lo)
			if !higherBetter {
				x = 1 - x
			}
			return x
		}
		for _, i := range okIdx {
			c := out[i]
			out[i].Score = 100 * (FluencyWeightThroughput*norm(c.ThroughputMbps, tLo, tHi, true) +
				FluencyWeightJitter*norm(float64(c.JitterMs), jLo, jHi, false) +
				FluencyWeightHot*norm(float64(c.HotMs), hLo, hHi, false))
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].OK != out[j].OK {
			return out[i].OK
		}
		if out[i].Score != out[j].Score {
			return out[i].Score > out[j].Score
		}
		return out[i].ThroughputMbps > out[j].ThroughputMbps
	})
	return out
}

// SelectFluency picks up to max fronts from ranked candidates
// (best-first input, e.g. RankFluency output) with diversity:
// at most perGroup from one airport, and a first pass that
// prefers countries not yet represented so one region's outage
// cannot take out the whole set. Unknown country never blocks.
// The per-airport cap is hard: if it leaves fewer than max, the
// caller reports the shortfall instead of silently stacking one
// airport. Only OK candidates are selectable.
func SelectFluency(ranked []FluencyCandidate, max, perGroup int) []FluencyCandidate {
	if max <= 0 {
		max = FluencyMaxRecommended
	}
	if perGroup <= 0 {
		perGroup = FluencyMaxPerGroup
	}
	var picked []FluencyCandidate
	pickedID := map[string]bool{}
	groupCount := map[string]int{}
	countryUsed := map[string]bool{}
	take := func(c FluencyCandidate) {
		picked = append(picked, c)
		pickedID[c.ID] = true
		groupCount[c.Group]++
		if c.Country != "" {
			countryUsed[c.Country] = true
		}
	}
	// Pass 1: best-first, new country preferred.
	for _, c := range ranked {
		if len(picked) >= max {
			break
		}
		if !c.OK || pickedID[c.ID] || groupCount[c.Group] >= perGroup {
			continue
		}
		if c.Country != "" && countryUsed[c.Country] {
			continue
		}
		take(c)
	}
	// Pass 2: fill remaining slots best-first (country may repeat).
	for _, c := range ranked {
		if len(picked) >= max {
			break
		}
		if !c.OK || pickedID[c.ID] || groupCount[c.Group] >= perGroup {
			continue
		}
		take(c)
	}
	// Keep recommendation order = score order.
	sort.SliceStable(picked, func(i, j int) bool { return picked[i].Score > picked[j].Score })
	return picked
}

// MedianMs returns the median of timing samples (0 when empty).
func MedianMs(samples []int64) int64 {
	if len(samples) == 0 {
		return 0
	}
	s := append([]int64(nil), samples...)
	sort.Slice(s, func(i, j int) bool { return s[i] < s[j] })
	return s[len(s)/2]
}

// JitterMs defines jitter for the fluency card: worst hot sample
// minus the median — how much worse than typical a page load can
// feel. 0 when fewer than 2 samples.
func JitterMs(samples []int64) int64 {
	if len(samples) < 2 {
		return 0
	}
	med := MedianMs(samples)
	var max int64
	for _, v := range samples {
		if v > max {
			max = v
		}
	}
	if max <= med {
		return 0
	}
	return max - med
}
