package delay

import "strings"

// Two-pass delay test (Liu 2026-12-25, Beta3): pass 1 stays the
// all-TCP fast sweep he settled on 2026-12-23 (concurrency 50,
// short timeout). That sweep has known false timeouts — 50-way
// SYN bursts get rate-limited, a 1s budget is tight cross-border,
// a pre-resolved IP can be stale, and HY2 is UDP so its port may
// never answer TCP at all (Liu log: 186 nodes, VLESS 40 timeouts
// incl. a front that chained fine, HY2 15/17 timeouts). Pass 2
// rescues only the failures: non-HY2 get one low-concurrency TCP
// retry with a longer timeout and the host form swapped
// (pre-resolved IP <-> original domain); HY2 failures get one
// throwaway-core urltest (real QUIC path). A node is only a
// timeout when both passes fail.

// RetryPlan splits first-pass failures into the TCP-retry batch
// and the core-urltest (HY2) batch, by index into the input order.
type RetryPlan struct {
	TCPIndexes  []int
	CoreIndexes []int
}

// PlanRetry selects failed (DelayMs <= 0), non-cancelled results
// for pass 2. protocols[i] is nodes[i].Protocol; "hysteria2"/"hy2"
// go to the core batch, everything else to the TCP retry batch.
// Successes are never retested.
func PlanRetry(protocols []string, results []Result) RetryPlan {
	var plan RetryPlan
	for i, r := range results {
		if r.DelayMs > 0 {
			continue
		}
		if r.ErrKind == ErrKindCancelled || strings.Contains(r.Error, "已取消") {
			continue
		}
		proto := ""
		if i < len(protocols) {
			proto = strings.ToLower(strings.TrimSpace(protocols[i]))
		}
		if proto == "hysteria2" || proto == "hy2" {
			plan.CoreIndexes = append(plan.CoreIndexes, i)
		} else {
			plan.TCPIndexes = append(plan.TCPIndexes, i)
		}
	}
	return plan
}

// RetryHost picks the host form for the TCP retry: if pass 1
// dialed the pre-resolved IP, retry the original domain (system
// DNS) to rule out a stale/wrong pinned IP; if pass 1 dialed the
// domain, retry the pre-resolved IP when one exists.
func RetryHost(server, preResolvedIP string, usedPreResolvedIP bool) string {
	if usedPreResolvedIP {
		return server
	}
	if preResolvedIP != "" {
		return preResolvedIP
	}
	return server
}

// MergeRetryResults folds pass-2 results back into the first-pass
// slice. indexes[k] is the position retry[k] belongs to. A retry
// success replaces the failure and counts as rescued. A retry
// failure refreshes the error text and ErrKind (the pass-2 cause
// is the more trustworthy one, e.g. HY2 core handshake vs TCP
// silence). A cancelled retry keeps the pass-1 failure as the
// recorded evidence: cancelling must not overwrite the delay
// table with 已取消 rows. An existing success is never
// overwritten, whatever the retry says.
func MergeRetryResults(results []Result, indexes []int, retry []Result) ([]Result, int) {
	merged := make([]Result, len(results))
	copy(merged, results)
	rescued := 0
	for k, idx := range indexes {
		if idx < 0 || idx >= len(merged) || k >= len(retry) {
			continue
		}
		if merged[idx].DelayMs > 0 {
			continue
		}
		r := retry[k]
		if r.DelayMs > 0 {
			merged[idx].DelayMs = r.DelayMs
			merged[idx].Error = ""
			merged[idx].ErrKind = ""
			rescued++
			continue
		}
		if r.ErrKind == ErrKindCancelled || strings.Contains(r.Error, "已取消") {
			continue // keep pass-1 evidence; cancel writes nothing
		}
		merged[idx].DelayMs = -1
		if r.Error != "" {
			merged[idx].Error = r.Error
		}
		merged[idx].ErrKind = r.ErrKind
		if merged[idx].ErrKind == "" {
			merged[idx].ErrKind = ClassifyDelayErrorText(merged[idx].Error)
		}
	}
	return merged, rescued
}

// RetryWorstCaseSeconds bounds pass-2 wall time: TCP retries run
// 10-way with a 3s timeout, HY2 core tests 5-way with a 5s
// timeout, batches serial. Zero failures means zero extra time.
func RetryWorstCaseSeconds(tcpCount, coreCount int) int {
	ceil := func(n, per int) int {
		if n <= 0 {
			return 0
		}
		return (n + per - 1) / per
	}
	return ceil(tcpCount, 10)*3 + ceil(coreCount, 5)*5
}
