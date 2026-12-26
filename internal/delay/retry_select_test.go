package delay

import "testing"

func TestPlanRetrySplitsFailures(t *testing.T) {
	protocols := []string{"vless", "hysteria2", "hy2", "trojan", "vless", "hysteria2", "anytls"}
	results := []Result{
		{ID: "a", DelayMs: 120},                                // success: never retested
		{ID: "b", DelayMs: -1, Error: "连接超时"},                  // HY2 fail -> core
		{ID: "c", DelayMs: -1, Error: "连接超时"},                  // hy2 alias -> core
		{ID: "d", DelayMs: -1, Error: "连接被拒绝"},                 // non-HY2 fail -> TCP retry
		{ID: "e", DelayMs: -1, Error: "已取消: context canceled"}, // cancelled: no retry
		{ID: "f", DelayMs: 88},                                 // HY2 TCP success: kept, not retested
		{ID: "g", DelayMs: -1, Error: "连接超时"},                  // anytls fail -> TCP retry
	}
	plan := PlanRetry(protocols, results)
	if len(plan.TCPIndexes) != 2 || plan.TCPIndexes[0] != 3 || plan.TCPIndexes[1] != 6 {
		t.Fatalf("TCPIndexes = %v, want [3 6]", plan.TCPIndexes)
	}
	if len(plan.CoreIndexes) != 2 || plan.CoreIndexes[0] != 1 || plan.CoreIndexes[1] != 2 {
		t.Fatalf("CoreIndexes = %v, want [1 2]", plan.CoreIndexes)
	}
	if p := PlanRetry(nil, nil); len(p.TCPIndexes) != 0 || len(p.CoreIndexes) != 0 {
		t.Fatalf("empty input plan = %+v, want empty", p)
	}
	// Missing protocol entry falls back to TCP retry, never core.
	if p := PlanRetry(nil, []Result{{DelayMs: -1, Error: "连接超时"}}); len(p.TCPIndexes) != 1 {
		t.Fatalf("no-protocol plan = %+v, want one TCP retry", p)
	}
}

func TestRetryHostSwapsForm(t *testing.T) {
	if got := RetryHost("node.example.com", "203.0.113.9", true); got != "node.example.com" {
		t.Fatalf("used IP -> retry domain, got %q", got)
	}
	if got := RetryHost("node.example.com", "203.0.113.9", false); got != "203.0.113.9" {
		t.Fatalf("used domain -> retry IP, got %q", got)
	}
	if got := RetryHost("node.example.com", "", false); got != "node.example.com" {
		t.Fatalf("no pre-resolved IP -> retry domain, got %q", got)
	}
	if got := RetryHost("203.0.113.9", "", false); got != "203.0.113.9" {
		t.Fatalf("IP-literal server stays, got %q", got)
	}
}

func TestMergeRetryResultsRescuesAndProtectsSuccess(t *testing.T) {
	results := []Result{
		{ID: "ok", DelayMs: 100},
		{ID: "rescued", DelayMs: -1, Error: "连接超时"},
		{ID: "still-dead", DelayMs: -1, Error: "连接超时"},
		{ID: "cancelled", DelayMs: -1, Error: "连接超时"},
	}
	indexes := []int{0, 1, 2, 3}
	retry := []Result{
		{ID: "ok", DelayMs: -1, Error: "连接超时"}, // must not overwrite success
		{ID: "rescued", DelayMs: 231},
		{ID: "still-dead", DelayMs: -1, Error: "clash_api HTTP 503: timeout"},
		{ID: "cancelled", DelayMs: -1, Error: "已取消: context canceled"},
	}
	merged, rescued := MergeRetryResults(results, indexes, retry)
	if rescued != 1 {
		t.Fatalf("rescued = %d, want 1", rescued)
	}
	if merged[0].DelayMs != 100 {
		t.Fatalf("success overwritten: %+v", merged[0])
	}
	if merged[1].DelayMs != 231 || merged[1].Error != "" {
		t.Fatalf("rescued node = %+v, want 231ms no error", merged[1])
	}
	if merged[2].DelayMs != -1 || merged[2].Error != "clash_api HTTP 503: timeout" {
		t.Fatalf("still-dead error not refreshed: %+v", merged[2])
	}
	// Beta4: a cancelled retry keeps the pass-1 failure as the
	// recorded evidence (cancelling must not overwrite the delay
	// table with 已取消 rows); see TestMergeRetryCancelledKeepsPass1.
	if merged[3].DelayMs != -1 || merged[3].Error != "连接超时" {
		t.Fatalf("cancelled retry must keep pass-1 evidence: %+v", merged[3])
	}
	// Input slice must not be mutated.
	if results[1].DelayMs != -1 {
		t.Fatalf("input mutated: %+v", results[1])
	}
	// Out-of-range indexes are ignored, not panics.
	if _, n := MergeRetryResults(results, []int{-1, 99}, retry); n != 0 {
		t.Fatalf("out-of-range rescued = %d, want 0", n)
	}
}

func TestRetryWorstCaseSeconds(t *testing.T) {
	cases := []struct{ tcp, core, want int }{
		{0, 0, 0},
		{1, 0, 3},
		{10, 0, 3},
		{11, 0, 6},
		{0, 5, 5},
		{0, 15, 15},
		{42, 15, 15 + 15}, // Liu log scale: 42 non-HY2 fails + 15 HY2 fails
	}
	for _, c := range cases {
		if got := RetryWorstCaseSeconds(c.tcp, c.core); got != c.want {
			t.Fatalf("RetryWorstCaseSeconds(%d,%d) = %d, want %d", c.tcp, c.core, got, c.want)
		}
	}
}
