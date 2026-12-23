package delay

import "testing"

func TestDomainRetryIndexes(t *testing.T) {
	results := []Result{
		{ID: "hy2-ok", DelayMs: 145},
		{ID: "vless-pinned-fail", DelayMs: -1, Error: "clash_api HTTP 503: timeout"},
		{ID: "vless-unpinned-fail", DelayMs: -1, Error: "timeout"},
		{ID: "vless-cancelled", DelayMs: -1, Error: "已取消: context canceled"},
		{ID: "vless-pinned-fail2", DelayMs: -1, Error: "timeout"},
	}
	pinned := []bool{true, true, false, true, true}
	got := DomainRetryIndexes(results, pinned)
	if len(got) != 2 || got[0] != 1 || got[1] != 4 {
		t.Fatalf("retry indexes = %v, want [1 4]", got)
	}
	if got := DomainRetryIndexes(results, nil); len(got) != 0 {
		t.Fatalf("nil pinned must retry nothing, got %v", got)
	}
	if got := DomainRetryIndexes(nil, pinned); len(got) != 0 {
		t.Fatalf("nil results must retry nothing, got %v", got)
	}
}
