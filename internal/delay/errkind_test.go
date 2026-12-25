package delay

import (
	"context"
	"fmt"
	"net"
	"testing"
)

func TestClassifyDelayError(t *testing.T) {
	// Liu 2026-12-25 log: ipv6_only, AAAA lookup empty result.
	emptyResult := &net.DNSError{
		Err: "empty result", Name: "front.example", IsNotFound: true,
	}
	cases := []struct {
		name string
		err  error
		want string
	}{
		{"empty result DNSError", fmt.Errorf("lookup front.example: %w", emptyResult), ErrKindDNS},
		{"no such host", fmt.Errorf("dial tcp: lookup front.example: no such host"), ErrKindDNS},
		{"server misbehaving", fmt.Errorf("lookup front.example: server misbehaving"), ErrKindDNS},
		{"chinese dns", fmt.Errorf("域名解析失败: lookup front.example: empty result"), ErrKindDNS},
		{"timeout", fmt.Errorf("dial tcp 1.2.3.4:443: i/o timeout"), ErrKindTimeout},
		{"chinese timeout", fmt.Errorf("连接超时"), ErrKindTimeout},
		{"refused", fmt.Errorf("dial tcp 1.2.3.4:443: connect: connection refused"), ErrKindRefused},
		{"cancelled", fmt.Errorf("已取消: %w", context.Canceled), ErrKindCancelled},
		{"deadline", fmt.Errorf("probe: %w", context.DeadlineExceeded), ErrKindTimeout},
		{"unknown", fmt.Errorf("clash_api HTTP 503"), ""},
		{"nil", nil, ""},
	}
	for _, c := range cases {
		if got := ClassifyDelayError(c.err); got != c.want {
			t.Errorf("%s: ClassifyDelayError=%q want %q", c.name, got, c.want)
		}
	}
	if got := ClassifyDelayErrorText("lookup jp.example: empty result"); got != ErrKindDNS {
		t.Errorf("empty result text=%q want dns", got)
	}
}

func TestRecordableResultsDropsCancelled(t *testing.T) {
	in := []Result{
		{ID: "ok", DelayMs: 42, ErrKind: ErrKindDNS},
		{ID: "dns", DelayMs: -1, Error: "lookup x.example: empty result"},
		{ID: "cancel", DelayMs: -1, Error: "已取消: context canceled"},
		{ID: "cancel2", DelayMs: -1, ErrKind: ErrKindCancelled},
	}
	out := RecordableResults(in)
	if len(out) != 2 || out[0].ID != "ok" || out[0].ErrKind != "" ||
		out[1].ID != "dns" || out[1].ErrKind != ErrKindDNS {
		t.Fatalf("RecordableResults wrong: %+v", out)
	}
}

func TestMergeRetryCancelledKeepsPass1(t *testing.T) {
	results := []Result{{ID: "a", DelayMs: -1, Error: "lookup x: empty result", ErrKind: ErrKindDNS}}
	merged, rescued := MergeRetryResults(results, []int{0},
		[]Result{{ID: "a", DelayMs: -1, Error: "已取消", ErrKind: ErrKindCancelled}})
	if rescued != 0 || merged[0].ErrKind != ErrKindDNS ||
		merged[0].Error != "lookup x: empty result" {
		t.Fatalf("cancelled retry must keep pass-1 evidence: %+v", merged)
	}
}
