package delay

import (
	"context"
	"errors"
	"net"
	"strings"
)

// Delay failure categories persisted beside the -1 result. The
// advisor's chain layering reads these: a front whose server
// domain did not resolve is DNS-layer evidence, not a dead front.
const (
	ErrKindDNS       = "dns"
	ErrKindTimeout   = "timeout"
	ErrKindRefused   = "refused"
	ErrKindCancelled = "cancelled"
)

// ClassifyDelayError buckets one delay-test failure. DNS wins over
// timeout (a resolver timeout is still a resolution failure), and
// cancellation wins over everything (a cancelled row must never be
// recorded as a node failure). Unknown causes return "" — callers
// treat that as evidence-unknown, never as a guessed layer.
func ClassifyDelayError(err error) string {
	if err == nil {
		return ""
	}
	if errors.Is(err, context.Canceled) {
		return ErrKindCancelled
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		// IsNotFound covers "no such host" and the AAAA
		// "empty result" Liu hit under ipv6_only (519 lookup
		// lines in his log); server-misbehaving and other
		// resolver failures are DNS-layer too.
		return ErrKindDNS
	}
	if kind := ClassifyDelayErrorText(err.Error()); kind != "" {
		return kind
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return ErrKindTimeout
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return ErrKindTimeout
	}
	if isConnRefused(err) {
		return ErrKindRefused
	}
	return ""
}

// ClassifyDelayErrorText is ClassifyDelayError for failures that
// only survive as text (clash_api bodies, kernel log lines, old
// stored Error strings).
func ClassifyDelayErrorText(msg string) string {
	low := strings.ToLower(msg)
	switch {
	case strings.Contains(msg, "已取消") ||
		strings.Contains(low, "context canceled") ||
		strings.Contains(low, "context cancelled") ||
		strings.Contains(low, "operation was canceled") ||
		strings.Contains(low, "operation was cancelled"):
		return ErrKindCancelled
	case strings.Contains(msg, "域名解析失败") ||
		strings.Contains(msg, "解析失败") ||
		strings.Contains(low, "empty result") ||
		strings.Contains(low, "no such host") ||
		strings.Contains(low, "server misbehaving") ||
		strings.Contains(low, "unknown host") ||
		strings.Contains(low, "name or service not known") ||
		strings.Contains(low, "temporary failure in name resolution") ||
		strings.Contains(low, "nodename nor servname") ||
		(strings.Contains(low, "lookup ") && strings.Contains(low, ":")) ||
		(strings.Contains(low, "dns") &&
			(strings.Contains(low, "fail") || strings.Contains(low, "error") ||
				strings.Contains(low, "empty") || strings.Contains(low, "no such"))):
		return ErrKindDNS
	case strings.Contains(msg, "连接被拒绝") ||
		strings.Contains(low, "connection refused") ||
		strings.Contains(low, "actively refused"):
		return ErrKindRefused
	case strings.Contains(msg, "连接超时") ||
		strings.Contains(low, "i/o timeout") ||
		strings.Contains(low, "deadline exceeded") ||
		strings.Contains(low, "timed out") ||
		strings.Contains(low, "timeout"):
		return ErrKindTimeout
	}
	return ""
}

// RecordableResults drops cancelled rows and backfills ErrKind
// from the error text. The app layer records exactly this slice:
// cancelling a speed test must not write 已取消/-1 over the
// previously stored delay, DelayAt or ErrKind.
func RecordableResults(results []Result) []Result {
	out := make([]Result, 0, len(results))
	for _, r := range results {
		if r.ErrKind == "" && r.DelayMs < 0 {
			r.ErrKind = ClassifyDelayErrorText(r.Error)
		}
		if r.ErrKind == ErrKindCancelled {
			continue
		}
		if r.DelayMs > 0 {
			r.ErrKind = ""
		}
		out = append(out, r)
	}
	return out
}
