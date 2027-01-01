package diag

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Subscription HTTP identity, aligned with Android MuBox
// (ConfigRepositoryStatics1.buildUserAgents). Airport panels/WAFs
// key node format, subscription-userinfo and outright access
// (HTTP 403) off the User-Agent family: an unknown UA such as
// "MuBox-Win/0.2.0" is rejected by panels that serve the same
// subscription fine to the phone. Android therefore never sends
// its own name; it sends current mihomo/sing-box family UAs and
// rotates across families on failure.
//
// Versions are date-computed from the anchor verified
// 2027-01-01 (mihomo 1.19.36, sing-box 1.14.13) at upstream
// release cadence (mihomo ~22 days/patch, sing-box ~6
// days/patch), capped so a stale install never reports an
// implausible future version. Keep in step with the Android
// anchor; the monthly UA anchor check covers both.
const (
	uaAnchorEpochDay  = 20819 // 2027-01-01
	mihomoUABasePatch = 36    // 1.19.36
	singBoxUABasePat  = 13    // 1.14.13
)

// MaxSubscriptionUAAttempts mirrors Android: at most 3 UAs per
// fetch (the first three cross mihomo + sing-box families);
// hammering more turns a panel 403 into 429 rate limiting.
const MaxSubscriptionUAAttempts = 3

func resolveUAPatch(basePatch int, now time.Time, daysPerPatch, maxAdvance int64) int {
	elapsedDays := now.Unix()/86400 - uaAnchorEpochDay
	if elapsedDays <= 0 {
		return basePatch
	}
	advance := elapsedDays / daysPerPatch
	if advance > maxAdvance {
		advance = maxAdvance
	}
	return basePatch + int(advance)
}

// SubscriptionUserAgents returns the Android UA rotation list for
// the given time, most-preferred first.
func SubscriptionUserAgents(now time.Time) []string {
	mihomo := fmt.Sprintf("1.19.%d", resolveUAPatch(mihomoUABasePatch, now, 22, 12))
	singBox := fmt.Sprintf("1.14.%d", resolveUAPatch(singBoxUABasePat, now, 6, 8))
	return []string{
		"ClashMeta/" + mihomo + "; mihomo/" + mihomo,
		"clash.meta/" + mihomo,
		"sing-box/" + singBox,
		"SFA (sing-box " + singBox + "; language zh_CN)",
		"ClashMeta/1.18.0",
	}
}

// SubscriptionRetryDelay is the pause before attempt index
// (0-based) of the UA rotation, mirroring Android
// resolveSubscriptionRetryDelayMs: 1.5s, then +0.5s each.
func SubscriptionRetryDelay(attemptIndex int) time.Duration {
	if attemptIndex <= 0 {
		return 0
	}
	return 1500*time.Millisecond + time.Duration(attemptIndex-1)*500*time.Millisecond
}

// SubscriptionHTTPError is a non-200 subscription response. The
// status code stays machine-readable so the UA rotation can stop
// on 429 (rate limited: more attempts make it worse) while still
// rotating on 403 (UA blocked by the panel/WAF).
type SubscriptionHTTPError struct{ Code int }

func (e *SubscriptionHTTPError) Error() string {
	return fmt.Sprintf("订阅下载失败: HTTP %d", e.Code)
}

// subscriptionRetryDelay is indirected for tests.
var subscriptionRetryDelay = SubscriptionRetryDelay

// FetchSubscriptionRotated pulls a subscription rotating the
// Android UA families (at most MaxSubscriptionUAAttempts) over a
// direct connection: rotate on HTTP errors (403 = UA blocked),
// network errors and responses accept() rejects (no usable nodes
// / wrong format for that family); stop at once on 429. Returns
// the first accepted body with its headers and the UA that
// succeeded. timeout is the total budget across UA attempts.
// FetchSubscriptionRouted is the route-fallback entry used by
// subscription updates; this stays for direct-only callers/tests.
func FetchSubscriptionRotated(rawURL string, timeout time.Duration,
	accept func(body []byte) bool) ([]byte, http.Header, string, error) {
	if timeout <= 0 {
		timeout = 20 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	client := &http.Client{Transport: baseSubTransport()}
	defer client.CloseIdleConnections()
	return fetchRotated(ctx, client, rawURL, accept)
}

// fetchRotated runs the UA rotation inside one route's budget
// (ctx deadline). The first attempt may use the whole remaining
// budget (slow panel); fast failures leave room for later UAs.
func fetchRotated(ctx context.Context, client *http.Client, rawURL string,
	accept func(body []byte) bool) ([]byte, http.Header, string, error) {
	userAgents := SubscriptionUserAgents(time.Now())
	if len(userAgents) > MaxSubscriptionUAAttempts {
		userAgents = userAgents[:MaxSubscriptionUAAttempts]
	}
	var lastErr error
	for i, ua := range userAgents {
		if d := subscriptionRetryDelay(i); d > 0 {
			select {
			case <-time.After(d):
			case <-ctx.Done():
				return nil, nil, "", lastErrOrTimeout(lastErr, ctx)
			}
		}
		if ctx.Err() != nil {
			return nil, nil, "", lastErrOrTimeout(lastErr, ctx)
		}
		budget := time.Duration(0)
		if dl, ok := ctx.Deadline(); ok {
			budget = time.Until(dl)
		}
		body, header, err := fetchBodyWithClient(ctx, client, rawURL, ua, budget)
		if err != nil {
			lastErr = err
			var httpErr *SubscriptionHTTPError
			if errors.As(err, &httpErr) && httpErr.Code == http.StatusTooManyRequests {
				break
			}
			continue
		}
		if accept != nil && !accept(body) {
			lastErr = errSubNoNodes
			continue
		}
		return body, header, ua, nil
	}
	if lastErr == nil {
		lastErr = errSubNoNodes
	}
	return nil, nil, "", lastErr
}

func lastErrOrTimeout(lastErr error, ctx context.Context) error {
	if lastErr != nil {
		return lastErr
	}
	return &subscriptionFetchError{category: "timeout", msg: "订阅下载超时"}
}

// fetchBodyWithClient downloads one subscription body with the
// given client under ctx. Every error is classified and rebuilt
// without the subscription URL (its query carries the token).
func fetchBodyWithClient(ctx context.Context, client *http.Client,
	rawURL, userAgent string, budget time.Duration) ([]byte, http.Header, error) {
	rawURL = strings.TrimSpace(rawURL)
	u, err := url.Parse(rawURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, nil, &subscriptionFetchError{category: "invalid-url",
			msg: "订阅地址必须以 http:// 或 https:// 开头"}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, nil, &subscriptionFetchError{category: "invalid-url",
			msg: "订阅地址无法解析"}
	}
	if userAgent != "" {
		req.Header.Set("User-Agent", userAgent)
	}
	// Same Accept as Android buildSubscriptionRequest; some
	// panels content-negotiate (or WAF) on it.
	req.Header.Set("Accept", "application/yaml,text/yaml,text/plain,application/json,*/*")
	resp, err := client.Do(req)
	if err != nil {
		return nil, nil, classifyFetchErr(ctx, err, rawURL, budget)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, resp.Header.Clone(), &SubscriptionHTTPError{Code: resp.StatusCode}
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return nil, nil, classifyFetchErr(ctx, err, rawURL, budget)
	}
	return body, resp.Header.Clone(), nil
}

// formatApproxSeconds renders a duration for user-facing timeout
// text with one decimal (Beta3: route budgets like 9.579642728s
// read as noise in logs/dialogs — "约9.6秒" is the honest form).
func formatApproxSeconds(d time.Duration) string {
	return fmt.Sprintf("约%.1f秒", d.Seconds())
}

func classifyFetchErr(ctx context.Context, err error, rawURL string, budget time.Duration) error {
	if errors.Is(ctx.Err(), context.DeadlineExceeded) ||
		errors.Is(err, context.DeadlineExceeded) {
		return &subscriptionFetchError{category: "timeout",
			msg: fmt.Sprintf("订阅下载超时（路线预算%s），可在设置里调大订阅更新超时", formatApproxSeconds(budget))}
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return &subscriptionFetchError{category: "dns",
			msg: "订阅域名解析失败（DNS）"}
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return &subscriptionFetchError{category: "timeout",
			msg: fmt.Sprintf("订阅下载超时（路线预算%s），可在设置里调大订阅更新超时", formatApproxSeconds(budget))}
	}
	// Unwrap *url.Error so the full URL (with token) never leaks.
	inner := err
	var urlErr *url.Error
	if errors.As(err, &urlErr) && urlErr.Err != nil {
		inner = urlErr.Err
	}
	msg := inner.Error()
	msg = strings.ReplaceAll(msg, rawURL, "订阅地址")
	if i := strings.Index(msg, "?"); i >= 0 {
		msg = msg[:i]
	}
	if len(msg) > 200 {
		msg = msg[:200]
	}
	return &subscriptionFetchError{category: "network",
		msg: "订阅下载失败: " + msg}
}

// FetchSubscriptionBodyWithClient downloads one subscription
// body with a caller-supplied client (the winning route's, for
// traffic-info peeks) under ctx. Errors are classified and
// URL-free, same as FetchSubscriptionBody.
func FetchSubscriptionBodyWithClient(ctx context.Context, client *http.Client,
	rawURL, userAgent string) ([]byte, http.Header, error) {
	budget := time.Duration(0)
	if dl, ok := ctx.Deadline(); ok {
		budget = time.Until(dl)
	}
	return fetchBodyWithClient(ctx, client, rawURL, userAgent, budget)
}
