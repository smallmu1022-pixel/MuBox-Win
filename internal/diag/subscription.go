package diag

import (
	"errors"
	"fmt"
	"net/http"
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
// Versions are date-computed from the anchor verified on Android
// 2026-12-16 (mihomo 1.19.35, sing-box 1.14.9) at upstream
// release cadence, capped so a stale install never reports an
// implausible future version. Keep in step with the Android
// anchor; the monthly UA anchor check covers both.
const (
	uaAnchorEpochDay  = 20803 // 2026-12-16
	mihomoUABasePatch = 35    // 1.19.35
	singBoxUABasePat  = 9     // 1.14.9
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
	singBox := fmt.Sprintf("1.14.%d", resolveUAPatch(singBoxUABasePat, now, 10, 8))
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
// Android UA families (at most MaxSubscriptionUAAttempts):
// rotate on HTTP errors (403 = UA blocked), network errors and
// responses accept() rejects (no usable nodes / wrong format
// for that family); stop at once on 429. Returns the first
// accepted body with its headers and the UA that succeeded.
// On total failure the last error is returned verbatim (a 403
// stays "订阅下载失败: HTTP 403").
func FetchSubscriptionRotated(rawURL string, timeout time.Duration,
	accept func(body []byte) bool) ([]byte, http.Header, string, error) {
	userAgents := SubscriptionUserAgents(time.Now())
	if len(userAgents) > MaxSubscriptionUAAttempts {
		userAgents = userAgents[:MaxSubscriptionUAAttempts]
	}
	var lastErr error
	for i, ua := range userAgents {
		if d := subscriptionRetryDelay(i); d > 0 {
			time.Sleep(d)
		}
		body, header, err := FetchSubscriptionBody(rawURL, timeout, ua)
		if err != nil {
			lastErr = err
			var httpErr *SubscriptionHTTPError
			if errors.As(err, &httpErr) && httpErr.Code == http.StatusTooManyRequests {
				break
			}
			continue
		}
		if accept != nil && !accept(body) {
			lastErr = fmt.Errorf("订阅响应无可用节点")
			continue
		}
		return body, header, ua, nil
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("订阅响应无可用节点")
	}
	return nil, nil, "", lastErr
}
