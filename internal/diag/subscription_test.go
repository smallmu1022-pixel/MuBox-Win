package diag

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// Android parity: at the 2027-01-01 anchor the rotation is the
// exact Android list; versions only advance (capped), never go
// backwards, and MuBox's own name is never sent to panels.
func TestSubscriptionUserAgentsAndroidParity(t *testing.T) {
	anchor := time.Unix(uaAnchorEpochDay*86400, 0).UTC()
	want := []string{
		"ClashMeta/1.19.36; mihomo/1.19.36",
		"clash.meta/1.19.36",
		"sing-box/1.14.13",
		"SFA (sing-box 1.14.13; language zh_CN)",
		"ClashMeta/1.18.0",
	}
	got := SubscriptionUserAgents(anchor)
	if len(got) != len(want) {
		t.Fatalf("UA list = %v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("UA[%d] = %q, want %q", i, got[i], want[i])
		}
		if strings.Contains(got[i], "MuBox") {
			t.Errorf("UA[%d] must not name MuBox: %q", i, got[i])
		}
	}
	// Before the anchor: base versions, no negative advance.
	if got := SubscriptionUserAgents(anchor.AddDate(-1, 0, 0)); got[0] != want[0] {
		t.Errorf("pre-anchor UA = %q", got[0])
	}
	// Far future: capped advance (mihomo +12, sing-box +8).
	far := SubscriptionUserAgents(anchor.AddDate(10, 0, 0))
	if far[0] != "ClashMeta/1.19.48; mihomo/1.19.48" || far[2] != "sing-box/1.14.21" {
		t.Errorf("capped UAs = %v", far)
	}
	// Cadence boundaries: mihomo advances every 22 days,
	// sing-box every 6 days; the day before stays on base.
	if got := SubscriptionUserAgents(anchor.AddDate(0, 0, 21)); got[0] != want[0] {
		t.Errorf("mihomo +21d UA = %q, want base %q", got[0], want[0])
	}
	if got := SubscriptionUserAgents(anchor.AddDate(0, 0, 22)); got[0] != "ClashMeta/1.19.37; mihomo/1.19.37" {
		t.Errorf("mihomo +22d UA = %q, want 1.19.37", got[0])
	}
	if got := SubscriptionUserAgents(anchor.AddDate(0, 0, 5)); got[2] != want[2] {
		t.Errorf("sing-box +5d UA = %q, want base %q", got[2], want[2])
	}
	if got := SubscriptionUserAgents(anchor.AddDate(0, 0, 6)); got[2] != "sing-box/1.14.14" {
		t.Errorf("sing-box +6d UA = %q, want 1.14.14", got[2])
	}
	if SubscriptionRetryDelay(0) != 0 ||
		SubscriptionRetryDelay(1) != 1500*time.Millisecond ||
		SubscriptionRetryDelay(2) != 2000*time.Millisecond {
		t.Error("retry delays must mirror Android 0/1.5s/2s")
	}
}

func noRetryDelay(t *testing.T) {
	t.Helper()
	old := subscriptionRetryDelay
	subscriptionRetryDelay = func(int) time.Duration { return 0 }
	t.Cleanup(func() { subscriptionRetryDelay = old })
}

// The reported failure: panel 403s the first UA family but
// serves the next; rotation must recover instead of returning
// the 403. Accept header must match Android on every attempt.
func TestFetchSubscriptionRotatedRecoversFrom403(t *testing.T) {
	noRetryDelay(t)
	var seen []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ua := r.Header.Get("User-Agent")
		seen = append(seen, ua)
		if got := r.Header.Get("Accept"); got != "application/yaml,text/yaml,text/plain,application/json,*/*" {
			t.Errorf("Accept = %q", got)
		}
		if strings.HasPrefix(ua, "ClashMeta/") {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.Header().Set("subscription-userinfo", "upload=1; download=2; total=3")
		_, _ = w.Write([]byte("vless://node"))
	}))
	defer srv.Close()
	body, header, ua, err := FetchSubscriptionRotated(srv.URL, 5*time.Second,
		func(b []byte) bool { return strings.Contains(string(b), "vless://") })
	if err != nil || string(body) != "vless://node" || header.Get("subscription-userinfo") == "" {
		t.Fatalf("rotated fetch: %q %v %v", body, header, err)
	}
	if !strings.HasPrefix(ua, "clash.meta/") || len(seen) != 2 {
		t.Fatalf("succeeded UA = %q after %v", ua, seen)
	}
}

// 429 stops rotation immediately; all-403 keeps the verbatim
// error after exactly MaxSubscriptionUAAttempts tries; a
// no-nodes response rotates to the next family.
func TestFetchSubscriptionRotatedStopsAndExhausts(t *testing.T) {
	noRetryDelay(t)
	calls := 0
	srv429 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer srv429.Close()
	_, _, _, err := FetchSubscriptionRotated(srv429.URL, 5*time.Second, nil)
	var httpErr *SubscriptionHTTPError
	if !errors.As(err, &httpErr) || httpErr.Code != 429 || calls != 1 {
		t.Fatalf("429: err=%v calls=%d", err, calls)
	}

	calls = 0
	srv403 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.WriteHeader(http.StatusForbidden)
	}))
	defer srv403.Close()
	_, _, _, err = FetchSubscriptionRotated(srv403.URL, 5*time.Second, nil)
	if err == nil || err.Error() != "订阅下载失败: HTTP 403" ||
		calls != MaxSubscriptionUAAttempts {
		t.Fatalf("all-403: err=%v calls=%d", err, calls)
	}

	calls = 0
	srvHTML := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if calls == 1 {
			_, _ = w.Write([]byte("<html>info page</html>"))
			return
		}
		_, _ = w.Write([]byte("vless://node"))
	}))
	defer srvHTML.Close()
	body, _, _, err := FetchSubscriptionRotated(srvHTML.URL, 5*time.Second,
		func(b []byte) bool { return strings.Contains(string(b), "vless://") })
	if err != nil || string(body) != "vless://node" || calls != 2 {
		t.Fatalf("no-nodes rotation: %q err=%v calls=%d", body, err, calls)
	}
}

// Beta3: route budgets must render with one decimal in user-facing
// timeout text (Liu log showed "路线预算 9.579642728 秒").
func TestFormatApproxSecondsOneDecimal(t *testing.T) {
	if got := formatApproxSeconds(9579642728 * time.Nanosecond); got != "约9.6秒" {
		t.Fatalf("formatApproxSeconds = %q, want 约9.6秒", got)
	}
	if got := formatApproxSeconds(30 * time.Second); got != "约30.0秒" {
		t.Fatalf("formatApproxSeconds = %q, want 约30.0秒", got)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Nanosecond)
	defer cancel()
	<-ctx.Done()
	err := classifyFetchErr(ctx, context.DeadlineExceeded, "https://example.com/sub?token=SECRET", 8571428572*time.Nanosecond)
	if !strings.Contains(err.Error(), "路线预算约8.6秒") {
		t.Fatalf("timeout message = %q, want 路线预算约8.6秒", err.Error())
	}
	if strings.Contains(err.Error(), "SECRET") || strings.Contains(err.Error(), "8571428572") {
		t.Fatalf("timeout message leaks token/raw budget: %q", err.Error())
	}
}
