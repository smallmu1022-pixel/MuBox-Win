package diag

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"
)

// ProbeTwiceViaProxy measures the whole chain twice over ONE
// client/transport through the mixed inbound: the first request
// pays the full handshake chain (front Reality + SOCKS to exit +
// TLS to target) = cold; the second reuses the pooled connection
// = hot, close to everyday browsing latency. Liu's Beta1 device
// numbers (1866ms, then 1890ms) were both cold because every
// probe built a fresh client; showing only that number misleads.
// Measurement only: no front switch, no reconnect. timeoutEach
// bounds each request. On cold failure both are 0; on hot
// failure cold is still reported with the error.
func ProbeTwiceViaProxy(port int, testURL string, timeoutEach time.Duration) (coldMs, hotMs int64, err error) {
	if testURL == "" {
		testURL = "https://www.gstatic.com/generate_204"
	}
	proxyURL, err := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", port))
	if err != nil {
		return 0, 0, err
	}
	tr := baseSubTransport()
	tr.Proxy = http.ProxyURL(proxyURL)
	client := &http.Client{Transport: tr}
	defer client.CloseIdleConnections()
	return probeTwiceWithClient(client, testURL, timeoutEach)
}

func probeTwiceWithClient(client *http.Client, testURL string,
	timeoutEach time.Duration) (coldMs, hotMs int64, err error) {
	if timeoutEach <= 0 {
		timeoutEach = 8 * time.Second
	}
	coldMs, err = probeOnce(client, testURL, timeoutEach)
	if err != nil {
		return 0, 0, err
	}
	hotMs, err = probeOnce(client, testURL, timeoutEach)
	if err != nil {
		return coldMs, hotMs, err
	}
	return coldMs, hotMs, nil
}

func probeOnce(client *http.Client, testURL string, timeout time.Duration) (int64, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, testURL, nil)
	if err != nil {
		return 0, err
	}
	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		return time.Since(start).Milliseconds(), err
	}
	// Drain + close so the connection returns to the pool and the
	// hot request truly reuses it.
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()
	ms := time.Since(start).Milliseconds()
	if resp.StatusCode < 200 || resp.StatusCode >= 400 {
		return ms, fmt.Errorf("probe HTTP %d", resp.StatusCode)
	}
	return ms, nil
}
