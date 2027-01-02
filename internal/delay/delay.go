// Package delay runs through-proxy latency tests against a running
// sing-box core via its clash_api controller:
// GET /proxies/{tag}/delay?timeout=5000&url=https://www.gstatic.com/generate_204
// This measures the real path through the node (not a TCP ping), so
// a node with wrong credentials times out instead of looking fast.
//
// DelayMs semantics everywhere: >0 measured, 0 untested,
// -1 timeout/failed/cancelled (Error says why).
package delay

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"
)

// TestURL is the probe target, same as the urltest group URL.
const TestURL = "https://www.gstatic.com/generate_204"

// TimeoutMs is the per-node timeout handed to clash_api.
const TimeoutMs = 5000

// Result is one node's delay outcome.
type Result struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	DelayMs int    `json:"delayMs"` // >0 measured, 0 untested, -1 failed
	Error   string `json:"error"`
	// ErrKind is the classified failure cause (dns|timeout|
	// refused|cancelled, "" = success or unclassified). It is
	// persisted beside DelayAt so the advisor can tell a DNS
	// resolution failure from a dead front (Liu 2026-12-25:
	// ipv6_only made every front lookup return "empty result",
	// and the bare -1s were misread as front-layer failure).
	ErrKind string `json:"errKind,omitempty"`
}

// TagRef binds a node identity to its outbound tag in the delay-test
// core config (see configgen.GenerateDelayTest).
type TagRef struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Tag  string `json:"tag"`
}

// Client talks to one clash_api controller, e.g. http://127.0.0.1:19090.
type Client struct {
	BaseURL string
	// Secret is the clash_api secret of the delay core; sent as
	// "Authorization: Bearer <secret>" when non-empty.
	Secret string
	// TestURL is the probe target handed to clash_api (延迟测试地址).
	// Empty means the package default TestURL constant.
	TestURL string
	// TimeoutMsOverride overrides the 5000ms probe timeout when >0
	// (路由设置 延迟超时时间).
	TimeoutMsOverride int
	// HTTPClient is optional; nil uses a default client whose
	// timeout sits just above the clash_api probe timeout so a
	// hung core cannot block a test forever.
	HTTPClient *http.Client
}

// sharedTransport pools clash_api connections across every
// probe: a full-group delay test fires hundreds of requests at
// one loopback controller, and per-probe transports (or an
// undrained body) turned each into a fresh TCP handshake.
var sharedTransport = &http.Transport{
	MaxIdleConns:        32,
	MaxIdleConnsPerHost: 32,
	IdleConnTimeout:     90 * time.Second,
}

func (c *Client) httpClient() *http.Client {
	if c != nil && c.HTTPClient != nil {
		return c.HTTPClient
	}
	return &http.Client{
		Timeout:   time.Duration(c.timeoutMs()+1500) * time.Millisecond,
		Transport: sharedTransport,
	}
}

// MaxTimeoutMs bounds the probe timeout: the core clash_api delay
// endpoint parses timeout as int16 (Android LatencyProbe note), so
// a larger value overflows and every node times out at once.
const MaxTimeoutMs = 30000

func (c *Client) timeoutMs() int {
	if c != nil && c.TimeoutMsOverride > 0 {
		if c.TimeoutMsOverride > MaxTimeoutMs {
			return MaxTimeoutMs
		}
		return c.TimeoutMsOverride
	}
	return TimeoutMs
}

// testURL resolves the probe target: the client's TestURL field
// when set, otherwise the package default constant.
func (c *Client) testURL() string {
	if c != nil {
		if u := strings.TrimSpace(c.TestURL); u != "" {
			return u
		}
	}
	return TestURL
}

func (c *Client) baseURL() string {
	if c == nil {
		return ""
	}
	return strings.TrimRight(strings.TrimSpace(c.BaseURL), "/")
}

// TestOne probes one outbound tag through the proxy. On any failure
// (non-200, bad body, timeout, cancellation) it returns -1 and the
// error; it never returns a fabricated delay.
func (c *Client) TestOne(ctx context.Context, tag string) (int, error) {
	if strings.TrimSpace(tag) == "" {
		return -1, fmt.Errorf("延迟测试 tag 为空")
	}
	if c.baseURL() == "" {
		return -1, fmt.Errorf("延迟测试 clash_api 地址为空")
	}
	probe := c.testURL()
	if u, err := url.Parse(probe); err != nil || u.Host == "" ||
		(!strings.EqualFold(u.Scheme, "https") && !strings.EqualFold(u.Scheme, "http")) {
		return -1, fmt.Errorf("延迟测试地址无效: %s", probe)
	}
	endpoint := c.baseURL() + "/proxies/" + url.PathEscape(tag) +
		"/delay?timeout=" + fmt.Sprint(c.timeoutMs()) +
		"&url=" + url.QueryEscape(probe)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return -1, err
	}
	if c != nil && c.Secret != "" {
		req.Header.Set("Authorization", "Bearer "+c.Secret)
	}
	resp, err := c.httpClient().Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return -1, fmt.Errorf("已取消: %w", ctx.Err())
		}
		return -1, err
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	// Drain any remainder so the connection returns to the
	// shared pool for the next probe.
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		msg := strings.TrimSpace(string(body))
		if msg != "" {
			return -1, fmt.Errorf("clash_api HTTP %d: %s", resp.StatusCode, msg)
		}
		return -1, fmt.Errorf("clash_api HTTP %d", resp.StatusCode)
	}
	var payload struct {
		Delay int `json:"delay"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return -1, fmt.Errorf("clash_api 响应解析失败: %w", err)
	}
	if payload.Delay <= 0 {
		return -1, fmt.Errorf("clash_api 返回无效延迟: %d", payload.Delay)
	}
	return payload.Delay, nil
}

// DefaultConcurrency caps parallel probes when the caller passes <=0.
const DefaultConcurrency = 10

// TestAll probes every tag with at most concurrency in flight
// (<=0 means DefaultConcurrency). Results come back in input order.
// progress, when non-nil, is called once per finished node —
// including cancelled ones, so done always reaches total — and
// calls are serialized so the callback needs no lock of its own.
// Cancelling ctx marks every unfinished node -1/已取消 and returns
// promptly; no node is left looking untested or fast.
func (c *Client) TestAll(ctx context.Context, tags []TagRef, concurrency int,
	progress func(done, total int, r Result)) []Result {
	results := make([]Result, len(tags))
	if len(tags) == 0 {
		return results
	}
	if concurrency <= 0 {
		concurrency = DefaultConcurrency
	}
	if concurrency > 20 { // Android coerceIn(1, 20); more stalls all probes
		concurrency = 20
	}
	if concurrency > len(tags) {
		concurrency = len(tags)
	}

	var mu sync.Mutex
	done := 0
	report := func(r Result) {
		mu.Lock()
		done++
		d := done
		if progress != nil {
			progress(d, len(tags), r)
		}
		mu.Unlock()
	}

	jobs := make(chan int)
	var wg sync.WaitGroup
	for w := 0; w < concurrency; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				ref := tags[i]
				r := Result{ID: ref.ID, Name: ref.Name}
				if ctx.Err() != nil {
					r.DelayMs = -1
					r.Error = fmt.Sprintf("已取消: %v", ctx.Err())
					r.ErrKind = ErrKindCancelled
				} else if ms, err := c.TestOne(ctx, ref.Tag); err != nil {
					r.DelayMs = -1
					r.Error = err.Error()
					r.ErrKind = ClassifyDelayError(err)
				} else {
					r.DelayMs = ms
				}
				results[i] = r
				report(r)
			}
		}()
	}
	for i := range tags {
		jobs <- i
	}
	close(jobs)
	wg.Wait()
	return results
}

// rank buckets a delay for sorting: measured first, then untested,
// then failed.
func rank(delayMs int) int {
	switch {
	case delayMs > 0:
		return 0
	case delayMs == 0:
		return 1
	default:
		return 2
	}
}

// SortResults sorts in place: measured delays ascending, then
// untested (0), then failed (-1) at the bottom. Ties keep their
// original order (stable), so group order survives a sort.
func SortResults(results []Result) {
	sort.SliceStable(results, func(i, j int) bool {
		ri, rj := rank(results[i].DelayMs), rank(results[j].DelayMs)
		if ri != rj {
			return ri < rj
		}
		return results[i].DelayMs < results[j].DelayMs
	})
}

// Fastest returns the ID of the lowest measured delay, or "" when
// nothing was measured successfully. Ties go to the first entry.
func Fastest(results []Result) string {
	bestID := ""
	bestMs := 0
	for _, r := range results {
		if r.DelayMs <= 0 || r.ID == "" {
			continue
		}
		if bestID == "" || r.DelayMs < bestMs {
			bestID, bestMs = r.ID, r.DelayMs
		}
	}
	return bestID
}

// DomainRetryIndexes returns the indexes of failed results whose
// server was pinned to a pre-resolved IP in the first pass. Those
// get one domain-dial retry: IP pinning breaks some VLESS nodes
// (CDN edge / dead first A record / WS Host routing) that measure
// fine dialing the domain, while HY2 nodes survive pinning — the
// "HY2 normal, VLESS all timeout" pattern. Cancelled probes and
// unpinned failures are never retried.
func DomainRetryIndexes(results []Result, pinned []bool) []int {
	var out []int
	for i, r := range results {
		if r.DelayMs > 0 || i >= len(pinned) || !pinned[i] {
			continue
		}
		if r.ErrKind == ErrKindCancelled || strings.Contains(r.Error, "已取消") {
			continue
		}
		out = append(out, i)
	}
	return out
}
