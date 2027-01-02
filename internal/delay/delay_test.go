package delay

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestTestOneSuccess(t *testing.T) {
	var gotPath, gotTimeout, gotURL string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotTimeout = r.URL.Query().Get("timeout")
		gotURL = r.URL.Query().Get("url")
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"delay":123}`)
	}))
	defer srv.Close()

	c := &Client{BaseURL: srv.URL + "/"} // trailing slash tolerated
	ms, err := c.TestOne(context.Background(), "test-0")
	if err != nil || ms != 123 {
		t.Fatalf("TestOne = %d, %v; want 123, nil", ms, err)
	}
	if gotPath != "/proxies/test-0/delay" || gotTimeout != "5000" || gotURL != TestURL {
		t.Fatalf("request wrong: path=%q timeout=%q url=%q", gotPath, gotTimeout, gotURL)
	}
}

func TestTestOneFailures(t *testing.T) {
	cases := []struct {
		name    string
		handler http.HandlerFunc
	}{
		{"non-200", func(w http.ResponseWriter, r *http.Request) {
			http.Error(w, "node unreachable", http.StatusBadGateway)
		}},
		{"bad json", func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprint(w, `not json`)
		}},
		{"zero delay", func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprint(w, `{"delay":0}`)
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(tc.handler)
			defer srv.Close()
			c := &Client{BaseURL: srv.URL}
			ms, err := c.TestOne(context.Background(), "test-0")
			if ms != -1 || err == nil {
				t.Fatalf("TestOne = %d, %v; want -1, error", ms, err)
			}
		})
	}
	// Empty tag / empty base URL fail explicitly, no request made.
	if ms, err := (&Client{BaseURL: "http://127.0.0.1:1"}).TestOne(context.Background(), ""); ms != -1 || err == nil {
		t.Fatalf("empty tag = %d, %v", ms, err)
	}
	if ms, err := (&Client{}).TestOne(context.Background(), "test-0"); ms != -1 || err == nil {
		t.Fatalf("empty base URL = %d, %v", ms, err)
	}
}

func TestTestOneTimeout(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(5 * time.Second):
		}
	}))
	defer srv.Close()
	c := &Client{BaseURL: srv.URL, HTTPClient: &http.Client{Timeout: 50 * time.Millisecond}}
	start := time.Now()
	ms, err := c.TestOne(context.Background(), "test-0")
	if ms != -1 || err == nil {
		t.Fatalf("timeout TestOne = %d, %v; want -1, error", ms, err)
	}
	if time.Since(start) > 2*time.Second {
		t.Fatal("timeout took too long")
	}
}

func TestTestAllOrderProgressConcurrency(t *testing.T) {
	var inFlight, maxInFlight atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cur := inFlight.Add(1)
		for {
			old := maxInFlight.Load()
			if cur <= old || maxInFlight.CompareAndSwap(old, cur) {
				break
			}
		}
		defer inFlight.Add(-1)
		// Later tags answer faster: completion order != input order.
		idx, _ := strconv.Atoi(strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/proxies/test-"), "/delay"))
		time.Sleep(time.Duration(9-idx) * 10 * time.Millisecond)
		fmt.Fprintf(w, `{"delay":%d}`, 100+idx)
	}))
	defer srv.Close()

	tags := make([]TagRef, 9)
	for i := range tags {
		tags[i] = TagRef{ID: fmt.Sprintf("id-%d", i), Name: fmt.Sprintf("节点%d", i), Tag: fmt.Sprintf("test-%d", i)}
	}
	var progressDone []int
	c := &Client{BaseURL: srv.URL}
	results := c.TestAll(context.Background(), tags, 3, func(done, total int, r Result) {
		if total != 9 {
			t.Errorf("progress total = %d, want 9", total)
		}
		progressDone = append(progressDone, done)
	})
	if len(results) != 9 {
		t.Fatalf("results = %d, want 9", len(results))
	}
	for i, r := range results {
		if r.ID != tags[i].ID || r.DelayMs != 100+i || r.Error != "" {
			t.Fatalf("result %d out of order/wrong: %+v", i, r)
		}
	}
	if len(progressDone) != 9 {
		t.Fatalf("progress calls = %d, want 9", len(progressDone))
	}
	for i, d := range progressDone {
		if d != i+1 {
			t.Fatalf("progress done sequence wrong: %v", progressDone)
		}
	}
	if maxInFlight.Load() > 3 {
		t.Fatalf("concurrency cap broken: max in flight %d > 3", maxInFlight.Load())
	}
	if got := Fastest(results); got != "id-0" {
		t.Fatalf("Fastest = %q, want id-0", got)
	}
	// Empty input: empty results, no progress.
	called := false
	if res := c.TestAll(context.Background(), nil, 3, func(int, int, Result) { called = true }); len(res) != 0 || called {
		t.Fatal("empty TestAll must return empty and not report progress")
	}
}

func TestTestAllCancel(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(5 * time.Second):
			fmt.Fprint(w, `{"delay":1}`)
		}
	}))
	defer srv.Close()

	tags := make([]TagRef, 6)
	for i := range tags {
		tags[i] = TagRef{ID: fmt.Sprintf("id-%d", i), Tag: fmt.Sprintf("test-%d", i)}
	}
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(50 * time.Millisecond)
		cancel()
	}()
	progressCalls := 0
	c := &Client{BaseURL: srv.URL}
	start := time.Now()
	results := c.TestAll(ctx, tags, 2, func(done, total int, r Result) { progressCalls++ })
	if time.Since(start) > 2*time.Second {
		t.Fatal("cancelled TestAll did not return promptly")
	}
	if progressCalls != len(tags) {
		t.Fatalf("progress calls = %d, want %d (done must reach total)", progressCalls, len(tags))
	}
	for _, r := range results {
		if r.DelayMs != -1 || !strings.Contains(r.Error, "已取消") {
			t.Fatalf("cancelled result must be -1/已取消: %+v", r)
		}
	}
	if got := Fastest(results); got != "" {
		t.Fatalf("Fastest of all-cancelled = %q, want empty", got)
	}
}

func TestSortResultsAndFastest(t *testing.T) {
	results := []Result{
		{ID: "fail1", DelayMs: -1},
		{ID: "slow", DelayMs: 300},
		{ID: "untested", DelayMs: 0},
		{ID: "fast", DelayMs: 50},
		{ID: "mid", DelayMs: 120},
		{ID: "fail2", DelayMs: -1},
		{ID: "fast-tie", DelayMs: 50},
	}
	SortResults(results)
	want := []string{"fast", "fast-tie", "mid", "slow", "untested", "fail1", "fail2"}
	for i, id := range want {
		if results[i].ID != id {
			t.Fatalf("sorted[%d] = %q, want %q (full: %+v)", i, results[i].ID, id, results)
		}
	}
	if got := Fastest(results); got != "fast" {
		t.Fatalf("Fastest = %q, want fast (tie -> first)", got)
	}
	if got := Fastest(nil); got != "" {
		t.Fatalf("Fastest(nil) = %q, want empty", got)
	}
	if got := Fastest([]Result{{ID: "x", DelayMs: 0}, {ID: "y", DelayMs: -1}}); got != "" {
		t.Fatalf("Fastest untested/failed = %q, want empty", got)
	}
}

func TestTimeoutClampedToInt16Bound(t *testing.T) {
	c := &Client{TimeoutMsOverride: 60000}
	if c.timeoutMs() != MaxTimeoutMs {
		t.Fatalf("timeoutMs=%d want clamp %d", c.timeoutMs(), MaxTimeoutMs)
	}
	c2 := &Client{TimeoutMsOverride: 5000}
	if c2.timeoutMs() != 5000 {
		t.Fatalf("timeoutMs=%d want 5000", c2.timeoutMs())
	}
}

// The delay client sends the clash_api secret as a Bearer token.
func TestTestOneSendsSecret(t *testing.T) {
	var gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		fmt.Fprint(w, `{"delay":42}`)
	}))
	defer srv.Close()
	c := &Client{BaseURL: srv.URL, Secret: "s3cr3t"}
	if ms, err := c.TestOne(context.Background(), "test-0"); err != nil || ms != 42 {
		t.Fatalf("TestOne = %d, %v", ms, err)
	}
	if gotAuth != "Bearer s3cr3t" {
		t.Fatalf("Authorization = %q", gotAuth)
	}
}
