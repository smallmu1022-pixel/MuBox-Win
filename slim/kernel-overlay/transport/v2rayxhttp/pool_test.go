// XHTTP transport overlay, part of MuBox-Slim.
// If you reuse this code, attribution to MuBox-Slim is required.
// https://github.com/smallmu1022-pixel/MuBox-Slim
// Design references Xray's XHTTP implementation (Apache-2.0).

package v2rayxhttp

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
)

// stubRoundTripper is a RoundTripper that returns a canned response or
// error without touching the network. It lets the pool tests exercise
// Do/doOn without a server.
type stubRoundTripper struct {
	err        error
	statusCode int
}

func (s stubRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if s.err != nil {
		return nil, s.err
	}
	code := s.statusCode
	if code == 0 {
		code = http.StatusOK
	}
	return &http.Response{
		Status:     http.StatusText(code),
		StatusCode: code,
		Header:     make(http.Header),
		Body:       io.NopCloser(strings.NewReader("")),
		Request:    req,
	}, nil
}

// blockingRoundTripper blocks until the request context is done, then
// returns its error. It models a dead H2 connection: the request hangs
// until the pool's header timeout cancels it.
type blockingRoundTripper struct{}

func (blockingRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	<-req.Context().Done()
	return nil, req.Context().Err()
}

func newTestPool(warm func(*http.Client) error, rt http.RoundTripper) *transportPool {
	return newTransportPool(context.Background(), func() http.RoundTripper { return rt }, warm)
}

func poolEntryIDs(p *transportPool) []int {
	p.mu.Lock()
	defer p.mu.Unlock()
	ids := make([]int, 0, len(p.entries))
	for _, e := range p.entries {
		ids = append(ids, e.id)
	}
	return ids
}

func TestPoolStartsWithThreeEntries(t *testing.T) {
	p := newTestPool(nil, stubRoundTripper{})
	defer p.Close()
	if got := len(poolEntryIDs(p)); got != poolMaxEntries {
		t.Fatalf("pool entries = %d, want %d", got, poolMaxEntries)
	}
}

func TestPoolPickPrefersWarmEntries(t *testing.T) {
	p := newTestPool(nil, stubRoundTripper{})
	defer p.Close()
	// Only entry 0 is warm: every pick must land on it, so DNS dials
	// never pay a cold handshake once one entry is warm (PR #29).
	p.mu.Lock()
	p.entries[0].warm = true
	p.mu.Unlock()
	for i := 0; i < 5; i++ {
		e, _ := p.pickEntry()
		if e == nil || e.id != 0 {
			t.Fatalf("pick %d = entry %v, want warm entry 0", i, e)
		}
	}
}

func TestPoolPickRoundRobinsWarmEntries(t *testing.T) {
	p := newTestPool(nil, stubRoundTripper{})
	defer p.Close()
	p.mu.Lock()
	for _, e := range p.entries {
		e.warm = true
	}
	p.mu.Unlock()
	// Three warm entries: picks spread 0, 1, 2, 0, 1, 2.
	want := []int{0, 1, 2, 0, 1, 2}
	for i, w := range want {
		e, _ := p.pickEntry()
		if e == nil || e.id != w {
			t.Fatalf("pick %d = entry %v, want %d", i, e, w)
		}
	}
}

func TestPoolPickUsesColdEntryWhenNoneWarm(t *testing.T) {
	p := newTestPool(nil, stubRoundTripper{})
	defer p.Close()
	// No warm entry (cold start): picks still work, round-robin over
	// all entries — a cold entry is usable, just slower.
	seen := map[int]bool{}
	for i := 0; i < 3; i++ {
		e, _ := p.pickEntry()
		if e == nil {
			t.Fatalf("pick %d = nil, want an entry", i)
		}
		seen[e.id] = true
	}
	if len(seen) != 3 {
		t.Fatalf("cold picks covered %v, want all 3 entries", seen)
	}
}

func TestPoolPerEntryBudgetRetirement(t *testing.T) {
	p := newTestPool(nil, stubRoundTripper{})
	defer p.Close()
	// Spend entry 0's whole request budget: the next pick must drop it
	// and hand out a sibling, not retire the whole pool.
	p.mu.Lock()
	spent := p.entries[0]
	spent.requests = spent.maxRequests
	p.mu.Unlock()
	e, _ := p.pickEntry()
	if e == nil || e.id == spent.id {
		t.Fatalf("pick after budget spent = entry %v, want a sibling of %d", e, spent.id)
	}
	for _, id := range poolEntryIDs(p) {
		if id == spent.id {
			t.Fatalf("over-budget entry %d still in pool", spent.id)
		}
	}
}

func TestPoolPerEntryLifetimeRetirement(t *testing.T) {
	p := newTestPool(nil, stubRoundTripper{})
	defer p.Close()
	// Age entry 1 past its reusable deadline: it must be pruned at the
	// next pick while its siblings keep serving.
	p.mu.Lock()
	aged := p.entries[1]
	aged.unreusableAt = time.Now().Add(-time.Minute)
	p.mu.Unlock()
	e, _ := p.pickEntry()
	if e == nil || e.id == aged.id {
		t.Fatalf("pick after lifetime expired = entry %v, want a sibling of %d", e, aged.id)
	}
	for _, id := range poolEntryIDs(p) {
		if id == aged.id {
			t.Fatalf("expired entry %d still in pool", aged.id)
		}
	}
}

func TestPoolMarkBrokenEntryIsPerEntry(t *testing.T) {
	p := newTestPool(nil, stubRoundTripper{})
	defer p.Close()
	// One H2 death must retire only that entry: the other two keep
	// serving, so a single death does not burn the whole pool and force
	// three cold handshakes (the old global markBroken() did exactly
	// that).
	p.mu.Lock()
	dead := p.entries[0]
	for _, e := range p.entries {
		e.warm = true
	}
	p.mu.Unlock()
	p.markBrokenEntry(dead)
	seen := map[int]bool{}
	for i := 0; i < 6; i++ {
		e, _ := p.pickEntry()
		if e == nil {
			t.Fatalf("pick %d = nil, want an entry", i)
		}
		if e.id == dead.id {
			t.Fatalf("pick %d returned broken entry %d", i, dead.id)
		}
		seen[e.id] = true
	}
	if len(seen) != 2 {
		t.Fatalf("picks after one death covered %v, want the 2 surviving entries", seen)
	}
}

func TestPoolWarmFailureLeavesEntryColdButUsable(t *testing.T) {
	p := newTestPool(nil, stubRoundTripper{})
	defer p.Close()
	// A failed warm is advisory: the entry stays cold but usable (its
	// first Do pays a cold handshake) and is NOT marked broken — a
	// WiFi storm can fail probes while real requests still succeed.
	p.warm = func(*http.Client) error { return errors.New("probe failed") }
	p.mu.Lock()
	entry := p.entries[0]
	p.mu.Unlock()
	p.warmEntry(entry)
	p.mu.Lock()
	warm, broken := entry.warm, entry.broken
	p.mu.Unlock()
	if warm {
		t.Fatal("failed warm must not mark the entry warm")
	}
	if broken {
		t.Fatal("failed warm must not mark the entry broken")
	}
	e, _ := p.pickEntry()
	if e == nil {
		t.Fatal("pick after failed warm = nil, want the cold entry")
	}
}

func TestPoolWarmSuccessMarksWarm(t *testing.T) {
	p := newTestPool(nil, stubRoundTripper{})
	defer p.Close()
	p.warm = func(*http.Client) error { return nil }
	p.mu.Lock()
	entry := p.entries[0]
	p.mu.Unlock()
	p.warmEntry(entry)
	p.mu.Lock()
	warm := entry.warm
	p.mu.Unlock()
	if !warm {
		t.Fatal("successful warm must mark the entry warm")
	}
}

func TestPoolReprobeFailureRetiresWarmEntry(t *testing.T) {
	p := newTestPool(nil, stubRoundTripper{})
	defer p.Close()
	// A failed re-probe IS evidence of death (the entry was alive):
	// the entry is retired and a top-up is triggered.
	p.warm = func(*http.Client) error { return errors.New("reprobe failed") }
	p.mu.Lock()
	entry := p.entries[0]
	entry.warm = true
	p.mu.Unlock()
	p.reprobeEntry(entry)
	p.mu.Lock()
	broken := entry.broken
	p.mu.Unlock()
	if !broken {
		t.Fatal("failed re-probe must mark the warm entry broken")
	}
}

func TestPoolDoMarksWarmOnSuccess(t *testing.T) {
	p := newTestPool(nil, stubRoundTripper{})
	defer p.Close()
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://example.com/mubox", nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	resp, entry, err := p.Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	resp.Body.Close()
	if entry == nil {
		t.Fatal("Do must return the entry it used")
	}
	p.mu.Lock()
	warm := entry.warm
	p.mu.Unlock()
	if !warm {
		t.Fatal("successful Do must mark the entry warm")
	}
}

func TestPoolDoRetiresEntryOnTransportError(t *testing.T) {
	p := newTestPool(nil, stubRoundTripper{err: errors.New("connection reset")})
	defer p.Close()
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://example.com/mubox", nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	_, entry, err := p.Do(req)
	if err == nil {
		t.Fatal("Do with a failing transport must return an error")
	}
	if entry == nil {
		t.Fatal("Do must return the entry even when it fails")
	}
	p.mu.Lock()
	broken := entry.broken
	p.mu.Unlock()
	if !broken {
		t.Fatal("transport error must retire the entry")
	}
	// The next pick must hand out a sibling, not the dead entry.
	next, _ := p.pickEntry()
	if next == nil || next.id == entry.id {
		t.Fatalf("pick after transport error = entry %v, want a sibling of %d", next, entry.id)
	}
}

func TestPoolDoHeaderTimeoutRetiresEntry(t *testing.T) {
	p := newTestPool(nil, blockingRoundTripper{})
	defer p.Close()
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://example.com/mubox", nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	start := time.Now()
	_, entry, err := p.Do(req)
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("Do on a hung transport must return an error")
	}
	if !strings.Contains(err.Error(), "header timeout") {
		t.Fatalf("Do error = %q, want a header timeout", err)
	}
	// The timeout fires at poolHeaderTimeout (5 s), not at the TCP
	// timeout (~10 s) and not immediately.
	if elapsed < poolHeaderTimeout || elapsed > poolHeaderTimeout+2*time.Second {
		t.Fatalf("Do took %v, want ~%v", elapsed, poolHeaderTimeout)
	}
	if entry == nil {
		t.Fatal("Do must return the entry even on timeout")
	}
	p.mu.Lock()
	broken := entry.broken
	p.mu.Unlock()
	if !broken {
		t.Fatal("header timeout must retire the entry")
	}
}

func TestPoolMaintainTopsUpAfterDeaths(t *testing.T) {
	p := newTestPool(nil, stubRoundTripper{})
	defer p.Close()
	p.warm = func(*http.Client) error { return nil }
	p.startWarming()
	// Kill two entries: the maintainer must top the pool back up to 3.
	p.mu.Lock()
	p.entries[0].broken = true
	p.entries[1].broken = true
	p.mu.Unlock()
	p.maintainOnce()
	// maintainOnce warms the replacement entries in the background;
	// give the goroutines a moment to finish (they are instant with a
	// succeeding warm), then check the count.
	deadline := time.Now().Add(2 * time.Second)
	for {
		if got := len(poolEntryIDs(p)); got == poolMaxEntries {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("pool entries after maintain = %d, want %d", len(poolEntryIDs(p)), poolMaxEntries)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestPoolEntryBudgetsRandomizedInRange(t *testing.T) {
	p := newTestPool(nil, stubRoundTripper{})
	defer p.Close()
	now := time.Now()
	p.mu.Lock()
	entries := append([]*poolEntry(nil), p.entries...)
	p.mu.Unlock()
	for _, e := range entries {
		if e.maxRequests < poolMaxRequestsMin || e.maxRequests > poolMaxRequestsMax {
			t.Fatalf("entry %d maxRequests = %d, want [%d, %d]", e.id, e.maxRequests, poolMaxRequestsMin, poolMaxRequestsMax)
		}
		lifetime := e.unreusableAt.Sub(e.created)
		if lifetime < time.Duration(poolMaxReusableSecsMin)*time.Second || lifetime > time.Duration(poolMaxReusableSecsMax)*time.Second {
			t.Fatalf("entry %d reusable lifetime = %v, want [%ds, %ds]", e.id, lifetime, poolMaxReusableSecsMin, poolMaxReusableSecsMax)
		}
		if e.created.Before(now.Add(-time.Minute)) || e.created.After(now.Add(time.Minute)) {
			t.Fatalf("entry %d created = %v, want ~now", e.id, e.created)
		}
	}
}

// Close is a network-switch reset, not a terminal state, while the
// outbound ctx is alive: sing-box calls transport Close() on every
// switch and keeps dialing on the same Client (a terminal Close once
// caused 185 dial errors with zero recovery on device). So Close must
// stop the maintainer, drop entries with warm cleared, be idempotent,
// and the next pick must revive the pool with fresh entries and a
// fresh maintainer generation.
func TestPoolCloseIdempotentAndRevivesOnPick(t *testing.T) {
	p := newTestPool(func(*http.Client) error { return nil }, stubRoundTripper{})
	p.startWarming()
	p.mu.Lock()
	oldEntries := append([]*poolEntry(nil), p.entries...)
	for _, e := range oldEntries {
		e.warm = true
	}
	doneBefore := p.maintainerDone
	p.mu.Unlock()
	if doneBefore == nil {
		t.Fatal("maintainer must be running when a warm function is set")
	}
	p.Close()
	p.Close() // idempotent: no panic, no double channel close
	select {
	case <-doneBefore:
	case <-time.After(2 * time.Second):
		t.Fatal("maintainer did not exit after Close")
	}
	if got := len(poolEntryIDs(p)); got != 0 {
		t.Fatalf("entries after Close = %d, want 0", got)
	}
	for _, e := range oldEntries {
		p.mu.Lock()
		warm := e.warm
		p.mu.Unlock()
		if warm {
			t.Fatalf("entry %d still warm after Close: warm must not lie about a released connection", e.id)
		}
	}
	// Next pick revives: fresh entries (ids past the old generation),
	// full pool, new maintainer generation.
	e, _ := p.pickEntry()
	if e == nil {
		t.Fatal("pick after Close (ctx alive) = nil, want a revived entry")
	}
	if e.id < poolMaxEntries {
		t.Fatalf("revived entry id = %d, want a fresh entry (>= %d)", e.id, poolMaxEntries)
	}
	if got := len(poolEntryIDs(p)); got != poolMaxEntries {
		t.Fatalf("entries after revive = %d, want %d", got, poolMaxEntries)
	}
	p.mu.Lock()
	doneAfter := p.maintainerDone
	p.mu.Unlock()
	if doneAfter == nil || doneAfter == doneBefore {
		t.Fatal("revive must start a fresh maintainer generation")
	}
	p.Close()
}

// The maintainer is bound to the outbound ctx: cancelling it (core
// shutdown / outbound removed) must stop the maintainer even without
// a Close, and the pool must then refuse picks instead of reviving.
// This is the leak fix: previously the maintainer only listened to
// Close, which Client.Close never called, so every outbound removal
// leaked a goroutine probing every 30 s forever.
func TestPoolMaintainerExitsOnContextCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	p := newTransportPool(ctx, func() http.RoundTripper { return stubRoundTripper{} },
		func(*http.Client) error { return nil })
	p.startWarming()
	p.mu.Lock()
	done := p.maintainerDone
	p.mu.Unlock()
	if done == nil {
		t.Fatal("maintainer must be running when a warm function is set")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("maintainer did not exit after ctx cancellation")
	}
	if got := len(poolEntryIDs(p)); got != 0 {
		t.Fatalf("entries after ctx cancellation = %d, want 0", got)
	}
	if e, _ := p.pickEntry(); e != nil {
		t.Fatalf("pick after ctx cancellation = entry %v, want nil (no revive)", e)
	}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://example.com/mubox", nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	if _, _, err := p.Do(req); err == nil {
		t.Fatal("Do after ctx cancellation must return an error")
	}
	p.Close() // still idempotent after ctx-driven shutdown
}

// CloseIdleConnections keeps the entries but must clear warm: the
// connections are gone, and a lying warm flag makes pick() prefer a
// dead entry after a network switch.
func TestPoolCloseIdleConnectionsClearsWarm(t *testing.T) {
	p := newTestPool(nil, stubRoundTripper{})
	defer p.Close()
	p.mu.Lock()
	for _, e := range p.entries {
		e.warm = true
	}
	p.mu.Unlock()
	p.CloseIdleConnections()
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.entries) != poolMaxEntries {
		t.Fatalf("entries after CloseIdleConnections = %d, want %d (entries are kept)", len(p.entries), poolMaxEntries)
	}
	for _, e := range p.entries {
		if e.warm {
			t.Fatalf("entry %d still warm after CloseIdleConnections", e.id)
		}
	}
}

// stuckRoundTripper ignores request-context cancellation and blocks
// until released, modelling a stuck dialer. It returns a response
// whose body records its own Close, so the test can prove the late
// body is cleaned up after doOn gives up waiting.
type stuckRoundTripper struct {
	release   chan struct{}
	bodyClose chan struct{}
}

func (s *stuckRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	<-s.release
	return &http.Response{
		Status:     "200 OK",
		StatusCode: http.StatusOK,
		Header:     make(http.Header),
		Body:       &closeRecordingBody{closed: s.bodyClose},
		Request:    req,
	}, nil
}

type closeRecordingBody struct {
	closed chan struct{}
}

func (b *closeRecordingBody) Read([]byte) (int, error) { return 0, io.EOF }
func (b *closeRecordingBody) Close() error {
	select {
	case <-b.closed:
	default:
		close(b.closed)
	}
	return nil
}

// After the header timeout cancels the Do, doOn must not wait
// unboundedly for a transport that ignores cancellation: it returns
// the header-timeout error after the grace, retires the entry, and
// the late response body is closed by the cleanup goroutine.
func TestPoolDoOnHeaderTimeoutGraceBoundsStuckTransport(t *testing.T) {
	stuck := &stuckRoundTripper{release: make(chan struct{}), bodyClose: make(chan struct{})}
	p := newTestPool(nil, stuck)
	defer p.Close()
	entry, _ := p.pickEntry()
	if entry == nil {
		t.Fatal("pick = nil, want an entry")
	}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://example.com/mubox", nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	start := time.Now()
	_, err = p.doOnWithTimeout(entry, req, 50*time.Millisecond, 50*time.Millisecond)
	elapsed := time.Since(start)
	if err == nil || !strings.Contains(err.Error(), "header timeout") {
		t.Fatalf("doOn error = %v, want a header timeout", err)
	}
	if elapsed < 90*time.Millisecond || elapsed > 2*time.Second {
		t.Fatalf("doOn took %v, want ~100ms (timeout + grace), bounded", elapsed)
	}
	p.mu.Lock()
	broken := entry.broken
	p.mu.Unlock()
	if !broken {
		t.Fatal("header timeout with stuck transport must retire the entry")
	}
	// Release the stuck transport: its late response body must be
	// closed by the cleanup goroutine, not leaked.
	close(stuck.release)
	select {
	case <-stuck.bodyClose:
	case <-time.After(2 * time.Second):
		t.Fatal("late response body was not closed after grace expiry")
	}
}

// redirectRoundTripper answers every request with a 302 and counts
// calls, so a followed redirect shows up as a second call.
type redirectRoundTripper struct {
	calls int
}

func (r *redirectRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	r.calls++
	header := make(http.Header)
	header.Set("Location", "https://example.com/elsewhere")
	return &http.Response{
		Status:     "302 Found",
		StatusCode: http.StatusFound,
		Header:     header,
		Body:       io.NopCloser(strings.NewReader("")),
		Request:    req,
	}, nil
}

// Pool clients must not follow redirects: a 3xx from an XHTTP
// endpoint is returned as-is (ErrUseLastResponse) instead of
// re-issuing the request against the Location.
func TestPoolDoDoesNotFollowRedirects(t *testing.T) {
	rt := &redirectRoundTripper{}
	p := newTestPool(nil, rt)
	defer p.Close()
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://example.com/mubox", nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	resp, _, err := p.Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("status = %d, want 302 returned as-is", resp.StatusCode)
	}
	if rt.calls != 1 {
		t.Fatalf("transport calls = %d, want 1 (redirect must not be followed)", rt.calls)
	}
}

// The download pool must be created with the same 3-entry Xmux as the
// main pool when DownloadSettings is present (v1.2.4 created it with a
// nil warm and no standby at all). With a nil dialer the warm is nil
// by design (a probe would panic dialing through it); production
// passes a real dialer and attaches warmDownloadStandby.
func TestDownloadPoolCreatedWithThreeEntries(t *testing.T) {
	addr := M.ParseSocksaddr("example.com:443")
	ctx := context.Background()
	c, err := NewClient(ctx, nil, addr, option.V2RayXHTTPOptions{
		Mode:             "packet-up",
		DownloadSettings: &option.V2RayXHTTPDownloadSettings{},
	}, nil)
	if err != nil {
		t.Fatalf("NewClient with DownloadSettings: %v", err)
	}
	client := c.(*Client)
	if client.downloadPool == nil {
		t.Fatal("downloadPool must be created when DownloadSettings is present")
	}
	if got := len(poolEntryIDs(client.downloadPool)); got != poolMaxEntries {
		t.Fatalf("download pool entries = %d, want %d", got, poolMaxEntries)
	}
	if client.downloadPool.warm != nil {
		t.Fatal("download pool warm must be nil with a nil dialer (by design)")
	}
	if got := len(poolEntryIDs(client.httpClient)); got != poolMaxEntries {
		t.Fatalf("main pool entries = %d, want %d", got, poolMaxEntries)
	}
}

// warmDownloadStandby must probe the DOWNLOAD leg (its own URL, headers
// and host), not the main leg, so a separate download server gets a
// genuinely warm connection.
func TestWarmDownloadStandbyProbesDownloadURL(t *testing.T) {
	u, err := url.Parse("https://example.com/mubox")
	if err != nil {
		t.Fatalf("parse url: %v", err)
	}
	dlURL, err := url.Parse("https://dl.example.com/dl")
	if err != nil {
		t.Fatalf("parse download url: %v", err)
	}
	c := &Client{
		ctx:             context.Background(),
		requestURL:      *u,
		downloadURL:     *dlURL,
		host:            "example.com",
		downloadHost:    "dl.example.com",
		headers:         http.Header{"X-Main": []string{"1"}},
		downloadHeaders: http.Header{"X-Download": []string{"1"}},
		downloadPath:    "/dl",
	}
	var gotReq *http.Request
	raw := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		gotReq = req
		return &http.Response{
			Status:     "200 OK",
			StatusCode: http.StatusOK,
			Header:     make(http.Header),
			Body:       io.NopCloser(strings.NewReader("")),
			Request:    req,
		}, nil
	})}
	if err := c.warmDownloadStandby(raw); err != nil {
		t.Fatalf("warmDownloadStandby: %v", err)
	}
	if gotReq == nil {
		t.Fatal("warm probe never issued a request")
	}
	if gotReq.URL.Host != "dl.example.com" {
		t.Fatalf("warm probe host = %q, want dl.example.com", gotReq.URL.Host)
	}
	if got := gotReq.Header.Get("X-Download"); got != "1" {
		t.Fatalf("warm probe X-Download = %q, want 1", got)
	}
	if got := gotReq.Header.Get("X-Main"); got != "" {
		t.Fatalf("warm probe must not carry the main leg's headers, got X-Main = %q", got)
	}
}

// roundTripFunc adapts a function to http.RoundTripper for tests.
type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

// chromeMajorVersionAt is the deterministic core of the dynamic Chrome
// version formula (browser.go): the version for a given calendar day and
// random lag. These tests pin the anchor, the 14-day cadence, the floor
// and the cap. Chrome moved to a two-week major release cycle in
// September 2026 (159 shipped to Stable 2026-12-08, 160 due 2027-01-05);
// the old 23-day formula still computed 158 on 2026-12-10, already one
// version behind reality.

func TestChromeMajorVersionAtAnchor(t *testing.T) {
	anchor := time.Date(2026, time.December, 8, 0, 0, 0, 0, time.UTC)
	// On the anchor day the version is 159 with no lag...
	if got := chromeMajorVersionAt(anchor, 0); got != 159 {
		t.Fatalf("anchor day, lag 0 = %d, want 159", got)
	}
	// ...and still 159 with the maximum lag: the lag would dip one
	// version below the anchor (diff -14 / 14 = -1), but the floor
	// clamps it back to 159.
	if got := chromeMajorVersionAt(anchor, 14); got != 159 {
		t.Fatalf("anchor day, lag 14 = %d, want 159", got)
	}
}

func TestChromeMajorVersionFourteenDaysLater(t *testing.T) {
	day := time.Date(2026, time.December, 22, 0, 0, 0, 0, time.UTC)
	// 14 days after the anchor is exactly one version: 160 with no lag.
	if got := chromeMajorVersionAt(day, 0); got != 160 {
		t.Fatalf("2026-12-22, lag 0 = %d, want 160", got)
	}
	// With the maximum lag the day behaves like the anchor day: 159.
	if got := chromeMajorVersionAt(day, 14); got != 159 {
		t.Fatalf("2026-12-22, lag 14 = %d, want 159", got)
	}
	// One day short of a full version step: still 159 even with no lag.
	dayBefore := time.Date(2026, time.December, 21, 0, 0, 0, 0, time.UTC)
	if got := chromeMajorVersionAt(dayBefore, 0); got != 159 {
		t.Fatalf("2026-12-21, lag 0 = %d, want 159", got)
	}
}

func TestChromeMajorVersionTwentyEightDaysLater(t *testing.T) {
	day := time.Date(2027, time.January, 5, 0, 0, 0, 0, time.UTC)
	// 28 days after the anchor is two versions: 161 with no lag, which
	// is also the due date of Chrome 160's successor in the two-week
	// cycle (160 itself shipped 2026-12-08 + 28 days).
	if got := chromeMajorVersionAt(day, 0); got != 161 {
		t.Fatalf("2027-01-05, lag 0 = %d, want 161", got)
	}
	// With the maximum lag only one version step is visible: 160.
	if got := chromeMajorVersionAt(day, 14); got != 160 {
		t.Fatalf("2027-01-05, lag 14 = %d, want 160", got)
	}
}

func TestChromeMajorVersionNeverBelowAnchor(t *testing.T) {
	// Any date before the anchor must still report 159, never less:
	// the formula is a forward-looking calendar, not a history.
	for _, day := range []time.Time{
		time.Date(2026, time.November, 1, 0, 0, 0, 0, time.UTC),
		time.Date(2026, time.December, 7, 0, 0, 0, 0, time.UTC),
		time.Date(2020, time.January, 1, 0, 0, 0, 0, time.UTC),
	} {
		for _, lag := range []int{0, 7, 14} {
			if got := chromeMajorVersionAt(day, lag); got != 159 {
				t.Fatalf("before anchor %v, lag %d = %d, want 159", day.Format("2006-01-02"), lag, got)
			}
		}
	}
}

func TestChromeMajorVersionCap(t *testing.T) {
	// Far in the future the raw computation passes 300 and must be
	// clamped: 2040-01-01 is ~4772 days past the anchor, ~340 versions.
	future := time.Date(2040, time.January, 1, 0, 0, 0, 0, time.UTC)
	if got := chromeMajorVersionAt(future, 0); got != 300 {
		t.Fatalf("2040-01-01, lag 0 = %d, want 300 (cap)", got)
	}
	if got := chromeMajorVersionAt(future, 14); got != 300 {
		t.Fatalf("2040-01-01, lag 14 = %d, want 300 (cap)", got)
	}
}

func TestChromeMajorVersionRangeAndMonotonic(t *testing.T) {
	// Sweep monthly from the anchor to 2030 with three lags: the
	// version must stay inside [159, 300] and never decrease as the
	// date advances for a fixed lag.
	lags := []int{0, 7, 14}
	prev := map[int]int{}
	for y := 2026; y <= 2030; y++ {
		for m := time.January; m <= time.December; m++ {
			if y == 2026 && m < time.December {
				continue
			}
			day := time.Date(y, m, 8, 0, 0, 0, 0, time.UTC)
			for _, lag := range lags {
				got := chromeMajorVersionAt(day, lag)
				if got < 159 || got > 300 {
					t.Fatalf("%v, lag %d = %d, want in [159, 300]", day.Format("2006-01-02"), lag, got)
				}
				if p, ok := prev[lag]; ok && got < p {
					t.Fatalf("%v, lag %d = %d, decreased from %d", day.Format("2006-01-02"), lag, got, p)
				}
				prev[lag] = got
			}
		}
	}
}

func TestChromeMajorVersionLiveRange(t *testing.T) {
	// chromeMajorVersion() itself is non-deterministic (time.Now() plus
	// a crypto/rand lag), so only its range is pinned here: it must
	// never report below the 159 anchor or above the 300 cap. The exact
	// values are covered by the chromeMajorVersionAt tests above.
	got := chromeMajorVersion()
	if got < 159 || got > 300 {
		t.Fatalf("chromeMajorVersion() = %d, want in [159, 300]", got)
	}
}

// Audit 30: one maintainer pass re-probes at most one warm entry (the
// idlest), and the budget is one dispatch per maintain interval across
// passes — a network blip can no longer retire the whole warm pool in
// a single round, and the top-up pass triggered by a retirement cannot
// chain into probing the next sibling immediately. Probe traffic also
// charges the entry's request budget.
func TestPoolMaintainReprobesOnlyOneWarmEntryPerInterval(t *testing.T) {
	p := newTestPool(nil, stubRoundTripper{})
	defer p.Close()
	now := time.Now()
	p.mu.Lock()
	originals := append([]*poolEntry(nil), p.entries...)
	byClient := map[*http.Client]int{}
	for i, e := range originals {
		e.warm = true
		// Entry 2 is the idlest, then 1, then 0. All idle past one
		// maintain interval, all inside poolMaxIdle.
		e.lastUsed = now.Add(-time.Duration(2+i) * time.Minute)
		byClient[e.client] = e.id
	}
	p.mu.Unlock()

	var mu sync.Mutex
	var probed []int
	p.warm = func(raw *http.Client) error {
		mu.Lock()
		if id, ok := byClient[raw]; ok {
			probed = append(probed, id)
		}
		mu.Unlock()
		return errors.New("blip")
	}
	probedSnapshot := func() []int {
		mu.Lock()
		defer mu.Unlock()
		return append([]int(nil), probed...)
	}
	p.startWarming()
	waitProbed := func(want int) []int {
		t.Helper()
		deadline := time.Now().Add(2 * time.Second)
		for {
			got := probedSnapshot()
			if len(got) >= want {
				return got
			}
			if time.Now().After(deadline) {
				t.Fatalf("probed = %v, want at least %d probes", got, want)
			}
			time.Sleep(5 * time.Millisecond)
		}
	}

	// First pass: only the idlest entry (2) is probed, and only it
	// retires; the siblings stay warm and unbroken.
	p.maintainOnce()
	if got := waitProbed(1); len(got) != 1 || got[0] != 2 {
		t.Fatalf("first pass probed %v, want only entry 2 (idlest)", got)
	}
	// Give the retirement's top-up pass time to run: it must not
	// probe another sibling inside the same interval.
	time.Sleep(150 * time.Millisecond)
	if got := probedSnapshot(); len(got) != 1 {
		t.Fatalf("probed after top-up = %v, want still only entry 2", got)
	}
	p.mu.Lock()
	if !originals[2].broken {
		t.Fatal("entry 2 must be retired after its failed re-probe")
	}
	for _, i := range []int{0, 1} {
		if originals[i].broken || !originals[i].warm {
			t.Fatalf("sibling entry %d broken=%v warm=%v, want warm and unbroken", i, originals[i].broken, originals[i].warm)
		}
	}
	if originals[2].requests != 1 {
		t.Fatalf("entry 2 requests = %d, want 1 (probe charged to budget)", originals[2].requests)
	}
	// A second pass inside the interval still probes nobody.
	p.lastReprobeAt = time.Now()
	p.mu.Unlock()
	p.maintainOnce()
	time.Sleep(100 * time.Millisecond)
	if got := probedSnapshot(); len(got) != 1 {
		t.Fatalf("second pass inside interval probed %v, want no new probe", got)
	}
	// Once the interval has elapsed, the next idlest sibling (1) is
	// probed — one at a time, round-robin by idleness.
	p.mu.Lock()
	p.lastReprobeAt = time.Now().Add(-xmuxMaintainInterval - time.Second)
	p.mu.Unlock()
	p.maintainOnce()
	if got := waitProbed(2); len(got) != 2 || got[1] != 1 {
		t.Fatalf("probed after interval = %v, want [2 1]", got)
	}
}

// countingDialer records every dial attempt and fails it immediately.
// It stands in for the detour chain: any count > 0 during NewClient
// means construction dialed through a detour that may not be Started
// yet (the startup crash: upstream urltest group Touch on nil).
type countingDialer struct {
	mu    sync.Mutex
	calls int
}

func (d *countingDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	d.mu.Lock()
	d.calls++
	d.mu.Unlock()
	return nil, errors.New("countingDialer: dial refused")
}

func (d *countingDialer) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	return nil, errors.New("countingDialer: listen refused")
}

func (d *countingDialer) count() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.calls
}

// Construction must not dial: NewClient builds the pools while
// sing-box is still creating outbounds, before a multi-select
// detour-auto urltest group is Started. Warming then panicked
// upstream and killed the process. The first DialContext starts
// warming + the maintainer (sync.Once), so pre-warming still takes
// effect for every later dial, with or without a detour.
func TestNewClientDoesNotDialUntilFirstDialContext(t *testing.T) {
	dialer := &countingDialer{}
	transport, err := NewClient(context.Background(), dialer,
		M.ParseSocksaddr("example.com:443"),
		option.V2RayXHTTPOptions{Mode: "packet-up"}, nil)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	client := transport.(*Client)
	defer client.Close()
	// Give any (buggy) construction-time warm goroutines time to dial.
	time.Sleep(150 * time.Millisecond)
	if got := dialer.count(); got != 0 {
		t.Fatalf("dials during NewClient = %d, want 0 (construction must not dial)", got)
	}
	client.httpClient.mu.Lock()
	started := client.httpClient.started
	maintainer := client.httpClient.maintainerDone
	client.httpClient.mu.Unlock()
	if started || maintainer != nil {
		t.Fatalf("pool started=%v maintainer=%v before first dial, want lazy start", started, maintainer != nil)
	}

	// First dial: warming starts (probes dial through the fake and
	// fail advisorially) and the dial itself fails against the fake.
	if _, err := client.DialContext(context.Background()); err == nil {
		t.Fatal("DialContext against refusing dialer must fail")
	}
	deadline := time.Now().Add(2 * time.Second)
	for dialer.count() < poolMaxEntries {
		if time.Now().After(deadline) {
			t.Fatalf("dials after first DialContext = %d, want at least %d warm probes", dialer.count(), poolMaxEntries)
		}
		time.Sleep(5 * time.Millisecond)
	}
	client.httpClient.mu.Lock()
	started = client.httpClient.started
	maintainer = client.httpClient.maintainerDone
	client.httpClient.mu.Unlock()
	if !started || maintainer == nil {
		t.Fatalf("pool started=%v maintainer=%v after first dial, want warming+maintainer running", started, maintainer != nil)
	}
}

// Pool-level lazy gate: before startWarming, no automatic path may
// probe — not CloseIdleConnections' top-up, not a maintainer pass,
// not a pick. After startWarming every entry is warmed exactly once
// and a second startWarming is a no-op.
func TestPoolWarmingStartsLazilyOnce(t *testing.T) {
	var mu sync.Mutex
	probes := 0
	p := newTestPool(func(*http.Client) error {
		mu.Lock()
		probes++
		mu.Unlock()
		return nil
	}, stubRoundTripper{})
	defer p.Close()
	probeCount := func() int {
		mu.Lock()
		defer mu.Unlock()
		return probes
	}
	p.CloseIdleConnections()
	p.maintainOnce()
	p.topUpAsync()
	if e, _ := p.pickEntry(); e == nil {
		t.Fatal("pick before start = nil, want a cold entry")
	}
	time.Sleep(100 * time.Millisecond)
	if got := probeCount(); got != 0 {
		t.Fatalf("probes before startWarming = %d, want 0", got)
	}
	p.startWarming()
	p.startWarming()
	deadline := time.Now().Add(2 * time.Second)
	for probeCount() < poolMaxEntries {
		if time.Now().After(deadline) {
			t.Fatalf("probes after startWarming = %d, want %d", probeCount(), poolMaxEntries)
		}
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(100 * time.Millisecond)
	if got := probeCount(); got != poolMaxEntries {
		t.Fatalf("probes after double startWarming = %d, want exactly %d", got, poolMaxEntries)
	}
	p.mu.Lock()
	maintainer := p.maintainerDone
	p.mu.Unlock()
	if maintainer == nil {
		t.Fatal("maintainer must be running after startWarming")
	}
}

// A warm probe that panics (e.g. dialing through an unstarted
// upstream group) must degrade to an advisory failure: warmEntry
// leaves the entry cold and usable, reprobeEntry retires its entry,
// and neither crashes the process nor leaves the warming flag stuck.
func TestPoolWarmPanicIsRecovered(t *testing.T) {
	p := newTestPool(nil, stubRoundTripper{})
	defer p.Close()
	p.warm = func(*http.Client) error { panic("nil group Touch") }
	p.mu.Lock()
	entry := p.entries[0]
	p.mu.Unlock()
	p.warmEntry(entry)
	p.mu.Lock()
	warm, broken, warming := entry.warm, entry.broken, entry.warming
	p.mu.Unlock()
	if warm || broken || warming {
		t.Fatalf("after panicking warm: warm=%v broken=%v warming=%v, want all false", warm, broken, warming)
	}
	// Re-probe panic counts as a failed re-probe: entry retires.
	p.mu.Lock()
	entry.warm = true
	p.mu.Unlock()
	p.reprobeEntry(entry)
	p.mu.Lock()
	broken, warming = entry.broken, entry.warming
	p.mu.Unlock()
	if !broken || warming {
		t.Fatalf("after panicking reprobe: broken=%v warming=%v, want broken=true warming=false", broken, warming)
	}
}

// A pool Closed before the first dial (network switch during startup)
// revives on startWarming with fresh entries and warming; a pool
// whose ctx is already done never dials.
func TestPoolStartWarmingAfterCloseAndContextDone(t *testing.T) {
	var mu sync.Mutex
	probes := 0
	warm := func(*http.Client) error {
		mu.Lock()
		probes++
		mu.Unlock()
		return nil
	}
	probeCount := func() int {
		mu.Lock()
		defer mu.Unlock()
		return probes
	}
	p := newTestPool(warm, stubRoundTripper{})
	p.Close()
	if got := len(poolEntryIDs(p)); got != 0 {
		t.Fatalf("entries after Close = %d, want 0", got)
	}
	p.startWarming()
	defer p.Close()
	if got := len(poolEntryIDs(p)); got != poolMaxEntries {
		t.Fatalf("entries after startWarming revive = %d, want %d", got, poolMaxEntries)
	}
	deadline := time.Now().Add(2 * time.Second)
	for probeCount() < poolMaxEntries {
		if time.Now().After(deadline) {
			t.Fatalf("probes after revive = %d, want %d", probeCount(), poolMaxEntries)
		}
		time.Sleep(5 * time.Millisecond)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	dead := newTransportPool(ctx, func() http.RoundTripper { return stubRoundTripper{} }, warm)
	before := probeCount()
	dead.startWarming()
	time.Sleep(50 * time.Millisecond)
	if got := probeCount(); got != before {
		t.Fatalf("probes with done ctx = %d, want %d (never dial)", got, before)
	}
	if e, _ := dead.pickEntry(); e != nil {
		t.Fatalf("pick with done ctx = entry %v, want nil", e)
	}
}

type slowRoundTripper struct{ delay time.Duration }

func (s slowRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	select {
	case <-time.After(s.delay):
	case <-req.Context().Done():
		return nil, req.Context().Err()
	}
	return &http.Response{
		Status:     http.StatusText(http.StatusOK),
		StatusCode: http.StatusOK,
		Header:     make(http.Header),
		Body:       io.NopCloser(strings.NewReader("")),
		Request:    req,
	}, nil
}

// A packet-up POST whose headers arrive after the dial header timeout
// (slow upload, server answers after consuming the packet) must not be
// killed or retire the entry when given the packet timeout.
func TestPoolDoWithHeaderTimeoutAllowsSlowPacketPost(t *testing.T) {
	p := newTestPool(nil, slowRoundTripper{delay: 150 * time.Millisecond})
	defer p.Close()
	req, err := http.NewRequest(http.MethodPost, "https://example.com/upload", strings.NewReader("x"))
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	resp, entry, err := p.DoWithHeaderTimeout(req, time.Second)
	if err != nil {
		t.Fatalf("DoWithHeaderTimeout error = %v, want success", err)
	}
	resp.Body.Close()
	p.mu.Lock()
	broken := entry.broken
	p.mu.Unlock()
	if broken {
		t.Fatal("slow packet post retired the pool entry")
	}
	if packetPostHeaderTimeout <= poolHeaderTimeout {
		t.Fatal("packet post timeout must exceed dial header timeout")
	}
}


// pick() must avoid a warm entry already carrying many in-flight
// requests (a slow entry accumulating stuck packet POSTs) instead of
// feeding it a blind round-robin share.
func TestPoolPickLeastInflight(t *testing.T) {
	p := newTestPool(nil, stubRoundTripper{})
	defer p.Close()
	p.mu.Lock()
	for _, e := range p.entries {
		e.warm = true
	}
	p.entries[0].inflight = 9
	p.entries[1].inflight = 0
	p.entries[2].inflight = 3
	p.next = 0
	p.mu.Unlock()
	e, _ := p.pickEntry()
	if e == nil || e.id != 1 {
		t.Fatalf("pick = entry %v, want least-loaded entry 1", e)
	}
}

// REFUSED_STREAM declines one stream, not the connection: the entry
// must stay usable. Other transport errors still retire it.
func TestPoolRefusedStreamDoesNotRetireEntry(t *testing.T) {
	p := newTestPool(nil, stubRoundTripper{err: errors.New("stream error: stream ID 7; REFUSED_STREAM; received from peer")})
	defer p.Close()
	req, err := http.NewRequest(http.MethodPost, "https://example.com/upload", strings.NewReader("x"))
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	_, entry, err := p.Do(req)
	if err == nil {
		t.Fatal("Do must surface the REFUSED_STREAM error")
	}
	p.mu.Lock()
	broken := entry.broken
	inflight := entry.inflight
	p.mu.Unlock()
	if broken {
		t.Fatal("REFUSED_STREAM retired the pool entry")
	}
	if inflight != 0 {
		t.Fatalf("inflight = %d after failed Do, want 0", inflight)
	}
}

// Long-lived streams get a header bound far above the 5 s dial bound,
// so an established stream is not killed seconds after GotConn.
func TestStreamHeaderTimeoutExceedsDialTimeout(t *testing.T) {
	if streamHeaderTimeout <= poolHeaderTimeout {
		t.Fatal("stream header timeout must exceed dial header timeout")
	}
}
