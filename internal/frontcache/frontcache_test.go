package frontcache

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestTTLCacheAndExpiredFallback(t *testing.T) {
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.Local)
	calls := 0
	lookup := func(ctx context.Context, host string) ([]net.IP, time.Duration, error) {
		calls++
		if calls > 1 {
			return nil, 0, errors.New("dns timeout")
		}
		return []net.IP{net.ParseIP("203.0.113.9")}, 0, nil
	}
	c := NewWithLookups(func() time.Time { return now }, lookup)
	ip, stale, err := c.Resolve("front.example.com")
	if err != nil || stale || ip != "203.0.113.9" {
		t.Fatalf("first resolve: %s %v %v", ip, stale, err)
	}
	now = now.Add(time.Minute) // inside DefaultTTL: no new lookup
	if _, _, err := c.Resolve("front.example.com"); err != nil || calls != 1 {
		t.Fatalf("TTL cache must hit: calls=%d err=%v", calls, err)
	}
	now = now.Add(2 * time.Hour) // expired, DNS down -> stale fallback
	ip, stale, err = c.Resolve("front.example.com")
	if err != nil || !stale || ip != "203.0.113.9" {
		t.Fatalf("expired fallback: %s %v %v", ip, stale, err)
	}
	now = now.Add(25 * time.Hour) // beyond fallback window -> error
	if _, _, err := c.Resolve("front.example.com"); err == nil {
		t.Fatal("beyond 24h fallback must error explicitly")
	}
}

func TestWarmupDebounceAndCap(t *testing.T) {
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.Local)
	lookup := func(ctx context.Context, host string) ([]net.IP, time.Duration, error) {
		return []net.IP{net.ParseIP("203.0.113.1")}, 0, nil
	}
	c := NewWithLookups(func() time.Time { return now }, lookup)
	hosts := []string{"a.example.com", "b.example.com"}
	if n := c.Warmup(hosts); n != 2 {
		t.Fatalf("warmup done=%d", n)
	}
	if n := c.Warmup(hosts); n != 0 {
		t.Fatalf("warmup must debounce, done=%d", n)
	}
}

func TestDNSQueryRoundTripParse(t *testing.T) {
	q, err := buildDNSQuery("front.example.com")
	if err != nil {
		t.Fatal(err)
	}
	// Build a minimal response: echo question, one A answer via pointer.
	resp := append([]byte{}, q...)
	resp[2], resp[3] = 0x81, 0x80
	resp[6], resp[7] = 0x00, 0x01
	resp = append(resp, 0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x04, 203, 0, 113, 7)
	ips, ttl, err := parseDNSAnswers(resp)
	if err != nil || len(ips) != 1 || ips[0].String() != "203.0.113.7" {
		t.Fatalf("parse: %v %v", ips, err)
	}
	if ttl != 300*time.Second { // 0x012c in the fixture answer
		t.Fatalf("parse TTL: %v want 300s", ttl)
	}
}

func TestPreResolveAndCached(t *testing.T) {
	// PreResolve resolves concurrently: the counter must be atomic,
	// a plain calls++ races (and the map below fatals with
	// "concurrent map writes" — CI #56).
	var calls atomic.Int32
	c := NewWithLookups(time.Now, func(ctx context.Context, host string) ([]net.IP, time.Duration, error) {
		calls.Add(1)
		return []net.IP{net.ParseIP("203.0.113.9")}, 0, nil
	})
	ok, total := c.PreResolve([]string{"a.example.com", "b.example.com", "a.example.com", "198.51.100.1", ""})
	if ok != 2 || total != 2 {
		t.Fatalf("ok=%d total=%d", ok, total)
	}
	if !c.Cached("a.example.com") || c.Cached("nope.example.com") {
		t.Fatal("Cached must hit pre-resolved and miss unknown")
	}
}

// Choosing 阿里 DNS must query only 223.5.5.5's lookup, never the
// Cloudflare one — the discriminating proof for the radio choice.
func TestPreResolveViaUsesChosenServerOnly(t *testing.T) {
	// PreResolveVia runs lookups concurrently (sem 8): guard the
	// counter map or it fatals with "concurrent map writes".
	var mu sync.Mutex
	called := map[string]int{}
	mk := func(server, ip string) LookupFunc {
		return func(ctx context.Context, host string) ([]net.IP, time.Duration, error) {
			mu.Lock()
			called[server]++
			mu.Unlock()
			return []net.IP{net.ParseIP(ip)}, 0, nil
		}
	}
	c := NewWithServerLookups(time.Now, map[string]LookupFunc{
		"1.1.1.1":   mk("1.1.1.1", "203.0.113.1"),
		"223.5.5.5": mk("223.5.5.5", "203.0.113.5"),
	})
	ok, total := c.PreResolveVia("223.5.5.5", []string{"a.example.com", "b.example.com"})
	if ok != 2 || total != 2 {
		t.Fatalf("ok=%d total=%d", ok, total)
	}
	if called["223.5.5.5"] != 2 || called["1.1.1.1"] != 0 {
		t.Fatalf("chosen server not honoured: %v", called)
	}
	ip, _, err := c.ResolveVia("223.5.5.5", "a.example.com")
	if err != nil || ip != "203.0.113.5" || !c.Cached("a.example.com") {
		t.Fatalf("cached via result wrong: %s %v", ip, err)
	}
}

// Concurrent Resolve/ResolveVia/Cached/PreResolve over many hosts
// must never race or fatal on the entries map (CI #56 regression).
func TestConcurrentCacheAccess(t *testing.T) {
	lookup := func(ctx context.Context, host string) ([]net.IP, time.Duration, error) {
		return []net.IP{net.ParseIP("203.0.113.9")}, 0, nil
	}
	c := NewWithServerLookups(time.Now, map[string]LookupFunc{"223.5.5.5": lookup})
	c.lookups = []namedLookup{{"", lookup}}
	var hosts []string
	for i := 0; i < 32; i++ {
		hosts = append(hosts, fmt.Sprintf("h%d.example.com", i))
	}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for _, h := range hosts {
				_, _, _ = c.Resolve(h)
				_, _, _ = c.ResolveVia("223.5.5.5", h)
				_ = c.Cached(h)
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		c.PreResolve(hosts)
		c.PreResolveVia("223.5.5.5", hosts)
	}()
	wg.Wait()
	for _, h := range hosts {
		if !c.Cached(h) {
			t.Fatalf("host %s must be cached after concurrent resolves", h)
		}
	}
}

// Direct DoH unreachable must not tax every reconnect with the
// full race timeout: a failed ResolveVia is negative-cached for
// NegativeTTL, then retried (Liu log 2026-12-23: config_ms=3702
// on every connect, pinned_server_ip=0/1).
func TestResolveViaNegativeCache(t *testing.T) {
	now := time.Date(2026, 12, 23, 12, 42, 0, 0, time.Local)
	var calls atomic.Int32
	c := NewWithServerLookups(func() time.Time { return now }, map[string]LookupFunc{
		"1.1.1.1": func(ctx context.Context, host string) ([]net.IP, time.Duration, error) {
			calls.Add(1)
			return nil, 0, errors.New("context deadline exceeded")
		},
	})
	if _, _, err := c.ResolveVia("1.1.1.1", "jp.example.com"); err == nil {
		t.Fatal("first resolve must fail")
	}
	if _, _, err := c.ResolveVia("1.1.1.1", "jp.example.com"); err == nil {
		t.Fatal("negative-cached resolve must still fail explicitly")
	}
	if calls.Load() != 1 {
		t.Fatalf("negative cache must suppress retry, calls=%d", calls.Load())
	}
	now = now.Add(NegativeTTL + time.Second)
	if _, _, err := c.ResolveVia("1.1.1.1", "jp.example.com"); err == nil {
		t.Fatal("resolve after negative TTL must retry and fail")
	}
	if calls.Load() != 2 {
		t.Fatalf("retry after negative TTL expected, calls=%d", calls.Load())
	}
	if c.Cached("jp.example.com") {
		t.Fatal("negative entry must not count as cached IP")
	}
}

// Warmup seeds the plain-host entry; ResolveVia must honour it or
// every node switch pays the full DoH race again (Liu: 切换卡顿).
func TestResolveViaUsesWarmupSeed(t *testing.T) {
	now := time.Date(2026, 12, 23, 21, 27, 0, 0, time.Local)
	var calls atomic.Int32
	c := NewWithServerLookups(func() time.Time { return now }, map[string]LookupFunc{
		"1.1.1.1": func(ctx context.Context, host string) ([]net.IP, time.Duration, error) {
			calls.Add(1)
			return nil, 0, errors.New("context deadline exceeded")
		},
	})
	c.entries["jp.example.com"] = entry{ips: []net.IP{net.ParseIP("203.0.113.7")}, at: now}
	ip, _, err := c.ResolveVia("1.1.1.1", "jp.example.com")
	if err != nil || ip != "203.0.113.7" {
		t.Fatalf("warmup seed must be used, ip=%q err=%v", ip, err)
	}
	if calls.Load() != 0 {
		t.Fatalf("seeded resolve must not race DoH, calls=%d", calls.Load())
	}
}

// A short DNS TTL must expire the cache entry at that TTL, not at
// the old fixed 1800s: airport IPs rotate on short TTLs and a
// pinned expired IP killed 良心云 nodes (Liu log 2026-12-23 #112).
func TestShortDNSTTLExpiresEntry(t *testing.T) {
	now := time.Date(2026, 12, 23, 15, 38, 0, 0, time.Local)
	var calls atomic.Int32
	c := NewWithServerLookups(func() time.Time { return now }, map[string]LookupFunc{
		"1.1.1.1": func(ctx context.Context, host string) ([]net.IP, time.Duration, error) {
			calls.Add(1)
			return []net.IP{net.ParseIP("203.0.113.9")}, 60 * time.Second, nil
		},
	})
	if _, stale, err := c.ResolveVia("1.1.1.1", "jp.example.com"); err != nil || stale {
		t.Fatalf("first resolve: stale=%v err=%v", stale, err)
	}
	now = now.Add(59 * time.Second)
	if !c.Cached("jp.example.com") {
		t.Fatal("inside 60s DNS TTL must still be cached")
	}
	now = now.Add(2 * time.Second) // 61s: past the DNS TTL
	if c.Cached("jp.example.com") {
		t.Fatal("past DNS TTL must not count as fresh (stale-IP pin regression)")
	}
	if _, _, err := c.ResolveVia("1.1.1.1", "jp.example.com"); err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 2 {
		t.Fatalf("expired entry must re-resolve, calls=%d", calls.Load())
	}
}

// A DoH server that keeps timing out (Cloudflare direct on Liu's
// network, 81 ERRORs in one bulk pre-resolve 2026-12-24) must be
// circuit-broken: after BreakerThreshold consecutive failures
// ResolveVia skips it without calling the lookup, until
// BreakerOpen passes; a success resets the count.
func TestResolveViaCircuitBreaker(t *testing.T) {
	now := time.Date(2026, 12, 24, 11, 22, 0, 0, time.Local)
	var calls atomic.Int32
	fail := true
	c := NewWithServerLookups(func() time.Time { return now }, map[string]LookupFunc{
		"1.1.1.1": func(ctx context.Context, host string) ([]net.IP, time.Duration, error) {
			calls.Add(1)
			if fail {
				return nil, 0, errors.New("i/o timeout")
			}
			return []net.IP{net.ParseIP("203.0.113.9")}, 0, nil
		},
	})
	// Distinct hosts: per-host negative cache must not be what
	// stops the calls — the server breaker is.
	for i := 0; i < BreakerThreshold; i++ {
		host := fmt.Sprintf("h%d.example.com", i)
		if _, _, err := c.ResolveVia("1.1.1.1", host); err == nil {
			t.Fatalf("failure %d must error", i)
		}
	}
	if calls.Load() != BreakerThreshold {
		t.Fatalf("calls=%d want %d", calls.Load(), BreakerThreshold)
	}
	// Breaker open: bulk pre-resolve skips instantly, no lookup.
	for i := 0; i < 20; i++ {
		host := fmt.Sprintf("bulk%d.example.com", i)
		if _, _, err := c.ResolveVia("1.1.1.1", host); err == nil {
			t.Fatal("breaker-open resolve must error explicitly, not fake-succeed")
		}
	}
	if calls.Load() != BreakerThreshold {
		t.Fatalf("breaker must suppress lookups, calls=%d", calls.Load())
	}
	// Still open just before the window ends; retries after it.
	now = now.Add(BreakerOpen - time.Minute)
	if _, _, err := c.ResolveVia("1.1.1.1", "late.example.com"); err == nil || calls.Load() != BreakerThreshold {
		t.Fatalf("breaker must stay open inside window, calls=%d", calls.Load())
	}
	now = now.Add(2 * time.Minute)
	fail = false
	ip, _, err := c.ResolveVia("1.1.1.1", "back.example.com")
	if err != nil || ip != "203.0.113.9" {
		t.Fatalf("after breaker window must retry and succeed: %s %v", ip, err)
	}
	// Success reset the count: one new failure must not reopen.
	fail = true
	if _, _, err := c.ResolveVia("1.1.1.1", "again.example.com"); err == nil {
		t.Fatal("expected failure")
	}
	before := calls.Load()
	if _, _, err := c.ResolveVia("1.1.1.1", "again2.example.com"); err == nil {
		t.Fatal("expected failure")
	}
	if calls.Load() != before+1 {
		t.Fatal("single failure after success must not reopen breaker")
	}
}

// Default race keeps system + Ali + Cloudflare legs (Liu
// 2026-12-24: CF default/leg stays); the breaker, not leg
// removal, stops the timeout flood.
func TestDefaultRaceKeepsCloudflareLeg(t *testing.T) {
	legs := New().lookups
	if len(legs) != 3 || legs[1].serverIP != "223.5.5.5" || legs[2].serverIP != "1.1.1.1" {
		t.Fatalf("default race legs=%+v want system+Ali+CF", legs)
	}
}

// Race path: Ali wins instantly while the CF leg keeps timing
// out. The background drain must feed those failures to the
// breaker, after which the CF leg is skipped entirely — a bulk
// pre-resolve then dials 1.1.1.1 only a handful of times, and
// resolution still succeeds via Ali.
func TestRaceCloudflareLegCircuitBreaker(t *testing.T) {
	now := time.Date(2026, 12, 24, 11, 22, 0, 0, time.Local)
	var cfCalls atomic.Int32
	c := &Cache{
		entries: map[string]entry{},
		now:     func() time.Time { return now },
		lookups: []namedLookup{
			{"223.5.5.5", func(ctx context.Context, host string) ([]net.IP, time.Duration, error) {
				return []net.IP{net.ParseIP("203.0.113.5")}, 0, nil
			}},
			{"1.1.1.1", func(ctx context.Context, host string) ([]net.IP, time.Duration, error) {
				cfCalls.Add(1)
				return nil, 0, errors.New("i/o timeout")
			}},
		},
	}
	for i := 0; i < 30; i++ {
		ip, _, err := c.Resolve(fmt.Sprintf("bulk%d.example.com", i))
		if err != nil || ip != "203.0.113.5" {
			t.Fatalf("race must keep succeeding via Ali: %s %v", ip, err)
		}
	}
	// Drainer records CF failures asynchronously; wait for the
	// breaker to open, then prove no further CF dials happen.
	deadline := time.Now().Add(2 * time.Second)
	for {
		if _, open := c.breakerOpenUntil("1.1.1.1"); open {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("breaker never opened, cfCalls=%d", cfCalls.Load())
		}
		time.Sleep(5 * time.Millisecond)
	}
	before := cfCalls.Load()
	if before > BreakerThreshold+3 {
		t.Fatalf("CF dialed %d times in 30-domain bulk, want a handful", before)
	}
	for i := 0; i < 10; i++ {
		if _, _, err := c.Resolve(fmt.Sprintf("after%d.example.com", i)); err != nil {
			t.Fatal(err)
		}
	}
	if cfCalls.Load() != before {
		t.Fatalf("breaker open but CF still dialed: %d -> %d", before, cfCalls.Load())
	}
}

// Beta3: Ali first, Cloudflare only retries what Ali missed;
// attempts report each server's actual ok/total for the log line.
func TestPreResolveFallbackAliFirstCloudflareBackup(t *testing.T) {
	var mu sync.Mutex
	called := map[string][]string{}
	mk := func(server string, fail map[string]bool) LookupFunc {
		return func(ctx context.Context, host string) ([]net.IP, time.Duration, error) {
			mu.Lock()
			called[server] = append(called[server], host)
			mu.Unlock()
			if fail[host] {
				return nil, 0, context.DeadlineExceeded
			}
			return []net.IP{net.ParseIP("203.0.113.9")}, 0, nil
		}
	}
	c := NewWithServerLookups(time.Now, map[string]LookupFunc{
		"223.5.5.5": mk("223.5.5.5", map[string]bool{"b.example.com": true}),
		"1.1.1.1":   mk("1.1.1.1", nil),
	})
	ok, total, attempts := c.PreResolveFallback(
		[]string{"223.5.5.5", "1.1.1.1"},
		[]string{"a.example.com", "b.example.com", "a.example.com", "203.0.113.1"})
	if ok != 2 || total != 2 {
		t.Fatalf("ok=%d total=%d, want 2/2", ok, total)
	}
	if len(attempts) != 2 ||
		attempts[0] != (PreResolveAttempt{ServerIP: "223.5.5.5", OK: 1, Total: 2}) ||
		attempts[1] != (PreResolveAttempt{ServerIP: "1.1.1.1", OK: 1, Total: 1}) {
		t.Fatalf("attempts = %+v", attempts)
	}
	if len(called["1.1.1.1"]) != 1 || called["1.1.1.1"][0] != "b.example.com" {
		t.Fatalf("cloudflare must only retry ali misses: %v", called)
	}
	// First server resolves everything: backup never queried.
	c2 := NewWithServerLookups(time.Now, map[string]LookupFunc{
		"223.5.5.5": mk("223.5.5.5", nil),
		"1.1.1.1":   mk("1.1.1.1", nil),
	})
	ok, total, attempts = c2.PreResolveFallback(
		[]string{"223.5.5.5", "1.1.1.1"}, []string{"a.example.com"})
	if ok != 1 || total != 1 || len(attempts) != 1 {
		t.Fatalf("all-ali ok=%d total=%d attempts=%+v", ok, total, attempts)
	}
}

// Pin fallback invalidates suspect pinned answers so the next
// pre-resolution re-queries instead of re-pinning a bad IP.
func TestInvalidateDropsOnlyNamedHosts(t *testing.T) {
	c := New()
	now := time.Now()
	c.entries["bad.example.com"] = entry{ips: []net.IP{net.ParseIP("203.0.113.9")}, at: now}
	c.entries["good.example.com"] = entry{ips: []net.IP{net.ParseIP("203.0.113.10")}, at: now}
	if dropped := c.Invalidate([]string{"bad.example.com", "missing.example.com"}); dropped != 1 {
		t.Fatalf("dropped=%d want 1", dropped)
	}
	if c.Cached("bad.example.com") {
		t.Fatal("invalidated host must not be cached")
	}
	if !c.Cached("good.example.com") {
		t.Fatal("unrelated host must stay cached")
	}
	if dropped := c.Invalidate(nil); dropped != 0 {
		t.Fatalf("empty invalidate dropped=%d want 0", dropped)
	}
}
