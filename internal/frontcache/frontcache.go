// Package frontcache is the Windows counterpart of the Android
// background fake-death fixes: front/exit server domains are resolved
// ahead of connect with a parallel DNS race and cached for the DNS
// TTL (capped at MaxTTL — airport IPs rotate, and the old fixed
// 1800s rewrite outlived short TTLs and pinned stale IPs, Liu log
// 2026-12-23 #112). An expired entry (<=24h) is used as fallback
// when DNS times out after wake, always flagged stale so callers
// never pin it into an outbound. Wake warmup is debounced (60s,
// max 8 fronts, no polling) and only refreshes the cache for the
// next connect — it never claims to switch a live connection.
package frontcache

import (
	"context"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"
)

const (
	// MaxTTL caps how long a resolved IP stays fresh, whatever
	// the DNS TTL says; DefaultTTL applies when the resolver
	// gives no TTL (system resolver). Freshness is per-entry:
	// min(DNS TTL, MaxTTL).
	MaxTTL     = 300 * time.Second
	DefaultTTL = 120 * time.Second
	MinTTL     = 5 * time.Second
	// NegativeTTL bounds how long a failed pre-resolution is
	// remembered. Direct DoH is unreachable on Liu's network, so
	// every connect paid the full 2.5s race timeout again and
	// again (config_ms=3702 on every reconnect, 2026-12-23);
	// inside this window the domain fallback is used at once.
	NegativeTTL    = 30 * time.Second
	FallbackMax    = 24 * time.Hour
	RaceTimeout    = 2500 * time.Millisecond
	WarmupDebounce = 60 * time.Second
	WarmupMax      = 8
)

// LookupFunc resolves a host to IPs plus the DNS TTL of the
// answer (0 = unknown). Injected for tests.
type LookupFunc func(ctx context.Context, host string) ([]net.IP, time.Duration, error)

type entry struct {
	ips []net.IP
	at  time.Time
	ttl time.Duration // freshness window; 0 = DefaultTTL
}

// fresh reports whether the entry is inside its TTL window.
func (e entry) fresh(now time.Time) bool {
	ttl := e.ttl
	if ttl <= 0 {
		ttl = DefaultTTL
	}
	return len(e.ips) > 0 && now.Sub(e.at) < ttl
}

// clampTTL bounds a DNS TTL to [MinTTL, MaxTTL]; 0 stays 0
// (unknown -> DefaultTTL at read time).
func clampTTL(ttl time.Duration) time.Duration {
	if ttl <= 0 {
		return 0
	}
	if ttl < MinTTL {
		return MinTTL
	}
	if ttl > MaxTTL {
		return MaxTTL
	}
	return ttl
}

// Cache is a small in-memory resolved-IP cache.
type Cache struct {
	mu       sync.Mutex
	entries  map[string]entry
	lookups  []LookupFunc
	doh      map[string]LookupFunc // per-server DoH, keyed by resolver IP
	now      func() time.Time
	lastWarm time.Time
}

// New builds a cache racing the system resolver against direct DoH
// bootstrap resolvers (Ali 223.5.5.5, Cloudflare 1.1.1.1) — plaintext
// local DNS is never the only path.
func New() *Cache {
	return &Cache{
		entries: map[string]entry{},
		now:     time.Now,
		lookups: []LookupFunc{
			func(ctx context.Context, host string) ([]net.IP, time.Duration, error) {
				ips, err := net.DefaultResolver.LookupIP(ctx, "ip4", host)
				return ips, 0, err // system resolver hides the TTL
			},
			dohLookup("223.5.5.5"),
			dohLookup("1.1.1.1"),
		},
	}
}

// NewWithLookups is for tests.
func NewWithLookups(now func() time.Time, lookups ...LookupFunc) *Cache {
	return &Cache{entries: map[string]entry{}, now: now, lookups: lookups}
}

// NewWithServerLookups is for tests of per-server pre-resolution.
func NewWithServerLookups(now func() time.Time, doh map[string]LookupFunc) *Cache {
	return &Cache{entries: map[string]entry{}, now: now, doh: doh}
}

// ResolveVia resolves host using only the chosen DoH server
// (Cloudflare/Google/阿里 radio choice) — no system-resolver race,
// so the result provably came from that server. Cached per server.
func (c *Cache) ResolveVia(serverIP, host string) (string, bool, error) {
	if parsed := net.ParseIP(host); parsed != nil {
		return host, false, nil
	}
	key := host + "@" + serverIP
	c.mu.Lock()
	e, ok := c.entries[key]
	fn := c.doh[serverIP]
	c.mu.Unlock()
	if ok && e.fresh(c.now()) {
		return e.ips[0].String(), false, nil
	}
	// Warmup (Resolve) seeds the plain-host entry only; honour a
	// fresh one here or the warmup never helps the connect path
	// and every node switch pays the full DoH race again.
	c.mu.Lock()
	plain, pok := c.entries[host]
	c.mu.Unlock()
	if pok && plain.fresh(c.now()) {
		return plain.ips[0].String(), false, nil
	}
	if ok && len(e.ips) == 0 && c.now().Sub(e.at) < NegativeTTL {
		return "", false, fmt.Errorf("解析 %s 失败（DoH %s，负缓存 %s 内不重试）", host, serverIP, NegativeTTL)
	}
	if fn == nil {
		fn = dohLookup(serverIP)
	}
	ctx, cancel := context.WithTimeout(context.Background(), RaceTimeout)
	defer cancel()
	ips, ttl, err := fn(ctx, host)
	if err == nil && len(ips) > 0 {
		c.mu.Lock()
		c.entries[key] = entry{ips: ips, at: c.now(), ttl: clampTTL(ttl)}
		// Also seed the plain host entry so connect-time Cached()
		// sees the pre-resolution hit.
		c.entries[host] = entry{ips: ips, at: c.now(), ttl: clampTTL(ttl)}
		c.mu.Unlock()
		return ips[0].String(), false, nil
	}
	if ok && len(e.ips) > 0 && c.now().Sub(e.at) <= FallbackMax {
		return e.ips[0].String(), true, nil
	}
	c.mu.Lock()
	c.entries[key] = entry{at: c.now()} // negative cache
	c.mu.Unlock()
	if err != nil {
		return "", false, fmt.Errorf("解析 %s 失败（DoH %s）: %w", host, serverIP, err)
	}
	return "", false, fmt.Errorf("解析 %s 无结果（DoH %s）", host, serverIP)
}

// PreResolveVia is PreResolve pinned to one DoH server.
func (c *Cache) PreResolveVia(serverIP string, hosts []string) (int, int) {
	seen := map[string]bool{}
	var domains []string
	for _, h := range hosts {
		h = strings.TrimSpace(h)
		if h == "" || seen[h] || net.ParseIP(h) != nil {
			continue
		}
		seen[h] = true
		domains = append(domains, h)
	}
	sem := make(chan struct{}, 8)
	var wg sync.WaitGroup
	var mu sync.Mutex
	ok := 0
	for _, h := range domains {
		wg.Add(1)
		go func(host string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			if _, _, err := c.ResolveVia(serverIP, host); err == nil {
				mu.Lock()
				ok++
				mu.Unlock()
			}
		}(h)
	}
	wg.Wait()
	return ok, len(domains)
}

// Resolve returns a cached IP inside TTL, otherwise races lookups
// (<=2.5s). On total failure an expired entry <=24h old is returned
// with stale=true instead of failing the connect outright.
func (c *Cache) Resolve(host string) (ip string, stale bool, err error) {
	if parsed := net.ParseIP(host); parsed != nil {
		return host, false, nil
	}
	c.mu.Lock()
	e, ok := c.entries[host]
	c.mu.Unlock()
	if ok && e.fresh(c.now()) {
		return e.ips[0].String(), false, nil
	}
	ips, ttl, rerr := c.race(host)
	if rerr == nil && len(ips) > 0 {
		c.mu.Lock()
		c.entries[host] = entry{ips: ips, at: c.now(), ttl: clampTTL(ttl)}
		c.mu.Unlock()
		return ips[0].String(), false, nil
	}
	if ok && len(e.ips) > 0 && c.now().Sub(e.at) <= FallbackMax {
		return e.ips[0].String(), true, nil
	}
	if rerr != nil {
		return "", false, fmt.Errorf("解析 %s 失败: %w", host, rerr)
	}
	return "", false, fmt.Errorf("解析 %s 无结果", host)
}

func (c *Cache) race(host string) ([]net.IP, time.Duration, error) {
	ctx, cancel := context.WithTimeout(context.Background(), RaceTimeout)
	defer cancel()
	type result struct {
		ips []net.IP
		ttl time.Duration
		err error
	}
	ch := make(chan result, len(c.lookups))
	for _, fn := range c.lookups {
		go func(fn LookupFunc) {
			ips, ttl, err := fn(ctx, host)
			ch <- result{ips, ttl, err}
		}(fn)
	}
	var lastErr error
	for range c.lookups {
		r := <-ch
		if r.err == nil && len(r.ips) > 0 {
			return r.ips, r.ttl, nil
		}
		if r.err != nil {
			lastErr = r.err
		}
	}
	return nil, 0, lastErr
}

// Warmup refreshes up to WarmupMax hosts, at most once per debounce
// window. Called when the UI returns to foreground / status is polled
// after sleep; it is not a background poller.
func (c *Cache) Warmup(hosts []string) int {
	c.mu.Lock()
	if c.now().Sub(c.lastWarm) < WarmupDebounce {
		c.mu.Unlock()
		return 0
	}
	c.lastWarm = c.now()
	c.mu.Unlock()
	if len(hosts) > WarmupMax {
		hosts = hosts[:WarmupMax]
	}
	done := 0
	for _, h := range hosts {
		if _, _, err := c.Resolve(h); err == nil {
			done++
		}
	}
	return done
}

// Cached reports whether host has a fresh (inside its DNS TTL) cached IP —
// the discriminating signal that pre-resolution actually hit.
func (c *Cache) Cached(host string) bool {
	if net.ParseIP(host) != nil {
		return true
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.entries[host]
	return ok && e.fresh(c.now())
}

// PreResolve resolves many hosts ahead of time (DNS 预解析， Android
// per-profile parity): deduplicated, IP literals skipped, bounded
// concurrency, best-effort. Returns (succeeded, attempted domains).
func (c *Cache) PreResolve(hosts []string) (int, int) {
	seen := map[string]bool{}
	var domains []string
	for _, h := range hosts {
		h = strings.TrimSpace(h)
		if h == "" || seen[h] || net.ParseIP(h) != nil {
			continue
		}
		seen[h] = true
		domains = append(domains, h)
	}
	sem := make(chan struct{}, 8)
	var wg sync.WaitGroup
	var mu sync.Mutex
	ok := 0
	for _, h := range domains {
		wg.Add(1)
		go func(host string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			if _, _, err := c.Resolve(host); err == nil {
				mu.Lock()
				ok++
				mu.Unlock()
			}
		}(h)
	}
	wg.Wait()
	return ok, len(domains)
}
