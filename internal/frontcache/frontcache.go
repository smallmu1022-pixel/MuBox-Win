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
	NegativeTTL = 30 * time.Second
	// BreakerThreshold/BreakerOpen: per-DoH-server circuit
	// breaker for ResolveVia. A server that keeps timing out
	// (Cloudflare 1.1.1.1 direct on Liu's network: 81 timeout
	// ERRORs in one 103-domain delay-test pre-resolve,
	// 2026-12-24) is skipped for BreakerOpen after
	// BreakerThreshold consecutive failures, so a bulk
	// pre-resolve fails fast instead of paying RaceTimeout
	// (and one kernel ERROR line) per domain. Any success
	// resets the count. Same idea as the backup-DNS probe
	// cache: remember unreachability, don't re-prove it.
	BreakerThreshold = 3
	BreakerOpen      = 30 * time.Minute
	FallbackMax      = 24 * time.Hour
	RaceTimeout      = 2500 * time.Millisecond
	WarmupDebounce   = 60 * time.Second
	WarmupMax        = 8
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
	lookups  []namedLookup
	doh      map[string]LookupFunc // per-server DoH, keyed by resolver IP
	now      func() time.Time
	lastWarm time.Time
	// breaker: consecutive failures per DoH server (ResolveVia
	// and the named race legs) and the time until which that
	// server is skipped.
	breakerFails map[string]int
	breakerUntil map[string]time.Time
	// cfGate bounds concurrent Cloudflare DoH dials (race leg +
	// ResolveVia) so a bulk pre-resolve cannot fire dozens of
	// 1.1.1.1 dials before the breaker learns CF is down —
	// queued callers re-check the breaker after acquiring and
	// skip without dialing. Lazily created.
	cfGateOnce sync.Once
	cfGate     chan struct{}
}

// namedLookup is one race leg; serverIP "" = system resolver
// (never breaker-gated), otherwise the DoH server IP whose
// breaker state gates and learns from this leg.
type namedLookup struct {
	serverIP string
	fn       LookupFunc
}

// New builds a cache racing the system resolver against direct
// DoH bootstrap resolvers (Ali 223.5.5.5, Cloudflare 1.1.1.1) —
// plaintext local DNS is never the only path. Liu 2026-12-24
// kept the Cloudflare default/race leg; when CF is unreachable
// the circuit breaker skips its leg after BreakerThreshold
// consecutive timeouts (30min), so a 103-domain bulk
// pre-resolve logs a handful of 1.1.1.1 timeouts, not 81, and
// the race continues on system + Ali. When CF is reachable it
// races and wins normally, and any success clears the breaker.
func New() *Cache {
	return &Cache{
		entries: map[string]entry{},
		now:     time.Now,
		lookups: []namedLookup{
			{"", func(ctx context.Context, host string) ([]net.IP, time.Duration, error) {
				ips, err := net.DefaultResolver.LookupIP(ctx, "ip4", host)
				return ips, 0, err // system resolver hides the TTL
			}},
			{"223.5.5.5", dohLookup("223.5.5.5")},
			{"1.1.1.1", dohLookup("1.1.1.1")},
		},
	}
}

// NewWithLookups is for tests (unnamed legs, never gated).
func NewWithLookups(now func() time.Time, lookups ...LookupFunc) *Cache {
	named := make([]namedLookup, len(lookups))
	for i, fn := range lookups {
		named[i] = namedLookup{"", fn}
	}
	return &Cache{entries: map[string]entry{}, now: now, lookups: named}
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
	if until, open := c.breakerOpenUntil(serverIP); open {
		return "", false, fmt.Errorf("解析 %s 跳过（DoH %s 连续超时熔断至 %s）", host, serverIP, until.Format("15:04"))
	}
	if fn == nil {
		fn = dohLookup(serverIP)
	}
	release, gated := c.acquireCFGate(serverIP)
	if gated {
		defer release()
		// Queued behind other CF dials: the breaker may have
		// opened while waiting — skip without dialing.
		if until, open := c.breakerOpenUntil(serverIP); open {
			return "", false, fmt.Errorf("解析 %s 跳过（DoH %s 连续超时熔断至 %s）", host, serverIP, until.Format("15:04"))
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), RaceTimeout)
	defer cancel()
	ips, ttl, err := fn(ctx, host)
	if err == nil && len(ips) > 0 {
		c.breakerSuccess(serverIP)
		c.mu.Lock()
		c.entries[key] = entry{ips: ips, at: c.now(), ttl: clampTTL(ttl)}
		// Also seed the plain host entry so connect-time Cached()
		// sees the pre-resolution hit.
		c.entries[host] = entry{ips: ips, at: c.now(), ttl: clampTTL(ttl)}
		c.mu.Unlock()
		return ips[0].String(), false, nil
	}
	c.breakerFailure(serverIP)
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

func preResolveDomains(hosts []string) []string {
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
	return domains
}

// resolveManyVia resolves domains through one DoH server
// concurrently; returns the domains that still failed.
func (c *Cache) resolveManyVia(serverIP string, domains []string) (ok int, failed []string) {
	sem := make(chan struct{}, 8)
	var wg sync.WaitGroup
	var mu sync.Mutex
	for _, h := range domains {
		wg.Add(1)
		go func(host string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			_, _, err := c.ResolveVia(serverIP, host)
			mu.Lock()
			if err == nil {
				ok++
			} else {
				failed = append(failed, host)
			}
			mu.Unlock()
		}(h)
	}
	wg.Wait()
	return ok, failed
}

// PreResolveVia is PreResolve pinned to one DoH server.
func (c *Cache) PreResolveVia(serverIP string, hosts []string) (int, int) {
	domains := preResolveDomains(hosts)
	ok, _ := c.resolveManyVia(serverIP, domains)
	return ok, len(domains)
}

// PreResolveAttempt is one server's leg of a fallback pre-resolve.
type PreResolveAttempt struct {
	ServerIP string
	OK       int
	Total    int // domains attempted on this server
}

// PreResolveFallback pre-resolves through servers in order: the
// first server takes every domain, later servers only retry the
// ones still unresolved. Beta3: direct 1.1.1.1 is unreachable on
// Liu's network (pre-resolve ok=0/28 via Cloudflare), so callers
// pass Ali 223.5.5.5 first and Cloudflare as backup; the existing
// per-server circuit breaker still gates each leg via ResolveVia,
// so a dead server is skipped fast instead of flooding timeouts.
func (c *Cache) PreResolveFallback(servers []string, hosts []string) (int, int, []PreResolveAttempt) {
	domains := preResolveDomains(hosts)
	remaining := domains
	ok := 0
	var attempts []PreResolveAttempt
	seen := map[string]bool{}
	for _, serverIP := range servers {
		if len(remaining) == 0 {
			break
		}
		if serverIP == "" || seen[serverIP] {
			continue
		}
		seen[serverIP] = true
		got, failed := c.resolveManyVia(serverIP, remaining)
		attempts = append(attempts, PreResolveAttempt{ServerIP: serverIP, OK: got, Total: len(remaining)})
		ok += got
		remaining = failed
	}
	return ok, len(domains), attempts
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
	type result struct {
		serverIP string
		ips      []net.IP
		ttl      time.Duration
		err      error
	}
	ch := make(chan result, len(c.lookups))
	launched := 0
	for _, leg := range c.lookups {
		if leg.serverIP != "" {
			if _, open := c.breakerOpenUntil(leg.serverIP); open {
				continue // breaker open: skip this DoH leg
			}
		}
		launched++
		go func(leg namedLookup) {
			release, gated := c.acquireCFGate(leg.serverIP)
			if gated {
				defer release()
				if _, open := c.breakerOpenUntil(leg.serverIP); open {
					ch <- result{serverIP: leg.serverIP, err: fmt.Errorf("DoH %s 熔断跳过", leg.serverIP)}
					return
				}
			}
			ips, ttl, err := leg.fn(ctx, host)
			ch <- result{leg.serverIP, ips, ttl, err}
		}(leg)
	}
	record := func(r result) {
		if r.serverIP == "" {
			return
		}
		if r.err == nil && len(r.ips) > 0 {
			c.breakerSuccess(r.serverIP)
		} else if r.err != nil {
			c.breakerFailure(r.serverIP)
		}
	}
	var lastErr error
	for i := 0; i < launched; i++ {
		r := <-ch
		record(r)
		if r.err == nil && len(r.ips) > 0 {
			// First success wins, but do not cancel the other
			// legs: a hanging CF leg must finish (bounded by
			// RaceTimeout) so the breaker learns it timed out
			// instead of re-dialing 1.1.1.1 for every domain.
			// Drain the rest in the background for breaker
			// accounting only.
			remaining := launched - i - 1
			if remaining > 0 {
				go func() {
					defer cancel()
					for j := 0; j < remaining; j++ {
						record(<-ch)
					}
				}()
			} else {
				cancel()
			}
			return r.ips, r.ttl, nil
		}
		if r.err != nil {
			lastErr = r.err
		}
	}
	cancel()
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

// Invalidate drops cached answers for hosts (pin-fallback: the
// pinned IP proved blocked/wrong, so the next pre-resolution must
// re-query instead of re-pinning the same answer). Returns how
// many entries were dropped.
func (c *Cache) Invalidate(hosts []string) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	dropped := 0
	for _, h := range hosts {
		if _, ok := c.entries[h]; ok {
			delete(c.entries, h)
			dropped++
		}
	}
	return dropped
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

// breakerOpenUntil reports whether serverIP is inside its
// circuit-breaker skip window.
func (c *Cache) breakerOpenUntil(serverIP string) (time.Time, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	until, ok := c.breakerUntil[serverIP]
	return until, ok && c.now().Before(until)
}

// breakerFailure counts one consecutive ResolveVia failure;
// reaching BreakerThreshold opens the breaker for BreakerOpen.
func (c *Cache) breakerFailure(serverIP string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.breakerFails == nil {
		c.breakerFails = map[string]int{}
		c.breakerUntil = map[string]time.Time{}
	}
	c.breakerFails[serverIP]++
	if c.breakerFails[serverIP] >= BreakerThreshold {
		c.breakerUntil[serverIP] = c.now().Add(BreakerOpen)
	}
}

// breakerSuccess clears the failure count and any open window.
func (c *Cache) breakerSuccess(serverIP string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.breakerFails, serverIP)
	delete(c.breakerUntil, serverIP)
}

// acquireCFGate bounds concurrent dials to Cloudflare DoH
// (1.1.1.1) across the race leg and ResolveVia. Other servers
// are ungated (gated=false). Callers must re-check the breaker
// after acquiring: queued callers then skip without dialing
// once the breaker opens, bounding timeout log lines to a
// handful instead of one per domain.
func (c *Cache) acquireCFGate(serverIP string) (release func(), gated bool) {
	if serverIP != "1.1.1.1" {
		return nil, false
	}
	c.cfGateOnce.Do(func() { c.cfGate = make(chan struct{}, 3) })
	c.cfGate <- struct{}{}
	return func() { <-c.cfGate }, true
}
