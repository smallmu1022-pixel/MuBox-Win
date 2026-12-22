package frontcache

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"
)

func TestTTLCacheAndExpiredFallback(t *testing.T) {
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.Local)
	calls := 0
	lookup := func(ctx context.Context, host string) ([]net.IP, error) {
		calls++
		if calls > 1 {
			return nil, errors.New("dns timeout")
		}
		return []net.IP{net.ParseIP("203.0.113.9")}, nil
	}
	c := NewWithLookups(func() time.Time { return now }, lookup)
	ip, stale, err := c.Resolve("front.example.com")
	if err != nil || stale || ip != "203.0.113.9" {
		t.Fatalf("first resolve: %s %v %v", ip, stale, err)
	}
	now = now.Add(10 * time.Minute) // inside TTL: no new lookup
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
	lookup := func(ctx context.Context, host string) ([]net.IP, error) {
		return []net.IP{net.ParseIP("203.0.113.1")}, nil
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
	ips, err := parseDNSAnswers(resp)
	if err != nil || len(ips) != 1 || ips[0].String() != "203.0.113.7" {
		t.Fatalf("parse: %v %v", ips, err)
	}
}

func TestPreResolveAndCached(t *testing.T) {
	calls := 0
	c := NewWithLookups(time.Now, func(ctx context.Context, host string) ([]net.IP, error) {
		calls++
		return []net.IP{net.ParseIP("203.0.113.9")}, nil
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
	called := map[string]int{}
	mk := func(server, ip string) LookupFunc {
		return func(ctx context.Context, host string) ([]net.IP, error) {
			called[server]++
			return []net.IP{net.ParseIP(ip)}, nil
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
