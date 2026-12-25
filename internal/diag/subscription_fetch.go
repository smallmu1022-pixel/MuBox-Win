package diag

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// Subscription fetch routes (Beta2). Liu's device evidence: with
// the app just started and not connected, updating subscriptions
// silently did nothing; after connecting it succeeded. Root cause:
// the fetch used http.DefaultClient + system DNS, the panel domain
// failed to resolve while disconnected, and the error was
// swallowed. Connected, TUN remote DoH resolved the domain and the
// (own-process direct) fetch worked.
//
// Route order is therefore: direct (system DNS) -> doh-direct
// (panel domain resolved via direct DoH, Ali first then
// Cloudflare, then dialled directly with the original hostname
// kept for TLS SNI / Host / certificate verification) -> proxy
// (mixed inbound 127.0.0.1:ProxyPort, only when the engine is
// running; never faked while disconnected). UA rotation runs
// inside each route. HTTP 429 stops everything at once (more
// attempts only deepen rate limiting).
//
// Timeout allocation: the subscription timeout setting is the
// TOTAL budget for one group, split direct 40% / doh-direct 30% /
// proxy 30% (weights renormalised when a route is absent: no
// proxy -> direct 40/70, doh-direct 30/70; IP-literal host
// skips doh-direct). A hanging route can
// therefore never starve the fallbacks, and a slow-but-working
// panel still gets its route's full share because the first UA
// attempt may use the whole route budget (fast failures like 403
// leave room for the remaining UA families).
type SubscriptionRoute string

const (
	RouteDirect    SubscriptionRoute = "direct"
	RouteDoHDirect SubscriptionRoute = "doh-direct"
	RouteProxy     SubscriptionRoute = "proxy"
)

// RouteLabel renders a route for UI text.
func (r SubscriptionRoute) Label() string {
	switch r {
	case RouteDoHDirect:
		return "DoH直连"
	case RouteProxy:
		return "代理"
	default:
		return "直连"
	}
}

// DefaultSubscriptionDoHEndpoints: Ali first (reachable direct in
// Liu's environment more often), Cloudflare second.
var DefaultSubscriptionDoHEndpoints = []string{
	"https://223.5.5.5/dns-query",
	"https://1.1.1.1/dns-query",
}

type SubscriptionFetchOptions struct {
	// Timeout is the total budget across all routes (<=0 = 20s).
	Timeout time.Duration
	// ProxyEnabled must reflect the engine actually running; the
	// proxy route is only attempted then.
	ProxyEnabled bool
	ProxyPort    int
	// DoHEndpoints overrides DefaultSubscriptionDoHEndpoints.
	DoHEndpoints []string

	// Test hooks (unexported): fake route clients / host resolver.
	clientForRoute func(route SubscriptionRoute) (*http.Client, error)
	resolveHost    func(ctx context.Context, host string) ([]net.IP, error)
}

// SubscriptionFetchResult is one successful routed fetch. Client
// is the winning route's client so a follow-up peek (traffic
// info) reuses the same route; call Close when done.
type SubscriptionFetchResult struct {
	Body   []byte
	Header http.Header
	UA     string
	Route  SubscriptionRoute
	Client *http.Client
}

func (r *SubscriptionFetchResult) Close() {
	if r != nil && r.Client != nil {
		r.Client.CloseIdleConnections()
	}
}

// subscriptionFetchError is a classified, URL-free fetch failure.
// The raw *url.Error embeds the full subscription URL including
// its query token; that must never reach the UI or the log, so
// every failure leaving this package is rebuilt without it.
type subscriptionFetchError struct {
	category string
	msg      string
}

func (e *subscriptionFetchError) Error() string { return e.msg }

var errSubNoNodes = &subscriptionFetchError{category: "no-nodes", msg: "订阅响应无可用节点"}

// ClassifySubscriptionError buckets a fetch failure for log lines:
// dns / timeout / http-<code> / no-nodes / invalid-url / network.
func ClassifySubscriptionError(err error) string {
	if err == nil {
		return ""
	}
	var fe *subscriptionFetchError
	if errors.As(err, &fe) {
		return fe.category
	}
	var httpErr *SubscriptionHTTPError
	if errors.As(err, &httpErr) {
		return fmt.Sprintf("http-%d", httpErr.Code)
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return "dns"
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "timeout"
	}
	return "network"
}

func subRoutes(rawURL string, opts SubscriptionFetchOptions) []SubscriptionRoute {
	routes := []SubscriptionRoute{RouteDirect}
	host := ""
	if u, err := url.Parse(strings.TrimSpace(rawURL)); err == nil {
		host = u.Hostname()
	}
	if host != "" && net.ParseIP(host) == nil {
		routes = append(routes, RouteDoHDirect)
	}
	if opts.ProxyEnabled && opts.ProxyPort > 0 {
		routes = append(routes, RouteProxy)
	}
	return routes
}

// routeBudgets splits total across routes by weight
// direct:doh-direct:proxy = 40:30:30, renormalised.
func routeBudgets(total time.Duration, routes []SubscriptionRoute) []time.Duration {
	weights := map[SubscriptionRoute]int{RouteDirect: 40, RouteDoHDirect: 30, RouteProxy: 30}
	sum := 0
	for _, r := range routes {
		sum += weights[r]
	}
	out := make([]time.Duration, len(routes))
	used := time.Duration(0)
	for i, r := range routes {
		if i == len(routes)-1 {
			out[i] = total - used
		} else {
			out[i] = total * time.Duration(weights[r]) / time.Duration(sum)
			used += out[i]
		}
	}
	return out
}

// FetchSubscriptionRouted pulls a subscription trying direct,
// doh-direct, then (only when ProxyEnabled) the mixed-inbound
// proxy, rotating UA families inside each route. accept rejects
// bodies with no usable nodes. On total failure the returned
// error names each route's classified failure, URL-free.
func FetchSubscriptionRouted(rawURL string, opts SubscriptionFetchOptions,
	accept func(body []byte) bool) (*SubscriptionFetchResult, error) {
	rawURL = strings.TrimSpace(rawURL)
	u, err := url.Parse(rawURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, &subscriptionFetchError{category: "invalid-url",
			msg: "订阅地址必须以 http:// 或 https:// 开头"}
	}
	total := opts.Timeout
	if total <= 0 {
		total = 20 * time.Second
	}
	routes := subRoutes(rawURL, opts)
	budgets := routeBudgets(total, routes)
	var failures []string
	var lastErr error
	for i, route := range routes {
		client, cerr := opts.client(route)
		if cerr != nil {
			lastErr = cerr
			failures = append(failures, route.Label()+"失败："+cerr.Error())
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), budgets[i])
		body, header, ua, ferr := fetchRotated(ctx, client, rawURL, accept)
		cancel()
		if ferr == nil {
			return &SubscriptionFetchResult{
				Body: body, Header: header, UA: ua, Route: route, Client: client,
			}, nil
		}
		client.CloseIdleConnections()
		lastErr = ferr
		failures = append(failures, route.Label()+"失败："+ferr.Error())
		var httpErr *SubscriptionHTTPError
		if errors.As(ferr, &httpErr) && httpErr.Code == http.StatusTooManyRequests {
			break // rate limited: more routes/attempts make it worse
		}
	}
	msg := strings.Join(failures, "；")
	if msg == "" {
		msg = "订阅下载失败"
	}
	return nil, &subscriptionFetchError{
		category: ClassifySubscriptionError(lastErr), msg: msg,
	}
}

func (opts SubscriptionFetchOptions) client(route SubscriptionRoute) (*http.Client, error) {
	if opts.clientForRoute != nil {
		return opts.clientForRoute(route)
	}
	tr := baseSubTransport()
	switch route {
	case RouteDoHDirect:
		endpoints := opts.DoHEndpoints
		if len(endpoints) == 0 {
			endpoints = DefaultSubscriptionDoHEndpoints
		}
		d := &dohDialer{endpoints: endpoints, resolve: opts.resolveHost}
		tr.DialContext = d.dialContext
	case RouteProxy:
		proxyURL, err := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", opts.ProxyPort))
		if err != nil {
			return nil, err
		}
		tr.Proxy = http.ProxyURL(proxyURL)
	}
	return &http.Client{Transport: tr}, nil
}

func baseSubTransport() *http.Transport {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = nil // direct routes never honour env/system proxy
	tr.ForceAttemptHTTP2 = true
	tr.MaxIdleConnsPerHost = 2
	tr.IdleConnTimeout = 30 * time.Second
	tr.TLSHandshakeTimeout = 10 * time.Second
	return tr
}

// dohDialer dials host:port by resolving host through direct DoH
// first. The Transport still sees the original hostname, so TLS
// SNI, Host and certificate verification all use the real panel
// domain; only the TCP target IP comes from DoH.
type dohDialer struct {
	endpoints []string
	resolve   func(ctx context.Context, host string) ([]net.IP, error)

	mu    sync.Mutex
	cache map[string][]net.IP
}

func (d *dohDialer) dialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	dialer := &net.Dialer{}
	if net.ParseIP(host) != nil {
		return dialer.DialContext(ctx, network, addr)
	}
	ips, err := d.lookup(ctx, host)
	if err != nil {
		return nil, &net.DNSError{Err: "DoH 解析失败: " + err.Error(), Name: host, IsNotFound: false}
	}
	var lastErr error
	for _, ip := range ips {
		conn, derr := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		if derr == nil {
			return conn, nil
		}
		lastErr = derr
		if ctx.Err() != nil {
			break
		}
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("DoH 解析无可用地址")
	}
	return nil, lastErr
}

func (d *dohDialer) lookup(ctx context.Context, host string) ([]net.IP, error) {
	d.mu.Lock()
	if ips, ok := d.cache[host]; ok {
		d.mu.Unlock()
		return ips, nil
	}
	d.mu.Unlock()
	resolve := d.resolve
	if resolve == nil {
		resolve = func(ctx context.Context, h string) ([]net.IP, error) {
			return resolveViaDoH(ctx, h, d.endpoints)
		}
	}
	ips, err := resolve(ctx, host)
	if err != nil {
		return nil, err
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("DoH 查询无地址回答")
	}
	// IPv4 first: panel IPv6 is the flakier path in the field.
	sortIPsV4First(ips)
	d.mu.Lock()
	if d.cache == nil {
		d.cache = map[string][]net.IP{}
	}
	d.cache[host] = ips
	d.mu.Unlock()
	return ips, nil
}

func sortIPsV4First(ips []net.IP) {
	for i := 1; i < len(ips); i++ {
		for j := i; j > 0 && ips[j].To4() != nil && ips[j-1].To4() == nil; j-- {
			ips[j], ips[j-1] = ips[j-1], ips[j]
		}
	}
}

// resolveViaDoH queries each endpoint in order (Ali, then
// Cloudflare) for A, then AAAA, over direct HTTPS to the
// endpoint IP literal. Per-endpoint cap 3s within ctx.
func resolveViaDoH(ctx context.Context, host string, endpoints []string) ([]net.IP, error) {
	var lastErr error
	for _, ep := range endpoints {
		for _, qtype := range []uint16{1, 28} {
			ips, err := queryDoH(ctx, ep, host, qtype)
			if err == nil && len(ips) > 0 {
				return ips, nil
			}
			if err != nil {
				lastErr = err
			}
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
		}
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("DoH 查询无地址回答")
	}
	return nil, lastErr
}

func queryDoH(ctx context.Context, endpoint, host string, qtype uint16) ([]net.IP, error) {
	if err := ValidateDoHURL(endpoint); err != nil {
		return nil, err
	}
	qctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(qctx, http.MethodPost,
		strings.TrimSpace(endpoint), bytes.NewReader(BuildDNSQuery(host, qtype)))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	client := &http.Client{Transport: baseSubTransport()}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("DoH 服务器返回 HTTP %d", resp.StatusCode)
	}
	answers, err := ParseDNSAnswers(body)
	if err != nil {
		return nil, err
	}
	var ips []net.IP
	for _, a := range answers {
		if ip := net.ParseIP(a); ip != nil {
			ips = append(ips, ip)
		}
	}
	return ips, nil
}
