package diag

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func clientWithDial(dial func(ctx context.Context, network, addr string) (net.Conn, error)) *http.Client {
	tr := baseSubTransport()
	tr.DialContext = dial
	return &http.Client{Transport: tr}
}

func dialToServer(srv *httptest.Server) func(ctx context.Context, network, addr string) (net.Conn, error) {
	target := strings.TrimPrefix(srv.URL, "http://")
	var d net.Dialer
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		return d.DialContext(ctx, network, target)
	}
}

func acceptVless(b []byte) bool { return strings.Contains(string(b), "vless://") }

// Liu's Beta1 failure: disconnected, system DNS cannot resolve
// the panel domain, update silently did nothing. Direct DNS
// failure must fall through to the DoH-direct route.
func TestRoutedFetchDirectDNSFailFallsToDoH(t *testing.T) {
	noRetryDelay(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != "panel.example" {
			t.Errorf("Host = %q, want original panel domain", r.Host)
		}
		_, _ = w.Write([]byte("vless://node"))
	}))
	defer srv.Close()
	opts := SubscriptionFetchOptions{
		Timeout: 5 * time.Second,
		clientForRoute: func(route SubscriptionRoute) (*http.Client, error) {
			switch route {
			case RouteDirect:
				return clientWithDial(func(ctx context.Context, network, addr string) (net.Conn, error) {
					return nil, &net.DNSError{Err: "no such host", Name: "panel.example", IsNotFound: true}
				}), nil
			case RouteDoHDirect:
				return clientWithDial(dialToServer(srv)), nil
			default:
				t.Fatalf("proxy route must not run while disconnected")
				return nil, fmt.Errorf("unreachable")
			}
		},
	}
	res, err := FetchSubscriptionRouted("http://panel.example/sub?token=SECRET", opts, acceptVless)
	if err != nil {
		t.Fatalf("routed fetch: %v", err)
	}
	defer res.Close()
	if res.Route != RouteDoHDirect || string(res.Body) != "vless://node" {
		t.Fatalf("route=%s body=%q", res.Route, res.Body)
	}
}

// Direct + DoH both fail: proxy route runs only when the engine
// is running; disconnected it is never attempted and the error
// names each tried route without leaking the token.
func TestRoutedFetchProxyFallbackOnlyWhenEnabled(t *testing.T) {
	noRetryDelay(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("vless://via-proxy"))
	}))
	defer srv.Close()
	failDial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		return nil, fmt.Errorf("dial tcp: connect: connection refused https://panel.example/sub?token=SECRET")
	}
	mkOpts := func(proxy bool) SubscriptionFetchOptions {
		return SubscriptionFetchOptions{
			Timeout: 5 * time.Second, ProxyEnabled: proxy, ProxyPort: 2080,
			clientForRoute: func(route SubscriptionRoute) (*http.Client, error) {
				if route == RouteProxy {
					return clientWithDial(dialToServer(srv)), nil
				}
				return clientWithDial(failDial), nil
			},
		}
	}
	res, err := FetchSubscriptionRouted("http://panel.example/sub?token=SECRET", mkOpts(true), acceptVless)
	if err != nil || res.Route != RouteProxy {
		t.Fatalf("proxy fallback: res=%+v err=%v", res, err)
	}
	res.Close()

	_, err = FetchSubscriptionRouted("http://panel.example/sub?token=SECRET", mkOpts(false), acceptVless)
	if err == nil {
		t.Fatal("disconnected fetch must fail, not fake proxy success")
	}
	if strings.Contains(err.Error(), "SECRET") || strings.Contains(err.Error(), "token=") {
		t.Fatalf("error leaks subscription token: %v", err)
	}
	if !strings.Contains(err.Error(), "直连失败") || !strings.Contains(err.Error(), "DoH直连失败") ||
		strings.Contains(err.Error(), "代理失败") {
		t.Fatalf("error must name tried routes only: %v", err)
	}
	if got := ClassifySubscriptionError(err); got != "network" {
		t.Fatalf("category = %q", got)
	}
}

// 429 on the first route stops everything: no DoH, no proxy.
func TestRoutedFetch429StopsAllRoutes(t *testing.T) {
	noRetryDelay(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer srv.Close()
	var routesSeen []SubscriptionRoute
	opts := SubscriptionFetchOptions{
		Timeout: 5 * time.Second, ProxyEnabled: true, ProxyPort: 2080,
		clientForRoute: func(route SubscriptionRoute) (*http.Client, error) {
			routesSeen = append(routesSeen, route)
			return clientWithDial(dialToServer(srv)), nil
		},
	}
	_, err := FetchSubscriptionRouted("http://panel.example/sub", opts, acceptVless)
	if err == nil || ClassifySubscriptionError(err) != "http-429" {
		t.Fatalf("err = %v", err)
	}
	if len(routesSeen) != 1 || routesSeen[0] != RouteDirect {
		t.Fatalf("routes tried = %v, want direct only", routesSeen)
	}
}

func TestRouteBudgetsSplitTotal(t *testing.T) {
	total := 30 * time.Second
	b := routeBudgets(total, []SubscriptionRoute{RouteDirect, RouteDoHDirect, RouteProxy})
	if b[0] != 12*time.Second || b[1] != 9*time.Second || b[2] != 9*time.Second {
		t.Fatalf("budgets = %v, want 12/9/9", b)
	}
	b = routeBudgets(total, []SubscriptionRoute{RouteDirect, RouteDoHDirect})
	// Weights renormalise: direct 40/70, doh-direct 30/70.
	if b[0]+b[1] != total || b[0] != total*40/70 {
		t.Fatalf("no-proxy budgets = %v, want 40/70+30/70 of total", b)
	}
	// IP-literal host skips doh-direct; proxy only when enabled.
	if got := subRoutes("https://1.2.3.4/sub", SubscriptionFetchOptions{}); len(got) != 1 {
		t.Fatalf("IP host routes = %v", got)
	}
	if got := subRoutes("http://panel.example/sub",
		SubscriptionFetchOptions{ProxyEnabled: true, ProxyPort: 2080}); len(got) != 3 {
		t.Fatalf("full routes = %v", got)
	}
}

// DoH dialer: resolves via the injected resolver, dials the IP,
// and the HTTP layer still presents the original hostname.
func TestDoHDialerKeepsHostname(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("host=" + r.Host))
	}))
	defer srv.Close()
	_, port, _ := net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))
	d := &dohDialer{resolve: func(ctx context.Context, host string) ([]net.IP, error) {
		if host != "panel.example" {
			t.Errorf("resolve host = %q", host)
		}
		return []net.IP{net.ParseIP("127.0.0.1")}, nil
	}}
	tr := baseSubTransport()
	tr.DialContext = d.dialContext
	client := &http.Client{Transport: tr}
	resp, err := client.Get("http://panel.example:" + port + "/sub")
	if err != nil {
		t.Fatalf("doh dial get: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if !strings.Contains(string(body), "host=panel.example:"+port) {
		t.Fatalf("body = %q", body)
	}
}

// resolveViaDoH against a fake DoH endpoint returning one A record.
func TestResolveViaDoH(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		query, _ := io.ReadAll(r.Body)
		resp := make([]byte, len(query))
		copy(resp, query)
		resp[2], resp[3] = 0x81, 0x80 // QR + RD + RA, RCODE 0
		binary.BigEndian.PutUint16(resp[6:8], 1)
		answer := []byte{0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 93, 184, 216, 34}
		_, _ = w.Write(append(resp, answer...))
	}))
	defer srv.Close()
	ips, err := resolveViaDoH(context.Background(), "panel.example", []string{srv.URL})
	if err != nil || len(ips) != 1 || ips[0].String() != "93.184.216.34" {
		t.Fatalf("ips=%v err=%v", ips, err)
	}
}

// Cold/hot probe: two requests, ONE underlying connection.
func TestProbeTwiceReusesConnection(t *testing.T) {
	var newConns atomic.Int32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	srv.Config.ConnState = func(c net.Conn, state http.ConnState) {
		if state == http.StateNew {
			newConns.Add(1)
		}
	}
	srv.Start()
	defer srv.Close()
	client := &http.Client{Transport: baseSubTransport()}
	defer client.CloseIdleConnections()
	cold, hot, err := probeTwiceWithClient(client, srv.URL+"/generate_204", 5*time.Second)
	if err != nil {
		t.Fatalf("probe twice: %v", err)
	}
	if newConns.Load() != 1 {
		t.Fatalf("connections = %d, want 1 reused for cold+hot", newConns.Load())
	}
	_ = cold
	_ = hot
}

// Hot failure still reports the cold success.
func TestProbeTwiceHotFailureReportsCold(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()
	client := &http.Client{Transport: baseSubTransport()}
	defer client.CloseIdleConnections()
	cold, _, err := probeTwiceWithClient(client, srv.URL, 5*time.Second)
	if err == nil || !strings.Contains(err.Error(), "probe HTTP 503") {
		t.Fatalf("err = %v", err)
	}
	if cold < 0 {
		t.Fatalf("cold = %d", cold)
	}
}

// Route memory: remembered route is attempted first, the rest
// keep original order as fallback; budgets follow attempt order.
func TestRouteMemoryPreferredFirst(t *testing.T) {
	opts := SubscriptionFetchOptions{ProxyEnabled: true, ProxyPort: 2080,
		PreferredRoute: RouteProxy}
	got := subRoutes("http://panel.example/sub", opts)
	want := []SubscriptionRoute{RouteProxy, RouteDirect, RouteDoHDirect}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("routes = %v, want %v", got, want)
	}
	opts.PreferredRoute = RouteDoHDirect
	got = subRoutes("http://panel.example/sub", opts)
	want = []SubscriptionRoute{RouteDoHDirect, RouteDirect, RouteProxy}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("routes = %v, want %v", got, want)
	}
	// No memory: original order unchanged.
	opts.PreferredRoute = ""
	got = subRoutes("http://panel.example/sub", opts)
	want = []SubscriptionRoute{RouteDirect, RouteDoHDirect, RouteProxy}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("no-memory routes = %v, want %v", got, want)
	}
	// First attempted route gets the 40 share, total unchanged.
	b := routeBudgets(30*time.Second,
		[]SubscriptionRoute{RouteProxy, RouteDirect, RouteDoHDirect})
	if b[0] != 12*time.Second || b[1] != 9*time.Second || b[2] != 9*time.Second {
		t.Fatalf("preferred-first budgets = %v, want 12/9/9", b)
	}
}

// Remembered route fails: fallback succeeds, outcome=updated so
// the caller persists the fallback route as the new memory.
func TestRouteMemoryFallbackUpdatesMemory(t *testing.T) {
	noRetryDelay(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("vless://via-direct"))
	}))
	defer srv.Close()
	var seen []SubscriptionRoute
	opts := SubscriptionFetchOptions{
		Timeout: 5 * time.Second, ProxyEnabled: true, ProxyPort: 2080,
		PreferredRoute: RouteDoHDirect,
		clientForRoute: func(route SubscriptionRoute) (*http.Client, error) {
			seen = append(seen, route)
			if route == RouteDoHDirect {
				return clientWithDial(func(ctx context.Context, network, addr string) (net.Conn, error) {
					return nil, fmt.Errorf("dial refused")
				}), nil
			}
			return clientWithDial(dialToServer(srv)), nil
		},
	}
	res, err := FetchSubscriptionRouted("http://panel.example/sub", opts, acceptVless)
	if err != nil {
		t.Fatalf("fallback fetch: %v", err)
	}
	defer res.Close()
	if len(seen) != 2 || seen[0] != RouteDoHDirect || seen[1] != RouteDirect {
		t.Fatalf("attempt order = %v, want [doh-direct direct]", seen)
	}
	if res.Route != RouteDirect || res.MemoryOutcome() != "updated" {
		t.Fatalf("route=%s outcome=%s, want direct/updated", res.Route, res.MemoryOutcome())
	}
}

// Remembered proxy route while disconnected: skipped outright
// (never attempted, no fake wait), outcome=miss.
func TestRouteMemoryProxySkippedWhenDisconnected(t *testing.T) {
	noRetryDelay(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("vless://via-doh"))
	}))
	defer srv.Close()
	var seen []SubscriptionRoute
	opts := SubscriptionFetchOptions{
		Timeout:        5 * time.Second,
		PreferredRoute: RouteProxy, // ProxyEnabled false: engine stopped
		clientForRoute: func(route SubscriptionRoute) (*http.Client, error) {
			seen = append(seen, route)
			if route == RouteProxy {
				t.Fatalf("proxy route must be skipped while disconnected")
			}
			if route == RouteDirect {
				return clientWithDial(func(ctx context.Context, network, addr string) (net.Conn, error) {
					return nil, &net.DNSError{Err: "no such host", Name: "panel.example", IsNotFound: true}
				}), nil
			}
			return clientWithDial(dialToServer(srv)), nil
		},
	}
	res, err := FetchSubscriptionRouted("http://panel.example/sub", opts, acceptVless)
	if err != nil {
		t.Fatalf("fetch: %v", err)
	}
	defer res.Close()
	if res.Route != RouteDoHDirect || res.PreferredAttempted ||
		res.MemoryOutcome() != "miss" {
		t.Fatalf("route=%s attempted=%v outcome=%s, want doh-direct/false/miss",
			res.Route, res.PreferredAttempted, res.MemoryOutcome())
	}
	for _, r := range seen {
		if r == RouteProxy {
			t.Fatalf("proxy attempted while disconnected: %v", seen)
		}
	}
}

// 429 on the remembered route still stops everything: no
// fallback routes are attempted.
func TestRouteMemory429NoFallback(t *testing.T) {
	noRetryDelay(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer srv.Close()
	var seen []SubscriptionRoute
	opts := SubscriptionFetchOptions{
		Timeout: 5 * time.Second, ProxyEnabled: true, ProxyPort: 2080,
		PreferredRoute: RouteProxy,
		clientForRoute: func(route SubscriptionRoute) (*http.Client, error) {
			seen = append(seen, route)
			return clientWithDial(dialToServer(srv)), nil
		},
	}
	_, err := FetchSubscriptionRouted("http://panel.example/sub", opts, acceptVless)
	if err == nil || ClassifySubscriptionError(err) != "http-429" {
		t.Fatalf("err = %v", err)
	}
	if len(seen) != 1 || seen[0] != RouteProxy {
		t.Fatalf("routes tried = %v, want [proxy] only (429 stops all)", seen)
	}
}
