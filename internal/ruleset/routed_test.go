package ruleset

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRoutesOrder(t *testing.T) {
	if got := Routes(true, 2080); len(got) != 2 || got[0] != RouteProxy || got[1] != RouteDirect {
		t.Fatalf("running routes = %v, want [proxy direct]", got)
	}
	if got := Routes(false, 2080); len(got) != 1 || got[0] != RouteDirect {
		t.Fatalf("disconnected routes = %v, want [direct]", got)
	}
	if got := Routes(true, 0); len(got) != 1 || got[0] != RouteDirect {
		t.Fatalf("no-port routes = %v, want [direct]", got)
	}
}

type failTransport struct{ err error }

func (f failTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, f.err
}

func TestDownloadRoutedProxyFirstAndFallback(t *testing.T) {
	body := makeSRS(3, []byte("routed-rules"))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(body)
	}))
	defer srv.Close()
	reset := errors.New("read tcp 172.19.0.1:56044->185.199.108.133:443: wsarecv: An existing connection was forcibly closed by the remote host.")

	// Engine running: proxy succeeds, direct never tried.
	dest := filepath.Join(t.TempDir(), "a.srs")
	var tried []Route
	route, err := DownloadRouted(srv.URL+"/geosite-cn.srs?token=SECRET", dest, Options{
		Timeout: 5 * time.Second,
		clientForRoute: func(r Route) *http.Client {
			tried = append(tried, r)
			if r == RouteDirect {
				return &http.Client{Transport: failTransport{reset}}
			}
			return srv.Client()
		},
	}, true, 2080)
	if err != nil || route != RouteProxy || len(tried) != 1 {
		t.Fatalf("proxy-first: route=%v err=%v tried=%v", route, err, tried)
	}

	// Proxy fails (reset), direct fallback succeeds.
	dest2 := filepath.Join(t.TempDir(), "b.srs")
	tried = nil
	route, err = DownloadRouted(srv.URL+"/geoip-cn.srs", dest2, Options{
		Timeout: 5 * time.Second,
		clientForRoute: func(r Route) *http.Client {
			tried = append(tried, r)
			if r == RouteProxy {
				return &http.Client{Transport: failTransport{reset}}
			}
			return srv.Client()
		},
	}, true, 2080)
	if err != nil || route != RouteDirect || len(tried) != 2 {
		t.Fatalf("fallback: route=%v err=%v tried=%v", route, err, tried)
	}

	// Disconnected: direct only, classified reset, old file kept,
	// no URL/IP/port/raw text in the error.
	dest3 := filepath.Join(t.TempDir(), "c.srs")
	if err := os.WriteFile(dest3, []byte("SRSold"), 0o600); err != nil {
		t.Fatal(err)
	}
	tried = nil
	route, err = DownloadRouted(srv.URL+"/ads.srs?token=SECRET", dest3, Options{
		Timeout: 5 * time.Second,
		clientForRoute: func(r Route) *http.Client {
			tried = append(tried, r)
			return &http.Client{Transport: failTransport{reset}}
		},
	}, false, 2080)
	if err == nil || route != RouteDirect || len(tried) != 1 {
		t.Fatalf("disconnected: route=%v err=%v tried=%v", route, err, tried)
	}
	if fe := Classify(err); fe.Category != "reset" || fe.Label != "连接被重置" {
		t.Fatalf("classify = %+v, want reset/连接被重置", fe)
	}
	for _, leak := range []string{"SECRET", "172.19.0.1", "185.199.108.133", "56044", "forcibly", "http"} {
		if strings.Contains(err.Error(), leak) {
			t.Fatalf("error leaks %q: %v", leak, err)
		}
	}
	if got, _ := os.ReadFile(dest3); string(got) != "SRSold" {
		t.Fatalf("old file not preserved: %q", got)
	}
}

func TestClassifyCategories(t *testing.T) {
	cases := []struct {
		err  error
		want string
	}{
		{&net.DNSError{IsNotFound: true}, "dns"},
		{fmt.Errorf("dial tcp: i/o timeout"), "network"}, // plain text stays network
		{errors.New("connection reset by peer"), "reset"},
		{&FetchError{Category: "http", Label: "HTTP 404 状态"}, "http"},
		{errors.New("something else"), "network"},
	}
	for _, c := range cases {
		if got := Classify(classifyNetErr(c.err, "raw.githubusercontent.com")); c.want != "http" && got.Category != c.want {
			t.Fatalf("classifyNetErr(%v) = %s, want %s", c.err, got.Category, c.want)
		}
		if got := Classify(c.err); c.want == "http" && got.Category != "http" {
			t.Fatalf("Classify(http) = %s", got.Category)
		}
	}
	// Timeout via a slow server.
	url := serve(t, func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(300 * time.Millisecond)
		_, _ = w.Write([]byte("SRSslow"))
	})
	err := Download(url, filepath.Join(t.TempDir(), "x.srs"), Options{Timeout: 30 * time.Millisecond})
	if fe := Classify(err); fe.Category != "timeout" {
		t.Fatalf("timeout classify = %+v err=%v", fe, err)
	}
}

func TestSummarizePartialSuccessNoLeaks(t *testing.T) {
	results := []Result{
		{Name: "geosite-cn", Route: RouteProxy},
		{Name: "geoip-cn", Route: RouteDirect, Err: &FetchError{Category: "reset", Label: "连接被重置", Host: "raw.githubusercontent.com"}},
		{Name: "ads", Route: RouteDirect, Err: &FetchError{Category: "http", Label: "HTTP 404 状态", Host: "raw.githubusercontent.com"}},
	}
	msg := Summarize(results, true)
	for _, want := range []string{"成功 1 个，失败 2 个", "geoip-cn（连接被重置）", "ads（HTTP 404 状态）", "已保留旧规则集"} {
		if !strings.Contains(msg, want) {
			t.Fatalf("summary missing %q: %s", want, msg)
		}
	}
	for _, leak := range []string{"http://", "https://", "raw.githubusercontent.com", "172.19", "forcibly", "token"} {
		if strings.Contains(msg, leak) {
			t.Fatalf("summary leaks %q: %s", leak, msg)
		}
	}
	if strings.Contains(msg, "连接代理后重试") {
		t.Fatalf("running summary must not carry reconnect hint: %s", msg)
	}
	msgOff := Summarize(results, false)
	if !strings.Contains(msgOff, "直连下载失败，可连接代理后重试") {
		t.Fatalf("disconnected summary missing hint: %s", msgOff)
	}
	if got := Summarize([]Result{{Name: "private", Route: RouteProxy}}, true); got != "规则集更新完成：成功 1 个，失败 0 个" {
		t.Fatalf("all-success summary = %q", got)
	}
}
