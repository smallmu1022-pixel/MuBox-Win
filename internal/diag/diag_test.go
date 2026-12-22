package diag

import (
	"encoding/binary"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// dnsResponse builds a wire response echoing the query with one A
// answer (compression pointer to the question name).
func dnsResponse(query []byte, ip [4]byte) []byte {
	resp := make([]byte, 0, len(query)+16)
	hdr := make([]byte, 12)
	copy(hdr, query[:12])
	hdr[2], hdr[3] = 0x81, 0x80 // QR+RD, RA, RCODE=0
	binary.BigEndian.PutUint16(hdr[6:8], 1)
	resp = append(resp, hdr...)
	resp = append(resp, query[12:]...) // question
	resp = append(resp, 0xc0, 0x0c)    // name pointer
	var tail [10]byte
	binary.BigEndian.PutUint16(tail[0:2], 1)   // A
	binary.BigEndian.PutUint16(tail[2:4], 1)   // IN
	binary.BigEndian.PutUint32(tail[4:8], 300) // TTL
	binary.BigEndian.PutUint16(tail[8:10], 4)
	resp = append(resp, tail[:]...)
	resp = append(resp, ip[:]...)
	return resp
}

func dohServer(t *testing.T, ip [4]byte) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost ||
			!strings.Contains(r.Header.Get("Content-Type"), "application/dns-message") {
			t.Errorf("probe must POST application/dns-message, got %s %q",
				r.Method, r.Header.Get("Content-Type"))
		}
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(dnsResponse(body, ip))
	}))
}

func TestProbeDoHSuccess(t *testing.T) {
	srv := dohServer(t, [4]byte{93, 184, 216, 34})
	defer srv.Close()
	answers, latency, err := ProbeDoH(nil, srv.URL+"/dns-query", 2*time.Second)
	if err != nil {
		t.Fatalf("ProbeDoH: %v", err)
	}
	if len(answers) != 1 || answers[0] != "93.184.216.34" {
		t.Fatalf("answers = %v", answers)
	}
	if latency < 0 {
		t.Fatalf("latency = %d", latency)
	}
}

func TestProbeDoHFailures(t *testing.T) {
	// HTTP 500 must fail, not fake-pass.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	}))
	defer srv.Close()
	if _, _, err := ProbeDoH(nil, srv.URL, 2*time.Second); err == nil ||
		!strings.Contains(err.Error(), "500") {
		t.Fatalf("500 probe err = %v", err)
	}
	// Garbage body must fail.
	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("not dns"))
	}))
	defer srv2.Close()
	if _, _, err := ProbeDoH(nil, srv2.URL, 2*time.Second); err == nil {
		t.Fatal("garbage probe must fail")
	}
	// Slow server + short timeout must fail.
	srv3 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(600 * time.Millisecond)
		_, _ = w.Write(dnsResponse(BuildDNSQuery("example.com", 1), [4]byte{1, 2, 3, 4}))
	}))
	defer srv3.Close()
	if _, _, err := ProbeDoH(nil, srv3.URL, 100*time.Millisecond); err == nil {
		t.Fatal("slow probe must time out")
	}
	// Invalid URL rejected before any network.
	if _, _, err := ProbeDoH(nil, "http://8.8.8.8/dns-query", time.Second); err == nil {
		t.Fatal("plain http non-loopback DoH must be rejected")
	}
}

func TestResolveEffectiveRemoteDNS(t *testing.T) {
	ok := func(string) error { return nil }
	fail := func(string) error { return fmt.Errorf("timeout") }

	// Disabled: primary, no probe, backup never validated.
	probed := false
	eff, switched, err := ResolveEffectiveRemoteDNS("https://1.1.1.1/dns-query", "not a url", false,
		func(string) error { probed = true; return nil })
	if err != nil || eff != "https://1.1.1.1/dns-query" || switched || probed {
		t.Fatalf("disabled: %q %v %v probed=%v", eff, switched, err, probed)
	}
	// Enabled + invalid backup: explicit error.
	if _, _, err := ResolveEffectiveRemoteDNS("https://1.1.1.1/dns-query", "ftp://x", true, ok); err == nil ||
		!strings.Contains(err.Error(), "备用 DNS 地址不合法") {
		t.Fatalf("invalid backup err = %v", err)
	}
	// Primary healthy: stay.
	eff, switched, err = ResolveEffectiveRemoteDNS("https://1.1.1.1/dns-query",
		"https://8.8.8.8/dns-query", true, ok)
	if err != nil || switched || eff != "https://1.1.1.1/dns-query" {
		t.Fatalf("primary ok: %q %v %v", eff, switched, err)
	}
	// Primary fails, backup ok: switch.
	eff, switched, err = ResolveEffectiveRemoteDNS("https://1.1.1.1/dns-query",
		"https://8.8.8.8/dns-query", true,
		func(u string) error {
			if strings.Contains(u, "1.1.1.1") {
				return fmt.Errorf("blocked")
			}
			return nil
		})
	if err != nil || !switched || eff != "https://8.8.8.8/dns-query" {
		t.Fatalf("switch: %q %v %v", eff, switched, err)
	}
	// Both fail: do not block the connection (direct may be blocked
	// while the proxy path works); keep primary and warn.
	eff, switched, warning, err := ResolveEffectiveRemoteDNSWithWarning(
		"https://1.1.1.1/dns-query", "https://8.8.8.8/dns-query", true, fail)
	if err != nil || switched || eff != "https://1.1.1.1/dns-query" ||
		!strings.Contains(warning, "备用 DNS 探测失败") ||
		!strings.Contains(warning, "经代理连接") {
		t.Fatalf("both fail: %q %v warning=%q err=%v", eff, switched, warning, err)
	}
}

func TestFetchSubscriptionTimeout(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(800 * time.Millisecond)
		_, _ = w.Write([]byte("vless://x"))
	}))
	defer srv.Close()
	_, _, err := FetchSubscriptionBody(srv.URL, 200*time.Millisecond, "MuBox-Win/0.2")
	if err == nil || !strings.Contains(err.Error(), "超时") ||
		!strings.Contains(err.Error(), "0.2 秒") {
		t.Fatalf("timeout err = %v", err)
	}
	// Fast server succeeds and header passes through.
	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("User-Agent") != "MuBox-Win/0.2" {
			t.Errorf("UA = %q", r.Header.Get("User-Agent"))
		}
		w.Header().Set("subscription-userinfo", "upload=1; download=2; total=3")
		_, _ = w.Write([]byte("body"))
	}))
	defer srv2.Close()
	body, header, err := FetchSubscriptionBody(srv2.URL, 5*time.Second, "MuBox-Win/0.2")
	if err != nil || string(body) != "body" ||
		header.Get("subscription-userinfo") == "" {
		t.Fatalf("fast fetch: %q %v %v", body, header, err)
	}
}

func TestCompareVersions(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"v0.2.0", "0.2.0", 0},
		{"0.2.1", "0.2.0", 1},
		{"0.2.0", "0.10.0", -1}, // numeric, not lexicographic
		{"1.0", "1.0.0", 0},
		{"1.0.0", "1.0.0-beta.1", 1},
		{"1.0.0-beta.2", "1.0.0-beta.10", -1},
		{"1.0.0+build5", "1.0.0", 0},
		{"2.0.0", "1.9.9", 1},
	}
	for _, c := range cases {
		got, err := CompareVersions(c.a, c.b)
		if err != nil || got != c.want {
			t.Errorf("CompareVersions(%q,%q) = %d, %v; want %d", c.a, c.b, got, err, c.want)
		}
	}
	if _, err := CompareVersions("abc", "1.0.0"); err == nil {
		t.Error("invalid version must error")
	}
	if !HasUpdate("0.2.0", "v0.3.0") || HasUpdate("0.2.0", "0.2.0") ||
		HasUpdate("0.2.0", "garbage") {
		t.Error("HasUpdate semantics broken")
	}
}

func TestCheckUpdate(t *testing.T) {
	// 404: no formal release yet, current version shown honestly.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("User-Agent") != "MuBox-Win/0.2.0" {
			t.Errorf("UA = %q", r.Header.Get("User-Agent"))
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()
	res := CheckUpdate(nil, srv.URL, "0.2.0")
	if res.HasUpdate || res.CurrentVersion != "0.2.0" ||
		!strings.Contains(res.Message, "暂无正式发布") {
		t.Fatalf("404 result = %+v", res)
	}
	// Newer release.
	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"tag_name":"v0.3.0","html_url":"https://example.com/r"}`))
	}))
	defer srv2.Close()
	res = CheckUpdate(nil, srv2.URL, "0.2.0")
	if !res.HasUpdate || res.LatestVersion != "0.3.0" || res.ReleaseURL != "https://example.com/r" {
		t.Fatalf("newer result = %+v", res)
	}
	// Same version: no update.
	res = CheckUpdate(nil, srv2.URL, "0.3.0")
	if res.HasUpdate || !strings.Contains(res.Message, "已是最新") {
		t.Fatalf("same result = %+v", res)
	}
	// Server error: reported, never "already latest".
	srv3 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "x", http.StatusBadGateway)
	}))
	defer srv3.Close()
	res = CheckUpdate(nil, srv3.URL, "0.2.0")
	if res.HasUpdate || !strings.Contains(res.Message, "检查更新失败") {
		t.Fatalf("502 result = %+v", res)
	}
}

func TestRouteTest(t *testing.T) {
	smart := RouteInput{
		Mode: "smart", DefaultRule: "proxy", BypassLAN: true,
		DirectProcesses:        []string{"wechat.exe"},
		ProcessExits:           []ProcessExitRef{{Process: "chrome.exe", NodeName: "UK-Vision"}},
		ExcludeSystemProcesses: true, GeositeCNEnabled: true,
		SystemProcesses: []string{"svchost.exe", "lsass.exe", "system"},
		ExitNodeName:    "HK-03",
	}
	cases := []struct {
		in               RouteInput
		target, process  string
		action, outbound string
	}{
		{smart, "example.com", "WeChat.exe", "direct", "direct（直连）"},
		{smart, "example.com", `C:\Program Files\Chrome\chrome.exe`, "proxy", "UK-Vision"},
		{smart, "example.com", "svchost.exe", "direct", "direct（直连）"},
		{smart, "www.baidu.cn", "", "direct", "direct（直连）"},
		{smart, "192.168.1.1", "", "direct", "direct（直连）"},
		{smart, "https://example.com:8443/path", "", "proxy", "HK-03"},
		{smart, "8.8.8.8", "", "proxy", "HK-03"},
	}
	for _, c := range cases {
		got := RouteTest(c.in, c.target, c.process)
		if got.Action != c.action || got.Outbound != c.outbound {
			t.Errorf("RouteTest(%q,%q) = %s/%s (%s), want %s/%s",
				c.target, c.process, got.Action, got.Outbound, got.Rule, c.action, c.outbound)
		}
	}
	// geosite-cn disabled: .cn falls to default.
	noCN := smart
	noCN.GeositeCNEnabled = false
	if got := RouteTest(noCN, "www.baidu.cn", ""); got.Action != "proxy" {
		t.Errorf("cn disabled = %+v", got)
	}
	// Exclude-system off: svchost falls to default proxy.
	noExcl := smart
	noExcl.ExcludeSystemProcesses = false
	if got := RouteTest(noExcl, "example.com", "svchost.exe"); got.Action != "proxy" {
		t.Errorf("exclude off = %+v", got)
	}
	// Default reject.
	rej := smart
	rej.DefaultRule = "reject"
	if got := RouteTest(rej, "example.com", ""); got.Action != "reject" {
		t.Errorf("default reject = %+v", got)
	}
	// Global: everything proxy except private; process rules inert.
	global := smart
	global.Mode = "global"
	if got := RouteTest(global, "www.baidu.cn", "wechat.exe"); got.Action != "proxy" ||
		!strings.Contains(got.Detail, "智能分流") {
		t.Errorf("global = %+v", got)
	}
	if got := RouteTest(global, "10.0.0.5", ""); got.Action != "direct" {
		t.Errorf("global private = %+v", got)
	}
	if got := RouteTest(global, "example.com", "svchost.exe"); got.Action != "direct" {
		t.Errorf("global system process = %+v", got)
	}
	global.BypassLAN = false
	if got := RouteTest(global, "10.0.0.5", ""); got.Action != "proxy" {
		t.Errorf("global no-bypass = %+v", got)
	}
	// Empty target is an explicit input error.
	if got := RouteTest(smart, "  ", ""); got.Action != "reject" {
		t.Errorf("empty = %+v", got)
	}
}

func TestLeakVerdict(t *testing.T) {
	if v := LeakVerdict(false, "", []string{"1.2.3.4"}, ""); !strings.Contains(v, "未连接") {
		t.Errorf("disconnected verdict = %q", v)
	}
	if v := LeakVerdict(true, "5.6.7.8", []string{"5.6.7.8"}, ""); !strings.Contains(v, "未见 DNS 泄露") {
		t.Errorf("match verdict = %q", v)
	}
	if v := LeakVerdict(true, "5.6.7.8", []string{"9.9.9.9"}, ""); !strings.Contains(v, "泄露风险") {
		t.Errorf("mismatch verdict = %q", v)
	}
	if v := LeakVerdict(true, "", []string{"9.9.9.9"}, ""); !strings.Contains(v, "无法判定") {
		t.Errorf("no exit verdict = %q", v)
	}
	if v := LeakVerdict(true, "5.6.7.8", nil, "timeout"); !strings.Contains(v, "无法判定") {
		t.Errorf("error verdict = %q", v)
	}
}

func TestParseDNSAnswersTXT(t *testing.T) {
	// Hand-built response: one TXT answer "1.2.3.4".
	q := BuildDNSQuery("whoami.akamai.net", 16)
	resp := make([]byte, 0, len(q)+32)
	hdr := make([]byte, 12)
	copy(hdr, q[:12])
	hdr[2], hdr[3] = 0x81, 0x80
	binary.BigEndian.PutUint16(hdr[6:8], 1)
	resp = append(resp, hdr...)
	resp = append(resp, q[12:]...)
	resp = append(resp, 0xc0, 0x0c)
	txt := "1.2.3.4"
	var tail [10]byte
	binary.BigEndian.PutUint16(tail[0:2], 16)
	binary.BigEndian.PutUint16(tail[2:4], 1)
	binary.BigEndian.PutUint16(tail[8:10], uint16(len(txt)+1))
	resp = append(resp, tail[:]...)
	resp = append(resp, byte(len(txt)))
	resp = append(resp, txt...)
	answers, err := ParseDNSAnswers(resp)
	if err != nil || len(answers) != 1 || answers[0] != txt {
		t.Fatalf("TXT answers = %v, %v", answers, err)
	}
	// RCODE=3 (NXDOMAIN) is an error.
	resp[3] = 0x83
	if _, err := ParseDNSAnswers(resp); err == nil {
		t.Fatal("NXDOMAIN must error")
	}
}

// Probes run concurrently: two 300ms probes must finish well under
// the 600ms serial time (connect-speed fix).
func TestResolveEffectiveRemoteDNSParallelProbe(t *testing.T) {
	start := time.Now()
	_, _, warning, err := ResolveEffectiveRemoteDNSWithWarning(
		"https://1.1.1.1/dns-query", "https://8.8.8.8/dns-query", true,
		func(string) error { time.Sleep(300 * time.Millisecond); return fmt.Errorf("timeout") })
	if err != nil || warning == "" {
		t.Fatalf("both-fail must warn not error: warning=%q err=%v", warning, err)
	}
	if elapsed := time.Since(start); elapsed > 550*time.Millisecond {
		t.Fatalf("probes appear serial: %v", elapsed)
	}
}
