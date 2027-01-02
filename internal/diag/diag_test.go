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
		!strings.Contains(warning, "DNS 直连探测未通") ||
		!strings.Contains(warning, "经代理连接") {
		t.Fatalf("both fail: %q %v warning=%q err=%v", eff, switched, warning, err)
	}
}

func TestDNSProbeCacheValid(t *testing.T) {
	now := time.Now()
	if DNSProbeCacheValid(time.Time{}, now) {
		t.Fatal("zero time must not be valid")
	}
	if !DNSProbeCacheValid(now.Add(-29*time.Minute), now) {
		t.Fatal("29m verdict must be reused (no re-probe wait/log spam)")
	}
	if DNSProbeCacheValid(now.Add(-31*time.Minute), now) {
		t.Fatal("31m verdict must expire and re-probe")
	}
	if DNSProbeCacheValid(now.Add(time.Minute), now) {
		t.Fatal("future verdict must not be valid")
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
		!strings.Contains(err.Error(), "约0.2秒") {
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
		// Preview BetaN ordering (Liu 2026-12-25): previews sit on
		// the current formal base and must not consume a formal
		// number: 1.0.2 < 1.0.2Beta1 < 1.0.2Beta2 < 1.0.3.
		{"1.0.2", "1.0.2Beta1", -1},
		{"1.0.2Beta1", "1.0.2", 1},
		{"1.0.2Beta1", "1.0.2Beta2", -1},
		{"1.0.2Beta2", "1.0.2Beta10", -1}, // numeric, not lexicographic
		{"1.0.2Beta9", "1.0.3", -1},
		{"v1.0.2Beta1", "1.0.2beta1", 0}, // case-insensitive suffix
		{"1.0.3Beta1", "1.0.3", 1},       // next cycle: preview above its base formal
		{"1.0.3Beta1", "1.0.4", -1},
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
	for _, bad := range []string{"1.0.2Beta", "1.0.2Beta0", "1.0.2Beta01", "1.0.2BetaX"} {
		if _, err := CompareVersions(bad, "1.0.2"); err == nil {
			t.Errorf("invalid preview version %q must error", bad)
		}
	}
	if got := NormalizeVersion("v1.0.2beta1"); got != "1.0.2Beta1" {
		t.Errorf("NormalizeVersion beta case = %q, want 1.0.2Beta1", got)
	}
	if !IsPreviewVersion("1.0.2Beta1") || IsPreviewVersion("1.0.3") || IsPreviewVersion("dev") {
		t.Error("IsPreviewVersion semantics broken")
	}
	// The full preview ladder in one chain.
	ladder := []string{"1.0.2", "1.0.2Beta1", "1.0.2Beta2", "1.0.3"}
	for i := 0; i+1 < len(ladder); i++ {
		if cmp, err := CompareVersions(ladder[i], ladder[i+1]); err != nil || cmp != -1 {
			t.Errorf("ladder %s < %s: cmp=%d err=%v", ladder[i], ladder[i+1], cmp, err)
		}
		if !HasUpdate(ladder[i], ladder[i+1]) {
			t.Errorf("HasUpdate(%s, %s) = false, want true", ladder[i], ladder[i+1])
		}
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
	// Same version: no update, one plain sentence, no stale links.
	res = CheckUpdate(nil, srv2.URL, "0.3.0")
	if res.HasUpdate || res.Message != "已是最新版本 v0.3.0" || res.ReleaseURL != "" || res.DownloadURL != "" {
		t.Fatalf("same result = %+v", res)
	}
	// Current ahead of latest formal (preview build, Liu 1.0.4 vs
	// formal 1.0.2 screenshot): say so plainly, never "already
	// latest" beside a lower latest version, no old release link.
	res = CheckUpdate(nil, srv2.URL, "0.4.0")
	if res.HasUpdate || res.Message != "当前版本 v0.4.0，高于线上最新正式版 v0.3.0，无需更新" ||
		res.ReleaseURL != "" || res.DownloadURL != "" {
		t.Fatalf("ahead result = %+v", res)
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

func TestCheckUpdateVersionJSONFirst(t *testing.T) {
	// version.json wins over API; newer version carries notes+download.
	vj := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"version":"1.1.0","notes":"新功能","downloadUrl":"https://example.com/MuBox-Slim-Setup.exe","releaseUrl":"https://example.com/r"}`))
	}))
	defer vj.Close()
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("API must not be queried when version.json succeeds")
	}))
	defer api.Close()
	res := CheckUpdateWithFallback(nil, vj.URL, api.URL, "1.0.0")
	if !res.HasUpdate || res.LatestVersion != "1.1.0" || res.Notes != "新功能" ||
		res.DownloadURL != "https://example.com/MuBox-Slim-Setup.exe" {
		t.Fatalf("version.json result = %+v", res)
	}
	// Equal version: no update, no popup.
	res = CheckUpdateWithFallback(nil, vj.URL, api.URL, "1.1.0")
	if res.HasUpdate || res.Message != "已是最新版本 v1.1.0" || res.DownloadURL != "" {
		t.Fatalf("equal version must not claim update: %+v", res)
	}
	// Ahead via version.json: same plain wording, links cleared.
	res = CheckUpdateWithFallback(nil, vj.URL, api.URL, "1.2.0")
	if res.HasUpdate || res.Message != "当前版本 v1.2.0，高于线上最新正式版 v1.1.0，无需更新" ||
		res.ReleaseURL != "" || res.DownloadURL != "" {
		t.Fatalf("ahead via version.json = %+v", res)
	}
	// version.json missing (404): anonymous API fallback with asset URL.
	vj404 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	}))
	defer vj404.Close()
	api2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"tag_name":"v1.2.0","html_url":"https://example.com/r2","body":"说明","assets":[{"name":"MuBox-Slim-Setup.exe","browser_download_url":"https://example.com/setup.exe"}]}`))
	}))
	defer api2.Close()
	res = CheckUpdateWithFallback(nil, vj404.URL, api2.URL, "1.0.0")
	if !res.HasUpdate || res.LatestVersion != "1.2.0" || res.Notes != "说明" ||
		res.DownloadURL != "https://example.com/setup.exe" {
		t.Fatalf("api fallback result = %+v", res)
	}
	// Preview verdicts (Liu 2026-12-25): Beta1 on formal base 1.0.2
	// checking online formal 1.0.2 is a preview notice, never
	// "already latest", and carries no download/release links.
	vj102 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"version":"1.0.2","downloadUrl":"https://example.com/MuBox-Slim-Setup.exe","releaseUrl":"https://example.com/r102"}`))
	}))
	defer vj102.Close()
	res = CheckUpdateWithFallback(nil, vj102.URL, api.URL, "1.0.2Beta1")
	if res.HasUpdate || res.Message != "当前为预览版 v1.0.2Beta1，线上最新正式版 v1.0.2" ||
		res.CurrentVersion != "1.0.2Beta1" || res.LatestVersion != "1.0.2" ||
		res.ReleaseURL != "" || res.DownloadURL != "" {
		t.Fatalf("preview vs base formal = %+v", res)
	}
	// Once formal 1.0.3 ships, the same Beta1 sees a real update
	// with the download link kept.
	vj103 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"version":"1.0.3","downloadUrl":"https://example.com/MuBox-Slim-Setup.exe","releaseUrl":"https://example.com/r103"}`))
	}))
	defer vj103.Close()
	res = CheckUpdateWithFallback(nil, vj103.URL, api.URL, "1.0.2beta1")
	if !res.HasUpdate || res.Message != "有新版本 v1.0.3（当前 v1.0.2Beta1）" ||
		res.DownloadURL != "https://example.com/MuBox-Slim-Setup.exe" ||
		res.ReleaseURL != "https://example.com/r103" {
		t.Fatalf("preview vs next formal = %+v", res)
	}
	// Formal 1.0.3 checking online 1.0.3: already latest.
	res = CheckUpdateWithFallback(nil, vj103.URL, api.URL, "1.0.3")
	if res.HasUpdate || res.Message != "已是最新版本 v1.0.3" || res.DownloadURL != "" {
		t.Fatalf("formal vs same formal = %+v", res)
	}
}

func TestRouteTest(t *testing.T) {
	smart := RouteInput{
		Mode: "smart", DefaultRule: "proxy", BypassLAN: true,
		DirectProcesses:  []string{"wechat.exe"},
		ProcessExits:     []ProcessExitRef{{Process: "chrome.exe", NodeName: "UK-Vision"}},
		GeositeCNEnabled: true,
		ExitNodeName:     "HK-03",
	}
	cases := []struct {
		in               RouteInput
		target, process  string
		action, outbound string
	}{
		{smart, "example.com", "WeChat.exe", "direct", "direct（直连）"},
		{smart, "example.com", `C:\Program Files\Chrome\chrome.exe`, "proxy", "UK-Vision"},
		{smart, "example.com", "svchost.exe", "proxy", "HK-03"},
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
	if got := RouteTest(global, "example.com", "svchost.exe"); got.Action != "proxy" {
		t.Errorf("global system process (exclusion removed) = %+v", got)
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

// ---------- multi-whoami leak detection ----------

func TestDefaultWhoamiServices(t *testing.T) {
	svcs := DefaultWhoamiServices()
	if len(svcs) != 4 {
		t.Fatalf("services = %d, want 4", len(svcs))
	}
	want := []struct {
		name, server string
		qtype, class uint16
	}{
		{"whoami.akamai.net", "", QTypeTXT, QClassIN},
		{"o-o.myaddr.l.google.com", "", QTypeTXT, QClassIN},
		{"whoami.cloudflare", "1.1.1.1:53", QTypeTXT, QClassCH},
		{"myip.opendns.com", "208.67.222.222:53", QTypeA, QClassIN},
	}
	for i, w := range want {
		s := svcs[i]
		if s.QueryName != w.name || s.Server != w.server ||
			s.QType != w.qtype || s.QClass != w.class {
			t.Errorf("service %d = %+v, want %+v", i, s, w)
		}
	}
	// Direct queries must be labelled as bypassing the system resolver.
	if !strings.Contains(svcs[2].ServerLabel(), "直查") ||
		!strings.Contains(svcs[0].ServerLabel(), "系统解析器") {
		t.Errorf("labels: %q / %q", svcs[0].ServerLabel(), svcs[2].ServerLabel())
	}
}

// Akamai (the old single probe) fails, a backup succeeds with the
// exit IP: measured no-leak, not "无法判定".
func TestWhoamiBackupSuccessNoLeak(t *testing.T) {
	transport := func(_ context.Context, svc WhoamiService) ([]string, error) {
		switch svc.QueryName {
		case "whoami.akamai.net":
			return nil, fmt.Errorf("server misbehaving")
		case "o-o.myaddr.l.google.com":
			return []string{"5.6.7.8"}, nil
		default:
			return nil, fmt.Errorf("timeout")
		}
	}
	checks := ProbeWhoami(context.Background(), nil, transport, time.Second)
	if len(checks) != 4 || checks[0].Error == "" || checks[1].Error != "" {
		t.Fatalf("checks = %+v", checks)
	}
	got := AssessLeak(LeakEvidence{Connected: true, ExitIP: "5.6.7.8", Whoami: checks})
	if got.Level != "no-leak" || !strings.Contains(got.Verdict, "未见 DNS 泄露") ||
		!strings.Contains(got.Verdict, "Google whoami") {
		t.Fatalf("assessment = %+v", got)
	}
	// The merged single-check shape upgrades legacy LeakVerdict too.
	merged := MergeWhoamiChecks(checks)
	if merged.Error != "" || len(merged.Answers) != 1 || merged.Answers[0] != "5.6.7.8" {
		t.Fatalf("merged = %+v", merged)
	}
	if v := LeakVerdict(true, "5.6.7.8", merged.Answers, merged.Error); !strings.Contains(v, "未见 DNS 泄露") {
		t.Fatalf("legacy verdict = %q", v)
	}
}

// Every measured egress differs from the exit IP: leak risk, even
// with DoH/TUN evidence present (evidence never overrides a
// measurement).
func TestWhoamiMismatchLeakRisk(t *testing.T) {
	checks := []DNSCheck{
		{Name: "Akamai whoami", Answers: []string{"9.9.9.9"}},
		{Name: "Google whoami", Error: "timeout"},
		{Name: "OpenDNS myip", Answers: []string{"9.9.9.10"}},
	}
	got := AssessLeak(LeakEvidence{
		Connected: true, ExitIP: "5.6.7.8", Whoami: checks,
		DoHOK: true, SystemViaTUN: true,
	})
	if got.Level != "leak-risk" || !strings.Contains(got.Verdict, "泄露风险") ||
		!strings.Contains(got.Verdict, "9.9.9.9") {
		t.Fatalf("assessment = %+v", got)
	}
	// One match among mismatches is still a measured no-leak, with
	// the differing egress disclosed rather than hidden.
	checks[2].Answers = []string{"5.6.7.8"}
	got = AssessLeak(LeakEvidence{Connected: true, ExitIP: "5.6.7.8", Whoami: checks})
	if got.Level != "no-leak" || !strings.Contains(got.Verdict, "9.9.9.9") {
		t.Fatalf("mixed assessment = %+v", got)
	}
}

// All whoami fail: with DoH healthy + system DNS via TUN the
// verdict is a labelled inference; without that evidence it stays
// inconclusive. Neither may claim a measured no-leak.
func TestWhoamiAllFailVerdicts(t *testing.T) {
	checks := []DNSCheck{
		{Name: "Akamai whoami", Error: "timeout"},
		{Name: "Google whoami", Error: "timeout"},
		{Name: "Cloudflare whoami", Error: "i/o timeout"},
		{Name: "OpenDNS myip", Answers: []string{"not-an-ip"}},
	}
	ev := AssessLeak(LeakEvidence{
		Connected: true, ExitIP: "5.6.7.8", Whoami: checks,
		DoHOK: true, SystemViaTUN: true,
	})
	if ev.Level != "evidence-no-leak" ||
		!strings.Contains(ev.Verdict, "无法直接判定") ||
		!strings.Contains(ev.Verdict, "推断") ||
		!strings.Contains(ev.Verdict, "不是 whoami 实测") ||
		strings.Contains(ev.Verdict, "未见 DNS 泄露") {
		t.Fatalf("evidence assessment = %+v", ev)
	}
	for _, tc := range []LeakEvidence{
		{Connected: true, ExitIP: "5.6.7.8", Whoami: checks},
		{Connected: true, ExitIP: "5.6.7.8", Whoami: checks, DoHOK: true},
		{Connected: true, ExitIP: "5.6.7.8", Whoami: checks, SystemViaTUN: true},
	} {
		got := AssessLeak(tc)
		if got.Level != "inconclusive" || !strings.Contains(got.Verdict, "无法判定") ||
			!strings.Contains(got.Verdict, "Akamai whoami") {
			t.Fatalf("inconclusive assessment = %+v (evidence %+v)", got, tc)
		}
	}
	// Merged all-fail check names every failure for the legacy path.
	merged := MergeWhoamiChecks(checks)
	if merged.Error == "" || !strings.Contains(merged.Error, "Cloudflare whoami") ||
		len(merged.Answers) != 0 {
		t.Fatalf("merged all-fail = %+v", merged)
	}
	if v := LeakVerdict(true, "5.6.7.8", merged.Answers, merged.Error); !strings.Contains(v, "无法判定") {
		t.Fatalf("legacy all-fail verdict = %q", v)
	}
	// Disconnected / missing exit IP stay honest.
	if got := AssessLeak(LeakEvidence{Whoami: checks}); got.Level != "disconnected" {
		t.Fatalf("disconnected = %+v", got)
	}
	if got := AssessLeak(LeakEvidence{Connected: true, Whoami: []DNSCheck{
		{Name: "Akamai whoami", Answers: []string{"9.9.9.9"}},
	}}); got.Level != "inconclusive" || !strings.Contains(got.Verdict, "未取得出口 IP") {
		t.Fatalf("no exit = %+v", got)
	}
}

func TestExtractIPs(t *testing.T) {
	got := ExtractIPs([]string{`"5.6.7.8"`, "egress 5.6.7.8, also 2001:db8::1", "no ip here"})
	want := []string{"5.6.7.8", "2001:db8::1"}
	if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("ExtractIPs = %v, want %v", got, want)
	}
	if ips := ExtractIPs(nil); len(ips) != 0 {
		t.Fatalf("ExtractIPs(nil) = %v", ips)
	}
}

// CH class must land in the wire query, and ParseDNSAnswers must
// read the TXT answer back (whoami.cloudflare path).
func TestBuildDNSQueryClassCH(t *testing.T) {
	q := BuildDNSQueryClass("whoami.cloudflare", QTypeTXT, QClassCH)
	if got := binary.BigEndian.Uint16(q[len(q)-4 : len(q)-2]); got != QTypeTXT {
		t.Fatalf("qtype = %d", got)
	}
	if got := binary.BigEndian.Uint16(q[len(q)-2:]); got != QClassCH {
		t.Fatalf("qclass = %d, want CH", got)
	}
	if q2 := BuildDNSQuery("example.com", QTypeA); binary.BigEndian.Uint16(q2[len(q2)-2:]) != QClassIN {
		t.Fatal("BuildDNSQuery must stay class IN")
	}
}

// The direct-query wire exchange over net.Pipe (real UDP is
// blocked in some sandboxes; the dial itself is a thin wrapper):
// A answer (OpenDNS shape), CH TXT answer (Cloudflare shape), and
// a garbage responder failing honestly.
func TestExchangeWhoamiQuery(t *testing.T) {
	serve := func(t *testing.T, garbage bool) net.Conn {
		t.Helper()
		client, server := net.Pipe()
		go func() {
			defer server.Close()
			buf := make([]byte, 2048)
			n, err := server.Read(buf)
			if err != nil {
				return
			}
			if garbage {
				_, _ = server.Write([]byte("not dns at all....."))
				return
			}
			query := append([]byte(nil), buf[:n]...)
			qtype := binary.BigEndian.Uint16(query[len(query)-4 : len(query)-2])
			qclass := binary.BigEndian.Uint16(query[len(query)-2:])
			var resp []byte
			if qtype == QTypeTXT {
				if qclass != QClassCH {
					t.Errorf("cloudflare query qclass = %d, want CH", qclass)
				}
				resp = txtResponse(query, "5.6.7.8")
			} else {
				resp = dnsResponse(query, [4]byte{5, 6, 7, 8})
			}
			_, _ = server.Write(resp)
		}()
		return client
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	for _, svc := range []WhoamiService{
		{Name: "OpenDNS myip", QueryName: "myip.opendns.com",
			QType: QTypeA, QClass: QClassIN, Server: "208.67.222.222:53"},
		{Name: "Cloudflare whoami", QueryName: "whoami.cloudflare",
			QType: QTypeTXT, QClass: QClassCH, Server: "1.1.1.1:53"},
	} {
		conn := serve(t, false)
		answers, err := exchangeWhoamiQuery(ctx, conn, svc, svc.QClass)
		_ = conn.Close()
		if err != nil || len(answers) != 1 || answers[0] != "5.6.7.8" {
			t.Errorf("%s answers = %v, err = %v", svc.Name, answers, err)
		}
	}
	conn := serve(t, true)
	if _, err := exchangeWhoamiQuery(ctx, conn, WhoamiService{
		QueryName: "myip.opendns.com", QType: QTypeA, Server: "x:53",
	}, QClassIN); err == nil || !strings.Contains(err.Error(), "不是有效的 DNS 响应") {
		t.Errorf("garbage response err = %v", err)
	}
	_ = conn.Close()
	// CH via the system resolver is impossible and must say so.
	if _, err := DefaultWhoamiTransport(ctx, WhoamiService{
		QueryName: "whoami.cloudflare", QType: QTypeTXT, QClass: QClassCH,
	}); err == nil || !strings.Contains(err.Error(), "系统解析器不支持") {
		t.Errorf("CH via system resolver err = %v", err)
	}
}

func txtResponse(query []byte, txt string) []byte {
	resp := make([]byte, 0, len(query)+32)
	hdr := make([]byte, 12)
	copy(hdr, query[:12])
	hdr[2], hdr[3] = 0x81, 0x80
	binary.BigEndian.PutUint16(hdr[6:8], 1)
	resp = append(resp, hdr...)
	resp = append(resp, query[12:]...)
	resp = append(resp, 0xc0, 0x0c)
	var tail [10]byte
	binary.BigEndian.PutUint16(tail[0:2], QTypeTXT)
	binary.BigEndian.PutUint16(tail[2:4], QClassCH)
	binary.BigEndian.PutUint16(tail[8:10], uint16(len(txt)+1))
	resp = append(resp, tail[:]...)
	resp = append(resp, byte(len(txt)))
	resp = append(resp, txt...)
	return resp
}

// Probes run concurrently, keep input order, and a transport that
// ignores ctx still times out instead of hanging the verdict.
func TestProbeWhoamiConcurrentAndTimeout(t *testing.T) {
	transport := func(ctx context.Context, svc WhoamiService) ([]string, error) {
		if svc.QueryName == "whoami.akamai.net" {
			time.Sleep(2 * time.Second) // ignores ctx on purpose
			return []string{"1.1.1.1"}, nil
		}
		time.Sleep(300 * time.Millisecond)
		return []string{"5.6.7.8"}, nil
	}
	start := time.Now()
	checks := ProbeWhoami(context.Background(), nil, transport, 500*time.Millisecond)
	elapsed := time.Since(start)
	if elapsed > 1200*time.Millisecond {
		t.Fatalf("probes appear serial or hung: %v", elapsed)
	}
	if checks[0].Name != "Akamai whoami" || !strings.Contains(checks[0].Error, "超时") {
		t.Fatalf("akamai check = %+v", checks[0])
	}
	if checks[1].Error != "" || checks[1].Answers[0] != "5.6.7.8" {
		t.Fatalf("google check = %+v", checks[1])
	}
}

// Beta3 on formal base 1.0.3: online 1.0.3 is a preview notice
// (no update, no download link); online 1.0.4 is a real update
// with the download link kept — Beta upgrades to formal.
func TestCheckUpdateBeta3ToFormal(t *testing.T) {
	mk := func(version string) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(`{"version":"` + version + `","downloadUrl":"https://example.com/MuBox-Slim-Setup.exe","releaseUrl":"https://example.com/r"}`))
		}))
	}
	v103 := mk("1.0.3")
	defer v103.Close()
	res := CheckUpdateWithFallback(nil, v103.URL, v103.URL, "1.0.3Beta3")
	if res.HasUpdate || res.DownloadURL != "" ||
		res.Message != "当前为预览版 v1.0.3Beta3，线上最新正式版 v1.0.3" {
		t.Fatalf("Beta3 vs 1.0.3 = %+v", res)
	}
	v104 := mk("1.0.4")
	defer v104.Close()
	res = CheckUpdateWithFallback(nil, v104.URL, v104.URL, "1.0.3Beta3")
	if !res.HasUpdate || res.DownloadURL == "" || res.LatestVersion != "1.0.4" {
		t.Fatalf("Beta3 vs 1.0.4 = %+v", res)
	}
	if cmp, _ := CompareVersions("1.0.3", "1.0.3Beta3"); cmp >= 0 {
		t.Fatalf("1.0.3 must rank below 1.0.3Beta3, cmp=%d", cmp)
	}
	if cmp, _ := CompareVersions("1.0.3Beta3", "1.0.4"); cmp >= 0 {
		t.Fatalf("1.0.3Beta3 must rank below 1.0.4, cmp=%d", cmp)
	}
}

// version.json sha256 is carried through (normalised); a
// malformed digest is dropped, never half-trusted.
func TestCheckUpdateVersionJSONSHA256(t *testing.T) {
	good := strings.Repeat("ab", 32)
	vj := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"version":"1.1.0","downloadUrl":"https://github.com/smallmu1022-pixel/MuBox-Win/releases/download/v1.1.0/MuBox-Slim-Setup.exe","sha256":"` + strings.ToUpper(good) + `"}`))
	}))
	defer vj.Close()
	res := CheckUpdateWithFallback(nil, vj.URL, "", "1.0.0")
	if !res.HasUpdate || res.SHA256 != good {
		t.Fatalf("sha256 result = %+v", res)
	}
	if NormalizeSHA256("sha256:"+good) != good ||
		NormalizeSHA256("xyz") != "" ||
		NormalizeSHA256(strings.Repeat("g", 64)) != "" {
		t.Fatal("NormalizeSHA256 boundary wrong")
	}
}
