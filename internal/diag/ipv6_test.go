package diag

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestAssessIPv6Levels(t *testing.T) {
	global := []string{"2409:8a00::1"}
	nativeOK := IPv6Check{Kind: "native", Address: "2409:8a00::1"}
	nativeFail := IPv6Check{Kind: "native", ErrorCode: "timeout"}
	proxyOK := IPv6Check{Kind: "proxy", Address: "2a00:23c0::5"}
	proxyFail := IPv6Check{Kind: "proxy", ErrorCode: "dns"}
	cases := []struct {
		name string
		ev   IPv6Evidence
		want string
	}{
		{"no global v6", IPv6Evidence{Connected: true, TakeoverMode: "tun",
			Native: nativeFail, Proxy: proxyFail}, "no-surface"},
		{"disconnected", IPv6Evidence{TakeoverMode: "tun",
			GlobalAddresses: global, Native: nativeOK}, "disconnected"},
		{"system proxy native leak", IPv6Evidence{Connected: true,
			TakeoverMode: "system", GlobalAddresses: global,
			Native: nativeOK, Proxy: proxyOK}, "leak-risk"},
		{"system proxy native unknown", IPv6Evidence{Connected: true,
			TakeoverMode: "proxy", GlobalAddresses: global,
			Native: nativeFail, Proxy: proxyOK}, "inconclusive"},
		{"tun proxy exit measured", IPv6Evidence{Connected: true,
			TakeoverMode: "tun", EffectiveStrategy: "prefer_ipv4",
			GlobalAddresses: global, Native: nativeOK, Proxy: proxyOK}, "no-leak"},
		{"tun native success alone is not leak", IPv6Evidence{Connected: true,
			TakeoverMode: "tun", EffectiveStrategy: "ipv4_only",
			GlobalAddresses: global, Native: nativeOK, Proxy: proxyFail},
			"evidence-no-leak"},
		{"tun proxy equals native", IPv6Evidence{Connected: true,
			TakeoverMode: "tun", EffectiveStrategy: "prefer_ipv4",
			GlobalAddresses: global, Native: nativeOK,
			Proxy: IPv6Check{Kind: "proxy", Address: "2409:8a00::1"}}, "leak-risk"},
		{"tun aaaa allowed proxy broken", IPv6Evidence{Connected: true,
			TakeoverMode: "tun", EffectiveStrategy: "prefer_ipv4",
			GlobalAddresses: global, Native: nativeOK, Proxy: proxyFail},
			"broken-v6"},
		{"tun both probes fail", IPv6Evidence{Connected: true,
			TakeoverMode: "tun", EffectiveStrategy: "ipv6_only",
			GlobalAddresses: global, Native: nativeFail, Proxy: proxyFail},
			"inconclusive"},
	}
	for _, c := range cases {
		if level, verdict := AssessIPv6(c.ev); level != c.want || verdict == "" {
			t.Errorf("%s: level=%s want %s", c.name, level, c.want)
		}
	}
}

func TestProbeIPv6EchoValidatesAddress(t *testing.T) {
	v6 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("2a00:23c0::5\n"))
	}))
	defer v6.Close()
	v4 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("203.0.113.9"))
	}))
	defer v4.Close()

	got := ProbeIPv6Echo(context.Background(), "proxy", v6.Client(),
		[]string{v4.URL, v6.URL}, 5*time.Second)
	if got.Address != "2a00:23c0::5" || got.ErrorCode != "" {
		t.Fatalf("probe = %+v", got)
	}
	got = ProbeIPv6Echo(context.Background(), "native", v4.Client(),
		[]string{v4.URL}, 5*time.Second)
	if got.Address != "" || got.ErrorCode != "not-v6" {
		t.Fatalf("v4 answer must not count as IPv6: %+v", got)
	}
}
