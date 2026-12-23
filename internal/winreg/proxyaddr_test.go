package winreg

import "testing"

func TestIsOurProxyServer(t *testing.T) {
	for _, v := range []string{
		"127.0.0.1:2080",
		" http://127.0.0.1:2080 ",
		"localhost:2080",
		"http=127.0.0.1:2080;https=127.0.0.1:2080",
	} {
		if !IsOurProxyServer(v, 2080) {
			t.Fatalf("%q should be ours", v)
		}
	}
	for _, v := range []string{
		"", "127.0.0.1:7890", "192.168.1.1:2080",
		"proxy.example.com:2080", "127.0.0.1:20800",
	} {
		if IsOurProxyServer(v, 2080) {
			t.Fatalf("%q must not be treated as ours", v)
		}
	}
	if IsOurProxyServer("127.0.0.1:2080", 0) {
		t.Fatal("invalid port must not match")
	}
}
