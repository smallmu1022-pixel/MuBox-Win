package winreg

import "testing"

// Discriminating matrix for the shield removal: only an
// unelevated TUN connect may prompt; opening the app, pure
// proxy, system proxy, and already-elevated TUN must not.
func TestNeedsElevation(t *testing.T) {
	cases := []struct {
		mode    string
		isAdmin bool
		want    bool
	}{
		{"tun", false, true},
		{"tun", true, false},
		{"proxy", false, false},
		{"proxy", true, false},
		{"system", false, false},
		{"system", true, false},
		{"", false, false},
	}
	for _, c := range cases {
		if got := NeedsElevation(c.mode, c.isAdmin); got != c.want {
			t.Errorf("NeedsElevation(%q, %v) = %v, want %v", c.mode, c.isAdmin, got, c.want)
		}
	}
}

func TestIsElevatedConnectLaunch(t *testing.T) {
	if !IsElevatedConnectLaunch([]string{"--elevated-connect"}) {
		t.Fatal("elevated-connect relaunch not detected")
	}
	if IsElevatedConnectLaunch([]string{"--autostart"}) {
		t.Fatal("autostart launch must not count as elevated-connect (开机自启不连接)")
	}
	if IsElevatedConnectLaunch(nil) {
		t.Fatal("plain launch must not count as elevated-connect")
	}
}
