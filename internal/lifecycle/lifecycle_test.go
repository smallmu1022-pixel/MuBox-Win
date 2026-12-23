package lifecycle

import "testing"

func TestDecideClose(t *testing.T) {
	cases := []struct {
		name        string
		closeToTray bool
		connected   bool
		quitting    bool
		want        CloseAction
	}{
		{"connected hides to tray", true, true, false, HideToTray},
		{"disconnected truly quits", true, false, false, Quit},
		{"tray off quits even connected", false, true, false, Quit},
		{"tray off quits disconnected", false, false, false, Quit},
		{"already quitting always quits", true, true, true, Quit},
	}
	for _, c := range cases {
		if got := DecideClose(c.closeToTray, c.connected, c.quitting); got != c.want {
			t.Errorf("%s: DecideClose(%v,%v,%v)=%v want %v",
				c.name, c.closeToTray, c.connected, c.quitting, got, c.want)
		}
	}
}
