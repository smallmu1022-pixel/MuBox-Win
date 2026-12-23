package winreg

import (
	"strings"
	"testing"
)

func TestCreateAutoStartTaskArgs(t *testing.T) {
	args := CreateAutoStartTaskArgs(`C:\Program Files\MuBox\MuBox.exe`)
	joined := strings.Join(args, " ")
	for _, want := range []string{
		"/Create", "/TN MuBox", "/SC ONLOGON", "/RL LIMITED", "/F",
		`"C:\Program Files\MuBox\MuBox.exe" --autostart`,
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("args %q missing %q", joined, want)
		}
	}
}

func TestDeleteAndQueryAutoStartTaskArgs(t *testing.T) {
	if got := strings.Join(DeleteAutoStartTaskArgs(), " "); got != "/Delete /TN MuBox /F" {
		t.Fatalf("delete args = %q", got)
	}
	if got := strings.Join(QueryAutoStartTaskArgs(), " "); got != "/Query /TN MuBox" {
		t.Fatalf("query args = %q", got)
	}
}
