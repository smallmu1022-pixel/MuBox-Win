package settings

import (
	"encoding/json"
	"testing"
)

// 开机自启不连接 implies 开机自启, in Normalize and on the wire.
func TestAutoStartNoConnectImpliesAutoStart(t *testing.T) {
	s := Default()
	s.AutoStart = false
	s.AutoStartNoConnect = true
	s.Normalize()
	if !s.AutoStart || !s.AutoStartNoConnect {
		t.Fatalf("Normalize coupling broken: %+v", s)
	}
	data, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	var back Settings
	if err := json.Unmarshal(data, &back); err != nil {
		t.Fatal(err)
	}
	if !back.AutoStartNoConnect {
		t.Fatalf("autoStartNoConnect lost in JSON round-trip: %s", data)
	}
	// Old settings file without the key reads as off, autostart untouched.
	var old Settings
	if err := json.Unmarshal([]byte(`{"autoStart":true}`), &old); err != nil {
		t.Fatal(err)
	}
	old.Normalize()
	if old.AutoStartNoConnect || !old.AutoStart {
		t.Fatalf("legacy settings misread: %+v", old)
	}
}
