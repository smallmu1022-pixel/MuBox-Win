package group

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"mubox-win/internal/node"
)

func TestManualGroup(t *testing.T) {
	g := ManualGroup()
	if g.ID != "manual" || g.Name != "自建节点" || g.Kind != KindManual || !g.Enabled {
		t.Fatalf("manual group wrong: %+v", g)
	}
	if g.TrafficText() != "" || g.ExpireText() != "" {
		t.Fatal("manual group must not fabricate traffic/expiry")
	}
}

func TestParseUserInfo(t *testing.T) {
	info := ParseUserInfo("upload=1073741824; download=2147483648; total=107374182400; expire=1798761600")
	if info.Upload != 1073741824 || info.Download != 2147483648 ||
		info.Total != 107374182400 || info.Expire != 1798761600 {
		t.Fatalf("full header parsed wrong: %+v", info)
	}
	// Tolerant: prefix, commas, spaces, unknown keys, float, garbage.
	info = ParseUserInfo("subscription-userinfo: upload = 100, total=2048.0; plan=pro; download=abc; expire=-5; junk")
	if info.Upload != 100 || info.Total != 2048 || info.Download != 0 || info.Expire != 0 {
		t.Fatalf("tolerant parse wrong: %+v", info)
	}
	// Missing everything -> all zero, nothing invented.
	if info = ParseUserInfo(""); info != (UserInfo{}) {
		t.Fatalf("empty header must parse to zero: %+v", info)
	}
	if info = ParseUserInfo("total=100"); info.Total != 100 || info.Upload != 0 || info.Expire != 0 {
		t.Fatalf("partial header wrong: %+v", info)
	}
}

func TestTrafficAndExpireText(t *testing.T) {
	const gib = 1024 * 1024 * 1024
	uploadGB := 3.47
	g := Group{
		Upload:   int64(uploadGB * float64(gib)),
		Download: 10 * gib,
		Total:    1000 * gib,
		Expire:   time.Date(2027, 9, 29, 12, 0, 0, 0, time.Local).Unix(),
	}
	if got := g.TrafficText(); got != "13.47 GB / 1000 GB" {
		t.Fatalf("TrafficText = %q, want %q", got, "13.47 GB / 1000 GB")
	}
	if got := g.ExpireText(); got != "2027-09-29" {
		t.Fatalf("ExpireText = %q, want 2027-09-29", got)
	}
	// No total / no expire -> empty, never fabricated.
	if got := (Group{Upload: gib}).TrafficText(); got != "" {
		t.Fatalf("no-total TrafficText must be empty, got %q", got)
	}
	if got := (Group{}).ExpireText(); got != "" {
		t.Fatalf("no-expire ExpireText must be empty, got %q", got)
	}
	// Fractional total keeps needed decimals only.
	g2 := Group{Download: gib / 2, Total: int64(1.5 * float64(gib))}
	if got := g2.TrafficText(); got != "0.50 GB / 1.5 GB" {
		t.Fatalf("fractional TrafficText = %q", got)
	}
	// Millisecond expiry from a nonstandard panel still renders.
	g3 := Group{Expire: g.Expire * 1000}
	if got := g3.ExpireText(); got != "2027-09-29" {
		t.Fatalf("ms ExpireText = %q", got)
	}
}

func TestPreserveSelection(t *testing.T) {
	nodes := []*node.Node{{Name: "日本 01"}, nil, {Name: "香港 02"}}
	if !PreserveSelection("香港 02", nodes) {
		t.Fatal("existing selected name must be found")
	}
	if PreserveSelection("美国 03", nodes) {
		t.Fatal("vanished selected name must not be found")
	}
	if PreserveSelection("", nodes) || PreserveSelection("日本 01", nil) {
		t.Fatal("empty name / empty list must not be found")
	}
}

func TestNewIDUnique(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 1000; i++ {
		id := NewID()
		if id == "" || id == ManualGroupID || seen[id] {
			t.Fatalf("NewID duplicate/invalid: %q", id)
		}
		seen[id] = true
	}
}

func TestGroupJSONCamelCase(t *testing.T) {
	raw, err := json.Marshal(Group{ID: "g-1", Kind: KindSubscription, UpdatedAt: 1})
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{`"id"`, `"name"`, `"kind"`, `"url"`, `"enabled"`,
		`"updatedAt"`, `"upload"`, `"download"`, `"total"`, `"expire"`} {
		if !strings.Contains(string(raw), key) {
			t.Fatalf("Group JSON missing %s: %s", key, raw)
		}
	}
}
