package node

import (
	"strings"
	"testing"
)

func TestRenameRewritesFragment(t *testing.T) {
	n, err := ParseLink("socks://user:pass@example.com:1080#Old%20Name")
	if err != nil {
		t.Fatal(err)
	}
	oldID := n.ID()
	if err := n.Rename("  英国出口  "); err != nil {
		t.Fatal(err)
	}
	if n.Name != "英国出口" {
		t.Fatalf("Name = %q", n.Name)
	}
	back, err := ParseLink(n.Raw)
	if err != nil {
		t.Fatal(err)
	}
	if back.Name != "英国出口" || back.Username != "user" || back.Password != "pass" {
		t.Fatalf("round trip = %+v", back)
	}
	// 1.0.2 fingerprint excludes the name: rename keeps the ID so
	// chain checks/selection survive; only the legacy ID moves.
	if n.ID() != oldID {
		t.Fatal("fingerprint ID must survive rename")
	}
	if back.ID() != oldID {
		t.Fatal("re-parsed renamed link must keep fingerprint ID")
	}
	if err := n.Rename("   "); err == nil {
		t.Fatal("empty rename must error")
	}
	if n.Name != "英国出口" {
		t.Fatal("failed rename must not change the node")
	}
}

func TestNewSocksNodeRoundTrip(t *testing.T) {
	n, err := NewSocksNode("UK 出口", "proxy.example.com", 8022, "user@name", "p@ss:w/rd#1")
	if err != nil {
		t.Fatal(err)
	}
	if n.Protocol != "socks" || n.Server != "proxy.example.com" || n.Port != 8022 {
		t.Fatalf("node = %+v", n)
	}
	back, err := ParseLink(n.Raw)
	if err != nil {
		t.Fatal(err)
	}
	if back.Name != "UK 出口" || back.Username != "user@name" || back.Password != "p@ss:w/rd#1" {
		t.Fatalf("credentials did not round trip: %+v", back)
	}
	out := n.Outbound("proxy")
	if out["username"] != "user@name" || out["password"] != "p@ss:w/rd#1" || out["version"] != "5" {
		t.Fatalf("outbound = %v", out)
	}
}

func TestNewSocksNodeNoAuthAndIPv6(t *testing.T) {
	n, err := NewSocksNode("本地", "[::1]", 1080, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if n.Server != "::1" || n.Username != "" {
		t.Fatalf("node = %+v", n)
	}
	// Username with empty password must stay a literal username even
	// when it happens to be valid base64 for "a:b".
	n2, err := NewSocksNode("x", "example.com", 1080, "YQpi", "")
	if err != nil {
		t.Fatal(err)
	}
	if n2.Username != "YQpi" || n2.Password != "" {
		t.Fatalf("username mangled: %+v", n2)
	}
}

func TestNewSocksNodeValidation(t *testing.T) {
	cases := []struct {
		name, server string
		port         int
		user, pass   string
	}{
		{"", "example.com", 1080, "", ""},
		{"  ", "example.com", 1080, "", ""},
		{"x", "", 1080, "", ""},
		{"x", "https://example.com", 1080, "", ""},
		{"x", "example.com/path", 1080, "", ""},
		{"x", "example.com", 0, "", ""},
		{"x", "example.com", 65536, "", ""},
		{"x", "example.com", -1, "", ""},
		{"x", "example.com", 1080, "", "only-password"},
	}
	for _, c := range cases {
		if _, err := NewSocksNode(c.name, c.server, c.port, c.user, c.pass); err == nil {
			t.Fatalf("NewSocksNode(%q,%q,%d) must error", c.name, c.server, c.port)
		} else if c.pass != "" && strings.Contains(err.Error(), c.pass) {
			t.Fatalf("error echoes password: %v", err)
		}
	}
}

func TestCountryCode(t *testing.T) {
	cases := map[string]string{
		// Codes with word boundaries.
		"UK-SOCKS":      "GB",
		"GB-London-01":  "GB",
		"JP日本高速05":      "JP",
		"HK香港高速03":      "HK",
		"US01":          "US",
		"sg-新加坡":        "SG",
		"🇯🇵 东京 01":      "JP",
		"🇬🇧 London":     "GB",
		"DE Frankfurt":  "DE",
		"USA-West":      "US",
		"中国香港 01":       "HK",
		"印度尼西亚雅加达":      "ID",
		"印度孟买":          "IN",
		"澳大利亚悉尼":        "AU",
		"哈萨克斯坦阿拉木图":     "KZ",
		"阿联酋迪拜":         "AE",
		"新西兰奥克兰":        "NZ",
		"英国 VPS Vision": "GB",
		"韩国首尔 KR":       "KR",
		"台湾台北":          "TW",
		"加拿大多伦多":        "CA",
		"俄罗斯莫斯科":        "RU",
		"土耳其伊斯坦布尔":      "TR",
		"新加坡 SG 01":     "SG",
		"荷兰阿姆斯特丹":       "NL",
		"法国巴黎":          "FR",
		"德国法兰克福":        "DE",
		"美国洛杉矶":         "US",
		"日本东京":          "JP",
		"香港 HK":         "HK",
		// No false positives inside words / unknown.
		"custom node":  "",
		"Australiax":   "",
		"高速节点 01":      "",
		"Premium Plus": "",
		"in the cloud": "",
		"my exit":      "",
		"":             "",
		"节点-01":        "",
	}
	for name, want := range cases {
		if got := CountryCode(name); got != want {
			t.Errorf("CountryCode(%q) = %q, want %q", name, got, want)
		}
	}
}

func TestSummaryCountry(t *testing.T) {
	n, err := ParseLink("socks://example.com:1080#UK-SOCKS")
	if err != nil {
		t.Fatal(err)
	}
	if got := n.Summary().Country; got != "GB" {
		t.Fatalf("Summary.Country = %q, want GB", got)
	}
}
