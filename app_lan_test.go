package main

import (
	"net/url"
	"strings"
	"testing"
)

func TestBuildLANLink(t *testing.T) {
	if got := buildLANLink("socks5", "192.168.1.10", 2081, "none", "", ""); got != "socks5://192.168.1.10:2081#MuBox-LAN" {
		t.Fatalf("免密 socks5 link wrong: %s", got)
	}
	if got := buildLANLink("http", "192.168.1.10", 2081, "none", "", ""); got != "http://192.168.1.10:2081#MuBox-LAN" {
		t.Fatalf("免密 http link wrong: %s", got)
	}
	// Credentials with URL-special characters must be encoded and
	// round-trip through url.Parse.
	link := buildLANLink("socks5", "10.0.0.5", 2081, "password", "user@x", "p@ss:w/rd?#")
	u, err := url.Parse(link)
	if err != nil {
		t.Fatal(err)
	}
	if u.User.Username() != "user@x" {
		t.Fatalf("username not round-tripped: %s", link)
	}
	if pw, _ := u.User.Password(); pw != "p@ss:w/rd?#" {
		t.Fatalf("password not round-tripped: %s", link)
	}
	if strings.Contains(link, "p@ss") {
		t.Fatalf("password must be URL-encoded in link: %s", link)
	}
}

func TestGenerateLANCredentials(t *testing.T) {
	u1, p1, err := generateLANCredentials()
	if err != nil {
		t.Fatal(err)
	}
	u2, p2, err := generateLANCredentials()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(u1, "mubox-") || len(p1) != 16 {
		t.Fatalf("credential shape wrong: %q %q", u1, p1)
	}
	if u1 == u2 || p1 == p2 {
		t.Fatal("credentials must be random per generation")
	}
	for _, r := range p1 {
		if !strings.ContainsRune(lanCredAlphabet, r) {
			t.Fatalf("password char %q outside alphabet", r)
		}
	}
}

func TestPickLANIPs(t *testing.T) {
	got := pickLANIPs([]lanCandidate{
		{IP: "172.19.0.1", Iface: "MuBox"},   // TUN adapter, excluded
		{IP: "169.254.1.2", Iface: "Wi-Fi"},  // APIPA, excluded
		{IP: "8.8.4.4", Iface: "Wi-Fi"},      // public, excluded
		{IP: "127.0.0.1", Iface: "Loopback"}, // loopback, excluded
		{IP: "172.20.10.2", Iface: "Wi-Fi"},  // hotspot range
		{IP: "10.0.0.5", Iface: "Ethernet"},  //
		{IP: "192.168.1.10", Iface: "Wi-Fi"}, //
		{IP: "192.168.1.10", Iface: "Wi-Fi"}, // duplicate
		{IP: "192.168.50.2", Iface: "Ethernet", Default: true},
	})
	want := []string{"192.168.50.2", "192.168.1.10", "10.0.0.5", "172.20.10.2"}
	if len(got) != len(want) {
		t.Fatalf("pickLANIPs = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("pickLANIPs = %v, want %v", got, want)
		}
	}
	if got := pickLANIPs(nil); len(got) != 0 {
		t.Fatalf("empty candidates must yield empty, got %v", got)
	}
}
