package node

import (
	"strings"
	"testing"
)

func TestApplyEditVlessReality(t *testing.T) {
	n, err := ParseLink("vless://11111111-2222-3333-4444-555555555555@example.com:443?security=reality&sni=www.apple.com&fp=chrome&pbk=abc123&sid=01&flow=xtls-rprx-vision&type=tcp#UK-Vision")
	if err != nil {
		t.Fatal(err)
	}
	f := n.Fields()
	f.Port = 9753
	f.UUID = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
	f.PacketEncoding = "xudp"
	f.SNI = "www.microsoft.com"
	if err := n.ApplyEdit(f); err != nil {
		t.Fatal(err)
	}
	if n.Port != 9753 || n.UUID != f.UUID || n.PacketEncoding != "xudp" || n.SNI != "www.microsoft.com" {
		t.Fatalf("edited fields not applied: %+v", n)
	}
	out := n.Outbound("proxy")
	if out["server_port"] != 9753 || out["uuid"] != f.UUID || out["packet_encoding"] != "xudp" {
		t.Fatalf("outbound must use edited values: %v", out)
	}
	// Persisted Raw re-parses to the same values (restart truth).
	re, err := ParseLink(n.Raw)
	if err != nil || re.Port != 9753 || re.UUID != f.UUID || re.PublicKey != "abc123" {
		t.Fatalf("raw round-trip mismatch: %+v err=%v", re, err)
	}
}

func TestApplyEditValidationErrorsKeepNode(t *testing.T) {
	n, err := ParseLink("vless://11111111-2222-3333-4444-555555555555@example.com:443?security=reality&pbk=abc#N")
	if err != nil {
		t.Fatal(err)
	}
	rawBefore := n.Raw
	for _, mutate := range []func(*EditFields){
		func(f *EditFields) { f.Port = 0 },
		func(f *EditFields) { f.Port = 70000 },
		func(f *EditFields) { f.UUID = "" },
		func(f *EditFields) { f.PublicKey = "" },
		func(f *EditFields) { f.Transport = "xhttp" },
		func(f *EditFields) { f.Flow = "bogus" },
		func(f *EditFields) { f.PacketEncoding = "bogus" },
		func(f *EditFields) { f.Server = "https://example.com" },
		func(f *EditFields) { f.Name = " " },
	} {
		f := n.Fields()
		mutate(&f)
		if err := n.ApplyEdit(f); err == nil {
			t.Fatalf("edit %+v must error", f)
		}
		if n.Raw != rawBefore {
			t.Fatal("failed edit must not mutate the node")
		}
	}
}

func TestApplyEditSocksAndTrojan(t *testing.T) {
	s, err := NewSocksNode("UK-SOCKS", "203.0.113.9", 9800, "user", "pass")
	if err != nil {
		t.Fatal(err)
	}
	f := s.Fields()
	f.Port = 1080
	f.Password = "newpass"
	if err := s.ApplyEdit(f); err != nil {
		t.Fatal(err)
	}
	if s.Port != 1080 || s.Password != "newpass" || s.Username != "user" {
		t.Fatalf("socks edit not applied: %+v", s)
	}
	f = s.Fields()
	f.Username = ""
	if err := s.ApplyEdit(f); err == nil {
		t.Fatal("password without username must error")
	}

	tr, err := ParseLink("trojan://secret@example.com:443?sni=example.com#T")
	if err != nil {
		t.Fatal(err)
	}
	f = tr.Fields()
	f.Password = ""
	if err := tr.ApplyEdit(f); err == nil {
		t.Fatal("empty trojan password must error")
	}
	f = tr.Fields()
	f.Transport = "ws"
	f.Host = "cdn.example.com"
	f.Path = "/ws"
	if err := tr.ApplyEdit(f); err != nil {
		t.Fatal(err)
	}
	if tr.Transport != "ws" || tr.Host != "cdn.example.com" || tr.Security != "tls" {
		t.Fatalf("trojan transport edit: %+v", tr)
	}
}

func TestDetailMaskedExtended(t *testing.T) {
	n, err := ParseLink("vless://11111111-2222-3333-4444-555555555555@example.com:443?security=reality&sni=a.com&alpn=h2,http/1.1&fp=chrome&pbk=abcdefghij&sid=01#N")
	if err != nil {
		t.Fatal(err)
	}
	d := n.Detail()
	if strings.Contains(d.Account, "11111111") || strings.Contains(d.PublicKey, "abcdefghij") {
		t.Fatalf("detail must mask credentials: %+v", d)
	}
	if d.ALPN != "h2,http/1.1" || d.FP != "chrome" || d.ShortID != "01" {
		t.Fatalf("detail fields: %+v", d)
	}
}
