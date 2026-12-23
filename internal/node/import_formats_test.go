package node

import "testing"

func TestParseSingBoxJSON(t *testing.T) {
	res := ParseImport(`{"outbounds":[{"type":"direct","tag":"direct"},{"type":"vless","tag":"JP-1","server":"a.example.com","server_port":443,"uuid":"11111111-2222-3333-4444-555555555555","flow":"xtls-rprx-vision","tls":{"enabled":true,"server_name":"www.apple.com","reality":{"enabled":true,"public_key":"PK","short_id":"ab"}}},{"type":"socks","tag":"UK","server":"1.2.3.4","server_port":9800,"username":"u","password":"p"}]}`)
	if len(res.Nodes) != 2 {
		t.Fatalf("nodes=%d errors=%v", len(res.Nodes), res.Errors)
	}
	if res.Nodes[0].Security != "reality" || res.Nodes[0].Flow != "xtls-rprx-vision" {
		t.Fatalf("vless fields lost: %+v", res.Nodes[0])
	}
}

func TestParseClashYAML(t *testing.T) {
	y := "proxies:\n  - name: HK-1\n    type: trojan\n    server: b.example.com\n    port: 443\n    password: secret\n    sni: b.example.com\n  - name: JP-2\n    type: vless\n    server: c.example.com\n    port: 8443\n    uuid: 11111111-2222-3333-4444-555555555555\n    network: ws\n    tls: true\n    servername: c.example.com\n    ws-opts:\n      path: /ws\n      headers:\n        Host: c.example.com\nrules:\n  - MATCH,DIRECT\n"
	res := ParseImport(y)
	if len(res.Nodes) != 2 {
		t.Fatalf("nodes=%d errors=%v", len(res.Nodes), res.Errors)
	}
	if res.Nodes[1].Transport != "ws" || res.Nodes[1].Path != "/ws" {
		t.Fatalf("ws fields lost: %+v", res.Nodes[1])
	}
}

func TestNewManualNodeAllProtocols(t *testing.T) {
	cases := []EditFields{
		{Protocol: "vless", Name: "V", Server: "a.com", Port: 443, UUID: "11111111-2222-3333-4444-555555555555", Security: "tls", SNI: "a.com"},
		{Protocol: "trojan", Name: "T", Server: "a.com", Port: 443, Password: "pw"},
		{Protocol: "hysteria2", Name: "H", Server: "a.com", Port: 443, Password: "pw"},
		{Protocol: "anytls", Name: "A", Server: "a.com", Port: 443, Password: "pw"},
		{Protocol: "socks", Name: "S", Server: "a.com", Port: 1080},
		{Protocol: "http", Name: "P", Server: "a.com", Port: 8080},
	}
	for _, f := range cases {
		n, err := NewManualNode(f)
		if err != nil || n.Protocol != f.Protocol || n.Name != f.Name {
			t.Fatalf("%s: %v %+v", f.Protocol, err, n)
		}
	}
	if _, err := NewManualNode(EditFields{Protocol: "vless", Name: "V", Server: "a.com", Port: 443}); err == nil {
		t.Fatal("vless without uuid must error")
	}
}
