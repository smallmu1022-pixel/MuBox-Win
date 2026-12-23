package node

import (
	"strings"
	"testing"
)

// Full-protocol field audit (Liu, 2026-12-23: "其他协议有没有丢？
// 最好核验一遍"). Every case here was a confirmed silent drop:
// parse -> outbound (or import/edit round-trip) lost the field.

func mustOutbound(t *testing.T, link string) map[string]any {
	t.Helper()
	n, err := ParseLink(link)
	if err != nil {
		t.Fatalf("ParseLink(%s): %v", link, err)
	}
	return n.Outbound("proxy")
}

func TestAuditTrojanAnyTLSRealityKept(t *testing.T) {
	for _, proto := range []string{"trojan", "anytls"} {
		out := mustOutbound(t, proto+"://pass@example.com:443?security=reality&sni=www.apple.com&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=ab12#x")
		tls, _ := out["tls"].(map[string]any)
		reality, _ := tls["reality"].(map[string]any)
		if reality["public_key"] == nil || reality["short_id"] != "ab12" {
			t.Fatalf("%s reality dropped: %v", proto, out)
		}
		if _, ok := tls["utls"]; !ok {
			t.Fatalf("%s reality without uTLS fp default: %v", proto, tls)
		}
	}
}

func TestAuditXTLSAndUnknownSecurity(t *testing.T) {
	out := mustOutbound(t, "vless://11111111-1111-1111-1111-111111111111@example.com:443?security=xtls&flow=xtls-rprx-vision&sni=example.com#x")
	if _, ok := out["tls"]; !ok {
		t.Fatalf("security=xtls produced no TLS: %v", out)
	}
	if _, err := ParseLink("vless://11111111-1111-1111-1111-111111111111@example.com:443?security=bogus#x"); err == nil {
		t.Fatal("unknown security must error, not dial plaintext")
	}
	if _, err := ParseLink("socks://u:p@example.com:1080?security=tls#x"); err == nil {
		t.Fatal("socks+tls must error explicitly, not silently plaintext")
	}
}

func TestAuditPasswordOnlyAndColonPassword(t *testing.T) {
	out := mustOutbound(t, "http://:secret@example.com:8080#x")
	if out["password"] != "secret" {
		t.Fatalf("http password-only dropped: %v", out)
	}
	n, err := ParseLink("trojan://:secret@example.com:443#x")
	if err != nil || n.Password != "secret" {
		t.Fatalf("trojan :pass mangled: %q %v", n.Password, err)
	}
	res, ok := ParseStructuredImport(`{"outbounds":[{"type":"socks","tag":"s","server":"example.com","server_port":1080,"password":"onlypass"}]}`)
	if !ok || len(res.Nodes) != 1 || res.Nodes[0].Password != "onlypass" {
		t.Fatalf("json socks password-only dropped: ok=%v %+v", ok, res)
	}
}

func TestAuditHysteria2Fields(t *testing.T) {
	out := mustOutbound(t, "hysteria2://pass@example.com:443?obfs=gecko&obfs-password=x&obfs-min-packet-size=600&obfs-max-packet-size=1000&hop_interval=10s&hop_interval_max=20s&up=50%20Mbps&down=100Mbps&bbr_profile=aggressive#x")
	obfs, _ := out["obfs"].(map[string]any)
	if obfs["min_packet_size"] != 600 || obfs["max_packet_size"] != 1000 {
		t.Fatalf("obfs packet sizes dropped: %v", obfs)
	}
	if out["hop_interval_max"] != "20s" || out["bbr_profile"] != "aggressive" {
		t.Fatalf("hop_interval_max/bbr_profile dropped: %v", out)
	}
	if out["up_mbps"] != 50 || out["down_mbps"] != 100 {
		t.Fatalf("up/down with units dropped: %v", out)
	}
	res, ok := ParseStructuredImport(`{"outbounds":[{"type":"hysteria2","tag":"h","server":"example.com","server_port":443,"password":"p","hop_interval_max":"20s","bbr_profile":"aggressive","obfs":{"type":"gecko","password":"x","min_packet_size":600,"max_packet_size":1000},"tls":{"enabled":true,"server_name":"example.com"}}]}`)
	if !ok || len(res.Nodes) != 1 {
		t.Fatalf("json hy2 import: ok=%v %+v", ok, res)
	}
	jo := res.Nodes[0].Outbound("proxy")
	if jo["hop_interval_max"] != "20s" || jo["bbr_profile"] != "aggressive" {
		t.Fatalf("json hy2 fields dropped: %v", jo)
	}
}

func TestAuditTransportFields(t *testing.T) {
	out := mustOutbound(t, "vless://11111111-1111-1111-1111-111111111111@example.com:443?security=tls&type=grpc&path=MyService&sni=example.com#x")
	tr, _ := out["transport"].(map[string]any)
	if tr["service_name"] != "MyService" {
		t.Fatalf("grpc path-as-serviceName dropped: %v", tr)
	}
	out = mustOutbound(t, "vless://11111111-1111-1111-1111-111111111111@example.com:443?security=tls&type=http&host=a.com,b.com&path=/x&sni=a.com#x")
	tr, _ = out["transport"].(map[string]any)
	if hosts, _ := tr["host"].([]string); len(hosts) != 2 {
		t.Fatalf("http multi-host not split: %v", tr)
	}
	if _, err := ParseLink("vless://11111111-1111-1111-1111-111111111111@example.com:443?security=tls&type=kcp&sni=example.com#x"); err == nil {
		t.Fatal("kcp transport must error, not silently downgrade to TCP")
	}
	if _, err := ParseLink("anytls://pass@example.com:443?type=ws#x"); err == nil {
		t.Fatal("anytls+ws must error, not silently ignore transport")
	}
	out = mustOutbound(t, "trojan://pass@example.com:443?servername=cdn.example.com#x")
	if tls, _ := out["tls"].(map[string]any); tls["server_name"] != "cdn.example.com" {
		t.Fatalf("servername alias dropped: %v", out)
	}
	out = mustOutbound(t, "vless://11111111-1111-1111-1111-111111111111@example.com:443?security=tls&flow=xtls-rprx-direct&sni=example.com#x")
	if _, has := out["flow"]; has {
		t.Fatalf("unknown flow passed to kernel (rejects whole config): %v", out)
	}
}

func TestAuditClashFields(t *testing.T) {
	res, ok := ParseStructuredImport("proxies:\n  - name: h\n    type: http\n    server: example.com\n    port: 8080\n    username: u\n    password: p\n    headers:\n      User-Agent: TestUA\n  - name: s\n    type: socks5\n    server: example.com\n    port: 1080\n    udp-over-tcp: true\n  - name: t\n    type: trojan\n    server: example.com\n    port: 443\n    password: p\n    reality-opts:\n      public-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n      short-id: ab12\n")
	if !ok || len(res.Nodes) != 3 {
		t.Fatalf("clash import: ok=%v err=%v nodes=%d", ok, res.Errors, len(res.Nodes))
	}
	byName := map[string]*Node{}
	for _, n := range res.Nodes {
		byName[n.Name] = n
	}
	if byName["h"].TransportHeaders["User-Agent"] != "TestUA" {
		t.Fatalf("clash http headers dropped: %v", byName["h"].Raw)
	}
	if !byName["s"].UDPOverTCP {
		t.Fatalf("clash socks udp-over-tcp dropped: %v", byName["s"].Raw)
	}
	if byName["t"].Security != "reality" || byName["t"].PublicKey == "" {
		t.Fatalf("clash trojan reality dropped: %v", byName["t"].Raw)
	}
}

func TestAuditEditRoundTripKeepsFields(t *testing.T) {
	n, err := ParseLink("vless://11111111-1111-1111-1111-111111111111@example.com:443?security=tls&type=quic&sni=example.com&packetEncoding=packetaddr&fp=360#x")
	if err != nil {
		t.Fatal(err)
	}
	if err := n.ApplyEdit(n.Fields()); err != nil {
		t.Fatalf("edit quic/packetaddr/fp360 node: %v", err)
	}
	if n.Transport != "quic" || n.PacketEncoding != "packetaddr" || n.FP != "360" {
		t.Fatalf("edit dropped fields: %+v raw=%s", n, n.Raw)
	}
	h, err := ParseLink("hysteria2://pass@example.com:443?mport=20000-30000&hop_interval=10s&pcs=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=#x")
	if err != nil {
		t.Fatal(err)
	}
	if err := h.ApplyEdit(h.Fields()); err != nil {
		t.Fatal(err)
	}
	if len(h.ServerPorts) == 0 || h.HopInterval != "10s" {
		t.Fatalf("edit wiped HY2 port hopping: raw=%s", h.Raw)
	}
	tr, err := ParseLink("trojan://pass@example.com:443?security=reality&sni=www.apple.com&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=ab12&fp=chrome#x")
	if err != nil {
		t.Fatal(err)
	}
	f := tr.Fields()
	f.Security = "tls" // editor form cannot express trojan reality
	if err := tr.ApplyEdit(f); err != nil {
		t.Fatal(err)
	}
	if tr.Security != "reality" || !strings.Contains(tr.Raw, "pbk=") {
		t.Fatalf("edit downgraded trojan reality: raw=%s", tr.Raw)
	}
}
