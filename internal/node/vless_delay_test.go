package node

import "testing"

// Airport VLESS nodes measured fine on Android but timed out on
// Win (HY2 in the same subscription was normal). Each case here
// is a VLESS-only outbound defect found by auditing the delay
// temp-core path against Android OutboundFixer.

func TestVlessVisionFlowVariantNormalized(t *testing.T) {
	n := mustParse(t, "vless://00000000-1111-2222-3333-444444444444@example.com:443?encryption=none&security=reality&sni=www.apple.com&fp=chrome&pbk=PUBKEY&sid=ab12&flow=xtls-rprx-vision-udp443&type=tcp#JP")
	if n.Flow != "xtls-rprx-vision" {
		t.Fatalf("flow = %q, want xtls-rprx-vision", n.Flow)
	}
	if got := n.Outbound("test-0")["flow"]; got != "xtls-rprx-vision" {
		t.Fatalf("outbound flow = %v", got)
	}
}

// Win kernel carries the VLESS encryption client half
// (slim/kernel-slim.patch). Vision flow must NOT be emitted
// on top of it: sing-vmess's VisionConn assumes a TLS conn
// beneath it, and over the encryption CommonConn the
// response seed addons leaked into the payload (chain SOCKS
// handshake read 18 as its version byte, airport direct TLS
// corrupted; Liu log 2026-12-23 13:16 — an HTTPS chain probe
// passing once did not prove the path). The stored node
// keeps its flow; only the emitted outbound drops it.
func TestVlessEncryptionEmittedAndDropsFlow(t *testing.T) {
	n := mustParse(t, "vless://00000000-1111-2222-3333-444444444444@example.com:443?encryption=mlkem768x25519plus.native.0rtt.AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8&security=tls&sni=example.com&flow=xtls-rprx-vision&type=tcp#JP")
	if !n.HasVLESSEncryption() {
		t.Fatal("encryption not retained on node")
	}
	out := n.Outbound("test-0")
	if out["encryption"] != "mlkem768x25519plus.native.0rtt.AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8" {
		t.Fatalf("encryption must reach kernel config: %v", out)
	}
	if _, has := out["flow"]; has {
		t.Fatalf("flow must not be emitted over encryption: %v", out)
	}
	if n.Flow != "xtls-rprx-vision" {
		t.Fatalf("stored node flow must be kept: %q", n.Flow)
	}
	// encryption=none stays off and keeps flow.
	n2 := mustParse(t, "vless://00000000-1111-2222-3333-444444444444@example.com:443?encryption=none&security=reality&sni=www.apple.com&pbk=PUBKEY&flow=xtls-rprx-vision&type=tcp#JP")
	out2 := n2.Outbound("test-0")
	if _, has := out2["encryption"]; has {
		t.Fatalf("encryption=none must not emit: %v", out2)
	}
	if out2["flow"] != "xtls-rprx-vision" {
		t.Fatalf("flow lost: %v", out2)
	}
	// Panel placeholder single tokens (Liu log: HK nodes with a
	// 1-segment encryption value) must not reach the kernel:
	// it rejects the whole config and every node dies.
	for _, bad := range []string{"auto", "aes-128-gcm", "mlkem768x25519plus", "mlkem768x25519plus.native.0rtt.SHORT"} {
		n3 := mustParse(t, "vless://00000000-1111-2222-3333-444444444444@example.com:443?encryption="+bad+"&security=reality&sni=www.apple.com&pbk=PUBKEY&flow=xtls-rprx-vision&type=tcp#HK")
		if n3.HasVLESSEncryption() {
			t.Fatalf("invalid encryption %q must count as off", bad)
		}
		out3 := n3.Outbound("test-0")
		if _, has := out3["encryption"]; has {
			t.Fatalf("invalid encryption %q must not emit: %v", bad, out3)
		}
		if out3["flow"] != "xtls-rprx-vision" {
			t.Fatalf("flow must survive invalid encryption %q: %v", bad, out3)
		}
	}
}

func TestVlessRawTransportIsTCP(t *testing.T) {
	n := mustParse(t, "vless://00000000-1111-2222-3333-444444444444@example.com:443?security=reality&sni=www.apple.com&pbk=PUBKEY&type=raw#JP")
	if n.Transport != "tcp" {
		t.Fatalf("transport = %q, want tcp", n.Transport)
	}
	if _, has := n.Outbound("test-0")["transport"]; has {
		t.Fatal("raw/tcp must not emit a transport block")
	}
}

func TestVlessQuicTransportEmitted(t *testing.T) {
	n := mustParse(t, "vless://00000000-1111-2222-3333-444444444444@example.com:443?security=tls&sni=example.com&type=quic#JP")
	tr, ok := n.Outbound("test-0")["transport"].(map[string]any)
	if !ok || tr["type"] != "quic" {
		t.Fatalf("quic transport missing (would dial TCP to UDP server): %v", n.Outbound("test-0"))
	}
}

func TestVlessWsSniAlpnHostFallbacks(t *testing.T) {
	// CDN WS node: cert name only in host, no sni, no alpn,
	// path without leading slash.
	n := mustParse(t, "vless://00000000-1111-2222-3333-444444444444@cdn.example.net:443?security=tls&type=ws&host=jp.example.com&path=ws-path#JP")
	out := n.Outbound("test-0")
	tls, ok := out["tls"].(map[string]any)
	if !ok {
		t.Fatalf("tls missing: %v", out)
	}
	if tls["server_name"] != "jp.example.com" {
		t.Fatalf("server_name = %v, want host fallback jp.example.com", tls["server_name"])
	}
	if alpn, _ := tls["alpn"].([]string); len(alpn) != 1 || alpn[0] != "http/1.1" {
		t.Fatalf("alpn = %v, want [http/1.1] for ws", tls["alpn"])
	}
	tr, ok := out["transport"].(map[string]any)
	if !ok || tr["path"] != "/ws-path" {
		t.Fatalf("ws path not normalized: %v", out["transport"])
	}
	headers, _ := tr["headers"].(map[string]any)
	if headers["Host"] != "jp.example.com" {
		t.Fatalf("ws Host header = %v", headers)
	}
}

func TestVlessWsHostHeaderSurvivesIPPinning(t *testing.T) {
	// No host param at all: Host must come from SNI so that
	// replacing server with a pre-resolved IP (delay test /
	// DNS override) does not send the IP as CDN Host.
	n := mustParse(t, "vless://00000000-1111-2222-3333-444444444444@cdn.example.net:443?security=tls&sni=jp.example.com&type=ws&path=/ws#JP")
	tr, ok := n.Outbound("test-0")["transport"].(map[string]any)
	if !ok {
		t.Fatal("transport missing")
	}
	headers, _ := tr["headers"].(map[string]any)
	if headers["Host"] != "jp.example.com" {
		t.Fatalf("ws Host header = %v, want SNI fallback", headers)
	}
}

func TestVlessEncryptionFromClashAndSingBox(t *testing.T) {
	yaml := "proxies:\n  - name: JP\n    type: vless\n    server: example.com\n    port: 443\n    uuid: 00000000-1111-2222-3333-444444444444\n    tls: true\n    servername: example.com\n    encryption: mlkem768x25519plus.native.0rtt.AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8\n"
	res, ok := ParseStructuredImport(yaml)
	if !ok || len(res.Nodes) != 1 {
		t.Fatalf("clash parse ok=%v nodes=%d errs=%v", ok, len(res.Nodes), res.Errors)
	}
	if res.Nodes[0].Encryption == "" {
		t.Fatal("clash encryption dropped")
	}
	js := `{"outbounds":[{"type":"vless","tag":"JP","server":"example.com","server_port":443,"uuid":"00000000-1111-2222-3333-444444444444","encryption":"mlkem768x25519plus.native.0rtt.AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8","tls":{"enabled":true,"server_name":"example.com"}}]}`
	res, ok = ParseStructuredImport(js)
	if !ok || len(res.Nodes) != 1 {
		t.Fatalf("sing-box parse ok=%v nodes=%d errs=%v", ok, len(res.Nodes), res.Errors)
	}
	if res.Nodes[0].Encryption == "" {
		t.Fatal("sing-box encryption dropped")
	}
}

// 良心云 TCP+TLS nodes (Liu log 2026-12-23 16:33): as chain
// fronts the SOCKS handshake read garbage version byte 8 and
// direct dials were forcibly closed — the signature of the
// encryption layer being silently dropped while flow stayed.
// Panels emit the encryption key segment in standard base64
// (+, /, = padding), and an unencoded "+" in a share link
// arrives as a space after query decoding; both spellings
// must normalize to the rawurl form the kernel parses.
func TestVlessEncryptionStandardBase64Key(t *testing.T) {
	// 32-byte key whose standard base64 is
	// +//+AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxw= and whose
	// rawurl form is -__-AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxw.
	want := "mlkem768x25519plus.native.0rtt.-__-AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxw"
	for _, link := range []string{
		// Percent-encoded standard base64.
		"vless://00000000-1111-2222-3333-444444444444@example.com:443?encryption=mlkem768x25519plus.native.0rtt.%2B%2F%2F%2BAAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxw%3D&security=tls&sni=example.com&flow=xtls-rprx-vision&type=tcp#SG",
		// Raw "+" unencoded: query decoding turns it into a space.
		"vless://00000000-1111-2222-3333-444444444444@example.com:443?encryption=mlkem768x25519plus.native.0rtt.+//+AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxw=&security=tls&sni=example.com&flow=xtls-rprx-vision&type=tcp#SG",
	} {
		n := mustParse(t, link)
		if !n.HasVLESSEncryption() {
			t.Fatalf("encryption dropped for %q", link)
		}
		out := n.Outbound("front-0")
		if out["encryption"] != want {
			t.Fatalf("encryption = %v, want %v", out["encryption"], want)
		}
		if _, has := out["flow"]; has {
			t.Fatalf("flow must not be emitted over encryption: %v", out)
		}
	}
}

// Android infers TLS from an explicit SNI on TCP too; Win
// excluded TCP and dialed plaintext at a TLS server.
func TestVlessTcpSniInfersTls(t *testing.T) {
	n := mustParse(t, "vless://00000000-1111-2222-3333-444444444444@example.com:443?sni=example.com&type=tcp#SG")
	if n.Security != "tls" {
		t.Fatalf("security = %q, want tls", n.Security)
	}
	if _, has := n.Outbound("proxy")["tls"]; !has {
		t.Fatal("tls block missing from outbound")
	}
}
