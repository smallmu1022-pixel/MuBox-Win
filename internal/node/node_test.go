package node

import (
	"encoding/base64"
	"strings"
	"testing"
)

func mustParse(t *testing.T, raw string) *Node {
	t.Helper()
	n, err := ParseLink(raw)
	if err != nil {
		t.Fatalf("ParseLink(%q): %v", raw, err)
	}
	return n
}

func TestParseVLESSRealityVision(t *testing.T) {
	n := mustParse(t, "vless://00000000-1111-2222-3333-444444444444@example.com:443?encryption=none&security=reality&sni=www.apple.com&fp=chrome&pbk=PUBKEY&sid=ab12&flow=xtls-rprx-vision&type=tcp#UK-Vision")
	if n.Protocol != "vless" || n.Flow != "xtls-rprx-vision" || n.PublicKey != "PUBKEY" || n.ShortID != "ab12" {
		t.Fatalf("unexpected node: %+v", n)
	}
	out := n.Outbound("proxy")
	tls := out["tls"].(map[string]any)
	reality := tls["reality"].(map[string]any)
	if reality["public_key"] != "PUBKEY" || tls["server_name"] != "www.apple.com" {
		t.Fatalf("tls outbound wrong: %v", tls)
	}
	if _, ok := out["transport"]; ok {
		t.Fatalf("tcp must not emit transport: %v", out)
	}
}

func TestParseVLESSXHTTPDownloadSettings(t *testing.T) {
	extra := `{"downloadSettings":{"address":"203.0.113.7","port":9410,"security":"reality","realitySettings":{"serverName":"www.apple.com","publicKey":"DLKEY","shortId":"cd34","fingerprint":"chrome"},"xhttpSettings":{"path":"/dl","host":"cdn.example.com","mode":"stream-up"}}}`
	raw := "vless://00000000-1111-2222-3333-444444444444@example.com:9163?security=reality&sni=www.apple.com&fp=chrome&pbk=PUBKEY&type=xhttp&host=example.com&path=%2Fup&mode=auto&extra=" + extra + "#XHTTP"
	// extra must be URL-escaped in a real link; rebuild properly.
	raw = "vless://00000000-1111-2222-3333-444444444444@example.com:9163?security=reality&sni=www.apple.com&fp=chrome&pbk=PUBKEY&type=xhttp&host=example.com&path=%2Fup&mode=auto&extra=" +
		strings.NewReplacer(`"`, "%22", "{", "%7B", "}", "%7D", ":", "%3A", ",", "%2C", "/", "%2F").Replace(extra) + "#XHTTP"
	n := mustParse(t, raw)
	out := n.Outbound("proxy")
	tr := out["transport"].(map[string]any)
	if tr["type"] != "xhttp" || tr["mode"] != "auto" || tr["path"] != "/up" {
		t.Fatalf("xhttp transport wrong: %v", tr)
	}
	ds := tr["download_settings"].(map[string]any)
	if ds["server"] != "203.0.113.7" || ds["server_port"] != 9410 || ds["path"] != "/dl" {
		t.Fatalf("download_settings wrong: %v", ds)
	}
	if _, ok := ds["host"]; ok {
		t.Fatalf("download_settings must not carry host (overlay has no such field): %v", ds)
	}
	dtls := ds["tls"].(map[string]any)
	if dtls["reality"].(map[string]any)["public_key"] != "DLKEY" {
		t.Fatalf("download reality wrong: %v", dtls)
	}
}

func TestParseTrojanWS(t *testing.T) {
	n := mustParse(t, "trojan://secret@example.com:443?security=tls&sni=example.com&type=ws&host=cdn.example.com&path=%2Fws#TJ")
	out := n.Outbound("proxy")
	tr := out["transport"].(map[string]any)
	if tr["type"] != "ws" || tr["headers"].(map[string]any)["Host"] != "cdn.example.com" {
		t.Fatalf("ws transport wrong: %v", tr)
	}
}

func TestParseHysteria2(t *testing.T) {
	n := mustParse(t, "hysteria2://secret@example.com:443?sni=example.com&insecure=1&obfs=salamander&obfs-password=obfspw&upmbps=50&downmbps=200#HY2")
	out := n.Outbound("proxy")
	if out["up_mbps"] != 50 || out["down_mbps"] != 200 {
		t.Fatalf("hy2 bandwidth wrong: %v", out)
	}
	if out["obfs"].(map[string]any)["type"] != "salamander" {
		t.Fatalf("hy2 obfs wrong: %v", out)
	}
	if out["tls"].(map[string]any)["insecure"] != true {
		t.Fatalf("hy2 insecure wrong: %v", out)
	}
}

func TestParseAnyTLS(t *testing.T) {
	n := mustParse(t, "anytls://secret@example.com:443?sni=example.com&fp=chrome#AT")
	if n.Security != "tls" {
		t.Fatalf("anytls must default to tls, got %q", n.Security)
	}
}

func TestParseSocksAndHTTP(t *testing.T) {
	n := mustParse(t, "socks5://user:pass@example.com:1080#SK")
	out := n.Outbound("proxy")
	if out["version"] != "5" || out["username"] != "user" {
		t.Fatalf("socks outbound wrong: %v", out)
	}
	// base64 userinfo variant
	enc := base64.StdEncoding.EncodeToString([]byte("user2:pass2"))
	n2 := mustParse(t, "socks://"+enc+"@example.com:1080#SK2")
	if n2.Username != "user2" || n2.Password != "pass2" {
		t.Fatalf("base64 socks userinfo wrong: %+v", n2)
	}
	h := mustParse(t, "https://user:pass@example.com:8443#HP")
	if h.Protocol != "http" || h.Security != "tls" {
		t.Fatalf("https proxy wrong: %+v", h)
	}
}

func TestParseRejects(t *testing.T) {
	for _, raw := range []string{
		"vmess://abc@example.com:443#VM",                                   // not in six protocols
		"vless://@example.com:443#no-uuid",                                 // missing uuid
		"vless://00000000-1111-2222-3333-444444444444@example.com#no-port", // missing port
		"vless://00000000-1111-2222-3333-444444444444@example.com:443?security=reality#no-pbk",
		"trojan://@example.com:443#no-pass",
	} {
		if _, err := ParseLink(raw); err == nil {
			t.Fatalf("ParseLink(%q) should fail", raw)
		}
	}
}

func TestParseImportFiltersInfoNodes(t *testing.T) {
	text := "trojan://secret@127.0.0.1:443?sni=example.com#剩余流量：100GB\n" +
		"trojan://secret@example.com:443?sni=example.com#日本节点\n" +
		"not-a-link\n"
	res := ParseImport(text)
	if len(res.Nodes) != 1 || res.Skipped != 1 || len(res.Errors) != 1 {
		t.Fatalf("import result wrong: nodes=%d skipped=%d errors=%v", len(res.Nodes), res.Skipped, res.Errors)
	}
}

func TestParseImportBase64Subscription(t *testing.T) {
	body := "trojan://secret@example.com:443?sni=example.com#A\nanytls://secret@example.com:443?sni=example.com#B\n"
	res := ParseImport(base64.StdEncoding.EncodeToString([]byte(body)))
	if len(res.Nodes) != 2 {
		t.Fatalf("base64 subscription: got %d nodes, errors %v", len(res.Nodes), res.Errors)
	}
}
