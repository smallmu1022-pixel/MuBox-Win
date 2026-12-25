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

func TestParseRejectsXHTTP(t *testing.T) {
	for _, raw := range []string{
		"vless://00000000-1111-2222-3333-444444444444@example.com:9163?security=reality&sni=www.apple.com&fp=chrome&pbk=PUBKEY&type=xhttp&host=example.com&path=%2Fup&mode=auto#XHTTP",
		"vless://00000000-1111-2222-3333-444444444444@example.com:9163?security=tls&type=splithttp&path=%2Fup#SplitHTTP",
		"trojan://secret@example.com:443?security=tls&type=XHTTP&path=%2Fup#TJ-XHTTP",
		// downloadSettings without type= is still an XHTTP link.
		"vless://00000000-1111-2222-3333-444444444444@example.com:9163?security=reality&pbk=PUBKEY&extra=%7B%22downloadSettings%22%3A%7B%22address%22%3A%22203.0.113.7%22%2C%22port%22%3A9410%7D%7D#DL",
	} {
		n, err := ParseLink(raw)
		if err == nil || n != nil {
			t.Fatalf("XHTTP link must be rejected, got node=%v err=%v", n, err)
		}
		if !strings.Contains(err.Error(), "Win 版不支持 XHTTP") {
			t.Fatalf("error must say Win 版不支持 XHTTP, got %v", err)
		}
	}
	// In a subscription, XHTTP entries surface as structured
	// skipped nodes (folded into one summary line, itemised in
	// the log); other nodes still import (no silent drop, no
	// fake node, no per-entry error lines).
	res := ParseImport("vless://00000000-1111-2222-3333-444444444444@example.com:9163?security=reality&pbk=PUBKEY&type=xhttp#X\n" +
		"trojan://secret@example.com:443?sni=example.com#OK\n")
	if len(res.Nodes) != 1 || len(res.Errors) != 0 || len(res.SkippedNodes) != 1 ||
		res.SkippedNodes[0].Category != "xhttp" ||
		!strings.Contains(res.SkippedNodes[0].Reason, "Win 版不支持 XHTTP") {
		t.Fatalf("import with XHTTP wrong: nodes=%d errors=%v skipped=%v",
			len(res.Nodes), res.Errors, res.SkippedNodes)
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

func TestIsInfoName(t *testing.T) {
	for _, name := range []string{"剩余流量：100GB", "距离下次重置剩余：10天", "套餐到期：2027-01-01"} {
		if !IsInfoName(name) {
			t.Fatalf("info name not detected: %s", name)
		}
	}
	for _, name := range []string{"HK香港高速01", "JP日本高速05", "UK-SOCKS-9800"} {
		if IsInfoName(name) {
			t.Fatalf("real node flagged info: %s", name)
		}
	}
}
