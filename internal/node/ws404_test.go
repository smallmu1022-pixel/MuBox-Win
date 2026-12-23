package node

import "testing"

// WS upgrade 404 regressions (Liu log 2026-12-23): every WS node
// answered "unexpected HTTP response status: 404" while TCP ping
// succeeded.
func TestWS404EarlyDataHeaderDefault(t *testing.T) {
	// maxEarlyData spelling without eh/ed used to leave the
	// header name empty; the kernel then appends early data to
	// the path and the vhost route 404s.
	n, err := ParseLink("vless://00000000-1111-2222-3333-444444444444@cdn.example.net:443?security=tls&type=ws&host=jp.example.com&path=%2Fws&maxEarlyData=2048#JP")
	if err != nil {
		t.Fatal(err)
	}
	tr := n.transportOptions()
	if tr["max_early_data"] != 2048 || tr["early_data_header_name"] != "Sec-WebSocket-Protocol" {
		t.Fatalf("early data header not defaulted: %v", tr)
	}
	// Stored node carrying max_early_data alone (old import)
	// must also emit the header name.
	stored := &Node{Protocol: "vless", Transport: "ws", Path: "/ws", MaxEarlyData: 1024}
	tr = stored.transportOptions()
	if tr["early_data_header_name"] != "Sec-WebSocket-Protocol" {
		t.Fatalf("stored early data header not defaulted: %v", tr)
	}
}

func TestWS404ALPNForcedHTTP11(t *testing.T) {
	n, err := ParseLink("vless://00000000-1111-2222-3333-444444444444@cdn.example.net:443?security=tls&type=ws&host=jp.example.com&path=%2Fws&alpn=h2,http/1.1#JP")
	if err != nil {
		t.Fatal(err)
	}
	tls := n.tlsOptions()
	alpn, _ := tls["alpn"].([]string)
	if len(alpn) != 1 || alpn[0] != "http/1.1" {
		t.Fatalf("ws alpn must force http/1.1, got %v", tls["alpn"])
	}
}

func TestWS404SingleHostHeader(t *testing.T) {
	n := &Node{Protocol: "vless", Transport: "ws", Path: "/ws", Host: "jp.example.com",
		TransportHeaders: map[string]string{"host": "wrong.example.com"}}
	tr := n.transportOptions()
	headers, _ := tr["headers"].(map[string]any)
	hostCount := 0
	for k := range headers {
		if k == "Host" || k == "host" {
			hostCount++
		}
	}
	if hostCount != 1 || headers["Host"] != "jp.example.com" {
		t.Fatalf("duplicate host headers: %v", headers)
	}
}

// 良心云 WS 404 (Liu log 2026-12-23, 0.2.1): pinned IP fixed, WS
// upgrade still 404. Android OutboundFixer sends a browser
// User-Agent on every WS upgrade; Win sent none.
func TestWSBrowserUserAgentLikeAndroid(t *testing.T) {
	// No fp -> Firefox UA, empty path -> "/".
	n, err := ParseLink("vless://00000000-1111-2222-3333-444444444444@cdn.example.net:443?security=tls&type=ws&host=jp.example.com#JP")
	if err != nil {
		t.Fatal(err)
	}
	tr := n.transportOptions()
	headers, _ := tr["headers"].(map[string]any)
	ua, _ := headers["User-Agent"].(string)
	if ua == "" || tr["path"] != "/" {
		t.Fatalf("ws UA/path not defaulted like Android: path=%v headers=%v", tr["path"], headers)
	}
	// chrome fp -> Chrome UA.
	n2, err := ParseLink("vless://00000000-1111-2222-3333-444444444444@cdn.example.net:443?security=tls&type=ws&host=jp.example.com&path=%2Fws&fp=chrome#JP")
	if err != nil {
		t.Fatal(err)
	}
	h2, _ := n2.transportOptions()["headers"].(map[string]any)
	if ua2, _ := h2["User-Agent"].(string); len(ua2) < 7 || ua2[:7] != "Mozilla" {
		t.Fatalf("chrome ws UA missing: %v", h2)
	}
	// Stored User-Agent is never overwritten.
	stored := &Node{Protocol: "vless", Transport: "ws", Path: "/ws", Host: "jp.example.com",
		TransportHeaders: map[string]string{"User-Agent": "Custom/1.0"}}
	h3, _ := stored.transportOptions()["headers"].(map[string]any)
	if h3["User-Agent"] != "Custom/1.0" {
		t.Fatalf("stored UA overwritten: %v", h3)
	}
}
