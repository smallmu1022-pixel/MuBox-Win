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
	if len(headers) != 1 || headers["Host"] != "jp.example.com" {
		t.Fatalf("duplicate host headers: %v", headers)
	}
}
