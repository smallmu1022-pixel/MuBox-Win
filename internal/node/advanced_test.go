package node

import (
	"encoding/base64"
	"encoding/hex"
	"net/url"
	"strings"
	"testing"
)

func linkWith(t *testing.T, base string, params map[string]string, name string) string {
	t.Helper()
	q := url.Values{}
	for k, v := range params {
		q.Set(k, v)
	}
	return base + "?" + q.Encode() + "#" + url.PathEscape(name)
}

func pinHex() string {
	raw := make([]byte, 32)
	for i := range raw {
		raw[i] = byte(i)
	}
	return hex.EncodeToString(raw)
}

func pinB64() string {
	raw, _ := hex.DecodeString(pinHex())
	return base64.StdEncoding.EncodeToString(raw)
}

func colonPinHex() string {
	h := strings.ToUpper(pinHex())
	var parts []string
	for i := 0; i < len(h); i += 2 {
		parts = append(parts, h[i:i+2])
	}
	return strings.Join(parts, ":")
}

func tlsOf(t *testing.T, n *Node) map[string]any {
	t.Helper()
	out := n.Outbound("proxy")
	tls, ok := out["tls"].(map[string]any)
	if !ok {
		t.Fatalf("no tls in outbound: %v", out)
	}
	return tls
}

func TestAdvancedLinkVLESSWS(t *testing.T) {
	echDER := []byte{0, 4, 0xfe, 0x0d, 1, 2, 3, 4, 5, 6, 7, 8}
	echB64 := base64.StdEncoding.EncodeToString(echDER)
	certPEM := "-----BEGIN CERTIFICATE-----\nMIIBszCCAVmgAwIBAgIUFAKE\n-----END CERTIFICATE-----"
	raw := linkWith(t, "vless://11111111-2222-3333-4444-555555555555@example.com:443", map[string]string{
		"security": "tls", "sni": "example.com", "type": "ws",
		"host": "cdn.example.com", "path": "/ws",
		"pcs": pinHex(), "certificate": certPEM,
		"certificate_public_key_sha256": pinB64(),
		"disable_sni":                   "1", "session_ticket": "0",
		"fragment": "disorder", "fragment_fallback_delay": "300ms",
		"ech": echB64, "min_version": "1.2", "max_version": "1.3",
		"ed":      "2048",
		"headers": `{"User-Agent":"MuBox/1.0","X-Test":"1"}`,
		"mux":     "1", "mux_protocol": "smux", "mux_max_connections": "4",
		"mux_min_streams": "2", "mux_max_streams": "8", "mux_padding": "1",
		"mux_brutal_up": "50", "mux_brutal_down": "100",
	}, "ADV")
	n := mustParse(t, raw)
	out := n.Outbound("proxy")
	tls := tlsOf(t, n)
	if got := tls["certificate_sha256"].([]string); len(got) != 1 || got[0] != pinB64() {
		t.Fatalf("pcs must become base64 certificate_sha256: %v", tls)
	}
	if got := tls["certificate_public_key_sha256"].([]string); got[0] != pinB64() {
		t.Fatalf("public key pin lost: %v", tls)
	}
	if cert := tls["certificate"].([]string); cert[0] != "-----BEGIN CERTIFICATE-----" {
		t.Fatalf("certificate PEM lost: %v", tls)
	}
	if tls["disable_sni"] != true || tls["fragment"] != "disorder" ||
		tls["fragment_fallback_delay"] != "300ms" ||
		tls["min_version"] != "1.2" || tls["max_version"] != "1.3" {
		t.Fatalf("tls advanced lost: %v", tls)
	}
	ech := tls["ech"].(map[string]any)
	if ech["enabled"] != true {
		t.Fatalf("ech not enabled: %v", ech)
	}
	config := ech["config"].([]string)
	if config[0] != "-----BEGIN ECH CONFIGS-----" || config[1] != echB64 {
		t.Fatalf("ech config must be PEM of the link value: %v", config)
	}
	if _, ok := tls["session_ticket"]; ok {
		t.Fatal("sing-box has no session_ticket field; must not emit it")
	}
	if !n.DisableSessionTicket {
		t.Fatal("session_ticket=0 must be preserved on the node")
	}
	tr := out["transport"].(map[string]any)
	if tr["max_early_data"] != 2048 || tr["early_data_header_name"] != "Sec-WebSocket-Protocol" {
		t.Fatalf("ws early data lost: %v", tr)
	}
	headers := tr["headers"].(map[string]any)
	if headers["Host"] != "cdn.example.com" || headers["User-Agent"] != "MuBox/1.0" || headers["X-Test"] != "1" {
		t.Fatalf("ws headers lost: %v", headers)
	}
	mux := out["multiplex"].(map[string]any)
	if mux["enabled"] != true || mux["protocol"] != "smux" ||
		mux["max_connections"] != 4 || mux["min_streams"] != 2 ||
		mux["max_streams"] != 8 || mux["padding"] != true {
		t.Fatalf("multiplex lost: %v", mux)
	}
	brutal := mux["brutal"].(map[string]any)
	if brutal["up_mbps"] != 50 || brutal["down_mbps"] != 100 {
		t.Fatalf("brutal lost: %v", brutal)
	}
}

func TestAdvancedGRPCAndHTTPUpgradeAndHTTP(t *testing.T) {
	n := mustParse(t, linkWith(t, "trojan://secret@example.com:443", map[string]string{
		"sni": "example.com", "type": "grpc", "serviceName": "svc",
		"idle_timeout": "60s", "ping_timeout": "15", "permit_without_stream": "1",
	}, "G"))
	tr := n.Outbound("proxy")["transport"].(map[string]any)
	if tr["idle_timeout"] != "60s" || tr["ping_timeout"] != "15s" ||
		tr["permit_without_stream"] != true || tr["service_name"] != "svc" {
		t.Fatalf("grpc advanced lost: %v", tr)
	}

	n = mustParse(t, linkWith(t, "vless://11111111-2222-3333-4444-555555555555@example.com:443", map[string]string{
		"security": "tls", "sni": "example.com", "type": "httpupgrade",
		"host": "cdn.example.com", "path": "/up",
		"headers": `{"User-Agent":"UA","Host":"ignored.example.com"}`,
	}, "HU"))
	tr = n.Outbound("proxy")["transport"].(map[string]any)
	headers := tr["headers"].(map[string]any)
	if tr["host"] != "cdn.example.com" || headers["User-Agent"] != "UA" {
		t.Fatalf("httpupgrade headers lost: %v", tr)
	}
	if _, dup := headers["Host"]; dup {
		t.Fatalf("httpupgrade Host must stay in host field only: %v", tr)
	}

	n = mustParse(t, linkWith(t, "trojan://secret@example.com:443", map[string]string{
		"sni": "example.com", "type": "http", "host": "h.example.com",
		"path": "/h2", "method": "PUT", "idle_timeout": "30s",
		"headers": `{"X-A":"b"}`,
	}, "H2"))
	tr = n.Outbound("proxy")["transport"].(map[string]any)
	if tr["method"] != "PUT" || tr["idle_timeout"] != "30s" ||
		tr["headers"].(map[string]any)["X-A"] != "b" {
		t.Fatalf("http transport advanced lost: %v", tr)
	}
}

func TestAdvancedWSEarlyDataForms(t *testing.T) {
	// Xray path-embedded form.
	n := mustParse(t, "vless://11111111-2222-3333-4444-555555555555@example.com:443?security=tls&sni=example.com&type=ws&host=cdn.example.com&path=%2Fws%3Fed%3D1024#ED")
	tr := n.Outbound("proxy")["transport"].(map[string]any)
	if tr["path"] != "/ws" || tr["max_early_data"] != 1024 ||
		tr["early_data_header_name"] != "Sec-WebSocket-Protocol" {
		t.Fatalf("path ed form lost: %v", tr)
	}
	// mihomo long forms with explicit header name.
	n = mustParse(t, linkWith(t, "trojan://secret@example.com:443", map[string]string{
		"sni": "example.com", "type": "ws", "path": "/ws",
		"maxEarlyData": "512", "early-data-header-name": "X-Early",
	}, "ED2"))
	tr = n.Outbound("proxy")["transport"].(map[string]any)
	if tr["max_early_data"] != 512 || tr["early_data_header_name"] != "X-Early" {
		t.Fatalf("long early-data form lost: %v", tr)
	}
}

func TestAdvancedMuxJSONAndECHForms(t *testing.T) {
	n := mustParse(t, linkWith(t, "vless://11111111-2222-3333-4444-555555555555@example.com:443", map[string]string{
		"security": "tls", "sni": "example.com",
		"mux": `{"enabled":true,"protocol":"h2mux","max_connections":2,"padding":true,"brutal":{"enabled":true,"up_mbps":10,"down_mbps":20}}`,
		"ech": "ech.example.com+https://dns.example.com/dns-query",
	}, "MJ"))
	mux := n.Outbound("proxy")["multiplex"].(map[string]any)
	if mux["protocol"] != "h2mux" || mux["max_connections"] != 2 || mux["padding"] != true {
		t.Fatalf("mux JSON lost: %v", mux)
	}
	ech := tlsOf(t, n)["ech"].(map[string]any)
	if ech["query_server_name"] != "ech.example.com" {
		t.Fatalf("ech lookup form lost: %v", ech)
	}
	// ech=1: enabled, DNS lookup for the SNI.
	n = mustParse(t, "trojan://secret@example.com:443?sni=example.com&ech=1#E1")
	ech = tlsOf(t, n)["ech"].(map[string]any)
	if ech["enabled"] != true || len(ech) != 1 {
		t.Fatalf("ech=1 wrong: %v", ech)
	}
}

func TestAdvancedHysteria2AndAnyTLS(t *testing.T) {
	n := mustParse(t, linkWith(t, "hysteria2://secret@example.com:443", map[string]string{
		"sni": "example.com", "pinSHA256": colonPinHex(), "disable_sni": "1",
		"fragment": "segment", "ech": "1",
	}, "HY"))
	tls := tlsOf(t, n)
	if got := tls["certificate_sha256"].([]string); got[0] != pinB64() {
		t.Fatalf("hy2 pinSHA256 lost: %v", tls)
	}
	if tls["disable_sni"] != true || tls["ech"].(map[string]any)["enabled"] != true {
		t.Fatalf("hy2 tls advanced lost: %v", tls)
	}
	if _, ok := tls["fragment"]; ok {
		t.Fatal("fragment is TCP-only; must not emit for hysteria2 QUIC")
	}

	n = mustParse(t, linkWith(t, "anytls://secret@example.com:443", map[string]string{
		"sni": "example.com", "idle_session_check_interval": "10s",
		"idle_session_timeout": "45", "min_idle_session": "3",
		"client_metadata": "meta", "pcs": pinHex(),
	}, "AT"))
	out := n.Outbound("proxy")
	if out["idle_session_check_interval"] != "10s" ||
		out["idle_session_timeout"] != "45s" || out["min_idle_session"] != 3 ||
		out["client_metadata"] != "meta" {
		t.Fatalf("anytls idle fields lost: %v", out)
	}
	if got := tlsOf(t, n)["certificate_sha256"].([]string); got[0] != pinB64() {
		t.Fatalf("anytls pcs lost: %v", out)
	}
}

func TestAdvancedRealityAndInvalidValues(t *testing.T) {
	n := mustParse(t, linkWith(t, "vless://11111111-2222-3333-4444-555555555555@example.com:443", map[string]string{
		"security": "reality", "sni": "www.apple.com", "pbk": "PK",
		"fragment": "record", "pcs": pinHex(), "ech": "1",
	}, "R"))
	tls := tlsOf(t, n)
	if tls["fragment"] != "record" {
		t.Fatalf("reality fragment lost: %v", tls)
	}
	if _, ok := tls["certificate_sha256"]; ok {
		t.Fatal("pinning must not be emitted on top of reality")
	}
	if _, ok := tls["ech"]; ok {
		t.Fatal("ech must not be emitted on top of reality")
	}
	if len(n.CertSHA256) != 1 || !n.ECHEnabled {
		t.Fatal("reality node must still carry the fields for round-trip")
	}
	// Invalid pin / fragment / mux protocol are dropped, not
	// emitted into a config the kernel would reject wholesale.
	n = mustParse(t, "trojan://secret@example.com:443?sni=example.com&pcs=not-a-pin&fragment=bogus&mux=1&mux_protocol=bogus#BAD")
	tls = tlsOf(t, n)
	if _, ok := tls["certificate_sha256"]; ok {
		t.Fatalf("invalid pin emitted: %v", tls)
	}
	if _, ok := tls["fragment"]; ok {
		t.Fatalf("invalid fragment emitted: %v", tls)
	}
	mux := n.Outbound("proxy")["multiplex"].(map[string]any)
	if _, ok := mux["protocol"]; ok {
		t.Fatalf("invalid mux protocol emitted: %v", mux)
	}
}

func TestAdvancedSingBoxJSONImport(t *testing.T) {
	doc := `{"outbounds":[{
		"type":"vless","tag":"JP","server":"a.example.com","server_port":443,
		"uuid":"11111111-2222-3333-4444-555555555555","packet_encoding":"xudp",
		"multiplex":{"enabled":true,"protocol":"yamux","max_streams":6,"padding":true,
			"brutal":{"enabled":true,"up_mbps":30,"down_mbps":60}},
		"transport":{"type":"ws","path":"/ws","max_early_data":2048,
			"early_data_header_name":"Sec-WebSocket-Protocol",
			"headers":{"Host":"cdn.example.com","User-Agent":"UA"}},
		"tls":{"enabled":true,"server_name":"a.example.com","disable_sni":true,
			"certificate_sha256":["` + pinB64() + `"],
			"certificate":["-----BEGIN CERTIFICATE-----","MIIB","-----END CERTIFICATE-----"],
			"fragment":"segment","fragment_fallback_delay":"200ms",
			"ech":{"enabled":true,"query_server_name":"ech.example.com"}}
	},{
		"type":"anytls","tag":"AT","server":"b.example.com","server_port":443,
		"password":"pw","idle_session_timeout":"40s","min_idle_session":2,
		"tls":{"enabled":true,"server_name":"b.example.com"}
	},{
		"type":"http","tag":"HP","server":"c.example.com","server_port":8443,
		"username":"u","password":"p","path":"/proxy","headers":{"X-A":"b"},
		"tls":{"enabled":true,"server_name":"c.example.com","certificate_sha256":["` + pinB64() + `"]}
	}]}`
	res := ParseImport(doc)
	if len(res.Nodes) != 3 {
		t.Fatalf("nodes=%d errors=%v", len(res.Nodes), res.Errors)
	}
	out := res.Nodes[0].Outbound("proxy")
	if out["packet_encoding"] != "xudp" {
		t.Fatalf("packet_encoding lost: %v", out)
	}
	mux := out["multiplex"].(map[string]any)
	if mux["protocol"] != "yamux" || mux["max_streams"] != 6 ||
		mux["brutal"].(map[string]any)["up_mbps"] != 30 {
		t.Fatalf("json multiplex lost: %v", mux)
	}
	tr := out["transport"].(map[string]any)
	if tr["max_early_data"] != 2048 ||
		tr["headers"].(map[string]any)["User-Agent"] != "UA" ||
		tr["headers"].(map[string]any)["Host"] != "cdn.example.com" {
		t.Fatalf("json ws advanced lost: %v", tr)
	}
	tls := tlsOf(t, res.Nodes[0])
	if tls["disable_sni"] != true || tls["fragment"] != "segment" ||
		tls["certificate_sha256"].([]string)[0] != pinB64() ||
		len(tls["certificate"].([]string)) != 3 ||
		tls["ech"].(map[string]any)["query_server_name"] != "ech.example.com" {
		t.Fatalf("json tls advanced lost: %v", tls)
	}
	at := res.Nodes[1].Outbound("proxy")
	if at["idle_session_timeout"] != "40s" || at["min_idle_session"] != 2 {
		t.Fatalf("json anytls idle lost: %v", at)
	}
	hp := res.Nodes[2].Outbound("proxy")
	if hp["path"] != "/proxy" || hp["headers"].(map[string]string)["X-A"] != "b" {
		t.Fatalf("json http path/headers lost: %v", hp)
	}
	if tlsOf(t, res.Nodes[2])["certificate_sha256"].([]string)[0] != pinB64() {
		t.Fatal("json http pin lost")
	}
}

func TestAdvancedClashYAMLImport(t *testing.T) {
	y := "proxies:\n" +
		"  - name: HK-WS\n" +
		"    type: vless\n" +
		"    server: a.example.com\n" +
		"    port: 443\n" +
		"    uuid: 11111111-2222-3333-4444-555555555555\n" +
		"    network: ws\n" +
		"    tls: true\n" +
		"    servername: a.example.com\n" +
		"    alpn: [h2, http/1.1]\n" +
		"    fingerprint: " + pinHex() + "\n" +
		"    disable-sni: true\n" +
		"    ws-opts:\n" +
		"      path: /ws\n" +
		"      max-early-data: 1024\n" +
		"      early-data-header-name: Sec-WebSocket-Protocol\n" +
		"      headers:\n" +
		"        Host: cdn.example.com\n" +
		"        User-Agent: UA\n" +
		"    ech-opts:\n" +
		"      enable: true\n" +
		"      query-server-name: ech.example.com\n" +
		"    smux:\n" +
		"      enabled: true\n" +
		"      protocol: smux\n" +
		"      max-connections: 3\n" +
		"      padding: true\n" +
		"      brutal-opts:\n" +
		"        enabled: true\n" +
		"        up: 40\n" +
		"        down: 80\n" +
		"  - name: JP-GRPC\n" +
		"    type: trojan\n" +
		"    server: b.example.com\n" +
		"    port: 443\n" +
		"    password: secret\n" +
		"    sni: b.example.com\n" +
		"    network: grpc\n" +
		"    grpc-opts:\n" +
		"      grpc-service-name: svc\n" +
		"      ping-interval: 20\n" +
		"    ca-str: |\n" +
		"      -----BEGIN CERTIFICATE-----\n" +
		"      MIIBszCCAVmgAwIBAgIUFAKE\n" +
		"      -----END CERTIFICATE-----\n" +
		"  - name: AT\n" +
		"    type: anytls\n" +
		"    server: c.example.com\n" +
		"    port: 443\n" +
		"    password: secret\n" +
		"    sni: c.example.com\n" +
		"    idle-session-timeout: 50s\n" +
		"    min-idle-session: 4\n" +
		"  - name: HY\n" +
		"    type: hysteria2\n" +
		"    server: d.example.com\n" +
		"    port: 443\n" +
		"    password: secret\n" +
		"    sni: d.example.com\n" +
		"    up: 50 Mbps\n" +
		"    down: 200 Mbps\n" +
		"    fingerprint: " + pinHex() + "\n" +
		"rules:\n  - MATCH,DIRECT\n"
	res := ParseImport(y)
	if len(res.Nodes) != 4 {
		t.Fatalf("nodes=%d errors=%v", len(res.Nodes), res.Errors)
	}
	out := res.Nodes[0].Outbound("proxy")
	tr := out["transport"].(map[string]any)
	if tr["max_early_data"] != 1024 ||
		tr["headers"].(map[string]any)["User-Agent"] != "UA" ||
		tr["headers"].(map[string]any)["Host"] != "cdn.example.com" {
		t.Fatalf("yaml ws advanced lost: %v", tr)
	}
	tls := tlsOf(t, res.Nodes[0])
	if tls["certificate_sha256"].([]string)[0] != pinB64() ||
		tls["disable_sni"] != true ||
		tls["ech"].(map[string]any)["query_server_name"] != "ech.example.com" ||
		len(tls["alpn"].([]string)) != 2 {
		t.Fatalf("yaml tls advanced lost: %v", tls)
	}
	mux := out["multiplex"].(map[string]any)
	if mux["max_connections"] != 3 || mux["padding"] != true ||
		mux["brutal"].(map[string]any)["down_mbps"] != 80 {
		t.Fatalf("yaml smux lost: %v", mux)
	}
	grpc := res.Nodes[1].Outbound("proxy")["transport"].(map[string]any)
	if grpc["service_name"] != "svc" || grpc["ping_timeout"] != "20s" {
		t.Fatalf("yaml grpc lost: %v", grpc)
	}
	if cert := tlsOf(t, res.Nodes[1])["certificate"].([]string); len(cert) != 3 {
		t.Fatalf("yaml ca-str block scalar lost: %v", cert)
	}
	at := res.Nodes[2].Outbound("proxy")
	if at["idle_session_timeout"] != "50s" || at["min_idle_session"] != 4 {
		t.Fatalf("yaml anytls idle lost: %v", at)
	}
	hy := res.Nodes[3].Outbound("proxy")
	if hy["up_mbps"] != 50 || hy["down_mbps"] != 200 {
		t.Fatalf("yaml hy2 bandwidth lost: %v", hy)
	}
	if tlsOf(t, res.Nodes[3])["certificate_sha256"].([]string)[0] != pinB64() {
		t.Fatal("yaml hy2 fingerprint lost")
	}
}

func TestAdvancedEditRoundTripAndOldForm(t *testing.T) {
	raw := linkWith(t, "vless://11111111-2222-3333-4444-555555555555@example.com:443", map[string]string{
		"security": "tls", "sni": "example.com", "type": "ws", "path": "/ws",
		"pcs": pinHex(), "ech": "1", "fragment": "segment",
		"disable_sni": "1", "session_ticket": "0", "ed": "2048",
		"mux": "1", "mux_protocol": "smux", "mux_max_streams": "8",
	}, "E")
	n := mustParse(t, raw)
	// Full form (Fields carries advanced): edit port only.
	f := n.Fields()
	f.Port = 8443
	if err := n.ApplyEdit(f); err != nil {
		t.Fatal(err)
	}
	assertAdvancedKept(t, n)
	// Old form: advanced fields all zero must not wipe them.
	f = n.Fields()
	f.Port = 9443
	f.CertSHA256, f.ECHConfig, f.Fragment = "", "", ""
	f.ECHEnabled, f.DisableSNI, f.DisableSessionTicket = false, false, false
	f.MaxEarlyData, f.EarlyDataHeaderName = 0, ""
	f.MuxEnabled, f.MuxProtocol, f.MuxMaxStreams = false, "", 0
	if err := n.ApplyEdit(f); err != nil {
		t.Fatal(err)
	}
	if n.Port != 9443 {
		t.Fatalf("port edit lost: %+v", n)
	}
	assertAdvancedKept(t, n)
	// Rename keeps everything (fragment-only rewrite).
	if err := n.Rename("E2"); err != nil {
		t.Fatal(err)
	}
	assertAdvancedKept(t, n)
	// Restart truth: stored Raw re-parses with advanced intact.
	re, err := ParseLink(n.Raw)
	if err != nil {
		t.Fatal(err)
	}
	assertAdvancedKept(t, re)
}

func assertAdvancedKept(t *testing.T, n *Node) {
	t.Helper()
	tls := tlsOf(t, n)
	if tls["certificate_sha256"].([]string)[0] != pinB64() ||
		tls["disable_sni"] != true || tls["fragment"] != "segment" ||
		tls["ech"].(map[string]any)["enabled"] != true {
		t.Fatalf("advanced tls dropped: %v", tls)
	}
	if !n.DisableSessionTicket {
		t.Fatal("session_ticket dropped")
	}
	tr := n.Outbound("proxy")["transport"].(map[string]any)
	if tr["max_early_data"] != 2048 {
		t.Fatalf("early data dropped: %v", tr)
	}
	mux := n.Outbound("proxy")["multiplex"].(map[string]any)
	if mux["protocol"] != "smux" || mux["max_streams"] != 8 {
		t.Fatalf("multiplex dropped: %v", mux)
	}
}

func TestAdvancedManualNodeAndValidation(t *testing.T) {
	n, err := NewManualNode(EditFields{
		Protocol: "trojan", Name: "M", Server: "a.example.com", Port: 443,
		Password: "pw", SNI: "a.example.com", Transport: "ws", Path: "/ws",
		CertSHA256: pinHex(), ECHEnabled: true, Fragment: "record",
		MaxEarlyData: 1024, MuxEnabled: true, MuxProtocol: "h2mux",
	})
	if err != nil {
		t.Fatal(err)
	}
	tls := tlsOf(t, n)
	if tls["certificate_sha256"].([]string)[0] != pinB64() ||
		tls["fragment"] != "record" ||
		tls["ech"].(map[string]any)["enabled"] != true {
		t.Fatalf("manual advanced lost: %v", tls)
	}
	if n.Outbound("proxy")["multiplex"].(map[string]any)["protocol"] != "h2mux" {
		t.Fatal("manual multiplex lost")
	}
	for _, bad := range []EditFields{
		{Protocol: "trojan", Name: "M", Server: "a.com", Port: 443, Password: "pw", Fragment: "bogus"},
		{Protocol: "trojan", Name: "M", Server: "a.com", Port: 443, Password: "pw", MuxProtocol: "bogus"},
		{Protocol: "trojan", Name: "M", Server: "a.com", Port: 443, Password: "pw", CertSHA256: "nope"},
		{Protocol: "trojan", Name: "M", Server: "a.com", Port: 443, Password: "pw", GRPCPingTimeout: "soon"},
	} {
		if _, err := NewManualNode(bad); err == nil {
			t.Fatalf("invalid advanced fields must error: %+v", bad)
		}
	}
}
