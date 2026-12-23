package node

import "testing"

// Six-protocol delay audit (Liu: 所有协议测速都要修复）: each case is
// a link shape that measured fine on Android but timed out on Win
// because a field was dropped or emitted in a form sing-box rejects
// (one bad outbound fails the whole delay-test core).

func TestVLESSInferTLSAndNormalize(t *testing.T) {
	// No security= but SNI + ws: TLS inferred, not plaintext.
	n := mustParse(t, "vless://11111111-2222-3333-4444-555555555555@cdn.example.com:443?type=ws&host=cdn.example.com&path=/ws&sni=cdn.example.com&packetEncoding=packet&fp=chrome120#x")
	if n.Security != "tls" {
		t.Fatalf("security = %q, want tls inferred", n.Security)
	}
	out := n.Outbound("test-0")
	if out["packet_encoding"] != "packetaddr" {
		t.Fatalf("packet_encoding = %v, want packetaddr", out["packet_encoding"])
	}
	tls := out["tls"].(map[string]any)
	utls := tls["utls"].(map[string]any)
	if utls["fingerprint"] != "chrome" {
		t.Fatalf("fingerprint = %v, want chrome fallback", utls["fingerprint"])
	}
	// grpc service name alias sn.
	g := mustParse(t, "vless://11111111-2222-3333-4444-555555555555@example.com:443?security=tls&type=grpc&sn=svc#x")
	if g.ServiceName != "svc" {
		t.Fatalf("serviceName = %q, want svc", g.ServiceName)
	}
}

func TestTrojanSNIHostFallback(t *testing.T) {
	n := mustParse(t, "trojan://pass@1.2.3.4:443?type=ws&host=cdn.example.com&path=/ws#x")
	tls := n.Outbound("test-0")["tls"].(map[string]any)
	if tls["server_name"] != "cdn.example.com" {
		t.Fatalf("server_name = %v, want host fallback", tls["server_name"])
	}
}

func TestHysteria2PortHopping(t *testing.T) {
	n := mustParse(t, "hysteria2://pass@example.com:443?mport=20000-30000&hop_interval=30&up_mbps=50&down_mbps=100&skip-cert-verify=1&disable_mtu_discovery=1#x")
	out := n.Outbound("test-0")
	ports, ok := out["server_ports"].([]string)
	// sing-box wants "start:end"; the link dash form made the
	// kernel reject the outbound ("bad port range", Liu log
	// 2026-12-23, all HY2 delay tests failed at core creation).
	if !ok || len(ports) != 1 || ports[0] != "20000:30000" {
		t.Fatalf("server_ports = %v", out["server_ports"])
	}
	if out["hop_interval"] != "30s" || out["up_mbps"] != 50 || out["down_mbps"] != 100 {
		t.Fatalf("hop/bandwidth lost: %v", out)
	}
	if out["disable_path_mtu_discovery"] != true {
		t.Fatalf("disable_path_mtu_discovery lost: %v", out)
	}
	if !n.Insecure {
		t.Fatal("skip-cert-verify must set insecure")
	}
	// auth= credential fallback.
	a := mustParse(t, "hysteria2://example.com:443?auth=secret#x")
	if a.Password != "secret" {
		t.Fatalf("auth fallback password = %q", a.Password)
	}
}

func TestAnyTLSIdleAndFP(t *testing.T) {
	n := mustParse(t, "anytls://pass@example.com:443?sni=example.com&fp=firefox&idle_session_check_interval=30s&min_idle_session=2#x")
	out := n.Outbound("test-0")
	if out["idle_session_check_interval"] != "30s" || out["min_idle_session"] != 2 {
		t.Fatalf("anytls idle fields lost: %v", out)
	}
	tls := out["tls"].(map[string]any)
	if tls["server_name"] != "example.com" {
		t.Fatalf("server_name = %v", tls["server_name"])
	}
}

func TestSocksVersionAndUoT(t *testing.T) {
	n := mustParse(t, "socks4a://user@example.com:1080#x")
	out := n.Outbound("test-0")
	if out["version"] != "4a" {
		t.Fatalf("version = %v, want 4a", out["version"])
	}
	if _, has := out["password"]; has {
		t.Fatalf("empty password must not be emitted: %v", out)
	}
	u := mustParse(t, "socks://user:pass@example.com:1080?uot=1&network=tcp,udp#x")
	uout := u.Outbound("test-0")
	if uout["udp_over_tcp"] == nil || uout["network"] == nil {
		t.Fatalf("uot/network lost: %v", uout)
	}
}

func TestHTTPProxyPathAndHeaders(t *testing.T) {
	n := mustParse(t, "https://user@example.com:8443?proxy_path=/proxy&extra_headers=Host%3A%20cdn.example.com#x")
	out := n.Outbound("test-0")
	if out["path"] != "/proxy" {
		t.Fatalf("path = %v, want /proxy", out["path"])
	}
	headers, ok := out["headers"].(map[string]string)
	if !ok || headers["Host"] != "cdn.example.com" {
		t.Fatalf("headers = %v", out["headers"])
	}
	if _, has := out["password"]; has {
		t.Fatalf("empty password must not be emitted: %v", out)
	}
}

func TestSocksChainExitNormalization(t *testing.T) {
	// udp-only network from a structured import must not make the
	// chained TCP dial impossible; bogus version falls back to 5.
	n := mustParse(t, "socks://user:pass@example.com:1080?network=udp&version=9#x")
	out := n.Outbound("proxy")
	if out["version"] != "5" {
		t.Fatalf("version = %v, want 5", out["version"])
	}
	network, _ := out["network"].([]string)
	hasTCP := false
	for _, v := range network {
		if v == "tcp" {
			hasTCP = true
		}
	}
	if !hasTCP {
		t.Fatalf("network %v missing tcp for chain dial", network)
	}
	if out["username"] != "user" || out["password"] != "pass" {
		t.Fatalf("credentials dropped: %v", out)
	}
}
