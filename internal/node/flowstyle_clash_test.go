package node

import "testing"

// 良心云形态回归：flow-style Clash 订阅项的嵌套块
// (ws-opts / reality-opts) 曾被整段丢弃——WS 节点 path/Host
// 全丢 (ws_path_len=0, 服务器 404)，TCP Vision 节点
// reality-opts.public-key 丢弃后按普通 TLS 拨 Reality 服务器
// (forcibly closed / first record TLS 错误)。
func TestFlowStyleClashNestedOptsKept(t *testing.T) {
	y := "proxies:\n" +
		"  - {name: US-WS, type: vless, server: a.example.com, port: 443, uuid: 11111111-2222-3333-4444-555555555555, network: ws, tls: true, servername: a.example.com, client-fingerprint: chrome, ws-opts: {path: /abc123, headers: {Host: a.example.com}, max-early-data: 2048, early-data-header-name: Sec-WebSocket-Protocol}}\n" +
		"  - {name: JP-Vision, type: vless, server: b.example.com, port: 443, uuid: 11111111-2222-3333-4444-555555555555, network: tcp, tls: true, flow: xtls-rprx-vision, servername: www.apple.com, client-fingerprint: ios, reality-opts: {public-key: dGVzdHB1YmxpY2tleXRlc3RwdWJsaWNrZXl0ZXN0cHVi, short-id: abcd1234}}\n"
	res, ok := ParseStructuredImport(y)
	if !ok || len(res.Nodes) != 2 {
		t.Fatalf("ok=%v nodes=%d errs=%v", ok, len(res.Nodes), res.Errors)
	}
	ws, vision := res.Nodes[0], res.Nodes[1]
	if ws.Path != "/abc123" || ws.Host != "a.example.com" || ws.MaxEarlyData != 2048 {
		t.Fatalf("ws fields lost: path=%q host=%q med=%d", ws.Path, ws.Host, ws.MaxEarlyData)
	}
	if vision.Security != "reality" || vision.PublicKey == "" || vision.ShortID != "abcd1234" {
		t.Fatalf("reality fields lost: security=%s pbk=%q sid=%q", vision.Security, vision.PublicKey, vision.ShortID)
	}
}

// 块式条目里内联嵌套块同样不得丢弃。
func TestBlockClashInlineNestedOptsKept(t *testing.T) {
	y := "proxies:\n" +
		"  - name: HK-WS\n" +
		"    type: vless\n" +
		"    server: c.example.com\n" +
		"    port: 443\n" +
		"    uuid: 11111111-2222-3333-4444-555555555555\n" +
		"    network: ws\n" +
		"    tls: true\n" +
		"    servername: c.example.com\n" +
		"    ws-opts: {path: /xyz, headers: {Host: c.example.com}}\n"
	res, ok := ParseStructuredImport(y)
	if !ok || len(res.Nodes) != 1 {
		t.Fatalf("ok=%v nodes=%d errs=%v", ok, len(res.Nodes), res.Errors)
	}
	if res.Nodes[0].Path != "/xyz" || res.Nodes[0].Host != "c.example.com" {
		t.Fatalf("inline ws-opts lost: path=%q host=%q", res.Nodes[0].Path, res.Nodes[0].Host)
	}
}
