package node

import (
	"strings"
	"testing"
)

// Liu screenshot 2026-12-25: one airport body carried 3 XHTTP
// nodes, 3 OpenVPN Clash entries and a VPN Gate reminder entry;
// the summary must fold to one line and exclude the reminder.
func TestSkippedSummaryLineAggregatesCategories(t *testing.T) {
	skipped := []SkippedNode{
		{Name: "HK家宽 xhttpReality", Category: "xhttp"},
		{Name: "HK家宽 xhttpCDN", Category: "xhttp"},
		{Name: "JP xhttpCDN", Category: "splithttp"},
		{Name: "日本家宽", Category: "openvpn"},
		{Name: "韩国家宽", Category: "openvpn"},
		{Name: "泰国家宽", Category: "openvpn"},
		{Name: "⚠ VPN Gate 会记录访问域名", Category: "reminder"},
	}
	got := SkippedSummaryLine(skipped)
	want := "跳过不支持节点 6 个（XHTTP 3、OpenVPN 3），明细见日志"
	if got != want {
		t.Fatalf("fold line = %q, want %q", got, want)
	}
}

func TestSkippedSummaryLineZeroAndReminderOnly(t *testing.T) {
	if got := SkippedSummaryLine(nil); got != "" {
		t.Fatalf("nil skipped must show no fold line, got %q", got)
	}
	if got := SkippedSummaryLine([]SkippedNode{{Name: "VPN Gate 提醒", Category: "reminder"}}); got != "" {
		t.Fatalf("reminder-only must show no fold line, got %q", got)
	}
}

func TestSkippedSummaryLineOtherLast(t *testing.T) {
	got := SkippedSummaryLine([]SkippedNode{
		{Name: "a", Category: "other"},
		{Name: "b", Category: "wireguard"},
		{Name: "c", Category: "other"},
		{Name: "d", Category: "xhttp"},
	})
	want := "跳过不支持节点 4 个（XHTTP 1、WireGuard 1、其他 2），明细见日志"
	if got != want {
		t.Fatalf("fold line = %q, want %q", got, want)
	}
}

// End to end at the parse source: a Clash body with XHTTP +
// OpenVPN + VPN Gate reminder entries yields structured
// SkippedNodes, no per-entry Errors, usable nodes still import.
func TestParseClashSkippedStructured(t *testing.T) {
	body := "proxies:\n" +
		"  - {name: HK-xhttp, type: vless, server: hk.example.com, port: 443, uuid: 00000000-1111-2222-3333-444444444444, network: xhttp}\n" +
		"  - {name: JP-openvpn, type: openvpn, server: jp.example.com, port: 1194}\n" +
		"  - {name: '⚠ VPN Gate 会记录访问域名，请手选地区', type: socks5}\n" +
		"  - {name: OK-trojan, type: trojan, server: ok.example.com, port: 443, password: secret}\n"
	res, ok := ParseStructuredImport(body)
	if !ok {
		t.Fatalf("clash body not recognised")
	}
	if len(res.Nodes) != 1 {
		t.Fatalf("nodes=%d want 1 (errors=%v skipped=%v)", len(res.Nodes), res.Errors, res.SkippedNodes)
	}
	if len(res.Errors) != 0 {
		t.Fatalf("skipped entries must not pollute Errors: %v", res.Errors)
	}
	if len(res.SkippedNodes) != 3 {
		t.Fatalf("skipped=%v want 3 structured records", res.SkippedNodes)
	}
	line := SkippedSummaryLine(res.SkippedNodes)
	want := "跳过不支持节点 2 个（XHTTP 1、OpenVPN 1），明细见日志"
	if line != want {
		t.Fatalf("fold line = %q, want %q (skipped=%v)", line, want, res.SkippedNodes)
	}
	for _, sn := range res.SkippedNodes {
		if strings.Contains(sn.Reason, "secret") {
			t.Fatalf("skipped reason leaks credential: %+v", sn)
		}
	}
}
