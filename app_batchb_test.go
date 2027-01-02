package main

import (
	"strings"
	"testing"

	"mubox-win/internal/node"
)

func TestSubDiffSummaryLine(t *testing.T) {
	old := []*node.Node{
		{Name: "JP01", Protocol: "vless", Server: "a.example.com", Port: 443, UUID: "secret-uuid"},
		{Name: "US01", Protocol: "vless", Server: "c.example.com", Port: 443, UUID: "u3"},
		{Name: "SG01", Protocol: "vless", Server: "d.example.com", Port: 443, UUID: "u4"},
	}
	newNodes := []*node.Node{
		{Name: "JP01", Protocol: "vless", Server: "a.example.com", Port: 8443, UUID: "new-secret"},
		{Name: "SG01", Protocol: "vless", Server: "d.example.com", Port: 443, UUID: "u4"},
		{Name: "HK01", Protocol: "vless", Server: "e.example.com", Port: 443, UUID: "u5"},
	}
	diff := node.DiffSubscription(old, newNodes)
	line := subDiffSummaryLine(diff, 2)
	for _, want := range []string{"新增 1", "删除 1（US01）", "参数变更 1（JP01 改 port/uuid）",
		"未变 1", "已迁移引用 2 处"} {
		if !strings.Contains(line, want) {
			t.Fatalf("line %q missing %q", line, want)
		}
	}
	if strings.Contains(line, "secret") || strings.Contains(line, "8443") {
		t.Fatalf("summary must not carry values/credentials: %q", line)
	}
	if got := subDiffSummaryLine(node.DiffSubscription(newNodes, newNodes), 0); got != "" {
		t.Fatalf("no-change summary = %q, want empty", got)
	}
}
