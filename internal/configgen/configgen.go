// Package configgen renders the sing-box configuration for MuBox-Win
// phase 1: global TUN capture plus a local mixed inbound, DNS over
// HTTPS (Cloudflare via the proxy outbound, AliDNS direct), fake DNS
// permanently off. Standard library only, so it is unit-testable
// without the kernel.
package configgen

import (
	"encoding/json"
	"fmt"

	"mubox-win/internal/node"
)

// Options controls the generated configuration.
type Options struct {
	// MixedPort is the local SOCKS/HTTP mixed inbound port (default 2080).
	MixedPort int
	// TUNEnabled captures all system traffic (needs administrator rights
	// on Windows). When false only the mixed inbound is exposed, which
	// is useful for diagnosis but is NOT global mode.
	TUNEnabled bool
	// LogLevel is the sing-box log level (default "warn").
	LogLevel string
}

// Generate builds the full sing-box config JSON for one selected node.
func Generate(n *node.Node, opts Options) ([]byte, error) {
	if n == nil {
		return nil, fmt.Errorf("未选择节点")
	}
	// Defence in depth: ParseLink already rejects XHTTP, but a Node
	// built any other way must never render a config without it.
	if n.Transport == "xhttp" || n.Transport == "splithttp" {
		return nil, fmt.Errorf("Win 版不支持 XHTTP，请改用 Vision/TCP/WS/gRPC 等节点")
	}
	if opts.MixedPort == 0 {
		opts.MixedPort = 2080
	}
	if opts.LogLevel == "" {
		opts.LogLevel = "warn"
	}
	inbounds := []map[string]any{
		{
			"type":        "mixed",
			"tag":         "mixed-in",
			"listen":      "127.0.0.1",
			"listen_port": opts.MixedPort,
			"reuse_addr":  true,
		},
	}
	if opts.TUNEnabled {
		inbounds = append([]map[string]any{{
			"type":         "tun",
			"tag":          "tun-in",
			"address":      []string{"172.19.0.1/30", "fd00::1/126"},
			"mtu":          1400,
			"auto_route":   true,
			"strict_route": true,
		}}, inbounds...)
	}
	config := map[string]any{
		"log": map[string]any{
			"level":     opts.LogLevel,
			"timestamp": true,
		},
		"dns": map[string]any{
			"servers": []map[string]any{
				{
					// Bootstrap resolves node server domains before the
					// proxy is up; direct DoH, no detour.
					"type":   "https",
					"tag":    "dns-bootstrap",
					"server": "223.5.5.5",
					"path":   "/dns-query",
				},
				{
					// Remote DNS goes through the proxy outbound so the
					// local network never sees plaintext queries.
					"type":            "https",
					"tag":             "remote-dns",
					"server":          "1.1.1.1",
					"path":            "/dns-query",
					"detour":          "proxy",
					"connect_timeout": "10s",
				},
				{
					// Direct DNS is only for resolving the node server
					// itself and direct-routed names.
					// No detour: direct by definition.
					"type":   "https",
					"tag":    "direct-dns",
					"server": "223.5.5.5",
					"path":   "/dns-query",
				},
			},
			// No fakeip server is ever emitted: fake DNS stays off.
			"final":         "remote-dns",
			"strategy":      "prefer_ipv4",
			"disable_cache": false,
			"timeout":       "10s",
		},
		"inbounds": inbounds,
		"outbounds": []map[string]any{
			n.Outbound("proxy"),
			{"type": "direct", "tag": "direct"},
		},
		"route": map[string]any{
			"rules": []map[string]any{
				{"inbound": []string{"tun-in"}, "port": 53, "action": "hijack-dns"},
				{"inbound": []string{"tun-in", "mixed-in"}, "action": "sniff", "timeout": "35ms", "sniffer": []string{"tls", "http", "quic"}},
				{"protocol": "dns", "action": "hijack-dns"},
				{"port": 853, "action": "reject"},
				{"ip_is_private": true, "outbound": "direct"},
			},
			"final":                   "proxy",
			"auto_detect_interface":   true,
			"default_domain_resolver": map[string]any{"server": "dns-bootstrap", "strategy": "ipv4_only"},
		},
		"experimental": map[string]any{
			"cache_file": map[string]any{"enabled": true, "store_fakeip": false},
		},
	}
	return json.MarshalIndent(config, "", "  ")
}
