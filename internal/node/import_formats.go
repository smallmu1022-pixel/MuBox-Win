package node

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"
)

// ParseStructuredImport recognises sing-box JSON ({"outbounds":[...]}
// or a bare array) and Clash YAML ("proxies:" list) subscription
// bodies and converts each supported proxy into a share link, then
// reuses ParseLink so validation/XHTTP rejection stays identical.
// Returns ok=false when the text is neither format.
func ParseStructuredImport(text string) (ImportResult, bool) {
	trimmed := strings.TrimSpace(text)
	if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
		if res, ok := parseSingBoxJSON(trimmed); ok {
			return res, true
		}
	}
	if strings.Contains(trimmed, "proxies:") {
		if res, ok := parseClashYAML(trimmed); ok {
			return res, true
		}
	}
	return ImportResult{}, false
}

func linksToResult(links []string, errs []string) ImportResult {
	var res ImportResult
	res.Errors = append(res.Errors, errs...)
	for _, link := range links {
		n, err := ParseLink(link)
		if err != nil {
			res.Errors = append(res.Errors, err.Error())
			continue
		}
		if IsInfoNode(n) {
			res.Skipped++
			continue
		}
		res.Nodes = append(res.Nodes, n)
	}
	return res
}

type sbOutbound struct {
	Type       string `json:"type"`
	Tag        string `json:"tag"`
	Server     string `json:"server"`
	ServerPort int    `json:"server_port"`
	UUID       string `json:"uuid"`
	Password   string `json:"password"`
	Username   string `json:"username"`
	Flow       string `json:"flow"`
	Transport  *struct {
		Type        string `json:"type"`
		Path        string `json:"path"`
		ServiceName string `json:"service_name"`
		Headers     struct {
			Host string `json:"Host"`
		} `json:"headers"`
	} `json:"transport"`
	TLS *struct {
		Enabled    bool     `json:"enabled"`
		ServerName string   `json:"server_name"`
		Insecure   bool     `json:"insecure"`
		ALPN       []string `json:"alpn"`
		UTLS       *struct {
			Fingerprint string `json:"fingerprint"`
		} `json:"utls"`
		Reality *struct {
			Enabled   bool   `json:"enabled"`
			PublicKey string `json:"public_key"`
			ShortID   string `json:"short_id"`
		} `json:"reality"`
	} `json:"tls"`
	Obfs *struct {
		Type     string `json:"type"`
		Password string `json:"password"`
	} `json:"obfs"`
	UpMbps   int `json:"up_mbps"`
	DownMbps int `json:"down_mbps"`
}

func parseSingBoxJSON(text string) (ImportResult, bool) {
	var outbounds []sbOutbound
	var doc struct {
		Outbounds []sbOutbound `json:"outbounds"`
	}
	if err := json.Unmarshal([]byte(text), &doc); err == nil && len(doc.Outbounds) > 0 {
		outbounds = doc.Outbounds
	} else if err := json.Unmarshal([]byte(text), &outbounds); err != nil || len(outbounds) == 0 {
		return ImportResult{}, false
	}
	var links, errs []string
	for _, o := range outbounds {
		link, err := sbToLink(o)
		if err != nil {
			if err.Error() != "skip" {
				errs = append(errs, err.Error())
			}
			continue
		}
		links = append(links, link)
	}
	return linksToResult(links, errs), true
}

func sbToLink(o sbOutbound) (string, error) {
	proto := strings.ToLower(o.Type)
	switch proto {
	case "direct", "block", "dns", "selector", "urltest":
		return "", fmt.Errorf("skip")
	case "vless", "trojan", "hysteria2", "anytls", "socks", "http":
	default:
		return "", fmt.Errorf("不支持的出站类型 %s（%s）", o.Type, o.Tag)
	}
	if o.Server == "" || o.ServerPort == 0 {
		return "", fmt.Errorf("节点 %s 缺服务器/端口", o.Tag)
	}
	q := url.Values{}
	if o.Transport != nil && o.Transport.Type != "" && o.Transport.Type != "tcp" {
		if o.Transport.Type == "xhttp" || o.Transport.Type == "splithttp" {
			return "", fmt.Errorf("Win 版不支持 XHTTP 节点 %s", o.Tag)
		}
		q.Set("type", o.Transport.Type)
		if o.Transport.Path != "" {
			q.Set("path", o.Transport.Path)
		}
		if o.Transport.ServiceName != "" {
			q.Set("serviceName", o.Transport.ServiceName)
		}
		if o.Transport.Headers.Host != "" {
			q.Set("host", o.Transport.Headers.Host)
		}
	}
	if o.TLS != nil && o.TLS.Enabled {
		if o.TLS.Reality != nil && o.TLS.Reality.Enabled {
			q.Set("security", "reality")
			q.Set("pbk", o.TLS.Reality.PublicKey)
			if o.TLS.Reality.ShortID != "" {
				q.Set("sid", o.TLS.Reality.ShortID)
			}
		} else {
			q.Set("security", "tls")
		}
		if o.TLS.ServerName != "" {
			q.Set("sni", o.TLS.ServerName)
		}
		if len(o.TLS.ALPN) > 0 {
			q.Set("alpn", strings.Join(o.TLS.ALPN, ","))
		}
		if o.TLS.UTLS != nil && o.TLS.UTLS.Fingerprint != "" {
			q.Set("fp", o.TLS.UTLS.Fingerprint)
		}
		if o.TLS.Insecure {
			q.Set("allowInsecure", "1")
		}
	}
	name := o.Tag
	if name == "" {
		name = o.Server
	}
	host := o.Server + ":" + strconv.Itoa(o.ServerPort)
	switch proto {
	case "vless":
		if o.Flow != "" {
			q.Set("flow", o.Flow)
		}
		return "vless://" + o.UUID + "@" + host + "?" + q.Encode() + "#" + url.PathEscape(name), nil
	case "trojan":
		return "trojan://" + url.PathEscape(o.Password) + "@" + host + "?" + q.Encode() + "#" + url.PathEscape(name), nil
	case "anytls":
		return "anytls://" + url.PathEscape(o.Password) + "@" + host + "?" + q.Encode() + "#" + url.PathEscape(name), nil
	case "hysteria2":
		if o.Obfs != nil && o.Obfs.Type != "" {
			q.Set("obfs", o.Obfs.Type)
			q.Set("obfs-password", o.Obfs.Password)
		}
		if o.UpMbps > 0 {
			q.Set("upmbps", strconv.Itoa(o.UpMbps))
		}
		if o.DownMbps > 0 {
			q.Set("downmbps", strconv.Itoa(o.DownMbps))
		}
		return "hysteria2://" + url.PathEscape(o.Password) + "@" + host + "?" + q.Encode() + "#" + url.PathEscape(name), nil
	case "socks", "http":
		user := ""
		if o.Username != "" {
			user = url.PathEscape(o.Username)
			if o.Password != "" {
				user += ":" + url.PathEscape(o.Password)
			}
			user += "@"
		}
		scheme := proto
		if proto == "http" && o.TLS != nil && o.TLS.Enabled {
			scheme = "https"
		}
		return scheme + "://" + user + host + "#" + url.PathEscape(name), nil
	}
	return "", fmt.Errorf("skip")
}

// parseClashYAML handles the common Clash "proxies:" block subset:
// flat key: value pairs per "- name:" item (vless/trojan/hysteria2/
// anytls/socks5/http). Nested ws-opts/grpc-opts/reality-opts keys are
// read by name regardless of indentation.
func parseClashYAML(text string) (ImportResult, bool) {
	lines := strings.Split(text, "\n")
	inProxies := false
	var items []map[string]string
	var cur map[string]string
	for _, raw := range lines {
		line := strings.TrimRight(raw, " \t\r")
		trimmed := strings.TrimSpace(line)
		if !inProxies {
			if trimmed == "proxies:" {
				inProxies = true
			}
			continue
		}
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if !strings.HasPrefix(line, " ") && !strings.HasPrefix(line, "\t") && !strings.HasPrefix(trimmed, "-") {
			break // next top-level section
		}
		if strings.HasPrefix(trimmed, "- ") || trimmed == "-" {
			cur = map[string]string{}
			items = append(items, cur)
			trimmed = strings.TrimSpace(strings.TrimPrefix(trimmed, "-"))
			if trimmed == "" {
				continue
			}
		}
		if cur == nil {
			continue
		}
		if i := strings.Index(trimmed, ":"); i > 0 {
			key := strings.TrimSpace(trimmed[:i])
			val := strings.Trim(strings.TrimSpace(trimmed[i+1:]), `"'`)
			if val != "" {
				cur[key] = val
			}
		}
	}
	if len(items) == 0 {
		return ImportResult{}, false
	}
	var links, errs []string
	for _, m := range items {
		link, err := clashToLink(m)
		if err != nil {
			errs = append(errs, err.Error())
			continue
		}
		links = append(links, link)
	}
	return linksToResult(links, errs), true
}

func clashToLink(m map[string]string) (string, error) {
	proto := strings.ToLower(m["type"])
	name := m["name"]
	server, port := m["server"], m["port"]
	if server == "" || port == "" {
		return "", fmt.Errorf("Clash 节点 %s 缺服务器/端口", name)
	}
	host := server + ":" + port
	q := url.Values{}
	if net := strings.ToLower(m["network"]); net != "" && net != "tcp" {
		if net == "xhttp" {
			return "", fmt.Errorf("Win 版不支持 XHTTP 节点 %s", name)
		}
		q.Set("type", net)
	}
	if m["path"] != "" {
		q.Set("path", m["path"])
	}
	if m["grpc-service-name"] != "" {
		q.Set("serviceName", m["grpc-service-name"])
	}
	if m["Host"] != "" {
		q.Set("host", m["Host"])
	}
	sni := m["servername"]
	if sni == "" {
		sni = m["sni"]
	}
	if sni != "" {
		q.Set("sni", sni)
	}
	if m["client-fingerprint"] != "" {
		q.Set("fp", m["client-fingerprint"])
	}
	if m["skip-cert-verify"] == "true" {
		q.Set("allowInsecure", "1")
	}
	esc := url.PathEscape(name)
	switch proto {
	case "vless":
		if m["public-key"] != "" {
			q.Set("security", "reality")
			q.Set("pbk", m["public-key"])
			if m["short-id"] != "" {
				q.Set("sid", m["short-id"])
			}
		} else if m["tls"] == "true" {
			q.Set("security", "tls")
		}
		if m["flow"] != "" {
			q.Set("flow", m["flow"])
		}
		return "vless://" + m["uuid"] + "@" + host + "?" + q.Encode() + "#" + esc, nil
	case "trojan":
		return "trojan://" + url.PathEscape(m["password"]) + "@" + host + "?" + q.Encode() + "#" + esc, nil
	case "anytls":
		return "anytls://" + url.PathEscape(m["password"]) + "@" + host + "?" + q.Encode() + "#" + esc, nil
	case "hysteria2", "hy2":
		if m["obfs"] != "" {
			q.Set("obfs", m["obfs"])
			q.Set("obfs-password", m["obfs-password"])
		}
		return "hysteria2://" + url.PathEscape(m["password"]) + "@" + host + "?" + q.Encode() + "#" + esc, nil
	case "socks5", "socks", "http":
		user := ""
		if m["username"] != "" {
			user = url.PathEscape(m["username"])
			if m["password"] != "" {
				user += ":" + url.PathEscape(m["password"])
			}
			user += "@"
		}
		scheme := proto
		if proto == "socks5" {
			scheme = "socks"
		}
		if proto == "http" && m["tls"] == "true" {
			scheme = "https"
		}
		return scheme + "://" + user + host + "#" + esc, nil
	}
	return "", fmt.Errorf("不支持的 Clash 节点类型 %s（%s）", proto, name)
}

// NewManualNode creates a node of any of the six protocols from edit
// form fields (manual creation, Android parity beyond SOCKS-only).
func NewManualNode(fields EditFields) (*Node, error) {
	proto := strings.ToLower(strings.TrimSpace(fields.Protocol))
	var seed string
	switch proto {
	case "vless":
		seed = "vless://00000000-0000-0000-0000-000000000000@example.com:443?security=tls#new"
	case "trojan":
		seed = "trojan://pass@example.com:443#new"
	case "hysteria2":
		seed = "hysteria2://pass@example.com:443#new"
	case "anytls":
		seed = "anytls://pass@example.com:443#new"
	case "socks":
		seed = "socks://example.com:1080#new"
	case "http":
		seed = "http://example.com:8080#new"
	default:
		return nil, fmt.Errorf("不支持的协议 %s", fields.Protocol)
	}
	n, err := ParseLink(seed)
	if err != nil {
		return nil, err
	}
	if err := n.ApplyEdit(fields); err != nil {
		return nil, err
	}
	return n, nil
}
