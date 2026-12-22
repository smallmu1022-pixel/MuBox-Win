// Package node parses share links for the six MuBox protocols
// (VLESS, Trojan, Hysteria2, AnyTLS, SOCKS, HTTP) plus the XHTTP
// transport overlay, and renders sing-box outbound JSON objects.
// It uses only the standard library so it can be unit-tested anywhere.
package node

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
)

// Node is one parsed share link. Raw is kept for persistence; it contains
// credentials and must never be logged or shown unmasked.
type Node struct {
	Name     string
	Protocol string // vless|trojan|hysteria2|anytls|socks|http
	Server   string
	Port     int
	Raw      string

	UUID     string // vless
	Password string // trojan/hysteria2/anytls/socks/http
	Username string // socks/http
	Flow     string // vless

	Security string // reality|tls|none
	SNI      string
	FP       string // uTLS fingerprint
	ALPN     []string
	Insecure bool
	// Reality
	PublicKey string
	ShortID   string

	Transport   string // tcp|ws|grpc|http|xhttp|httpupgrade
	Host        string
	Path        string
	ServiceName string
	Mode        string // xhttp mode
	Extra       map[string]any

	// Hysteria2
	Obfs         string
	ObfsPassword string
	UpMbps       int
	DownMbps     int
}

// Summary is the credential-free view shown in the UI.
type Summary struct {
	Name     string `json:"name"`
	Protocol string `json:"protocol"`
	Server   string `json:"server"`
	Port     int    `json:"port"`
}

func (n *Node) Summary() Summary {
	return Summary{Name: n.Name, Protocol: n.Protocol, Server: n.Server, Port: n.Port}
}

// IsInfoNode matches the Android rule: airport information entries
// (remaining traffic / expiry notices) use placeholder server addresses,
// so those are filtered; names are never keyword-filtered.
func IsInfoNode(n *Node) bool {
	switch strings.ToLower(n.Server) {
	case "localhost", "127.0.0.1", "0.0.0.0", "::1":
		return true
	}
	return false
}

// ParseLink parses one share link.
func ParseLink(raw string) (*Node, error) {
	raw = strings.TrimSpace(raw)
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("链接格式错误: %w", err)
	}
	n := &Node{Raw: raw, Security: "none", Transport: "tcp"}
	switch strings.ToLower(u.Scheme) {
	case "vless":
		n.Protocol = "vless"
	case "trojan":
		n.Protocol = "trojan"
	case "hysteria2", "hy2":
		n.Protocol = "hysteria2"
	case "anytls":
		n.Protocol = "anytls"
	case "socks", "socks4", "socks4a", "socks5", "socks5h":
		n.Protocol = "socks"
	case "http", "https":
		n.Protocol = "http"
		if strings.ToLower(u.Scheme) == "https" {
			n.Security = "tls"
		}
	default:
		return nil, fmt.Errorf("不支持的协议: %s（仅六协议 VLESS/Trojan/Hysteria2/AnyTLS/SOCKS/HTTP）", u.Scheme)
	}
	n.Server = u.Hostname()
	portStr := u.Port()
	if n.Server == "" || portStr == "" {
		return nil, fmt.Errorf("链接缺少服务器地址或端口")
	}
	n.Port, err = strconv.Atoi(portStr)
	if err != nil || n.Port < 1 || n.Port > 65535 {
		return nil, fmt.Errorf("端口无效: %s", portStr)
	}
	n.Name = strings.TrimSpace(u.Fragment)
	if n.Name == "" {
		n.Name = fmt.Sprintf("%s %s", strings.ToUpper(n.Protocol), net.JoinHostPort(n.Server, portStr))
	}
	q := u.Query()
	user := ""
	pass := ""
	if u.User != nil {
		user = u.User.Username()
		pass, _ = u.User.Password()
	}
	switch n.Protocol {
	case "vless":
		n.UUID = user
		if n.UUID == "" {
			return nil, fmt.Errorf("VLESS 链接缺少 UUID")
		}
		n.Flow = q.Get("flow")
	case "trojan", "hysteria2", "anytls":
		n.Password = user
		if pass != "" {
			n.Password = user + ":" + pass
		}
		if n.Password == "" {
			return nil, fmt.Errorf("%s 链接缺少密码", n.Protocol)
		}
	case "socks", "http":
		// Some panels base64-encode "user:pass" as the whole userinfo.
		if pass == "" && user != "" {
			if decoded, derr := decodeBase64Loose(user); derr == nil && strings.Contains(decoded, ":") {
				parts := strings.SplitN(decoded, ":", 2)
				user, pass = parts[0], parts[1]
			}
		}
		n.Username, n.Password = user, pass
	}
	if s := strings.ToLower(q.Get("security")); s != "" {
		n.Security = s
	}
	n.SNI = firstNonEmpty(q.Get("sni"), q.Get("peer"))
	n.FP = q.Get("fp")
	if a := q.Get("alpn"); a != "" {
		n.ALPN = strings.Split(a, ",")
	}
	n.Insecure = truthy(q.Get("allowInsecure")) || truthy(q.Get("insecure")) || truthy(q.Get("allow_insecure"))
	n.PublicKey = q.Get("pbk")
	n.ShortID = q.Get("sid")
	if n.Security == "reality" && n.PublicKey == "" {
		return nil, fmt.Errorf("Reality 节点缺少 pbk 公钥")
	}
	if t := strings.ToLower(q.Get("type")); t != "" {
		n.Transport = t
	}
	n.Host = q.Get("host")
	n.Path = q.Get("path")
	n.ServiceName = firstNonEmpty(q.Get("serviceName"), q.Get("servicename"))
	n.Mode = q.Get("mode")
	if ds := q.Get("downloadSettings"); ds != "" {
		var m map[string]any
		if jerr := json.Unmarshal([]byte(ds), &m); jerr == nil {
			if n.Extra == nil {
				n.Extra = map[string]any{}
			}
			n.Extra["downloadSettings"] = m
		}
	}
	if extra := q.Get("extra"); extra != "" {
		var m map[string]any
		if jerr := json.Unmarshal([]byte(extra), &m); jerr == nil {
			n.Extra = m
		}
	}
	if n.Protocol == "hysteria2" {
		n.Security = "tls"
		n.Obfs = q.Get("obfs")
		n.ObfsPassword = q.Get("obfs-password")
		n.UpMbps = atoiLoose(firstNonEmpty(q.Get("upmbps"), q.Get("up")))
		n.DownMbps = atoiLoose(firstNonEmpty(q.Get("downmbps"), q.Get("down")))
	}
	if n.Protocol == "anytls" || n.Protocol == "trojan" {
		n.Security = "tls"
	}
	if n.Protocol == "vless" && n.FP == "" && (n.Security == "tls" || n.Security == "reality") {
		n.FP = "chrome"
	}
	return n, nil
}

// ImportResult is the outcome of parsing pasted text / subscription body.
type ImportResult struct {
	Nodes   []*Node
	Skipped int // info nodes filtered out
	Errors  []string
}

// ParseImport parses pasted text: one link per line, or a whole
// base64-encoded subscription body.
func ParseImport(text string) ImportResult {
	text = strings.TrimSpace(text)
	var res ImportResult
	if text == "" {
		res.Errors = append(res.Errors, "导入内容为空")
		return res
	}
	lines := splitLines(text)
	if len(lines) == 1 && !strings.Contains(lines[0], "://") {
		if decoded, err := decodeBase64Loose(lines[0]); err == nil && strings.Contains(decoded, "://") {
			lines = splitLines(decoded)
		}
	}
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		n, err := ParseLink(line)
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

func splitLines(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool { return r == '\n' || r == '\r' })
}

func decodeBase64Loose(s string) (string, error) {
	s = strings.TrimSpace(s)
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding, base64.RawStdEncoding,
		base64.URLEncoding, base64.RawURLEncoding,
	} {
		if b, err := enc.DecodeString(s); err == nil {
			return string(b), nil
		}
	}
	return "", fmt.Errorf("not base64")
}

func truthy(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "1", "true", "yes":
		return true
	}
	return false
}

func atoiLoose(s string) int {
	v, _ := strconv.Atoi(strings.TrimSpace(s))
	return v
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}

// Outbound renders the sing-box outbound object for this node.
func (n *Node) Outbound(tag string) map[string]any {
	out := map[string]any{
		"type":        n.Protocol,
		"tag":         tag,
		"server":      n.Server,
		"server_port": n.Port,
	}
	switch n.Protocol {
	case "vless":
		out["uuid"] = n.UUID
		if n.Flow != "" {
			out["flow"] = n.Flow
		}
	case "trojan", "anytls":
		out["password"] = n.Password
	case "hysteria2":
		out["password"] = n.Password
		if n.UpMbps > 0 {
			out["up_mbps"] = n.UpMbps
		}
		if n.DownMbps > 0 {
			out["down_mbps"] = n.DownMbps
		}
		if n.Obfs != "" {
			out["obfs"] = map[string]any{"type": n.Obfs, "password": n.ObfsPassword}
		}
	case "socks":
		out["version"] = "5"
		if n.Username != "" {
			out["username"] = n.Username
			out["password"] = n.Password
		}
	case "http":
		if n.Username != "" {
			out["username"] = n.Username
			out["password"] = n.Password
		}
	}
	if net.ParseIP(n.Server) == nil {
		out["domain_resolver"] = "dns-bootstrap"
	}
	if tls := n.tlsOptions(); tls != nil {
		out["tls"] = tls
	}
	if tr := n.transportOptions(); tr != nil {
		out["transport"] = tr
	}
	return out
}

func (n *Node) tlsOptions() map[string]any {
	if n.Security != "tls" && n.Security != "reality" {
		return nil
	}
	tls := map[string]any{"enabled": true}
	if n.SNI != "" {
		tls["server_name"] = n.SNI
	}
	if n.Insecure {
		tls["insecure"] = true
	}
	if len(n.ALPN) > 0 {
		tls["alpn"] = n.ALPN
	} else if n.Transport == "xhttp" || n.Transport == "splithttp" {
		tls["alpn"] = []string{"h2"}
	}
	if n.FP != "" {
		tls["utls"] = map[string]any{"enabled": true, "fingerprint": n.FP}
	}
	if n.Security == "reality" {
		reality := map[string]any{"enabled": true, "public_key": n.PublicKey}
		if n.ShortID != "" {
			reality["short_id"] = n.ShortID
		}
		tls["reality"] = reality
	}
	return tls
}

func (n *Node) transportOptions() map[string]any {
	switch n.Transport {
	case "ws":
		tr := map[string]any{"type": "ws"}
		if n.Path != "" {
			tr["path"] = n.Path
		}
		if n.Host != "" {
			tr["headers"] = map[string]any{"Host": n.Host}
		}
		return tr
	case "grpc":
		tr := map[string]any{"type": "grpc"}
		if n.ServiceName != "" {
			tr["service_name"] = n.ServiceName
		}
		return tr
	case "http", "h2":
		tr := map[string]any{"type": "http"}
		if n.Host != "" {
			tr["host"] = []string{n.Host}
		}
		if n.Path != "" {
			tr["path"] = n.Path
		}
		return tr
	case "httpupgrade":
		tr := map[string]any{"type": "httpupgrade"}
		if n.Host != "" {
			tr["host"] = n.Host
		}
		if n.Path != "" {
			tr["path"] = n.Path
		}
		return tr
	case "xhttp", "splithttp":
		tr := map[string]any{"type": "xhttp"}
		if n.Host != "" {
			tr["host"] = strings.Split(n.Host, ",")
		}
		if n.Path != "" {
			tr["path"] = n.Path
		}
		mode := n.Mode
		if mode == "" {
			mode = "auto"
		}
		tr["mode"] = mode
		if ds := n.downloadSettings(); ds != nil {
			tr["download_settings"] = ds
		}
		return tr
	}
	return nil
}

// downloadSettings converts an Xray-style extra.downloadSettings block
// (address/port/security/realitySettings/xhttpSettings) into the overlay
// download_settings shape. Unknown fields are dropped deliberately.
func (n *Node) downloadSettings() map[string]any {
	if n.Extra == nil {
		return nil
	}
	raw, ok := n.Extra["downloadSettings"].(map[string]any)
	if !ok {
		return nil
	}
	ds := map[string]any{}
	if v, ok := raw["server"].(string); ok && v != "" {
		ds["server"] = v
	}
	if v, ok := raw["server_port"].(float64); ok && v > 0 {
		ds["server_port"] = int(v)
	}
	if v, ok := raw["path"].(string); ok && v != "" {
		ds["path"] = v
	}
	if v, ok := raw["tls"].(map[string]any); ok {
		ds["tls"] = v
	}
	if v, ok := raw["address"].(string); ok && v != "" {
		ds["server"] = v
	}
	if v, ok := raw["port"].(float64); ok && v > 0 {
		ds["server_port"] = int(v)
	}
	if xs, ok := raw["xhttpSettings"].(map[string]any); ok {
		if v, ok := xs["path"].(string); ok && v != "" {
			ds["path"] = v
		}
		// Overlay download_settings has no host/mode fields; the download
		// side inherits the main transport host/mode. Dropping them here
		// avoids unknown-field rejection by the kernel option parser.
	}
	security, _ := raw["security"].(string)
	if security == "reality" || security == "tls" {
		tls := map[string]any{"enabled": true}
		if rs, ok := raw["realitySettings"].(map[string]any); ok {
			if v, ok := rs["serverName"].(string); ok && v != "" {
				tls["server_name"] = v
			}
			reality := map[string]any{"enabled": true}
			if v, ok := rs["publicKey"].(string); ok {
				reality["public_key"] = v
			}
			if v, ok := rs["shortId"].(string); ok && v != "" {
				reality["short_id"] = v
			}
			tls["reality"] = reality
			if v, ok := rs["fingerprint"].(string); ok && v != "" {
				tls["utls"] = map[string]any{"enabled": true, "fingerprint": v}
			}
		}
		if ts, ok := raw["tlsSettings"].(map[string]any); ok {
			if v, ok := ts["serverName"].(string); ok && v != "" {
				tls["server_name"] = v
			}
			if v, ok := ts["allowInsecure"].(bool); ok && v {
				tls["insecure"] = true
			}
		}
		ds["tls"] = tls
	}
	if len(ds) == 0 {
		return nil
	}
	return ds
}
