// Package node parses share links for the six MuBox protocols
// (VLESS, Trojan, Hysteria2, AnyTLS, SOCKS, HTTP) and renders sing-box
// outbound JSON objects. The Windows build deliberately has no XHTTP
// transport (Liu, 2026-12-22): XHTTP/SplitHTTP links are rejected with
// an explicit error, never silently downgraded. It uses only the
// standard library so it can be unit-tested anywhere.
package node

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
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
	Source   string // subscription label or "" for manual import
	GroupID  string // owning group id ("manual" for 自建节点); set by app layer

	UUID           string // vless
	Password       string // trojan/hysteria2/anytls/socks/http
	Username       string // socks/http
	Flow           string // vless
	PacketEncoding string // vless: ""|xudp|packet

	Security string // reality|tls|none
	SNI      string
	FP       string // uTLS fingerprint
	ALPN     []string
	Insecure bool
	// Reality
	PublicKey string
	ShortID   string

	Transport   string // tcp|ws|grpc|http|httpupgrade
	Host        string
	Path        string
	ServiceName string

	// Hysteria2
	Obfs         string
	ObfsPassword string
	UpMbps       int
	DownMbps     int
}

// ID is the stable node identifier: the first 16 hex chars of
// sha256(Raw). Same link -> same ID across restarts and subscription
// refreshes; it reveals nothing about the credentials inside Raw.
func (n *Node) ID() string {
	if n == nil {
		return ""
	}
	sum := sha256.Sum256([]byte(n.Raw))
	return hex.EncodeToString(sum[:])[:16]
}

// Summary is the credential-free view shown in the UI. Summary()
// fills ID and GroupID; GroupName/DelayMs/Selected/Disabled are
// filled by the app layer (DelayMs: 0 = untested, -1 = timeout/failed).
type Summary struct {
	ID        string `json:"id"`
	Index     int    `json:"index"`
	Name      string `json:"name"`
	Protocol  string `json:"protocol"`
	Server    string `json:"server"`
	Port      int    `json:"port"`
	Source    string `json:"source"`
	GroupID   string `json:"groupId"`
	GroupName string `json:"groupName"`
	DelayMs   int    `json:"delayMs"`
	Selected  bool   `json:"selected"`
	Disabled  bool   `json:"disabled"`
	Country   string `json:"country"` // alpha-2 from the name, "" = unknown
	// Info marks airport information entries （剩余流量/到期 notices):
	// shown in the node list (Android口径） but never offered as a
	// chain front or pinned process exit.
	Info bool `json:"info"`
}

func (n *Node) Summary() Summary {
	if n == nil {
		return Summary{}
	}
	return Summary{
		ID: n.ID(), Name: n.Name, Protocol: n.Protocol, Server: n.Server,
		Port: n.Port, Source: n.Source, GroupID: n.GroupID,
		Country: CountryCode(n.Name),
		Info:    IsInfoNode(n) || IsInfoName(n.Name),
	}
}

// Detail is the masked node detail view: credentials and UUID are
// never shown in full (Android rule).
type Detail struct {
	Name           string `json:"name"`
	Protocol       string `json:"protocol"`
	Server         string `json:"server"`
	Port           int    `json:"port"`
	Source         string `json:"source"`
	Security       string `json:"security"`
	SNI            string `json:"sni"`
	Transport      string `json:"transport"`
	Flow           string `json:"flow"`
	PacketEncoding string `json:"packetEncoding"`
	Account        string `json:"account"` // masked UUID/username/password presence
	ALPN           string `json:"alpn"`
	FP             string `json:"fp"`
	PublicKey      string `json:"publicKey"` // masked
	ShortID        string `json:"shortId"`
	Insecure       bool   `json:"insecure"`
	Host           string `json:"host"`
	Path           string `json:"path"`
	ServiceName    string `json:"serviceName"`
	Obfs           string `json:"obfs"`
	UpMbps         int    `json:"upMbps"`
	DownMbps       int    `json:"downMbps"`
}

func maskSecret(v string) string {
	if v == "" {
		return ""
	}
	if len(v) <= 4 {
		return "****"
	}
	return v[:2] + "****" + v[len(v)-2:]
}

func (n *Node) Detail() Detail {
	account := ""
	switch {
	case n.UUID != "":
		account = "UUID " + maskSecret(n.UUID)
	case n.Username != "":
		account = n.Username + " / " + maskSecret(n.Password)
	case n.Password != "":
		account = "密码 " + maskSecret(n.Password)
	}
	return Detail{
		Name: n.Name, Protocol: n.Protocol, Server: n.Server, Port: n.Port,
		Source: n.Source, Security: n.Security, SNI: n.SNI,
		Transport: n.Transport, Flow: n.Flow, PacketEncoding: n.PacketEncoding,
		Account: account, ALPN: strings.Join(n.ALPN, ","), FP: n.FP,
		PublicKey: maskSecret(n.PublicKey), ShortID: n.ShortID,
		Insecure: n.Insecure, Host: n.Host, Path: n.Path,
		ServiceName: n.ServiceName, Obfs: n.Obfs,
		UpMbps: n.UpMbps, DownMbps: n.DownMbps,
	}
}

// IsInfoNode matches the Android rule: airport information entries
// (remaining traffic / expiry notices) use placeholder server addresses,
// so those are filtered; names are never keyword-filtered.
// IsInfoName matches airport information-entry names （剩余流量/重置/到期）.
// Used only to hide such entries from the chain-front picker; node
// import/list keep the Android no-keyword-filter rule.
func IsInfoName(name string) bool {
	for _, kw := range []string{"剩余流量", "距离下次重置", "流量重置", "套餐到期", "到期时间", "剩余天数", "已用流量", "总流量"} {
		if strings.Contains(name, kw) {
			return true
		}
	}
	return false
}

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
	hasPass := false
	if u.User != nil {
		user = u.User.Username()
		pass, hasPass = u.User.Password()
	}
	switch n.Protocol {
	case "vless":
		n.UUID = user
		if n.UUID == "" {
			return nil, fmt.Errorf("VLESS 链接缺少 UUID")
		}
		n.Flow = q.Get("flow")
		n.PacketEncoding = firstNonEmpty(q.Get("packetEncoding"), q.Get("packet-encoding"))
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
		// Only when userinfo has no ":" at all — "user:" (empty
		// password, e.g. from NewSocksNode) is a literal username.
		if !hasPass && pass == "" && user != "" {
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
	// Windows build has no XHTTP: reject explicitly instead of
	// downgrading to TCP or pretending to connect. downloadSettings /
	// xhttpSettings only exist on XHTTP links, so their presence is
	// rejected too even if type= is missing.
	if n.Transport == "xhttp" || n.Transport == "splithttp" ||
		q.Has("downloadSettings") ||
		strings.Contains(strings.ToLower(q.Get("extra")), "downloadsettings") ||
		strings.Contains(strings.ToLower(q.Get("extra")), "xhttpsettings") {
		return nil, fmt.Errorf("Win 版不支持 XHTTP，请改用 Vision/TCP/WS/gRPC 等节点")
	}
	n.Host = q.Get("host")
	n.Path = q.Get("path")
	n.ServiceName = firstNonEmpty(q.Get("serviceName"), q.Get("servicename"))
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
	if res, ok := ParseStructuredImport(text); ok {
		return res
	}
	lines := splitLines(text)
	if len(lines) == 1 && !strings.Contains(lines[0], "://") {
		if decoded, err := decodeBase64Loose(lines[0]); err == nil {
			if res, ok := ParseStructuredImport(decoded); ok {
				return res
			}
			if strings.Contains(decoded, "://") {
				lines = splitLines(decoded)
			}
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
		if n.PacketEncoding != "" {
			out["packet_encoding"] = n.PacketEncoding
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
	}
	return nil
}
