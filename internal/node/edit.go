package node

import (
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
)

// EditFields is the server-configuration editor state for a manual
// node (Android 服务器配置 page). Credentials are the user's own and
// only travel to the local editor UI, masked there until the eye
// toggle; they must never be logged or put in messages.
type EditFields struct {
	Name           string `json:"name"`
	Protocol       string `json:"protocol"`
	Server         string `json:"server"`
	Port           int    `json:"port"`
	UUID           string `json:"uuid"`
	Password       string `json:"password"`
	Username       string `json:"username"`
	Flow           string `json:"flow"`
	PacketEncoding string `json:"packetEncoding"`
	Transport      string `json:"transport"`
	Host           string `json:"host"`
	Path           string `json:"path"`
	ServiceName    string `json:"serviceName"`
	Security       string `json:"security"` // reality|tls|none
	SNI            string `json:"sni"`
	ALPN           string `json:"alpn"` // comma separated
	FP             string `json:"fp"`
	PublicKey      string `json:"publicKey"`
	ShortID        string `json:"shortId"`
	Insecure       bool   `json:"insecure"`
	Obfs           string `json:"obfs"`
	ObfsPassword   string `json:"obfsPassword"`
	UpMbps         int    `json:"upMbps"`
	DownMbps       int    `json:"downMbps"`
}

// Fields returns the editor state for this node.
func (n *Node) Fields() EditFields {
	return EditFields{
		Name: n.Name, Protocol: n.Protocol, Server: n.Server, Port: n.Port,
		UUID: n.UUID, Password: n.Password, Username: n.Username,
		Flow: n.Flow, PacketEncoding: n.PacketEncoding,
		Transport: n.Transport, Host: n.Host, Path: n.Path, ServiceName: n.ServiceName,
		Security: n.Security, SNI: n.SNI, ALPN: strings.Join(n.ALPN, ","),
		FP: n.FP, PublicKey: n.PublicKey, ShortID: n.ShortID, Insecure: n.Insecure,
		Obfs: n.Obfs, ObfsPassword: n.ObfsPassword, UpMbps: n.UpMbps, DownMbps: n.DownMbps,
	}
}

var validTransports = map[string]bool{
	"tcp": true, "ws": true, "grpc": true, "http": true, "httpupgrade": true,
}

var validFingerprints = map[string]bool{
	"": true, "chrome": true, "firefox": true, "safari": true, "edge": true,
	"ios": true, "android": true, "360": true, "qq": true,
	"random": true, "randomized": true,
}

// ValidateEdit checks editor fields for this node's protocol.
// Irrelevant fields for the protocol are ignored by ApplyEdit and
// not required here; relevant invalid values error explicitly.
func (n *Node) ValidateEdit(f EditFields) error {
	if strings.TrimSpace(f.Name) == "" {
		return fmt.Errorf("配置名称不能为空")
	}
	server := strings.TrimSpace(f.Server)
	if strings.HasPrefix(server, "[") && strings.HasSuffix(server, "]") {
		server = strings.TrimSpace(server[1 : len(server)-1])
	}
	if server == "" {
		return fmt.Errorf("服务器地址不能为空")
	}
	if strings.Contains(server, "://") || strings.ContainsAny(server, " \t\r\n/") {
		return fmt.Errorf("服务器地址无效（只填域名或 IP，不要带协议和路径）")
	}
	if f.Port < 1 || f.Port > 65535 {
		return fmt.Errorf("服务器端口无效: %d（应为 1-65535）", f.Port)
	}
	switch n.Protocol {
	case "vless":
		if strings.TrimSpace(f.UUID) == "" {
			return fmt.Errorf("UUID 不能为空")
		}
		if f.Flow != "" && f.Flow != "xtls-rprx-vision" {
			return fmt.Errorf("Flow 无效: %s（仅空或 xtls-rprx-vision）", f.Flow)
		}
		switch f.PacketEncoding {
		case "", "xudp", "packet":
		default:
			return fmt.Errorf("包编码无效: %s（仅空、xudp 或 packet）", f.PacketEncoding)
		}
	case "trojan", "hysteria2", "anytls":
		if f.Password == "" {
			return fmt.Errorf("密码不能为空")
		}
	case "socks", "http":
		if f.Username == "" && f.Password != "" {
			return fmt.Errorf("填了密码必须同时填用户名")
		}
	}
	// Transport (hysteria2/socks/http are fixed, field hidden in UI).
	switch n.Protocol {
	case "vless", "trojan", "anytls":
		t := strings.ToLower(strings.TrimSpace(f.Transport))
		if t == "xhttp" || t == "splithttp" {
			return fmt.Errorf("Win 版不支持 XHTTP 传输，请改用 tcp/ws/grpc/http/httpupgrade")
		}
		if t != "" && !validTransports[t] {
			return fmt.Errorf("传输协议无效: %s", f.Transport)
		}
	}
	// Security / TLS.
	security := strings.ToLower(strings.TrimSpace(f.Security))
	switch n.Protocol {
	case "vless":
		if security != "reality" && security != "tls" && security != "none" && security != "" {
			return fmt.Errorf("传输层加密无效: %s（reality/tls/无）", f.Security)
		}
	case "http":
		if security != "tls" && security != "none" && security != "" {
			return fmt.Errorf("传输层加密无效: %s（tls/无）", f.Security)
		}
	}
	if security == "reality" && strings.TrimSpace(f.PublicKey) == "" {
		return fmt.Errorf("Reality 必须填公钥（pbk）")
	}
	if !validFingerprints[strings.ToLower(strings.TrimSpace(f.FP))] {
		return fmt.Errorf("指纹无效: %s", f.FP)
	}
	if f.UpMbps < 0 || f.DownMbps < 0 {
		return fmt.Errorf("上下行速度不能为负数")
	}
	return nil
}

// ApplyEdit validates and applies editor fields by rewriting the
// persisted share link (unknown query params are preserved), then
// re-parsing it so what is stored is exactly what connects after a
// restart. On any error the node is unchanged.
func (n *Node) ApplyEdit(f EditFields) error {
	if err := n.ValidateEdit(f); err != nil {
		return err
	}
	u, err := url.Parse(n.Raw)
	if err != nil || u.Scheme == "" {
		return fmt.Errorf("节点链接损坏，无法编辑")
	}
	server := strings.TrimSpace(f.Server)
	if strings.HasPrefix(server, "[") && strings.HasSuffix(server, "]") {
		server = strings.TrimSpace(server[1 : len(server)-1])
	}
	u.Host = net.JoinHostPort(server, strconv.Itoa(f.Port))
	u.Fragment = strings.TrimSpace(f.Name)
	u.RawFragment = ""
	switch n.Protocol {
	case "vless":
		u.User = url.User(strings.TrimSpace(f.UUID))
	case "trojan", "hysteria2", "anytls":
		u.User = url.User(f.Password)
	case "socks", "http":
		if f.Username != "" {
			u.User = url.UserPassword(f.Username, f.Password)
		} else {
			u.User = nil
		}
	}
	q := u.Query()
	set := func(key, value string) {
		if strings.TrimSpace(value) == "" {
			q.Del(key)
		} else {
			q.Set(key, strings.TrimSpace(value))
		}
	}
	security := strings.ToLower(strings.TrimSpace(f.Security))
	switch n.Protocol {
	case "vless":
		set("flow", f.Flow)
		set("packetEncoding", f.PacketEncoding)
		q.Del("packet-encoding")
		set("security", security)
	case "http":
		if security == "tls" {
			u.Scheme = "https"
		} else {
			u.Scheme = "http"
		}
		q.Del("security")
	case "trojan", "anytls", "hysteria2":
		q.Del("security") // TLS is implicit for these protocols
	case "socks":
		q.Del("security")
	}
	switch n.Protocol {
	case "vless", "trojan", "anytls":
		t := strings.ToLower(strings.TrimSpace(f.Transport))
		if t == "" || t == "tcp" {
			q.Del("type")
		} else {
			q.Set("type", t)
		}
		set("host", f.Host)
		set("path", f.Path)
		set("serviceName", f.ServiceName)
	}
	tlsOn := security == "tls" || security == "reality" ||
		n.Protocol == "trojan" || n.Protocol == "anytls" || n.Protocol == "hysteria2"
	if tlsOn {
		set("sni", f.SNI)
		q.Del("peer")
		set("alpn", f.ALPN)
		set("fp", strings.ToLower(strings.TrimSpace(f.FP)))
		if f.Insecure {
			q.Set("allowInsecure", "1")
		} else {
			q.Del("allowInsecure")
			q.Del("insecure")
			q.Del("allow_insecure")
		}
	} else {
		for _, k := range []string{"sni", "peer", "alpn", "fp", "allowInsecure", "insecure", "allow_insecure"} {
			q.Del(k)
		}
	}
	if security == "reality" {
		set("pbk", f.PublicKey)
		set("sid", f.ShortID)
	} else {
		q.Del("pbk")
		q.Del("sid")
	}
	if n.Protocol == "hysteria2" {
		set("obfs", f.Obfs)
		set("obfs-password", f.ObfsPassword)
		if f.UpMbps > 0 {
			q.Set("upmbps", strconv.Itoa(f.UpMbps))
		} else {
			q.Del("upmbps")
			q.Del("up")
		}
		if f.DownMbps > 0 {
			q.Set("downmbps", strconv.Itoa(f.DownMbps))
		} else {
			q.Del("downmbps")
			q.Del("down")
		}
	}
	u.RawQuery = q.Encode()
	parsed, err := ParseLink(u.String())
	if err != nil {
		return err
	}
	// Round-trip check: edited essentials must survive re-parsing,
	// otherwise saving would silently connect with different values.
	if parsed.Server != server || parsed.Port != f.Port || parsed.Name != strings.TrimSpace(f.Name) {
		return fmt.Errorf("节点校验失败（字段含无法安全保存的字符），请检查输入")
	}
	switch n.Protocol {
	case "vless":
		if parsed.UUID != strings.TrimSpace(f.UUID) {
			return fmt.Errorf("UUID 校验失败，请检查输入")
		}
	case "trojan", "hysteria2", "anytls":
		if parsed.Password != f.Password {
			return fmt.Errorf("密码校验失败（字段含无法安全保存的字符），请检查输入")
		}
	}
	parsed.GroupID = n.GroupID
	parsed.Source = n.Source
	*n = *parsed
	return nil
}
