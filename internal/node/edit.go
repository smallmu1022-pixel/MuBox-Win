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

	// Advanced fields (advanced.go). An editor form that does not
	// know these sends them all zero; ApplyEdit then preserves the
	// node's existing advanced values instead of wiping them.
	CertSHA256                     string            `json:"certSha256"` // comma separated pins
	CertPublicKeySHA256            string            `json:"certPublicKeySha256"`
	Certificate                    string            `json:"certificate"` // PEM
	CertificatePath                string            `json:"certificatePath"`
	ClientCertificate              string            `json:"clientCertificate"`
	ClientKey                      string            `json:"clientKey"`
	DisableSNI                     bool              `json:"disableSni"`
	DisableSessionTicket           bool              `json:"disableSessionTicket"`
	TLSMinVersion                  string            `json:"tlsMinVersion"`
	CipherSuites                   string            `json:"cipherSuites"`
	CurvePreferences               string            `json:"curvePreferences"`
	TLSMaxVersion                  string            `json:"tlsMaxVersion"`
	Fragment                       string            `json:"fragment"` // ""|segment|disorder|record
	FragmentFallbackDelay          string            `json:"fragmentFallbackDelay"`
	ECHEnabled                     bool              `json:"echEnabled"`
	ECHConfig                      string            `json:"echConfig"` // PEM or base64 ECHConfigList
	ECHQueryServerName             string            `json:"echQueryServerName"`
	ECHConfigPath                  string            `json:"echConfigPath"`
	Headers                        map[string]string `json:"headers"`
	HTTPMethod                     string            `json:"httpMethod"`
	MaxEarlyData                   int               `json:"maxEarlyData"`
	EarlyDataHeaderName            string            `json:"earlyDataHeaderName"`
	GRPCIdleTimeout                string            `json:"grpcIdleTimeout"`
	GRPCPingTimeout                string            `json:"grpcPingTimeout"`
	GRPCPermitWithoutStream        bool              `json:"grpcPermitWithoutStream"`
	MuxEnabled                     bool              `json:"muxEnabled"`
	MuxProtocol                    string            `json:"muxProtocol"`
	MuxMaxConnections              int               `json:"muxMaxConnections"`
	MuxMinStreams                  int               `json:"muxMinStreams"`
	MuxMaxStreams                  int               `json:"muxMaxStreams"`
	MuxPadding                     bool              `json:"muxPadding"`
	MuxBrutalUpMbps                int               `json:"muxBrutalUpMbps"`
	MuxBrutalDownMbps              int               `json:"muxBrutalDownMbps"`
	AnyTLSIdleSessionCheckInterval string            `json:"anytlsIdleSessionCheckInterval"`
	AnyTLSIdleSessionTimeout       string            `json:"anytlsIdleSessionTimeout"`
	AnyTLSMinIdleSession           int               `json:"anytlsMinIdleSession"`
	AnyTLSClientMetadata           string            `json:"anytlsClientMetadata"`
}

// advancedTouched reports whether the form carries any advanced
// value at all. All-zero means an old form that never saw these
// fields; ApplyEdit must not treat that as "clear everything".
func (f EditFields) advancedTouched() bool {
	return f.CertSHA256 != "" || f.CertPublicKeySHA256 != "" ||
		f.Certificate != "" || f.CertificatePath != "" ||
		f.ClientCertificate != "" || f.ClientKey != "" ||
		f.DisableSNI || f.DisableSessionTicket ||
		f.TLSMinVersion != "" || f.TLSMaxVersion != "" ||
		f.Fragment != "" || f.FragmentFallbackDelay != "" ||
		f.ECHEnabled || f.ECHConfig != "" || f.ECHQueryServerName != "" || f.ECHConfigPath != "" ||
		f.CipherSuites != "" || f.CurvePreferences != "" ||
		len(f.Headers) > 0 || f.HTTPMethod != "" ||
		f.MaxEarlyData != 0 || f.EarlyDataHeaderName != "" ||
		f.GRPCIdleTimeout != "" || f.GRPCPingTimeout != "" ||
		f.GRPCPermitWithoutStream ||
		f.MuxEnabled || f.MuxProtocol != "" || f.MuxMaxConnections != 0 ||
		f.MuxMinStreams != 0 || f.MuxMaxStreams != 0 || f.MuxPadding ||
		f.MuxBrutalUpMbps != 0 || f.MuxBrutalDownMbps != 0 ||
		f.AnyTLSIdleSessionCheckInterval != "" ||
		f.AnyTLSIdleSessionTimeout != "" || f.AnyTLSMinIdleSession != 0 ||
		f.AnyTLSClientMetadata != ""
}

// advancedNode converts the form's advanced fields to a scratch
// node for encodeAdvancedParams.
func (f EditFields) advancedNode() *Node {
	adv := &Node{
		CertSHA256:                     normalizePins(splitList(f.CertSHA256)),
		CertPublicKeySHA256:            normalizePins(splitList(f.CertPublicKeySHA256)),
		DisableSNI:                     f.DisableSNI,
		DisableSessionTicket:           f.DisableSessionTicket,
		TLSMinVersion:                  strings.TrimSpace(f.TLSMinVersion),
		CipherSuites:                   splitList(f.CipherSuites),
		CurvePreferences:               splitList(f.CurvePreferences),
		ECHConfigPath:                  strings.TrimSpace(f.ECHConfigPath),
		TLSMaxVersion:                  strings.TrimSpace(f.TLSMaxVersion),
		Fragment:                       normalizeFragment(f.Fragment),
		FragmentFallbackDelay:          normalizeDuration(f.FragmentFallbackDelay),
		ECHEnabled:                     f.ECHEnabled,
		ECHQueryServerName:             strings.TrimSpace(f.ECHQueryServerName),
		TransportHeaders:               f.Headers,
		HTTPMethod:                     strings.TrimSpace(f.HTTPMethod),
		MaxEarlyData:                   f.MaxEarlyData,
		EarlyDataHeaderName:            strings.TrimSpace(f.EarlyDataHeaderName),
		GRPCIdleTimeout:                normalizeDuration(f.GRPCIdleTimeout),
		GRPCPingTimeout:                normalizeDuration(f.GRPCPingTimeout),
		GRPCPermitWithoutStream:        f.GRPCPermitWithoutStream,
		AnyTLSIdleSessionCheckInterval: normalizeDuration(f.AnyTLSIdleSessionCheckInterval),
		AnyTLSIdleSessionTimeout:       normalizeDuration(f.AnyTLSIdleSessionTimeout),
		AnyTLSMinIdleSession:           f.AnyTLSMinIdleSession,
		AnyTLSClientMetadata:           strings.TrimSpace(f.AnyTLSClientMetadata),
	}
	if f.Certificate != "" {
		adv.Certificate, adv.CertificatePath = parseCertValue(f.Certificate, "CERTIFICATE")
	}
	if f.CertificatePath != "" && adv.CertificatePath == "" {
		adv.CertificatePath = strings.TrimSpace(f.CertificatePath)
	}
	if f.ClientCertificate != "" {
		adv.ClientCertificate, adv.ClientCertificatePath = parseCertValue(f.ClientCertificate, "CERTIFICATE")
	}
	if f.ClientKey != "" {
		adv.ClientKey, adv.ClientKeyPath = parseCertValue(f.ClientKey, "PRIVATE KEY")
	}
	if f.ECHConfig != "" {
		adv.parseECH(strings.TrimSpace(f.ECHConfig))
	}
	if adv.ECHConfigPath != "" {
		adv.ECHEnabled = true
	}
	if f.MuxEnabled || f.MuxProtocol != "" || f.MuxMaxConnections > 0 ||
		f.MuxMinStreams > 0 || f.MuxMaxStreams > 0 || f.MuxPadding ||
		f.MuxBrutalUpMbps > 0 || f.MuxBrutalDownMbps > 0 {
		adv.Multiplex = &Multiplex{
			Enabled: f.MuxEnabled, Protocol: strings.ToLower(strings.TrimSpace(f.MuxProtocol)),
			MaxConnections: f.MuxMaxConnections, MinStreams: f.MuxMinStreams,
			MaxStreams: f.MuxMaxStreams, Padding: f.MuxPadding,
			BrutalEnabled:  f.MuxBrutalUpMbps > 0 || f.MuxBrutalDownMbps > 0,
			BrutalUpMbps:   f.MuxBrutalUpMbps,
			BrutalDownMbps: f.MuxBrutalDownMbps,
		}
	}
	return adv
}

// Fields returns the editor state for this node.
func (n *Node) Fields() EditFields {
	f := EditFields{
		Name: n.Name, Protocol: n.Protocol, Server: n.Server, Port: n.Port,
		UUID: n.UUID, Password: n.Password, Username: n.Username,
		Flow: n.Flow, PacketEncoding: n.PacketEncoding,
		Transport: n.Transport, Host: n.Host, Path: n.Path, ServiceName: n.ServiceName,
		Security: n.Security, SNI: n.SNI, ALPN: strings.Join(n.ALPN, ","),
		FP: n.FP, PublicKey: n.PublicKey, ShortID: n.ShortID, Insecure: n.Insecure,
		Obfs: n.Obfs, ObfsPassword: n.ObfsPassword, UpMbps: n.UpMbps, DownMbps: n.DownMbps,
		CertSHA256:                     strings.Join(n.CertSHA256, ","),
		CertPublicKeySHA256:            strings.Join(n.CertPublicKeySHA256, ","),
		Certificate:                    strings.Join(n.Certificate, "\n"),
		CertificatePath:                n.CertificatePath,
		ClientCertificate:              strings.Join(n.ClientCertificate, "\n"),
		ClientKey:                      strings.Join(n.ClientKey, "\n"),
		DisableSNI:                     n.DisableSNI,
		DisableSessionTicket:           n.DisableSessionTicket,
		TLSMinVersion:                  n.TLSMinVersion,
		CipherSuites:                   strings.Join(n.CipherSuites, ","),
		CurvePreferences:               strings.Join(n.CurvePreferences, ","),
		TLSMaxVersion:                  n.TLSMaxVersion,
		Fragment:                       n.Fragment,
		FragmentFallbackDelay:          n.FragmentFallbackDelay,
		ECHEnabled:                     n.ECHEnabled,
		ECHConfig:                      strings.Join(n.ECHConfig, "\n"),
		ECHQueryServerName:             n.ECHQueryServerName,
		ECHConfigPath:                  n.ECHConfigPath,
		Headers:                        n.TransportHeaders,
		HTTPMethod:                     n.HTTPMethod,
		MaxEarlyData:                   n.MaxEarlyData,
		EarlyDataHeaderName:            n.EarlyDataHeaderName,
		GRPCIdleTimeout:                n.GRPCIdleTimeout,
		GRPCPingTimeout:                n.GRPCPingTimeout,
		GRPCPermitWithoutStream:        n.GRPCPermitWithoutStream,
		AnyTLSIdleSessionCheckInterval: n.AnyTLSIdleSessionCheckInterval,
		AnyTLSIdleSessionTimeout:       n.AnyTLSIdleSessionTimeout,
		AnyTLSMinIdleSession:           n.AnyTLSMinIdleSession,
		AnyTLSClientMetadata:           n.AnyTLSClientMetadata,
	}
	if f.ClientCertificate == "" {
		f.ClientCertificate = n.ClientCertificatePath
	}
	if f.ClientKey == "" {
		f.ClientKey = n.ClientKeyPath
	}
	if m := n.Multiplex; m != nil {
		f.MuxEnabled = m.Enabled
		f.MuxProtocol = m.Protocol
		f.MuxMaxConnections = m.MaxConnections
		f.MuxMinStreams = m.MinStreams
		f.MuxMaxStreams = m.MaxStreams
		f.MuxPadding = m.Padding
		f.MuxBrutalUpMbps = m.BrutalUpMbps
		f.MuxBrutalDownMbps = m.BrutalDownMbps
	}
	return f
}

var validTransports = map[string]bool{
	"tcp": true, "ws": true, "grpc": true, "http": true, "h2": true,
	"httpupgrade": true, "quic": true,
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
		case "", "xudp", "packet", "packetaddr":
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
	// Advanced fields: reject values the kernel would refuse, so a
	// save never produces a config that fails to load wholesale.
	if f.Fragment != "" && normalizeFragment(f.Fragment) == "" {
		return fmt.Errorf("TLS 分片无效: %s（segment/disorder/record）", f.Fragment)
	}
	switch strings.ToLower(strings.TrimSpace(f.MuxProtocol)) {
	case "", "smux", "yamux", "h2mux":
	default:
		return fmt.Errorf("多路复用协议无效: %s（smux/yamux/h2mux）", f.MuxProtocol)
	}
	if f.MaxEarlyData < 0 || f.MuxMaxConnections < 0 || f.MuxMinStreams < 0 ||
		f.MuxMaxStreams < 0 || f.MuxBrutalUpMbps < 0 || f.MuxBrutalDownMbps < 0 ||
		f.AnyTLSMinIdleSession < 0 {
		return fmt.Errorf("高级字段数值不能为负数")
	}
	for _, d := range []struct{ name, value string }{
		{"分片回退延迟", f.FragmentFallbackDelay},
		{"gRPC idle 超时", f.GRPCIdleTimeout},
		{"gRPC ping 超时", f.GRPCPingTimeout},
		{"AnyTLS 空闲检查间隔", f.AnyTLSIdleSessionCheckInterval},
		{"AnyTLS 空闲超时", f.AnyTLSIdleSessionTimeout},
	} {
		if d.value != "" && normalizeDuration(d.value) == "" {
			return fmt.Errorf("%s无效: %s（如 30s、500ms）", d.name, d.value)
		}
	}
	if f.CertSHA256 != "" && len(normalizePins(splitList(f.CertSHA256))) == 0 {
		return fmt.Errorf("证书 SHA256 指纹无效（应为 64 位十六进制或 base64）")
	}
	if f.CertPublicKeySHA256 != "" && len(normalizePins(splitList(f.CertPublicKeySHA256))) == 0 {
		return fmt.Errorf("证书公钥 SHA256 指纹无效（应为 base64）")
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
	if (n.Protocol == "trojan" || n.Protocol == "anytls") && n.Security == "reality" && security != "reality" {
		// Editor form cannot express Reality for these protocols;
		// preserving beats silently downgrading to plain TLS.
		security = "reality"
		if f.PublicKey == "" {
			f.PublicKey = n.PublicKey
		}
		if f.ShortID == "" {
			f.ShortID = n.ShortID
		}
		if f.SNI == "" {
			f.SNI = n.SNI
		}
		if f.FP == "" {
			f.FP = n.FP
		}
	}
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
		if security == "reality" {
			q.Set("security", "reality")
		} else {
			q.Del("security") // TLS is implicit for these protocols
		}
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
	if n.Protocol == "http" {
		set("path", f.Path)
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
	// Advanced fields: a form carrying any advanced value rewrites
	// the whole set canonically; an all-zero form is an old editor
	// that never saw them, so the stored params stay untouched
	// instead of being wiped by the rebuild.
	if f.advancedTouched() {
		adv := f.advancedNode()
		// Fields the editor form does not carry must survive the
		// canonical rewrite, not be wiped by alias deletion
		// (HY2 port hopping was lost this way).
		adv.ServerPorts = n.ServerPorts
		adv.HopInterval = n.HopInterval
		adv.HopIntervalMax = n.HopIntervalMax
		adv.ObfsMinPacketSize = n.ObfsMinPacketSize
		adv.ObfsMaxPacketSize = n.ObfsMaxPacketSize
		adv.BBRProfile = n.BBRProfile
		adv.DisableMTUDiscovery = n.DisableMTUDiscovery
		adv.Network = n.Network
		adv.UDPOverTCP = n.UDPOverTCP
		adv.InitialPacketSize = n.InitialPacketSize
		adv.UDPOverTCPVersion = n.UDPOverTCPVersion
		adv.HTTPVersion = n.HTTPVersion
		adv.HTTPDisableVersionFallback = n.HTTPDisableVersionFallback
		adv.encodeAdvancedParams(q)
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
	case "socks", "http":
		if parsed.Username != f.Username || parsed.Password != f.Password {
			return fmt.Errorf("账号/密码校验失败（字段含无法安全保存的字符），请检查输入")
		}
	}
	parsed.GroupID = n.GroupID
	parsed.Source = n.Source
	*n = *parsed
	return nil
}
