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
	"sort"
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
	// Encryption is VLESS Encryption (mlkem768x25519plus...);
	// "" or "none" means off. The Win kernel carries the
	// client half ported into slim/kernel-slim.patch
	// (protocol/vless/encryption, GPL-3.0, via sing-box-lx /
	// starifly), so Outbound emits it like Android.
	Encryption string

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
	// Port hopping (mport/server_ports + hop_interval): dropping
	// these dials only the base port, which hopping servers may
	// not listen on at all — HY2 timeout while Android works.
	ServerPorts         []string
	HopInterval         string
	HopIntervalMax      string
	ObfsMinPacketSize   int
	ObfsMaxPacketSize   int
	BBRProfile          string
	DisableMTUDiscovery bool
	InitialPacketSize   int // hysteria2 QUIC initial_packet_size
	// Network restricts the outbound network list (hysteria2/socks).
	Network []string
	// SOCKS version from the scheme (4/4a/5) and UDP-over-TCP.
	SocksVersion      string
	UDPOverTCP        bool
	UDPOverTCPVersion int // socks udp_over_tcp.version (1|2)
	// HTTP outbound version pinning (sing-box http version /
	// disable_version_fallback); 0 = kernel default.
	HTTPVersion                int
	HTTPDisableVersionFallback bool

	// Advanced TLS (see advanced.go). Pins are base64 SHA-256;
	// certificates are PEM line arrays, as sing-box takes them.
	CertSHA256            []string // tls.certificate_sha256 (pcs/pinSHA256)
	CertPublicKeySHA256   []string // tls.certificate_public_key_sha256
	Certificate           []string // tls.certificate
	CertificatePath       string
	ClientCertificate     []string
	ClientKey             []string
	ClientCertificatePath string
	ClientKeyPath         string
	DisableSNI            bool
	// DisableSessionTicket is preserved in the stored link only:
	// sing-box has no session_ticket outbound field to emit.
	DisableSessionTicket  bool
	TLSMinVersion         string
	TLSMaxVersion         string
	CipherSuites          []string
	CurvePreferences      []string
	Fragment              string // ""|segment|disorder|record
	FragmentFallbackDelay string
	ECHEnabled            bool
	ECHConfig             []string // PEM lines (ECH CONFIGS)
	ECHConfigPath         string
	ECHQueryServerName    string

	// Advanced transport / multiplex.
	Multiplex               *Multiplex
	TransportHeaders        map[string]string
	HTTPMethod              string
	MaxEarlyData            int
	EarlyDataHeaderName     string
	GRPCIdleTimeout         string
	GRPCPingTimeout         string
	GRPCPermitWithoutStream bool

	// AnyTLS idle-session tuning.
	AnyTLSIdleSessionCheckInterval string
	AnyTLSIdleSessionTimeout       string
	AnyTLSMinIdleSession           int
	AnyTLSClientMetadata           string
}

// ID is the stable node fingerprint: the first 16 hex chars of
// sha256 over the node's real connection parameters (protocol,
// server, port, credentials, transport and security fields).
// The display name, source group and raw link text are excluded,
// so an airport renaming a node on subscription refresh keeps the
// same ID and chain-front checks / selection / delays survive.
// Changing any real parameter changes the ID. The digest reveals
// nothing about the credentials inside.
func (n *Node) ID() string {
	if n == nil {
		return ""
	}
	sum := sha256.Sum256([]byte(n.fingerprintParams()))
	return hex.EncodeToString(sum[:])[:16]
}

// LegacyID is the pre-1.0.2 identifier: first 16 hex chars of
// sha256(Raw). Stored references (chain fronts, delays) written by
// older builds are matched against it and migrated to ID().
func (n *Node) LegacyID() string {
	if n == nil {
		return ""
	}
	sum := sha256.Sum256([]byte(n.Raw))
	return hex.EncodeToString(sum[:])[:16]
}

// MatchesRef reports whether a stored node reference (new ID,
// legacy ID, or legacy display name) identifies this node.
func (n *Node) MatchesRef(ref string) bool {
	ref = strings.TrimSpace(ref)
	if n == nil || ref == "" {
		return false
	}
	return ref == n.ID() || ref == n.LegacyID() || ref == n.Name
}

// fingerprintParams renders every connection-relevant field in a
// fixed order. Name/Source/GroupID/Raw are deliberately absent.
func (n *Node) fingerprintParams() string {
	joinSorted := func(v []string) string {
		cp := append([]string(nil), v...)
		sort.Strings(cp)
		return strings.Join(cp, ",")
	}
	var b strings.Builder
	w := func(k, v string) { fmt.Fprintf(&b, "%s=%q\n", k, v) }
	wi := func(k string, v int) { fmt.Fprintf(&b, "%s=%d\n", k, v) }
	wb := func(k string, v bool) { fmt.Fprintf(&b, "%s=%t\n", k, v) }
	w("protocol", strings.ToLower(n.Protocol))
	w("server", strings.ToLower(strings.TrimSpace(n.Server)))
	wi("port", n.Port)
	w("uuid", n.UUID)
	w("password", n.Password)
	w("username", n.Username)
	w("flow", n.Flow)
	w("packetEncoding", n.PacketEncoding)
	w("encryption", n.Encryption)
	w("security", n.Security)
	w("sni", n.SNI)
	w("fp", n.FP)
	w("alpn", joinSorted(n.ALPN))
	wb("insecure", n.Insecure)
	w("publicKey", n.PublicKey)
	w("shortId", n.ShortID)
	w("transport", n.Transport)
	w("host", n.Host)
	w("path", n.Path)
	w("serviceName", n.ServiceName)
	w("obfs", n.Obfs)
	w("obfsPassword", n.ObfsPassword)
	wi("upMbps", n.UpMbps)
	wi("downMbps", n.DownMbps)
	w("serverPorts", joinSorted(n.ServerPorts))
	w("hopInterval", n.HopInterval)
	w("hopIntervalMax", n.HopIntervalMax)
	wi("obfsMinPacketSize", n.ObfsMinPacketSize)
	wi("obfsMaxPacketSize", n.ObfsMaxPacketSize)
	w("bbrProfile", n.BBRProfile)
	wb("disableMTUDiscovery", n.DisableMTUDiscovery)
	wi("initialPacketSize", n.InitialPacketSize)
	w("network", joinSorted(n.Network))
	w("socksVersion", n.SocksVersion)
	wb("udpOverTCP", n.UDPOverTCP)
	wi("udpOverTCPVersion", n.UDPOverTCPVersion)
	wi("httpVersion", n.HTTPVersion)
	wb("httpDisableVersionFallback", n.HTTPDisableVersionFallback)
	w("certSHA256", joinSorted(n.CertSHA256))
	w("certPublicKeySHA256", joinSorted(n.CertPublicKeySHA256))
	w("certificate", strings.Join(n.Certificate, "\n"))
	w("certificatePath", n.CertificatePath)
	w("clientCertificate", strings.Join(n.ClientCertificate, "\n"))
	w("clientKey", strings.Join(n.ClientKey, "\n"))
	w("clientCertificatePath", n.ClientCertificatePath)
	w("clientKeyPath", n.ClientKeyPath)
	wb("disableSNI", n.DisableSNI)
	wb("disableSessionTicket", n.DisableSessionTicket)
	w("tlsMinVersion", n.TLSMinVersion)
	w("tlsMaxVersion", n.TLSMaxVersion)
	w("cipherSuites", joinSorted(n.CipherSuites))
	w("fragment", n.Fragment)
	w("fragmentFallbackDelay", n.FragmentFallbackDelay)
	wb("echEnabled", n.ECHEnabled)
	w("echConfig", strings.Join(n.ECHConfig, "\n"))
	w("echConfigPath", n.ECHConfigPath)
	w("echQueryServerName", n.ECHQueryServerName)
	if n.Multiplex != nil {
		m := n.Multiplex
		fmt.Fprintf(&b, "multiplex=%t|%q|%d|%d|%d|%t|%t|%d|%d\n",
			m.Enabled, m.Protocol, m.MaxConnections, m.MinStreams,
			m.MaxStreams, m.Padding, m.BrutalEnabled, m.BrutalUpMbps, m.BrutalDownMbps)
	}
	if len(n.TransportHeaders) > 0 {
		keys := make([]string, 0, len(n.TransportHeaders))
		for k := range n.TransportHeaders {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			fmt.Fprintf(&b, "header %q=%q\n", strings.ToLower(k), n.TransportHeaders[k])
		}
	}
	w("httpMethod", n.HTTPMethod)
	wi("maxEarlyData", n.MaxEarlyData)
	w("earlyDataHeaderName", n.EarlyDataHeaderName)
	w("grpcIdleTimeout", n.GRPCIdleTimeout)
	w("grpcPingTimeout", n.GRPCPingTimeout)
	wb("grpcPermitWithoutStream", n.GRPCPermitWithoutStream)
	w("anytlsIdleSessionCheckInterval", n.AnyTLSIdleSessionCheckInterval)
	w("anytlsIdleSessionTimeout", n.AnyTLSIdleSessionTimeout)
	wi("anytlsMinIdleSession", n.AnyTLSMinIdleSession)
	w("anytlsClientMetadata", n.AnyTLSClientMetadata)
	return b.String()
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
	// FingerprintSHA256 is the node identity fingerprint (ID()):
	// first 16 hex chars of sha256 over real connection params,
	// name excluded. Distinct from FP below, which is the uTLS
	// client fingerprint (e.g. "safari") carried by the link.
	FingerprintSHA256 string `json:"fingerprintSha256"`
	Name              string `json:"name"`
	Protocol          string `json:"protocol"`
	Server            string `json:"server"`
	Port              int    `json:"port"`
	Source            string `json:"source"`
	Security          string `json:"security"`
	SNI               string `json:"sni"`
	Transport         string `json:"transport"`
	Flow              string `json:"flow"`
	PacketEncoding    string `json:"packetEncoding"`
	Account           string `json:"account"` // masked UUID/username/password presence
	ALPN              string `json:"alpn"`
	FP                string `json:"fp"`
	PublicKey         string `json:"publicKey"` // masked
	ShortID           string `json:"shortId"`
	Insecure          bool   `json:"insecure"`
	Host              string `json:"host"`
	Path              string `json:"path"`
	ServiceName       string `json:"serviceName"`
	Obfs              string `json:"obfs"`
	UpMbps            int    `json:"upMbps"`
	DownMbps          int    `json:"downMbps"`
	// Advanced presence flags (values themselves stay masked out).
	CertPinned   bool   `json:"certPinned"`
	HasCert      bool   `json:"hasCert"`
	DisableSNI   bool   `json:"disableSni"`
	ECH          bool   `json:"ech"`
	Fragment     string `json:"fragment"`
	Multiplex    bool   `json:"multiplex"`
	MaxEarlyData int    `json:"maxEarlyData"`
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
		FingerprintSHA256: n.ID(),
		Name:              n.Name, Protocol: n.Protocol, Server: n.Server, Port: n.Port,
		Source: n.Source, Security: n.Security, SNI: n.SNI,
		Transport: n.Transport, Flow: n.Flow, PacketEncoding: n.PacketEncoding,
		Account: account, ALPN: strings.Join(n.ALPN, ","), FP: n.FP,
		PublicKey: maskSecret(n.PublicKey), ShortID: n.ShortID,
		Insecure: n.Insecure, Host: n.Host, Path: n.Path,
		ServiceName: n.ServiceName, Obfs: n.Obfs,
		UpMbps: n.UpMbps, DownMbps: n.DownMbps,
		CertPinned: len(n.CertSHA256) > 0 || len(n.CertPublicKeySHA256) > 0,
		HasCert:    len(n.Certificate) > 0 || n.CertificatePath != "",
		DisableSNI: n.DisableSNI, ECH: n.ECHEnabled, Fragment: n.Fragment,
		Multiplex:    n.Multiplex != nil && n.Multiplex.Enabled,
		MaxEarlyData: n.MaxEarlyData,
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
		// The scheme carries the version; always emitting "5"
		// (the old behaviour) cannot handshake a SOCKS4 server.
		switch strings.ToLower(u.Scheme) {
		case "socks4":
			n.SocksVersion = "4"
		case "socks4a":
			n.SocksVersion = "4a"
		default:
			n.SocksVersion = "5"
		}
	case "http", "https":
		n.Protocol = "http"
		if strings.ToLower(u.Scheme) == "https" {
			n.Security = "tls"
		}
	default:
		if u.Scheme == "" {
			// Not a link at all: a plain parse error, not an
			// unsupported-node skip.
			return nil, fmt.Errorf("链接格式错误: 缺少协议头")
		}
		return nil, newSkipped(strings.TrimSpace(u.Fragment), strings.ToLower(u.Scheme),
			fmt.Sprintf("不支持的协议: %s（仅六协议 VLESS/Trojan/Hysteria2/AnyTLS/SOCKS/HTTP）", u.Scheme))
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
		n.Flow = normalizeFlow(q.Get("flow"))
		n.PacketEncoding = normalizePacketEncoding(firstNonEmpty(q.Get("packetEncoding"), q.Get("packet-encoding")))
		n.Encryption = strings.TrimSpace(q.Get("encryption"))
	case "trojan", "hysteria2", "anytls":
		n.Password = user
		if pass != "" && user != "" {
			n.Password = user + ":" + pass
		} else if pass != "" {
			n.Password = pass
		}
		if n.Password == "" {
			// Some panels carry the credential in ?auth= instead
			// of userinfo (hysteria2 especially).
			n.Password = firstNonEmpty(q.Get("auth"), q.Get("password"))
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
	n.SNI = firstNonEmpty(q.Get("sni"), q.Get("peer"), q.Get("servername"), q.Get("server_name"), q.Get("serverName"))
	n.FP = q.Get("fp")
	if a := q.Get("alpn"); a != "" {
		n.ALPN = splitList(a)
	}
	n.Insecure = truthy(q.Get("allowInsecure")) || truthy(q.Get("insecure")) ||
		truthy(q.Get("allow_insecure")) || truthy(q.Get("skip-cert-verify")) ||
		truthy(q.Get("skip_cert_verify"))
	if n.Security == "xtls" {
		n.Security = "tls" // Xray-era spelling; sing-box has no xtls security
	}
	switch n.Security {
	case "none", "tls", "reality":
	default:
		return nil, newSkipped(n.Name, "other",
			fmt.Sprintf("不支持的 security: %s（节点 %s）", n.Security, n.Name))
	}
	if n.Protocol == "socks" && n.Security != "none" {
		return nil, newSkipped(n.Name, "other",
			fmt.Sprintf("Win 版 SOCKS 不支持 %s 加密层（节点 %s），不会静默明文连接", n.Security, n.Name))
	}
	if n.Protocol == "hysteria2" && n.Security == "reality" {
		return nil, newSkipped(n.Name, "other",
			fmt.Sprintf("Hysteria2 不支持 Reality（节点 %s）", n.Name))
	}
	n.PublicKey = q.Get("pbk")
	n.ShortID = q.Get("sid")
	if n.Security == "reality" && n.PublicKey == "" {
		return nil, fmt.Errorf("Reality 节点缺少 pbk 公钥")
	}
	if t := strings.ToLower(q.Get("type")); t != "" {
		if t == "raw" { // Xray's newer name for the plain TCP transport
			t = "tcp"
		}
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
		return nil, newSkipped(n.Name, "xhttp",
			"Win 版不支持 XHTTP，请改用 Vision/TCP/WS/gRPC 等节点")
	}
	switch n.Transport {
	case "tcp", "ws", "grpc", "http", "h2", "httpupgrade", "quic":
	default:
		return nil, newSkipped(n.Name, "other",
			fmt.Sprintf("Win 版不支持 %s 传输（节点 %s），不会静默降级 TCP", n.Transport, n.Name))
	}
	if n.Transport != "tcp" && n.Protocol != "vless" && n.Protocol != "trojan" {
		return nil, newSkipped(n.Name, "other",
			fmt.Sprintf("%s 节点不支持 %s 传输（节点 %s），不会静默忽略", strings.ToUpper(n.Protocol), n.Transport, n.Name))
	}
	n.Host = q.Get("host")
	n.Path = firstNonEmpty(q.Get("path"), q.Get("proxy_path"))
	n.ServiceName = firstNonEmpty(q.Get("serviceName"), q.Get("servicename"), q.Get("sn"))
	if n.Transport == "grpc" && n.ServiceName == "" && n.Path != "" {
		n.ServiceName = strings.TrimPrefix(n.Path, "/")
	}
	n.parseAdvanced(q)
	n.splitEarlyDataPath()
	if n.Protocol == "hysteria2" {
		n.Security = "tls"
		n.Obfs = q.Get("obfs")
		n.ObfsPassword = firstNonEmpty(q.Get("obfs-password"), q.Get("obfs_password"))
		n.UpMbps = leadingInt(firstNonEmpty(q.Get("upmbps"), q.Get("up_mbps"), q.Get("up")))
		n.DownMbps = leadingInt(firstNonEmpty(q.Get("downmbps"), q.Get("down_mbps"), q.Get("down")))
		n.HopIntervalMax = normalizeDuration(firstNonEmpty(q.Get("hop_interval_max"), q.Get("hop-interval-max"), q.Get("hopIntervalMax")))
		n.ObfsMinPacketSize = atoiLoose(firstNonEmpty(q.Get("obfs-min-packet-size"), q.Get("obfs_min_packet_size")))
		n.ObfsMaxPacketSize = atoiLoose(firstNonEmpty(q.Get("obfs-max-packet-size"), q.Get("obfs_max_packet_size")))
		n.BBRProfile = normalizeBBRProfile(firstNonEmpty(q.Get("bbr_profile"), q.Get("bbr-profile")))
		n.ServerPorts = splitList(firstNonEmpty(q.Get("mport"), q.Get("server_ports"), q.Get("serverPorts")))
		n.HopInterval = normalizeDuration(firstNonEmpty(q.Get("hop_interval"), q.Get("hop-interval"), q.Get("hopInterval")))
		n.DisableMTUDiscovery = truthy(q.Get("disable_path_mtu_discovery")) || truthy(q.Get("disable-path-mtu-discovery")) ||
			truthy(q.Get("disable_mtu_discovery")) || truthy(q.Get("disable-mtu-discovery"))
		n.InitialPacketSize = atoiLoose(firstNonEmpty(q.Get("initial_packet_size"), q.Get("initial-packet-size")))
	}
	if n.Protocol == "hysteria2" || n.Protocol == "socks" ||
		n.Protocol == "vless" || n.Protocol == "trojan" {
		if v := strings.TrimSpace(q.Get("network")); v != "" {
			for _, item := range splitList(v) {
				if item == "tcp" || item == "udp" {
					n.Network = append(n.Network, item)
				}
			}
		}
	}
	if n.Protocol == "socks" {
		if v := strings.TrimSpace(q.Get("version")); v != "" {
			n.SocksVersion = v // invalid values normalize to 5 in Outbound
		}
		n.UDPOverTCP = truthy(q.Get("uot")) || truthy(q.Get("udp_over_tcp")) || truthy(q.Get("udp-over-tcp"))
		n.UDPOverTCPVersion = atoiLoose(firstNonEmpty(q.Get("udp_over_tcp_version"), q.Get("udp-over-tcp-version")))
		if n.UDPOverTCPVersion > 0 {
			n.UDPOverTCP = true
		}
	}
	if n.Protocol == "http" {
		n.HTTPVersion = atoiLoose(firstNonEmpty(q.Get("http_version"), q.Get("version")))
		n.HTTPDisableVersionFallback = truthy(q.Get("disable_version_fallback")) ||
			truthy(q.Get("disable-version-fallback"))
	}
	if n.Protocol == "vless" && n.Security == "none" {
		// Many panels omit security=tls on VLESS links. An explicit
		// SNI, or a 443 HTTP-class transport with a Host, means TLS
		// (Android inference); dialing plaintext times out.
		switch n.Transport {
		case "ws", "grpc", "http", "h2", "httpupgrade", "quic":
			if n.SNI != "" || (n.Port == 443 && n.Host != "") {
				n.Security = "tls"
			}
		default:
			// Android infers TLS from an explicit SNI on every
			// transport, TCP included; excluding TCP dialed
			// plaintext VLESS at a TLS server, which resets
			// the connection.
			if n.SNI != "" {
				n.Security = "tls"
			}
		}
	}
	if (n.Protocol == "anytls" || n.Protocol == "trojan") && n.Security != "reality" {
		n.Security = "tls"
	}
	if n.FP == "" && (n.Security == "reality" || (n.Protocol == "vless" && n.Security == "tls")) {
		// Reality requires uTLS in the kernel; no fp = whole
		// config rejected, not just this node.
		n.FP = "chrome"
	}
	return n, nil
}

// ImportResult is the outcome of parsing pasted text / subscription body.
type ImportResult struct {
	Nodes   []*Node
	Skipped int // info nodes filtered out
	Errors  []string
	// SkippedNodes holds recognised-but-unsupported entries
	// (XHTTP, OpenVPN/other types, reminder notices) structured
	// by category for one-line summary aggregation; they no
	// longer pollute Errors line by line.
	SkippedNodes []SkippedNode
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
			res.addParseError(err)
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

// normalizePacketEncoding maps panel spellings to the values
// sing-box accepts ("xudp"/"packetaddr"); emitting "packet" or
// "none" verbatim fails kernel config load for the whole core,
// which in a delay test reads as every node timing out.
func normalizePacketEncoding(v string) string {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "xudp":
		return "xudp"
	case "packet", "packetaddr", "packet-addr":
		return "packetaddr"
	default:
		return ""
	}
}

// normalizeFingerprint keeps uTLS fingerprints sing-box knows and
// maps anything else (panel inventions like "chrome120") to chrome:
// an unknown fingerprint fails kernel config load outright.
func normalizeFingerprint(v string) string {
	v = strings.ToLower(strings.TrimSpace(v))
	switch v {
	case "chrome", "firefox", "safari", "edge", "ios", "android",
		"360", "qq", "random", "randomized":
		return v
	case "":
		return ""
	default:
		return "chrome"
	}
}

// normalizeFlow maps Xray flow spellings (xtls-rprx-vision-udp443
// and friends) to the only value sing-box accepts; passing the raw
// spelling through makes every dial fail. Mirrors Android
// OutboundFixer.
func normalizeFlow(flow string) string {
	flow = strings.TrimSpace(flow)
	if strings.Contains(strings.ToLower(flow), "xtls-rprx-vision") {
		return "xtls-rprx-vision"
	}
	// sing-box accepts only xtls-rprx-vision; Xray-only flows
	// (xtls-rprx-direct etc.) passed through reject the whole
	// kernel config. Dropping flow still connects without splice.
	return ""
}

// HasVLESSEncryption reports whether this node requires VLESS
// Encryption (see Encryption). Only a syntactically valid
// mlkem768x25519plus spec counts: panels also emit placeholder
// single tokens (e.g. "auto", VMess cipher names) on plain
// VLESS nodes, and passing one through made the kernel reject
// the whole config at outbound creation ("parse encryption:
// ... got 1 segments", Liu log 2026-12-23) — every node in
// the box died, not just that one. Invalid values are treated
// as off (flow kept), matching how those servers behave.
func (n *Node) HasVLESSEncryption() bool {
	if n == nil || n.Protocol != "vless" {
		return false
	}
	_, ok := normalizeVLESSEncryption(n.Encryption)
	return ok
}

// normalizeVLESSEncryption validates an encryption spec the
// same way the kernel parser does (method.appearance.rtt
// [padding...].key...) and returns it with base64 padding
// stripped from key segments (kernel decodes RawURLEncoding;
// some panels emit padded keys, which previously killed the
// whole config too).
func normalizeVLESSEncryption(raw string) (string, bool) {
	e := strings.TrimSpace(raw)
	if e == "" || strings.EqualFold(e, "none") {
		return "", false
	}
	parts := strings.Split(e, ".")
	if len(parts) < 4 || parts[0] != "mlkem768x25519plus" {
		return "", false
	}
	switch parts[1] {
	case "native", "xorpub", "random":
	default:
		return "", false
	}
	switch parts[2] {
	case "0rtt", "1rtt":
	default:
		return "", false
	}
	keys := 0
	paddingPhase := true
	for i, seg := range parts[3:] {
		// No TrimSpace: a leading space here is an unencoded
		// "+" from the share link (see below), not padding.
		if strings.TrimSpace(seg) == "" {
			return "", false
		}
		if paddingPhase && len(seg) < 20 {
			parts[3+i] = seg
			continue
		}
		// Panels emit key segments in standard base64 as often
		// as rawurl, and an unencoded "+" in a share link
		// reaches us as a space after query decoding. Rejecting
		// those silently dropped the whole encryption layer
		// (flow kept), so the client spoke Vision to a server
		// expecting the encryption handshake: chained SOCKS
		// read a garbage version byte and direct dials were
		// forcibly closed (良心云 TCP nodes, Liu log
		// 2026-12-23). Accept every base64 spelling and
		// re-encode as the rawurl form the kernel parses.
		seg = strings.ReplaceAll(seg, " ", "+")
		var data []byte
		var err error
		for _, enc := range []*base64.Encoding{
			base64.RawURLEncoding, base64.URLEncoding,
			base64.StdEncoding, base64.RawStdEncoding,
		} {
			if data, err = enc.DecodeString(seg); err == nil {
				break
			}
		}
		if err != nil || (len(data) != 32 && len(data) != 1184) {
			return "", false
		}
		parts[3+i] = base64.RawURLEncoding.EncodeToString(data)
		keys++
		paddingPhase = false
	}
	if keys == 0 {
		return "", false
	}
	return strings.Join(parts, "."), true
}

// normalizeServerPorts converts link-style port ranges
// ("60000-65530", as panels emit in mport=) to the sing-box
// form ("60000:65530"). Passing the dash form through made the
// kernel reject the whole outbound ("bad port range:
// 60000-65530", Liu log 2026-12-23: all 13 HY2 delay tests
// failed at core creation). Invalid entries are dropped rather
// than poisoning the config; a single port stays as-is.
func normalizeServerPorts(in []string) []string {
	var out []string
	for _, entry := range in {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		sep := strings.IndexAny(entry, "-:")
		if sep < 0 {
			if p, err := strconv.Atoi(entry); err == nil && p >= 1 && p <= 65535 {
				out = append(out, entry)
			}
			continue
		}
		start, err1 := strconv.Atoi(strings.TrimSpace(entry[:sep]))
		end, err2 := strconv.Atoi(strings.TrimSpace(entry[sep+1:]))
		if err1 != nil || err2 != nil || start < 1 || end > 65535 || start > end {
			continue
		}
		out = append(out, strconv.Itoa(start)+":"+strconv.Itoa(end))
	}
	return out
}

func normalizeBBRProfile(v string) string {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "conservative", "standard", "aggressive":
		return strings.ToLower(strings.TrimSpace(v))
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
		enc, encrypted := normalizeVLESSEncryption(n.Encryption)
		if encrypted {
			out["encryption"] = enc
		}
		if n.Flow != "" && !encrypted {
			// Vision flow is NOT sent on top of the encryption
			// layer. sing-vmess's VisionConn assumes a TLS conn
			// beneath it; over the encryption CommonConn the
			// response seed addons leak into the payload stream
			// (chain SOCKS handshake read 18, the seed addons
			// header, as the SOCKS version; airport direct TLS
			// was corrupted the same way — Liu log 2026-12-23
			// 13:16, probe HTTPS passing was not proof). Plain
			// VLESS over the encryption layer is the working
			// combination; the kernel additionally strips any
			// response addons the server still sends. Flow is
			// kept in the stored node, only not emitted here.
			out["flow"] = n.Flow
		}
		if pe := normalizePacketEncoding(n.PacketEncoding); pe != "" {
			out["packet_encoding"] = pe
		}
		if len(n.Network) > 0 {
			out["network"] = n.Network
		}
	case "trojan":
		out["password"] = n.Password
		if len(n.Network) > 0 {
			out["network"] = n.Network
		}
	case "anytls":
		out["password"] = n.Password
		if n.AnyTLSIdleSessionCheckInterval != "" {
			out["idle_session_check_interval"] = n.AnyTLSIdleSessionCheckInterval
		}
		if n.AnyTLSIdleSessionTimeout != "" {
			out["idle_session_timeout"] = n.AnyTLSIdleSessionTimeout
		}
		if n.AnyTLSMinIdleSession > 0 {
			out["min_idle_session"] = n.AnyTLSMinIdleSession
		}
		if n.AnyTLSClientMetadata != "" {
			out["client_metadata"] = n.AnyTLSClientMetadata
		}
	case "hysteria2":
		out["password"] = n.Password
		if n.UpMbps > 0 {
			out["up_mbps"] = n.UpMbps
		}
		if n.DownMbps > 0 {
			out["down_mbps"] = n.DownMbps
		}
		if n.Obfs != "" {
			obfs := map[string]any{"type": n.Obfs, "password": n.ObfsPassword}
			if n.ObfsMinPacketSize > 0 {
				obfs["min_packet_size"] = n.ObfsMinPacketSize
			}
			if n.ObfsMaxPacketSize > 0 {
				obfs["max_packet_size"] = n.ObfsMaxPacketSize
			}
			out["obfs"] = obfs
		}
		if n.HopIntervalMax != "" {
			out["hop_interval_max"] = n.HopIntervalMax
		}
		if n.BBRProfile != "" {
			out["bbr_profile"] = n.BBRProfile
		}
		if ports := normalizeServerPorts(n.ServerPorts); len(ports) > 0 {
			out["server_ports"] = ports
		}
		if n.HopInterval != "" {
			out["hop_interval"] = n.HopInterval
		}
		if len(n.Network) > 0 {
			out["network"] = n.Network
		}
		if n.DisableMTUDiscovery {
			// the pinned kernel's (v1.15.0-beta.8) Hysteria2OutboundOptions embeds QUICOptions:
			// the field is disable_path_mtu_discovery. Emitting
			// disable_mtu_discovery (hysteria v1 spelling) is an
			// unknown field and the kernel rejects the WHOLE
			// config (verified against the pinned kernel option structs).
			out["disable_path_mtu_discovery"] = true
		}
		if n.InitialPacketSize > 0 {
			out["initial_packet_size"] = n.InitialPacketSize
		}
	case "socks":
		version := strings.TrimSpace(n.SocksVersion)
		if version != "4" && version != "4a" && version != "5" {
			version = "5"
		}
		out["version"] = version
		// Emit credentials whenever either is set: dropping the
		// password when the username is empty (or vice versa)
		// turns a working exit into a silent auth failure.
		if n.Username != "" || n.Password != "" {
			out["username"] = n.Username
			if n.Password != "" {
				out["password"] = n.Password
			}
		}
		if len(n.Network) > 0 {
			// A chain exit is dialed over TCP; a network list
			// without tcp (e.g. udp-only from a structured
			// import) makes every chained dial fail while the
			// node looks fine. Guarantee tcp, keep udp if set.
			network := append([]string(nil), n.Network...)
			hasTCP := false
			for _, v := range network {
				if strings.EqualFold(v, "tcp") {
					hasTCP = true
				}
			}
			if !hasTCP {
				network = append([]string{"tcp"}, network...)
			}
			out["network"] = network
		}
		if n.UDPOverTCP {
			uot := map[string]any{"enabled": true}
			if n.UDPOverTCPVersion == 1 || n.UDPOverTCPVersion == 2 {
				uot["version"] = n.UDPOverTCPVersion
			}
			out["udp_over_tcp"] = uot
		}
	case "http":
		if n.Username != "" || n.Password != "" {
			out["username"] = n.Username
			if n.Password != "" {
				out["password"] = n.Password
			}
		}
		if n.Path != "" {
			out["path"] = n.Path
		}
		if len(n.TransportHeaders) > 0 {
			out["headers"] = n.TransportHeaders
		}
		if n.HTTPVersion >= 1 && n.HTTPVersion <= 3 {
			out["version"] = n.HTTPVersion
		}
		if n.HTTPDisableVersionFallback {
			out["disable_version_fallback"] = true
		}
	}
	// sing-mux multiplex exists on vless/trojan outbounds (anytls
	// multiplexes internally, hysteria2/socks/http have no such
	// field); a mux param on those stays in the stored link only.
	if n.Protocol == "vless" || n.Protocol == "trojan" {
		if mux := n.Multiplex.outbound(); mux != nil {
			out["multiplex"] = mux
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
	if n.Protocol == "socks" {
		return nil // socks outbound has no tls block in sing-box
	}
	tls := map[string]any{"enabled": true}
	sni := n.SNI
	if sni == "" && n.Security != "reality" {
		// CDN-fronted nodes often carry the cert name only in the
		// transport Host; dialing with the server domain (or, in a
		// delay test, the pinned IP) as SNI fails the TLS
		// handshake. Android fills serverName from the Host for
		// every transport, Trojan included.
		if n.Host != "" && net.ParseIP(n.Host) == nil {
			sni = n.Host
		}
	}
	if sni != "" {
		tls["server_name"] = sni
	}
	if n.Insecure {
		tls["insecure"] = true
	}
	if (n.Transport == "ws" || n.Transport == "httpupgrade") && n.Security != "reality" && !n.ECHEnabled {
		// WS/HTTPUpgrade upgrade is HTTP/1.1 only. Panels often
		// carry alpn=h2,http/1.1; the server then negotiates h2
		// and the HTTP/1.1 upgrade request is answered 404 by
		// the CDN/vhost (Liu log 2026-12-23). Force http/1.1
		// regardless of the stored ALPN list.
		tls["alpn"] = []string{"http/1.1"}
	} else if len(n.ALPN) > 0 {
		tls["alpn"] = n.ALPN
	}
	if fp := normalizeFingerprint(n.FP); fp != "" {
		tls["utls"] = map[string]any{"enabled": true, "fingerprint": fp}
	}
	if n.Security == "reality" {
		reality := map[string]any{"enabled": true, "public_key": n.PublicKey}
		if n.ShortID != "" {
			reality["short_id"] = n.ShortID
		}
		tls["reality"] = reality
		// REALITY authenticates the server itself; certificate
		// pinning/CA/ECH/disable_sni do not apply on top of it.
		if n.Fragment != "" && n.Protocol != "hysteria2" {
			tls["fragment"] = n.Fragment
			if n.FragmentFallbackDelay != "" {
				tls["fragment_fallback_delay"] = n.FragmentFallbackDelay
			}
		}
		return tls
	}
	if n.DisableSNI {
		tls["disable_sni"] = true
	}
	if n.TLSMinVersion != "" {
		tls["min_version"] = n.TLSMinVersion
	}
	if n.TLSMaxVersion != "" {
		tls["max_version"] = n.TLSMaxVersion
	}
	if len(n.CipherSuites) > 0 {
		tls["cipher_suites"] = n.CipherSuites
	}
	if len(n.CurvePreferences) > 0 {
		tls["curve_preferences"] = n.CurvePreferences
	}
	if len(n.Certificate) > 0 {
		tls["certificate"] = n.Certificate
	}
	if n.CertificatePath != "" {
		tls["certificate_path"] = n.CertificatePath
	}
	if len(n.CertSHA256) > 0 {
		tls["certificate_sha256"] = n.CertSHA256
	}
	if len(n.CertPublicKeySHA256) > 0 {
		tls["certificate_public_key_sha256"] = n.CertPublicKeySHA256
	}
	if len(n.ClientCertificate) > 0 {
		tls["client_certificate"] = n.ClientCertificate
	}
	if n.ClientCertificatePath != "" {
		tls["client_certificate_path"] = n.ClientCertificatePath
	}
	if len(n.ClientKey) > 0 {
		tls["client_key"] = n.ClientKey
	}
	if n.ClientKeyPath != "" {
		tls["client_key_path"] = n.ClientKeyPath
	}
	// TLS fragmentation splits the TCP ClientHello; it has no
	// meaning over QUIC (hysteria2).
	if n.Fragment != "" && n.Protocol != "hysteria2" {
		tls["fragment"] = n.Fragment
		if n.FragmentFallbackDelay != "" {
			tls["fragment_fallback_delay"] = n.FragmentFallbackDelay
		}
	}
	if n.ECHEnabled {
		ech := map[string]any{"enabled": true}
		if len(n.ECHConfig) > 0 {
			ech["config"] = n.ECHConfig
		}
		if n.ECHConfigPath != "" {
			ech["config_path"] = n.ECHConfigPath
		}
		if n.ECHQueryServerName != "" {
			ech["query_server_name"] = n.ECHQueryServerName
		}
		tls["ech"] = ech
	}
	return tls
}

func (n *Node) transportOptions() map[string]any {
	// Only vless/trojan outbounds carry a v2ray transport block;
	// anytls multiplexes internally and hysteria2/socks/http have
	// no transport field — emitting one fails kernel config load.
	if n.Protocol != "vless" && n.Protocol != "trojan" {
		return nil
	}
	// Headers other than Host ride along on every transport that
	// takes them; Host itself has a dedicated field except on ws,
	// where it is a header.
	extraHeaders := func(includeHost bool) map[string]any {
		headers := map[string]any{}
		for k, v := range n.TransportHeaders {
			if !includeHost && strings.EqualFold(k, "host") {
				continue
			}
			headers[k] = v
		}
		if includeHost && n.Host != "" {
			headers["Host"] = n.Host
		}
		if len(headers) == 0 {
			return nil
		}
		return headers
	}
	// Xray paths are origin-form; a bare "ws-path" never matches
	// the server's route and the upgrade hangs until timeout.
	normPath := func(path string) string {
		if path == "" || strings.HasPrefix(path, "/") {
			return path
		}
		return "/" + path
	}
	switch n.Transport {
	case "quic":
		// VLESS/Trojan over QUIC: emitting no transport (the old
		// fallthrough) dials TCP to a UDP-only server = timeout.
		return map[string]any{"type": "quic"}
	case "ws":
		tr := map[string]any{"type": "ws"}
		// Android always emits a path ("/" when the link carries
		// none); omitting it leaves the kernel default to chance.
		if n.Path != "" {
			tr["path"] = normPath(n.Path)
		} else {
			tr["path"] = "/"
		}
		headers := extraHeaders(true)
		if headers == nil {
			headers = map[string]any{}
		}
		// A stored "host" header next to the canonical "Host"
		// makes the kernel pick one by map order; the wrong
		// vhost answers the upgrade 404. Keep one Host only.
		for k := range headers {
			if k != "Host" && strings.EqualFold(k, "host") {
				if _, has := headers["Host"]; !has {
					headers["Host"] = headers[k]
				}
				delete(headers, k)
			}
		}
		if _, hasHost := headers["Host"]; !hasHost {
			// CDN routing keys on Host; fall back to SNI/server
			// like Android instead of sending the dialed IP.
			host := firstNonEmpty(n.SNI, n.Server)
			if host != "" && net.ParseIP(host) == nil {
				headers["Host"] = host
			}
		}
		// Android OutboundFixer adds a browser User-Agent to every
		// WS upgrade that lacks one; some airport CDN/WAF vhosts
		// answer the kernel's bare upgrade with 404 (Liu log
		// 2026-12-23: 良心云 WS node, 80x 404 after the pinned-IP
		// fix). Mirror Android exactly: Chrome UA when the uTLS
		// fingerprint mentions chrome, Firefox UA otherwise, and
		// never overwrite a stored User-Agent.
		hasUA := false
		for k := range headers {
			if strings.EqualFold(k, "user-agent") {
				hasUA = true
			}
		}
		if !hasUA {
			if strings.Contains(strings.ToLower(n.FP), "chrome") {
				headers["User-Agent"] = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/114.0.0.0 Safari/537.36"
			} else {
				headers["User-Agent"] = "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:109.0) Gecko/20100101 Firefox/115.0"
			}
		}
		if len(headers) > 0 {
			tr["headers"] = headers
		}
		if n.MaxEarlyData > 0 {
			tr["max_early_data"] = n.MaxEarlyData
			// Never leave the header name empty: the kernel
			// then appends early data to the path and the
			// upgrade 404s. Stored nodes imported before
			// this fix may carry max_early_data alone.
			name := n.EarlyDataHeaderName
			if name == "" {
				name = "Sec-WebSocket-Protocol"
			}
			tr["early_data_header_name"] = name
		}
		return tr
	case "grpc":
		tr := map[string]any{"type": "grpc"}
		if n.ServiceName != "" {
			tr["service_name"] = n.ServiceName
		}
		if n.GRPCIdleTimeout != "" {
			tr["idle_timeout"] = n.GRPCIdleTimeout
		}
		if n.GRPCPingTimeout != "" {
			tr["ping_timeout"] = n.GRPCPingTimeout
		}
		if n.GRPCPermitWithoutStream {
			tr["permit_without_stream"] = true
		}
		return tr
	case "http", "h2":
		tr := map[string]any{"type": "http"}
		if n.Host != "" {
			tr["host"] = splitList(n.Host)
		}
		if n.Path != "" {
			tr["path"] = normPath(n.Path)
		}
		if n.HTTPMethod != "" {
			tr["method"] = n.HTTPMethod
		}
		if headers := extraHeaders(false); headers != nil {
			tr["headers"] = headers
		}
		if n.GRPCIdleTimeout != "" {
			tr["idle_timeout"] = n.GRPCIdleTimeout
		}
		if n.GRPCPingTimeout != "" {
			tr["ping_timeout"] = n.GRPCPingTimeout
		}
		return tr
	case "httpupgrade":
		tr := map[string]any{"type": "httpupgrade"}
		if n.Host != "" {
			tr["host"] = n.Host
		}
		if n.Path != "" {
			tr["path"] = normPath(n.Path)
		}
		if headers := extraHeaders(false); headers != nil {
			tr["headers"] = headers
		}
		return tr
	}
	return nil
}

// FingerprintSetChanged reports whether two node lists differ as
// fingerprint sets (order and duplicates ignored). Subscription
// update logs use it to show changed=true/false so "pulled but
// the airport changed nothing" is distinguishable from "pulled
// stale data" without exposing node parameters.
func FingerprintSetChanged(oldNodes, newNodes []*Node) bool {
	set := func(nodes []*Node) map[string]bool {
		m := make(map[string]bool, len(nodes))
		for _, n := range nodes {
			if n != nil {
				m[n.ID()] = true
			}
		}
		return m
	}
	a, b := set(oldNodes), set(newNodes)
	if len(a) != len(b) {
		return true
	}
	for id := range a {
		if !b[id] {
			return true
		}
	}
	return false
}
