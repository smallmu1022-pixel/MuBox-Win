package node

// Advanced node fields that share links / sing-box JSON / Clash YAML
// carry beyond the basic six-protocol fields: certificate pinning and
// CA/client certificates, ECH, sing-mux multiplex, WebSocket early
// data, gRPC/HTTP idle+ping, transport headers, disable_sni, TLS
// fragment, AnyTLS idle-session tuning. Everything here is emitted
// into the sing-box outbound under the field names the 1.15 kernel
// accepts; the one exception is session_ticket, which sing-box has
// no outbound field for — it is parsed and preserved in the stored
// link (never silently dropped, never emitted as an unknown field
// that would make the kernel reject the whole config).

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Multiplex is the sing-box outbound "multiplex" (sing-mux) block.
type Multiplex struct {
	Enabled        bool
	Protocol       string // ""|smux|yamux|h2mux
	MaxConnections int
	MinStreams     int
	MaxStreams     int
	Padding        bool
	BrutalEnabled  bool
	BrutalUpMbps   int
	BrutalDownMbps int
}

func (m *Multiplex) outbound() map[string]any {
	if m == nil || !m.Enabled {
		return nil
	}
	out := map[string]any{"enabled": true}
	if m.Protocol != "" {
		out["protocol"] = m.Protocol
	}
	if m.MaxConnections > 0 {
		out["max_connections"] = m.MaxConnections
	}
	if m.MinStreams > 0 {
		out["min_streams"] = m.MinStreams
	}
	if m.MaxStreams > 0 {
		out["max_streams"] = m.MaxStreams
	}
	if m.Padding {
		out["padding"] = true
	}
	if m.BrutalEnabled || m.BrutalUpMbps > 0 || m.BrutalDownMbps > 0 {
		brutal := map[string]any{"enabled": true}
		if m.BrutalUpMbps > 0 {
			brutal["up_mbps"] = m.BrutalUpMbps
		}
		if m.BrutalDownMbps > 0 {
			brutal["down_mbps"] = m.BrutalDownMbps
		}
		out["brutal"] = brutal
	}
	return out
}

// hasAdvanced reports whether the node carries any advanced field;
// ApplyEdit uses it to avoid an old editor form (which knows nothing
// of these fields) wiping them on save.
func (n *Node) hasAdvanced() bool {
	return len(n.CertSHA256) > 0 || len(n.CertPublicKeySHA256) > 0 ||
		len(n.Certificate) > 0 || n.CertificatePath != "" ||
		len(n.ClientCertificate) > 0 || len(n.ClientKey) > 0 ||
		n.ClientCertificatePath != "" || n.ClientKeyPath != "" ||
		n.DisableSNI || n.DisableSessionTicket ||
		n.TLSMinVersion != "" || n.TLSMaxVersion != "" ||
		len(n.CipherSuites) > 0 || len(n.CurvePreferences) > 0 ||
		n.Fragment != "" || n.FragmentFallbackDelay != "" ||
		n.ECHEnabled || len(n.ECHConfig) > 0 || n.ECHConfigPath != "" ||
		n.ECHQueryServerName != "" ||
		n.Multiplex != nil ||
		len(n.TransportHeaders) > 0 || n.HTTPMethod != "" ||
		n.MaxEarlyData > 0 || n.EarlyDataHeaderName != "" ||
		n.GRPCIdleTimeout != "" || n.GRPCPingTimeout != "" ||
		n.GRPCPermitWithoutStream ||
		n.AnyTLSIdleSessionCheckInterval != "" ||
		n.AnyTLSIdleSessionTimeout != "" || n.AnyTLSMinIdleSession > 0 ||
		n.AnyTLSClientMetadata != "" ||
		n.InitialPacketSize > 0 || n.UDPOverTCPVersion > 0 ||
		n.HTTPVersion > 0 || n.HTTPDisableVersionFallback || len(n.Network) > 0
}

// parseAdvanced fills the advanced fields from share-link query
// params. Unknown params stay in Raw untouched; every param read
// here is also written back by encodeAdvancedParams so structured
// import (JSON/YAML -> link -> ParseLink) and editing round-trip.
func (n *Node) parseAdvanced(q url.Values) {
	get := func(keys ...string) string {
		for _, k := range keys {
			if v := strings.TrimSpace(q.Get(k)); v != "" {
				return v
			}
		}
		return ""
	}
	// Certificate pinning: pcs/pinSHA256/fingerprint are the SHA-256
	// of the whole certificate (hex in Xray/Hysteria2 links);
	// sing-box 1.15 wants base64 in tls.certificate_sha256.
	n.CertSHA256 = normalizePins(splitList(get("pcs", "pinSHA256", "pin_sha256", "fingerprint", "certificate_sha256")))
	n.CertPublicKeySHA256 = normalizePins(splitList(get(
		"certificate_public_key_sha256", "pinPublicKeySHA256", "public_key_sha256")))
	if v := get("certificate", "ca-str", "ca_str"); v != "" {
		n.Certificate, n.CertificatePath = parseCertValue(v, "CERTIFICATE")
	}
	if v := get("certificate_path", "ca", "ca-path"); v != "" && n.CertificatePath == "" {
		n.CertificatePath = v
	}
	if v := get("client_certificate", "client-cert"); v != "" {
		n.ClientCertificate, n.ClientCertificatePath = parseCertValue(v, "CERTIFICATE")
	}
	if v := get("client_key", "client-key", "private-key"); v != "" {
		n.ClientKey, n.ClientKeyPath = parseCertValue(v, "PRIVATE KEY")
	}
	if v := get("client_certificate_path"); v != "" && n.ClientCertificatePath == "" {
		n.ClientCertificatePath = v
	}
	if v := get("client_key_path"); v != "" && n.ClientKeyPath == "" {
		n.ClientKeyPath = v
	}
	n.DisableSNI = truthy(get("disable_sni", "disable-sni", "disableSni"))
	// vcn / name-cert-verify: verify the cert against this name.
	// With no explicit SNI, sing-box expresses it exactly as
	// server_name + disable_sni; with a different SNI it cannot
	// express both, so the SNI wins and vcn stays only in Raw.
	if vcn := get("vcn", "name-cert-verify", "verifyPeerCertByName"); vcn != "" && n.SNI == "" {
		n.SNI = vcn
		n.DisableSNI = true
	}
	n.DisableSessionTicket = truthy(get("disable_session_ticket", "disable-session-ticket")) ||
		isFalseValue(get("session_ticket", "session-ticket", "sessionTicket"))
	n.TLSMinVersion = get("min_version", "tls_min_version")
	n.TLSMaxVersion = get("max_version", "tls_max_version")
	n.CipherSuites = splitList(get("cipher_suites", "cipher-suites"))
	n.CurvePreferences = splitList(get("curve_preferences", "curve-preferences"))
	n.Fragment = normalizeFragment(get("fragment", "tls_fragment"))
	if n.Fragment == "" && truthy(get("record_fragment", "tls_record_fragment")) {
		n.Fragment = "record"
	}
	n.FragmentFallbackDelay = normalizeDuration(get("fragment_fallback_delay", "tls_fragment_fallback_delay"))
	n.parseECH(get("ech", "echConfigList", "ech_config"))
	if v := get("ech_config_path"); v != "" {
		n.ECHConfigPath = v
		n.ECHEnabled = true
	}
	if v := get("ech_query_server_name", "ech-query-server-name"); v != "" {
		n.ECHQueryServerName = v
		n.ECHEnabled = true
	}
	if truthy(get("ech_enabled")) {
		n.ECHEnabled = true
	}
	n.Multiplex = parseMultiplex(q)
	if v := get("headers"); v != "" {
		n.TransportHeaders = parseHeadersJSON(v)
	}
	if v := get("extra_headers"); v != "" && len(n.TransportHeaders) == 0 {
		// HTTP proxy links carry headers as "Name: value" lines
		// (Android parseExtraHeaders); dropping them loses e.g.
		// the Host some HTTP proxies route on.
		headers := map[string]string{}
		for _, line := range strings.FieldsFunc(v, func(r rune) bool {
			return r == '\n' || r == '\r' || r == ';'
		}) {
			name, value, found := strings.Cut(strings.TrimSpace(line), ":")
			if found && strings.TrimSpace(name) != "" && strings.TrimSpace(value) != "" {
				headers[strings.TrimSpace(name)] = strings.TrimSpace(value)
			}
		}
		if len(headers) > 0 {
			n.TransportHeaders = headers
		}
	}
	n.HTTPMethod = get("method", "http_method")
	// WebSocket early data: ed/eh are the Xray spellings, the long
	// forms come from mihomo/sing-box conversions. The path-embedded
	// form (path=/ws?ed=2048) is handled in ParseLink.
	n.MaxEarlyData = atoiLoose(get("ed", "early-data", "maxEarlyData", "max_early_data", "max-early-data"))
	n.EarlyDataHeaderName = get("eh", "earlyDataHeaderName", "early_data_header_name", "early-data-header-name")
	if n.MaxEarlyData > 0 && n.EarlyDataHeaderName == "" {
		// Xray early data travels in Sec-WebSocket-Protocol.
		// Without a header name the kernel appends the early
		// data to the request path, the route no longer
		// matches and the upgrade returns 404 (Liu log
		// 2026-12-23, WS nodes all "unexpected HTTP response
		// status: 404"). Applies to every spelling
		// (ed/maxEarlyData/max-early-data), not just ed.
		n.EarlyDataHeaderName = "Sec-WebSocket-Protocol"
	}
	n.GRPCIdleTimeout = normalizeDuration(get("idle_timeout", "idle-timeout", "grpc_idle_timeout"))
	n.GRPCPingTimeout = normalizeDuration(get("ping_timeout", "ping-timeout", "grpc_ping_timeout"))
	if n.GRPCPingTimeout == "" {
		if secs := atoiLoose(get("ping_interval", "ping-interval")); secs > 0 {
			n.GRPCPingTimeout = strconv.Itoa(secs) + "s"
		}
	}
	n.GRPCPermitWithoutStream = truthy(get("permit_without_stream", "permit-without-stream"))
	n.AnyTLSIdleSessionCheckInterval = normalizeDuration(get(
		"idle_session_check_interval", "idle-session-check-interval", "idleSessionCheckInterval"))
	n.AnyTLSIdleSessionTimeout = normalizeDuration(get(
		"idle_session_timeout", "idle-session-timeout", "idleSessionTimeout"))
	n.AnyTLSMinIdleSession = atoiLoose(get("min_idle_session", "min-idle-session", "minIdleSession"))
	n.AnyTLSClientMetadata = get("client_metadata", "client-metadata", "clientMetadata")
}

// parseECH interprets the ech share-link param, which has three
// shapes in the wild: a base64 ECHConfigList (Xray echConfigList),
// a lookup form "name+https://dns" / bare hostname, and a plain
// enable flag. sing-box takes PEM config lines or query_server_name
// (DNS lookup); the lookup DNS server itself is not carried over
// (sing-box resolves through its own DNS, same as Android).
func (n *Node) parseECH(v string) {
	v = strings.TrimSpace(v)
	if v == "" || isFalseValue(v) {
		return
	}
	n.ECHEnabled = true
	if truthy(v) {
		return
	}
	if strings.Contains(v, "BEGIN") {
		n.ECHConfig = pemLines(v)
		return
	}
	// Lookup form "name+https://dns" — check before base64, whose
	// alphabet also contains '+'. A bare DNS URL enables only.
	if strings.Contains(v, "://") {
		if name, _, found := strings.Cut(v, "+"); found && isHostnameLike(name) {
			n.ECHQueryServerName = name
		}
		return
	}
	if name, _, found := strings.Cut(v, " "); found && isHostnameLike(name) {
		n.ECHQueryServerName = name
		return
	}
	// Hostnames contain '.', which base64 never does.
	if isHostnameLike(v) {
		n.ECHQueryServerName = v
		return
	}
	if der, err := decodeBase64Bytes(v); err == nil && len(der) > 2 {
		n.ECHConfig = wrapPEM("ECH CONFIGS", der)
	}
}

func parseMultiplex(q url.Values) *Multiplex {
	get := func(keys ...string) string {
		for _, k := range keys {
			if v := strings.TrimSpace(q.Get(k)); v != "" {
				return v
			}
		}
		return ""
	}
	var m *Multiplex
	// JSON form: mux={...} / multiplex={...} (sing-box field names,
	// plus Xray mux spellings concurrency/xudpConcurrency).
	for _, key := range []string{"multiplex", "mux"} {
		v := strings.TrimSpace(q.Get(key))
		if strings.HasPrefix(v, "{") {
			var raw struct {
				Enabled        *bool  `json:"enabled"`
				Protocol       string `json:"protocol"`
				MaxConnections int    `json:"max_connections"`
				MinStreams     int    `json:"min_streams"`
				MaxStreams     int    `json:"max_streams"`
				Padding        bool   `json:"padding"`
				Concurrency    int    `json:"concurrency"`
				Brutal         *struct {
					Enabled  bool `json:"enabled"`
					UpMbps   int  `json:"up_mbps"`
					DownMbps int  `json:"down_mbps"`
				} `json:"brutal"`
			}
			if err := json.Unmarshal([]byte(v), &raw); err == nil {
				m = &Multiplex{
					Enabled:        raw.Enabled == nil || *raw.Enabled,
					Protocol:       strings.ToLower(raw.Protocol),
					MaxConnections: raw.MaxConnections,
					MinStreams:     raw.MinStreams, MaxStreams: raw.MaxStreams,
					Padding: raw.Padding,
				}
				if m.MaxStreams == 0 && raw.Concurrency > 0 {
					m.MaxStreams = raw.Concurrency
				}
				if raw.Brutal != nil {
					m.BrutalEnabled = raw.Brutal.Enabled
					m.BrutalUpMbps = raw.Brutal.UpMbps
					m.BrutalDownMbps = raw.Brutal.DownMbps
				}
			}
			break
		}
	}
	flat := get("mux_enabled", "multiplex_enabled", "smux", "smux_enabled")
	proto := strings.ToLower(get("mux_protocol", "multiplex_protocol", "smux_protocol"))
	maxConn := atoiLoose(get("mux_max_connections", "max_connections", "smux_max_connections"))
	minStreams := atoiLoose(get("mux_min_streams", "min_streams", "smux_min_streams"))
	maxStreams := atoiLoose(get("mux_max_streams", "max_streams", "smux_max_streams"))
	padding := truthy(get("mux_padding", "multiplex_padding", "smux_padding"))
	brutalUp := atoiLoose(get("mux_brutal_up", "brutal_up_mbps", "smux_brutal_up"))
	brutalDown := atoiLoose(get("mux_brutal_down", "brutal_down_mbps", "smux_brutal_down"))
	// Bare mux=1 / multiplex=smux / mux=smux spellings.
	for _, key := range []string{"multiplex", "mux"} {
		v := strings.ToLower(strings.TrimSpace(q.Get(key)))
		switch v {
		case "1", "true", "yes":
			flat = "1"
		case "smux", "yamux", "h2mux":
			flat = "1"
			if proto == "" {
				proto = v
			}
		}
	}
	if m == nil && flat == "" && proto == "" && maxConn == 0 && minStreams == 0 &&
		maxStreams == 0 && !padding && brutalUp == 0 && brutalDown == 0 {
		return nil
	}
	if m == nil {
		m = &Multiplex{Enabled: true}
	}
	if isFalseValue(flat) {
		m.Enabled = false
	} else if flat != "" || proto != "" || maxConn > 0 || minStreams > 0 ||
		maxStreams > 0 || padding || brutalUp > 0 || brutalDown > 0 {
		m.Enabled = true
	}
	if proto != "" {
		m.Protocol = proto
	}
	if maxConn > 0 {
		m.MaxConnections = maxConn
	}
	if minStreams > 0 {
		m.MinStreams = minStreams
	}
	if maxStreams > 0 {
		m.MaxStreams = maxStreams
	}
	if padding {
		m.Padding = true
	}
	if brutalUp > 0 {
		m.BrutalUpMbps = brutalUp
		m.BrutalEnabled = true
	}
	if brutalDown > 0 {
		m.BrutalDownMbps = brutalDown
		m.BrutalEnabled = true
	}
	switch m.Protocol {
	case "", "smux", "yamux", "h2mux":
	default:
		m.Protocol = "" // unknown protocol would fail kernel load
	}
	return m
}

// encodeAdvancedParams writes the node's advanced fields into q
// under canonical param names and deletes every alias, so a
// structured import or an edit never leaves a stale duplicate
// behind. Values are only written when set.
func (n *Node) encodeAdvancedParams(q url.Values) {
	for _, k := range advancedParamAliases {
		q.Del(k)
	}
	set := func(key, value string) {
		if strings.TrimSpace(value) != "" {
			q.Set(key, value)
		}
	}
	set("pcs", strings.Join(n.CertSHA256, ","))
	set("certificate_public_key_sha256", strings.Join(n.CertPublicKeySHA256, ","))
	set("certificate", strings.Join(n.Certificate, "\n"))
	set("certificate_path", n.CertificatePath)
	set("client_certificate", strings.Join(n.ClientCertificate, "\n"))
	set("client_key", strings.Join(n.ClientKey, "\n"))
	set("client_certificate_path", n.ClientCertificatePath)
	set("client_key_path", n.ClientKeyPath)
	if n.DisableSNI {
		q.Set("disable_sni", "1")
	}
	if n.DisableSessionTicket {
		q.Set("session_ticket", "0")
	}
	set("min_version", n.TLSMinVersion)
	set("max_version", n.TLSMaxVersion)
	set("cipher_suites", strings.Join(n.CipherSuites, ","))
	set("curve_preferences", strings.Join(n.CurvePreferences, ","))
	set("fragment", n.Fragment)
	set("fragment_fallback_delay", n.FragmentFallbackDelay)
	switch {
	case len(n.ECHConfig) > 0:
		set("ech", pemBodyBase64(n.ECHConfig))
	case n.ECHQueryServerName != "":
		set("ech", n.ECHQueryServerName)
	case n.ECHEnabled && n.ECHConfigPath == "":
		q.Set("ech", "1")
	}
	set("ech_config_path", n.ECHConfigPath)
	if n.ECHEnabled && len(n.ECHConfig) == 0 && n.ECHQueryServerName == "" && n.ECHConfigPath != "" {
		q.Set("ech_enabled", "1")
	}
	if m := n.Multiplex; m != nil {
		if m.Enabled {
			q.Set("mux", "1")
		} else {
			q.Set("mux_enabled", "0")
		}
		set("mux_protocol", m.Protocol)
		if m.MaxConnections > 0 {
			q.Set("mux_max_connections", strconv.Itoa(m.MaxConnections))
		}
		if m.MinStreams > 0 {
			q.Set("mux_min_streams", strconv.Itoa(m.MinStreams))
		}
		if m.MaxStreams > 0 {
			q.Set("mux_max_streams", strconv.Itoa(m.MaxStreams))
		}
		if m.Padding {
			q.Set("mux_padding", "1")
		}
		if m.BrutalUpMbps > 0 {
			q.Set("mux_brutal_up", strconv.Itoa(m.BrutalUpMbps))
		}
		if m.BrutalDownMbps > 0 {
			q.Set("mux_brutal_down", strconv.Itoa(m.BrutalDownMbps))
		}
	}
	if len(n.TransportHeaders) > 0 {
		if b, err := json.Marshal(n.TransportHeaders); err == nil {
			q.Set("headers", string(b))
		}
	}
	set("method", n.HTTPMethod)
	if n.MaxEarlyData > 0 {
		q.Set("maxEarlyData", strconv.Itoa(n.MaxEarlyData))
	}
	set("earlyDataHeaderName", n.EarlyDataHeaderName)
	set("idle_timeout", n.GRPCIdleTimeout)
	set("ping_timeout", n.GRPCPingTimeout)
	if n.GRPCPermitWithoutStream {
		q.Set("permit_without_stream", "1")
	}
	set("server_ports", strings.Join(n.ServerPorts, ","))
	set("hop_interval", n.HopInterval)
	set("hop_interval_max", n.HopIntervalMax)
	if n.ObfsMinPacketSize > 0 {
		q.Set("obfs-min-packet-size", strconv.Itoa(n.ObfsMinPacketSize))
	}
	if n.ObfsMaxPacketSize > 0 {
		q.Set("obfs-max-packet-size", strconv.Itoa(n.ObfsMaxPacketSize))
	}
	set("bbr_profile", n.BBRProfile)
	if n.DisableMTUDiscovery {
		q.Set("disable_path_mtu_discovery", "1")
	}
	if n.InitialPacketSize > 0 {
		q.Set("initial_packet_size", strconv.Itoa(n.InitialPacketSize))
	}
	if n.UDPOverTCPVersion > 0 {
		q.Set("udp_over_tcp_version", strconv.Itoa(n.UDPOverTCPVersion))
	}
	if n.HTTPVersion > 0 {
		q.Set("http_version", strconv.Itoa(n.HTTPVersion))
	}
	if n.HTTPDisableVersionFallback {
		q.Set("disable_version_fallback", "1")
	}
	set("network", strings.Join(n.Network, ","))
	if n.UDPOverTCP {
		q.Set("udp_over_tcp", "1")
	}
	set("idle_session_check_interval", n.AnyTLSIdleSessionCheckInterval)
	set("idle_session_timeout", n.AnyTLSIdleSessionTimeout)
	if n.AnyTLSMinIdleSession > 0 {
		q.Set("min_idle_session", strconv.Itoa(n.AnyTLSMinIdleSession))
	}
	set("client_metadata", n.AnyTLSClientMetadata)
}

var advancedParamAliases = []string{
	"pcs", "pinSHA256", "pin_sha256", "fingerprint", "certificate_sha256",
	"certificate_public_key_sha256", "pinPublicKeySHA256", "public_key_sha256",
	"certificate", "ca-str", "ca_str", "certificate_path", "ca", "ca-path",
	"client_certificate", "client-cert", "client_key", "client-key", "private-key",
	"client_certificate_path", "client_key_path",
	"disable_sni", "disable-sni", "disableSni",
	"disable_session_ticket", "disable-session-ticket",
	"session_ticket", "session-ticket", "sessionTicket",
	"min_version", "tls_min_version", "max_version", "tls_max_version",
	"cipher_suites", "cipher-suites", "curve_preferences", "curve-preferences",
	"fragment", "tls_fragment", "record_fragment", "tls_record_fragment",
	"fragment_fallback_delay", "tls_fragment_fallback_delay",
	"ech", "echConfigList", "ech_config", "ech_config_path",
	"ech_query_server_name", "ech-query-server-name", "ech_enabled",
	"multiplex", "mux", "mux_enabled", "multiplex_enabled", "smux", "smux_enabled",
	"mux_protocol", "multiplex_protocol", "smux_protocol",
	"mux_max_connections", "max_connections", "smux_max_connections",
	"mux_min_streams", "min_streams", "smux_min_streams",
	"mux_max_streams", "max_streams", "smux_max_streams",
	"mux_padding", "multiplex_padding", "smux_padding",
	"mux_brutal_up", "brutal_up_mbps", "smux_brutal_up",
	"mux_brutal_down", "brutal_down_mbps", "smux_brutal_down",
	"headers", "extra_headers", "method", "http_method",
	"mport", "server_ports", "serverPorts", "hop_interval", "hop-interval", "hopInterval",
	"disable_mtu_discovery", "disable-mtu-discovery", "network",
	"disable_path_mtu_discovery", "disable-path-mtu-discovery",
	"initial_packet_size", "initial-packet-size",
	"udp_over_tcp_version", "udp-over-tcp-version",
	"http_version", "disable_version_fallback", "disable-version-fallback",
	"hop_interval_max", "hop-interval-max", "hopIntervalMax",
	"obfs-min-packet-size", "obfs_min_packet_size",
	"obfs-max-packet-size", "obfs_max_packet_size", "bbr_profile", "bbr-profile",
	"uot", "udp_over_tcp", "udp-over-tcp",
	"ed", "eh", "early-data", "maxEarlyData", "max_early_data", "max-early-data",
	"earlyDataHeaderName", "early_data_header_name", "early-data-header-name",
	"idle_timeout", "idle-timeout", "grpc_idle_timeout",
	"ping_timeout", "ping-timeout", "grpc_ping_timeout",
	"ping_interval", "ping-interval",
	"permit_without_stream", "permit-without-stream",
	"idle_session_check_interval", "idle-session-check-interval", "idleSessionCheckInterval",
	"idle_session_timeout", "idle-session-timeout", "idleSessionTimeout",
	"min_idle_session", "min-idle-session", "minIdleSession",
	"client_metadata", "client-metadata", "clientMetadata",
}

// normalizePins converts pin values to the base64 form sing-box
// expects: 64-char hex (optionally colon-separated, the Xray /
// Hysteria2 / mihomo spelling) becomes base64 of the same 32 bytes;
// a base64 32-byte value is re-encoded canonically. Anything else
// is not a SHA-256 pin and is dropped rather than emitted into a
// config the kernel would reject wholesale.
func normalizePins(values []string) []string {
	var out []string
	seen := map[string]bool{}
	for _, v := range values {
		v = strings.TrimSpace(v)
		if v == "" {
			continue
		}
		compact := strings.NewReplacer(":", "", " ", "", "-", "").Replace(v)
		var b64 string
		if len(compact) == 64 {
			if raw, err := hex.DecodeString(compact); err == nil {
				b64 = base64.StdEncoding.EncodeToString(raw)
			}
		}
		if b64 == "" {
			if raw, err := decodeBase64Bytes(v); err == nil && len(raw) == 32 {
				b64 = base64.StdEncoding.EncodeToString(raw)
			}
		}
		if b64 != "" && !seen[b64] {
			seen[b64] = true
			out = append(out, b64)
		}
	}
	return out
}

func splitList(v string) []string {
	if strings.TrimSpace(v) == "" {
		return nil
	}
	parts := strings.FieldsFunc(v, func(r rune) bool {
		return r == ',' || r == ';' || r == '|' || r == '\n'
	})
	var out []string
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// parseCertValue accepts PEM text, base64-of-PEM, base64 DER, or a
// file path, and returns PEM lines or a path respectively.
func parseCertValue(v, pemType string) (lines []string, path string) {
	v = strings.TrimSpace(v)
	if v == "" {
		return nil, ""
	}
	if strings.Contains(v, "BEGIN") {
		return pemLines(v), ""
	}
	lower := strings.ToLower(v)
	if strings.HasSuffix(lower, ".pem") || strings.HasSuffix(lower, ".crt") ||
		strings.HasSuffix(lower, ".cer") || strings.HasSuffix(lower, ".key") {
		return nil, v
	}
	if raw, err := decodeBase64Bytes(strings.Join(strings.Fields(v), "")); err == nil {
		if strings.Contains(string(raw), "BEGIN") {
			return pemLines(string(raw)), ""
		}
		return wrapPEM(pemType, raw), ""
	}
	// Not PEM, not base64: treat as a path (mihomo ca/certificate).
	return nil, v
}

func pemLines(v string) []string {
	v = strings.ReplaceAll(v, `\n`, "\n")
	var out []string
	for _, line := range strings.Split(v, "\n") {
		if line = strings.TrimSpace(line); line != "" {
			out = append(out, line)
		}
	}
	return out
}

func wrapPEM(pemType string, der []byte) []string {
	enc := base64.StdEncoding.EncodeToString(der)
	lines := []string{"-----BEGIN " + pemType + "-----"}
	for len(enc) > 64 {
		lines = append(lines, enc[:64])
		enc = enc[64:]
	}
	if enc != "" {
		lines = append(lines, enc)
	}
	return append(lines, "-----END "+pemType+"-----")
}

func pemBodyBase64(lines []string) string {
	var body []string
	for _, line := range lines {
		if strings.HasPrefix(line, "-----") {
			continue
		}
		body = append(body, strings.TrimSpace(line))
	}
	return strings.Join(body, "")
}

func decodeBase64Bytes(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding, base64.RawStdEncoding,
		base64.URLEncoding, base64.RawURLEncoding,
	} {
		if b, err := enc.DecodeString(s); err == nil {
			return b, nil
		}
	}
	return nil, fmt.Errorf("not base64")
}

func isHostnameLike(v string) bool {
	if !strings.Contains(v, ".") || strings.ContainsAny(v, " /+:@") {
		return false
	}
	for _, r := range v {
		switch {
		case r >= 'A' && r <= 'Z', r >= 'a' && r <= 'z', r >= '0' && r <= '9',
			r == '-', r == '.':
		default:
			return false
		}
	}
	return true
}

func isFalseValue(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "0", "false", "no", "off":
		return true
	}
	return false
}

// normalizeFragment maps the boolean-era spellings to the sing-box
// 1.15 string values (segment|disorder|record). Unknown values are
// dropped: emitting one would fail kernel config load.
func normalizeFragment(v string) string {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes", "segment":
		return "segment"
	case "disorder":
		return "disorder"
	case "record":
		return "record"
	}
	return ""
}

// normalizeDuration accepts "30", "30s", "500ms", "1m30s" and
// returns a Go duration string; invalid values become "".
func normalizeDuration(v string) string {
	v = strings.TrimSpace(v)
	if v == "" {
		return ""
	}
	if _, err := strconv.Atoi(v); err == nil {
		v += "s"
	}
	d, err := time.ParseDuration(v)
	if err != nil || d < 0 {
		return ""
	}
	return v
}

func parseHeadersJSON(v string) map[string]string {
	var raw map[string]any
	if err := json.Unmarshal([]byte(v), &raw); err != nil {
		return nil
	}
	out := map[string]string{}
	for k, val := range raw {
		switch t := val.(type) {
		case string:
			out[k] = t
		case []any:
			if len(t) > 0 {
				if s, ok := t[0].(string); ok {
					out[k] = s
				}
			}
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// splitEarlyDataPath extracts the Xray path-embedded early-data
// form ("/ws?ed=2048") for ws/httpupgrade transports.
func (n *Node) splitEarlyDataPath() {
	if n.Transport != "ws" {
		return
	}
	base, query, found := strings.Cut(n.Path, "?")
	if !found {
		return
	}
	vals, err := url.ParseQuery(query)
	if err != nil {
		return
	}
	ed := vals.Get("ed")
	if ed == "" {
		return
	}
	if n.MaxEarlyData == 0 {
		n.MaxEarlyData = atoiLoose(ed)
	}
	if n.MaxEarlyData > 0 && n.EarlyDataHeaderName == "" {
		n.EarlyDataHeaderName = "Sec-WebSocket-Protocol"
	}
	vals.Del("ed")
	n.Path = base
	if rest := vals.Encode(); rest != "" {
		n.Path = base + "?" + rest
	}
	if n.Path == "" {
		n.Path = "/"
	}
}
