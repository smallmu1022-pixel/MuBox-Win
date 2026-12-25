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

func linksToResult(links []string, errs []error) ImportResult {
	var res ImportResult
	for _, err := range errs {
		res.addParseError(err)
	}
	for _, link := range links {
		n, err := ParseLink(link)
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

// stringList accepts both "x" and ["x", ...] (sing-box Listable).
type stringList []string

func (s *stringList) UnmarshalJSON(data []byte) error {
	var list []string
	if err := json.Unmarshal(data, &list); err == nil {
		*s = list
		return nil
	}
	var single string
	if err := json.Unmarshal(data, &single); err != nil {
		return err
	}
	if single != "" {
		*s = []string{single}
	}
	return nil
}

type sbOutbound struct {
	Type           string            `json:"type"`
	Tag            string            `json:"tag"`
	Server         string            `json:"server"`
	ServerPort     int               `json:"server_port"`
	UUID           string            `json:"uuid"`
	Password       string            `json:"password"`
	Username       string            `json:"username"`
	Flow           string            `json:"flow"`
	PacketEncoding string            `json:"packet_encoding"`
	Encryption     string            `json:"encryption"`
	Path           string            `json:"path"`    // http outbound
	Headers        map[string]string `json:"headers"` // http outbound
	// AnyTLS idle-session tuning.
	IdleSessionCheckInterval string `json:"idle_session_check_interval"`
	IdleSessionTimeout       string `json:"idle_session_timeout"`
	MinIdleSession           int    `json:"min_idle_session"`
	ClientMetadata           string `json:"client_metadata"`
	Multiplex                *struct {
		Enabled        bool   `json:"enabled"`
		Protocol       string `json:"protocol"`
		MaxConnections int    `json:"max_connections"`
		MinStreams     int    `json:"min_streams"`
		MaxStreams     int    `json:"max_streams"`
		Padding        bool   `json:"padding"`
		Brutal         *struct {
			Enabled  bool `json:"enabled"`
			UpMbps   int  `json:"up_mbps"`
			DownMbps int  `json:"down_mbps"`
		} `json:"brutal"`
	} `json:"multiplex"`
	Transport *struct {
		Type                string            `json:"type"`
		Path                string            `json:"path"`
		Method              string            `json:"method"`
		ServiceName         string            `json:"service_name"`
		Host                stringList        `json:"host"`
		Headers             map[string]string `json:"headers"`
		MaxEarlyData        int               `json:"max_early_data"`
		EarlyDataHeaderName string            `json:"early_data_header_name"`
		IdleTimeout         string            `json:"idle_timeout"`
		PingTimeout         string            `json:"ping_timeout"`
		PermitWithoutStream bool              `json:"permit_without_stream"`
	} `json:"transport"`
	TLS *struct {
		Enabled                    bool            `json:"enabled"`
		DisableSNI                 bool            `json:"disable_sni"`
		ServerName                 string          `json:"server_name"`
		Insecure                   bool            `json:"insecure"`
		ALPN                       []string        `json:"alpn"`
		MinVersion                 string          `json:"min_version"`
		MaxVersion                 string          `json:"max_version"`
		CipherSuites               []string        `json:"cipher_suites"`
		CurvePreferences           []string        `json:"curve_preferences"`
		Certificate                stringList      `json:"certificate"`
		CertificatePath            string          `json:"certificate_path"`
		CertificateSHA256          stringList      `json:"certificate_sha256"`
		CertificatePublicKeySHA256 stringList      `json:"certificate_public_key_sha256"`
		ClientCertificate          stringList      `json:"client_certificate"`
		ClientCertificatePath      string          `json:"client_certificate_path"`
		ClientKey                  stringList      `json:"client_key"`
		ClientKeyPath              string          `json:"client_key_path"`
		Fragment                   json.RawMessage `json:"fragment"` // bool (<=1.14) or string (1.15)
		FragmentFallbackDelay      string          `json:"fragment_fallback_delay"`
		RecordFragment             bool            `json:"record_fragment"`
		ECH                        *struct {
			Enabled         bool       `json:"enabled"`
			Config          stringList `json:"config"`
			ConfigPath      string     `json:"config_path"`
			QueryServerName string     `json:"query_server_name"`
		} `json:"ech"`
		UTLS *struct {
			Enabled     *bool  `json:"enabled"`
			Fingerprint string `json:"fingerprint"`
		} `json:"utls"`
		Reality *struct {
			Enabled   bool   `json:"enabled"`
			PublicKey string `json:"public_key"`
			ShortID   string `json:"short_id"`
		} `json:"reality"`
	} `json:"tls"`
	Obfs *struct {
		Type          string `json:"type"`
		Password      string `json:"password"`
		MinPacketSize int    `json:"min_packet_size"`
		MaxPacketSize int    `json:"max_packet_size"`
	} `json:"obfs"`
	HopIntervalMax      string          `json:"hop_interval_max"`
	BBRProfile          string          `json:"bbr_profile"`
	UpMbps              int             `json:"up_mbps"`
	DownMbps            int             `json:"down_mbps"`
	ServerPorts         stringList      `json:"server_ports"`
	HopInterval         string          `json:"hop_interval"`
	Network             stringList      `json:"network"`
	DisableMTUDiscovery bool            `json:"disable_path_mtu_discovery"`
	InitialPacketSize   int             `json:"initial_packet_size"`
	HTTPDisableFallback bool            `json:"disable_version_fallback"`
	Version             json.RawMessage `json:"version"` // socks: "5" or 5
	UDPOverTCP          *struct {
		Enabled bool `json:"enabled"`
		Version int  `json:"version"`
	} `json:"udp_over_tcp"`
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
	var links []string
	var errs []error
	for _, o := range outbounds {
		link, err := sbToLink(o)
		if err != nil {
			if err.Error() != "skip" {
				errs = append(errs, err)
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
		return "", newSkipped(o.Tag, proto,
			fmt.Sprintf("不支持的出站类型 %s（%s）", o.Type, o.Tag))
	}
	if o.Server == "" || o.ServerPort == 0 {
		cat := "other"
		if isReminderName(o.Tag) {
			cat = "reminder"
		}
		return "", newSkipped(o.Tag, cat, fmt.Sprintf("节点 %s 缺服务器/端口", o.Tag))
	}
	q := url.Values{}
	// Advanced fields are collected on a scratch node and encoded
	// into the link with the same canonical params ParseLink reads,
	// so JSON import -> link -> node -> outbound loses nothing.
	adv := &Node{}
	if o.Transport != nil && o.Transport.Type != "" && o.Transport.Type != "tcp" {
		if o.Transport.Type == "xhttp" || o.Transport.Type == "splithttp" {
			return "", newSkipped(o.Tag, "xhttp",
				fmt.Sprintf("Win 版不支持 XHTTP 节点 %s", o.Tag))
		}
		q.Set("type", o.Transport.Type)
		if o.Transport.Path != "" {
			q.Set("path", o.Transport.Path)
		}
		if o.Transport.ServiceName != "" {
			q.Set("serviceName", o.Transport.ServiceName)
		}
		adv.HTTPMethod = o.Transport.Method
		adv.MaxEarlyData = o.Transport.MaxEarlyData
		adv.EarlyDataHeaderName = o.Transport.EarlyDataHeaderName
		adv.GRPCIdleTimeout = normalizeDuration(o.Transport.IdleTimeout)
		adv.GRPCPingTimeout = normalizeDuration(o.Transport.PingTimeout)
		adv.GRPCPermitWithoutStream = o.Transport.PermitWithoutStream
		if len(o.Transport.Host) > 0 {
			q.Set("host", strings.Join([]string(o.Transport.Host), ","))
		}
		for k, v := range o.Transport.Headers {
			if strings.EqualFold(k, "host") {
				if q.Get("host") == "" {
					q.Set("host", v)
				}
				continue
			}
			if adv.TransportHeaders == nil {
				adv.TransportHeaders = map[string]string{}
			}
			adv.TransportHeaders[k] = v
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
		if o.TLS.UTLS != nil && o.TLS.UTLS.Fingerprint != "" && (o.TLS.UTLS.Enabled == nil || *o.TLS.UTLS.Enabled) {
			q.Set("fp", o.TLS.UTLS.Fingerprint)
		}
		if o.TLS.Insecure {
			q.Set("allowInsecure", "1")
		}
		adv.DisableSNI = o.TLS.DisableSNI
		adv.TLSMinVersion = o.TLS.MinVersion
		adv.TLSMaxVersion = o.TLS.MaxVersion
		adv.CipherSuites = o.TLS.CipherSuites
		adv.CurvePreferences = o.TLS.CurvePreferences
		adv.Certificate = []string(o.TLS.Certificate)
		adv.CertificatePath = o.TLS.CertificatePath
		adv.CertSHA256 = normalizePins([]string(o.TLS.CertificateSHA256))
		adv.CertPublicKeySHA256 = normalizePins([]string(o.TLS.CertificatePublicKeySHA256))
		adv.ClientCertificate = []string(o.TLS.ClientCertificate)
		adv.ClientCertificatePath = o.TLS.ClientCertificatePath
		adv.ClientKey = []string(o.TLS.ClientKey)
		adv.ClientKeyPath = o.TLS.ClientKeyPath
		adv.Fragment = parseFragmentRaw(o.TLS.Fragment)
		if adv.Fragment == "" && o.TLS.RecordFragment {
			adv.Fragment = "record"
		}
		adv.FragmentFallbackDelay = normalizeDuration(o.TLS.FragmentFallbackDelay)
		if o.TLS.ECH != nil && o.TLS.ECH.Enabled {
			adv.ECHEnabled = true
			adv.ECHConfig = []string(o.TLS.ECH.Config)
			adv.ECHConfigPath = o.TLS.ECH.ConfigPath
			adv.ECHQueryServerName = o.TLS.ECH.QueryServerName
		}
	}
	if o.Multiplex != nil {
		m := &Multiplex{
			Enabled: o.Multiplex.Enabled, Protocol: strings.ToLower(o.Multiplex.Protocol),
			MaxConnections: o.Multiplex.MaxConnections,
			MinStreams:     o.Multiplex.MinStreams, MaxStreams: o.Multiplex.MaxStreams,
			Padding: o.Multiplex.Padding,
		}
		if o.Multiplex.Brutal != nil {
			m.BrutalEnabled = o.Multiplex.Brutal.Enabled
			m.BrutalUpMbps = o.Multiplex.Brutal.UpMbps
			m.BrutalDownMbps = o.Multiplex.Brutal.DownMbps
		}
		adv.Multiplex = m
	}
	adv.ServerPorts = []string(o.ServerPorts)
	adv.HopInterval = normalizeDuration(o.HopInterval)
	adv.HopIntervalMax = normalizeDuration(o.HopIntervalMax)
	adv.BBRProfile = normalizeBBRProfile(o.BBRProfile)
	if o.Obfs != nil {
		adv.ObfsMinPacketSize = o.Obfs.MinPacketSize
		adv.ObfsMaxPacketSize = o.Obfs.MaxPacketSize
	}
	adv.Network = []string(o.Network)
	adv.DisableMTUDiscovery = o.DisableMTUDiscovery
	adv.InitialPacketSize = o.InitialPacketSize
	if proto == "http" {
		// o.Version is the shared raw "version" field (socks
		// string / http int).
		var vn int
		if json.Unmarshal(o.Version, &vn) == nil {
			adv.HTTPVersion = vn
		}
		adv.HTTPDisableVersionFallback = o.HTTPDisableFallback
	}
	if o.UDPOverTCP != nil && o.UDPOverTCP.Enabled {
		adv.UDPOverTCP = true
		adv.UDPOverTCPVersion = o.UDPOverTCP.Version
	}
	adv.AnyTLSIdleSessionCheckInterval = normalizeDuration(o.IdleSessionCheckInterval)
	adv.AnyTLSIdleSessionTimeout = normalizeDuration(o.IdleSessionTimeout)
	adv.AnyTLSMinIdleSession = o.MinIdleSession
	adv.AnyTLSClientMetadata = o.ClientMetadata
	if proto == "http" {
		if o.Path != "" {
			q.Set("path", o.Path)
		}
		if len(o.Headers) > 0 {
			adv.TransportHeaders = o.Headers
		}
	}
	adv.encodeAdvancedParams(q)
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
		if o.PacketEncoding != "" {
			q.Set("packetEncoding", o.PacketEncoding)
		}
		if o.Encryption != "" {
			q.Set("encryption", o.Encryption)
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
		if o.Username != "" || o.Password != "" {
			user = url.PathEscape(o.Username)
			if o.Password != "" {
				user += ":" + url.PathEscape(o.Password)
			}
			user += "@"
		}
		scheme := proto
		if proto == "socks" && len(o.Version) > 0 {
			var vs string
			if json.Unmarshal(o.Version, &vs) != nil {
				var vn int
				if json.Unmarshal(o.Version, &vn) == nil && vn > 0 {
					vs = strconv.Itoa(vn)
				}
			}
			if vs != "" && vs != "5" {
				q.Set("version", vs)
			}
		}
		if proto == "http" && o.TLS != nil && o.TLS.Enabled {
			scheme = "https"
			q.Del("security") // scheme already carries it
		}
		link := scheme + "://" + user + host
		if len(q) > 0 {
			link += "?" + q.Encode()
		}
		return link + "#" + url.PathEscape(name), nil
	}
	return "", fmt.Errorf("skip")
}

// parseFragmentRaw accepts the pre-1.15 boolean and the 1.15
// string form of tls.fragment.
func parseFragmentRaw(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var b bool
	if err := json.Unmarshal(raw, &b); err == nil {
		if b {
			return "segment"
		}
		return ""
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		return normalizeFragment(s)
	}
	return ""
}

// parseClashYAML handles the common Clash "proxies:" block subset
// (vless/trojan/hysteria2/anytls/socks5/http). Nested blocks are
// kept under dotted keys ("ws-opts.headers.User-Agent",
// "ech-opts.config", "smux.brutal-opts.up") so same-named keys in
// different blocks never collide; block scalars (ca-str: |) and
// block/inline lists (alpn) are read too. Flow-style items
// ("- {name: x, type: trojan, ...}") are accepted.
func parseClashYAML(text string) (ImportResult, bool) {
	lines := strings.Split(text, "\n")
	inProxies := false
	var items []map[string]string
	var cur map[string]string
	itemIndent := -1
	type frame struct {
		indent int
		key    string
	}
	var stack []frame
	// Block scalar state (ca-str: | followed by indented PEM).
	blockKey := ""
	blockIndent := -1
	var blockLines []string
	flushBlock := func() {
		if blockKey != "" && cur != nil && len(blockLines) > 0 {
			cur[blockKey] = strings.Join(blockLines, "\n")
		}
		blockKey, blockLines = "", nil
	}
	indentOf := func(line string) int {
		n := 0
		for _, r := range line {
			if r == ' ' {
				n++
			} else if r == '\t' {
				n += 2
			} else {
				break
			}
		}
		return n
	}
	for _, raw := range lines {
		line := strings.TrimRight(raw, " \t\r")
		trimmed := strings.TrimSpace(line)
		if !inProxies {
			if trimmed == "proxies:" {
				inProxies = true
			}
			continue
		}
		indent := indentOf(line)
		if blockKey != "" {
			if trimmed == "" || indent > blockIndent {
				if trimmed != "" {
					blockLines = append(blockLines, trimmed)
				}
				continue
			}
			flushBlock()
		}
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if indent == 0 && !strings.HasPrefix(trimmed, "-") {
			break // next top-level section
		}
		isDash := trimmed == "-" || strings.HasPrefix(trimmed, "- ")
		if isDash && (itemIndent == -1 || indent <= itemIndent) {
			// New proxy item (deeper dashes are list values).
			if itemIndent == -1 {
				itemIndent = indent
			}
			cur = map[string]string{}
			items = append(items, cur)
			stack = nil
			trimmed = strings.TrimSpace(strings.TrimPrefix(trimmed, "-"))
			indent += 2
			if trimmed == "" {
				continue
			}
			if strings.HasPrefix(trimmed, "{") {
				for k, v := range parseFlowMapping(trimmed) {
					cur[k] = v
				}
				continue
			}
		} else if isDash {
			// Block list value for the innermost key (e.g. alpn).
			if cur != nil && len(stack) > 0 {
				key := stack[len(stack)-1].key
				val := strings.Trim(strings.TrimSpace(strings.TrimPrefix(trimmed, "-")), `"'`)
				if val != "" {
					if cur[key] != "" {
						cur[key] += ","
					}
					cur[key] += val
				}
			}
			continue
		}
		if cur == nil {
			continue
		}
		i := strings.Index(trimmed, ":")
		if i <= 0 {
			continue
		}
		key := strings.Trim(strings.TrimSpace(trimmed[:i]), `"'`)
		val := strings.TrimSpace(trimmed[i+1:])
		for len(stack) > 0 && stack[len(stack)-1].indent >= indent {
			stack = stack[:len(stack)-1]
		}
		full := key
		if len(stack) > 0 {
			full = stack[len(stack)-1].key + "." + key
		}
		if val == "|" || val == ">" || val == "|-" || val == ">-" {
			blockKey = full
			blockIndent = indent
			blockLines = nil
			continue
		}
		if val == "" {
			stack = append(stack, frame{indent: indent, key: full})
			continue
		}
		if strings.HasPrefix(val, "{") {
			// Inline nested block: "ws-opts: {path: /x, headers: {Host: y}}"
			// or "reality-opts: {public-key: k}" inside a block item.
			parseFlowInto(cur, full, val)
			continue
		}
		cur[full] = strings.Trim(val, `"'`)
	}
	flushBlock()
	if len(items) == 0 {
		return ImportResult{}, false
	}
	var links []string
	var errs []error
	for _, m := range items {
		link, err := clashToLink(m)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		links = append(links, link)
	}
	return linksToResult(links, errs), true
}

// parseFlowMapping parses "{name: x, type: trojan, alpn: [h2]}"
// splitting on commas outside brackets/quotes. Nested flow mappings
// ("ws-opts: {path: /x, headers: {Host: y}}", "reality-opts:
// {public-key: k, short-id: s}") are expanded recursively into the
// same dotted keys the block parser produces; without this, every
// nested field of a flow-style subscription item was silently
// dropped (WS path/Host lost -> 404, Reality public-key lost ->
// plain TLS dialed at a Reality server -> reset).
func parseFlowMapping(s string) map[string]string {
	out := map[string]string{}
	parseFlowInto(out, "", s)
	return out
}

func parseFlowInto(out map[string]string, prefix, s string) {
	s = strings.TrimSpace(s)
	s = strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(s, "{"), "}"))
	depth := 0
	var quote rune
	start := 0
	flush := func(part string) {
		i := strings.Index(part, ":")
		if i <= 0 {
			return
		}
		k := strings.Trim(strings.TrimSpace(part[:i]), `"'`)
		v := strings.TrimSpace(part[i+1:])
		if k == "" || v == "" {
			return
		}
		full := k
		if prefix != "" {
			full = prefix + "." + k
		}
		if strings.HasPrefix(v, "{") {
			parseFlowInto(out, full, v)
			return
		}
		out[full] = strings.Trim(v, `"'`)
	}
	for i, r := range s {
		switch {
		case quote != 0:
			if r == quote {
				quote = 0
			}
		case r == '"' || r == '\'':
			quote = r
		case r == '[' || r == '{':
			depth++
		case r == ']' || r == '}':
			depth--
		case r == ',' && depth == 0:
			flush(s[start:i])
			start = i + 1
		}
	}
	flush(s[start:])
}

func clashToLink(m map[string]string) (string, error) {
	proto := strings.ToLower(m["type"])
	name := m["name"]
	server, port := m["server"], m["port"]
	if server == "" || port == "" {
		cat := "other"
		if isReminderName(name) {
			cat = "reminder"
		}
		return "", newSkipped(name, cat, fmt.Sprintf("Clash 节点 %s 缺服务器/端口", name))
	}
	host := server + ":" + port
	q := url.Values{}
	adv := &Node{}
	get := func(keys ...string) string {
		for _, k := range keys {
			if v := strings.TrimSpace(m[k]); v != "" {
				return v
			}
		}
		return ""
	}
	network := strings.ToLower(get("network"))
	if network == "xhttp" || network == "splithttp" {
		return "", newSkipped(name, "xhttp",
			fmt.Sprintf("Win 版不支持 XHTTP 节点 %s", name))
	}
	// mihomo models HTTPUpgrade as ws + v2ray-http-upgrade.
	if truthy(get("ws-opts.v2ray-http-upgrade")) {
		network = "httpupgrade"
	}
	if network == "http-upgrade" {
		network = "httpupgrade"
	}
	if network != "" && network != "tcp" {
		q.Set("type", network)
	}
	if v := get("ws-opts.path", "httpupgrade-opts.path", "http-opts.path", "h2-opts.path", "path"); v != "" {
		q.Set("path", firstYAMLListItem(v))
	}
	if v := get("grpc-opts.grpc-service-name", "grpc-service-name"); v != "" {
		q.Set("serviceName", v)
	}
	// Transport headers from whichever opts block carries them.
	headers := map[string]string{}
	for k, v := range m {
		for _, prefix := range []string{"ws-opts.headers.", "http-opts.headers.", "httpupgrade-opts.headers.", "h2-opts.headers.", "headers."} {
			if strings.HasPrefix(k, prefix) {
				headers[strings.TrimPrefix(k, prefix)] = v
			}
		}
	}
	for k, v := range headers {
		if strings.EqualFold(k, "host") {
			if q.Get("host") == "" {
				q.Set("host", v)
			}
			delete(headers, k)
		}
	}
	if v := get("h2-opts.host", "http-opts.host"); v != "" && q.Get("host") == "" {
		q.Set("host", firstYAMLListItem(v))
	}
	if len(headers) > 0 {
		adv.TransportHeaders = headers
	}
	adv.HTTPMethod = get("http-opts.method", "method")
	adv.MaxEarlyData = atoiLoose(get("ws-opts.max-early-data", "max-early-data"))
	adv.EarlyDataHeaderName = get("ws-opts.early-data-header-name", "early-data-header-name")
	if adv.MaxEarlyData > 0 && adv.EarlyDataHeaderName == "" {
		adv.EarlyDataHeaderName = "Sec-WebSocket-Protocol"
	}
	adv.GRPCIdleTimeout = normalizeDuration(get("grpc-opts.idle-timeout", "grpc-opts.idle_timeout"))
	adv.GRPCPingTimeout = normalizeDuration(get("grpc-opts.ping-timeout", "grpc-opts.ping_timeout"))
	if adv.GRPCPingTimeout == "" {
		if secs := atoiLoose(get("grpc-opts.ping-interval")); secs > 0 {
			adv.GRPCPingTimeout = strconv.Itoa(secs) + "s"
		}
	}
	sni := get("servername", "sni")
	if sni != "" {
		q.Set("sni", sni)
	}
	if v := get("alpn"); v != "" {
		q.Set("alpn", strings.Join(yamlList(v), ","))
	}
	if v := get("client-fingerprint"); v != "" {
		q.Set("fp", v)
	}
	if truthy(get("skip-cert-verify")) {
		q.Set("allowInsecure", "1")
	}
	// Advanced TLS: pinning, CA/client certs, ECH, disable_sni.
	adv.CertSHA256 = normalizePins(splitList(get("fingerprint", "pcs", "pinSHA256")))
	if v := get("ca-str", "ca_str"); v != "" {
		adv.Certificate, adv.CertificatePath = parseCertValue(v, "CERTIFICATE")
	}
	if v := get("ca"); v != "" && adv.CertificatePath == "" {
		adv.CertificatePath = v
	}
	if v := get("certificate"); v != "" {
		adv.ClientCertificate, adv.ClientCertificatePath = parseCertValue(v, "CERTIFICATE")
	}
	if v := get("private-key"); v != "" {
		adv.ClientKey, adv.ClientKeyPath = parseCertValue(v, "PRIVATE KEY")
	}
	adv.DisableSNI = truthy(get("disable-sni", "disable_sni"))
	if vcn := get("name-cert-verify"); vcn != "" && sni == "" {
		q.Set("sni", vcn)
		adv.DisableSNI = true
	}
	adv.DisableSessionTicket = truthy(get("disable-session-ticket")) ||
		isFalseValue(get("session-ticket"))
	adv.Fragment = normalizeFragment(get("fragment", "tls-fragment"))
	if adv.Fragment == "" && truthy(get("record-fragment")) {
		adv.Fragment = "record"
	}
	adv.FragmentFallbackDelay = normalizeDuration(get("fragment-fallback-delay"))
	if truthy(get("ech-opts.enable", "ech-opts.enabled")) || get("ech-opts.config") != "" {
		adv.ECHEnabled = true
		if cfg := get("ech-opts.config"); cfg != "" {
			adv.parseECH(cfg)
		}
		if v := get("ech-opts.query-server-name"); v != "" {
			adv.ECHQueryServerName = v
		}
	}
	// sing-mux (mihomo smux block).
	if _, hasSmux := m["smux.enabled"]; hasSmux || get("smux.protocol") != "" {
		mux := &Multiplex{
			Enabled:        truthy(get("smux.enabled")),
			Protocol:       strings.ToLower(get("smux.protocol")),
			MaxConnections: atoiLoose(get("smux.max-connections")),
			MinStreams:     atoiLoose(get("smux.min-streams")),
			MaxStreams:     atoiLoose(get("smux.max-streams")),
			Padding:        truthy(get("smux.padding")),
		}
		if truthy(get("smux.brutal-opts.enabled")) ||
			get("smux.brutal-opts.up") != "" || get("smux.brutal-opts.down") != "" {
			mux.BrutalEnabled = true
			mux.BrutalUpMbps = leadingInt(get("smux.brutal-opts.up"))
			mux.BrutalDownMbps = leadingInt(get("smux.brutal-opts.down"))
		}
		adv.Multiplex = mux
	}
	adv.AnyTLSIdleSessionCheckInterval = normalizeDuration(get(
		"idle-session-check-interval", "idle_session_check_interval"))
	adv.AnyTLSIdleSessionTimeout = normalizeDuration(get(
		"idle-session-timeout", "idle_session_timeout"))
	adv.AnyTLSMinIdleSession = atoiLoose(get("min-idle-session", "min_idle_session"))
	adv.AnyTLSClientMetadata = get("client-metadata", "client_metadata")
	if (proto == "vless" || proto == "trojan") && len(adv.Network) == 0 {
		if v := strings.ToLower(get("udp")); v == "false" || v == "0" {
			adv.Network = []string{"tcp"}
		} else if truthy(v) {
			adv.Network = []string{"tcp", "udp"}
		}
	}
	adv.encodeAdvancedParams(q)
	esc := url.PathEscape(name)
	switch proto {
	case "vless":
		if v := get("reality-opts.public-key", "public-key"); v != "" {
			q.Set("security", "reality")
			q.Set("pbk", v)
			if sid := get("reality-opts.short-id", "short-id"); sid != "" {
				q.Set("sid", sid)
			}
		} else if truthy(get("tls")) {
			q.Set("security", "tls")
		}
		if v := get("flow"); v != "" {
			q.Set("flow", v)
		}
		if v := get("packet-encoding", "packetEncoding"); v != "" {
			q.Set("packetEncoding", v)
		}
		if v := get("encryption"); v != "" {
			q.Set("encryption", v)
		}
		return "vless://" + m["uuid"] + "@" + host + "?" + q.Encode() + "#" + esc, nil
	case "trojan", "anytls":
		if v := get("reality-opts.public-key", "public-key"); v != "" {
			q.Set("security", "reality")
			q.Set("pbk", v)
			if sid := get("reality-opts.short-id", "short-id"); sid != "" {
				q.Set("sid", sid)
			}
		}
		return proto + "://" + url.PathEscape(m["password"]) + "@" + host + "?" + q.Encode() + "#" + esc, nil
	case "hysteria2", "hy2":
		if v := get("obfs"); v != "" {
			q.Set("obfs", v)
			q.Set("obfs-password", get("obfs-password"))
		}
		if v := leadingInt(get("up")); v > 0 {
			q.Set("upmbps", strconv.Itoa(v))
		}
		if v := leadingInt(get("down")); v > 0 {
			q.Set("downmbps", strconv.Itoa(v))
		}
		// mihomo port hopping: ports "20000-30000" + hop-interval.
		if v := get("ports", "mport", "server-ports", "server_ports"); v != "" {
			q.Set("server_ports", strings.Join(yamlList(v), ","))
		}
		if v := get("hop-interval", "hop_interval"); v != "" {
			q.Set("hop_interval", v)
		}
		if v := get("hop-interval-max", "hop_interval_max"); v != "" {
			q.Set("hop_interval_max", v)
		}
		if v := get("obfs-min-packet-size"); v != "" {
			q.Set("obfs-min-packet-size", v)
		}
		if v := get("obfs-max-packet-size"); v != "" {
			q.Set("obfs-max-packet-size", v)
		}
		if v := get("bbr-profile", "bbr_profile"); v != "" {
			q.Set("bbr_profile", v)
		}
		if v := get("initial-packet-size", "initial_packet_size"); v != "" {
			q.Set("initial_packet_size", v)
		}
		return "hysteria2://" + url.PathEscape(m["password"]) + "@" + host + "?" + q.Encode() + "#" + esc, nil
	case "socks5", "socks", "http":
		user := ""
		if m["username"] != "" || m["password"] != "" {
			user = url.PathEscape(m["username"])
			if m["password"] != "" {
				user += ":" + url.PathEscape(m["password"])
			}
			user += "@"
		}
		scheme := proto
		if proto == "socks5" {
			scheme = "socks"
			if truthy(get("udp")) {
				q.Set("network", "tcp,udp")
			}
			if truthy(get("udp-over-tcp", "udp_over_tcp")) {
				q.Set("udp_over_tcp", "1")
			}
			if v := get("udp-over-tcp-version", "udp_over_tcp_version"); v != "" {
				q.Set("udp_over_tcp_version", v)
			}
		}
		if proto == "http" && truthy(get("tls")) {
			scheme = "https"
		}
		link := scheme + "://" + user + host
		if len(q) > 0 {
			link += "?" + q.Encode()
		}
		return link + "#" + esc, nil
	}
	return "", newSkipped(name, proto,
		fmt.Sprintf("不支持的 Clash 节点类型 %s（%s）", proto, name))
}

// yamlList reads "[h2, http/1.1]" or a comma-joined block list.
func yamlList(v string) []string {
	v = strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(v, "["), "]"))
	return splitList(v)
}

func firstYAMLListItem(v string) string {
	if items := yamlList(v); len(items) > 0 {
		return items[0]
	}
	return v
}

// leadingInt reads "50", "50 Mbps", "50Mbps" as 50.
func leadingInt(v string) int {
	v = strings.TrimSpace(v)
	end := 0
	for end < len(v) && v[end] >= '0' && v[end] <= '9' {
		end++
	}
	if end == 0 {
		return 0
	}
	return atoiLoose(v[:end])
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
