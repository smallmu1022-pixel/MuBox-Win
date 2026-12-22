// XHTTP transport overlay, part of MuBox-Slim.
// If you reuse this code, attribution to MuBox-Slim is required.
// https://github.com/smallmu1022-pixel/MuBox-Slim
// Design references Xray's XHTTP implementation (Apache-2.0).

// Package v2rayxhttp implements the MuBox slim XHTTP / SplitHTTP client
// transport.
//
// Scope: Android outbound client only. The package satisfies
// adapter.V2RayClientTransport so VLESS / Trojan outbounds can dial an XHTTP
// session through the existing v2ray transport registry. No server listener is
// implemented here; the server side returns a clear unsupported error from
// transport/v2ray/transport.go.
//
// Protocol parity status: the session URL layout, session id, upload modes and
// header flags follow the Xray SplitHTTP / XHTTP conventions. Wire-level
// compatibility against a real Xray / Mihomo XHTTP server still has to be
// verified on a CI-built AAR and a live server; see XHTTP_PREVIEW_STATUS.md.
//
// Reality detection: isRealityConfig reads whether the outbound TLS is
// REALITY from the tls.Config passed to NewClient by a type assertion to
// *tls.RealityClientConfig (exported in sing-box common/tls, built with
// the with_utls tag that CI always enables). Auto mode resolution no
// longer depends on it (auto always resolves to packet-up, see
// effectiveMode); the detection is retained at the call site. A
// kTLS-wrapped Reality config is not unwrapped here, so kernel_tx /
// kernel_rx must not be combined with REALITY + XHTTP: the App strips
// them for that combination in OutboundFixer.fix.
package v2rayxhttp

import (
	"bytes"
	"context"
	"errors"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gofrs/uuid/v5"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/badhttp"
	"github.com/sagernet/sing-box/common/tls"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"golang.org/x/net/http2"
)

var _ adapter.V2RayClientTransport = (*Client)(nil)

// XHTTP session modes supported by this client.
const (
	ModePacketUp  = "packet-up"
	ModeStreamUp  = "stream-up"
	ModeStreamOne = "stream-one"
)

// Placement values (Xray transport/internet/splithttp/common.go).
const (
	placementPath          = "path"
	placementQuery         = "query"
	placementHeader        = "header"
	placementCookie        = "cookie"
	placementBody          = "body"
	placementAuto          = "auto"
	placementQueryInHeader = "queryInHeader"
)

// paddingAlphabet is the character set used for the x_padding value.
const paddingAlphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"

// defaultPaddingRange is the Xray default for x_padding_bytes ("100-1000").
// Padding is applied to client requests unless the range parses to zero.
const defaultPaddingRange = "100-1000"

// defaultStreamUpServerSecs is the Xray default for sc_stream_up_server_secs
// ("20-80"). It is a server-only setting (the Xray server sends the
// keepalive padding); the client only validates the range.
const defaultStreamUpServerSecs = "20-80"

// intRange is a parsed "min-max" range string such as "100-200". A single
// value ("200") means exactly that value.
type intRange struct {
	min, max int
}

// parseIntRange parses "min-max" or a single value. An empty string returns
// the fallback range parsed from fallback. It mirrors mihomo's ParseRange.
func parseIntRange(s, fallback string) (intRange, error) {
	if strings.TrimSpace(s) == "" {
		s = fallback
	}
	parts := strings.Split(strings.TrimSpace(s), "-")
	if len(parts) == 1 {
		v, err := strconv.Atoi(strings.TrimSpace(parts[0]))
		if err != nil {
			return intRange{}, err
		}
		return intRange{v, v}, nil
	}
	if len(parts) != 2 {
		return intRange{}, E.New("invalid range: " + s)
	}
	minVal, err := strconv.Atoi(strings.TrimSpace(parts[0]))
	if err != nil {
		return intRange{}, err
	}
	maxVal, err := strconv.Atoi(strings.TrimSpace(parts[1]))
	if err != nil {
		return intRange{}, err
	}
	if minVal < 0 || maxVal < minVal {
		return intRange{}, E.New("invalid range: " + s)
	}
	return intRange{minVal, maxVal}, nil
}

// Upper bounds for subscription-supplied numeric options. A hostile or
// broken subscription config must not be able to OOM / panic the app
// with an extreme value (GB-sized padding strings, a session id with
// millions of characters, a keepalive period that overflows
// time.Duration). The caps sit far above every sane configuration
// (defaults: padding 100-1000, stream-up server secs 20-80, session id
// length ~8-36, keepalive 45 s), so normal configs are untouched.
const (
	maxPaddingBytes         = 10000
	maxStreamUpServerSecs   = 3600
	maxSessionIDLength      = 128
	maxHKeepAlivePeriodSecs = 3600
)

// clampIntRange caps both ends of r at max. The caller guarantees
// max > 0 and r.min <= r.max, so the result stays a valid range.
func clampIntRange(r intRange, max int) intRange {
	if r.min > max {
		r.min = max
	}
	if r.max > max {
		r.max = max
	}
	return r
}

// clampIntMax caps v at max, leaving smaller (including negative)
// values untouched: a negative HKeepAlivePeriod means "disabled" and
// must survive clamping.
func clampIntMax(v, max int) int {
	if v > max {
		return max
	}
	return v
}

// random picks a value in [min, max]. A zero range returns 0.
func (r intRange) random() int {
	if r.max <= r.min {
		return r.min
	}
	n, err := rand.Int(rand.Reader, big.NewInt(int64(r.max-r.min+1)))
	if err != nil {
		return r.min
	}
	return r.min + int(n.Int64())
}

type Client struct {
	// ctx is the outbound's context, used directly with no child
	// context: Client.Close() must never cancel it (see Close).
	ctx        context.Context
	dialer     N.Dialer
	serverAddr M.Socksaddr
	requestURL url.URL
	host       string
	headers    http.Header
	mode       string
	options    option.V2RayXHTTPOptions
	// uplinkMethod is the normalized upload HTTP method (POST by
	// default), validated in NewClient.
	uplinkMethod string
	// alpn is the effective ALPN list ("h2", "http/1.1", ...), recorded
	// for the per-dial log line: an http/1.1-only node turns packet-up
	// concurrency into a connection storm, and that must be visible in
	// the device log instead of guessed at.
	alpn string
	padding      intRange
	// httpClient is the pooled upload/main transport (full Xmux, pool.go):
	// up to 3 H2 connections, retired per-entry on failure, so a transport
	// broken by a network switch is never retried and the next dial gets a
	// fresh sibling. Picks prefer warm entries: with 3 entries DNS dials
	// round-robined onto cold transports paid a ~2.5-6 s Reality+TLS
	// handshake each, blowing the 5 s DNS deadline on home WiFi (verified
	// on device 2026-12-09).
	httpClient *transportPool
	// downloadPool / downloadPath / downloadHeaders serve the stream-up
	// download side when DownloadSettings is present; nil/empty means the
	// download shares the main client, path and headers. downloadURL /
	// downloadHost are the download side's base URL and Host header:
	// the main requestURL / host when no separate download server is
	// configured, otherwise the download server's address (and its TLS
	// server name when one is configured).
	downloadPool    *transportPool
	downloadPath    string
	downloadHeaders http.Header
	downloadURL     url.URL
	downloadHost    string
	// streamUpServerSecs is the server-side stream-up keepalive interval
	// range (Xray default "20-80"); recorded for parity, the server
	// performs the keepalive.
	streamUpServerSecs intRange
	// browserUA / browserUACH are the per-Client browser identity
	// (dynamic Chrome version + GREASE, browser.go), computed once.
	browserOnce sync.Once
	browserUA   string
	browserUACH string
	// learnedMaxPost is the packet-size cap learned from a 413
	// answer on this Client (0 = nothing learned). It only ever
	// shrinks, and later packet-up connections start at
	// min(configured, learned) so a server whose
	// scMaxEachPostBytes is below the configured value is not
	// re-probed at the failing size on every connection.
	learnedMaxPost atomic.Int64
}

// notePacketTooLarge records a packet-size cap learned from a 413.
func (c *Client) notePacketTooLarge(capBytes int) {
	if capBytes <= 0 {
		return
	}
	for {
		current := c.learnedMaxPost.Load()
		if current != 0 && current <= int64(capBytes) {
			return
		}
		if c.learnedMaxPost.CompareAndSwap(current, int64(capBytes)) {
			return
		}
	}
}

// effectivePacketPostBytes resolves the chunk cap for a new
// packet-up connection: the configured scMaxEachPostBytes (or the
// Xray default when unset), lowered to the learned cap when a
// previous connection proved the server accepts less.
func (c *Client) effectivePacketPostBytes(configured int) int {
	if configured <= 0 {
		configured = defaultPacketPostBytes
	}
	if learned := c.learnedMaxPost.Load(); learned > 0 && learned < int64(configured) {
		return int(learned)
	}
	return configured
}

// isRealityConfig reports whether the TLS config is a REALITY client
// config. It is implemented in reality.go (with_utls builds) and
// reality_no_utls.go (builds without uTLS) so this package compiles under
// either tag set.

// effectiveMode resolves the wire mode: an explicit mode (anything but
// "" / "auto") always wins, so stream-up / stream-one remain reachable
// when a node or link asks for them by name. Auto always resolves to
// packet-up, including REALITY with a download-settings block. This
// deliberately deviates from Xray / mihomo, where auto + REALITY +
// downloadSettings means stream-up: MuBox's upload self-healing (the
// three-stage watchdog, bad-entry retirement, the 1000000-byte packet
// cap and 413 auto-halving) lives on the packet-up path, so auto
// flipping to stream-up when a download leg is configured would bypass
// those fixes. Device evidence supports packet-up here: REALITY
// without download-settings already resolved to packet-up since
// 2026-12-09 (packet-up downloads ~5 MB/s vs stream-one 1-2 MB/s on
// home WiFi), and on 2026-12-20 the dual-port download split
// (upload 9583 / download 9584) ran packet-up end to end, including a
// 400 MB download, with the download leg on its own pool. The two
// bool inputs (hasReality / hasDownloadConfig at the call site) are
// retained so the call site keeps showing what auto used to depend
// on; they no longer change the result.
func effectiveMode(mode string, _, _ bool) string {
	mode = strings.TrimSpace(mode)
	if mode != "" && mode != "auto" {
		return mode
	}
	return ModePacketUp
}

// hasH2 reports whether the negotiated ALPN list includes HTTP/2.
func hasH2(nextProtos []string) bool {
	for _, proto := range nextProtos {
		if proto == http2.NextProtoTLS {
			return true
		}
	}
	return false
}

// validateALPN rejects an ALPN list this transport cannot speak
// (audit 27). The pool only has two TLS transports: http2.Transport
// (h2) and http.Transport (http/1.1). A list with neither — the
// realistic case is h3-only, copied from a QUIC node — used to fall
// through to the http/1.1 transport silently: the server then either
// negotiates h3 over TCP (which neither transport can speak, so every
// dial fails obscurely) or no ALPN at all, and the misconfiguration
// surfaces as a stall instead of a config error. An empty list is
// fine (it defaults to h2 in newRoundTripperFor), and a list that
// includes h2 or http/1.1 alongside h3 is fine: over TCP the server
// picks one of the TCP protocols.
func validateALPN(nextProtos []string) error {
	if len(nextProtos) == 0 {
		return nil
	}
	for _, proto := range nextProtos {
		if proto == http2.NextProtoTLS || proto == "http/1.1" {
			return nil
		}
	}
	return E.New("xhttp: unsupported ALPN ", strings.Join(nextProtos, ","), ": only h2 / http/1.1 are supported (h3 needs a QUIC transport)")
}

func NewClient(ctx context.Context, dialer N.Dialer, serverAddr M.Socksaddr, options option.V2RayXHTTPOptions, tlsConfig tls.Config) (transport adapter.V2RayClientTransport, err error) {
	// Construction runs inside sing-box outbound creation, before the
	// detour chain is Started. Nothing here may dial (pool warming is
	// lazy, see pool.go startWarming), and any panic in construction
	// must surface as a config error, not kill the process.
	defer func() {
		if r := recover(); r != nil {
			transport = nil
			err = E.New(fmt.Sprintf("xhttp: NewClient panic: %v", r))
		}
	}()
	mode := effectiveMode(options.Mode, isRealityConfig(tlsConfig), options.DownloadSettings != nil)
	// Debug marker so the actual wire mode can be confirmed from the
	// device log: auto always resolves to packet-up, including
	// auto + Reality + downloadSettings (since 2026-12-20; see
	// effectiveMode). A stream-up / stream-one result here means the
	// mode was set explicitly, not by auto.
	log.DebugContext(ctx, "xhttp: effective mode: ", mode, " (configured: ", options.Mode, ")")
	switch mode {
	case ModePacketUp, ModeStreamUp, ModeStreamOne:
	default:
		return nil, E.New("xhttp: unsupported mode: " + mode)
	}
	// Xray parity: stream-one is a single bidirectional stream, so a
	// downloadSettings block cannot take effect there. Reject it
	// instead of silently ignoring the configured download leg.
	if mode == ModeStreamOne && options.DownloadSettings != nil {
		return nil, E.New("xhttp: download_settings requires packet-up or stream-up mode, not stream-one")
	}

	// Reject an ALPN list with no TCP protocol this transport speaks
	// (h3-only) up front instead of silently downgrading to the
	// http/1.1 transport (audit 27).
	if tlsConfig != nil {
		if err := validateALPN(tlsConfig.NextProtos()); err != nil {
			return nil, err
		}
	}

	padding, err := parseIntRange(options.XPaddingBytes, defaultPaddingRange)
	if err != nil {
		return nil, E.Cause(err, "parse x_padding_bytes")
	}
	// Xray: x_padding_bytes, once configured, must be > 0 — it cannot
	// be used to disable padding (a zero To falls back to the default
	// range there). An explicit zero range is rejected here instead of
	// silently turning padding off.
	if strings.TrimSpace(options.XPaddingBytes) != "" && padding.max <= 0 {
		return nil, E.New("xhttp: x_padding_bytes must be > 0")
	}
	padding = clampIntRange(padding, maxPaddingBytes)

	// Placement / obfs options (Xray config.go GetNormalized*Placement):
	// an unknown placement, a missing key where Xray defines no default,
	// or an unknown padding method is rejected instead of silently
	// falling back to the defaults and dropping the configuration.
	if err := validatePlacements(options); err != nil {
		return nil, err
	}

	// sc_stream_up_server_secs is server-only (the Xray server sends the
	// keepalive padding); the client only validates the range so a bad
	// config fails fast instead of being silently dropped.
	streamUpServerSecs, err := parseIntRange(options.SCStreamUpServerSecs, defaultStreamUpServerSecs)
	if err != nil {
		return nil, E.Cause(err, "parse sc_stream_up_server_secs")
	}
	streamUpServerSecs = clampIntRange(streamUpServerSecs, maxStreamUpServerSecs)

	// uplink_http_method (Xray GetNormalizedUplinkHTTPMethod): empty
	// means POST. Xray allows GET only in packet-up mode; any non-POST
	// method with another mode is rejected here so a misconfigured mode
	// fails fast instead of sending an upload the server rejects.
	uplinkMethod, err := normalizedUplinkHTTPMethod(options.UplinkHTTPMethod)
	if err != nil {
		return nil, err
	}
	if uplinkMethod != http.MethodPost && mode != ModePacketUp {
		return nil, E.New("xhttp: uplink_http_method " + uplinkMethod + " requires packet-up mode")
	}

	// Clamp the numeric options that are consumed from the stored
	// options copy (session id generation per dial, H2 keepalive in
	// the transport factory below) before validation / use, so an
	// extreme subscription value cannot allocate unbounded memory or
	// overflow time.Duration. Normal values pass through unchanged.
	options.SessionIDLength = clampIntMax(options.SessionIDLength, maxSessionIDLength)
	options.HKeepAlivePeriod = clampIntMax(options.HKeepAlivePeriod, maxHKeepAlivePeriodSecs)

	// session_id_table / session_id_length (Xray GenerateSessionID):
	// both empty means the default UUID v4 session id. A table without a
	// length (or vice versa) cannot produce an id, and an unknown table
	// name cannot be resolved, so both are rejected here instead of
	// silently falling back to UUID and dropping the configuration.
	if options.SessionIDTable != "" {
		if _, ok := sessionIDTables[options.SessionIDTable]; !ok {
			return nil, E.New("xhttp: unknown session_id_table: " + options.SessionIDTable)
		}
		if options.SessionIDLength <= 0 {
			return nil, E.New("xhttp: session_id_length must be > 0 when session_id_table is set")
		}
	} else if options.SessionIDLength != 0 {
		return nil, E.New("xhttp: session_id_table must be set when session_id_length is set")
	}

	var requestURL url.URL
	if tlsConfig == nil {
		requestURL.Scheme = "http"
	} else {
		requestURL.Scheme = "https"
	}
	requestURL.Host = serverAddr.String()
	if err := badhttp.URLSetPath(&requestURL, options.Path); err != nil {
		return nil, E.Cause(err, "parse xhttp path")
	}
	if !strings.HasPrefix(requestURL.Path, "/") {
		requestURL.Path = "/" + requestURL.Path
	}

	host := ""
	if len(options.Host) > 0 {
		host = options.Host[0]
	} else if tlsConfig != nil && tlsConfig.ServerName() != "" {
		// The SNI is a bare DNS name (no port, never an IP literal in
		// practice), so it is used as-is for the Host header.
		host = tlsConfig.ServerName()
	} else {
		host = serverAddr.String()
	}

	// Transport selection follows the upstream v2rayhttp client: plain
	// connections use *http.Transport (HTTP/1.1); TLS connections use
	// *http2.Transport so H2 is negotiated through the sing-box TLS dialer
	// (which performs TLS / uTLS / REALITY). ALPN is never forced to
	// http/1.1: when the config carries no ALPN list we default it to h2,
	// matching upstream; an explicit http/1.1-only ALPN falls back to
	// *http.Transport with a TLS dialer.
	//
	// The construction is a factory, not a single instance: the transport
	// pool (pool.go) builds a fresh transport per pooled entry, and the
	// stream-up download side gets its own pool from the same factory when
	// DownloadSettings is present — with its own TLS config when the
	// download points at another server (newRoundTripperFor takes the
	// TLS config, so the download side is not tied to the main one).
	newRoundTripperFor := func(tlsCfg tls.Config) func() http.RoundTripper {
		if tlsCfg != nil && len(tlsCfg.NextProtos()) == 0 {
			tlsCfg.SetNextProtos([]string{http2.NextProtoTLS})
		}
		return func() http.RoundTripper {
			if tlsCfg == nil {
				return &http.Transport{
					DialContext: func(dialCtx context.Context, network, addr string) (net.Conn, error) {
						return dialer.DialContext(dialCtx, network, M.ParseSocksaddr(addr))
					},
					IdleConnTimeout:     90 * time.Second,
					MaxIdleConns:        16,
					MaxIdleConnsPerHost: 4,
				}
			}
			tlsDialer := tls.NewDialer(dialer, tlsCfg)
			if hasH2(tlsCfg.NextProtos()) {
				// Go's http2 default initial window (4 MiB per stream,
				// 1 GiB per connection) is the window WE advertise to the
				// server: it bounds download, not upload. Upload is
				// bounded by the server's advertised window and its
				// WINDOW_UPDATE cadence, which the client cannot set —
				// packet-up's many concurrent POSTs are what aggregate
				// past a small per-stream server window. ReadIdleTimeout
				// is the part that matters here:
				// it makes the transport ping an idle connection and close
				// it when the peer is gone, so a download stream killed by
				// a network switch surfaces as an error and the outbound
				// redials instead of sitting "connected" with no traffic
				// (the fake-death seen on device 2026-12-08). The timeouts
				// are slower than Xray's (ChromeH2KeepAlivePeriod 45 s,
				// ConnIdleTimeout 300 s): 30 s killed stalled connections
				// before they could recover on slow WiFi.
				//
				// HKeepAlivePeriod (Xray xmux.h_keep_alive_period,
				// seconds) tunes the ping interval: 0 keeps the 90 s
				// default, a negative value disables the ping
				// (x/net/http2: ReadIdleTimeout 0 means no health-check
				// ping is sent), and a positive value is used with a
				// 15 s floor: a subscription value of a few seconds makes
				// the ping itself time out on a congested chain and
				// kills every stream on the entry.
				readIdleTimeout := 90 * time.Second
				switch {
				case options.HKeepAlivePeriod < 0:
					readIdleTimeout = 0
				case options.HKeepAlivePeriod > 0:
					secs := options.HKeepAlivePeriod
					if secs < 15 {
						secs = 15
					}
					readIdleTimeout = time.Duration(secs) * time.Second
				}
				return &http2.Transport{
					DialTLSContext: func(dialCtx context.Context, network, addr string, cfg *tls.STDConfig) (net.Conn, error) {
						return tlsDialer.DialTLSContext(dialCtx, M.ParseSocksaddr(addr))
					},
					ReadIdleTimeout: readIdleTimeout,
					IdleConnTimeout: 300 * time.Second,
				}
			}
			return &http.Transport{
				DialTLSContext: func(dialCtx context.Context, network, addr string) (net.Conn, error) {
					return tlsDialer.DialTLSContext(dialCtx, M.ParseSocksaddr(addr))
				},
				IdleConnTimeout:     90 * time.Second,
				MaxIdleConns:        16,
				MaxIdleConnsPerHost: 4,
			}
		}
	}
	newRoundTripper := newRoundTripperFor(tlsConfig)
	alpn := "http/1.1"
	if tlsConfig != nil && len(tlsConfig.NextProtos()) > 0 {
		alpn = strings.Join(tlsConfig.NextProtos(), ",")
	}

	// DownloadSettings: a separate download pool when present, so the
	// stream-up download stream runs on its own transport (Xray
	// downloadSettings: an independent dest / TLS / Reality, dialer.go
	// DownloadSettings branch). Absent, the download shares the main
	// pool. With only path / headers set the download still targets
	// the main server with the main TLS identity; with Server set it
	// targets another server, and with TLS set it uses its own TLS /
	// Reality config built here (tls.NewClient, the same call the
	// sing-box sip003 transport uses to build a second client config).
	var downloadRoundTripper func() http.RoundTripper
	downloadPath := ""
	var downloadHeaders http.Header
	downloadURL := requestURL
	downloadHost := host
	if options.DownloadSettings != nil {
		ds := options.DownloadSettings
		downloadPath = ds.Path
		downloadHeaders = ds.Headers.Build()
		downloadTLSConfig := tlsConfig
		if strings.TrimSpace(ds.Server) != "" {
			// Whether the download leg is TLS: the download TLS
			// block decides when present, otherwise the main leg's.
			downloadIsTLS := tlsConfig != nil
			if ds.TLS != nil {
				downloadIsTLS = ds.TLS.Enabled
			}
			downloadAddr, err := parseDownloadServerAddr(ds.Server, ds.ServerPort, downloadIsTLS)
			if err != nil {
				return nil, E.Cause(err, "parse download_settings server")
			}
			// Same host, different port (the common split setup: a
			// second port on the same server forwarding into the same
			// XHTTP inbound) keeps the main leg's TLS identity: the
			// SNI / Reality keys belong to that host, only the port
			// differs, so no separate tls block is needed.
			sameDownloadHost := strings.EqualFold(downloadAddr.AddrString(), serverAddr.AddrString())
			if ds.TLS == nil && tlsConfig != nil && !sameDownloadHost {
				// The download leg targets another server but carries
				// no tls block: inheriting the main leg's TLS identity
				// (SNI / Reality keys belong to the main host) would
				// handshake against the wrong host. Require an explicit
				// tls block up front instead of failing the first dial.
				return nil, E.New("download_settings server requires a tls block when the main leg uses TLS")
			}
			downloadURL = requestURL
			if downloadIsTLS {
				downloadURL.Scheme = "https"
			} else {
				downloadURL.Scheme = "http"
			}
			downloadURL.Host = downloadAddr.String()
			downloadHost = downloadAddr.String()
			if sameDownloadHost && ds.TLS == nil {
				// Inheriting the main TLS identity also means the
				// main Host header, not "host:download-port".
				downloadHost = host
			}
			if ds.TLS != nil {
				if !ds.TLS.Enabled {
					downloadTLSConfig = nil
				} else {
					if ds.TLS.ServerName != "" {
						downloadHost = ds.TLS.ServerName
					}
					tlsOpts := *ds.TLS
					// Reality requires uTLS (sing-box rejects a
					// Reality config without it); default to the
					// chrome fingerprint instead of failing a
					// download leg that only carries Reality keys.
					if tlsOpts.Reality != nil && tlsOpts.Reality.Enabled &&
						(tlsOpts.UTLS == nil || !tlsOpts.UTLS.Enabled) {
						tlsOpts.UTLS = &option.OutboundUTLSOptions{Enabled: true, Fingerprint: "chrome"}
					}
					downloadTLSConfig, err = tls.NewClient(ctx, logger.NOP(), downloadAddr.AddrString(), tlsOpts)
					if err != nil {
						return nil, E.Cause(err, "build download_settings tls config")
					}
				}
			}
		}
		// The download leg has its own TLS config when a separate
		// server is configured; hold it to the same ALPN rule
		// (audit 27) instead of only validating the main leg.
		if downloadTLSConfig != nil {
			if err := validateALPN(downloadTLSConfig.NextProtos()); err != nil {
				return nil, E.Cause(err, "download_settings tls")
			}
		}
		downloadRoundTripper = newRoundTripperFor(downloadTLSConfig)
	}

	client := &Client{
		ctx:                ctx,
		dialer:             dialer,
		serverAddr:         serverAddr,
		requestURL:         requestURL,
		host:               host,
		headers:            options.Headers.Build(),
		mode:               mode,
		options:            options,
		uplinkMethod:       uplinkMethod,
		alpn:               alpn,
		padding:            padding,
		downloadPath:       downloadPath,
		downloadHeaders:    downloadHeaders,
		downloadURL:        downloadURL,
		downloadHost:       downloadHost,
		streamUpServerSecs: streamUpServerSecs,
	}
	// Both pools get Xmux warming (full Xmux, not just the main pool),
	// started lazily by the first DialContext — construction must not
	// dial, the detour chain is not Started yet (pool.go startWarming):
	// the download pool used to be created with a nil warm (v1.2.4),
	// which left downloads with no standby at all while the main pool
	// had one. Built after the struct so the warm functions can use
	// the finished Client (session URL, headers, context). Tests build
	// clients with a nil dialer; a warm probe would panic dialing
	// through it, so only attach the warmers when a real dialer exists.
	// Production always passes a dialer.
	warm := client.warmStandby
	if dialer == nil {
		warm = nil
	}
	client.httpClient = newTransportPool(ctx, newRoundTripper, warm)
	if options.DownloadSettings != nil && strings.TrimSpace(options.DownloadSettings.Server) != "" {
		// Discriminating evidence for split up/down: the upload leg
		// address vs the download leg address actually configured.
		// A correct exit IP alone does not prove the split engaged.
		log.DebugContext(ctx, "xhttp: download split, mode: ", mode, ", upload: ", serverAddr.String(), ", download: ", downloadURL.Host, ", download host: ", downloadHost)
	}
	if options.DownloadSettings != nil {
		dlWarm := client.warmDownloadStandby
		if dialer == nil {
			dlWarm = nil
		}
		client.downloadPool = newTransportPool(ctx, downloadRoundTripper, dlWarm)
	}
	return client, nil
}

// warmProbe issues a light GET on a raw client with a 5 s timeout and
// closes the body without draining. Any HTTP status counts as success —
// headers arriving proves the H2 connection is established. It never
// goes through pool.Do (that would recurse into pickLocked), and it
// uses c.ctx with a timeout so a cancelled Client aborts the probe
// instead of blocking.
func (c *Client) warmProbe(raw *http.Client, request *http.Request) error {
	ctx, cancel := context.WithTimeout(c.ctx, 5*time.Second)
	defer cancel()
	resp, err := raw.Do(request.WithContext(ctx))
	if err != nil {
		return err
	}
	// Headers arrived: the H2 connection is established. Close the body
	// without draining; see the comment above.
	_ = resp.Body.Close()
	return nil
}

// warmStandby warms one raw client for the pool standby: a light GET to
// the session base path (no session id, no sequence) with a 5 s timeout.
// Any HTTP status counts as success — even a 404 proves the H2
// connection is established, which is all the warm needs. The body is
// closed WITHOUT draining: headers arriving is the success signal.
// Draining was dropped because a body that never ends (or a slow one)
// made the 5 s timeout fire and fail the warm even though the H2
// connection was already established (seen on device 2026-12-09: three
// consecutive warm failures during a WiFi mass-death storm while normal
// requests still completed in ~1 s). On H2 the connection is multiplexed,
// so closing one stream's body early only cancels that stream
// (RST_STREAM) and leaves the connection reusable for the standby's
// first real dial. It never goes through pool.Do (that would recurse
// into pickLocked), and it uses c.ctx with a timeout so a cancelled
// Client aborts the probe instead of blocking.
func (c *Client) warmStandby(raw *http.Client) error {
	request, err := c.buildRequest(http.MethodGet, c.sessionURL("", 0, false), nil, false)
	if err != nil {
		return err
	}
	return c.warmProbe(raw, request)
}

// warmDownloadStandby warms one raw client for the DOWNLOAD pool: a
// light GET to the download base path, using the download leg's URL,
// headers and host (which may point at a different server than the
// main leg). Same 5 s timeout and headers-only success as warmStandby.
// The download pool used to be created with a nil warm (v1.2.4), which
// left downloads with no standby at all; full Xmux gives the download
// pool the same pre-warmed 3-entry rotation as the main pool.
func (c *Client) warmDownloadStandby(raw *http.Client) error {
	// Same base path as openDownload: the DownloadSettings path, or
	// the main XHTTP path when no download path is configured.
	downloadBasePath := c.downloadPath
	if downloadBasePath == "" {
		downloadBasePath = c.requestURL.Path
	}
	request, err := c.buildRequestWithMeta(http.MethodGet, c.downloadSessionURL(downloadBasePath, "", 0, false), nil, false, c.downloadHeaders, c.downloadHost, "", "", false)
	if err != nil {
		return err
	}
	return c.warmProbe(raw, request)
}

// parseDownloadServerAddr resolves a download_settings server value
// ("host", "host:port", "[::1]:port") to a dialable address. A port in
// Server wins; otherwise ServerPort applies; otherwise 443 for a TLS
// download and 80 for a plain one. An empty host or an out-of-range
// port is an error.
func parseDownloadServerAddr(server string, port int, useTLS bool) (M.Socksaddr, error) {
	addr := strings.TrimSpace(server)
	if addr == "" {
		return M.Socksaddr{}, E.New("empty download_settings server")
	}
	if port != 0 && (port < 1 || port > 65535) {
		return M.Socksaddr{}, E.New("invalid download_settings server_port: ", port)
	}
	_, _, err := net.SplitHostPort(addr)
	if err != nil {
		if strings.Contains(err.Error(), "missing port") {
			defaultPort := 80
			if useTLS {
				defaultPort = 443
			}
			if port != 0 {
				defaultPort = port
			}
			addr = net.JoinHostPort(addr, strconv.Itoa(defaultPort))
		} else if strings.Contains(err.Error(), "too many colons") {
			// Bare IPv6 literal without brackets or port. Anything
			// else with this many colons (e.g. "host:443:80") is a
			// malformed address, not an IPv6 literal: reject it
			// instead of wrapping it into "[host:443:80]:443".
			if net.ParseIP(addr) == nil {
				return M.Socksaddr{}, E.New("invalid download_settings server: " + addr)
			}
			defaultPort := 80
			if useTLS {
				defaultPort = 443
			}
			if port != 0 {
				defaultPort = port
			}
			addr = net.JoinHostPort(addr, strconv.Itoa(defaultPort))
		} else {
			return M.Socksaddr{}, E.Cause(err, "parse download_settings server")
		}
	} else {
		// A port is already present in Server; it wins over
		// ServerPort, so there is nothing to add here.
	}
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return M.Socksaddr{}, E.Cause(err, "parse download_settings server")
	}
	if strings.TrimSpace(host) == "" {
		return M.Socksaddr{}, E.New("empty download_settings server host")
	}
	portNum, err := strconv.Atoi(portStr)
	if err != nil || portNum < 1 || portNum > 65535 {
		return M.Socksaddr{}, E.New("invalid download_settings server port: " + portStr)
	}
	return M.ParseSocksaddr(addr), nil
}

func (c *Client) DialContext(ctx context.Context) (net.Conn, error) {
	// First real dial: lazily start pool warming + maintainers now
	// that the core is running and the detour chain (including a
	// multi-select urltest detour-auto group) is Started. Warming at
	// NewClient time dialed through that unstarted group and panicked
	// upstream (nil group Touch), killing the process on startup.
	// sync.Once inside startWarming makes this a no-op after the
	// first dial; both pools start together so the download side is
	// warm before its first stream too, exactly as construction-time
	// warming used to arrange.
	if c.httpClient != nil {
		c.httpClient.startWarming()
	}
	if c.downloadPool != nil {
		c.downloadPool.startWarming()
	}
	// The effective-mode log in NewClient fires during core setup, before
	// core log capture starts, so it never appears in device logs (0
	// occurrences in all device logs — even a sync.Once repeat on the
	// first dial did not help, because the Once fires at core start,
	// before capture). Fold the mode into the per-dial start line
	// instead, so it is recorded on every dial including the first one
	// captured in the log.
	start := time.Now()
	log.DebugContext(ctx, "xhttp: dial start, effective mode: ", c.mode, " (configured: ", c.options.Mode, "), alpn: ", c.alpn, ", uplink placement: ", c.uplinkDataPlacement())
	var conn net.Conn
	var dialErr error
	// Retry once on transport errors: a dead H2 connection fails the
	// first dial fast (pool header timeout, ~5 s), and the retry builds
	// a fresh transport on the pruned pool. Each attempt creates a new
	// pipe/request, so there is no body replay issue. Context
	// cancellation is never retried.
	for attempt := 0; attempt < 2; attempt++ {
		// A session id belongs to exactly one dial attempt: two dials
		// that share one id land in the same server session and corrupt
		// each other's byte stream (verified on device 2026-12-08:
		// concurrent packet-up dials produced "tls: bad record MAC").
		// A retry after a failed first attempt gets a fresh id, exactly
		// like the Xray client does per dial.
		sessionID, err := newSessionID(c.mode, c.options.SessionIDTable, c.options.SessionIDLength)
		if err != nil {
			return nil, err
		}
		switch c.mode {
		case ModeStreamOne:
			conn, dialErr = c.dialStreamOne(ctx)
		case ModeStreamUp:
			conn, dialErr = c.dialStreamUp(ctx, sessionID)
		default:
			// Only packet-up reaches here: it opens the download stream first
			// and runs the chunked upload loop.
			conn, dialErr = c.dialDownloadWithUpload(ctx, sessionID)
		}
		if dialErr == nil || ctx.Err() != nil {
			break
		}
		if attempt == 0 {
			log.DebugContext(ctx, "xhttp: dial retry, mode: ", c.mode, ", attempt: 1, err: ", dialErr)
		}
	}
	log.DebugContext(ctx, "xhttp: dial finish, mode: ", c.mode, ", duration: ", time.Since(start), ", err: ", dialErr)
	return conn, dialErr
}

// sessionIDTables are Xray's predefined session-id character tables
// (transport/internet/splithttp/config.go PredefinedTable). The table
// name is case-sensitive, exactly as in Xray.
var sessionIDTables = map[string]string{
	"ALPHABET": "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
	"Alphabet": "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
	"BASE36":   "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ",
	"Base62":   "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
	"HEX":      "0123456789ABCDEF",
	"alphabet": "abcdefghijklmnopqrstuvwxyz",
	"base36":   "0123456789abcdefghijklmnopqrstuvwxyz",
	"hex":      "0123456789abcdef",
	"number":   "0123456789",
}

// newSessionID returns a fresh session id for one dial. stream-one uses no
// session id. With no table/length configured it is a UUID v4 (the Xray
// default); with a predefined table and a positive length it is a random
// string of that length drawn from the table (Xray GenerateSessionID).
// An unknown table name is an error; NewClient rejects it up front, this
// is the backstop for direct callers.
func newSessionID(mode, table string, length int) (string, error) {
	if mode == ModeStreamOne {
		return "", nil
	}
	if table == "" || length <= 0 {
		sessionUUID, err := uuid.NewV4()
		if err != nil {
			return "", E.Cause(err, "generate xhttp session id")
		}
		return sessionUUID.String(), nil
	}
	chars, ok := sessionIDTables[table]
	if !ok {
		return "", E.New("xhttp: unknown session_id_table: " + table)
	}
	id := make([]byte, length)
	for i := range id {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(len(chars))))
		if err != nil {
			return "", E.Cause(err, "generate xhttp session id")
		}
		id[i] = chars[n.Int64()]
	}
	return string(id), nil
}

// normalizedUplinkHTTPMethod returns the configured upload HTTP method,
// upper-cased, defaulting to POST when empty (Xray
// GetNormalizedUplinkHTTPMethod). A method that is not a valid HTTP token
// is rejected instead of failing later at request construction.
func normalizedUplinkHTTPMethod(method string) (string, error) {
	method = strings.ToUpper(strings.TrimSpace(method))
	if method == "" {
		return http.MethodPost, nil
	}
	if !isHTTPMethodToken(method) {
		return "", E.New("xhttp: invalid uplink_http_method: " + method)
	}
	return method, nil
}

// Placement normalization (Xray config.go GetNormalized*Placement /
// GetNormalized*Key). Empty means the Xray default; the helpers below
// are also used by validatePlacements so a bad value fails in NewClient
// instead of silently falling back.
func normalizedSessionPlacement(placement string) string {
	if strings.TrimSpace(placement) == "" {
		return placementPath
	}
	return strings.TrimSpace(placement)
}

func normalizedSeqPlacement(placement string) string {
	if strings.TrimSpace(placement) == "" {
		return placementPath
	}
	return strings.TrimSpace(placement)
}

func normalizedUplinkDataPlacement(placement string) string {
	if strings.TrimSpace(placement) == "" {
		return placementBody
	}
	return strings.TrimSpace(placement)
}

func normalizedSessionKey(placement, key string) string {
	if strings.TrimSpace(key) != "" {
		return strings.TrimSpace(key)
	}
	switch placement {
	case placementHeader:
		return "X-Session"
	case placementCookie, placementQuery:
		return "x_session"
	default:
		return ""
	}
}

func normalizedSeqKey(placement, key string) string {
	if strings.TrimSpace(key) != "" {
		return strings.TrimSpace(key)
	}
	switch placement {
	case placementHeader:
		return "X-Seq"
	case placementCookie, placementQuery:
		return "x_seq"
	default:
		return ""
	}
}

// normalizedXPaddingPlacement returns the obfs-mode padding placement.
// Empty means "query": unlike Xray (where an empty placement silently
// drops the padding), the padding is never silently dropped here.
func normalizedXPaddingPlacement(placement string) string {
	if strings.TrimSpace(placement) == "" {
		return placementQuery
	}
	return strings.TrimSpace(placement)
}

// normalizedXPaddingKey returns the obfs-mode padding key, defaulting
// to the non-obfs key "x_padding".
func normalizedXPaddingKey(key string) string {
	if strings.TrimSpace(key) != "" {
		return strings.TrimSpace(key)
	}
	return "x_padding"
}

func (c *Client) sessionPlacement() string {
	return normalizedSessionPlacement(c.options.SessionIDPlacement)
}

func (c *Client) seqPlacement() string {
	return normalizedSeqPlacement(c.options.SeqPlacement)
}

func (c *Client) uplinkDataPlacement() string {
	return normalizedUplinkDataPlacement(c.options.UplinkDataPlacement)
}

func (c *Client) sessionKey() string {
	return normalizedSessionKey(c.sessionPlacement(), c.options.SessionIDKey)
}

func (c *Client) seqKey() string {
	return normalizedSeqKey(c.seqPlacement(), c.options.SeqKey)
}

func (c *Client) xPaddingPlacement() string {
	return normalizedXPaddingPlacement(c.options.XPaddingPlacement)
}

func (c *Client) xPaddingKey() string {
	return normalizedXPaddingKey(c.options.XPaddingKey)
}

// validatePlacements rejects placement / obfs values Xray has no meaning
// for. Xray defines no default uplink-data key and no default padding
// header name, so a header / cookie uplink placement without a key and
// a header / queryInHeader padding placement without a header name are
// errors rather than requests sent with an empty name.
func validatePlacements(options option.V2RayXHTTPOptions) error {
	switch p := normalizedSessionPlacement(options.SessionIDPlacement); p {
	case placementPath, placementQuery, placementHeader, placementCookie:
	default:
		return E.New("xhttp: invalid session_id_placement: " + options.SessionIDPlacement)
	}
	switch p := normalizedSeqPlacement(options.SeqPlacement); p {
	case placementPath, placementQuery, placementHeader, placementCookie:
	default:
		return E.New("xhttp: invalid seq_placement: " + options.SeqPlacement)
	}
	uplinkPlacement := normalizedUplinkDataPlacement(options.UplinkDataPlacement)
	switch uplinkPlacement {
	case placementBody, placementHeader, placementCookie, placementAuto:
	default:
		return E.New("xhttp: invalid uplink_data_placement: " + options.UplinkDataPlacement)
	}
	if (uplinkPlacement == placementHeader || uplinkPlacement == placementCookie) &&
		strings.TrimSpace(options.UplinkDataKey) == "" {
		return E.New("xhttp: uplink_data_key must be set when uplink_data_placement is " + uplinkPlacement)
	}
	// A key with spaces or other non-token characters passes NewClient
	// but is rejected by net/http when the header/cookie is written
	// out, after the packet writer already retried 3 times. Reject it
	// up front; the charset is the HTTP token set (RFC 9110).
	if (uplinkPlacement == placementHeader || uplinkPlacement == placementCookie) &&
		!isHTTPMethodToken(strings.TrimSpace(options.UplinkDataKey)) {
		return E.New("xhttp: invalid uplink_data_key (must be an HTTP token): " + options.UplinkDataKey)
	}
	if options.XPaddingObfsMode {
		paddingPlacement := normalizedXPaddingPlacement(options.XPaddingPlacement)
		switch paddingPlacement {
		case placementQuery, placementHeader, placementCookie, placementQueryInHeader:
		default:
			return E.New("xhttp: invalid x_padding_placement: " + options.XPaddingPlacement)
		}
		if (paddingPlacement == placementHeader || paddingPlacement == placementQueryInHeader) &&
			strings.TrimSpace(options.XPaddingHeader) == "" {
			return E.New("xhttp: x_padding_header must be set when x_padding_placement is " + paddingPlacement)
		}
		switch m := strings.TrimSpace(options.XPaddingMethod); m {
		case "", paddingMethodRepeatX, paddingMethodTokenish:
		default:
			return E.New("xhttp: invalid x_padding_method: " + options.XPaddingMethod)
		}
	}
	return nil
}

// isHTTPMethodToken reports whether s is a valid HTTP method token
// (RFC 9110 section 5.1: only tchar characters).
func isHTTPMethodToken(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' ||
			c == '!' || c == '#' || c == '$' || c == '%' || c == '&' || c == '\'' ||
			c == '*' || c == '+' || c == '-' || c == '.' || c == '^' || c == '_' ||
			c == '`' || c == '|' || c == '~' {
			continue
		}
		return false
	}
	return true
}

// uplinkHTTPMethod returns the upload HTTP method for this client: the
// configured method (normalized and validated in NewClient), or POST for
// a zero-value Client built directly in tests.
func (c *Client) uplinkHTTPMethod() string {
	if c.uplinkMethod == "" {
		return http.MethodPost
	}
	return c.uplinkMethod
}

// Close closes both pools (main and download): their maintainer
// goroutines stop, entries are dropped with warm cleared, and idle
// connections are released. It is idempotent.
//
// Close must NOT be terminal while the outbound ctx is alive: sing-box
// calls InterfaceUpdated -> transport.Close() on every network switch
// (protocol/vless/outbound.go) and keeps dialing on the SAME Client
// afterwards — upstream v2rayhttp.Close() only resets the transport for
// exactly this reason. An earlier implementation cancelled the client
// context and closed both pools behind closeOnce, so after the first
// switch every later dial failed "transport pool closed or exhausted"
// forever while DialContext kept being called (verified on device
// 2026-12-09 02:44:43: 185 errors, zero recovery until a manual VPN
// restart). So pool.Close is a reset: the next pick revives the pool
// with fresh entries on the new interface. The terminal signal is the
// outbound ctx — both pools are bound to it, their maintainers exit
// when it is done, and no pick revives a pool after that, so an
// outbound removed without a final Close no longer leaks maintainer
// goroutines probing every 30 s. In-flight requests are not aborted
// here; they fail naturally at the TCP level and are retried by fresh
// dials.
func (c *Client) Close() error {
	if c.httpClient != nil {
		c.httpClient.Close()
	}
	if c.downloadPool != nil {
		c.downloadPool.Close()
	}
	return nil
}

// sessionURL joins the session id (and optional sequence number) onto the base
// request path, mirroring the Xray SplitHTTP URL layout.
//
// Xray normalises the configured path to a trailing-slash form
// (config:/mubox/) and validates every request against it. For stream-one
// there is no session id or sequence, so the request must target the base
// path with its trailing slash (/mubox/), exactly as the Xray client does.
// Without it the server rejects every request with
// "failed to validate path, request:/mubox, config:/mubox/" and the
// connection never reaches VLESS (verified on device 2026-12-08).
//
// Only the path placement appends values to the URL here (Xray
// ApplyMetaToRequest): a session / seq carried in query, header or
// cookie is applied to the built request by applySessionMeta instead.
// When neither value is path-placed the base path is left exactly as
// configured — Xray's GetNormalizedPath only adds a trailing slash
// when a value is path-placed, so "/stream" stays "/stream" when both
// placements are off path (config_test.go).
func (c *Client) sessionURL(sessionID string, seq int64, withSeq bool) string {
	return c.sessionURLOn(c.requestURL, c.requestURL.Path, sessionID, seq, withSeq)
}

// downloadSessionURL is sessionURLOn over the download side's base URL,
// so a separate download server gets its own session URL.
func (c *Client) downloadSessionURL(basePath, sessionID string, seq int64, withSeq bool) string {
	return c.sessionURLOn(c.downloadURL, basePath, sessionID, seq, withSeq)
}

func (c *Client) sessionURLOn(base url.URL, basePath, sessionID string, seq int64, withSeq bool) string {
	path := basePath
	if sessionID != "" && c.sessionPlacement() == placementPath {
		path = appendToPath(path, sessionID)
	}
	if withSeq && c.seqPlacement() == placementPath {
		path = appendToPath(path, formatSeq(seq))
	}
	if sessionID == "" && !withSeq && !strings.HasSuffix(path, "/") {
		// stream-one: no session id / sequence, keep the trailing slash.
		path += "/"
	}
	u := base
	u.Path = path
	return u.String()
}

// appendToPath appends value to path as one more segment (Xray
// config.go appendToPath).
func appendToPath(path, value string) string {
	if strings.HasSuffix(path, "/") {
		return path + value
	}
	return path + "/" + value
}

// applySessionMeta carries the session id and sequence number in the
// query / header / cookie placements (Xray ApplyMetaToRequest). It runs
// after applyPadding in buildRequestWithMeta, matching Xray's order
// (FillStreamRequest / FillPacketRequest pad first, then apply meta),
// so a queryInHeader Referer never picks up the session values. The
// path placement is already in the URL (sessionURLOn) and is skipped
// here.
func (c *Client) applySessionMeta(request *http.Request, sessionID, seqStr string, withSeq bool) {
	if sessionID != "" {
		switch c.sessionPlacement() {
		case placementQuery:
			q := request.URL.Query()
			q.Set(c.sessionKey(), sessionID)
			request.URL.RawQuery = q.Encode()
		case placementHeader:
			request.Header.Set(c.sessionKey(), sessionID)
		case placementCookie:
			request.AddCookie(&http.Cookie{Name: c.sessionKey(), Value: sessionID})
		}
	}
	if withSeq {
		switch c.seqPlacement() {
		case placementQuery:
			q := request.URL.Query()
			q.Set(c.seqKey(), seqStr)
			request.URL.RawQuery = q.Encode()
		case placementHeader:
			request.Header.Set(c.seqKey(), seqStr)
		case placementCookie:
			request.AddCookie(&http.Cookie{Name: c.seqKey(), Value: seqStr})
		}
	}
}

// randomPaddingString returns a random alphanumeric string of the given
// length, used as the x_padding query value.
func randomPaddingString(length int) string {
	if length <= 0 {
		return ""
	}
	out := make([]byte, length)
	for i := range out {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(len(paddingAlphabet))))
		if err != nil {
			out[i] = paddingAlphabet[0]
			continue
		}
		out[i] = paddingAlphabet[n.Int64()]
	}
	return string(out)
}

// applyPadding adds the XHTTP header padding. Without obfs mode it is
// the existing behaviour: a Referer header whose value is the request
// URL with an x_padding query parameter of a random alphanumeric string
// of a length taken from the configured range (Xray default 100-1000).
// A user-supplied Referer header is never overwritten.
//
// With XPaddingObfsMode on (Xray ApplyXPaddingToRequest) the padding is
// generated with XPaddingMethod (repeat-x by default, tokenish per
// xpadding.go) and placed per XPaddingPlacement / XPaddingKey /
// XPaddingHeader: as a query parameter, a header value, a cookie, or a
// query parameter embedded in a header URL (queryInHeader, Xray's
// ApplyXPaddingToHeader: the whole RawQuery is replaced by
// "key=value", exactly as Xray does).
func (c *Client) applyPadding(request *http.Request) {
	if c.padding.max <= 0 {
		return
	}
	length := c.padding.random()
	if length <= 0 {
		return
	}
	if !c.options.XPaddingObfsMode {
		if request.Header.Get("Referer") != "" {
			return
		}
		padded := *request.URL
		query := padded.Query()
		query.Set("x_padding", randomPaddingString(length))
		padded.RawQuery = query.Encode()
		request.Header.Set("Referer", padded.String())
		return
	}
	value := generatePadding(c.options.XPaddingMethod, length)
	if value == "" {
		return
	}
	placement := c.xPaddingPlacement()
	key := c.xPaddingKey()
	switch placement {
	case placementQuery:
		q := request.URL.Query()
		q.Set(key, value)
		request.URL.RawQuery = q.Encode()
	case placementHeader:
		request.Header.Set(c.options.XPaddingHeader, value)
	case placementCookie:
		request.AddCookie(&http.Cookie{Name: key, Value: value, Path: "/"})
	case placementQueryInHeader:
		padded := *request.URL
		padded.RawQuery = key + "=" + value
		request.Header.Set(c.options.XPaddingHeader, padded.String())
	}
}

// buildRequest creates an HTTP request with the shared headers and Host set.
// body may be nil for requests without a payload. isDownload marks the
// download (GET) stream so the SSE accept header can be applied there.
//
// The option flags are consumed here, not just stored:
//   - NoGRPCHeader: Xray sets Content-Type: application/grpc on every request
//     that carries a body (stream-one / stream-up). When the flag is set the
//     disguise is suppressed. A user-supplied Content-Type is never replaced.
//   - NoSSEHeader: primarily a server-side option (it controls the download
//     Content-Type: text/event-stream). Client-side it controls whether the
//     download GET advertises Accept: text/event-stream.
//   - XPaddingBytes: parsed at construction into a length range; the Referer
//     padding is applied by applyPadding.
func (c *Client) buildRequest(method, rawURL string, body io.Reader, isDownload bool) (*http.Request, error) {
	return c.buildRequestWith(method, rawURL, body, isDownload, c.headers)
}

// buildRequestWith is buildRequest with an explicit base header set, so the
// stream-up download side can use DownloadSettings.Headers when present.
func (c *Client) buildRequestWith(method, rawURL string, body io.Reader, isDownload bool, baseHeaders http.Header) (*http.Request, error) {
	return c.buildRequestWithMeta(method, rawURL, body, isDownload, baseHeaders, c.host, "", "", false)
}

// buildRequestWithMeta is buildRequestWith plus the session meta: the
// Host header (the download side uses its own host) and the session id
// / sequence number for the query / header / cookie placements
// (applySessionMeta; the path placement is already in rawURL). Padding
// runs before the meta, matching Xray's Fill*Request order.
func (c *Client) buildRequestWithMeta(method, rawURL string, body io.Reader, isDownload bool, baseHeaders http.Header, host, sessionID, seqStr string, withSeq bool) (*http.Request, error) {
	// http.NewRequest is used (instead of a literal &http.Request) so
	// ContentLength is set correctly for sized bodies; a streaming body
	// (io.Pipe) keeps an unknown length and is sent chunked / streamed.
	// Packet-up POSTs wrap their payload in progressReader, which hides
	// the size from NewRequest, so postPacket sets ContentLength (and
	// GetBody) explicitly after building the request.
	request, err := http.NewRequest(method, rawURL, body)
	if err != nil {
		return nil, E.Cause(err, "parse xhttp session url")
	}
	request.Header = baseHeaders.Clone()
	request.Host = host
	if body != nil {
		if !c.options.NoGRPCHeader && request.Header.Get("Content-Type") == "" {
			request.Header.Set("Content-Type", "application/grpc")
		}
	}
	if isDownload && !c.options.NoSSEHeader && request.Header.Get("Accept") == "" {
		request.Header.Set("Accept", "text/event-stream")
	}
	c.applyDefaultBrowserHeaders(request)
	c.applyPadding(request)
	c.applySessionMeta(request, sessionID, seqStr, withSeq)
	return request, nil
}

// applyDefaultBrowserHeaders adds Xray-equivalent default browser headers
// (mirroring Xray's TryDefaultHeadersWith "fetch") when the user hasn't
// supplied them, so XHTTP requests look like a real Chrome fetch instead of
// a bare tunnel. It never overwrites a user-supplied header, and it
// preserves the download Accept: text/event-stream set above (Accept is
// only set to */* when still empty).
//
// The Chrome version and Sec-CH-UA are generated per Client (browser.go,
// mirroring Xray's browser.go): the major version is derived from the
// calendar and the GREASE brand is randomised, so the headers neither age
// like a hardcoded version nor present one fixed fingerprint.
func (c *Client) applyDefaultBrowserHeaders(request *http.Request) {
	ua, uach := c.browserHeaders()
	setIfAbsent := func(key, value string) {
		if request.Header.Get(key) == "" {
			request.Header.Set(key, value)
		}
	}
	setIfAbsent("User-Agent", ua)
	setIfAbsent("Accept", "*/*")
	setIfAbsent("Accept-Language", "en-US,en;q=0.9")
	setIfAbsent("Sec-CH-UA", uach)
	setIfAbsent("Sec-CH-UA-Mobile", "?0")
	setIfAbsent("Sec-CH-UA-Platform", `"Windows"`)
	setIfAbsent("Sec-Fetch-Dest", "empty")
	setIfAbsent("Sec-Fetch-Mode", "cors")
	setIfAbsent("Sec-Fetch-Site", "same-origin")
	setIfAbsent("Priority", "u=1, i")
	setIfAbsent("Cache-Control", "no-cache")
	setIfAbsent("Pragma", "no-cache")
	setIfAbsent("DNT", "1")
}

// Packet POST bounds. The stall watchdog is the real bound; the
// absolute cap only stops a trickling-but-never-finishing attempt.
const (
	// packetStallTimeout: no upload-body consumption for this long
	// after the connection is established means a dead/saturated link.
	packetStallTimeout = 15 * time.Second
	// packetConnectGrace: before GotConn / first body read, a cold
	// chain handshake (airport front + Reality/TLS) may legitimately
	// take far longer than the stall timeout; only past this grace is
	// the attempt treated as stalled.
	packetConnectGrace = 45 * time.Second
	// packetHeaderAfterEOFTimeout: once the transport has consumed the
	// whole body, the server may still delay its response while the
	// packet waits in the reorder buffer or the destination drains.
	// That wait gets its own generous bound instead of inheriting the
	// 15 s stall timeout (which used to kill fully-uploaded packets
	// and re-send them under the same seq).
	packetHeaderAfterEOFTimeout = 60 * time.Second
)

var (
	errPacketStall           = errors.New("xhttp: packet upload stalled (no progress)")
	errPacketAbsoluteTimeout = errors.New("xhttp: packet upload absolute timeout")
)

// postPacket sends one packet-up upload POST for the given sequence number and
// discards the (empty) response body. A non-200 status or a transport error
// is returned so the packet writer can retry instead of dropping the packet.
// Attempts are bounded by a progress watchdog (see the constants above)
// plus a 5-minute absolute cap, not a fixed duration: a slow but
// progressing upload must not be killed. A watchdog/absolute cancel
// retires the pool entry it ran on — without that, the cancelled
// request context masked the dead entry from the pool's broken-entry
// accounting and the entry kept receiving its round-robin share of
// packets, each stalling a full watchdog period (head-of-line seq
// blocking on the server).
//
// The payload placement follows Xray's FillPacketRequest: "body" (and
// "auto", which Xray treats as body) sends the payload as the request
// body; "header" / "cookie" send it base64url-encoded in chunked
// headers "<key>-<i>" / cookies "<key>_<i>" with no request body
// (Xray GetRequestHeaderWithPayload / GetRequestCookiesWithPayload;
// chunk sizes are Xray's defaults, 3-4 KB per header, 2-3 KB per
// cookie). Header / cookie placement only exists for packet-up, and
// postPacket is only called from the packet-up path.
func (c *Client) postPacket(ctx context.Context, sessionID string, seq int64, payload []byte) error {
	start := time.Now()
	placement := c.uplinkDataPlacement()
	// Header/cookie placement has no body to count progress on; scale
	// its bound by payload size at a pessimistic 32 KiB/s floor.
	absolute := 5 * time.Minute
	if placement == placementHeader || placement == placementCookie {
		absolute = 10*time.Second + time.Duration(len(payload)/(32<<10))*time.Second
	}
	reqCtx, cancelCause := context.WithCancelCause(ctx)
	defer cancelCause(nil)
	absoluteTimer := time.AfterFunc(absolute, func() { cancelCause(errPacketAbsoluteTimeout) })
	defer absoluteTimer.Stop()
	var body io.Reader
	var progress *progressReader
	if placement == placementHeader || placement == placementCookie {
		body = nil
	} else {
		progress = &progressReader{reader: bytes.NewReader(payload)}
		body = progress
		go stallWatchdog(reqCtx, func() { cancelCause(errPacketStall) }, progress)
	}
	request, err := c.buildRequestWithMeta(c.uplinkHTTPMethod(), c.sessionURL(sessionID, seq, true), body, false, c.headers, c.host, sessionID, formatSeq(seq), true)
	if err != nil {
		return err
	}
	if placement == placementHeader || placement == placementCookie {
		c.applyUplinkPayload(request, payload, placement)
	} else {
		// progressReader hides the payload size from http.NewRequest,
		// which would otherwise send the POST with unknown length
		// (chunked / no content-length). Restore the exact length the
		// plain *bytes.Reader used to produce, plus GetBody so the
		// transport can replay the body on a fresh stream if needed.
		request.ContentLength = int64(len(payload))
		request.GetBody = func() (io.ReadCloser, error) {
			return io.NopCloser(bytes.NewReader(payload)), nil
		}
		trace := &httptrace.ClientTrace{
			GotConn: func(httptrace.GotConnInfo) { progress.markConnected() },
		}
		reqCtx = httptrace.WithClientTrace(reqCtx, trace)
	}
	request = request.WithContext(reqCtx)
	resp, entry, err := c.httpClient.DoWithHeaderTimeout(request, packetPostHeaderTimeout)
	if err != nil {
		// Our own watchdog/absolute cancel (not the caller's ctx):
		// the entry is dead or saturated — retire it so the retry and
		// later packets land on a sibling, and report the real cause
		// instead of a bare context.Canceled.
		if cause := context.Cause(reqCtx); ctx.Err() == nil &&
			(errors.Is(cause, errPacketStall) || errors.Is(cause, errPacketAbsoluteTimeout)) {
			c.httpClient.markBrokenEntry(entry)
			entryID := -1
			if entry != nil {
				entryID = entry.id
			}
			log.DebugContext(ctx, "xhttp: packet post watchdog cancel, seq: ", seq, ", bytes: ", len(payload), ", entry: ", entryID, ", duration: ", time.Since(start), ", cause: ", cause)
			return cause
		}
		return E.Cause(err, "xhttp upload packet")
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		log.DebugContext(ctx, "xhttp: packet post status, seq: ", seq, ", bytes: ", len(payload), ", entry: ", entry.id, ", duration: ", time.Since(start), ", status: ", resp.Status)
		return &packetStatusError{status: resp.StatusCode, text: resp.Status}
	}
	log.DebugContext(ctx, "xhttp: packet post finish, seq: ", seq, ", bytes: ", len(payload), ", entry: ", entry.id, ", duration: ", time.Since(start))
	return nil
}

// progressReader tracks transport consumption of a packet body for the
// stall watchdog: when consumption started (GotConn or first Read),
// the last byte movement, and body EOF. EOF is the phase change the
// old watchdog missed: after EOF there is no more progress to measure,
// and the wait for response headers is a different bound.
type progressReader struct {
	reader       io.Reader
	lastProgress atomic.Int64
	started      atomic.Bool
	eof          atomic.Bool
	eofAt        atomic.Int64
}

func (r *progressReader) markConnected() {
	r.lastProgress.Store(time.Now().UnixNano())
	r.started.Store(true)
}

func (r *progressReader) Read(p []byte) (int, error) {
	n, err := r.reader.Read(p)
	if n > 0 {
		r.lastProgress.Store(time.Now().UnixNano())
		r.started.Store(true)
	}
	if err == io.EOF {
		r.eofAt.Store(time.Now().UnixNano())
		r.eof.Store(true)
	}
	return n, err
}

// stallWatchdog cancels the request when the upload truly stalls:
// no connection/first-read within the connect grace, no body
// consumption for the stall timeout once started, or no response
// headers within the after-EOF grace. A slow but progressing upload
// is never cancelled merely for being slow.
func stallWatchdog(ctx context.Context, cancel func(), progress *progressReader) {
	stallWatchdogWithTimeouts(ctx, cancel, progress, packetConnectGrace, packetStallTimeout, packetHeaderAfterEOFTimeout)
}

func stallWatchdogWithTimeouts(ctx context.Context, cancel func(), progress *progressReader, connectGrace, stallTimeout, headerGrace time.Duration) {
	start := time.Now()
	// Tick at most once a second in production (dozens of concurrent
	// packet watchdogs must not become a wakeup source); scale down
	// only when a caller passes sub-second bounds (tests).
	interval := time.Second
	for _, bound := range []time.Duration{connectGrace, stallTimeout, headerGrace} {
		if bound/4 < interval {
			interval = bound / 4
		}
	}
	if interval < 5*time.Millisecond {
		interval = 5 * time.Millisecond
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			switch {
			case progress.eof.Load():
				if now.UnixNano()-progress.eofAt.Load() > int64(headerGrace) {
					cancel()
					return
				}
			case !progress.started.Load():
				if now.Sub(start) > connectGrace {
					cancel()
					return
				}
			default:
				if now.UnixNano()-progress.lastProgress.Load() > int64(stallTimeout) {
					cancel()
					return
				}
			}
		}
	}
}

// applyUplinkPayload carries a packet-up payload in chunked headers or
// cookies (Xray GetRequestHeaderWithPayload /
// GetRequestCookiesWithPayload). The payload is base64url-encoded
// without padding and split into chunks; the header names are
// "<key>-<i>", the cookie names "<key>_<i>".
func (c *Client) applyUplinkPayload(request *http.Request, payload []byte, placement string) {
	encoded := base64.RawURLEncoding.EncodeToString(payload)
	key := strings.TrimSpace(c.options.UplinkDataKey)
	if key == "" || encoded == "" {
		return
	}
	switch placement {
	case placementHeader:
		for i := 0; len(encoded) > 0; i++ {
			chunkSize := intRange{3000, 4000}.random()
			if chunkSize > len(encoded) {
				chunkSize = len(encoded)
			}
			request.Header.Set(fmt.Sprintf("%s-%d", key, i), encoded[:chunkSize])
			encoded = encoded[chunkSize:]
		}
	case placementCookie:
		for i := 0; len(encoded) > 0; i++ {
			chunkSize := intRange{2048, 3072}.random()
			if chunkSize > len(encoded) {
				chunkSize = len(encoded)
			}
			request.AddCookie(&http.Cookie{Name: fmt.Sprintf("%s_%d", key, i), Value: encoded[:chunkSize]})
			encoded = encoded[chunkSize:]
		}
	}
}

