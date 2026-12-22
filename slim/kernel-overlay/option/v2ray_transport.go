// XHTTP transport overlay, part of MuBox-Slim.
// If you reuse this code, attribution to MuBox-Slim is required.
// https://github.com/smallmu1022-pixel/MuBox-Slim
// Design references Xray's XHTTP implementation (Apache-2.0).

package option

import (
	"reflect"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/schema"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/common/json/badjson"
	"github.com/sagernet/sing/common/json/badoption"
)

type _V2RayTransportOptions struct {
	Type               string                  `json:"type" enum:"http,ws,quic,grpc,httpupgrade,xhttp"`
	HTTPOptions        V2RayHTTPOptions        `json:"-"`
	WebsocketOptions   V2RayWebsocketOptions   `json:"-"`
	QUICOptions        V2RayQUICOptions        `json:"-"`
	GRPCOptions        V2RayGRPCOptions        `json:"-"`
	HTTPUpgradeOptions V2RayHTTPUpgradeOptions `json:"-"`
	XHTTPOptions       V2RayXHTTPOptions       `json:"-"`
}

type V2RayTransportOptions _V2RayTransportOptions

func (o V2RayTransportOptions) MarshalJSON() ([]byte, error) {
	var v any
	switch o.Type {
	case C.V2RayTransportTypeHTTP:
		v = o.HTTPOptions
	case C.V2RayTransportTypeWebsocket:
		v = o.WebsocketOptions
	case C.V2RayTransportTypeQUIC:
		v = o.QUICOptions
	case C.V2RayTransportTypeGRPC:
		v = o.GRPCOptions
	case C.V2RayTransportTypeHTTPUpgrade:
		v = o.HTTPUpgradeOptions
	case C.V2RayTransportTypeXHTTP:
		v = o.XHTTPOptions
	case "":
		return nil, E.New("missing transport type")
	default:
		return nil, E.New("unknown transport type: " + o.Type)
	}
	return badjson.MarshallObjects(_V2RayTransportOptions(o), v)
}

func (o *V2RayTransportOptions) UnmarshalJSON(bytes []byte) error {
	err := json.Unmarshal(bytes, (*_V2RayTransportOptions)(o))
	if err != nil {
		return err
	}
	var v any
	switch o.Type {
	case C.V2RayTransportTypeHTTP:
		v = &o.HTTPOptions
	case C.V2RayTransportTypeWebsocket:
		v = &o.WebsocketOptions
	case C.V2RayTransportTypeQUIC:
		v = &o.QUICOptions
	case C.V2RayTransportTypeGRPC:
		v = &o.GRPCOptions
	case C.V2RayTransportTypeHTTPUpgrade:
		v = &o.HTTPUpgradeOptions
	case C.V2RayTransportTypeXHTTP:
		v = &o.XHTTPOptions
	default:
		return E.New("unknown transport type: " + o.Type)
	}
	err = badjson.UnmarshallExcluded(bytes, (*_V2RayTransportOptions)(o), v)
	if err != nil {
		return err
	}
	return nil
}

func (o V2RayTransportOptions) DescribeSchema(builder schema.Builder) (*schema.Node, error) {
	return builder.Define("V2RayTransport", func() (*schema.Node, error) {
		return schema.DiscriminatedUnion(builder, "type", true, []schema.UnionVariant{
			{Value: C.V2RayTransportTypeHTTP, StructType: reflect.TypeFor[V2RayHTTPOptions]()},
			{Value: C.V2RayTransportTypeWebsocket, StructType: reflect.TypeFor[V2RayWebsocketOptions]()},
			{Value: C.V2RayTransportTypeQUIC, StructType: reflect.TypeFor[V2RayQUICOptions]()},
			{Value: C.V2RayTransportTypeGRPC, StructType: reflect.TypeFor[V2RayGRPCOptions]()},
			{Value: C.V2RayTransportTypeHTTPUpgrade, StructType: reflect.TypeFor[V2RayHTTPUpgradeOptions]()},
			{Value: C.V2RayTransportTypeXHTTP, StructType: reflect.TypeFor[V2RayXHTTPOptions]()},
		}, nil)
	})
}

type V2RayHTTPOptions struct {
	Host        badoption.Listable[string] `json:"host,omitempty"`
	Path        string                     `json:"path,omitempty"`
	Method      string                     `json:"method,omitempty"`
	Headers     badoption.HTTPHeader       `json:"headers,omitempty"`
	IdleTimeout badoption.Duration         `json:"idle_timeout,omitempty"`
	PingTimeout badoption.Duration         `json:"ping_timeout,omitempty"`
}

type V2RayWebsocketOptions struct {
	Path                string               `json:"path,omitempty"`
	Headers             badoption.HTTPHeader `json:"headers,omitempty"`
	MaxEarlyData        uint32               `json:"max_early_data,omitempty"`
	EarlyDataHeaderName string               `json:"early_data_header_name,omitempty"`
}

type V2RayQUICOptions struct{}

type V2RayGRPCOptions struct {
	ServiceName         string             `json:"service_name,omitempty"`
	IdleTimeout         badoption.Duration `json:"idle_timeout,omitempty"`
	PingTimeout         badoption.Duration `json:"ping_timeout,omitempty"`
	PermitWithoutStream bool               `json:"permit_without_stream,omitempty"`
	ForceLite           bool               `json:"-"` // for test
}

type V2RayHTTPUpgradeOptions struct {
	Host    string               `json:"host,omitempty"`
	Path    string               `json:"path,omitempty"`
	Headers badoption.HTTPHeader `json:"headers,omitempty"`
}

// V2RayXHTTPOptions carries the XHTTP / SplitHTTP client transport settings.
//
// Field names match the JSON emitted by the MuBox App layer (see
// TransportConfig in app/src/main/java/com/mubox/app/model/SingBoxTransportConfig.kt).
// The App normalizes "splithttp" to "xhttp" before serialization, so the
// kernel only ever sees type "xhttp".
type V2RayXHTTPOptions struct {
	Host badoption.Listable[string] `json:"host,omitempty"`
	Path string                     `json:"path,omitempty"`
	// Mode is one of "packet-up", "stream-up", "stream-one".
	// Empty or "auto" is resolved by effectiveMode: an explicit mode
	// always wins; auto always means packet-up, including REALITY
	// with a download-settings block (a deliberate deviation from
	// Xray / mihomo, where that combination means stream-up, so the
	// packet-up upload fixes keep applying with a download split).
	Mode string `json:"mode,omitempty"`
	// Headers are forwarded verbatim to every outbound HTTP request.
	Headers badoption.HTTPHeader `json:"headers,omitempty"`
	// SCMaxEachPostBytes caps the payload size of a single upload POST in
	// packet-up mode. Zero means the transport default applies.
	SCMaxEachPostBytes uint32 `json:"sc_max_each_post_bytes,omitempty"`
	// SCMinPostsIntervalMs spaces consecutive upload POSTs by at least this
	// many milliseconds.
	SCMinPostsIntervalMs uint32 `json:"sc_min_posts_interval_ms,omitempty"`
	// SCMaxBufferedPosts limits the number of upload requests queued while the
	// server download stream is busy.
	SCMaxBufferedPosts uint32 `json:"sc_max_buffered_posts,omitempty"`
	// XPaddingBytes is a range string such as "100-200" used to pad request
	// bodies; it is recorded for parity with the App config and consumed by
	// the padding path in the client transport.
	XPaddingBytes string `json:"x_padding_bytes,omitempty"`
	// NoGRPCHeader disables the gRPC-style headers normally attached to the
	// XHTTP session requests.
	NoGRPCHeader bool `json:"no_grpc_header,omitempty"`
	// NoSSEHeader disables the SSE response header expectation on the
	// download stream.
	NoSSEHeader bool `json:"no_sse_header,omitempty"`
	// DownloadSettings carries an independent download-side transport
	// config (Xray downloadSettings, a full StreamConfig there; here
	// path + headers plus an optional separate server and its own TLS
	// / Reality config, see V2RayXHTTPDownloadSettings).
	// When present, the download stream opens through a separate
	// client built from it (packet-up and stream-up alike); auto mode
	// still resolves to packet-up. Absent, the download shares the
	// main client as before.
	DownloadSettings *V2RayXHTTPDownloadSettings `json:"download_settings,omitempty"`
	// SCStreamUpServerSecs is the server-side stream-up keepalive padding
	// interval range (Xray default "20-80"). It is a server-only setting:
	// the Xray server sends xPaddingBytes of padding every N seconds to
	// keep an idle stream-up download alive; the client only records and
	// validates it. The keepalive itself is triggered by the Referer
	// padding this client already sends on every request.
	SCStreamUpServerSecs string `json:"sc_stream_up_server_secs,omitempty"`
	// UplinkHTTPMethod is the HTTP method used for upload requests
	// (packet-up POSTs and the stream-one / stream-up upload stream),
	// mirroring Xray's uplink_http_method (GetNormalizedUplinkHTTPMethod).
	// Empty means POST. Xray allows GET only in packet-up mode; any
	// non-POST method with another mode is rejected in NewClient.
	UplinkHTTPMethod string `json:"uplink_http_method,omitempty"`
	// SessionIDTable names a predefined character table for generated
	// session ids (Xray session_id_table: ALPHABET / Alphabet / BASE36 /
	// Base62 / HEX / alphabet / base36 / hex / number). Empty means the
	// default UUID v4 session id.
	SessionIDTable string `json:"session_id_table,omitempty"`
	// SessionIDLength is the length of a generated session id when
	// SessionIDTable is set. Zero means the default UUID v4 session id.
	// Setting one of SessionIDTable / SessionIDLength without the other
	// is rejected in NewClient instead of silently falling back.
	SessionIDLength int `json:"session_id_length,omitempty"`
	// HKeepAlivePeriod is the H2 idle-connection health-check interval in
	// seconds (Xray xmux h_keep_alive_period). 0 means the default 45 s,
	// a negative value disables the H2 ping, a positive value is used
	// as-is. It only affects the H2 transport; the H1 branches are
	// untouched.
	HKeepAlivePeriod int `json:"h_keep_alive_period,omitempty"`
	// SessionIDPlacement controls where the session id is carried
	// (Xray session_id_placement, proto sessionIDPlacement): "path",
	// "query", "header" or "cookie". Empty means "path" (the existing
	// behaviour). The key defaults to "X-Session" for header and
	// "x_session" for query / cookie (Xray GetNormalizedSessionKey).
	SessionIDPlacement string `json:"session_id_placement,omitempty"`
	// SessionIDKey overrides the session-id key for the query / header /
	// cookie placements. Empty means the Xray default for the placement.
	SessionIDKey string `json:"session_id_key,omitempty"`
	// SeqPlacement controls where the packet-up sequence number is
	// carried (Xray seq_placement, proto seqPlacement): "path",
	// "query", "header" or "cookie". Empty means "path". The key
	// defaults to "X-Seq" for header and "x_seq" for query / cookie.
	SeqPlacement string `json:"seq_placement,omitempty"`
	// SeqKey overrides the sequence-number key for the query / header /
	// cookie placements. Empty means the Xray default for the placement.
	SeqKey string `json:"seq_key,omitempty"`
	// UplinkDataPlacement controls where packet-up payloads are carried
	// (Xray uplink_data_placement, proto uplinkDataPlacement): "body",
	// "header", "cookie" or "auto". Empty means "body" (the existing
	// behaviour); "auto" behaves as "body" (Xray FillPacketRequest).
	// Header / cookie only apply to packet-up (Xray rule); other modes
	// ignore this field. Unlike session / seq, Xray defines no default
	// key here, so a header / cookie placement with an empty
	// UplinkDataKey is rejected in NewClient.
	UplinkDataPlacement string `json:"uplink_data_placement,omitempty"`
	// UplinkDataKey is the base key for header / cookie uplink data
	// (Xray uplink_data_key, proto uplinkDataKey): payload chunks are
	// sent as headers "<key>-<i>" or cookies "<key>_<i>".
	UplinkDataKey string `json:"uplink_data_key,omitempty"`
	// XPaddingObfsMode switches padding to Xray's obfs mode (proto
	// xPaddingObfsMode): the padding is generated with XPaddingMethod
	// and placed per XPaddingPlacement / XPaddingKey / XPaddingHeader
	// instead of the default Referer x_padding query parameter.
	// Empty (false) keeps the existing Referer mode.
	XPaddingObfsMode bool `json:"x_padding_obfs_mode,omitempty"`
	// XPaddingPlacement is the obfs-mode padding placement (Xray
	// xPaddingPlacement, proto xPaddingPlacement): "query", "header",
	// "cookie" or "queryInHeader". Empty with obfs mode on means
	// "query" (the padding is never silently dropped). Ignored unless
	// XPaddingObfsMode is set.
	XPaddingPlacement string `json:"x_padding_placement,omitempty"`
	// XPaddingKey is the obfs-mode padding key (Xray xPaddingKey, proto
	// xPaddingKey): the query parameter / cookie name, or the query key
	// embedded in the header URL for queryInHeader. Empty means
	// "x_padding".
	XPaddingKey string `json:"x_padding_key,omitempty"`
	// XPaddingHeader is the obfs-mode padding header name (Xray
	// xPaddingHeader, proto xPaddingHeader), used by the "header" and
	// "queryInHeader" placements. Required when the placement is
	// "header" or "queryInHeader" (no Xray default exists for it).
	XPaddingHeader string `json:"x_padding_header,omitempty"`
	// XPaddingMethod is the obfs-mode padding generation method (Xray
	// xPaddingMethod, proto xPaddingMethod): "repeat-x" or "tokenish".
	// Empty means "repeat-x" (the Xray default).
	XPaddingMethod string `json:"x_padding_method,omitempty"`
}

// V2RayXHTTPDownloadSettings is the download-side transport config for
// stream-up (see DownloadSettings above). It mirrors Xray's
// downloadSettings, which is a full StreamConfig (address / port /
// security / TLS / Reality settings plus the XHTTP settings below):
// with only Path / Headers set the download shares the main server and
// TLS identity; with Server set the download goes to another server,
// with its own TLS config when TLS is set (Enabled=false means plain
// HTTP to that server).
type V2RayXHTTPDownloadSettings struct {
	Path    string               `json:"path,omitempty"`
	Headers badoption.HTTPHeader `json:"headers,omitempty"`
	// Server is the download server host, optionally with a port
	// (for example "203.0.113.7:8443" or "cdn.example.com"). Empty
	// means the main server. When set without a port, ServerPort
	// applies, or 443 for a TLS download and 80 otherwise.
	Server string `json:"server,omitempty"`
	// ServerPort is the download server port when Server carries no
	// port. Zero means 443 for a TLS download and 80 otherwise.
	ServerPort int `json:"server_port,omitempty"`
	// TLS is the download side's own TLS / Reality config (sing-box
	// OutboundTLSOptions: enabled, server_name, insecure, alpn,
	// utls, reality). Nil means the download inherits the main
	// outbound's TLS config; Enabled=false means plain HTTP to the
	// download server. Reality requires uTLS: when Reality is enabled
	// but UTLS is absent, NewClient defaults it to the chrome
	// fingerprint instead of failing the dial.
	TLS *OutboundTLSOptions `json:"tls,omitempty"`
}
