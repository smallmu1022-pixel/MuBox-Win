// XHTTP transport overlay, part of MuBox-Slim.
// If you reuse this code, attribution to MuBox-Slim is required.
// https://github.com/smallmu1022-pixel/MuBox-Slim
// Design references Xray's XHTTP implementation (Apache-2.0).

package v2rayxhttp

import (
	"context"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/sagernet/sing-box/common/tls"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
)

func newTestClient(t *testing.T, opts option.V2RayXHTTPOptions) *Client {
	t.Helper()
	padding, err := parseIntRange(opts.XPaddingBytes, defaultPaddingRange)
	if err != nil {
		t.Fatalf("parse padding: %v", err)
	}
	u, err := url.Parse("https://example.com/mubox")
	if err != nil {
		t.Fatalf("parse url: %v", err)
	}
	return &Client{
		requestURL: *u,
		host:       "example.com",
		headers:    opts.Headers.Build(),
		mode:       ModePacketUp,
		options:    opts,
		padding:    padding,
	}
}

func TestEffectiveMode(t *testing.T) {
	cases := []struct {
		name              string
		mode              string
		hasReality        bool
		hasDownloadConfig bool
		want              string
	}{
		{"explicit stream-one wins", "stream-one", false, false, "stream-one"},
		{"explicit packet-up wins over reality", "packet-up", true, false, "packet-up"},
		{"explicit stream-up wins", "stream-up", false, false, "stream-up"},
		{"explicit stream-up wins with download", "stream-up", true, true, "stream-up"},
		{"empty no reality", "", false, false, "packet-up"},
		{"auto no reality", "auto", false, false, "packet-up"},
		{"auto reality no download", "auto", true, false, "packet-up"},
		{"empty reality no download", "", true, false, "packet-up"},
		// Auto must stay on packet-up even with REALITY + a download
		// leg, so the packet-up upload fixes keep applying when the
		// download split is configured (deviation from Xray / mihomo).
		{"auto reality with download", "auto", true, true, "packet-up"},
		{"empty reality with download", "", true, true, "packet-up"},
		{"auto download no reality", "auto", false, true, "packet-up"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := effectiveMode(tc.mode, tc.hasReality, tc.hasDownloadConfig); got != tc.want {
				t.Fatalf("effectiveMode(%q, %v, %v) = %q, want %q", tc.mode, tc.hasReality, tc.hasDownloadConfig, got, tc.want)
			}
		})
	}
}

func TestIsRealityConfig(t *testing.T) {
	if isRealityConfig(nil) {
		t.Fatal("nil config must not be reality")
	}
	if isRealityConfig(&tls.STDClientConfig{}) {
		t.Fatal("STD client config must not be reality")
	}
}

func TestParseIntRange(t *testing.T) {
	cases := []struct {
		in, fallback string
		wantMin      int
		wantMax      int
		wantErr      bool
	}{
		{"100-200", "100-1000", 100, 200, false},
		{"200", "100-1000", 200, 200, false},
		{"", "100-1000", 100, 1000, false},
		{"200-100", "100-1000", 0, 0, true},
		{"abc", "100-1000", 0, 0, true},
		{"1-2-3", "100-1000", 0, 0, true},
	}
	for _, tc := range cases {
		got, err := parseIntRange(tc.in, tc.fallback)
		if tc.wantErr {
			if err == nil {
				t.Fatalf("parseIntRange(%q) expected error", tc.in)
			}
			continue
		}
		if err != nil {
			t.Fatalf("parseIntRange(%q) unexpected error: %v", tc.in, err)
		}
		if got.min != tc.wantMin || got.max != tc.wantMax {
			t.Fatalf("parseIntRange(%q) = %+v, want min=%d max=%d", tc.in, got, tc.wantMin, tc.wantMax)
		}
	}
}

func TestBuildRequestHeadersAndGRPC(t *testing.T) {
	c := newTestClient(t, option.V2RayXHTTPOptions{})
	// Body present, NoGRPCHeader false: gRPC disguise must be set.
	req, err := c.buildRequest(http.MethodPost, "https://example.com/mubox/test-session-id", strings.NewReader("x"), false)
	if err != nil {
		t.Fatalf("buildRequest: %v", err)
	}
	if got := req.Header.Get("Content-Type"); got != "application/grpc" {
		t.Fatalf("Content-Type = %q, want application/grpc", got)
	}
	if got := req.Host; got != "example.com" {
		t.Fatalf("Host = %q, want example.com", got)
	}

	// NoGRPCHeader true: no gRPC disguise.
	c2 := newTestClient(t, option.V2RayXHTTPOptions{NoGRPCHeader: true})
	req2, err := c2.buildRequest(http.MethodPost, "https://example.com/mubox/test-session-id", strings.NewReader("x"), false)
	if err != nil {
		t.Fatalf("buildRequest: %v", err)
	}
	if got := req2.Header.Get("Content-Type"); got != "" {
		t.Fatalf("Content-Type = %q, want empty with NoGRPCHeader", got)
	}

	// User-supplied Content-Type is never replaced.
	c3 := newTestClient(t, option.V2RayXHTTPOptions{
		Headers: badoption.HTTPHeader{"Content-Type": {"application/octet-stream"}},
	})
	req3, err := c3.buildRequest(http.MethodPost, "https://example.com/mubox/test-session-id", strings.NewReader("x"), false)
	if err != nil {
		t.Fatalf("buildRequest: %v", err)
	}
	if got := req3.Header.Get("Content-Type"); got != "application/octet-stream" {
		t.Fatalf("Content-Type = %q, want user value preserved", got)
	}
}

func TestBuildRequestSSEAccept(t *testing.T) {
	c := newTestClient(t, option.V2RayXHTTPOptions{})
	req, err := c.buildRequest(http.MethodGet, "https://example.com/mubox/test-session-id", nil, true)
	if err != nil {
		t.Fatalf("buildRequest: %v", err)
	}
	if got := req.Header.Get("Accept"); got != "text/event-stream" {
		t.Fatalf("Accept = %q, want text/event-stream on download", got)
	}

	c2 := newTestClient(t, option.V2RayXHTTPOptions{NoSSEHeader: true})
	req2, err := c2.buildRequest(http.MethodGet, "https://example.com/mubox/test-session-id", nil, true)
	if err != nil {
		t.Fatalf("buildRequest: %v", err)
	}
	if got := req2.Header.Get("Accept"); got != "*/*" {
		t.Fatalf("Accept = %q, want browser default */* with NoSSEHeader", got)
	}

	// Upload requests do not get the SSE Accept header; they get the
	// browser default */* instead.
	req3, err := c.buildRequest(http.MethodPost, "https://example.com/mubox/test-session-id", strings.NewReader("x"), false)
	if err != nil {
		t.Fatalf("buildRequest: %v", err)
	}
	if got := req3.Header.Get("Accept"); got != "*/*" {
		t.Fatalf("Accept = %q, want browser default */* on upload", got)
	}
}

func TestBuildRequestBrowserHeaders(t *testing.T) {
	c := newTestClient(t, option.V2RayXHTTPOptions{})
	req, err := c.buildRequest(http.MethodPost, "https://example.com/mubox/test-session-id", strings.NewReader("x"), false)
	if err != nil {
		t.Fatalf("buildRequest: %v", err)
	}
	// Xray-equivalent default browser headers are present.
	if got := req.Header.Get("User-Agent"); !strings.Contains(got, "Chrome/") || !strings.Contains(got, "Mozilla/5.0") {
		t.Fatalf("User-Agent = %q, want a Chrome UA", got)
	}
	// Sec-CH-UA carries Chromium + Google Chrome at the computed major
	// version plus one GREASE "Not?A?Brand" entry (two separators), in
	// shuffled order.
	uach := req.Header.Get("Sec-CH-UA")
	if !strings.Contains(uach, `"Chromium";v="`) || !strings.Contains(uach, `"Google Chrome";v="`) || !strings.Contains(uach, "Brand") {
		t.Fatalf("Sec-CH-UA = %q, want Chromium + Google Chrome + GREASE brand", uach)
	}
	// The GREASE brand must be the two-separator form
	// "Not<X>A<Y>Brand";v="<ver>" (Xray getGreasedChInvalidBrand),
	// not the old single-separator "Not<X>A Brand". Both separators
	// must come from the GREASE separator table.
	var greaseBrand string
	for _, brand := range strings.Split(uach, ", ") {
		if strings.HasPrefix(brand, `"Not`) {
			greaseBrand = brand
			break
		}
	}
	if greaseBrand == "" {
		t.Fatalf("Sec-CH-UA = %q, want a GREASE Not?A?Brand entry", uach)
	}
	greaseRe := regexp.MustCompile(`^"Not(.)A(.)Brand";v="(8|99|24)"$`)
	m := greaseRe.FindStringSubmatch(greaseBrand)
	if m == nil {
		t.Fatalf("GREASE brand = %q, want two-separator Not?A?Brand form", greaseBrand)
	}
	isGreaseSep := func(s string) bool {
		for _, sep := range clientHintGreaseNA {
			if sep == s {
				return true
			}
		}
		return false
	}
	if !isGreaseSep(m[1]) || !isGreaseSep(m[2]) {
		t.Fatalf("GREASE brand = %q, separators %q %q are not in the GREASE table", greaseBrand, m[1], m[2])
	}
	// The computed major version must be sane (>= 158, the corrected
	// anchor) and consistent between the UA and Sec-CH-UA.
	ua := req.Header.Get("User-Agent")
	uaVersion := strings.Split(strings.Split(ua, "Chrome/")[1], ".")[0]
	if v, err := strconv.Atoi(uaVersion); err != nil || v < 158 {
		t.Fatalf("UA Chrome major = %q, want >= 158", uaVersion)
	}
	if !strings.Contains(uach, `"Chromium";v="`+uaVersion+`"`) {
		t.Fatalf("Sec-CH-UA %q does not match UA version %q", uach, uaVersion)
	}
	if got := req.Header.Get("Sec-Fetch-Mode"); got != "cors" {
		t.Fatalf("Sec-Fetch-Mode = %q, want cors", got)
	}
	if got := req.Header.Get("Sec-Fetch-Dest"); got != "empty" {
		t.Fatalf("Sec-Fetch-Dest = %q, want empty", got)
	}
	if got := req.Header.Get("Sec-Fetch-Site"); got != "same-origin" {
		t.Fatalf("Sec-Fetch-Site = %q, want same-origin", got)
	}
	if got := req.Header.Get("Accept-Language"); got != "en-US,en;q=0.9" {
		t.Fatalf("Accept-Language = %q, want en-US,en;q=0.9", got)
	}
	if got := req.Header.Get("Sec-CH-UA-Mobile"); got != "?0" {
		t.Fatalf("Sec-CH-UA-Mobile = %q, want ?0", got)
	}
	// Download keeps its SSE Accept header, not the browser */*.
	reqDL, err := c.buildRequest(http.MethodGet, "https://example.com/mubox/test-session-id", nil, true)
	if err != nil {
		t.Fatalf("buildRequest: %v", err)
	}
	if got := reqDL.Header.Get("Accept"); got != "text/event-stream" {
		t.Fatalf("Accept = %q, want text/event-stream preserved on download", got)
	}
	// A user-supplied User-Agent is never overwritten.
	c2 := newTestClient(t, option.V2RayXHTTPOptions{
		Headers: badoption.HTTPHeader{"User-Agent": {"MyAgent/1.0"}},
	})
	req2, err := c2.buildRequest(http.MethodPost, "https://example.com/mubox/test-session-id", strings.NewReader("x"), false)
	if err != nil {
		t.Fatalf("buildRequest: %v", err)
	}
	if got := req2.Header.Get("User-Agent"); got != "MyAgent/1.0" {
		t.Fatalf("User-Agent = %q, want user value preserved", got)
	}
}

func TestBuildRequestPadding(t *testing.T) {
	c := newTestClient(t, option.V2RayXHTTPOptions{XPaddingBytes: "10-20"})
	req, err := c.buildRequest(http.MethodGet, "https://example.com/mubox/test-session-id", nil, true)
	if err != nil {
		t.Fatalf("buildRequest: %v", err)
	}
	referer := req.Header.Get("Referer")
	if referer == "" {
		t.Fatal("Referer padding missing")
	}
	u, err := url.Parse(referer)
	if err != nil {
		t.Fatalf("parse Referer: %v", err)
	}
	pad := u.Query().Get("x_padding")
	if len(pad) < 10 || len(pad) > 20 {
		t.Fatalf("x_padding length = %d, want in [10,20]", len(pad))
	}
	// A user-supplied Referer is never overwritten.
	c2 := newTestClient(t, option.V2RayXHTTPOptions{
		XPaddingBytes: "10-20",
		Headers:       badoption.HTTPHeader{"Referer": {"https://example.com/keep"}},
	})
	req2, err := c2.buildRequest(http.MethodGet, "https://example.com/mubox/test-session-id", nil, true)
	if err != nil {
		t.Fatalf("buildRequest: %v", err)
	}
	if got := req2.Header.Get("Referer"); got != "https://example.com/keep" {
		t.Fatalf("Referer = %q, want user value preserved", got)
	}
}

func TestBuildRequestCustomHeadersPreserved(t *testing.T) {
	c := newTestClient(t, option.V2RayXHTTPOptions{
		Headers: badoption.HTTPHeader{
			"X-Custom": {"one", "two"},
			"Host":     {"custom.example.com"},
		},
	})
	req, err := c.buildRequest(http.MethodGet, "https://example.com/mubox/test-session-id", nil, true)
	if err != nil {
		t.Fatalf("buildRequest: %v", err)
	}
	vals := req.Header.Values("X-Custom")
	if len(vals) != 2 || vals[0] != "one" || vals[1] != "two" {
		t.Fatalf("X-Custom = %v, want [one two]", vals)
	}
	// The Host header field (not the Header map) still comes from the client host.
	if req.Host != "example.com" {
		t.Fatalf("Host = %q, want example.com", req.Host)
	}
}

func TestSessionURL(t *testing.T) {
	c := newTestClient(t, option.V2RayXHTTPOptions{})
	if got := c.sessionURL("test-session-id", 0, false); got != "https://example.com/mubox/test-session-id" {
		t.Fatalf("sessionURL = %q", got)
	}
	if got := c.sessionURL("test-session-id", 3, true); got != "https://example.com/mubox/test-session-id/3" {
		t.Fatalf("sessionURL with seq = %q", got)
	}
	// stream-one has no session id: the request must keep the trailing
	// slash, otherwise Xray rejects it with "failed to validate path,
	// request:/mubox, config:/mubox/".
	if got := c.sessionURL("", 0, false); got != "https://example.com/mubox/" {
		t.Fatalf("stream-one sessionURL = %q", got)
	}
}

// Two packet-up dials must get different session ids. Sharing one id makes
// concurrent dials corrupt each other on the server (verified on device
// 2026-12-08: concurrent packet-up dials produced "tls: bad record MAC").
func TestNewSessionIDUniquePerDial(t *testing.T) {
	id1, err := newSessionID(ModePacketUp, "", 0)
	if err != nil {
		t.Fatalf("newSessionID: %v", err)
	}
	id2, err := newSessionID(ModePacketUp, "", 0)
	if err != nil {
		t.Fatalf("newSessionID: %v", err)
	}
	if id1 == "" || id2 == "" {
		t.Fatal("session id must not be empty for packet-up")
	}
	if id1 == id2 {
		t.Fatalf("two packet-up dials got the same session id %q", id1)
	}
	if id, err := newSessionID(ModeStreamOne, "", 0); err != nil || id != "" {
		t.Fatalf("stream-one session id = %q, err = %v, want empty", id, err)
	}
}

// greasedInvalidBrand must be Xray's exact two-separator form
// "Not<X>A<Y>Brand";v="<ver>" with X = NA[seed%11], Y = NA[(seed+1)%11]
// and ver = VersionNA[seed%3]. Exact strings are pinned per seed so a
// regression to the old single-separator "Not<X>A Brand" fails loudly
// instead of hiding behind a "contains Brand" assertion.
func TestGreasedInvalidBrand(t *testing.T) {
	cases := []struct {
		seed int
		want string
	}{
		{0,  `"Not A(Brand";v="8"`},
		{1,  `"Not(A:Brand";v="99"`},
		{2,  `"Not:A-Brand";v="24"`},
		{3,  `"Not-A.Brand";v="8"`},
		// seed 10: the second separator is a space, so the brand
		// contains the substring "A Brand" legitimately — the exact
		// match is what distinguishes it from the old format.
		{10, `"Not_A Brand";v="99"`},
		{11, `"Not A(Brand";v="24"`},
	}
	for _, tc := range cases {
		if got := greasedInvalidBrand(tc.seed); got != tc.want {
			t.Fatalf("greasedInvalidBrand(%d) = %q, want %q", tc.seed, got, tc.want)
		}
	}
	// The formula holds for every seed: two separators from the table,
	// never the old "A Brand" literal after the first separator slot.
	for seed := 0; seed < 110; seed++ {
		got := greasedInvalidBrand(seed)
		if !strings.HasPrefix(got, `"Not`) || !strings.Contains(got, "Brand") {
			t.Fatalf("greasedInvalidBrand(%d) = %q, want Not?A?Brand form", seed, got)
		}
		rest := strings.TrimPrefix(got, `"Not`)
		if len(rest) < 3 || rest[1] != 'A' {
			t.Fatalf("greasedInvalidBrand(%d) = %q, want Not<sep>A<sep>Brand", seed, got)
		}
		sep1, sep2 := string(rest[0]), string(rest[2])
		found1, found2 := false, false
		for _, sep := range clientHintGreaseNA {
			if sep == sep1 {
				found1 = true
			}
			if sep == sep2 {
				found2 = true
			}
		}
		if !found1 || !found2 {
			t.Fatalf("greasedInvalidBrand(%d) = %q, separators not in GREASE table", seed, got)
		}
	}
}

// newSessionID with a configured table + length draws a random id of
// that length from the table (Xray GenerateSessionID); an unknown table
// name is an error; stream-one still uses no session id.
func TestNewSessionIDTable(t *testing.T) {
	id, err := newSessionID(ModePacketUp, "hex", 16)
	if err != nil {
		t.Fatalf("newSessionID(hex, 16): %v", err)
	}
	if len(id) != 16 {
		t.Fatalf("session id = %q, want length 16", id)
	}
	for _, c := range id {
		if !strings.ContainsRune("0123456789abcdef", c) {
			t.Fatalf("session id = %q, char %q not in hex table", id, c)
		}
	}
	id2, err := newSessionID(ModePacketUp, "hex", 16)
	if err != nil {
		t.Fatalf("newSessionID(hex, 16): %v", err)
	}
	if len(id2) != 16 {
		t.Fatalf("session id = %q, want length 16", id2)
	}
	if id == id2 {
		t.Fatalf("two table-generated session ids are equal: %q", id)
	}
	id3, err := newSessionID(ModePacketUp, "number", 8)
	if err != nil {
		t.Fatalf("newSessionID(number, 8): %v", err)
	}
	if len(id3) != 8 {
		t.Fatalf("session id = %q, want length 8", id3)
	}
	for _, c := range id3 {
		if c < '0' || c > '9' {
			t.Fatalf("session id = %q, char %q not in number table", id3, c)
		}
	}
	if _, err := newSessionID(ModePacketUp, "no-such-table", 8); err == nil {
		t.Fatal("unknown session_id_table must be rejected")
	}
	// stream-one ignores the table: still no session id.
	if id, err := newSessionID(ModeStreamOne, "hex", 16); err != nil || id != "" {
		t.Fatalf("stream-one session id = %q, err = %v, want empty", id, err)
	}
	// No table configured: UUID v4 fallback, even if a length is given
	// (NewClient rejects the half-configured combination; the generator
	// itself falls back like Xray does).
	id4, err := newSessionID(ModePacketUp, "", 16)
	if err != nil {
		t.Fatalf("newSessionID(\"\", 16): %v", err)
	}
	if len(id4) != 36 || strings.Count(id4, "-") != 4 {
		t.Fatalf("session id = %q, want a UUID v4", id4)
	}
}

// NewClient validates the new options instead of silently dropping them:
// a non-POST uplink method is only allowed in packet-up mode, and a
// half-configured or unknown session-id table is rejected.
func TestNewClientOptionValidation(t *testing.T) {
	addr := M.ParseSocksaddr("example.com:443")
	ctx := context.Background()

	// stream-down was removed (2026-12-10): it is no longer a supported mode.
	if _, err := NewClient(ctx, nil, addr, option.V2RayXHTTPOptions{Mode: "stream-down"}, nil); err == nil {
		t.Fatal("stream-down must be rejected as an unsupported mode")
	}
	// GET with stream-one must be rejected (GET is packet-up only).
	if _, err := NewClient(ctx, nil, addr, option.V2RayXHTTPOptions{Mode: "stream-one", UplinkHTTPMethod: "GET"}, nil); err == nil {
		t.Fatal("GET with stream-one must be rejected")
	}
	// GET with packet-up is accepted, and the normalized method is kept.
	c, err := NewClient(ctx, nil, addr, option.V2RayXHTTPOptions{Mode: "packet-up", UplinkHTTPMethod: "get"}, nil)
	if err != nil {
		t.Fatalf("GET with packet-up must be accepted: %v", err)
	}
	if got := c.(*Client).uplinkHTTPMethod(); got != "GET" {
		t.Fatalf("uplink method = %q, want GET (normalized to upper case)", got)
	}
	// An invalid method token is rejected.
	if _, err := NewClient(ctx, nil, addr, option.V2RayXHTTPOptions{Mode: "packet-up", UplinkHTTPMethod: "GE T"}, nil); err == nil {
		t.Fatal("invalid uplink_http_method must be rejected")
	}
	// Empty method means POST (the default): accepted in any mode.
	c2, err := NewClient(ctx, nil, addr, option.V2RayXHTTPOptions{Mode: "stream-one"}, nil)
	if err != nil {
		t.Fatalf("empty uplink_http_method must be accepted: %v", err)
	}
	if got := c2.(*Client).uplinkHTTPMethod(); got != "POST" {
		t.Fatalf("uplink method = %q, want POST by default", got)
	}

	// Unknown session-id table is rejected.
	if _, err := NewClient(ctx, nil, addr, option.V2RayXHTTPOptions{SessionIDTable: "no-such-table", SessionIDLength: 8}, nil); err == nil {
		t.Fatal("unknown session_id_table must be rejected")
	}
	// Table without length, and length without table, are rejected.
	if _, err := NewClient(ctx, nil, addr, option.V2RayXHTTPOptions{SessionIDTable: "hex"}, nil); err == nil {
		t.Fatal("session_id_table without session_id_length must be rejected")
	}
	if _, err := NewClient(ctx, nil, addr, option.V2RayXHTTPOptions{SessionIDLength: 8}, nil); err == nil {
		t.Fatal("session_id_length without session_id_table must be rejected")
	}
	// A valid table + length is accepted.
	if _, err := NewClient(ctx, nil, addr, option.V2RayXHTTPOptions{SessionIDTable: "Base62", SessionIDLength: 16}, nil); err != nil {
		t.Fatalf("valid session_id_table + length must be accepted: %v", err)
	}
	// HKeepAlivePeriod values are accepted (0 = default, negative =
	// disabled, positive = seconds); the H1 path is unaffected.
	for _, period := range []int{0, -1, 30} {
		if _, err := NewClient(ctx, nil, addr, option.V2RayXHTTPOptions{HKeepAlivePeriod: period}, nil); err != nil {
			t.Fatalf("HKeepAlivePeriod %d must be accepted: %v", period, err)
		}
	}
}


// Extreme subscription-supplied numeric values are clamped in
// NewClient so they cannot OOM / panic the app (GB-sized padding, a
// session id with millions of characters, a keepalive period that
// overflows time.Duration), while normal values pass through
// unchanged.
func TestNewClientClampsExtremeNumericOptions(t *testing.T) {
	addr := M.ParseSocksaddr("example.com:443")
	ctx := context.Background()
	c, err := NewClient(ctx, nil, addr, option.V2RayXHTTPOptions{
		Mode:                 "packet-up",
		XPaddingBytes:        "100000-200000",
		SCStreamUpServerSecs: "100000-200000",
		SessionIDTable:       "hex",
		SessionIDLength:      100000,
		HKeepAlivePeriod:     100000000,
	}, nil)
	if err != nil {
		t.Fatalf("NewClient with extreme options: %v", err)
	}
	client := c.(*Client)
	if client.padding.min != maxPaddingBytes || client.padding.max != maxPaddingBytes {
		t.Fatalf("padding = %+v, want clamped to %d", client.padding, maxPaddingBytes)
	}
	if client.streamUpServerSecs.max != maxStreamUpServerSecs {
		t.Fatalf("streamUpServerSecs = %+v, want max clamped to %d", client.streamUpServerSecs, maxStreamUpServerSecs)
	}
	if client.options.SessionIDLength != maxSessionIDLength {
		t.Fatalf("SessionIDLength = %d, want clamped to %d", client.options.SessionIDLength, maxSessionIDLength)
	}
	if client.options.HKeepAlivePeriod != maxHKeepAlivePeriodSecs {
		t.Fatalf("HKeepAlivePeriod = %d, want clamped to %d", client.options.HKeepAlivePeriod, maxHKeepAlivePeriodSecs)
	}
	// A generated session id uses the clamped length, not the raw one.
	id, err := newSessionID(client.mode, client.options.SessionIDTable, client.options.SessionIDLength)
	if err != nil {
		t.Fatalf("newSessionID: %v", err)
	}
	if len(id) != maxSessionIDLength {
		t.Fatalf("session id length = %d, want %d", len(id), maxSessionIDLength)
	}

	// Normal configuration is untouched by clamping, including a
	// negative keepalive period (disabled) and the default padding.
	c2, err := NewClient(ctx, nil, addr, option.V2RayXHTTPOptions{
		Mode:             "packet-up",
		XPaddingBytes:    "100-1000",
		SessionIDTable:   "Base62",
		SessionIDLength:  16,
		HKeepAlivePeriod: -1,
	}, nil)
	if err != nil {
		t.Fatalf("NewClient with normal options: %v", err)
	}
	client2 := c2.(*Client)
	if client2.padding.min != 100 || client2.padding.max != 1000 {
		t.Fatalf("padding = %+v, want 100-1000 unchanged", client2.padding)
	}
	if client2.options.SessionIDLength != 16 {
		t.Fatalf("SessionIDLength = %d, want 16 unchanged", client2.options.SessionIDLength)
	}
	if client2.options.HKeepAlivePeriod != -1 {
		t.Fatalf("HKeepAlivePeriod = %d, want -1 (disabled) unchanged", client2.options.HKeepAlivePeriod)
	}
	if client2.streamUpServerSecs.min != 20 || client2.streamUpServerSecs.max != 80 {
		t.Fatalf("streamUpServerSecs = %+v, want default 20-80 unchanged", client2.streamUpServerSecs)
	}
}

// Client.Close closes BOTH pools (main and download), is idempotent,
// and — while the outbound ctx is alive — the next pick revives each
// pool, because sing-box calls Close on every network switch and
// keeps dialing on the same Client.
func TestClientCloseClosesBothPoolsAndRevives(t *testing.T) {
	addr := M.ParseSocksaddr("example.com:443")
	c, err := NewClient(context.Background(), nil, addr, option.V2RayXHTTPOptions{
		Mode:             "packet-up",
		DownloadSettings: &option.V2RayXHTTPDownloadSettings{},
	}, nil)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	client := c.(*Client)
	if client.downloadPool == nil {
		t.Fatal("downloadPool must exist with DownloadSettings")
	}
	if err := client.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := client.Close(); err != nil {
		t.Fatalf("second Close (idempotent): %v", err)
	}
	if got := len(poolEntryIDs(client.httpClient)); got != 0 {
		t.Fatalf("main pool entries after Close = %d, want 0", got)
	}
	if got := len(poolEntryIDs(client.downloadPool)); got != 0 {
		t.Fatalf("download pool entries after Close = %d, want 0", got)
	}
	if e, _ := client.httpClient.pickEntry(); e == nil {
		t.Fatal("main pool pick after Close (ctx alive) = nil, want revived entry")
	}
	if e, _ := client.downloadPool.pickEntry(); e == nil {
		t.Fatal("download pool pick after Close (ctx alive) = nil, want revived entry")
	}
}

// Audit 27: an ALPN list with no TCP protocol this transport speaks
// (h3-only) is rejected instead of silently downgrading to the
// http/1.1 transport. Empty (defaults to h2), h2 and http/1.1 — alone
// or alongside h3 — are accepted.
func TestValidateALPN(t *testing.T) {
	cases := []struct {
		name   string
		protos []string
		ok     bool
	}{
		{"empty defaults to h2", nil, true},
		{"h2", []string{"h2"}, true},
		{"http/1.1 fallback", []string{"http/1.1"}, true},
		{"browser list", []string{"h3", "h2", "http/1.1"}, true},
		{"h3 with http/1.1", []string{"h3", "http/1.1"}, true},
		{"h3 only", []string{"h3"}, false},
		{"unknown only", []string{"spdy/3"}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := validateALPN(tc.protos)
			if tc.ok && err != nil {
				t.Fatalf("validateALPN(%v) = %v, want nil", tc.protos, err)
			}
			if !tc.ok {
				if err == nil {
					t.Fatalf("validateALPN(%v) = nil, want rejection", tc.protos)
				}
				if !strings.Contains(err.Error(), "ALPN") {
					t.Fatalf("err = %v, want it to name ALPN", err)
				}
			}
		})
	}
}

// Audit 27, integration: NewClient rejects an h3-only TLS config and
// accepts the same config with h2 added.
func TestNewClientRejectsH3OnlyALPN(t *testing.T) {
	addr := M.ParseSocksaddr("example.com:443")
	ctx := context.Background()
	h3Only, err := tls.NewClient(ctx, logger.NOP(), "example.com", option.OutboundTLSOptions{
		Enabled: true,
		ALPN:    badoption.Listable[string]{"h3"},
	})
	if err != nil {
		t.Fatalf("build h3-only tls config: %v", err)
	}
	if _, err := NewClient(ctx, nil, addr, option.V2RayXHTTPOptions{Mode: "packet-up"}, h3Only); err == nil {
		t.Fatal("NewClient with h3-only ALPN must be rejected, not silently downgraded")
	} else if !strings.Contains(err.Error(), "ALPN") {
		t.Fatalf("NewClient err = %v, want an ALPN error", err)
	}
	withH2, err := tls.NewClient(ctx, logger.NOP(), "example.com", option.OutboundTLSOptions{
		Enabled: true,
		ALPN:    badoption.Listable[string]{"h3", "h2"},
	})
	if err != nil {
		t.Fatalf("build h3+h2 tls config: %v", err)
	}
	c, err := NewClient(ctx, nil, addr, option.V2RayXHTTPOptions{Mode: "packet-up"}, withH2)
	if err != nil {
		t.Fatalf("NewClient with h3+h2 ALPN must be accepted: %v", err)
	}
	_ = c.(*Client).Close()
}

// Split up/down (downloadSettings): stream-one cannot honour a
// download leg and must reject it instead of silently ignoring it;
// a same-host download server on another port inherits the main TLS
// identity without a separate tls block; a different host without a
// tls block is still rejected.
func TestDownloadSplitValidation(t *testing.T) {
	addr := M.ParseSocksaddr("203.0.113.7:9583")
	ctx := context.Background()
	if _, err := NewClient(ctx, nil, addr, option.V2RayXHTTPOptions{
		Mode:             "stream-one",
		DownloadSettings: &option.V2RayXHTTPDownloadSettings{Server: "203.0.113.7", ServerPort: 9584},
	}, nil); err == nil {
		t.Fatal("stream-one with download_settings must be rejected")
	}
	mainTLS, err := tls.NewClient(ctx, logger.NOP(), "example.com", option.OutboundTLSOptions{
		Enabled:    true,
		ServerName: "example.com",
		ALPN:       badoption.Listable[string]{"h2"},
	})
	if err != nil {
		t.Fatalf("build main tls config: %v", err)
	}
	c, err := NewClient(ctx, nil, addr, option.V2RayXHTTPOptions{
		Mode:             "packet-up",
		DownloadSettings: &option.V2RayXHTTPDownloadSettings{Server: "203.0.113.7", ServerPort: 9584},
	}, mainTLS)
	if err != nil {
		t.Fatalf("same-host download split must inherit main TLS: %v", err)
	}
	client := c.(*Client)
	if client.downloadURL.Host != "203.0.113.7:9584" {
		t.Fatalf("download host = %q, want 203.0.113.7:9584", client.downloadURL.Host)
	}
	if client.downloadPool == nil {
		t.Fatal("downloadPool must exist for split download")
	}
	_ = client.Close()
	if _, err := NewClient(ctx, nil, addr, option.V2RayXHTTPOptions{
		Mode:             "packet-up",
		DownloadSettings: &option.V2RayXHTTPDownloadSettings{Server: "198.51.100.9", ServerPort: 9584},
	}, mainTLS); err == nil {
		t.Fatal("different-host download without tls block must be rejected")
	}
}
