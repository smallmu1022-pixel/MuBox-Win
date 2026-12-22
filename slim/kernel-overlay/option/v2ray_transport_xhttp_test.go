// XHTTP transport overlay, part of MuBox-Slim.
// If you reuse this code, attribution to MuBox-Slim is required.
// https://github.com/smallmu1022-pixel/MuBox-Slim
// Design references Xray's XHTTP implementation (Apache-2.0).

package option

import (
	"encoding/json"
	"testing"

	"github.com/sagernet/sing/common/json/badoption"
)

// V2RayXHTTPOptions must round-trip through JSON with exactly the field
// names the MuBox App layer emits (see TransportConfig in
// app/src/main/java/com/mubox/app/model/SingBoxTransportConfig.kt).
func TestV2RayXHTTPOptionsJSONRoundTrip(t *testing.T) {
	original := V2RayTransportOptions{
		Type: "xhttp",
		XHTTPOptions: V2RayXHTTPOptions{
			Host:                 badoption.Listable[string]{"example.com"},
			Path:                 "/mubox",
			Mode:                 "stream-one",
			Headers:              badoption.HTTPHeader{"X-Custom": {"one"}},
			SCMaxEachPostBytes:   65536,
			SCMinPostsIntervalMs: 30,
			SCMaxBufferedPosts:   16,
			XPaddingBytes:        "100-200",
			NoGRPCHeader:         true,
			NoSSEHeader:          true,
			DownloadSettings: &V2RayXHTTPDownloadSettings{
				Path:    "/mubox-dl",
				Headers: badoption.HTTPHeader{"X-Download": {"yes"}},
			},
			SCStreamUpServerSecs: "20-80",
		},
	}
	encoded, err := json.Marshal(original)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var decoded V2RayTransportOptions
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		t.Fatalf("unmarshal %s: %v", encoded, err)
	}
	if decoded.Type != "xhttp" {
		t.Fatalf("type = %q, want xhttp", decoded.Type)
	}
	got := decoded.XHTTPOptions
	if len(got.Host) != 1 || got.Host[0] != "example.com" {
		t.Fatalf("host = %v", got.Host)
	}
	if got.Path != "/mubox" || got.Mode != "stream-one" {
		t.Fatalf("path/mode = %q/%q", got.Path, got.Mode)
	}
	if got.Headers["X-Custom"][0] != "one" {
		t.Fatalf("headers = %v", got.Headers)
	}
	if got.SCMaxEachPostBytes != 65536 || got.SCMinPostsIntervalMs != 30 || got.SCMaxBufferedPosts != 16 {
		t.Fatalf("sc fields = %d/%d/%d", got.SCMaxEachPostBytes, got.SCMinPostsIntervalMs, got.SCMaxBufferedPosts)
	}
	if got.XPaddingBytes != "100-200" {
		t.Fatalf("x_padding_bytes = %q", got.XPaddingBytes)
	}
	if !got.NoGRPCHeader || !got.NoSSEHeader {
		t.Fatalf("no_grpc_header/no_sse_header = %v/%v", got.NoGRPCHeader, got.NoSSEHeader)
	}
	if got.DownloadSettings == nil || got.DownloadSettings.Path != "/mubox-dl" ||
		got.DownloadSettings.Headers["X-Download"][0] != "yes" {
		t.Fatalf("download_settings = %+v", got.DownloadSettings)
	}
	if got.SCStreamUpServerSecs != "20-80" {
		t.Fatalf("sc_stream_up_server_secs = %q", got.SCStreamUpServerSecs)
	}
	// Re-encode and compare: the round trip must be stable.
	reencoded, err := json.Marshal(decoded)
	if err != nil {
		t.Fatalf("re-marshal: %v", err)
	}
	if string(reencoded) != string(encoded) {
		t.Fatalf("re-encoded = %s, want %s", reencoded, encoded)
	}
}

// The transport union must reject an unknown type instead of silently
// accepting it.
func TestV2RayTransportOptionsUnknownType(t *testing.T) {
	var decoded V2RayTransportOptions
	if err := json.Unmarshal([]byte(`{"type":"bogus"}`), &decoded); err == nil {
		t.Fatal("unknown transport type must fail to unmarshal")
	}
}
