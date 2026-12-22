package constant

// V2Ray transport type constants.
//
// Upstream sing-box v1.15.0-beta.4 only registers HTTP, WebSocket, QUIC,
// gRPC and HTTPUpgrade. MuBox slim adds the XHTTP client transport on the
// preview branch; the constant below mirrors the wire value emitted by the
// App layer ("xhttp"; "splithttp" is normalized to "xhttp" before it reaches
// the kernel).
const (
	V2RayTransportTypeHTTP        = "http"
	V2RayTransportTypeWebsocket   = "ws"
	V2RayTransportTypeQUIC        = "quic"
	V2RayTransportTypeGRPC        = "grpc"
	V2RayTransportTypeHTTPUpgrade = "httpupgrade"
	V2RayTransportTypeXHTTP       = "xhttp"
)
