# MuBox Kernel Overlay (XHTTP client transport)

This directory is copied into the pinned sing-box checkout by CI before
`slim/kernel-slim.patch` is applied. It mirrors sing-box source paths so the
Go kernel receives a real XHTTP / SplitHTTP **client** transport on the
`feature/xhttp-transport` preview branch.

## Layout

| Overlay path | Replaces / adds | Purpose |
|---|---|---|
| `constant/v2ray.go` | Replaces upstream constant file | Adds `V2RayTransportTypeXHTTP = "xhttp"`. |
| `option/v2ray_transport.go` | Replaces upstream option file | Adds `V2RayXHTTPOptions` and the `xhttp` case to the transport JSON union (marshal, unmarshal, schema). |
| `transport/v2ray/transport.go` | Replaces upstream registry | Wires the `xhttp` client case to `v2rayxhttp`; the server case returns a clear unsupported error. |
| `transport/v2rayxhttp/client.go` | New package | Constructor, EffectiveMode (mihomo parity), session URL/host/header resolution, request filling (gRPC / SSE / padding), transport selection (H2 via TLS ALPN, H1 otherwise), `adapter.V2RayClientTransport` implementation. |
| `transport/v2rayxhttp/conn.go` | New package | `net.Conn` adapter over the download stream and upload pipe, with real read/write deadline timers and error propagation. |
| `transport/v2rayxhttp/upload.go` | New package | Download stream opening, stream-one (async ready reader) / stream-up (error-propagating upload) / packet-up dial paths. |
| `transport/v2rayxhttp/packet.go` | New package | Packet-up writer: mutex/condvar serialization, backpressure, ordered seq, retry instead of drop. |
| `transport/v2rayxhttp/reality.go` | New package | REALITY detection via `*tls.RealityClientConfig` (with_utls builds). |
| `transport/v2rayxhttp/reality_no_utls.go` | New package | Fallback: no REALITY without the with_utls tag. |
| `transport/v2rayxhttp/*_test.go` | New package | Go unit tests (EffectiveMode, request filling, packet writer, conn deadlines). |
| `option/v2ray_transport_xhttp_test.go` | New file | Options JSON round-trip test. |

## Copy semantics

CI step (`Install MuBox kernel overlay`) runs:

```sh
cp -r slim/kernel-overlay/. sing-box/
```

Files are overwritten in place; new package directories are added. The slim
patch only touches `daemon/`, `experimental/libbox/` and `include/`, so it
does not conflict with these replacements.

## Scope and boundaries

- **Client only.** VLESS / Trojan outbounds dial an XHTTP session; no server
  listener is compiled in.
- Modes implemented: `packet-up`, `stream-up`, `stream-one`.
  `auto` / empty resolves in `effectiveMode`: REALITY with a
  `download_settings` block means `stream-up`, everything else
  (including REALITY without `download_settings`) means `packet-up`; an
  explicit mode always wins. Unknown modes fail fast with a clear error.
- REALITY is detected from the passed tls.Config by a type assertion to
  `*tls.RealityClientConfig` (with_utls builds; see reality.go). No extra
  option field is needed. `kernel_tx` / `kernel_rx` must not be combined
  with REALITY + XHTTP (a kTLS-wrapped Reality config is not unwrapped);
  the App strips them for that combination in `OutboundFixer.fix`.
- `download_settings` is implemented: when present, stream-up opens its
  download stream through a separate client built from it (own
  path/headers, and optionally its own server + TLS/Reality config);
  absent, the download shares the main client.
- HTTP/2 is negotiated through TLS ALPN (h2 when TLS is present, H1
  otherwise); the ALPN is never forced to http/1.1.
- SSE: the download body passes through raw (mihomo behaviour). Whether a
  given server wraps the payload in `data:` event lines must be confirmed
  against a real Xray / mihomo response body; do not assume it.
- Padding (`x_padding_bytes`, Xray default 100-1000) is sent as a Referer
  header (`<url>?x_padding=...`); gRPC `Content-Type: application/grpc` is
  set on requests with a body unless `no_grpc_header` is set.
- Field names match the App-layer `TransportConfig` JSON
  (`sc_max_each_post_bytes`, `sc_min_posts_interval_ms`,
  `sc_max_buffered_posts`, `x_padding_bytes`, `no_grpc_header`,
  `no_sse_header`, `download_settings`, `sc_stream_up_server_secs`,
  `uplink_http_method`, `session_id_table`, `session_id_length`,
  `h_keep_alive_period`, the placement/obfs fields, `mode`, `host`,
  `path`, `headers`).
- This overlay has **not** been runtime-verified: the local environment has
  no Android SDK/NDK, Go 1.23 against a module requiring 1.26.11, and no
  AAR/APK. Exact packet-up framing and H2 behaviour against a live Xray /
  Mihomo server must be verified on a CI-built AAR against a real server.

## Build tags

The package has no build tag and is included whenever the v2ray transport
registry is compiled. Do not add QUIC / HTTP/3 dependencies here; the slim
kernel keeps its transport surface minimal.
