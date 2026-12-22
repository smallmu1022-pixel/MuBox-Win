// XHTTP transport overlay, part of MuBox-Slim.
// If you reuse this code, attribution to MuBox-Slim is required.
// https://github.com/smallmu1022-pixel/MuBox-Slim
// Design references Xray's XHTTP implementation (Apache-2.0).

//go:build with_utls

package v2rayxhttp

import (
	"github.com/sagernet/sing-box/common/tls"
)

// isRealityConfig reports whether the TLS config is a REALITY client config.
// It is a type assertion to the exported *tls.RealityClientConfig, which only
// exists when the with_utls tag is enabled (CI always enables it for the
// Android AAR). A kTLS-wrapped Reality config is not unwrapped here, so
// kernel_tx / kernel_rx must not be enabled together with REALITY +
// XHTTP: the App strips them for that combination in OutboundFixer.fix
// (subscription JSON may carry them), and a config that bypasses the App
// generation path would mis-resolve auto mode here.
func isRealityConfig(config tls.Config) bool {
	if config == nil {
		return false
	}
	_, ok := config.(*tls.RealityClientConfig)
	return ok
}
