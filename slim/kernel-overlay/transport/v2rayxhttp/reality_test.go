//go:build with_utls

package v2rayxhttp

import (
	"testing"

	"github.com/sagernet/sing-box/common/tls"
)

func TestIsRealityConfigPositive(t *testing.T) {
	if !isRealityConfig(&tls.RealityClientConfig{}) {
		t.Fatal("Reality client config must be detected as reality")
	}
}
