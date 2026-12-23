package group

import (
	"encoding/base64"
	"testing"
)

func TestParseInfoFromBody(t *testing.T) {
	body := "vless://x@1.2.3.4:443#剩余流量：800 GB\nvless://x@1.2.3.4:443#已用流量：200 GB\nvless://x@1.2.3.4:443#套餐到期：2027-09-29\n"
	info := ParseInfoFromBody([]byte(body))
	if info.Total != 1000*gib || info.Download != 200*gib || info.Expire == 0 {
		t.Fatalf("info=%+v", info)
	}
	enc := base64.StdEncoding.EncodeToString([]byte(body))
	if got := ParseInfoFromBody([]byte(enc)); got.Total != info.Total {
		t.Fatalf("base64 info=%+v", got)
	}
	if got := ParseInfoFromBody([]byte("vless://x@1.2.3.4:443#JP节点")); got.Total != 0 || got.Expire != 0 {
		t.Fatalf("must not fabricate: %+v", got)
	}
}
