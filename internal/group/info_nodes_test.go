package group

import (
	"encoding/base64"
	"net/http"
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

// Beta2 peek contract: a peek response fills traffic/expiry
// info only. MergePeekUserInfo takes and returns no node list,
// so the Beta1 stale-node replacement cannot recur through it.
func TestMergePeekUserInfoOnlyFillsInfo(t *testing.T) {
	current := UserInfo{Upload: 10}
	header := http.Header{}
	header.Set("subscription-userinfo", "upload=99; download=20; total=100; expire=1893456000")
	got := MergePeekUserInfo(current, header, []byte("vless://stale-node"))
	if got.Upload != 10 {
		t.Fatalf("existing upload overwritten: %+v", got)
	}
	if got.Download != 20 || got.Total != 100 || got.Expire != 1893456000 {
		t.Fatalf("peek info not merged: %+v", got)
	}
	// Body-only info also merges.
	got = MergePeekUserInfo(UserInfo{}, http.Header{},
		[]byte("vless://x@1.2.3.4:443#剩余流量：800 GB\nvless://x@1.2.3.4:443#已用流量：200 GB\n"))
	if got.Total != 1000*gib {
		t.Fatalf("body peek info = %+v", got)
	}
}
