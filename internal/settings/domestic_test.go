package settings

import "testing"

func TestDomesticAutoDirect(t *testing.T) {
	for _, p := range []string{"WeChat.exe", "qq.exe", "DingTalk.exe", "feishu.exe", "wps.exe", "cloudmusic.exe", "iqiyi.exe", "bilibili.exe", "taobao.exe", "alipay.exe", "icbc.exe"} {
		if !IsDomesticProcess(p) {
			t.Fatalf("%s should be domestic", p)
		}
	}
	for _, p := range []string{"chrome.exe", "telegram.exe", "code.exe", "discord.exe"} {
		if IsDomesticProcess(p) {
			t.Fatalf("%s should not be domestic", p)
		}
	}
	s := Default()
	// user manually set wechat to proxy, qq pinned: auto must not overwrite
	s.ManualProcesses = []string{"wechat.exe"}
	s.ProcessExits = []ProcessExit{{Process: "qq.exe", NodeName: "UK"}}
	added := s.ApplyAutoDirect([]string{"WeChat.exe", "QQ.exe", "DingTalk.exe", "chrome.exe", "bilibili.exe"})
	if added != 2 {
		t.Fatalf("added=%d want 2 (%v)", added, s.DirectProcesses)
	}
	for _, p := range s.DirectProcesses {
		if p == "wechat.exe" || p == "qq.exe" || p == "chrome.exe" {
			t.Fatalf("manual/pinned/foreign overwritten: %v", s.DirectProcesses)
		}
	}
	if !s.AutoDirectDone {
		t.Fatal("autoDirectDone not set")
	}
	// idempotent
	if again := s.ApplyAutoDirect([]string{"dingtalk.exe", "bilibili.exe"}); again != 0 {
		t.Fatalf("second run added %d", again)
	}
}
