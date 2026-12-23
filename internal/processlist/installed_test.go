package processlist

import (
	"os"
	"path/filepath"
	"testing"
)

func utf16le(s string) []byte {
	var b []byte
	for _, r := range s {
		b = append(b, byte(r), byte(r>>8))
	}
	return b
}

func TestShortcutExeNames(t *testing.T) {
	data := append([]byte{0x4c, 0, 0, 0}, utf16le(`C:\Program Files\Tencent\WeChat\WeChat.exe`)...)
	data = append(data, 0, 0)
	data = append(data, []byte(`C:\Apps\DingTalk\DingTalk.exe`)...)
	data = append(data, 0)
	names := ShortcutExeNames(data)
	set := map[string]bool{}
	for _, n := range names {
		set[n] = true
	}
	if !set["wechat.exe"] || !set["dingtalk.exe"] {
		t.Fatalf("shortcut targets missed: %v", names)
	}
}

func TestExeNameAndMerge(t *testing.T) {
	if got := ExeName(`"C:\Apps\QQ\QQ.exe",0`); got != "qq.exe" {
		t.Fatalf("DisplayIcon parse = %q", got)
	}
	if got := ExeName(`C:\Apps\readme.txt`); got != "" {
		t.Fatalf("non-exe = %q", got)
	}
	merged := MergeNames(
		[]string{"WeChat.exe", "chrome.exe"},
		[]string{`C:\Apps\WeChat\WeChat.exe`, "unins000.exe", "DingTalk.exe", ""},
	)
	want := []string{"chrome.exe", "dingtalk.exe", "wechat.exe"}
	if len(merged) != len(want) {
		t.Fatalf("merged=%v want %v", merged, want)
	}
	for i := range want {
		if merged[i] != want[i] {
			t.Fatalf("merged=%v want %v", merged, want)
		}
	}
}

func TestScanExeDir(t *testing.T) {
	root := t.TempDir()
	deep := filepath.Join(root, "Tencent", "WeChat")
	if err := os.MkdirAll(deep, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{
		filepath.Join(deep, "WeChat.exe"),
		filepath.Join(root, "DingTalk", "DingTalk.exe"),
		filepath.Join(root, "readme.txt"),
	} {
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	names := ScanExeDir(root, 2, 100)
	set := map[string]bool{}
	for _, n := range names {
		set[n] = true
	}
	if !set["wechat.exe"] || !set["dingtalk.exe"] || set["readme.txt"] {
		t.Fatalf("scan = %v", names)
	}
	// Depth bound: depth 0 sees only the root level.
	if names := ScanExeDir(root, 0, 100); len(names) != 0 {
		t.Fatalf("depth0 scan = %v, want empty", names)
	}
}
