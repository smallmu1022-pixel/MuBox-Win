package group

import (
	"encoding/base64"
	"net/http"
	"testing"
)

func TestProfileNameTitleBase64Prefix(t *testing.T) {
	h := http.Header{}
	h.Set("profile-title", "base64:"+base64.StdEncoding.EncodeToString([]byte("顺畅网络")))
	if got := ProfileName(h, "https://sub.example.com/link?token=x"); got != "顺畅网络" {
		t.Fatalf("got %q", got)
	}
}

func TestProfileNameTitleBareBase64(t *testing.T) {
	h := http.Header{}
	h.Set("profile-title", base64.StdEncoding.EncodeToString([]byte("My Airport 机场")))
	if got := ProfileName(h, "https://sub.example.com/"); got != "My Airport 机场" {
		t.Fatalf("got %q", got)
	}
}

func TestProfileNameTitlePlainText(t *testing.T) {
	for _, title := range []string{"顺畅网络", "Airport", "My Airport"} {
		h := http.Header{}
		h.Set("profile-title", title)
		if got := ProfileName(h, "https://sub.example.com/"); got != title {
			t.Fatalf("title %q -> %q", title, got)
		}
	}
}

func TestProfileNameDisposition(t *testing.T) {
	cases := []struct{ header, want string }{
		{`attachment; filename="Airport.txt"`, "Airport"},
		{`attachment; filename*=UTF-8''%E9%A1%BA%E7%95%85%E7%BD%91%E7%BB%9C.yaml`, "顺畅网络"},
		{`attachment; filename=plain-name`, "plain-name"},
	}
	for _, c := range cases {
		h := http.Header{}
		h.Set("Content-Disposition", c.header)
		if got := ProfileName(h, "https://sub.example.com/"); got != c.want {
			t.Fatalf("%q -> %q, want %q", c.header, got, c.want)
		}
	}
}

func TestProfileNamePriorityAndFallback(t *testing.T) {
	h := http.Header{}
	h.Set("profile-title", "标题机场")
	h.Set("Content-Disposition", `attachment; filename="file.txt"`)
	if got := ProfileName(h, "https://sub.example.com/"); got != "标题机场" {
		t.Fatalf("profile-title must win, got %q", got)
	}
	if got := ProfileName(http.Header{}, "https://sub.example.com:8443/link"); got != "sub.example.com" {
		t.Fatalf("host fallback got %q", got)
	}
	if got := ProfileName(nil, "not a url"); got != "订阅" {
		t.Fatalf("empty fallback got %q", got)
	}
	if got := ProfileName(nil, ""); got != "订阅" {
		t.Fatalf("empty fallback got %q", got)
	}
}
