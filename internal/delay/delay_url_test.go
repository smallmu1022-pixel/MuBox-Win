package delay

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestTestOneCustomTestURL(t *testing.T) {
	var gotURL string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotURL = r.URL.Query().Get("url")
		fmt.Fprint(w, `{"delay":42}`)
	}))
	defer srv.Close()

	custom := "https://example.com/generate_204"
	c := &Client{BaseURL: srv.URL, TestURL: custom}
	ms, err := c.TestOne(context.Background(), "test-0")
	if err != nil || ms != 42 {
		t.Fatalf("TestOne = %d, %v; want 42, nil", ms, err)
	}
	if gotURL != custom {
		t.Fatalf("probe url = %q, want custom %q", gotURL, custom)
	}

	// Empty field falls back to the package default constant.
	c = &Client{BaseURL: srv.URL, TestURL: "  "}
	if _, err := c.TestOne(context.Background(), "test-0"); err != nil {
		t.Fatal(err)
	}
	if gotURL != TestURL {
		t.Fatalf("empty TestURL must use default %q, got %q", TestURL, gotURL)
	}
}

func TestTestOneInvalidTestURL(t *testing.T) {
	called := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		fmt.Fprint(w, `{"delay":1}`)
	}))
	defer srv.Close()
	for _, bad := range []string{"not-a-url", "ftp://example.com/x", "https://", "/relative"} {
		c := &Client{BaseURL: srv.URL, TestURL: bad}
		ms, err := c.TestOne(context.Background(), "test-0")
		if ms != -1 || err == nil || !strings.Contains(err.Error(), "延迟测试地址无效") {
			t.Fatalf("TestURL %q: got %d, %v; want -1 explicit error", bad, ms, err)
		}
	}
	if called {
		t.Fatal("invalid probe URL must fail before any request")
	}
}
