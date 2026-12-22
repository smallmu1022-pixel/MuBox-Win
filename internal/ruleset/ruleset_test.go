package ruleset

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func serve(t *testing.T, handler http.HandlerFunc) string {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	return srv.URL
}

func TestDownloadSuccessAtomic(t *testing.T) {
	body := append([]byte("SRS"), 0x01, 0x02, 0x03)
	url := serve(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(body)
	})
	dest := filepath.Join(t.TempDir(), "rulesets", "geosite-cn.srs")
	if err := os.MkdirAll(filepath.Dir(dest), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dest, []byte("SRSold"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Download(url, dest, Options{}); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(dest)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(body) {
		t.Fatalf("dest = %q, want %q", got, body)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(dest)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("perm = %o, want 600", info.Mode().Perm())
		}
	}
	// No temp files left behind.
	entries, _ := os.ReadDir(filepath.Dir(dest))
	if len(entries) != 1 {
		t.Fatalf("leftover files: %v", entries)
	}
}

func TestDownloadFailuresKeepOldFile(t *testing.T) {
	old := []byte("SRSprevious-good")
	cases := []struct {
		name    string
		handler http.HandlerFunc
		opts    Options
		wantSub string
	}{
		{"404", func(w http.ResponseWriter, r *http.Request) {
			http.NotFound(w, r)
		}, Options{}, "HTTP 404"},
		{"not SRS", func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte("<html>mirror error</html>"))
		}, Options{}, "SRS"},
		{"oversize", func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write(append([]byte("SRS"), make([]byte, 4096)...))
		}, Options{MaxBytes: 1024}, "过大"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			url := serve(t, c.handler)
			dest := filepath.Join(t.TempDir(), "x.srs")
			if err := os.WriteFile(dest, old, 0o600); err != nil {
				t.Fatal(err)
			}
			err := Download(url, dest, c.opts)
			if err == nil || !strings.Contains(err.Error(), c.wantSub) {
				t.Fatalf("err = %v, want containing %q", err, c.wantSub)
			}
			got, _ := os.ReadFile(dest)
			if string(got) != string(old) {
				t.Fatalf("old file not preserved: %q", got)
			}
		})
	}
}

func TestDownloadTimeout(t *testing.T) {
	url := serve(t, func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(500 * time.Millisecond)
		_, _ = w.Write([]byte("SRSslow"))
	})
	dest := filepath.Join(t.TempDir(), "x.srs")
	err := Download(url, dest, Options{Timeout: 50 * time.Millisecond})
	if err == nil || !strings.Contains(err.Error(), "超时") {
		t.Fatalf("err = %v, want timeout", err)
	}
	if _, statErr := os.Stat(dest); !os.IsNotExist(statErr) {
		t.Fatal("timed-out download must not create the file")
	}
}

func TestDownloadBadURL(t *testing.T) {
	dest := filepath.Join(t.TempDir(), "x.srs")
	for _, u := range []string{"", "ftp://example.com/x.srs", "example.com/x.srs"} {
		if err := Download(u, dest, Options{}); err == nil {
			t.Fatalf("Download(%q) must error", u)
		}
	}
}
