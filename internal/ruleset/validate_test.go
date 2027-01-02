package ruleset

import (
	"bytes"
	"compress/zlib"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// makeSRS builds a structurally valid binary rule set: SRS magic,
// version byte, zlib payload (the sing-box .srs layout).
func makeSRS(version byte, payload []byte) []byte {
	var buf bytes.Buffer
	buf.WriteString("SRS")
	buf.WriteByte(version)
	zw := zlib.NewWriter(&buf)
	_, _ = zw.Write(payload)
	_ = zw.Close()
	return buf.Bytes()
}

func TestValidateContentSRS(t *testing.T) {
	if err := ValidateContent(makeSRS(3, []byte("x")), false); err != nil {
		t.Fatalf("valid srs rejected: %v", err)
	}
	if err := ValidateContent(makeSRS(1, []byte("x")), false); err != nil {
		t.Fatalf("v1 srs rejected: %v", err)
	}
	corrupt := makeSRS(3, []byte("payload"))
	corrupt[len(corrupt)-1] ^= 0xff // break zlib checksum
	cases := map[string][]byte{
		"html":        []byte("<html>error</html>"),
		"magic only":  []byte("SRS"),
		"version 0":   makeSRS(0, []byte("x")),
		"future ver":  makeSRS(MaxSRSVersion+1, []byte("x")),
		"not zlib":    append([]byte("SRS\x03"), []byte("plain-text-payload")...),
		"truncated":   makeSRS(3, []byte("payload"))[:8],
		"bad cksum":   corrupt,
		"empty":       {},
		"json as srs": []byte(`{"version":3,"rules":[]}`),
	}
	for name, body := range cases {
		if err := ValidateContent(body, false); err == nil {
			t.Errorf("%s: invalid SRS accepted", name)
		}
	}
}

func TestValidateContentJSON(t *testing.T) {
	valid := []string{
		`{"version":3,"rules":[{"domain_suffix":["example.com"]}]}`,
		`{"rules":[]}`,
		"  {\"version\":1,\"rules\":[{}]}  \n",
	}
	for _, body := range valid {
		if err := ValidateContent([]byte(body), true); err != nil {
			t.Errorf("valid json rejected %q: %v", body, err)
		}
	}
	invalid := []string{
		`<html>error</html>`,
		`{"version":3,"rules":[]} trailing`,
		`{"version":3,"rules":[]}{"version":3,"rules":[]}`,
		`{"version":99,"rules":[]}`,
		`{"version":"3","rules":[]}`,
		`{"version":3}`,
		`{"version":3,"rules":{}}`,
		`{"version":3,"rules":[42]}`,
		`[1,2,3]`,
		``,
	}
	for _, body := range invalid {
		if err := ValidateContent([]byte(body), true); err == nil {
			t.Errorf("invalid json accepted %q", body)
		}
	}
}

// A corrupt download must never replace the previous good file.
func TestDownloadInvalidContentKeepsOldFile(t *testing.T) {
	old := makeSRS(3, []byte("previous-good"))
	for name, body := range map[string][]byte{
		"corrupt srs": append([]byte("SRS\x03"), []byte("garbage")...),
		"future srs":  makeSRS(MaxSRSVersion+1, []byte("x")),
	} {
		t.Run(name, func(t *testing.T) {
			url := serve(t, func(w http.ResponseWriter, r *http.Request) {
				_, _ = w.Write(body)
			})
			dest := filepath.Join(t.TempDir(), "x.srs")
			if err := os.WriteFile(dest, old, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := Download(url, dest, Options{}); err == nil {
				t.Fatal("invalid download accepted")
			}
			got, _ := os.ReadFile(dest)
			if !bytes.Equal(got, old) {
				t.Fatalf("old file not preserved: %q", got)
			}
		})
	}
	// JSON path: trailing garbage rejected, old kept.
	url := serve(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"version":3,"rules":[]}junk`))
	})
	dest := filepath.Join(t.TempDir(), "x.json")
	if err := os.WriteFile(dest, []byte(`{"version":3,"rules":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	err := Download(url, dest, Options{AllowJSON: true})
	if err == nil || !strings.Contains(err.Error(), "JSON") {
		t.Fatalf("trailing-garbage json err = %v", err)
	}
}
