package group

import (
	"encoding/base64"
	"mime"
	"net/http"
	"net/url"
	"path"
	"strings"
	"unicode"
	"unicode/utf8"
)

// ProfileName identifies the airport/subscription name from a
// subscription response, in priority order:
//
//  1. the profile-title header — "base64:xxx", a bare base64 value,
//     percent-encoded text, or plain text;
//  2. the Content-Disposition filename (filename*=UTF-8”... or
//     filename="x"), with its extension stripped;
//  3. the subscription URL's host.
//
// It never returns empty: with no usable header and no host it
// returns "订阅".
func ProfileName(header http.Header, rawURL string) string {
	if header != nil {
		if name := decodeProfileTitle(header.Get("profile-title")); name != "" {
			return name
		}
		if name := dispositionName(header.Get("Content-Disposition")); name != "" {
			return name
		}
	}
	if u, err := url.Parse(strings.TrimSpace(rawURL)); err == nil && u.Hostname() != "" {
		return u.Hostname()
	}
	return "订阅"
}

// decodeProfileTitle handles the profile-title variants panels send.
// A value that decodes to printable UTF-8 via base64 (prefixed or
// bare) is used decoded; anything else is treated as plain text.
// The bare-base64 path is strict (canonical re-encoding must match)
// so a plain ASCII name like "Airport" is not mangled into bytes.
func decodeProfileTitle(v string) string {
	v = strings.TrimSpace(strings.Trim(v, `"`))
	if v == "" {
		return ""
	}
	if rest, ok := cutPrefixFold(v, "base64:"); ok {
		if decoded, err := decodeBase64Loose(strings.TrimSpace(rest)); err == nil {
			return cleanName(decoded)
		}
		return ""
	}
	if decoded, ok := decodeBareBase64(v); ok {
		return cleanName(decoded)
	}
	if strings.Contains(v, "%") {
		if unescaped, err := url.PathUnescape(v); err == nil {
			if name := cleanName(unescaped); name != "" {
				return name
			}
		}
	}
	return cleanName(v)
}

// decodeBareBase64 decodes v only when it is canonically base64
// (re-encoding the result reproduces v) and the result is printable
// UTF-8 text different from v.
func decodeBareBase64(v string) (string, bool) {
	if len(v) < 4 || len(v)%4 == 1 {
		return "", false
	}
	for _, r := range v {
		if !(r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' ||
			r >= '0' && r <= '9' || r == '+' || r == '/' ||
			r == '-' || r == '_' || r == '=') {
			return "", false
		}
	}
	decoded, err := decodeBase64Loose(v)
	if err != nil || decoded == v || !isPrintableText(decoded) {
		return "", false
	}
	// Canonical check: re-encoding must reproduce the input
	// (padding-insensitive), otherwise it was plain text that
	// merely looked like base64.
	reEncoded := []string{
		base64.StdEncoding.EncodeToString([]byte(decoded)),
		base64.RawStdEncoding.EncodeToString([]byte(decoded)),
		base64.URLEncoding.EncodeToString([]byte(decoded)),
		base64.RawURLEncoding.EncodeToString([]byte(decoded)),
	}
	trimmed := strings.TrimRight(v, "=")
	for _, enc := range reEncoded {
		if strings.TrimRight(enc, "=") == trimmed {
			return decoded, true
		}
	}
	return "", false
}

func decodeBase64Loose(s string) (string, error) {
	s = strings.TrimSpace(s)
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding, base64.RawStdEncoding,
		base64.URLEncoding, base64.RawURLEncoding,
	} {
		if b, err := enc.DecodeString(s); err == nil {
			return string(b), nil
		}
	}
	return "", errNotBase64
}

type profileError string

func (e profileError) Error() string { return string(e) }

const errNotBase64 = profileError("not base64")

// dispositionName extracts the filename from a Content-Disposition
// header and strips its extension ("顺畅网络.txt" -> "顺畅网络").
func dispositionName(v string) string {
	v = strings.TrimSpace(v)
	if v == "" {
		return ""
	}
	filename := ""
	if _, params, err := mime.ParseMediaType(v); err == nil {
		// ParseMediaType already decodes filename*=UTF-8''...
		filename = params["filename"]
	}
	if filename == "" {
		filename = manualFilename(v)
	}
	filename = strings.TrimSpace(strings.Trim(filename, `"`))
	// Some panels send a path; keep only the base name.
	filename = path.Base(strings.ReplaceAll(filename, "\\", "/"))
	if ext := path.Ext(filename); ext != "" {
		filename = strings.TrimSuffix(filename, ext)
	}
	if strings.Contains(filename, "%") {
		if unescaped, err := url.PathUnescape(filename); err == nil {
			filename = unescaped
		}
	}
	return cleanName(filename)
}

// manualFilename is the fallback for Content-Disposition values
// mime.ParseMediaType rejects (unquoted non-ASCII, odd spacing).
func manualFilename(v string) string {
	lower := strings.ToLower(v)
	if i := strings.Index(lower, "filename*="); i >= 0 {
		rest := strings.TrimSpace(v[i+len("filename*="):])
		rest = strings.SplitN(rest, ";", 2)[0]
		// charset'lang'value
		if parts := strings.SplitN(rest, "'", 3); len(parts) == 3 {
			rest = parts[2]
		}
		if unescaped, err := url.PathUnescape(strings.Trim(rest, `"`)); err == nil {
			return unescaped
		}
		return strings.Trim(rest, `"`)
	}
	if i := strings.Index(lower, "filename="); i >= 0 {
		rest := strings.TrimSpace(v[i+len("filename="):])
		if strings.HasPrefix(rest, `"`) {
			if end := strings.Index(rest[1:], `"`); end >= 0 {
				return rest[1 : 1+end]
			}
			return strings.Trim(rest, `"`)
		}
		return strings.TrimSpace(strings.SplitN(rest, ";", 2)[0])
	}
	return ""
}

func cutPrefixFold(s, prefix string) (string, bool) {
	if len(s) >= len(prefix) && strings.EqualFold(s[:len(prefix)], prefix) {
		return s[len(prefix):], true
	}
	return "", false
}

// cleanName trims whitespace/control characters and caps the length;
// it returns "" for anything that is not printable text.
func cleanName(s string) string {
	s = strings.TrimSpace(s)
	if s == "" || !isPrintableText(s) {
		return ""
	}
	runes := []rune(s)
	if len(runes) > 64 {
		runes = runes[:64]
	}
	return strings.TrimSpace(string(runes))
}

func isPrintableText(s string) bool {
	if !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return false
		}
	}
	return strings.TrimSpace(s) != ""
}
