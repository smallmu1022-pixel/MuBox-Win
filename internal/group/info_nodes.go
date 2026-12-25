package group

import (
	"encoding/base64"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var (
	reGB     = regexp.MustCompile(`([0-9]+(?:\.[0-9]+)?)\s*(GB|TB|MB)`)
	reDate   = regexp.MustCompile(`(20[0-9]{2})[-/.]([0-9]{1,2})[-/.]([0-9]{1,2})`)
	reRemain = regexp.MustCompile(`剩余(?:流量)?[:：]?\s*([0-9]+(?:\.[0-9]+)?)\s*(GB|TB|MB)`)
	reUsed   = regexp.MustCompile(`(?:已用|已使用)(?:流量)?[:：]?\s*([0-9]+(?:\.[0-9]+)?)\s*(GB|TB|MB)`)
	reTotal  = regexp.MustCompile(`(?:总流量|总量)[:：]?\s*([0-9]+(?:\.[0-9]+)?)\s*(GB|TB|MB)`)
)

func toBytes(v, unit string) int64 {
	f, err := strconv.ParseFloat(v, 64)
	if err != nil {
		return 0
	}
	switch strings.ToUpper(unit) {
	case "TB":
		f *= 1024 * gib
	case "MB":
		f *= 1024 * 1024
	default:
		f *= gib
	}
	return int64(f)
}

// ParseInfoFromBody extracts traffic/expiry from airport info-node
// names （剩余流量/套餐到期） when the panel sent no
// subscription-userinfo header. Never fabricates: only numbers
// literally present in names are used.
func ParseInfoFromBody(body []byte) UserInfo {
	text := string(body)
	if !strings.Contains(text, "://") {
		for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
			if b, err := enc.DecodeString(strings.TrimSpace(text)); err == nil {
				text = string(b)
				break
			}
		}
	}
	var info UserInfo
	var remain, used int64
	for _, line := range strings.FieldsFunc(text, func(r rune) bool { return r == '\n' || r == '\r' }) {
		name := line
		if u, err := url.Parse(strings.TrimSpace(line)); err == nil && u.Fragment != "" {
			name = u.Fragment
		}
		if m := reRemain.FindStringSubmatch(name); m != nil && remain == 0 {
			remain = toBytes(m[1], m[2])
		}
		if m := reUsed.FindStringSubmatch(name); m != nil && used == 0 {
			used = toBytes(m[1], m[2])
		}
		if m := reTotal.FindStringSubmatch(name); m != nil && info.Total == 0 {
			info.Total = toBytes(m[1], m[2])
		}
		if (strings.Contains(name, "到期") || strings.Contains(name, "过期")) && info.Expire == 0 {
			if m := reDate.FindStringSubmatch(name); m != nil {
				y, _ := strconv.Atoi(m[1])
				mo, _ := strconv.Atoi(m[2])
				d, _ := strconv.Atoi(m[3])
				info.Expire = time.Date(y, time.Month(mo), d, 23, 59, 59, 0, time.Local).Unix()
			}
		}
	}
	if used > 0 {
		info.Download = used
	}
	if info.Total == 0 && remain > 0 && used > 0 {
		info.Total = remain + used
	}
	return info
}

// MergeInfo fills zero fields of a from b.
func MergeInfo(a, b UserInfo) UserInfo {
	if a.Upload == 0 {
		a.Upload = b.Upload
	}
	if a.Download == 0 {
		a.Download = b.Download
	}
	if a.Total == 0 {
		a.Total = b.Total
	}
	if a.Expire == 0 {
		a.Expire = b.Expire
	}
	return a
}

// MergePeekUserInfo merges traffic/expiry info from a peek
// response (a second UA family fetched only because the first
// response lacked subscription-userinfo) into current. It
// deliberately takes no node list and returns none: Beta1 code
// replaced the whole node set when the peek parsed at least as
// many nodes, which could swap fresh nodes back to a stale
// cached format from another UA family (Liu: some airports
// never showed the latest data). Peek may fill info only.
func MergePeekUserInfo(current UserInfo, peekHeader http.Header, peekBody []byte) UserInfo {
	peek := ParseUserInfo(peekHeader.Get("subscription-userinfo"))
	peek = MergeInfo(peek, ParseInfoFromBody(peekBody))
	return MergeInfo(current, peek)
}
