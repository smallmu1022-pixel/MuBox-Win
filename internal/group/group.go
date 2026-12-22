// Package group models node groups for MuBox-Win: subscription
// groups (refreshed from a URL, carrying traffic/expiry info from the
// subscription-userinfo response header) and the built-in manual
// group for hand-imported nodes （自建节点）. Standard library only.
//
// Traffic/expiry display never fabricates numbers: when the panel
// sent no total/expire, the text is empty and the UI shows nothing.
package group

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"mubox-win/internal/node"
)

// Group kinds.
const (
	KindSubscription = "subscription"
	KindManual       = "manual"
)

// ManualGroupID is the fixed id of the built-in manual group.
const ManualGroupID = "manual"

// Group is one node group. Upload/Download/Total are bytes and
// Expire is a unix timestamp in seconds, as reported by the panel's
// subscription-userinfo header; zero means "not reported".
type Group struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Kind      string `json:"kind"` // subscription|manual
	URL       string `json:"url"`
	Enabled   bool   `json:"enabled"`
	UpdatedAt int64  `json:"updatedAt"` // unix seconds of last refresh
	Upload    int64  `json:"upload"`
	Download  int64  `json:"download"`
	Total     int64  `json:"total"`
	Expire    int64  `json:"expire"`
	// AutoUpdate: background refresh when due (Android parity).
	AutoUpdate        bool `json:"autoUpdate"`
	UpdateIntervalMin int  `json:"updateIntervalMin"` // >=15, default 1440
	// DNSPreResolve mirrors Android per-profile dnsPreResolve
	// (default on; nil = on for groups saved before this field).
	DNSPreResolve *bool `json:"dnsPreResolve,omitempty"`
}

// PreResolveEnabled reports the effective DNS pre-resolve toggle.
func (g Group) PreResolveEnabled() bool {
	return g.DNSPreResolve == nil || *g.DNSPreResolve
}

// ManualGroup returns the built-in group holding hand-imported nodes.
func ManualGroup() Group {
	return Group{
		ID:      ManualGroupID,
		Name:    "自建节点",
		Kind:    KindManual,
		Enabled: true,
	}
}

var idCounter atomic.Uint64

// NewID returns a unique group id. Random 64-bit hex; if the system
// RNG ever fails it falls back to time+counter so ids stay unique
// within the process.
func NewID() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err == nil {
		return "g-" + hex.EncodeToString(b[:])
	}
	return fmt.Sprintf("g-%x-%x", time.Now().UnixNano(), idCounter.Add(1))
}

// UserInfo is the parsed subscription-userinfo header. Fields the
// panel did not send stay zero.
type UserInfo struct {
	Upload   int64 `json:"upload"`
	Download int64 `json:"download"`
	Total    int64 `json:"total"`
	Expire   int64 `json:"expire"`
}

// ParseUserInfo parses a subscription-userinfo header value such as
// "upload=123; download=456; total=107374182400; expire=1798761600".
// It is tolerant: unknown keys, extra spaces, comma separators, a
// leading "subscription-userinfo:" prefix, float values and garbage
// entries are all handled; anything unparsable or negative becomes 0
// rather than an invented number.
func ParseUserInfo(header string) UserInfo {
	var info UserInfo
	s := strings.TrimSpace(header)
	if i := strings.Index(s, ":"); i >= 0 && !strings.Contains(s[:i], "=") {
		// Strip a "subscription-userinfo:" style prefix.
		s = s[i+1:]
	}
	fields := strings.FieldsFunc(s, func(r rune) bool {
		return r == ';' || r == ','
	})
	for _, f := range fields {
		key, value, ok := strings.Cut(f, "=")
		if !ok {
			continue
		}
		v := parseNonNegativeInt(value)
		switch strings.ToLower(strings.TrimSpace(key)) {
		case "upload":
			info.Upload = v
		case "download":
			info.Download = v
		case "total":
			info.Total = v
		case "expire":
			info.Expire = v
		}
	}
	return info
}

func parseNonNegativeInt(s string) int64 {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0
	}
	if v, err := strconv.ParseInt(s, 10, 64); err == nil {
		if v < 0 {
			return 0
		}
		return v
	}
	// Some panels send floats (e.g. total=107374182400.0).
	if f, err := strconv.ParseFloat(s, 64); err == nil && f > 0 {
		return int64(f)
	}
	return 0
}

const gib = 1024 * 1024 * 1024

// TrafficText renders "used / total" in GB, e.g. "13.47 GB / 1000 GB".
// Without a reported total it returns "" — never a made-up quota.
// Used is upload+download as reported, shown as-is even if it
// exceeds the total (that is the panel's number, not ours to clamp).
func (g Group) TrafficText() string {
	if g.Total <= 0 {
		return ""
	}
	used := float64(g.Upload+g.Download) / gib
	total := float64(g.Total) / gib
	return fmt.Sprintf("%.2f GB / %s GB", used, trimFloat(total))
}

func trimFloat(v float64) string {
	s := strconv.FormatFloat(v, 'f', 2, 64)
	s = strings.TrimRight(s, "0")
	return strings.TrimRight(s, ".")
}

// ExpireText renders the expiry date as YYYY-MM-DD in local time.
// Without a reported expiry it returns "".
func (g Group) ExpireText() string {
	if g.Expire <= 0 {
		return ""
	}
	expire := g.Expire
	if expire > 1e11 {
		// Milliseconds from a nonstandard panel.
		expire /= 1000
	}
	return time.Unix(expire, 0).Local().Format("2006-01-02")
}

// PreserveSelection reports whether a node with the previously
// selected name still exists after a subscription refresh, so the
// app can keep the selection (matched by name, like Android) or
// tell the user it is gone instead of silently switching.
func PreserveSelection(oldSelectedName string, newNodes []*node.Node) (found bool) {
	name := strings.TrimSpace(oldSelectedName)
	if name == "" {
		return false
	}
	for _, n := range newNodes {
		if n != nil && n.Name == name {
			return true
		}
	}
	return false
}
