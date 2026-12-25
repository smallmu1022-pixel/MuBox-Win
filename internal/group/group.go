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
	// DNSPreResolveServer: cloudflare|google|alidns (Android
	// subscription-options dialog radio; empty = cloudflare,
	// Liu 2026-12-24 kept the CF default — the frontcache
	// circuit breaker, not a default change, stops the
	// 1.1.1.1 timeout flood when CF is unreachable).
	DNSPreResolveServer string `json:"dnsPreResolveServer,omitempty"`
	// DNSOverride: write pre-resolved node IPs into the generated
	// config server field (nil = off, Android default).
	DNSOverride *bool `json:"dnsOverride,omitempty"`
	// LastRoute is the route memory: name of the last successful
	// subscription fetch route (direct|doh-direct|proxy), tried
	// first on the next update. Route name only — never the URL
	// or token. Empty on groups saved before Beta3 (original
	// route order). Not carried in backups (GroupBackup has no
	// such field); restored groups relearn on first update.
	LastRoute string `json:"lastRoute,omitempty"`
}

// Pre-resolve DNS server choices (Android dialog radio options).
const (
	PreResolveCloudflare = "cloudflare"
	PreResolveGoogle     = "google"
	PreResolveAliDNS     = "alidns"
)

// NormalizePreResolveServer maps any stored/entered value to a
// known choice; unknown/empty becomes the Cloudflare default
// (Liu 2026-12-24: keep CF default; unreachable-CF timeout
// flooding is handled by the frontcache circuit breaker).
func NormalizePreResolveServer(v string) string {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case PreResolveGoogle, "8.8.8.8":
		return PreResolveGoogle
	case PreResolveAliDNS, "ali", "223.5.5.5":
		return PreResolveAliDNS
	default:
		return PreResolveCloudflare
	}
}

// PreResolveServerChoice is the effective radio selection.
func (g Group) PreResolveServerChoice() string {
	return NormalizePreResolveServer(g.DNSPreResolveServer)
}

// PreResolveServerIP is the DoH resolver IP for the choice.
func (g Group) PreResolveServerIP() string {
	switch g.PreResolveServerChoice() {
	case PreResolveGoogle:
		return "8.8.8.8"
	case PreResolveAliDNS:
		return "223.5.5.5"
	default:
		return "1.1.1.1"
	}
}

// PreResolveServerLabel is the dialog/log label, e.g.
// "阿里 DNS (223.5.5.5)" — the log line proves which server ran.
func (g Group) PreResolveServerLabel() string {
	switch g.PreResolveServerChoice() {
	case PreResolveGoogle:
		return "Google (8.8.8.8)"
	case PreResolveAliDNS:
		return "阿里 DNS (223.5.5.5)"
	default:
		return "Cloudflare (1.1.1.1)"
	}
}

// DNSOverrideEnabled reports the effective DNS 覆写 toggle.
func (g Group) DNSOverrideEnabled() bool {
	return g.DNSOverride != nil && *g.DNSOverride
}

// PinServerIP reports whether the pre-resolved server IP may be
// written into the outbound (replacing the domain). Only DNS 覆写
// allows that — the same promise the subscription dialog and the
// Android app make. DNS 预解析 alone only warms the cache; the
// domain stays and the kernel bootstrap resolver resolves it fresh
// at dial time. Pinning on pre-resolve alone broke 良心云 nodes
// (Liu log 2026-12-23 #112): every node pinned a cached IP
// (cache_hit=true, pinned_server_ip=1/1, 覆写 off) and connections
// were forcibly closed after ~5s or payload-corrupted ("tls: first
// record does not look like a TLS handshake"), while a node whose
// pre-resolution missed (pinned=0/1) dialed by domain and worked.
func (g Group) PinServerIP() bool {
	return g.DNSOverrideEnabled()
}

// SetDNSOverride records an explicit DNS 覆写 choice.
func (g *Group) SetDNSOverride(enabled bool) {
	v := enabled
	g.DNSOverride = &v
}

// PreResolveEnabled reports the effective DNS pre-resolve toggle.
func (g Group) PreResolveEnabled() bool {
	return g.DNSPreResolve == nil || *g.DNSPreResolve
}

// SetPreResolveEnabled records an explicit DNS pre-resolve choice
// (e.g. the checkbox shown before saving an imported subscription),
// so an unchecked choice persists as false instead of falling back
// to the default-on nil state.
func (g *Group) SetPreResolveEnabled(enabled bool) {
	v := enabled
	g.DNSPreResolve = &v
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
	remain := total - used
	if remain < 0 {
		remain = 0
	}
	return fmt.Sprintf("已用 %.2f GB / 总量 %s GB · 剩余 %.2f GB", used, trimFloat(total), remain)
}

// RemainingDays until expiry; -1 when not reported.
func (g Group) RemainingDays() int {
	if g.Expire <= 0 {
		return -1
	}
	expire := g.Expire
	if expire > 1e11 {
		expire /= 1000
	}
	d := time.Until(time.Unix(expire, 0))
	if d < 0 {
		return 0
	}
	return int(d.Hours() / 24)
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
