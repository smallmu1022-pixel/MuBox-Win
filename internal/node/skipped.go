package node

import (
	"errors"
	"fmt"
	"sort"
	"strings"
)

// SkippedNode is one subscription/import entry that was recognised
// but not imported because the Windows build does not support it
// (XHTTP transport, OpenVPN/other Clash types, unsupported
// protocol/transport/security) or because it is a reminder entry
// (Category "reminder", e.g. a VPN Gate notice node with no
// server/port). Structured at the parse source so summaries can
// aggregate by category instead of the frontend guessing counts
// from warning strings (Liu screenshot 2026-12-25: the update
// summary listed every XHTTP/OpenVPN warning line by line and
// buried the per-airport results). Name/Reason never carry
// credentials or links.
type SkippedNode struct {
	Name     string
	Category string // "xhttp" | clash/sing-box type e.g. "openvpn" | "other" | "reminder"
	Reason   string
}

// skippedError carries a SkippedNode through the existing
// (link, error) conversion signatures; Error() keeps the exact
// historical warning text for logs and single-link callers.
type skippedError struct{ node SkippedNode }

func (e *skippedError) Error() string { return e.node.Reason }

func newSkipped(name, category, reason string) error {
	return &skippedError{node: SkippedNode{
		Name: strings.TrimSpace(name), Category: category, Reason: reason,
	}}
}

// AsSkipped reports whether err is a structured skipped-node
// rejection and returns its record.
func AsSkipped(err error) (SkippedNode, bool) {
	var se *skippedError
	if errors.As(err, &se) {
		return se.node, true
	}
	return SkippedNode{}, false
}

// addParseError routes one per-entry parse failure: structured
// skipped nodes go to SkippedNodes (aggregated in summaries,
// itemised only in the log), everything else stays an Error line.
func (r *ImportResult) addParseError(err error) {
	if sn, ok := AsSkipped(err); ok {
		r.SkippedNodes = append(r.SkippedNodes, sn)
		return
	}
	r.Errors = append(r.Errors, err.Error())
}

func skippedCategoryLabel(category string) string {
	switch strings.ToLower(category) {
	case "xhttp", "splithttp":
		return "XHTTP"
	case "openvpn":
		return "OpenVPN"
	case "wireguard":
		return "WireGuard"
	case "other":
		return "其他"
	default:
		return category
	}
}

// SkippedSummaryLine aggregates skipped nodes into the single
// summary line, e.g. "跳过不支持节点 6 个（XHTTP 3、OpenVPN 3）".
// Reminder entries (VPN Gate notices and the like) are the node's
// own text, not unsupported nodes: excluded from the count and
// never itemised in the summary. Returns "" when nothing counts,
// so callers show no fold line at all.
func SkippedSummaryLine(skipped []SkippedNode) string {
	counts := map[string]int{}
	total := 0
	for _, sn := range skipped {
		if sn.Category == "reminder" {
			continue
		}
		cat := strings.ToLower(strings.TrimSpace(sn.Category))
		if cat == "" {
			cat = "other"
		}
		if cat == "splithttp" {
			cat = "xhttp"
		}
		counts[cat]++
		total++
	}
	if total == 0 {
		return ""
	}
	cats := make([]string, 0, len(counts))
	for c := range counts {
		cats = append(cats, c)
	}
	// XHTTP first, 其他 last, the rest by count desc then name —
	// stable wording across updates of the same subscription.
	sort.Slice(cats, func(i, j int) bool {
		rank := func(c string) int {
			switch c {
			case "xhttp":
				return 0
			case "other":
				return 2
			default:
				return 1
			}
		}
		if rank(cats[i]) != rank(cats[j]) {
			return rank(cats[i]) < rank(cats[j])
		}
		if counts[cats[i]] != counts[cats[j]] {
			return counts[cats[i]] > counts[cats[j]]
		}
		return cats[i] < cats[j]
	})
	parts := make([]string, 0, len(cats))
	for _, c := range cats {
		parts = append(parts, fmt.Sprintf("%s %d", skippedCategoryLabel(c), counts[c]))
	}
	return fmt.Sprintf("跳过不支持节点 %d 个（%s），明细见日志", total, strings.Join(parts, "、"))
}

// isReminderName matches node entries that are notices rather
// than usable nodes (VPN Gate warnings etc.): when such an entry
// also lacks server/port it is a reminder, not an unsupported
// node, and must not inflate the skipped count.
func isReminderName(name string) bool {
	return strings.Contains(strings.ToLower(name), "vpn gate")
}
