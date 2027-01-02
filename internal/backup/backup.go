// Package backup implements nodes-only backup/restore, same scope as
// Android: node links and subscription URLs only. Settings, rules and
// theme are never written into a backup file.
package backup

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"mubox-win/internal/node"
)

// File is the on-disk backup format. It deliberately has no settings,
// rule or theme fields.
type File struct {
	Version       int           `json:"version"`
	Nodes         []string      `json:"nodes"`
	Subscriptions []string      `json:"subscriptions"`
	Groups        []GroupBackup `json:"groups,omitempty"`
	// ManualGroups preserves custom manual groups (name + nodes,
	// URL empty). Absent in older backups: their flat Nodes list
	// restores into the built-in manual group as before.
	ManualGroups []GroupBackup `json:"manualGroups,omitempty"`
}

// GroupBackup preserves grouping (name/URL/its nodes; URL empty
// for manual groups). Still nodes/subscriptions only: no
// settings, rules or theme, and no chain-front selections.
type GroupBackup struct {
	Name  string   `json:"name"`
	URL   string   `json:"url"`
	Nodes []string `json:"nodes"`
}

// Export renders a backup from raw node links and subscription URLs.
func Export(rawNodes, subscriptions []string) ([]byte, error) {
	f := File{Version: 1, Nodes: rawNodes, Subscriptions: subscriptions}
	if f.Nodes == nil {
		f.Nodes = []string{}
	}
	if f.Subscriptions == nil {
		f.Subscriptions = []string{}
	}
	return json.MarshalIndent(f, "", "  ")
}

// Result is a validated import.
type Result struct {
	Nodes         []*node.Node
	Subscriptions []string
	Groups        []GroupResult
	ManualGroups  []GroupResult
	Skipped       int
	Errors        []string
}

// GroupResult is one restored group with its nodes (subscription
// group, or custom manual group in ManualGroups).
type GroupResult struct {
	Name  string
	URL   string
	Nodes []*node.Node
}

// Import size caps. A backup is hand-carried JSON; anything past
// these bounds is a corrupt or hostile file, and restoring it
// would bury the app in tens of thousands of nodes/groups. The
// whole file is rejected explicitly, current data untouched.
const (
	MaxNodes         = 10000 // across flat list and every group
	MaxGroups        = 200   // subscription + manual groups
	MaxSubscriptions = 200
)

// Import parses and validates a backup. Invalid or XHTTP links are
// reported per item and skipped; a file that is not a MuBox backup
// (e.g. a settings export) is rejected outright. Decoding is
// strict: trailing garbage after the JSON object rejects the
// file, node/group counts are capped, and duplicates (same node
// fingerprint within a list, same subscription URL, same group)
// are folded into Skipped instead of restored twice.
func Import(data []byte) (*Result, error) {
	var f File
	dec := json.NewDecoder(strings.NewReader(string(data)))
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("备份文件格式错误: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, fmt.Errorf("备份文件格式错误: JSON 后有多余数据，已拒绝恢复")
	}
	if (f.Version != 1 && f.Version != 2) || (f.Nodes == nil && f.Subscriptions == nil) {
		return nil, fmt.Errorf("不是 MuBox 节点备份文件（备份只含节点与订阅，不含设置/规则/主题）")
	}
	totalNodes := len(f.Nodes)
	for _, gb := range f.Groups {
		totalNodes += len(gb.Nodes)
	}
	for _, gb := range f.ManualGroups {
		totalNodes += len(gb.Nodes)
	}
	if totalNodes > MaxNodes {
		return nil, fmt.Errorf("备份节点过多（%d 个，上限 %d），已拒绝恢复", totalNodes, MaxNodes)
	}
	if len(f.Groups)+len(f.ManualGroups) > MaxGroups {
		return nil, fmt.Errorf("备份分组过多（%d 个，上限 %d），已拒绝恢复",
			len(f.Groups)+len(f.ManualGroups), MaxGroups)
	}
	if len(f.Subscriptions) > MaxSubscriptions {
		return nil, fmt.Errorf("备份订阅过多（%d 个，上限 %d），已拒绝恢复",
			len(f.Subscriptions), MaxSubscriptions)
	}
	res := &Result{}
	parseList := func(raws []string) []*node.Node {
		var out []*node.Node
		seen := map[string]bool{}
		for _, raw := range raws {
			n, err := node.ParseLink(raw)
			if err != nil {
				res.Errors = append(res.Errors, err.Error())
				continue
			}
			if node.IsInfoNode(n) {
				res.Skipped++
				continue
			}
			if seen[n.ID()] {
				res.Skipped++ // duplicate fingerprint in this list
				continue
			}
			seen[n.ID()] = true
			out = append(out, n)
		}
		return out
	}
	res.Nodes = parseList(f.Nodes)
	seenGroup := map[string]bool{}
	for _, gb := range f.Groups {
		key := "sub\x00" + strings.TrimSpace(gb.URL) + "\x00" + strings.TrimSpace(gb.Name)
		if seenGroup[key] {
			res.Skipped += len(gb.Nodes)
			continue
		}
		seenGroup[key] = true
		res.Groups = append(res.Groups, GroupResult{
			Name: gb.Name, URL: gb.URL, Nodes: parseList(gb.Nodes)})
	}
	for _, gb := range f.ManualGroups {
		key := "manual\x00" + strings.TrimSpace(gb.Name)
		if strings.TrimSpace(gb.Name) != "" && seenGroup[key] {
			res.Skipped += len(gb.Nodes)
			continue
		}
		seenGroup[key] = true
		res.ManualGroups = append(res.ManualGroups, GroupResult{
			Name: gb.Name, Nodes: parseList(gb.Nodes)})
	}
	seenSub := map[string]bool{}
	for _, u := range f.Subscriptions {
		u = strings.TrimSpace(u)
		if strings.HasPrefix(u, "http://") || strings.HasPrefix(u, "https://") {
			if seenSub[u] {
				res.Skipped++
				continue
			}
			seenSub[u] = true
			res.Subscriptions = append(res.Subscriptions, u)
		} else if u != "" {
			res.Errors = append(res.Errors, "订阅地址无效，已跳过")
		}
	}
	return res, nil
}

// ExportGroups renders a v2 backup preserving subscription groups;
// built-in manual nodes stay in the flat Nodes list.
func ExportGroups(manualNodes []string, groups []GroupBackup) ([]byte, error) {
	return ExportAll(manualNodes, nil, groups)
}

// ExportAll renders a v2 backup with every group kind: built-in
// manual nodes flat, custom manual groups (name + nodes) in
// ManualGroups, subscription groups in Groups. Settings and
// chain-front selections are never included.
func ExportAll(manualNodes []string, manualGroups, groups []GroupBackup) ([]byte, error) {
	f := File{Version: 2, Nodes: manualNodes, Groups: groups, ManualGroups: manualGroups}
	if f.Nodes == nil {
		f.Nodes = []string{}
	}
	for _, g := range groups {
		if g.URL != "" {
			f.Subscriptions = append(f.Subscriptions, g.URL)
		}
	}
	if f.Subscriptions == nil {
		f.Subscriptions = []string{}
	}
	return json.MarshalIndent(f, "", "  ")
}
