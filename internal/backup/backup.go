// Package backup implements nodes-only backup/restore, same scope as
// Android: node links and subscription URLs only. Settings, rules and
// theme are never written into a backup file.
package backup

import (
	"encoding/json"
	"fmt"
	"strings"

	"mubox-win/internal/node"
)

// File is the on-disk backup format. It deliberately has no settings,
// rule or theme fields.
type File struct {
	Version       int      `json:"version"`
	Nodes         []string `json:"nodes"`
	Subscriptions []string `json:"subscriptions"`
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
	Skipped       int
	Errors        []string
}

// Import parses and validates a backup. Invalid or XHTTP links are
// reported per item and skipped; a file that is not a MuBox backup
// (e.g. a settings export) is rejected outright.
func Import(data []byte) (*Result, error) {
	var f File
	dec := json.NewDecoder(strings.NewReader(string(data)))
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("备份文件格式错误: %w", err)
	}
	if f.Version != 1 || (f.Nodes == nil && f.Subscriptions == nil) {
		return nil, fmt.Errorf("不是 MuBox 节点备份文件（备份只含节点与订阅，不含设置/规则/主题）")
	}
	res := &Result{}
	for _, raw := range f.Nodes {
		n, err := node.ParseLink(raw)
		if err != nil {
			res.Errors = append(res.Errors, err.Error())
			continue
		}
		if node.IsInfoNode(n) {
			res.Skipped++
			continue
		}
		res.Nodes = append(res.Nodes, n)
	}
	for _, u := range f.Subscriptions {
		u = strings.TrimSpace(u)
		if strings.HasPrefix(u, "http://") || strings.HasPrefix(u, "https://") {
			res.Subscriptions = append(res.Subscriptions, u)
		} else if u != "" {
			res.Errors = append(res.Errors, "订阅地址无效，已跳过")
		}
	}
	return res, nil
}
