package group

import (
	"fmt"
	"strings"
)

// RenameGroup renames any group — subscription, the built-in manual
// group （自建节点） or a custom group (Liu: 订阅分组包括自建节点都
// 可以改名）. Empty and duplicate names (case-insensitive) are
// explicit errors and leave the slice unchanged.
func RenameGroup(groups []Group, id, name string) ([]Group, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return groups, fmt.Errorf("分组名不能为空")
	}
	idx := -1
	for i, g := range groups {
		if g.ID == id {
			idx = i
			continue
		}
		if strings.EqualFold(strings.TrimSpace(g.Name), name) {
			return groups, fmt.Errorf("已存在同名分组「%s」", name)
		}
	}
	if idx < 0 {
		return groups, fmt.Errorf("分组不存在")
	}
	out := make([]Group, len(groups))
	copy(out, groups)
	out[idx].Name = name
	return out, nil
}

// NewCustomGroup creates a user group for hand-imported nodes
// (single-node import target choice, 含新建分组）. Kind is manual:
// no subscription URL, never refreshed away.
func NewCustomGroup(groups []Group, name string) (Group, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return Group{}, fmt.Errorf("新分组名不能为空")
	}
	for _, g := range groups {
		if strings.EqualFold(strings.TrimSpace(g.Name), name) {
			return Group{}, fmt.Errorf("已存在同名分组「%s」，请直接选择它", name)
		}
	}
	return Group{ID: NewID(), Name: name, Kind: KindManual, Enabled: true}, nil
}

// FindGroup returns the group with id, if present.
func FindGroup(groups []Group, id string) (Group, bool) {
	for _, g := range groups {
		if g.ID == id {
			return g, true
		}
	}
	return Group{}, false
}
