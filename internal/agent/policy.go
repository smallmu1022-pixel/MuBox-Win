package agent

import "fmt"

// AllowedActionKinds is the complete manual-adoption whitelist.
// Everything else — shell, arbitrary URLs/files, direct settings
// writes, disconnect, kernel config edits — is forbidden in every
// mode, and the app layer must refuse it even if a stale or forged
// frontend request asks for it.
var AllowedActionKinds = map[string]bool{
	ActionApplyFronts:     true,
	ActionSelectNode:      true,
	ActionTestDelays:      true,
	ActionTestChain:       true,
	ActionRefreshSubs:     true,
	ActionRefreshRuleSets: true,
	ActionGotoPage:        true,
}

// AllowedPages limits goto_page to existing app pages.
var AllowedPages = map[string]bool{
	"dashboard": true, "nodes": true, "connect": true, "route": true,
	"dns": true, "perapp": true, "agent-diagnose": true, "agent-log": true,
	"backup": true, "about": true,
}

// ValidateActionKind rejects any action outside the whitelist.
func ValidateActionKind(kind string) error {
	if !AllowedActionKinds[kind] {
		return fmt.Errorf("猫猫顾问动作不在白名单内，已拒绝: %s", kind)
	}
	return nil
}

// ValidatePage rejects navigation targets outside the app.
func ValidatePage(page string) error {
	if !AllowedPages[page] {
		return fmt.Errorf("猫猫顾问跳转页面不在白名单内，已拒绝: %s", page)
	}
	return nil
}
