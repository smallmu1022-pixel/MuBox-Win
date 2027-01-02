package settings

import "testing"

// "a b" vs "a-b" and Chinese-only names used to slug to the same
// tag (custom-a-b / custom) and silently share one file.
func TestCustomRuleSetTagNoCollision(t *testing.T) {
	names := []string{"a b", "a-b", "a_b", "广告规则", "直连规则", "Ads", "ads", "!!!", "???"}
	seen := map[string]string{}
	for _, name := range names {
		tag := CustomRuleSetTag(name)
		if prev, dup := seen[tag]; dup {
			t.Fatalf("tag collision: %q and %q both %q", prev, name, tag)
		}
		seen[tag] = name
		if CustomRuleSetTag(name) != tag {
			t.Fatalf("tag not stable for %q", name)
		}
	}
	if LegacyCustomRuleSetTag("a b") != "custom-a-b" {
		t.Fatalf("legacy tag = %q", LegacyCustomRuleSetTag("a b"))
	}
}

// Normalize drops a later set whose name differs only by case.
func TestNormalizeCustomRuleSetCaseCollision(t *testing.T) {
	s := Default()
	s.CustomRuleSets = []CustomRuleSet{
		{Name: "Ads", URL: "https://example.com/a.srs", Action: "proxy", Enabled: true},
		{Name: "ads", URL: "https://example.com/b.srs", Action: "proxy", Enabled: true},
		{Name: "a b", URL: "https://example.com/c.srs", Action: "proxy", Enabled: true},
		{Name: "a-b", URL: "https://example.com/d.srs", Action: "proxy", Enabled: true},
	}
	s.Normalize()
	if len(s.CustomRuleSets) != 3 {
		t.Fatalf("custom sets after normalize = %+v, want 3 (case dup dropped, a b/a-b both kept)", s.CustomRuleSets)
	}
}
