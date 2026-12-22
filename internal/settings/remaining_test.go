package settings

import "testing"

func TestNormalizeRemaining(t *testing.T) {
	s := Default()
	s.CustomRuleSets = []CustomRuleSet{
		{Name: "a", URL: "https://x/a.srs", Action: "direct", Enabled: true},
		{Name: "a", URL: "https://x/b.srs"},
		{Name: "bad", URL: "ftp://x"},
	}
	s.Combos = []Combo{{Name: "c1", ExitNode: "UK", Fronts: []string{"HK", "HK", "UK"}, Mode: "global"}}
	s.ActiveCombo = "c1"
	s.CollapsedGroups = []string{"g1", "g1", ""}
	s.Normalize()
	if len(s.CustomRuleSets) != 1 || len(s.Combos) != 1 ||
		len(s.Combos[0].Fronts) != 1 || s.ActiveCombo != "c1" ||
		len(s.CollapsedGroups) != 1 || s.HealthIntervalSec != 60 {
		t.Fatalf("normalize remaining: %+v", s)
	}
}
