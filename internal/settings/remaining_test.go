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

func TestNormalizeNodeLayout(t *testing.T) {
	for _, tc := range []struct{ in, want int }{{1, 1}, {2, 2}, {4, 4}, {0, 2}, {3, 2}, {-1, 2}} {
		s := Default()
		s.NodeLayout = tc.in
		s.Normalize()
		if s.NodeLayout != tc.want {
			t.Fatalf("NodeLayout %d -> %d, want %d", tc.in, s.NodeLayout, tc.want)
		}
	}
	if Default().NodeLayout != 2 {
		t.Fatalf("default NodeLayout = %d, want 2", Default().NodeLayout)
	}
}
