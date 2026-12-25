package settings

import "testing"

func TestAdvisorPatrolDefaultsAndNormalize(t *testing.T) {
	d := Default()
	if d.AdvisorPatrolEnabled {
		t.Fatal("patrol must default OFF")
	}
	s := Settings{AdvisorPatrolEnabled: true, AdvisorPatrolIntervalMin: 7}
	s.Normalize()
	if s.AdvisorPatrolIntervalMin != 10 {
		t.Fatalf("illegal interval must fall back to 10, got %d", s.AdvisorPatrolIntervalMin)
	}
	s.AdvisorPatrolIntervalMin = 30
	s.Normalize()
	if s.AdvisorPatrolIntervalMin != 30 || !s.AdvisorPatrolEnabled {
		t.Fatal("legal patrol settings must survive Normalize")
	}
	// Old settings file: zero values -> off + 10.
	old := Settings{}
	old.Normalize()
	if old.AdvisorPatrolEnabled || old.AdvisorPatrolIntervalMin != 10 {
		t.Fatal("old file must read patrol off/10")
	}
}
