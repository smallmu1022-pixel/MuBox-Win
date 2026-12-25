package settings

import (
	"encoding/json"
	"testing"
)

// Beta5 throughput A/B settings: old files without the fields and
// illegal values must land on the previous behaviour
// (default/1400/mux off); legal values survive a save/load round trip.
func TestThroughputSettingsCompat(t *testing.T) {
	// Old settings file: fields absent.
	var old Settings
	if err := json.Unmarshal([]byte(`{"mode":"global","takeoverMode":"tun"}`), &old); err != nil {
		t.Fatal(err)
	}
	old.Normalize()
	if old.TunStack != "default" || old.TunMTU != 1400 || old.FrontMultiplex {
		t.Fatalf("old file must default default/1400/off: %+v", old)
	}

	// Illegal and stale gvisor/mixed values fall back to default
	// (no with_gvisor in our build: they would be a fake A/B).
	for _, stale := range []string{"bogus", "gvisor", "mixed", ""} {
		bad := Settings{TunStack: stale, TunMTU: 9000}
		bad.Normalize()
		if bad.TunStack != "default" || bad.TunMTU != 1400 {
			t.Fatalf("stale/illegal %q must fall back default/1400: %+v", stale, bad)
		}
		if bad.EffectiveTunStack() != "default" || bad.EffectiveTunMTU() != 1400 {
			t.Fatalf("effective helpers must fall back for %q: %+v", stale, bad)
		}
	}

	// Legal values round-trip through JSON + Normalize.
	for _, stack := range []string{"default", "system"} {
		for _, mtu := range []int{1280, 1400, 1500} {
			s := Settings{TunStack: stack, TunMTU: mtu, FrontMultiplex: true}
			raw, err := json.Marshal(s)
			if err != nil {
				t.Fatal(err)
			}
			var back Settings
			if err := json.Unmarshal(raw, &back); err != nil {
				t.Fatal(err)
			}
			back.Normalize()
			if back.TunStack != stack || back.TunMTU != mtu || !back.FrontMultiplex {
				t.Fatalf("round trip lost档位 %s/%d: %+v", stack, mtu, back)
			}
			if back.EffectiveTunStack() != stack || back.EffectiveTunMTU() != mtu {
				t.Fatalf("effective helpers wrong for %s/%d", stack, mtu)
			}
		}
	}

	// Fresh-install defaults equal the previous behaviour.
	d := Default()
	if d.TunStack != "default" || d.TunMTU != 1400 || d.FrontMultiplex {
		t.Fatalf("Default() must be default/1400/off: %+v", d)
	}
}
