package settings

import (
	"encoding/json"
	"testing"
)

// Batch 3 TUN + throughput settings: the old system stack is
// deleted — a stale tunStack:"system" in an old file migrates
// to the new stack (key ignored, never written back, no
// crash). Every new knob defaults to the previous hard-coded
// behaviour; illegal values fall back, legal档位 round-trip.
func TestThroughputSettingsCompat(t *testing.T) {
	// Old settings file with the removed stack档位 set to the
	// old system stack, plus the long-removed multiplex key.
	var old Settings
	staleKey := "front" + "Multiplex" // removed Beta3 switch
	if err := json.Unmarshal([]byte(`{"mode":"global","takeoverMode":"tun","tunStack":"system","`+staleKey+`":true}`), &old); err != nil {
		t.Fatal(err)
	}
	old.Normalize()
	if old.TunMTU != 1400 || old.TunMTUAuto || old.TunStrictRoute ||
		old.TunUDPTimeoutSec != 300 || old.TunUDPNATMax != 0 ||
		old.TunUDPFiltering != "endpoint_independent" ||
		old.Hy2BBRProfile != "" || old.Hy2UpMbps != 0 || old.Hy2DownMbps != 0 {
		t.Fatalf("old file must land on previous behaviour: %+v", old)
	}
	raw, err := json.Marshal(old)
	if err != nil {
		t.Fatal(err)
	}
	if containsKey(raw, "tunStack") || containsKey(raw, staleKey) {
		t.Fatalf("removed keys must not be written back: %s", raw)
	}

	// Illegal values fall back to the previous behaviour.
	bad := Settings{
		TunMTU: 9000, TunUDPTimeoutSec: 999, TunUDPNATMax: 12345,
		TunUDPFiltering: "bogus", Hy2BBRProfile: "turbo",
		Hy2UpMbps: -5, Hy2DownMbps: 999999,
	}
	bad.Normalize()
	if bad.TunMTU != 1400 || bad.TunUDPTimeoutSec != 300 || bad.TunUDPNATMax != 0 ||
		bad.TunUDPFiltering != "endpoint_independent" || bad.Hy2BBRProfile != "" ||
		bad.Hy2UpMbps != 0 || bad.Hy2DownMbps != MaxHy2Mbps {
		t.Fatalf("illegal values must fall back/clamp: %+v", bad)
	}
	if bad.EffectiveTunMTU() != 1400 || bad.EffectiveTunUDPTimeoutSec() != 300 ||
		bad.EffectiveTunUDPNATMax() != 0 ||
		bad.EffectiveTunUDPFiltering() != "endpoint_independent" ||
		bad.EffectiveHy2BBRProfile() != "" {
		t.Fatalf("effective helpers must fall back: %+v", bad)
	}

	// Legal档位 round-trip through JSON + Normalize.
	s := Settings{
		TunMTU: 1500, TunMTUAuto: true, TunStrictRoute: true,
		TunUDPTimeoutSec: 600, TunUDPNATMax: 8192,
		TunUDPFiltering: "address_dependent",
		Hy2BBRProfile:   "aggressive", Hy2UpMbps: 100, Hy2DownMbps: 200,
	}
	raw, err = json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	var back Settings
	if err := json.Unmarshal(raw, &back); err != nil {
		t.Fatal(err)
	}
	back.Normalize()
	if back.TunMTU != 1500 || !back.TunMTUAuto || !back.TunStrictRoute ||
		back.TunUDPTimeoutSec != 600 || back.TunUDPNATMax != 8192 ||
		back.TunUDPFiltering != "address_dependent" ||
		back.Hy2BBRProfile != "aggressive" || back.Hy2UpMbps != 100 ||
		back.Hy2DownMbps != 200 {
		t.Fatalf("round trip lost档位: %+v", back)
	}
	if back.EffectiveTunMTU() != 1500 || back.EffectiveTunUDPTimeoutSec() != 600 ||
		back.EffectiveTunUDPNATMax() != 8192 ||
		back.EffectiveTunUDPFiltering() != "address_dependent" ||
		back.EffectiveHy2BBRProfile() != "aggressive" ||
		back.EffectiveHy2UpMbps() != 100 || back.EffectiveHy2DownMbps() != 200 {
		t.Fatalf("effective helpers wrong: %+v", back)
	}

	// Fresh-install defaults equal the previous behaviour.
	d := Default()
	if d.TunMTU != 1400 || d.TunMTUAuto || d.TunStrictRoute ||
		d.TunUDPTimeoutSec != 300 || d.TunUDPNATMax != 0 ||
		d.TunUDPFiltering != "endpoint_independent" ||
		d.Hy2BBRProfile != "" || d.Hy2UpMbps != 0 || d.Hy2DownMbps != 0 {
		t.Fatalf("Default() must equal previous behaviour: %+v", d)
	}
}

func containsKey(raw []byte, key string) bool {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		return false
	}
	_, ok := m[key]
	return ok
}
