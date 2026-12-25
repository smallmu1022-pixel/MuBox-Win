package node

import "testing"

// Fingerprint identity (1.0.2): real parameters only, name excluded.
func TestFingerprintRenameKeepsID(t *testing.T) {
	a := mustParse(t, "vless://11111111-2222-4333-8444-555555555555@jp.example.com:443?security=reality&pbk=abc&sid=01&fp=safari#日本高速05")
	b := mustParse(t, "vless://11111111-2222-4333-8444-555555555555@jp.example.com:443?security=reality&pbk=abc&sid=01&fp=safari#JP-改名后")
	if a.ID() != b.ID() {
		t.Fatalf("rename must keep fingerprint: %s vs %s", a.ID(), b.ID())
	}
	if a.LegacyID() == b.LegacyID() {
		t.Fatal("legacy ID included the name, so it must differ after rename")
	}
	// Source/group assignment must not affect identity either.
	b.Source, b.GroupID = "顺畅网络", "g-other"
	if a.ID() != b.ID() {
		t.Fatal("source/group must not affect fingerprint")
	}
}

func TestFingerprintParamChangeChangesID(t *testing.T) {
	base := mustParse(t, "trojan://secret@hk.example.com:443?sni=hk.example.com#香港01")
	for _, raw := range []string{
		"trojan://secret@hk.example.com:8443?sni=hk.example.com#香港01",   // port
		"trojan://other@hk.example.com:443?sni=hk.example.com#香港01",     // password
		"trojan://secret@hk2.example.com:443?sni=hk.example.com#香港01",   // server
		"trojan://secret@hk.example.com:443?sni=other.example.com#香港01", // sni
	} {
		if got := mustParse(t, raw); got.ID() == base.ID() {
			t.Fatalf("param change must change fingerprint: %s", raw)
		}
	}
}

func TestFingerprintSameNameDifferentAirports(t *testing.T) {
	a := mustParse(t, "vless://11111111-2222-4333-8444-555555555555@a.example.com:443?security=tls#日本高速05")
	b := mustParse(t, "vless://99999999-8888-4777-8666-555555555555@b.example.com:443?security=tls#日本高速05")
	if a.ID() == b.ID() {
		t.Fatal("same name, different params must differ")
	}
	// Identical params from two airports = same node, same ID
	// (merged display keeps both cards; checks/test dedupe by ID).
	c := mustParse(t, "vless://11111111-2222-4333-8444-555555555555@a.example.com:443?security=tls#日本高速05-另一机场")
	if a.ID() != c.ID() {
		t.Fatal("identical params must share fingerprint across airports")
	}
}

func TestFingerprintMatchesRefAndDetail(t *testing.T) {
	n := mustParse(t, "vless://11111111-2222-4333-8444-555555555555@jp.example.com:443?security=reality&pbk=abc&fp=safari#日本高速05")
	for _, ref := range []string{n.ID(), n.LegacyID(), n.Name} {
		if !n.MatchesRef(ref) {
			t.Fatalf("MatchesRef(%q) must be true", ref)
		}
	}
	if n.MatchesRef("不存在") || n.MatchesRef("") {
		t.Fatal("unknown/empty ref must not match")
	}
	d := n.Detail()
	if d.FingerprintSHA256 != n.ID() || len(d.FingerprintSHA256) != 16 {
		t.Fatalf("detail fingerprint = %q, want ID %q", d.FingerprintSHA256, n.ID())
	}
	if d.FP != "safari" {
		t.Fatalf("uTLS fp must stay separate, got %q", d.FP)
	}
}

// Subscription changed=判定: fingerprint set comparison ignores
// order, duplicates and renames; parameter changes flip it.
func TestFingerprintSetChanged(t *testing.T) {
	a := mustParse(t, "vless://11111111-2222-4333-8444-555555555555@jp.example.com:443?security=reality&pbk=abc&sid=01#日本01")
	b := mustParse(t, "vless://11111111-2222-4333-8444-555555555555@hk.example.com:443?security=reality&pbk=abc&sid=01#香港01")
	aRenamed := mustParse(t, "vless://11111111-2222-4333-8444-555555555555@jp.example.com:443?security=reality&pbk=abc&sid=01#JP-renamed")
	if FingerprintSetChanged([]*Node{a, b}, []*Node{b, aRenamed, a}) {
		t.Fatal("reorder/duplicate/rename must be changed=false")
	}
	c := mustParse(t, "vless://11111111-2222-4333-8444-555555555555@sg.example.com:443?security=reality&pbk=abc&sid=01#新加坡01")
	if !FingerprintSetChanged([]*Node{a, b}, []*Node{a, c}) {
		t.Fatal("replaced node must be changed=true")
	}
	if !FingerprintSetChanged(nil, []*Node{a}) || FingerprintSetChanged(nil, nil) {
		t.Fatal("empty-set edges wrong")
	}
}
