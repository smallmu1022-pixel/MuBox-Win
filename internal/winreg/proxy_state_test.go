package winreg

import "testing"

func TestMergeProxyOverridePreservesUserList(t *testing.T) {
	cases := map[string]string{
		"":                             "<local>",
		"<local>":                      "<local>",
		"*.corp.example;10.*":          "*.corp.example;10.*;<local>",
		"<local>;*.corp.example":       "<local>;*.corp.example",
		" *.a.example ; ;*.b.example ": "*.a.example;*.b.example;<local>",
		"<LOCAL>;*.a.example":          "<LOCAL>;*.a.example",
		"*.a.example;*.A.EXAMPLE":      "*.a.example;<local>",
	}
	for in, want := range cases {
		if got := MergeProxyOverride(in); got != want {
			t.Errorf("MergeProxyOverride(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestShouldSnapshotOriginal(t *testing.T) {
	user := ProxyState{EnablePresent: true, Enable: 1,
		ServerPresent: true, Server: "proxy.corp.example:8080",
		OverridePresent: true, Override: "*.corp.example"}
	if !ShouldSnapshotOriginal(user, 2080) {
		t.Fatal("user proxy must be snapshotted before overwrite")
	}
	ours := ProxyState{EnablePresent: true, Enable: 1,
		ServerPresent: true, Server: "127.0.0.1:2080", Override: "<local>"}
	if ShouldSnapshotOriginal(ours, 2080) {
		t.Fatal("our own leftover must not replace the original snapshot")
	}
	empty := ProxyState{}
	if !ShouldSnapshotOriginal(empty, 2080) {
		t.Fatal("absent values are still the original state to restore")
	}
	if s := LegacyOursSnapshot(); !s.EnablePresent || s.Enable != 0 || s.ServerPresent {
		t.Fatalf("legacy snapshot = %+v", s)
	}
}
