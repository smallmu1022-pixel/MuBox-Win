package settings

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestWiringDefaults(t *testing.T) {
	d := Default()
	if d.Language != "zh-CN" || d.ICMPEcho ||
		d.GitHubMirror != "https://raw.githubusercontent.com/" ||
		d.SubUpdateTimeoutSec != 30 ||
		!d.BackupDNSEnabled || d.BackupDNS != "https://8.8.8.8/dns-query" ||
		d.DNSStrategy != "ipv4_only" ||
		d.DelayTestURL != "https://www.gstatic.com/generate_204" {
		t.Fatalf("wiring defaults wrong: %+v", d)
	}
}

func TestWiringJSONFieldNames(t *testing.T) {
	raw, err := json.Marshal(Default())
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{
		`"language"`, `"icmpEcho"`, `"githubMirror"`, `"subUpdateTimeoutSec"`,
		`"backupDnsEnabled"`, `"backupDns"`, `"dnsStrategy"`,
		`"delayTestUrl"`,
	} {
		if !strings.Contains(string(raw), key) {
			t.Fatalf("settings JSON missing %s: %s", key, raw)
		}
	}
	// Round-trip through the exact contract names.
	var s Settings
	err = json.Unmarshal([]byte(`{"language":"en-US","icmpEcho":true,`+
		`"githubMirror":"https://cdn.jsdelivr.net/gh/","subUpdateTimeoutSec":45,`+
		`"backupDnsEnabled":false,"backupDns":"https://9.9.9.9/dns-query",`+
		`"dnsStrategy":"ipv6_only","excludeSystemProcesses":true,`+
		`"delayTestUrl":"https://example.com/generate_204"}`), &s)
	if err != nil {
		t.Fatal(err)
	}
	s.Normalize()
	if s.Language != "en-US" || !s.ICMPEcho ||
		s.GitHubMirror != "https://cdn.jsdelivr.net/gh/" ||
		s.SubUpdateTimeoutSec != 45 || s.BackupDNSEnabled ||
		s.BackupDNS != "https://9.9.9.9/dns-query" ||
		s.DNSStrategy != "ipv6_only" ||
		s.DelayTestURL != "https://example.com/generate_204" {
		t.Fatalf("round-trip wrong: %+v", s)
	}
	// 排除系统进程已删除: a legacy true in an old file is dropped,
	// never re-saved or acted on.
	out, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(out), "excludeSystemProcesses") {
		t.Fatalf("legacy excludeSystemProcesses must be dropped: %s", out)
	}
}

func TestWiringNormalizeFillsAndValidates(t *testing.T) {
	// Old file: all wiring fields missing/zero.
	var s Settings
	s.Normalize()
	if s.Language != "zh-CN" ||
		s.GitHubMirror != "https://raw.githubusercontent.com/" ||
		s.SubUpdateTimeoutSec != 30 ||
		s.BackupDNS != "https://8.8.8.8/dns-query" ||
		s.DNSStrategy != "ipv4_only" ||
		s.DelayTestURL != "https://www.gstatic.com/generate_204" {
		t.Fatalf("normalize must fill defaults: %+v", s)
	}
	// Booleans are NOT forced by Normalize (app layer fills missing
	// booleans from Default; explicit false must survive).
	if s.BackupDNSEnabled {
		t.Fatal("Normalize must not force backupDnsEnabled on")
	}

	bad := Settings{
		Language: "fr-FR", GitHubMirror: "  ",
		SubUpdateTimeoutSec: 999, DNSStrategy: "ipv5",
		DelayTestURL: "not a url",
	}
	bad.Normalize()
	if bad.Language != "zh-CN" || bad.SubUpdateTimeoutSec != 120 ||
		bad.DNSStrategy != "ipv4_only" ||
		bad.DelayTestURL != "https://www.gstatic.com/generate_204" ||
		bad.GitHubMirror != "https://raw.githubusercontent.com/" {
		t.Fatalf("invalid values must normalise: %+v", bad)
	}

	neg := Settings{SubUpdateTimeoutSec: -5, DNSStrategy: " Prefer_IPv6 "}
	neg.Normalize()
	if neg.SubUpdateTimeoutSec != 30 || neg.DNSStrategy != "prefer_ipv6" {
		t.Fatalf("negative timeout / strategy case wrong: %+v", neg)
	}

	// Mirror canonicalisation: scheme added, trailing slash added;
	// host-less mirror falls back to origin.
	m := Settings{GitHubMirror: "cdn.jsdelivr.net/gh"}
	m.Normalize()
	if m.GitHubMirror != "https://cdn.jsdelivr.net/gh/" {
		t.Fatalf("mirror canonicalisation wrong: %q", m.GitHubMirror)
	}
	m = Settings{GitHubMirror: "https://"}
	m.Normalize()
	if m.GitHubMirror != "https://raw.githubusercontent.com/" {
		t.Fatalf("host-less mirror must fall back: %q", m.GitHubMirror)
	}

	// Invalid non-empty backup DNS survives Normalize so configgen
	// can reject it explicitly instead of silently substituting.
	b := Settings{BackupDNS: "8.8.8.8"}
	b.Normalize()
	if b.BackupDNS != "8.8.8.8" {
		t.Fatalf("invalid backup DNS must be kept for explicit error, got %q", b.BackupDNS)
	}
}

func TestDNSStrategyAuto(t *testing.T) {
	if StrategyForIPv6(true) != "ipv4_only" || StrategyForIPv6(false) != "ipv4_only" {
		t.Fatal("auto must be ipv4_only even with global IPv6 (AAAA steers Edge into dead IPv6 egress)")
	}
	manual := Settings{DNSStrategy: "ipv4_only"}
	if manual.EffectiveDNSStrategy() != "ipv4_only" {
		t.Fatal("manual strategy must pass through")
	}
	auto := Settings{DNSStrategy: "auto"}
	auto.Normalize()
	if auto.DNSStrategy != "auto" {
		t.Fatal("auto must survive Normalize")
	}
	if e := auto.EffectiveDNSStrategy(); e != "ipv4_only" {
		t.Fatalf("auto must resolve to ipv4_only, got %s", e)
	}
	// 20s DNS timeout tier survives Normalize; unknown values
	// still fall back to 10.
	slow := Settings{DNSTimeoutSec: 20}
	slow.Normalize()
	if slow.DNSTimeoutSec != 20 {
		t.Fatalf("20s DNS timeout must survive Normalize, got %d", slow.DNSTimeoutSec)
	}
	bad := Settings{DNSTimeoutSec: 7}
	bad.Normalize()
	if bad.DNSTimeoutSec != 10 {
		t.Fatalf("unknown DNS timeout must fall back to 10, got %d", bad.DNSTimeoutSec)
	}
}
