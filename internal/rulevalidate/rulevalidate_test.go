package rulevalidate

import "testing"

func TestParsePortStrict(t *testing.T) {
	for _, ok := range []string{"1", "80", "65535", " 443 "} {
		if _, err := ParsePort(ok); err != nil {
			t.Errorf("ParsePort(%q) rejected: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "0", "65536", "-1", "80abc", "abc80", "0x50", "080", "8.0", "+80", "80 "} {
		// "80 " trims to valid; keep it out of the bad list check.
		if bad == "80 " {
			continue
		}
		if _, err := ParsePort(bad); err == nil {
			t.Errorf("ParsePort(%q) accepted", bad)
		}
	}
}

func TestValidateValue(t *testing.T) {
	valid := [][2]string{
		{"domain", "example.com"},
		{"domain_suffix", ".example.com"},
		{"domain_suffix", "example.com."},
		{"domain_keyword", "youtube"},
		{"ip_cidr", "10.0.0.0/8"},
		{"ip_cidr", "2001:db8::/32"},
		{"ip_cidr", "203.0.113.1/32"},
		{"port", "853"},
		{"process_name", "chrome.exe"},
	}
	for _, c := range valid {
		if err := ValidateValue(c[0], c[1]); err != nil {
			t.Errorf("ValidateValue(%q,%q) rejected: %v", c[0], c[1], err)
		}
	}
	invalid := [][2]string{
		{"domain", "https://example.com"},
		{"domain", "example.com:8080"},
		{"domain", "*.example.com"},
		{"domain", "-bad.example.com"},
		{"domain", "bad..example.com"},
		{"domain", "exa mple.com"},
		{"domain_suffix", ""},
		{"domain_keyword", "two words"},
		{"ip_cidr", "10.0.0.1"},    // bare IP, no mask
		{"ip_cidr", "10.0.0.0/33"}, // mask too wide
		{"ip_cidr", "999.0.0.0/8"}, // not an IP
		{"ip_cidr", "example.com/8"},
		{"port", "70000"},
		{"process_name", `C:\Program Files\chrome.exe`},
		{"bogus_type", "x"},
	}
	for _, c := range invalid {
		if err := ValidateValue(c[0], c[1]); err == nil {
			t.Errorf("ValidateValue(%q,%q) accepted", c[0], c[1])
		}
	}
}
