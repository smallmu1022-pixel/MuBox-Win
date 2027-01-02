// Package rulevalidate validates user routing-rule values
// (domain / domain_suffix / domain_keyword / ip_cidr / port /
// process_name) at save time and again at config generation.
// A malformed value used to sail through saving and only fail
// inside the kernel at connect time — one typo dragged the
// whole connection down with an opaque kernel error. Now saving
// rejects it with the offending rule named, and generation
// skips any invalid rule that slipped in via an old settings
// file instead of emitting a config the kernel refuses.
package rulevalidate

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"unicode"
)

// ValidType reports whether typ is a known custom-rule type.
func ValidType(typ string) bool {
	switch strings.ToLower(strings.TrimSpace(typ)) {
	case "domain", "domain_suffix", "domain_keyword", "ip_cidr", "port", "process_name":
		return true
	}
	return false
}

// ParsePort strictly parses a port rule value: the whole string
// must be a decimal port 1..65535. The old fmt.Sscanf parse
// accepted "80abc" as 80 and "0x50" as 0, silently changing the
// rule the user typed.
func ParsePort(value string) (int, error) {
	value = strings.TrimSpace(value)
	p, err := strconv.Atoi(value)
	if err != nil || strconv.Itoa(p) != value || p < 1 || p > 65535 {
		return 0, fmt.Errorf("端口须为 1-65535 的整数: %q", value)
	}
	return p, nil
}

// ValidateValue checks one rule value for its type. The error
// names the problem in Chinese for direct display at save time.
func ValidateValue(typ, value string) error {
	typ = strings.ToLower(strings.TrimSpace(typ))
	value = strings.TrimSpace(value)
	if value == "" {
		return fmt.Errorf("规则值不能为空")
	}
	switch typ {
	case "port":
		_, err := ParsePort(value)
		return err
	case "ip_cidr":
		prefix, err := netip.ParsePrefix(value)
		if err != nil {
			if _, ipErr := netip.ParseAddr(value); ipErr == nil {
				return fmt.Errorf("ip_cidr 须带掩码（如 %s/32）: %q", value, value)
			}
			return fmt.Errorf("ip_cidr 不是有效的 CIDR 网段: %q", value)
		}
		if prefix.Addr().Is4() && prefix.Bits() > 32 ||
			prefix.Addr().Is6() && prefix.Bits() > 128 {
			return fmt.Errorf("ip_cidr 掩码位数超出范围: %q", value)
		}
		return nil
	case "domain", "domain_suffix":
		return validateDomain(value)
	case "domain_keyword":
		if strings.ContainsFunc(value, unicode.IsSpace) {
			return fmt.Errorf("domain_keyword 不能含空格: %q", value)
		}
		return nil
	case "process_name":
		if strings.ContainsAny(value, `/\`) {
			return fmt.Errorf("process_name 只填进程名（如 chrome.exe），不要带路径: %q", value)
		}
		return nil
	default:
		return fmt.Errorf("未知规则类型: %q（可选 domain/domain_suffix/domain_keyword/ip_cidr/port/process_name）", typ)
	}
}

// validateDomain checks a domain / domain_suffix value: dot-
// separated labels of letters/digits/hyphens (Unicode letters
// allowed for IDN as typed), no leading/trailing hyphen per
// label, no scheme/port/path/wildcard. A single leading dot is
// tolerated for suffix style (".example.com").
func validateDomain(value string) error {
	v := strings.TrimPrefix(value, ".")
	v = strings.TrimSuffix(v, ".")
	if v == "" || len(v) > 253 {
		return fmt.Errorf("域名无效: %q", value)
	}
	if strings.ContainsAny(v, " \t/:*?#@[]!") {
		return fmt.Errorf("域名不能含协议/端口/路径/通配符，只填域名本身: %q", value)
	}
	for _, label := range strings.Split(v, ".") {
		if label == "" || len(label) > 63 ||
			strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return fmt.Errorf("域名无效: %q", value)
		}
		for _, r := range label {
			if r != '-' && r != '_' && !unicode.IsLetter(r) && !unicode.IsDigit(r) {
				return fmt.Errorf("域名含非法字符: %q", value)
			}
		}
	}
	return nil
}
