package node

import "strings"

// CountryCode recognises the country/region a node name refers to
// and returns its ISO 3166-1 alpha-2 code (UK canonicalises to GB),
// or "" when nothing recognisable is present. It recognises, in
// order of appearance in the name (earliest match wins):
//
//   - flag emoji (regional-indicator pairs, e.g. 🇯🇵 -> JP)
//   - two/three-letter codes as whole letter tokens, so "JP日本高速05"
//     and "UK-SOCKS" match but the "us" inside "custom" does not
//   - Chinese country names (日本/香港/美国/...)
//
// Lowercase tokens match too ("jp-01"), except lowercase English
// words that collide with codes (in/it/id/us/my/no/be/at) to avoid false hits.
func CountryCode(name string) string {
	// 中国香港/中国澳门/中国台湾 name the region, not the mainland.
	for _, special := range []struct{ text, code string }{
		{"中国香港", "HK"}, {"中国澳门", "MO"}, {"中国台湾", "TW"},
	} {
		if strings.Contains(name, special.text) {
			return special.code
		}
	}
	bestPos := -1
	bestLen := 0
	best := ""
	// Earliest match wins; at the same offset the longer match wins
	// (印度尼西亚 over 印度).
	consider := func(pos, length int, code string) {
		if code == "" {
			return
		}
		if bestPos < 0 || pos < bestPos || (pos == bestPos && length > bestLen) {
			bestPos, bestLen, best = pos, length, code
		}
	}
	// Flag emoji: pairs of regional indicator symbols.
	runes := []rune(name)
	bytePos := make([]int, len(runes))
	pos := 0
	for i, r := range runes {
		bytePos[i] = pos
		pos += len(string(r))
	}
	for i := 0; i+1 < len(runes); i++ {
		a, b := runes[i], runes[i+1]
		if isRegionalIndicator(a) && isRegionalIndicator(b) {
			code := string([]byte{
				byte('A' + (a - 0x1F1E6)),
				byte('A' + (b - 0x1F1E6)),
			})
			consider(bytePos[i], 8, canonicalCode(code))
			i++
		}
	}
	// Letter tokens (word-boundary codes).
	for i := 0; i < len(runes); {
		if !isASCIILetter(runes[i]) {
			i++
			continue
		}
		j := i
		for j < len(runes) && isASCIILetter(runes[j]) {
			j++
		}
		token := string(runes[i:j])
		upper := strings.ToUpper(token)
		if code, ok := codeTokens[upper]; ok && !isAmbiguousLower(token, upper) {
			consider(bytePos[i], len(token), code)
		}
		i = j
	}
	// Chinese names.
	for text, code := range chineseNames {
		if idx := strings.Index(name, text); idx >= 0 {
			consider(idx, len(text), code)
		}
	}
	return best
}

func isRegionalIndicator(r rune) bool { return r >= 0x1F1E6 && r <= 0x1F1FF }

func isASCIILetter(r rune) bool {
	return (r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z')
}

// isAmbiguousLower reports whether a lowercase token is an English
// word that happens to spell a country code.
func isAmbiguousLower(token, upper string) bool {
	if token != strings.ToLower(token) {
		return false
	}
	switch upper {
	case "IN", "IT", "ID", "US", "MY", "NO", "BE", "AT":
		return true
	}
	return false
}

func canonicalCode(code string) string {
	if code == "UK" {
		return "GB"
	}
	if _, ok := codeTokens[code]; ok {
		return code
	}
	return ""
}

// codeTokens maps alpha-2 (and common alpha-3) tokens to the
// canonical alpha-2 code. UK is the reserved alias for GB.
var codeTokens = map[string]string{
	"JP": "JP", "JPN": "JP",
	"HK": "HK", "HKG": "HK",
	"US": "US", "USA": "US",
	"GB": "GB", "UK": "GB", "GBR": "GB",
	"KR": "KR", "KOR": "KR",
	"TW": "TW", "TWN": "TW",
	"SG": "SG", "SGP": "SG",
	"DE": "DE", "DEU": "DE",
	"FR": "FR", "FRA": "FR",
	"NL": "NL", "NLD": "NL",
	"CA": "CA", "CAN": "CA",
	"AU": "AU", "AUS": "AU",
	"IN": "IN", "IND": "IN",
	"TH": "TH", "THA": "TH",
	"VN": "VN", "VNM": "VN",
	"MY": "MY", "MYS": "MY",
	"PH": "PH", "PHL": "PH",
	"ID": "ID", "IDN": "ID",
	"RU": "RU", "RUS": "RU",
	"TR": "TR", "TUR": "TR",
	"IT": "IT", "ITA": "IT",
	"ES": "ES", "ESP": "ES",
	"CH": "CH", "CHE": "CH",
	"SE": "SE", "SWE": "SE",
	"NO": "NO", "NOR": "NO",
	"DK": "DK", "DNK": "DK",
	"FI": "FI", "FIN": "FI",
	"PL": "PL", "POL": "PL",
	"BR": "BR", "BRA": "BR",
	"MX": "MX", "MEX": "MX",
	"AE": "AE", "ARE": "AE",
	"MO": "MO", "MAC": "MO",
	"NZ": "NZ", "NZL": "NZ",
	"IE": "IE", "IRL": "IE",
	"AT": "AT", "AUT": "AT",
	"BE": "BE", "BEL": "BE",
	"CZ": "CZ", "CZE": "CZ",
	"HU": "HU", "HUN": "HU",
	"PT": "PT", "PRT": "PT",
	"GR": "GR", "GRC": "GR",
	"UA": "UA", "UKR": "UA",
	"ZA": "ZA", "ZAF": "ZA",
	"AR": "AR", "ARG": "AR",
	"CL": "CL", "CHL": "CL",
	"CO": "CO", "COL": "CO",
	"IL": "IL", "ISR": "IL",
	"SA": "SA", "SAU": "SA",
	"QA": "QA", "QAT": "QA",
	"PK": "PK", "PAK": "PK",
	"BD": "BD", "BGD": "BD",
	"LK": "LK", "LKA": "LK",
	"NP": "NP", "NPL": "NP",
	"KH": "KH", "KHM": "KH",
	"LA": "LA", "LAO": "LA",
	"MM": "MM", "MMR": "MM",
	"BN": "BN", "BRN": "BN",
	"MN": "MN", "MNG": "MN",
	"KZ": "KZ", "KAZ": "KZ",
	"CN": "CN", "CHN": "CN",
}

// chineseNames maps Chinese country/region names to alpha-2 codes.
// Longer synonyms (印度尼西亚, 哈萨克斯坦) sit alongside the short
// forms; earliest-position matching makes the specific one win where
// both could match at different offsets, and both map to the same
// code where they share a start.
var chineseNames = map[string]string{
	"日本": "JP", "香港": "HK", "美国": "US", "英国": "GB",
	"韩国": "KR", "台湾": "TW", "新加坡": "SG", "德国": "DE",
	"法国": "FR", "荷兰": "NL", "加拿大": "CA", "澳大利亚": "AU",
	"澳洲": "AU", "印度尼西亚": "ID", "印尼": "ID", "印度": "IN",
	"泰国": "TH", "越南": "VN", "马来西亚": "MY", "菲律宾": "PH",
	"俄罗斯": "RU", "土耳其": "TR", "意大利": "IT", "西班牙": "ES",
	"瑞士": "CH", "瑞典": "SE", "挪威": "NO", "丹麦": "DK",
	"芬兰": "FI", "波兰": "PL", "巴西": "BR", "墨西哥": "MX",
	"阿联酋": "AE", "澳门": "MO", "新西兰": "NZ", "爱尔兰": "IE",
	"奥地利": "AT", "比利时": "BE", "捷克": "CZ", "匈牙利": "HU",
	"葡萄牙": "PT", "希腊": "GR", "乌克兰": "UA", "南非": "ZA",
	"阿根廷": "AR", "智利": "CL", "哥伦比亚": "CO", "以色列": "IL",
	"沙特": "SA", "卡塔尔": "QA", "巴基斯坦": "PK", "孟加拉": "BD",
	"斯里兰卡": "LK", "尼泊尔": "NP", "柬埔寨": "KH", "老挝": "LA",
	"缅甸": "MM", "文莱": "BN", "蒙古": "MN", "哈萨克斯坦": "KZ",
	"哈萨克": "KZ", "中国": "CN",
}
