// XHTTP transport overlay, part of MuBox-Slim.
// If you reuse this code, attribution to MuBox-Slim is required.
// https://github.com/smallmu1022-pixel/MuBox-Slim
// Design references Xray's XHTTP implementation (Apache-2.0).

package v2rayxhttp

import (
	"crypto/rand"
	"math"
	"math/big"
	"strconv"
	"strings"
	"time"
)

// Browser fingerprint generation, mirroring Xray's common/utils/browser.go
// (XTLS/Xray-core). The previous builds hardcoded Chrome 144, then Chrome
// 158: a fixed string both ages and is trivially fingerprintable. Xray
// instead derives the Chrome major version from the calendar and greases
// the Sec-CH-UA brands, so the headers always look like a real,
// slightly-behind Chrome install. The monthly manual version-bump reminder
// is unnecessary once this lands: the version now tracks the calendar.

// chromeMajorVersion derives the current Chrome major version from the
// date. Unlike Xray's formula (Chrome 144 anchored 2026-01-13, ~35 days
// per version plus a 35-day offset and up to 105 days random lag, which
// now lags reality by 6-7 versions — Chrome actually shipped about every
// 24 days in 2026, 144 in Jan to 158 in Dec), this anchors Chrome 159 on
// 2026-12-08 at 14 days per version, minus a small random lag (real users
// trail the newest release). The result never drops below 159.
// Chrome moved to a two-week major release cycle in September 2026:
// 159 shipped to Stable on 2026-12-08 and 160 is due 2027-01-05. The
// previous 23-day cadence already lagged by one version within two days
// of 159's release (it still computed 158 on 2026-12-10), and would have
// fallen ~5-6 versions behind within six months, so the cadence and the
// anchor are corrected together here.
// The random lag uses crypto/rand.
func chromeMajorVersion() int {
	return chromeMajorVersionAt(time.Now(), randomSquaredLag(15))
}

// chromeMajorVersionAt is the testable core of chromeMajorVersion: the
// Chrome major version for a given calendar day and random lag (in days).
// now is taken as a UTC day number; lag subtracts up to 15 days so the
// headers look like a real, slightly-behind Chrome install. The version
// never drops below the 159 anchor and never exceeds 300.
func chromeMajorVersionAt(now time.Time, lag int) int {
	const startVersion = 159
	const daysPerVersion = 14
	start := time.Date(2026, time.December, 8, 0, 0, 0, 0, time.UTC).Unix() / 86400
	day := now.Unix() / 86400
	diff := int(day-start) - lag
	version := startVersion + diff/daysPerVersion
	if version < 159 {
		return 159
	}
	if version > 300 {
		return 300
	}
	return version
}

// randomSquaredLag returns floor(rand^2 * max), with rand uniform in
// [0,1): small lags are far more likely than large ones, matching Xray's
// distribution. It never fails: on a crypto/rand error it returns 0.
func randomSquaredLag(max int64) int {
	n, err := rand.Int(rand.Reader, big.NewInt(1<<53))
	if err != nil {
		return 0
	}
	f := float64(n.Int64()) / float64(1<<53)
	return int(math.Floor(f * f * float64(max)))
}

// GREASE tables copied from Xray's browser.go: the separator characters and
// versions for the "Not?A?Brand" entry, and the brand-order shuffle tables.
var clientHintGreaseNA = []string{" ", "(", ":", "-", ".", "/", ")", ";", "=", "?", "_"}
var clientHintVersionNA = []string{"8", "99", "24"}
var clientHintShuffle3 = [][3]int{{0, 1, 2}, {0, 2, 1}, {1, 0, 2}, {1, 2, 0}, {2, 0, 1}, {2, 1, 0}}

// greasedInvalidBrand builds one "Not?A?Brand" entry: "Not" + a separator
// + "A" + a second separator + "Brand", with a version from {8, 99, 24}.
// This is Xray's getGreasedChInvalidBrand exactly: the two separators are
// NA[seed%11] and NA[(seed+1)%11] and the version is VersionNA[seed%3].
// The seed stays random per Client (unlike Xray, which seeds with the
// major version), only the format is aligned.
func greasedInvalidBrand(seed int) string {
	sep1 := clientHintGreaseNA[seed%len(clientHintGreaseNA)]
	sep2 := clientHintGreaseNA[(seed+1)%len(clientHintGreaseNA)]
	ver := clientHintVersionNA[seed%len(clientHintVersionNA)]
	return `"Not` + sep1 + `A` + sep2 + `Brand";v="` + ver + `"`
}

// greasedSecCHUA builds the Sec-CH-UA value for the "chrome" fork:
// Chromium + Google Chrome at the computed major version plus one GREASE
// brand, in a shuffled order (Xray's getGreasedChUa).
func greasedSecCHUA(majorVersion, seed int) string {
	brands := []string{
		greasedInvalidBrand(seed),
		`"Chromium";v="` + strconv.Itoa(majorVersion) + `"`,
		`"Google Chrome";v="` + strconv.Itoa(majorVersion) + `"`,
	}
	order := clientHintShuffle3[seed%len(clientHintShuffle3)]
	shuffled := make([]string, len(brands))
	for i, idx := range order {
		shuffled[i] = brands[idx]
	}
	return strings.Join(shuffled, ", ")
}

// chromeUserAgent builds the Chrome UA for the computed major version
// (Xray's ChromeUA, ".0.0.0" build suffix).
func chromeUserAgent(majorVersion int) string {
	return "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/" + strconv.Itoa(majorVersion) + ".0.0.0 Safari/537.36"
}

// randomSeed draws a non-negative seed from crypto/rand; 0 on error.
func randomSeed() int {
	n, err := rand.Int(rand.Reader, big.NewInt(1<<31-1))
	if err != nil {
		return 0
	}
	return int(n.Int64())
}

// browserHeaders returns the per-Client browser identity, computed once
// (dynamic Chrome version + GREASE, mirroring Xray). Clients built by
// tests without NewClient get it lazily on first use, so direct struct
// literals keep working.
func (c *Client) browserHeaders() (string, string) {
	c.browserOnce.Do(func() {
		major := chromeMajorVersion()
		c.browserUA = chromeUserAgent(major)
		c.browserUACH = greasedSecCHUA(major, randomSeed())
	})
	return c.browserUA, c.browserUACH
}
