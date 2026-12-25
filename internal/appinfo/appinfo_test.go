package appinfo

import (
	"encoding/json"
	"os"
	"regexp"
	"strings"
	"testing"
)

// wails.json info.productVersion is the single base version source
// (current formal, x.y.z); the optional repo-root
// version-preview.txt marker ("Beta1", ...) is the single preview
// suffix source. CI reads both once and derives MUBOX_BASE_VERSION /
// MUBOX_VERSION (display, injected into appinfo.Version and the NSIS
// display defines) / MUBOX_VERSION4 (numeric x.y.z.0 for manifest
// and NSIS VIProductVersion). Preview builds therefore never
// consume a formal number: 1.0.2 -> 1.0.2Beta1 -> formal 1.0.3
// (delete marker + bump wails.json). These tests lock that wiring:
// a hardcoded version creeping back into appinfo, the manifest or
// installer.nsi, a malformed marker, or the workflow losing the
// injection / numeric-display split, fails CI instead of shipping
// mismatched metadata.
func TestVersionSingleSourceWiring(t *testing.T) {
	raw, err := os.ReadFile("../../wails.json")
	if err != nil {
		t.Fatal(err)
	}
	var w struct {
		Name           string `json:"name"`
		OutputFilename string `json:"outputfilename"`
		Author         struct {
			Name string `json:"name"`
		} `json:"author"`
		Info struct {
			CompanyName    string `json:"companyName"`
			ProductName    string `json:"productName"`
			ProductVersion string `json:"productVersion"`
			Copyright      string `json:"copyright"`
			Comments       string `json:"comments"`
		} `json:"info"`
	}
	if err := json.Unmarshal(raw, &w); err != nil {
		t.Fatal(err)
	}
	if w.Name != ProductName || w.OutputFilename != ProductName ||
		w.Author.Name != CompanyName || w.Info.CompanyName != CompanyName ||
		w.Info.ProductName != ProductName {
		t.Errorf("wails.json name/company mismatch: %+v", w)
	}
	if w.Info.Copyright != Copyright || w.Info.Comments != Description {
		t.Errorf("wails.json copyright/comments mismatch: %q / %q", w.Info.Copyright, w.Info.Comments)
	}
	// Base must stay pure x.y.z (formal number); Beta only ever
	// comes from the marker file, never from wails.json.
	if !regexp.MustCompile(`^\d+\.\d+\.\d+$`).MatchString(w.Info.ProductVersion) {
		t.Errorf("wails.json productVersion %q is not x.y.z", w.Info.ProductVersion)
	}
	// Preview marker: absent = formal build (display == base);
	// present = exactly BetaN and display == base+marker. Both
	// states are legal; anything else in the file is a hard error
	// here and in CI.
	markerRaw, markerErr := os.ReadFile("../../version-preview.txt")
	preview := ""
	switch {
	case markerErr == nil:
		preview = strings.TrimSpace(string(markerRaw))
		if !regexp.MustCompile(`^Beta[1-9]\d*$`).MatchString(preview) {
			t.Errorf("version-preview.txt content %q is not BetaN (e.g. Beta1)", preview)
		}
	case !os.IsNotExist(markerErr):
		t.Fatal(markerErr)
	}
	display, err := DisplayVersion(w.Info.ProductVersion, preview)
	if err != nil {
		t.Errorf("DisplayVersion(%q, %q): %v", w.Info.ProductVersion, preview, err)
	}
	if preview == "" && display != w.Info.ProductVersion {
		t.Errorf("formal display %q != base %q", display, w.Info.ProductVersion)
	}
	if preview != "" && display != w.Info.ProductVersion+preview {
		t.Errorf("preview display %q != base+marker %q", display, w.Info.ProductVersion+preview)
	}
	// CI unit tests run without -ldflags, so the compiled-in default
	// must be the dev marker. A release version hardcoded here would
	// silently win over a forgotten injection.
	if Version != "dev" {
		t.Errorf("appinfo.Version default = %q, want \"dev\" (CI injects display version %q via -ldflags)", Version, display)
	}

	nsi, err := os.ReadFile("../../build/windows/installer/installer.nsi")
	if err != nil {
		t.Fatal(err)
	}
	// No hardcoded product version defaults: missing defines must be
	// a hard !error, and every version key must use the variables CI
	// passes in from MUBOX_VERSION.
	for _, banned := range []string{
		`!define PRODUCT_VERSION "`,
		`!define PRODUCT_VERSION4 "`,
	} {
		if strings.Contains(string(nsi), banned) {
			t.Errorf("installer.nsi hardcodes a version default (%q); CI must pass it from wails.json", banned)
		}
	}
	for _, want := range []string{
		`!error "PRODUCT_VERSION not defined: pass /DPRODUCT_VERSION=<display version`,
		`!error "PRODUCT_VERSION4 not defined: pass /DPRODUCT_VERSION4=<x.y.z.0 numeric>`,
		`!define PRODUCT_NAME "` + ProductName + `"`,
		`!define PRODUCT_PUBLISHER "` + CompanyName + `"`,
		`VIProductVersion "${PRODUCT_VERSION4}"`,
		`VIFileVersion "${PRODUCT_VERSION4}"`,
		`VIAddVersionKey "FileVersion" "${PRODUCT_VERSION}"`,
		`VIAddVersionKey "ProductVersion" "${PRODUCT_VERSION}"`,
		`VIAddVersionKey "LegalCopyright" "` + Copyright + `"`,
		`VIAddVersionKey "OriginalFilename" "MuBox-Slim-Setup.exe"`,
		`VIAddVersionKey "ProductName" "` + ProductName + `"`,
		`Name "${PRODUCT_NAME} ${PRODUCT_VERSION}"`,
	} {
		if !strings.Contains(string(nsi), want) {
			t.Errorf("installer.nsi missing %q", want)
		}
	}

	manifest, err := os.ReadFile("../../build/windows/wails.exe.manifest")
	if err != nil {
		t.Fatal(err)
	}
	// Committed manifest carries the placeholder CI stamps over; a
	// real version here means someone bypassed the single source.
	if !strings.Contains(string(manifest), `name="com.mubox.MuBox" version="0.0.0.0"`) {
		t.Error("manifest assemblyIdentity version is not the 0.0.0.0 CI placeholder")
	}
	if strings.Contains(string(manifest), `version="`+w.Info.ProductVersion+`.0"`) {
		t.Errorf("manifest hardcodes product version %s.0; CI must stamp it from MUBOX_VERSION4", w.Info.ProductVersion)
	}
	if !strings.Contains(string(manifest), `level="requireAdministrator"`) {
		t.Error("manifest lost requireAdministrator")
	}

	workflow, err := os.ReadFile("../../.github/workflows/windows-build.yml")
	if err != nil {
		t.Fatal(err)
	}
	// Lock the wiring points so the injection cannot be deleted
	// unnoticed: read base + optional marker, export base/display/
	// numeric versions, inject display via -ldflags, stamp the
	// manifest placeholder with the NUMERIC version, NSIS display
	// vs numeric split.
	for _, want := range []string{
		`.info.productVersion`,
		`Test-Path version-preview.txt`,
		`^Beta[1-9]`,
		`"MUBOX_BASE_VERSION=$base"`,
		`"MUBOX_VERSION=$display"`,
		`"MUBOX_VERSION4=$base.0"`,
		`-ldflags "-X mubox-win/internal/appinfo.Version=${MUBOX_VERSION}"`,
		`name="com\.mubox\.MuBox" version=")0\.0\.0\.0(")`,
		`$env:MUBOX_VERSION4`,
		`$version = $env:MUBOX_VERSION`,
		`$version4 = $env:MUBOX_VERSION4`,
	} {
		if !strings.Contains(string(workflow), want) {
			t.Errorf("windows-build.yml missing version wiring %q", want)
		}
	}
	// Numeric surfaces must never be derived from the display
	// version: "1.0.2Beta1.0" is not a valid Windows version.
	if strings.Contains(string(workflow), `$env:MUBOX_VERSION.0`) ||
		strings.Contains(string(workflow), `"$version.0"`) {
		t.Error("windows-build.yml derives numeric version from display version; use MUBOX_VERSION4")
	}
	// The NSIS step must reuse MUBOX_VERSION, not re-read wails.json
	// as a second source.
	if strings.Count(string(workflow), "ConvertFrom-Json") != 1 {
		t.Errorf("windows-build.yml reads wails.json %d times, want exactly 1 (single version source)",
			strings.Count(string(workflow), "ConvertFrom-Json"))
	}

	about, err := os.ReadFile("../../frontend/dist/index.html")
	if err != nil {
		t.Fatal(err)
	}
	// About page values are filled from GetAppInfo at runtime, never
	// hardcoded, so they always show the injected version.
	for _, id := range []string{`id="aboutVersion"`, `id="aboutProduct"`, `id="aboutCompany"`, `id="aboutLicense"`} {
		if !strings.Contains(string(about), id) {
			t.Errorf("About page missing %s", id)
		}
	}
	if strings.Contains(string(about), ">"+w.Info.ProductVersion+"<") ||
		strings.Contains(string(about), ">v"+w.Info.ProductVersion+"<") ||
		strings.Contains(string(about), ">"+display+"<") ||
		strings.Contains(string(about), ">v"+display+"<") {
		t.Error("About page hardcodes the version; it must come from GetAppInfo")
	}
}

func TestUserAgentDevDefault(t *testing.T) {
	// Uninjected (local/test) builds must identify as dev, proving
	// the release version only ever comes from the CI injection.
	if got := UserAgent(); got != "MuBox-Win/dev" {
		t.Errorf("UserAgent() = %q, want %q", got, "MuBox-Win/dev")
	}
	if Get().Version != "dev" || Get().License != "GPL-3.0" {
		t.Errorf("Get() mismatch: %+v", Get())
	}
}

func TestDisplayVersionRule(t *testing.T) {
	// Marker absent (formal): display is the base unchanged.
	if got, err := DisplayVersion("1.0.3", ""); err != nil || got != "1.0.3" {
		t.Errorf("formal DisplayVersion = %q, %v; want 1.0.3", got, err)
	}
	// Marker present (preview): BetaN appended to the formal base,
	// formal number not consumed.
	for marker, want := range map[string]string{
		"Beta1":  "1.0.2Beta1",
		"Beta2":  "1.0.2Beta2",
		"Beta10": "1.0.2Beta10",
	} {
		if got, err := DisplayVersion("1.0.2", marker); err != nil || got != want {
			t.Errorf("DisplayVersion(1.0.2, %q) = %q, %v; want %q", marker, got, err, want)
		}
	}
	for _, bad := range []struct{ base, marker string }{
		{"1.0.2Beta1", ""}, // Beta must not live in wails.json base
		{"1.0", "Beta1"},   // base must be x.y.z
		{"1.0.2", "beta1"}, // marker is case-exact BetaN
		{"1.0.2", "Beta0"},
		{"1.0.2", "Beta01"},
		{"1.0.2", "Beta"},
		{"1.0.2", " Beta1"}, // CI trims the file; the rule itself is exact
	} {
		if _, err := DisplayVersion(bad.base, bad.marker); err == nil {
			t.Errorf("DisplayVersion(%q, %q) must error", bad.base, bad.marker)
		}
	}
}
