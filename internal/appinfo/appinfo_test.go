package appinfo

import (
	"encoding/json"
	"os"
	"regexp"
	"strings"
	"testing"
)

// wails.json info.productVersion is the single version source. CI
// reads it once into MUBOX_VERSION and derives the Go binary version
// (-ldflags appinfo.Version), the Windows manifest assembly version
// and the NSIS installer defines from it. These tests lock that
// wiring: a hardcoded version creeping back into appinfo, the
// manifest or installer.nsi, or the workflow losing the injection,
// fails CI instead of shipping mismatched metadata.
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
	// The workflow validates the same shape before injecting.
	if !regexp.MustCompile(`^\d+\.\d+\.\d+$`).MatchString(w.Info.ProductVersion) {
		t.Errorf("wails.json productVersion %q is not x.y.z", w.Info.ProductVersion)
	}
	// CI unit tests run without -ldflags, so the compiled-in default
	// must be the dev marker. A release version hardcoded here would
	// silently win over a forgotten injection.
	if Version != "dev" {
		t.Errorf("appinfo.Version default = %q, want \"dev\" (CI injects wails.json productVersion %q via -ldflags)", Version, w.Info.ProductVersion)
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
		`!error "PRODUCT_VERSION not defined`,
		`!error "PRODUCT_VERSION4 not defined`,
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
		t.Errorf("manifest hardcodes product version %s.0; CI must stamp it from MUBOX_VERSION", w.Info.ProductVersion)
	}
	if !strings.Contains(string(manifest), `level="requireAdministrator"`) {
		t.Error("manifest lost requireAdministrator")
	}

	workflow, err := os.ReadFile("../../.github/workflows/windows-build.yml")
	if err != nil {
		t.Fatal(err)
	}
	// Lock the wiring points so the injection cannot be deleted
	// unnoticed: read productVersion, export MUBOX_VERSION, inject
	// via -ldflags, stamp the manifest placeholder, NSIS reuse.
	for _, want := range []string{
		`.info.productVersion`,
		`"MUBOX_VERSION=$version"`,
		`-ldflags "-X mubox-win/internal/appinfo.Version=${MUBOX_VERSION}"`,
		`name="com\.mubox\.MuBox" version=")0\.0\.0\.0(")`,
		`$env:MUBOX_VERSION.0`,
		`$version = $env:MUBOX_VERSION`,
	} {
		if !strings.Contains(string(workflow), want) {
			t.Errorf("windows-build.yml missing version wiring %q", want)
		}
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
		strings.Contains(string(about), ">v"+w.Info.ProductVersion+"<") {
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
