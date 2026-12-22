package appinfo

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// TestMetadataConsistentAcrossArtifacts locks every place that
// carries product metadata to the appinfo values: wails.json
// (exe VERSIONINFO via Wails), installer.nsi defaults + version
// keys, the Windows manifest assembly version, and the About page
// placeholders. A version bump that misses one place fails CI
// instead of shipping mismatched metadata.
func TestMetadataConsistentAcrossArtifacts(t *testing.T) {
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
	if w.Info.ProductVersion != Version {
		t.Errorf("wails.json productVersion %q != appinfo.Version %q", w.Info.ProductVersion, Version)
	}
	if w.Info.Copyright != Copyright || w.Info.Comments != Description {
		t.Errorf("wails.json copyright/comments mismatch: %q / %q", w.Info.Copyright, w.Info.Comments)
	}

	nsi, err := os.ReadFile("../../build/windows/installer/installer.nsi")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`!define PRODUCT_VERSION "` + Version + `"`,
		`!define PRODUCT_VERSION4 "` + Version + `.0"`,
		`!define PRODUCT_NAME "` + ProductName + `"`,
		`!define PRODUCT_PUBLISHER "` + CompanyName + `"`,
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
	if !strings.Contains(string(manifest), `name="com.mubox.MuBox" version="`+Version+`.0"`) {
		t.Errorf("manifest assemblyIdentity version != %s.0", Version)
	}

	about, err := os.ReadFile("../../frontend/dist/index.html")
	if err != nil {
		t.Fatal(err)
	}
	// About page values are filled from GetAppInfo at runtime, never
	// hardcoded, so they cannot drift from appinfo.
	for _, id := range []string{`id="aboutVersion"`, `id="aboutProduct"`, `id="aboutCompany"`, `id="aboutLicense"`} {
		if !strings.Contains(string(about), id) {
			t.Errorf("About page missing %s", id)
		}
	}
	if strings.Contains(string(about), ">"+Version+"<") {
		t.Error("About page hardcodes the version; it must come from GetAppInfo")
	}
}

func TestUserAgent(t *testing.T) {
	if got, want := UserAgent(), "MuBox-Win/"+Version; got != want {
		t.Errorf("UserAgent() = %q, want %q", got, want)
	}
	if Get().Version != Version || Get().License != "GPL-3.0" {
		t.Errorf("Get() mismatch: %+v", Get())
	}
}
