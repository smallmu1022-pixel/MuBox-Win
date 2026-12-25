// Package appinfo carries MuBox-Win product metadata: product/package
// name, company, description and licence as constants below. The
// product version has exactly one base source of truth: wails.json
// info.productVersion (the current formal version, x.y.z). Preview
// builds do not consume a formal number (Liu 2026-12-25): when the
// repo-root version-preview.txt marker exists ("Beta1", "Beta2",
// ...), CI appends it to the base to form the display version
// (formal 1.0.2 -> preview 1.0.2Beta1 -> verified formal 1.0.3).
// CI reads both once and derives everything else:
//
//	MUBOX_BASE_VERSION    wails.json productVersion, pure x.y.z
//	MUBOX_VERSION         display version (base + optional BetaN)
//	MUBOX_VERSION4        numeric x.y.z.0 for manifest / NSIS
//	                      VIProductVersion (Windows rejects Beta)
//
// this package's Version gets the display version via
//
//	-ldflags "-X mubox-win/internal/appinfo.Version=<display>"
//
// so About page, running log, update check and User-Agent all show
// e.g. 1.0.2Beta1, while the manifest assemblyIdentity and NSIS
// numeric version stay 1.0.2.0 and the installer display name uses
// the display version. Formal release = delete version-preview.txt
// and bump wails.json productVersion to the next formal (1.0.3);
// nothing else changes. appinfo_test.go locks this wiring in CI.
package appinfo

import (
	"fmt"
	"regexp"
)

// ProductName is the desktop program / package name (MuBox.exe).
const ProductName = "MuBox"

// CompanyName is the publisher shown in exe file properties, the
// installer and the uninstall registry entry. It matches the
// self-signed code-signing certificate subject (CN=MuBox).
const CompanyName = "MuBox"

// Description is the file description in exe properties.
const Description = "MuBox for Windows - sing-box proxy client (six protocols, TUN global/smart routing, chain proxy)"

// Copyright is the legal copyright line; MuBox is GPL-3.0.
const Copyright = "Copyright (c) 2026 MuBox. Licensed under GPL-3.0."

// License is the SPDX licence identifier.
const License = "GPL-3.0"

// KernelVersion is the embedded full sing-box kernel version.
const KernelVersion = "sing-box 1.15.0-beta.4"

// Version is the MuBox-Win display version, injected by CI with
// -ldflags -X from wails.json info.productVersion plus the optional
// version-preview.txt BetaN suffix (e.g. "1.0.2Beta1" preview,
// "1.0.3" formal).
// The "dev" default only appears in local builds that skip the
// injection, so a forgotten -ldflags is obvious on the About page
// and in the running log instead of silently reporting a stale
// release version.
var Version = "dev"

var (
	baseVersionRe   = regexp.MustCompile(`^\d+\.\d+\.\d+$`)
	previewMarkerRe = regexp.MustCompile(`^Beta[1-9]\d*$`)
)

// DisplayVersion is the canonical version-derivation rule CI mirrors
// in PowerShell (windows-build.yml): the display version is the
// wails.json base formal version plus the optional
// version-preview.txt marker. preview == "" (marker file absent)
// means a formal build and returns the base unchanged; a present
// marker must be exactly "BetaN" (N >= 1, no leading zeros) and is
// appended verbatim: DisplayVersion("1.0.2", "Beta1") =
// "1.0.2Beta1". The numeric Windows version is always base + ".0".
func DisplayVersion(base, preview string) (string, error) {
	if !baseVersionRe.MatchString(base) {
		return "", fmt.Errorf("base version %q is not x.y.z", base)
	}
	if preview == "" {
		return base, nil
	}
	if !previewMarkerRe.MatchString(preview) {
		return "", fmt.Errorf("preview marker %q is not BetaN (e.g. Beta1)", preview)
	}
	return base + preview, nil
}

// UserAgent identifies MuBox-Win to subscription/rule-set/update
// endpoints, e.g. "MuBox-Win/1.0.2Beta1" in preview CI builds,
// "MuBox-Win/1.0.3" in formal builds, "MuBox-Win/dev"
// in uninjected local builds.
func UserAgent() string { return "MuBox-Win/" + Version }

// Info is the metadata bundle exposed to the frontend About page.
type Info struct {
	ProductName   string `json:"productName"`
	CompanyName   string `json:"companyName"`
	Version       string `json:"version"`
	Description   string `json:"description"`
	Copyright     string `json:"copyright"`
	License       string `json:"license"`
	KernelVersion string `json:"kernelVersion"`
}

// Get returns the current product metadata.
func Get() Info {
	return Info{
		ProductName:   ProductName,
		CompanyName:   CompanyName,
		Version:       Version,
		Description:   Description,
		Copyright:     Copyright,
		License:       License,
		KernelVersion: KernelVersion,
	}
}
