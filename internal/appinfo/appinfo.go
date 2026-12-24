// Package appinfo carries MuBox-Win product metadata: product/package
// name, company, description and licence as constants below. The
// product version has exactly one source of truth: wails.json
// info.productVersion. CI reads it once (MUBOX_VERSION) and derives
// everything else from it: this package's Version via
//
//	-ldflags "-X mubox-win/internal/appinfo.Version=<version>"
//
// the Windows manifest assemblyIdentity version, and the NSIS
// installer PRODUCT_VERSION defines. Wails itself embeds wails.json
// info into the MuBox.exe VERSIONINFO resource, and the About page
// reads Version at runtime, so all surfaces report the same version.
// appinfo_test.go locks this wiring in CI.
package appinfo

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

// Version is the MuBox-Win version, injected by CI with -ldflags -X
// from wails.json info.productVersion (the single version source).
// The "dev" default only appears in local builds that skip the
// injection, so a forgotten -ldflags is obvious on the About page
// and in the running log instead of silently reporting a stale
// release version.
var Version = "dev"

// UserAgent identifies MuBox-Win to subscription/rule-set/update
// endpoints, e.g. "MuBox-Win/1.0.3" in CI builds, "MuBox-Win/dev"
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
