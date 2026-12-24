// Package appinfo is the single source of truth for MuBox-Win
// product metadata: product/package name, company, version,
// description and licence. wails.json info.*, the NSIS installer
// defaults, the Windows manifest and the About page must agree with
// these values; appinfo_test.go enforces that in CI.
//
// CI injects the version at build time from wails.json
// info.productVersion via:
//
//	-ldflags "-X mubox-win/internal/appinfo.Version=<version>"
//
// so the running program, MuBox.exe file properties (Wails embeds
// wails.json info into the Windows VERSIONINFO resource) and
// MuBox-Slim-Setup.exe always report the same version. The default
// below is the current preview version for local/dev builds.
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

// Version is the MuBox-Win version. It is a var (not const) so CI
// can inject it with -ldflags -X from wails.json productVersion.
var Version = "1.0.2"

// UserAgent identifies MuBox-Win to subscription/rule-set/update
// endpoints, e.g. "MuBox-Win/1.0.2".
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
