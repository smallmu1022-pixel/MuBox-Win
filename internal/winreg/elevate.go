package winreg

// Elevation-on-TUN-connect was reverted 2026-12-23 (Liu: TUN
// 模式保持原样): the manifest is requireAdministrator again, so
// MuBox always starts elevated and no relaunch handover exists.
// This file remains only because snapshot pushes cannot delete
// files; it intentionally defines nothing.
