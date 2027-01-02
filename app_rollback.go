package main

// Update rollback (batch C): every overwrite of the installed
// trio (MuBox.exe / MuBoxLauncher.exe / wintun.dll) first backs
// the current version up into <installDir>/rollback/ with a
// SHA-256 manifest (internal/rollback), and the About page can
// roll back to it. Backup writers: the NSIS installer via the
// new launcher's hidden backup mode, and ConfirmUpdateInstall
// below before it launches an in-app update installer. The
// restore itself runs in a temp copy of the launcher
// (--mubox-rollback-execute) after this process exits, because
// the files being replaced include the running exe/launcher.

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"mubox-win/internal/appinfo"
	"mubox-win/internal/rollback"
)

// rollbackInstallDirOverride lets tests point the rollback
// surface at a temp install dir; empty in production.
var rollbackInstallDirOverride string

func rollbackInstallDir() (string, error) {
	if rollbackInstallDirOverride != "" {
		return rollbackInstallDirOverride, nil
	}
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	return filepath.Dir(exe), nil
}

// RollbackInfo is the About-page rollback row state.
type RollbackInfo struct {
	// Available: a backup manifest exists.
	Available bool `json:"available"`
	// Verified: every backed-up file matches its manifest hash.
	// The rollback button is enabled only when true.
	Verified bool `json:"verified"`
	// Version: backed-up display version (e.g. 1.0.8).
	Version string `json:"version"`
	// CurrentVersion: running display version.
	CurrentVersion string `json:"currentVersion"`
	// SameVersion: backup == current (just updated from it, or
	// a rollback already happened); rolling back is a no-op.
	SameVersion bool   `json:"sameVersion"`
	CreatedAt   string `json:"createdAt"`
	Source      string `json:"source"`
	Message     string `json:"message"`
}

// GetRollbackInfo reports the previous-version backup state for
// the About page. Hash verification runs here (a few tens of MB
// read) so a corrupt backup shows as unusable instead of
// failing mid-rollback after the proxy already disconnected.
func (a *App) GetRollbackInfo() RollbackInfo {
	info := RollbackInfo{CurrentVersion: appinfo.Version}
	dir, err := rollbackInstallDir()
	if err != nil {
		info.Message = "无法定位安装目录"
		return info
	}
	m, ok, err := rollback.Load(dir)
	if err != nil {
		info.Available = true
		info.Message = "备份清单损坏，无法退回"
		return info
	}
	if !ok {
		info.Message = "无可用备份（更新时自动备份上一版本）"
		return info
	}
	info.Available = true
	info.Version = m.Version
	info.CreatedAt = m.CreatedAt
	info.Source = m.Source
	info.SameVersion = strings.EqualFold(m.Version, appinfo.Version)
	if _, err := rollback.Verify(dir); err != nil {
		info.Message = "备份校验失败，无法退回"
		a.appendLogLine(fmt.Sprintf("rollback info result=verify_failed version=%s", m.Version))
		return info
	}
	info.Verified = true
	if info.SameVersion {
		info.Message = "备份与当前版本相同（v" + m.Version + "）"
	} else {
		info.Message = "可退回 v" + m.Version
	}
	return info
}

type RollbackResult struct {
	Message string `json:"message"`
	Started bool   `json:"started"`
	Version string `json:"version"`
}

// StartRollback is the About-page "退回上一版本" action. Order
// matters: verify the backup and launch the restore helper
// (temp launcher copy, waits for this pid to exit) BEFORE
// disconnecting, so any failure leaves the proxy untouched.
// Only then disconnect + quit, mirroring ConfirmUpdateInstall.
func (a *App) StartRollback() RollbackResult {
	dir, err := rollbackInstallDir()
	if err != nil {
		return RollbackResult{Message: "无法定位安装目录，未退回"}
	}
	m, err := rollback.Verify(dir)
	if err != nil {
		a.appendLogLine("rollback start result=failed err=verify")
		return RollbackResult{Message: "备份校验失败，未退回（代理未断开）"}
	}
	if strings.EqualFold(m.Version, appinfo.Version) {
		return RollbackResult{
			Message: "备份与当前版本相同（v" + m.Version + "），无需退回",
			Version: m.Version,
		}
	}
	if err := launchRollbackHelper(dir); err != nil {
		a.appendLogLine(fmt.Sprintf("rollback start result=failed err=launch version=%s", m.Version))
		return RollbackResult{
			Message: "启动退回程序失败，未退回（代理未断开）",
			Version: m.Version,
		}
	}
	a.appendLogLine(fmt.Sprintf("rollback start result=launched from=%s to=%s stage=disconnect",
		appinfo.Version, m.Version))
	a.Disconnect()
	go func() {
		time.Sleep(300 * time.Millisecond)
		a.requestQuit()
	}()
	return RollbackResult{
		Message: "正在退回 v" + m.Version + "：MuBox 将退出，退回完成后自动重新打开（配置保留）",
		Started: true,
		Version: m.Version,
	}
}

// backupCurrentVersionForUpdate snapshots the running version
// before an in-app update installer overwrites it. Called by
// ConfirmUpdateInstall after the installer re-verification and
// before disconnecting: a backup failure aborts the install
// with the proxy still connected, rather than updating into a
// version with no way back.
func (a *App) backupCurrentVersionForUpdate() error {
	dir, err := rollbackInstallDir()
	if err != nil {
		return err
	}
	m, err := rollback.Backup(dir, appinfo.Version, rollback.SourceInAppUpdate)
	if err != nil {
		a.appendLogLine(fmt.Sprintf("rollback backup source=in-app-update result=failed version=%s", appinfo.Version))
		return err
	}
	a.appendLogLine(fmt.Sprintf("rollback backup source=in-app-update result=ok version=%s files=%d",
		m.Version, len(m.Files)))
	return nil
}
