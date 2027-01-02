package main

// In-app update check + download, routed like rule sets: while
// the engine runs, GitHub is reached through the mixed inbound
// proxy first (the app process itself is direct-routed by TUN
// self-rules, so a plain request bypasses the chain and direct
// GitHub gets reset), direct as fallback; while disconnected,
// direct only. version.json, the GitHub API and the installer
// asset all share this route order and the ruleset route client /
// error classification, so behaviour cannot drift between them.

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	wailsruntime "github.com/wailsapp/wails/v2/pkg/runtime"

	"mubox-win/internal/appinfo"
	"mubox-win/internal/diag"
	"mubox-win/internal/ruleset"
)

// updateRoutes is the attempt order for update traffic.
func (a *App) updateRoutes() []ruleset.Route {
	a.mu.Lock()
	running := a.engine.Running()
	port := a.settings.ProxyPort
	a.mu.Unlock()
	return ruleset.Routes(running, port)
}

func (a *App) updateClient(route ruleset.Route, timeout time.Duration) *http.Client {
	a.mu.Lock()
	port := a.settings.ProxyPort
	a.mu.Unlock()
	client := ruleset.ClientForRoute(route, port)
	client.Timeout = timeout
	return client
}

// checkUpdateRouted tries each route in order; a route only
// falls through on a network failure (no latest version learned),
// never on a definitive verdict (update / latest / preview /
// no formal release yet).
func (a *App) checkUpdateRouted() diag.UpdateResult {
	routes := a.updateRoutes()
	var res diag.UpdateResult
	for _, route := range routes {
		client := a.updateClient(route, 15*time.Second)
		res = diag.CheckUpdateWithFallback(client, updateVersionJSONURL, updateAPIURL, appinfo.Version)
		client.CloseIdleConnections()
		if res.LatestVersion != "" || !strings.HasPrefix(res.Message, "检查更新失败") {
			return res
		}
	}
	if len(routes) == 1 && routes[0] == ruleset.RouteDirect {
		res.Message += "；直连 GitHub 失败，可连接代理后重试"
	}
	return res
}

type UpdateInstallResult struct {
	Message string `json:"message"`
	Path    string `json:"path"`
	Started bool   `json:"started"`
	// Ready: installer downloaded + verified, waiting for the
	// user's confirm-to-install. Nothing has been disconnected
	// or launched yet (v1.0.4Beta1 two-stage install).
	Ready   bool   `json:"ready"`
	Version string `json:"version"`
}

// emitUpdateProgress reports the download stage to the frontend
// (下载中 with percent when known / 校验中 / 启动安装程序).
func (a *App) emitUpdateProgress(stage, message string, percent int) {
	if a.ctx == nil {
		return
	}
	wailsruntime.EventsEmit(a.ctx, "update-download-progress", map[string]any{
		"stage": stage, "message": message, "percent": percent,
	})
}

func updateFailMessage(label string, routes []ruleset.Route) string {
	msg := "下载更新失败：" + label
	if len(routes) == 1 && routes[0] == ruleset.RouteDirect {
		msg += "；直连 GitHub 失败，可连接代理后重试"
	}
	return msg
}

// fetchUpdateAssetURL resolves the installer asset URL+size via
// the GitHub API on the routed clients (used only when
// version.json carried no downloadUrl).
func (a *App) fetchUpdateAssetURL(routes []ruleset.Route) (string, int64, string, *ruleset.FetchError) {
	var lastErr *ruleset.FetchError
	for _, route := range routes {
		client := a.updateClient(route, 30*time.Second)
		req, err := http.NewRequest(http.MethodGet, updateAPIURL, nil)
		if err != nil {
			return "", 0, "", &ruleset.FetchError{Category: "invalid", Label: "下载地址无效"}
		}
		req.Header.Set("User-Agent", appinfo.UserAgent())
		req.Header.Set("Accept", "application/vnd.github+json")
		resp, err := client.Do(req)
		if err != nil {
			lastErr = ruleset.ClassifyNetError(err, hostNameOf(updateAPIURL))
			client.CloseIdleConnections()
			continue
		}
		var payload struct {
			Assets []struct {
				Name   string `json:"name"`
				URL    string `json:"browser_download_url"`
				Size   int64  `json:"size"`
				Digest string `json:"digest"`
			} `json:"assets"`
		}
		decErr := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&payload)
		status := resp.StatusCode
		_ = resp.Body.Close()
		client.CloseIdleConnections()
		if status != http.StatusOK {
			lastErr = &ruleset.FetchError{Category: "http", Label: fmt.Sprintf("HTTP %d 状态", status), Host: hostNameOf(updateAPIURL)}
			continue
		}
		if decErr != nil {
			lastErr = &ruleset.FetchError{Category: "network", Label: "响应解析失败", Host: hostNameOf(updateAPIURL)}
			continue
		}
		for _, as := range payload.Assets {
			if as.Name == "MuBox-Slim-Setup.exe" && as.URL != "" {
				return as.URL, as.Size, diag.NormalizeSHA256(as.Digest), nil
			}
		}
		return "", 0, "", &ruleset.FetchError{Category: "invalid", Label: "最新发布没有 MuBox-Slim-Setup.exe 安装包"}
	}
	return "", 0, "", lastErr
}

func hostNameOf(rawURL string) string {
	if u, err := url.Parse(rawURL); err == nil {
		return u.Hostname()
	}
	return ""
}

// isAllowedUpdateDownloadURL is the installer download
// allowlist: https only, GitHub release hosts only, and on
// github.com only this repo's release-download path. A
// compromised/typosquatted version.json downloadUrl therefore
// cannot point the installer download at an arbitrary host.
// Redirects are checked against the same list (the legitimate
// chain is github.com -> release-assets/objects
// .githubusercontent.com with a signed path).
func isAllowedUpdateDownloadURL(rawURL string) bool {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || !strings.EqualFold(u.Scheme, "https") || u.User != nil {
		return false
	}
	switch strings.ToLower(u.Hostname()) {
	case "github.com":
		return strings.HasPrefix(u.Path,
			"/smallmu1022-pixel/MuBox-Win/releases/download/")
	case "objects.githubusercontent.com",
		"release-assets.githubusercontent.com":
		return u.Path != "" && u.Path != "/"
	}
	return false
}

// fileSHA256 recomputes a file's SHA-256 (hex).
func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// randomUpdateTempPath returns an unpredictable installer path
// in the temp dir, so a pre-planted file/symlink at a guessed
// name cannot be swapped in between download and confirm.
func randomUpdateTempPath(version string) (string, error) {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return filepath.Join(os.TempDir(),
		"MuBox-Slim-Setup-"+version+"-"+hex.EncodeToString(b)+".exe"), nil
}

// downloadUpdateAsset tries each route in order, streaming to a
// .part file with progress events. The URL (and every redirect)
// must pass the GitHub-release allowlist; size (when known),
// the MZ header and — when published — the SHA-256 digest are
// verified before the file is renamed into place; a failed
// route leaves no partial installer behind.
func (a *App) downloadUpdateAsset(assetURL string, assetSize int64, expectedSHA256, destPath string, routes []ruleset.Route) (ruleset.Route, *ruleset.FetchError) {
	return a.downloadUpdateAssetAllow(assetURL, assetSize, expectedSHA256, destPath, routes, isAllowedUpdateDownloadURL)
}

// downloadUpdateAssetAllow is downloadUpdateAsset with an
// injectable URL policy so tests can use an httptest server;
// production always passes isAllowedUpdateDownloadURL.
func (a *App) downloadUpdateAssetAllow(assetURL string, assetSize int64, expectedSHA256, destPath string, routes []ruleset.Route, allow func(string) bool) (ruleset.Route, *ruleset.FetchError) {
	if len(routes) == 0 {
		return ruleset.RouteDirect, &ruleset.FetchError{
			Category: "invalid", Host: hostNameOf(assetURL),
			Label: "下载地址无效"}
	}
	if !allow(assetURL) {
		return routes[len(routes)-1], &ruleset.FetchError{
			Category: "invalid", Host: hostNameOf(assetURL),
			Label: "下载地址不在 GitHub 发布域名白名单内，已取消安装"}
	}
	var lastErr *ruleset.FetchError
	for _, route := range routes {
		fe := a.downloadUpdateAssetRoute(assetURL, assetSize, expectedSHA256, destPath, route, allow)
		if fe == nil {
			return route, nil
		}
		lastErr = fe
		a.appendLogLine(fmt.Sprintf("update download route=%s result=failed err=%s host=%s",
			route, fe.Category, fe.Host))
	}
	return routes[len(routes)-1], lastErr
}

func (a *App) downloadUpdateAssetRoute(assetURL string, assetSize int64, expectedSHA256, destPath string, route ruleset.Route, allow func(string) bool) *ruleset.FetchError {
	host := hostNameOf(assetURL)
	client := a.updateClient(route, 0) // bounded by ctx below
	defer client.CloseIdleConnections()
	// Every redirect hop must stay on the allowlist (GitHub
	// release downloads redirect github.com ->
	// release-assets.githubusercontent.com; anything else is
	// refused before the request is made).
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) >= 10 {
			return fmt.Errorf("too many redirects")
		}
		if !allow(req.URL.String()) {
			return fmt.Errorf("redirect to non-allowlisted host %s", req.URL.Hostname())
		}
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, assetURL, nil)
	if err != nil {
		return &ruleset.FetchError{Category: "invalid", Label: "下载地址无效", Host: host}
	}
	req.Header.Set("User-Agent", appinfo.UserAgent())
	resp, err := client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return &ruleset.FetchError{Category: "timeout", Label: "下载超时", Host: host}
		}
		return ruleset.ClassifyNetError(err, host)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return &ruleset.FetchError{Category: "http", Label: fmt.Sprintf("HTTP %d 状态", resp.StatusCode), Host: host}
	}
	expected := assetSize
	if expected <= 0 {
		expected = resp.ContentLength
	}
	partPath := destPath + ".part"
	f, err := os.Create(partPath)
	if err != nil {
		return &ruleset.FetchError{Category: "io", Label: "保存安装包失败", Host: host}
	}
	a.emitUpdateProgress("downloading", "正在下载更新…", 0)
	hasher := sha256.New()
	buf := make([]byte, 256<<10)
	var written int64
	lastPercent := -1
	for {
		n, rerr := resp.Body.Read(buf)
		if n > 0 {
			if _, werr := f.Write(buf[:n]); werr != nil {
				_ = f.Close()
				_ = os.Remove(partPath)
				return &ruleset.FetchError{Category: "io", Label: "保存安装包失败", Host: host}
			}
			hasher.Write(buf[:n])
			written += int64(n)
			if written > 200<<20 {
				_ = f.Close()
				_ = os.Remove(partPath)
				return &ruleset.FetchError{Category: "invalid", Label: "安装包大小异常，已取消安装", Host: host}
			}
			if expected > 0 {
				percent := int(written * 100 / expected)
				if percent != lastPercent {
					lastPercent = percent
					a.emitUpdateProgress("downloading",
						fmt.Sprintf("正在下载更新… %d%%", percent), percent)
				}
			}
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			_ = f.Close()
			_ = os.Remove(partPath)
			if ctx.Err() != nil {
				return &ruleset.FetchError{Category: "timeout", Label: "下载超时", Host: host}
			}
			return ruleset.ClassifyNetError(rerr, host)
		}
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(partPath)
		return &ruleset.FetchError{Category: "io", Label: "保存安装包失败", Host: host}
	}
	a.emitUpdateProgress("verifying", "正在校验安装包…", 100)
	if expected > 0 && written != expected {
		_ = os.Remove(partPath)
		return &ruleset.FetchError{Category: "invalid", Host: host,
			Label: fmt.Sprintf("安装包大小不一致（%d/%d），已取消安装", written, expected)}
	}
	if want := diag.NormalizeSHA256(expectedSHA256); want != "" {
		if got := hex.EncodeToString(hasher.Sum(nil)); got != want {
			_ = os.Remove(partPath)
			return &ruleset.FetchError{Category: "invalid", Host: host,
				Label: "安装包 SHA-256 校验不一致，已取消安装"}
		}
	}
	head := make([]byte, 2)
	if hf, err := os.Open(partPath); err == nil {
		_, _ = hf.Read(head)
		_ = hf.Close()
	}
	if string(head) != "MZ" || written < 1<<20 {
		_ = os.Remove(partPath)
		return &ruleset.FetchError{Category: "invalid", Label: "下载的文件不是有效安装包，已取消安装", Host: host}
	}
	if err := os.Rename(partPath, destPath); err != nil {
		_ = os.Remove(partPath)
		return &ruleset.FetchError{Category: "io", Label: "保存安装包失败", Host: host}
	}
	return nil
}

// DownloadAndInstallUpdate checks for an update on the routed
// clients, downloads the installer the same way and verifies it.
// v1.0.4Beta1 two-stage: it does NOT launch yet. The verified
// installer is parked as pending and Ready=true returns so the
// frontend can ask "断开代理并退出 MuBox 开始安装？"; only
// ConfirmUpdateInstall disconnects, launches (breakaway from
// the kill-on-close job) and quits, so the installer never
// fights a resident MuBox/TUN for locked files. Cancelling
// leaves the proxy untouched.
func (a *App) DownloadAndInstallUpdate() UpdateInstallResult {
	res := a.CheckUpdate()
	if !res.HasUpdate {
		return UpdateInstallResult{Message: res.Message}
	}
	routes := a.updateRoutes()
	assetURL, assetSize, assetSHA := res.DownloadURL, int64(0), res.SHA256
	if assetURL == "" {
		var fe *ruleset.FetchError
		assetURL, assetSize, assetSHA, fe = a.fetchUpdateAssetURL(routes)
		if fe != nil {
			a.appendLogLine(fmt.Sprintf("update download route=%s result=failed err=%s host=%s",
				routes[len(routes)-1], fe.Category, fe.Host))
			return UpdateInstallResult{Message: updateFailMessage(fe.Label, routes)}
		}
	}
	path, perr := randomUpdateTempPath(res.LatestVersion)
	if perr != nil {
		return UpdateInstallResult{Message: "下载更新失败：无法生成临时文件名"}
	}
	route, fe := a.downloadUpdateAsset(assetURL, assetSize, assetSHA, path, routes)
	if fe != nil {
		return UpdateInstallResult{Message: updateFailMessage(fe.Label, routes)}
	}
	a.appendLogLine(fmt.Sprintf("update download route=%s result=ok version=%s stage=ready", route, res.LatestVersion))
	if runtime.GOOS != "windows" {
		return UpdateInstallResult{Message: "安装包已下载（非 Windows 环境未启动）", Path: path, Version: res.LatestVersion}
	}
	a.mu.Lock()
	a.pendingUpdatePath, a.pendingUpdateVersion = path, res.LatestVersion
	a.pendingUpdateSHA256 = diag.NormalizeSHA256(assetSHA)
	a.mu.Unlock()
	a.emitUpdateProgress("ready", "安装包已就绪，等待确认安装…", 100)
	return UpdateInstallResult{
		Message: "新版本 v" + res.LatestVersion + " 安装包已下载并校验完成",
		Path:    path, Ready: true, Version: res.LatestVersion,
	}
}

// CancelUpdateInstall drops the pending installer without
// touching the connection or quitting.
func (a *App) CancelUpdateInstall() UpdateInstallResult {
	a.mu.Lock()
	version := a.pendingUpdateVersion
	a.pendingUpdatePath, a.pendingUpdateVersion, a.pendingUpdateSHA256 = "", "", ""
	a.mu.Unlock()
	a.appendLogLine(fmt.Sprintf("update install result=cancelled version=%s", version))
	return UpdateInstallResult{Message: "已取消安装，代理未断开，安装包保留在临时目录", Version: version}
}

// ConfirmUpdateInstall is stage two, called only after the user
// confirms in the frontend dialog: stop the engine (releases
// TUN/ports/system proxy), launch the verified installer
// detached from the kill-on-close job, then quit MuBox
// including the tray process so no resident process locks the
// files being overwritten.
func (a *App) ConfirmUpdateInstall() UpdateInstallResult {
	a.mu.Lock()
	path, version, wantSHA := a.pendingUpdatePath, a.pendingUpdateVersion, a.pendingUpdateSHA256
	a.pendingUpdatePath, a.pendingUpdateVersion, a.pendingUpdateSHA256 = "", "", ""
	a.mu.Unlock()
	if path == "" {
		return UpdateInstallResult{Message: "没有待安装的更新包，请重新下载"}
	}
	// Re-verify the parked file before disconnecting anything:
	// a vanished/truncated temp file must not cost the user
	// their connection.
	if !validInstallerFile(path) {
		a.appendLogLine(fmt.Sprintf("update install result=failed err=invalid_installer version=%s", version))
		return UpdateInstallResult{Message: "已下载的安装包已失效，请重新下载", Version: version}
	}
	// Recompute the digest at confirm time: the parked temp
	// file may have been swapped/truncated since download.
	if wantSHA != "" {
		gotSHA, herr := fileSHA256(path)
		if herr != nil || gotSHA != wantSHA {
			a.appendLogLine(fmt.Sprintf("update install result=failed err=sha256_mismatch version=%s", version))
			return UpdateInstallResult{Message: "安装包 SHA-256 复核不一致，已取消安装，请重新下载", Version: version}
		}
	}
	// Back up the running version (exe/launcher/wintun + hash
	// manifest in <installDir>/rollback/) before the installer
	// overwrites it, so the About page can roll back. Still
	// connected here: a backup failure aborts the install
	// without costing the user their connection. The installer
	// re-backs-up the same files before overwriting (idempotent),
	// which also covers manual installer runs.
	if err := a.backupCurrentVersionForUpdate(); err != nil {
		a.appendLogLine(fmt.Sprintf("update install result=failed err=rollback_backup version=%s", version))
		return UpdateInstallResult{
			Message: "备份当前版本失败，已取消安装（代理未断开）；请确认安装目录可写、磁盘空间充足后重新下载更新再试",
			Path:    path, Version: version,
		}
	}
	a.appendLogLine(fmt.Sprintf("update install result=confirmed version=%s stage=disconnect", version))
	a.emitUpdateProgress("launching", "正在断开代理并启动安装程序…", 100)
	a.Disconnect()
	if err := launchInstaller(path); err != nil {
		a.appendLogLine(fmt.Sprintf("update install result=failed err=launch version=%s", version))
		return UpdateInstallResult{Message: "启动安装程序失败，代理已断开；请手动运行已下载的安装包", Path: path, Version: version}
	}
	a.appendLogLine(fmt.Sprintf("update install result=launched version=%s stage=quit", version))
	// Installer is breakaway-detached and survives us; quit now
	// (tray icon removed, process group terminated) so the
	// overwrite never waits on a resident MuBox.
	go func() {
		time.Sleep(300 * time.Millisecond)
		a.requestQuit()
	}()
	return UpdateInstallResult{
		Message: "安装程序已启动，MuBox 正在退出；请按安装程序提示完成安装（配置保留）",
		Path:    path, Started: true, Version: version,
	}
}

// validInstallerFile is the cheap re-check for the parked
// installer: exists, at least 1 MiB, MZ header.
func validInstallerFile(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || st.Size() < 1<<20 {
		return false
	}
	head := make([]byte, 2)
	if _, err := f.Read(head); err != nil {
		return false
	}
	return head[0] == 'M' && head[1] == 'Z'
}
