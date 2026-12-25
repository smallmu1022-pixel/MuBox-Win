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
func (a *App) fetchUpdateAssetURL(routes []ruleset.Route) (string, int64, *ruleset.FetchError) {
	var lastErr *ruleset.FetchError
	for _, route := range routes {
		client := a.updateClient(route, 30*time.Second)
		req, err := http.NewRequest(http.MethodGet, updateAPIURL, nil)
		if err != nil {
			return "", 0, &ruleset.FetchError{Category: "invalid", Label: "下载地址无效"}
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
				Name string `json:"name"`
				URL  string `json:"browser_download_url"`
				Size int64  `json:"size"`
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
				return as.URL, as.Size, nil
			}
		}
		return "", 0, &ruleset.FetchError{Category: "invalid", Label: "最新发布没有 MuBox-Slim-Setup.exe 安装包"}
	}
	return "", 0, lastErr
}

func hostNameOf(rawURL string) string {
	if u, err := url.Parse(rawURL); err == nil {
		return u.Hostname()
	}
	return ""
}

// downloadUpdateAsset tries each route in order, streaming to a
// .part file with progress events. Size (when known) and the MZ
// header are verified before the file is renamed into place; a
// failed route leaves no partial installer behind.
func (a *App) downloadUpdateAsset(assetURL string, assetSize int64, destPath string, routes []ruleset.Route) (ruleset.Route, *ruleset.FetchError) {
	var lastErr *ruleset.FetchError
	for _, route := range routes {
		fe := a.downloadUpdateAssetRoute(assetURL, assetSize, destPath, route)
		if fe == nil {
			return route, nil
		}
		lastErr = fe
		a.appendLogLine(fmt.Sprintf("update download route=%s result=failed err=%s host=%s",
			route, fe.Category, fe.Host))
	}
	return routes[len(routes)-1], lastErr
}

func (a *App) downloadUpdateAssetRoute(assetURL string, assetSize int64, destPath string, route ruleset.Route) *ruleset.FetchError {
	host := hostNameOf(assetURL)
	client := a.updateClient(route, 0) // bounded by ctx below
	defer client.CloseIdleConnections()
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
// clients, downloads the installer the same way, verifies it,
// and launches it detached from the kill-on-close job (the
// installer taskkills the running MuBox before overwriting; a
// plain child would die with the job at that moment). The user
// still confirms in the installer/UAC.
func (a *App) DownloadAndInstallUpdate() UpdateInstallResult {
	res := a.CheckUpdate()
	if !res.HasUpdate {
		return UpdateInstallResult{Message: res.Message}
	}
	routes := a.updateRoutes()
	assetURL, assetSize := res.DownloadURL, int64(0)
	if assetURL == "" {
		var fe *ruleset.FetchError
		assetURL, assetSize, fe = a.fetchUpdateAssetURL(routes)
		if fe != nil {
			a.appendLogLine(fmt.Sprintf("update download route=%s result=failed err=%s host=%s",
				routes[len(routes)-1], fe.Category, fe.Host))
			return UpdateInstallResult{Message: updateFailMessage(fe.Label, routes)}
		}
	}
	path := filepath.Join(os.TempDir(), "MuBox-Slim-Setup-"+res.LatestVersion+".exe")
	route, fe := a.downloadUpdateAsset(assetURL, assetSize, path, routes)
	if fe != nil {
		return UpdateInstallResult{Message: updateFailMessage(fe.Label, routes)}
	}
	a.appendLogLine(fmt.Sprintf("update download route=%s result=ok version=%s", route, res.LatestVersion))
	if runtime.GOOS != "windows" {
		return UpdateInstallResult{Message: "安装包已下载（非 Windows 环境未启动）", Path: path}
	}
	a.emitUpdateProgress("launching", "正在启动安装程序…", 100)
	if err := launchInstaller(path); err != nil {
		return UpdateInstallResult{Message: "启动安装程序失败，请手动运行已下载的安装包", Path: path}
	}
	return UpdateInstallResult{
		Message: "新版本 v" + res.LatestVersion + " 安装程序已启动，请按提示完成安装（配置保留）；安装时当前 MuBox 会自动关闭",
		Path:    path, Started: true,
	}
}
