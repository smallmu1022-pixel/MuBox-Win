// Package ruleset downloads sing-box binary rule sets (.srs) to a
// local file the kernel then loads as {type:local}. A download is
// validated (HTTP 200, SRS magic, size cap) before anything touches
// disk, and the file is replaced atomically, so a failed update
// always keeps the previous rule set — never a truncated or HTML
// error page where the kernel expects binary rules.
package ruleset

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"mubox-win/internal/appinfo"
)

// Defaults for Download.
const (
	DefaultTimeout  = 30 * time.Second
	DefaultMaxBytes = 32 << 20 // 32 MiB; the largest default .srs is a few MiB
)

// Magic is the sing-box rule-set binary header.
var Magic = []byte("SRS")

// Options tunes Download; zero values take the defaults.
type Options struct {
	Client    *http.Client  // nil = http.DefaultClient
	Timeout   time.Duration // <=0 = DefaultTimeout
	MaxBytes  int64         // <=0 = DefaultMaxBytes
	AllowJSON bool          // source-format .json rule set instead of .srs
}

// Download fetches rawURL and atomically installs it at destPath
// (0600, parent directory created 0700). Any failure — bad URL,
// non-200 status, oversize body, missing SRS magic, timeout —
// leaves an existing destPath untouched and returns an explicit
// error naming the cause.
func Download(rawURL, destPath string, opts Options) error {
	rawURL = strings.TrimSpace(rawURL)
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" ||
		(!strings.EqualFold(u.Scheme, "https") && !strings.EqualFold(u.Scheme, "http")) {
		return fmt.Errorf("规则集下载地址无效: %s", rawURL)
	}
	if strings.TrimSpace(destPath) == "" {
		return fmt.Errorf("规则集保存路径为空")
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	maxBytes := opts.MaxBytes
	if maxBytes <= 0 {
		maxBytes = DefaultMaxBytes
	}
	client := opts.Client
	if client == nil {
		client = http.DefaultClient
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return fmt.Errorf("规则集下载失败: %w", err)
	}
	req.Header.Set("User-Agent", appinfo.UserAgent())
	resp, err := client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return fmt.Errorf("规则集下载超时（约%.1f秒）: %w", timeout.Seconds(), err)
		}
		return fmt.Errorf("规则集下载失败: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("规则集下载失败: HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		if ctx.Err() != nil {
			return fmt.Errorf("规则集下载超时（约%.1f秒）: %w", timeout.Seconds(), err)
		}
		return fmt.Errorf("规则集读取失败: %w", err)
	}
	if int64(len(body)) > maxBytes {
		return fmt.Errorf("规则集文件过大（超过 %d MB 上限），已拒绝保存", maxBytes>>20)
	}
	if opts.AllowJSON {
		trimmed := bytes.TrimSpace(body)
		if len(trimmed) == 0 || trimmed[0] != '{' {
			return fmt.Errorf("下载内容不是有效的 JSON 规则集，已保留旧文件")
		}
	} else if !bytes.HasPrefix(body, Magic) {
		return fmt.Errorf("下载内容不是有效的规则集（缺少 SRS 头，可能是镜像返回了错误页面），已保留旧文件")
	}
	return writeAtomic(destPath, body)
}

// writeAtomic writes data to a temp file in the destination
// directory (0600) and renames it over destPath, so readers never
// see a half-written rule set.
func writeAtomic(destPath string, data []byte) error {
	dir := filepath.Dir(destPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("规则集目录创建失败: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".ruleset-*.tmp")
	if err != nil {
		return fmt.Errorf("规则集临时文件创建失败: %w", err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName) // no-op after a successful rename
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return fmt.Errorf("规则集文件权限设置失败: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return fmt.Errorf("规则集写入失败: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return fmt.Errorf("规则集写入失败: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("规则集写入失败: %w", err)
	}
	if err := replaceFile(tmpName, destPath); err != nil {
		return fmt.Errorf("规则集保存失败: %w", err)
	}
	return nil
}
