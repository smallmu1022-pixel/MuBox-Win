package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/wailsapp/wails/v2/pkg/runtime"
)

// Native file dialogs for backup import/export (Liu 2026-12-23:
// 导入备份好像无法开启). The old path clicked a hidden
// <input type=file> and exported through a Blob download; inside
// the Wails WebView2 host neither reliably opens a picker / save
// dialog, so the buttons appeared dead. These go through the
// Wails runtime native dialogs instead: click -> system file
// picker -> Go reads/writes the chosen file. Cancel is explicit
// (message, no state change), never a silent no-op.

const maxImportFileBytes = 16 << 20

func (a *App) openTextFile(title, displayName, pattern string) (string, string, error) {
	if a.ctx == nil {
		return "", "", fmt.Errorf("窗口未就绪")
	}
	path, err := runtime.OpenFileDialog(a.ctx, runtime.OpenDialogOptions{
		Title: title,
		Filters: []runtime.FileFilter{
			{DisplayName: displayName, Pattern: pattern},
			{DisplayName: "所有文件 (*.*)", Pattern: "*.*"},
		},
	})
	if err != nil {
		return "", "", err
	}
	if strings.TrimSpace(path) == "" {
		return "", "", nil // user cancelled
	}
	info, err := os.Stat(path)
	if err != nil {
		return "", "", err
	}
	if info.Size() > maxImportFileBytes {
		return "", "", fmt.Errorf("文件过大（%d MB），上限 16 MB", info.Size()>>20)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return "", "", err
	}
	return path, string(data), nil
}

// ImportBackupFromFile opens the native picker and restores the
// chosen backup file (nodes/subscriptions only, same as paste).
func (a *App) ImportBackupFromFile() ImportSummary {
	path, text, err := a.openTextFile("导入备份", "MuBox 备份 (*.json;*.txt)", "*.json;*.txt")
	if err != nil {
		return ImportSummary{Errors: []string{"打开备份文件失败: " + err.Error()}}
	}
	if path == "" {
		return ImportSummary{Message: "已取消导入备份"}
	}
	if strings.TrimSpace(text) == "" {
		return ImportSummary{Errors: []string{"备份文件为空: " + filepath.Base(path)}}
	}
	return a.ImportBackup(text)
}

// ImportNodesFromFile opens the native picker and imports node
// links / Clash YAML / sing-box JSON from the chosen file.
func (a *App) ImportNodesFromFile() ImportSummary {
	path, text, err := a.openTextFile("从文件导入节点", "节点文件 (*.txt;*.json;*.yaml;*.yml)", "*.txt;*.json;*.yaml;*.yml")
	if err != nil {
		return ImportSummary{Errors: []string{"打开节点文件失败: " + err.Error()}}
	}
	if path == "" {
		return ImportSummary{Message: "已取消导入节点"}
	}
	if strings.TrimSpace(text) == "" {
		return ImportSummary{Errors: []string{"节点文件为空: " + filepath.Base(path)}}
	}
	return a.ImportText(text)
}

// ExportBackupToFile opens the native save dialog and writes the
// nodes-only backup JSON to the chosen path. Returns a message
// naming the saved file, or the cancel/failure reason.
func (a *App) ExportBackupToFile() string {
	if a.ctx == nil {
		return "窗口未就绪，无法导出"
	}
	name := "mubox_backup_" + time.Now().Format("20060102_1504") + ".json"
	path, err := runtime.SaveFileDialog(a.ctx, runtime.SaveDialogOptions{
		Title:           "导出备份",
		DefaultFilename: name,
		Filters: []runtime.FileFilter{
			{DisplayName: "MuBox 备份 (*.json)", Pattern: "*.json"},
		},
	})
	if err != nil {
		return "打开保存对话框失败: " + err.Error()
	}
	if strings.TrimSpace(path) == "" {
		return "已取消导出备份"
	}
	if !strings.HasSuffix(strings.ToLower(path), ".json") {
		path += ".json"
	}
	text := a.ExportBackup()
	if text == "" {
		return "导出备份失败：生成备份内容为空"
	}
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		return "写入备份文件失败: " + err.Error()
	}
	a.recordBackupDone()
	return "备份已导出到 " + path
}

// SaveTextToFile is the same native-save path for plain text
// (running log export shared the dead Blob-download bug).
func (a *App) SaveTextToFile(defaultName, content string) string {
	if a.ctx == nil {
		return "窗口未就绪，无法导出"
	}
	if strings.TrimSpace(defaultName) == "" {
		defaultName = "mubox-export.txt"
	}
	path, err := runtime.SaveFileDialog(a.ctx, runtime.SaveDialogOptions{
		Title:           "导出文件",
		DefaultFilename: filepath.Base(defaultName),
		Filters: []runtime.FileFilter{
			{DisplayName: "文本文件 (*.txt;*.log;*.json)", Pattern: "*.txt;*.log;*.json"},
			{DisplayName: "所有文件 (*.*)", Pattern: "*.*"},
		},
	})
	if err != nil {
		return "打开保存对话框失败: " + err.Error()
	}
	if strings.TrimSpace(path) == "" {
		return "已取消导出"
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		return "写入文件失败: " + err.Error()
	}
	return "已导出到 " + path
}
