//go:build !windows

package processlist

import "errors"

// List is unsupported off Windows.
func List() ([]string, error) {
	return nil, errors.New("进程列表仅支持 Windows，请手动输入进程名（如 chrome.exe）")
}
