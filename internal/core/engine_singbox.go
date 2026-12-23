//go:build mubox_core

package core

import (
	"context"
	"fmt"
	"sync"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	singjson "github.com/sagernet/sing/common/json"
)

// New returns the real engine backed by the embedded full sing-box
// kernel (pinned v1.15.0-beta.4, all protocols registered, plus the
// VLESS encryption client patch; no XHTTP overlay on Windows).
func New() Engine { return &singBoxEngine{} }

type singBoxEngine struct {
	mu       sync.Mutex
	instance *box.Box
	cancel   context.CancelFunc
}

func (e *singBoxEngine) Start(configJSON []byte) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.instance != nil {
		return fmt.Errorf("内核已在运行，请先断开")
	}
	ctx, cancel := context.WithCancel(include.Context(context.Background()))
	opts, err := singjson.UnmarshalExtendedContext[option.Options](ctx, configJSON)
	if err != nil {
		cancel()
		return fmt.Errorf("配置解析失败: %w", err)
	}
	instance, err := box.New(box.Options{Context: ctx, Options: opts})
	if err != nil {
		cancel()
		return fmt.Errorf("内核创建失败: %w", err)
	}
	if err := instance.Start(); err != nil {
		_ = instance.Close()
		cancel()
		return fmt.Errorf("内核启动失败（全局 TUN 需要管理员权限）: %w", err)
	}
	e.instance = instance
	e.cancel = cancel
	return nil
}

func (e *singBoxEngine) Stop() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.instance == nil {
		return nil
	}
	err := e.instance.Close()
	e.instance = nil
	if e.cancel != nil {
		e.cancel()
		e.cancel = nil
	}
	return err
}

func (e *singBoxEngine) Running() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.instance != nil
}

func (e *singBoxEngine) BuiltIn() bool { return true }
