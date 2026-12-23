//go:build !mubox_core

package core

import "errors"

// New returns the stub engine used for local development builds that do
// not link the sing-box kernel. It never claims a connection succeeded.
func New() Engine { return &stubEngine{} }

type stubEngine struct{}

func (s *stubEngine) Start(configJSON []byte) error {
	return errors.New("此构建未包含 sing-box 内核（缺少 mubox_core 构建标签），无法连接")
}
func (s *stubEngine) Stop() error   { return nil }
func (s *stubEngine) Running() bool { return false }
func (s *stubEngine) BuiltIn() bool { return false }
