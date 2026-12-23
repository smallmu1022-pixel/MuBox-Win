// Package core owns the sing-box engine lifecycle. The real engine is
// compiled only with the mubox_core build tag (CI checks out the pinned
// sing-box v1.15.0-beta.4, installs slim/kernel-overlay and applies
// slim/kernel-slim.patch, then builds with that tag). Without the tag a
// stub reports an explicit error instead of pretending to connect.
package core

// Engine starts and stops the proxy core with a generated config.
type Engine interface {
	Start(configJSON []byte) error
	Stop() error
	Running() bool
	// BuiltIn reports whether the real sing-box kernel is compiled in.
	BuiltIn() bool
}
