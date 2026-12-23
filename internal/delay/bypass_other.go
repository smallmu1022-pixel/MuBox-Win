//go:build !windows

package delay

import "syscall"

// egressControl is Windows-only (IP_UNICAST_IF); elsewhere the
// source-address bind in bindDialer is the bypass, and the
// fake-local-answer guard still rejects TUN-answered 1ms
// results. The shipped client is Windows; this keeps the
// package building and testing on other platforms.
func egressControl(ifIndex int, ipv4 bool) func(network, address string, c syscall.RawConn) error {
	return nil
}
