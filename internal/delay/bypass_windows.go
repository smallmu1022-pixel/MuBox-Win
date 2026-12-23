//go:build windows

package delay

import (
	"syscall"
	"unsafe"
)

// egressControl pins the socket to a physical interface with
// IP_UNICAST_IF / IPV6_UNICAST_IF (both option 31). Binding
// the source address alone does not stop Windows routing the
// SYN into the TUN default route; the interface pin does, so
// the delay ping measures the real handshake while connected
// instead of the TUN stack answering locally in <1ms.
// IPv4 expects the interface index in network byte order,
// IPv6 in host order (MSDN IP_UNICAST_IF).
func egressControl(ifIndex int, ipv4 bool) func(network, address string, c syscall.RawConn) error {
	if ifIndex <= 0 {
		return nil
	}
	return func(network, address string, c syscall.RawConn) error {
		var opErr error
		err := c.Control(func(fd uintptr) {
			level := uintptr(0) // IPPROTO_IP
			if !ipv4 {
				level = 41 // IPPROTO_IPV6
			}
			value := uint32(ifIndex)
			if ipv4 {
				value = value<<24 | (value&0xff00)<<8 |
					(value>>8)&0xff00 | value>>24
			}
			ws2 := syscall.NewLazyDLL("ws2_32.dll")
			setsockopt := ws2.NewProc("setsockopt")
			r, _, errno := setsockopt.Call(fd, level, 31,
				uintptr(unsafe.Pointer(&value)), 4)
			if r != 0 {
				opErr = errno
			}
		})
		if err != nil {
			return err
		}
		return opErr
	}
}
