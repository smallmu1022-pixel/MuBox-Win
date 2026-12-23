package delay

import (
	"context"
	"fmt"
	"net"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"
)

// Android LatencyRoutePolicy: HY2 and VLESS/Trojan-over-QUIC need
// the core URL test; every other TCP protocol TCP-pings.
func TestNeedsCoreTest(t *testing.T) {
	cases := []struct {
		protocol, transport string
		want                bool
	}{
		{"hysteria2", "tcp", true},
		{"hysteria2", "", true},
		{"vless", "quic", true},
		{"trojan", "quic", true},
		{"vless", "tcp", false},
		{"vless", "ws", false},
		{"vless", "grpc", false},
		{"trojan", "ws", false},
		{"anytls", "tcp", false},
		{"socks", "tcp", false},
		{"http", "tcp", false},
		{"VLESS", "QUIC", true},
		{" Hysteria2 ", "", true},
	}
	for _, c := range cases {
		if got := NeedsCoreTest(c.protocol, c.transport); got != c.want {
			t.Errorf("NeedsCoreTest(%q,%q)=%v want %v",
				c.protocol, c.transport, got, c.want)
		}
	}
}

func TestTcpPingOpenPort(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			conn.Close()
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	ms, err := TcpPing(context.Background(), "127.0.0.1", port, 3000)
	if err != nil {
		t.Fatalf("TcpPing open port: %v", err)
	}
	if ms < 1 {
		t.Fatalf("TcpPing open port ms=%d want >=1", ms)
	}
	// Domain form resolves (uncounted) then connects.
	ms, err = TcpPing(context.Background(), "localhost", port, 3000)
	if err != nil || ms < 1 {
		t.Fatalf("TcpPing localhost ms=%d err=%v", ms, err)
	}
}

func TestTcpPingRefusedAndInvalid(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close() // now nothing listens: refusal, not a fake delay
	ms, err := TcpPing(context.Background(), "127.0.0.1", port, 3000)
	if ms != -1 || err == nil || !strings.Contains(err.Error(), "拒绝") {
		t.Fatalf("refused ms=%d err=%v", ms, err)
	}
	if ms, err := TcpPing(context.Background(), "", 443, 1000); ms != -1 || err == nil {
		t.Fatalf("empty host ms=%d err=%v", ms, err)
	}
	if ms, err := TcpPing(context.Background(), "127.0.0.1", 0, 1000); ms != -1 || err == nil {
		t.Fatalf("bad port ms=%d err=%v", ms, err)
	}
}

// Windows refused connects fail with WSAECONNREFUSED (10061), not
// syscall.ECONNREFUSED (an invented APPLICATION_ERROR value there).
// CI #66: the raw connectex error leaked instead of 连接被拒绝.
func TestIsConnRefusedWindowsErrno(t *testing.T) {
	wrapped := &net.OpError{Op: "dial", Net: "tcp",
		Err: &os.SyscallError{Syscall: "connectex", Err: syscall.Errno(10061)}}
	if !isConnRefused(wrapped) {
		t.Fatalf("WSAECONNREFUSED not recognised: %v", wrapped)
	}
	if !isConnRefused(fmt.Errorf("connectex: No connection could be made because the target machine actively refused it.")) {
		t.Fatal("actively-refused message not recognised")
	}
	if isConnRefused(fmt.Errorf("i/o timeout")) {
		t.Fatal("timeout misclassified as refused")
	}
}

func TestTcpPingCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	// TEST-NET-1, unroutable: only cancellation ends it promptly.
	start := time.Now()
	ms, err := TcpPing(ctx, "192.0.2.1", 443, 30000)
	if ms != -1 || err == nil || !strings.Contains(err.Error(), "已取消") {
		t.Fatalf("cancelled ms=%d err=%v", ms, err)
	}
	if time.Since(start) > 5*time.Second {
		t.Fatal("cancelled TcpPing did not return promptly")
	}
}

func TestTestTcpAllOrderAndProgress(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			conn.Close()
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	targets := []TcpTarget{
		{ID: "a", Name: "A", Host: "127.0.0.1", Port: port},
		{ID: "b", Name: "B", Host: "", Port: port},
		{ID: "c", Name: "C", Host: "127.0.0.1", Port: port},
	}
	var progress []string
	results := TestTcpAll(context.Background(), targets, 2, 3000,
		func(done, total int, r Result) {
			progress = append(progress, fmt.Sprintf("%d/%d:%s", done, total, r.ID))
		})
	if len(results) != 3 || results[0].ID != "a" || results[1].ID != "b" || results[2].ID != "c" {
		t.Fatalf("order broken: %+v", results)
	}
	if results[0].DelayMs < 1 || results[2].DelayMs < 1 {
		t.Fatalf("open ports must measure: %+v", results)
	}
	if results[1].DelayMs != -1 || results[1].Error == "" {
		t.Fatalf("invalid target must fail explicitly: %+v", results[1])
	}
	if len(progress) != 3 || !strings.HasPrefix(progress[2], "3/3:") {
		t.Fatalf("progress=%v", progress)
	}
}
