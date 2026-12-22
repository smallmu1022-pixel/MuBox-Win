// XHTTP transport overlay, part of MuBox-Slim.
// If you reuse this code, attribution to MuBox-Slim is required.
// https://github.com/smallmu1022-pixel/MuBox-Slim

package v2rayxhttp

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"testing"
	"time"

	M "github.com/sagernet/sing/common/metadata"
)

func TestConnReadDeadlineClosesConn(t *testing.T) {
	// A download pipe that never yields data: Read blocks until the
	// deadline fires.
	pr, pw := io.Pipe()
	defer pw.Close()
	conn := newXHTTPConn(M.Socksaddr{}, pr, nil, nil)
	if err := conn.SetReadDeadline(time.Now().Add(50 * time.Millisecond)); err != nil {
		t.Fatalf("SetReadDeadline: %v", err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := conn.Read(make([]byte, 16))
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("Read err = %v, want os.ErrDeadlineExceeded", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Read did not unblock after the deadline")
	}
	// A second Read after the deadline must also report the timeout.
	if _, err := conn.Read(make([]byte, 16)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("second Read err = %v, want os.ErrDeadlineExceeded", err)
	}
}

func TestConnZeroDeadlineCancels(t *testing.T) {
	pr, pw := io.Pipe()
	defer pw.Close()
	conn := newXHTTPConn(M.Socksaddr{}, pr, nil, nil)
	if err := conn.SetReadDeadline(time.Now().Add(30 * time.Millisecond)); err != nil {
		t.Fatalf("SetReadDeadline: %v", err)
	}
	// Cancel before it fires.
	if err := conn.SetReadDeadline(time.Time{}); err != nil {
		t.Fatalf("cancel deadline: %v", err)
	}
	// Feed one byte after the original deadline would have fired; Read
	// must deliver it instead of timing out.
	go func() {
		time.Sleep(80 * time.Millisecond)
		_, _ = pw.Write([]byte("x"))
	}()
	conn2 := conn
	buf := make([]byte, 1)
	done := make(chan error, 1)
	go func() {
		_, err := conn2.Read(buf)
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Read err = %v, want nil after cancel", err)
		}
		if buf[0] != 'x' {
			t.Fatalf("Read byte = %q, want x", buf[0])
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Read did not complete after the deadline was cancelled")
	}
	_ = conn.Close()
}

func TestConnFailPropagatesError(t *testing.T) {
	pr, pw := io.Pipe()
	defer pw.Close()
	conn := newXHTTPConn(M.Socksaddr{}, pr, nil, nil)
	cause := errors.New("upload failed")
	conn.fail(cause)
	if _, err := conn.Read(make([]byte, 16)); !errors.Is(err, cause) {
		t.Fatalf("Read err = %v, want %v", err, cause)
	}
	if _, err := conn.Write([]byte("x")); !errors.Is(err, cause) {
		t.Fatalf("Write err = %v, want %v", err, cause)
	}
}

func TestConnWriteDeadlineClosesConn(t *testing.T) {
	// An upload pipe with no reader: Write blocks until the deadline fires.
	pr, pw := io.Pipe()
	defer pr.Close()
	conn := newXHTTPConn(M.Socksaddr{}, nil, pw, nil)
	if err := conn.SetWriteDeadline(time.Now().Add(50 * time.Millisecond)); err != nil {
		t.Fatalf("SetWriteDeadline: %v", err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := conn.Write([]byte("hello"))
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("Write err = %v, want os.ErrDeadlineExceeded", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Write did not unblock after the deadline")
	}
}

func TestConnSetDeadlineSetsBoth(t *testing.T) {
	pr, pw := io.Pipe()
	defer pw.Close()
	conn := newXHTTPConn(M.Socksaddr{}, pr, nil, nil)
	if err := conn.SetDeadline(time.Now().Add(50 * time.Millisecond)); err != nil {
		t.Fatalf("SetDeadline: %v", err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := conn.Read(make([]byte, 16))
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("Read err = %v, want os.ErrDeadlineExceeded", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Read did not unblock after SetDeadline")
	}
}

func TestIsTransportReadError(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want bool
	}{
		{"nil", nil, false},
		{"eof", io.EOF, false},
		{"deadline", os.ErrDeadlineExceeded, false},
		{"wrapped deadline", fmt.Errorf("read: %w", os.ErrDeadlineExceeded), false},
		{"context canceled", context.Canceled, false},
		{"context deadline", context.DeadlineExceeded, false},
		{"net closed", net.ErrClosed, false},
		{"closed pipe", io.ErrClosedPipe, false},
		{"unexpected eof", io.ErrUnexpectedEOF, true},
		{"body closed", errors.New("http2: response body closed"), true},
		{"reset", errors.New("connection reset by peer"), true},
	}
	for _, tc := range cases {
		if got := isTransportReadError(tc.err); got != tc.want {
			t.Errorf("%s: isTransportReadError(%v) = %v, want %v", tc.name, tc.err, got, tc.want)
		}
	}
}

// Audit 14: a deadline callback that fired but was blocked on mu while
// the deadline was extended/cancelled must not kill the conn. Simulated
// deterministically by invoking deadlineExpired with a stale generation.
func TestConnStaleDeadlineGenerationIgnored(t *testing.T) {
	pr, pw := io.Pipe()
	defer pw.Close()
	conn := newXHTTPConn(M.Socksaddr{}, pr, nil, nil)
	defer conn.Close()
	if err := conn.SetReadDeadline(time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("SetReadDeadline: %v", err)
	}
	conn.mu.Lock()
	staleGen := conn.readGen
	conn.mu.Unlock()
	// Extend (new generation), then deliver the old timer's callback.
	if err := conn.SetReadDeadline(time.Now().Add(2 * time.Hour)); err != nil {
		t.Fatalf("extend deadline: %v", err)
	}
	conn.deadlineExpired(staleGen, false)
	if conn.closed.Load() {
		t.Fatal("stale read-deadline callback closed the conn after extension")
	}
	if err := conn.loadErr(); err != nil {
		t.Fatalf("stale callback recorded err %v, want nil", err)
	}
	// Same for a cancelled write deadline.
	if err := conn.SetWriteDeadline(time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("SetWriteDeadline: %v", err)
	}
	conn.mu.Lock()
	staleWriteGen := conn.writeGen
	conn.mu.Unlock()
	if err := conn.SetWriteDeadline(time.Time{}); err != nil {
		t.Fatalf("cancel write deadline: %v", err)
	}
	conn.deadlineExpired(staleWriteGen, true)
	if conn.closed.Load() {
		t.Fatal("stale write-deadline callback closed the conn after cancel")
	}
	// The current generation still expires the conn.
	conn.mu.Lock()
	currentGen := conn.readGen
	conn.mu.Unlock()
	conn.deadlineExpired(currentGen, false)
	if !conn.closed.Load() {
		t.Fatal("current-generation deadline did not close the conn")
	}
	if _, err := conn.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("Read err = %v, want os.ErrDeadlineExceeded", err)
	}
}

// Audit 14, integration: extending a deadline before it fires keeps the
// conn usable past the original deadline.
func TestConnExtendedDeadlineSurvives(t *testing.T) {
	pr, pw := io.Pipe()
	defer pw.Close()
	conn := newXHTTPConn(M.Socksaddr{}, pr, nil, nil)
	defer conn.Close()
	if err := conn.SetReadDeadline(time.Now().Add(30 * time.Millisecond)); err != nil {
		t.Fatalf("SetReadDeadline: %v", err)
	}
	if err := conn.SetReadDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatalf("extend deadline: %v", err)
	}
	time.Sleep(90 * time.Millisecond)
	if conn.closed.Load() {
		t.Fatal("conn closed at the original deadline despite extension")
	}
	go func() { _, _ = pw.Write([]byte("x")) }()
	buf := make([]byte, 1)
	if _, err := conn.Read(buf); err != nil || buf[0] != 'x' {
		t.Fatalf("Read = %q, %v; want x, nil", buf, err)
	}
}

// errReadCloser always fails Read with err.
type errReadCloser struct{ err error }

func (r errReadCloser) Read([]byte) (int, error) { return 0, r.err }
func (r errReadCloser) Close() error             { return nil }

// Normal download teardown must not surface as an ERROR upstream:
// "http2: response body closed" (local close after upload finished,
// pool rotation, server ending the stream) reads as EOF, while the
// pool entry is still retired when the close was not local. Real
// transport failures keep their error.
func TestConnReadBodyClosedIsEOF(t *testing.T) {
	bodyClosed := errors.New("http2: response body closed")

	// Not locally closed: EOF for the caller, entry retired once.
	retired := 0
	conn := newXHTTPConn(M.Socksaddr{}, errReadCloser{bodyClosed}, nil, nil)
	conn.onTransportError = func() { retired++ }
	if _, err := conn.Read(make([]byte, 16)); err != io.EOF {
		t.Fatalf("Read err = %v, want io.EOF", err)
	}
	if retired != 1 {
		t.Fatalf("retired = %d, want 1", retired)
	}

	// Locally closed first (upload finished, sing-box closed the
	// conn): EOF and no retirement of a healthy entry.
	retired = 0
	conn = newXHTTPConn(M.Socksaddr{}, errReadCloser{bodyClosed}, nil, nil)
	conn.onTransportError = func() { retired++ }
	_ = conn.Close()
	if _, err := conn.Read(make([]byte, 16)); err != io.EOF {
		t.Fatalf("closed Read err = %v, want io.EOF", err)
	}
	if retired != 0 {
		t.Fatalf("retired after local close = %d, want 0", retired)
	}

	// Close cancelling the download context: EOF, no retirement.
	retired = 0
	conn = newXHTTPConn(M.Socksaddr{}, errReadCloser{context.Canceled}, nil, nil)
	conn.onTransportError = func() { retired++ }
	_ = conn.Close()
	if _, err := conn.Read(make([]byte, 16)); err != io.EOF {
		t.Fatalf("cancelled Read err = %v, want io.EOF", err)
	}
	if retired != 0 {
		t.Fatalf("retired after cancel = %d, want 0", retired)
	}

	// A real transport failure is not masked.
	reset := errors.New("connection reset by peer")
	retired = 0
	conn = newXHTTPConn(M.Socksaddr{}, errReadCloser{reset}, nil, nil)
	conn.onTransportError = func() { retired++ }
	if _, err := conn.Read(make([]byte, 16)); !errors.Is(err, reset) {
		t.Fatalf("Read err = %v, want %v", err, reset)
	}
	if retired != 1 {
		t.Fatalf("retired on reset = %d, want 1", retired)
	}

	// A stored failure cause still wins over the EOF downgrade.
	cause := errors.New("upload failed")
	conn = newXHTTPConn(M.Socksaddr{}, errReadCloser{bodyClosed}, nil, nil)
	conn.fail(cause)
	if _, err := conn.Read(make([]byte, 16)); !errors.Is(err, cause) {
		t.Fatalf("Read err = %v, want stored %v", err, cause)
	}
}
