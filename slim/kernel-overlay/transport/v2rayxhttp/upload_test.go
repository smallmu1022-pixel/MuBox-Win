// XHTTP transport overlay, part of MuBox-Slim.
// If you reuse this code, attribution to MuBox-Slim is required.
// https://github.com/smallmu1022-pixel/MuBox-Slim
// Design references Xray's XHTTP implementation (Apache-2.0).

package v2rayxhttp

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// trackingBody is a response body that records how many times it was
// closed and signals the first close.
type trackingBody struct {
	*strings.Reader
	closes   atomic.Int32
	closedCh chan struct{}
	once     sync.Once
}

func newTrackingBody(content string) *trackingBody {
	return &trackingBody{Reader: strings.NewReader(content), closedCh: make(chan struct{})}
}

func (b *trackingBody) Close() error {
	b.closes.Add(1)
	b.once.Do(func() { close(b.closedCh) })
	return nil
}

func downloadResponse(req *http.Request, body io.ReadCloser) *http.Response {
	return &http.Response{
		Status:     "200 OK",
		StatusCode: http.StatusOK,
		Header:     make(http.Header),
		Body:       body,
		Request:    req,
	}
}

// newDownloadTestClient builds a Client whose main pool serves requests
// through rt, with coreCtx as the Client (core) context.
func newDownloadTestClient(t *testing.T, coreCtx context.Context, rt http.RoundTripper) *Client {
	t.Helper()
	u, err := url.Parse("https://example.com/mubox")
	if err != nil {
		t.Fatalf("parse url: %v", err)
	}
	pool := newTestPool(nil, rt)
	t.Cleanup(pool.Close)
	return &Client{
		ctx:        coreCtx,
		httpClient: pool,
		requestURL: *u,
		host:       "example.com",
		headers:    make(http.Header),
	}
}

// Audit 5: cancelling the dial context while the download GET is still
// in flight must reclaim the background stream. When the response
// eventually arrives, its body must be closed, not leaked into an
// abandoned readyReader.
func TestOpenDownloadDialCancelClosesLateBody(t *testing.T) {
	entered := make(chan struct{})
	release := make(chan struct{})
	body := newTrackingBody("late")
	rt := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		close(entered)
		// Ignore context cancellation and succeed late, modelling a
		// transport that delivers headers after the dial gave up.
		<-release
		return downloadResponse(req, body), nil
	})
	c := newDownloadTestClient(t, context.Background(), rt)
	dialCtx, cancelDial := context.WithCancel(context.Background())
	type result struct {
		cancel context.CancelFunc
		err    error
	}
	done := make(chan result, 1)
	go func() {
		_, _, cancel, err := c.openDownload(dialCtx, "sess")
		done <- result{cancel, err}
	}()
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("download request never reached the transport")
	}
	cancelDial()
	select {
	case res := <-done:
		if !errors.Is(res.err, context.Canceled) {
			t.Fatalf("openDownload err = %v, want context.Canceled", res.err)
		}
		if res.cancel != nil {
			t.Fatal("openDownload returned a cancel func on error, want nil (already cancelled)")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("openDownload did not return after dial cancellation")
	}
	// The background request now succeeds; nobody owns the stream, so
	// its body must be closed by the reclaim path.
	close(release)
	select {
	case <-body.closedCh:
	case <-time.After(2 * time.Second):
		t.Fatal("late download body was not closed after dial cancellation (leaked)")
	}
}

// Audit 5: the download context derives from the Client (core) context,
// not the dial context — cancelling the dial after a successful open
// must not kill the stream, and cancelling the core must end it.
func TestOpenDownloadContextDerivation(t *testing.T) {
	var mu sync.Mutex
	var reqCtx context.Context
	body := newTrackingBody("hello")
	rt := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		mu.Lock()
		reqCtx = req.Context()
		mu.Unlock()
		return downloadResponse(req, body), nil
	})
	coreCtx, cancelCore := context.WithCancel(context.Background())
	c := newDownloadTestClient(t, coreCtx, rt)
	dialCtx, cancelDial := context.WithCancel(context.Background())
	download, entry, downloadCancel, err := c.openDownload(dialCtx, "sess")
	if err != nil {
		t.Fatalf("openDownload: %v", err)
	}
	if entry == nil {
		t.Fatal("openDownload returned a nil pool entry")
	}
	if downloadCancel == nil {
		t.Fatal("openDownload returned a nil cancel func on success")
	}
	mu.Lock()
	captured := reqCtx
	mu.Unlock()
	if captured == nil {
		t.Fatal("transport never saw the download request")
	}
	// Dial cancellation after the open must not touch the stream.
	cancelDial()
	if err := captured.Err(); err != nil {
		t.Fatalf("download context cancelled by dial cancellation: %v", err)
	}
	// Core cancellation must end it.
	cancelCore()
	select {
	case <-captured.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("download context was not cancelled by core cancellation")
	}
	downloadCancel()
	if err := download.Close(); err != nil {
		t.Fatalf("download Close: %v", err)
	}
}

// Audit 5: conn Close cancels the download context (wired through
// onClose in dialStreamUp), and a dial-context cancellation after the
// dial does not.
func TestDialStreamUpConnCloseCancelsDownload(t *testing.T) {
	var mu sync.Mutex
	var downloadCtx context.Context
	rt := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.Method == http.MethodGet {
			mu.Lock()
			downloadCtx = req.Context()
			mu.Unlock()
			return downloadResponse(req, newTrackingBody("")), nil
		}
		// Upload POST: succeed immediately; the upload goroutine then
		// parks on its request context until conn Close.
		return downloadResponse(req, io.NopCloser(strings.NewReader(""))), nil
	})
	c := newDownloadTestClient(t, context.Background(), rt)
	dialCtx, cancelDial := context.WithCancel(context.Background())
	conn, err := c.dialStreamUp(dialCtx, "sess")
	if err != nil {
		t.Fatalf("dialStreamUp: %v", err)
	}
	mu.Lock()
	captured := downloadCtx
	mu.Unlock()
	if captured == nil {
		t.Fatal("transport never saw the download request")
	}
	cancelDial()
	if err := captured.Err(); err != nil {
		t.Fatalf("download context cancelled by dial cancellation: %v", err)
	}
	if err := conn.Close(); err != nil {
		t.Fatalf("conn Close: %v", err)
	}
	select {
	case <-captured.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("download context was not cancelled by conn Close")
	}
}

// Audit 5, readyReader branches: Close after set closes the body
// exactly once; Close before set rejects the late body (set returns
// false so the background goroutine closes it); Close after fail keeps
// the recorded error.
func TestReadyReaderCloseBranches(t *testing.T) {
	// Set, then Close (twice): body closed exactly once.
	rr := newReadyReader()
	body := newTrackingBody("x")
	if !rr.set(body) {
		t.Fatal("set on a fresh readyReader returned false")
	}
	if err := rr.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := rr.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	if got := body.closes.Load(); got != 1 {
		t.Fatalf("body closes = %d, want 1", got)
	}

	// Close before set: the reader fails, a late set is rejected, and
	// the caller (background goroutine) closes the rejected body.
	rr2 := newReadyReader()
	if err := rr2.Close(); err != nil {
		t.Fatalf("Close before set: %v", err)
	}
	if _, err := rr2.Read(make([]byte, 1)); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("Read after Close err = %v, want io.ErrClosedPipe", err)
	}
	late := newTrackingBody("late")
	if rr2.set(late) {
		t.Fatal("set after Close returned true, want false")
	}
	_ = late.Close()
	if got := late.closes.Load(); got != 1 {
		t.Fatalf("late body closes = %d, want 1", got)
	}
	if err := rr2.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	if got := late.closes.Load(); got != 1 {
		t.Fatalf("late body closes after second Close = %d, want 1", got)
	}

	// Fail, then Close: the recorded error survives for Read.
	rr3 := newReadyReader()
	boom := errors.New("boom")
	rr3.fail(boom)
	if err := rr3.Close(); err != nil {
		t.Fatalf("Close after fail: %v", err)
	}
	if _, err := rr3.Read(make([]byte, 1)); !errors.Is(err, boom) {
		t.Fatalf("Read after fail err = %v, want %v", err, boom)
	}
}

// Audit 11: a non-200 upload response fails the dial (so DialContext can
// retry with a fresh session) instead of being silently parked while
// the download side hangs.
func TestDialStreamUpUploadStatusChecked(t *testing.T) {
	rt := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.Method == http.MethodGet {
			return downloadResponse(req, newTrackingBody("")), nil
		}
		return &http.Response{
			Status:     "403 Forbidden",
			StatusCode: http.StatusForbidden,
			Header:     make(http.Header),
			Body:       io.NopCloser(strings.NewReader("no")),
			Request:    req,
		}, nil
	})
	c := newDownloadTestClient(t, context.Background(), rt)
	conn, err := c.dialStreamUp(context.Background(), "sess")
	if err == nil {
		_ = conn.Close()
		t.Fatal("dialStreamUp with a 403 upload response must fail")
	}
	if !strings.Contains(err.Error(), "403") {
		t.Fatalf("dial err = %v, want the upload status", err)
	}
	if conn != nil {
		t.Fatal("dialStreamUp returned a conn alongside the error")
	}
}

// Audit 11: an upload transport failure before establishment is a dial
// error, not a stillborn conn handed to the caller.
func TestDialStreamUpUploadTransportErrorFailsDial(t *testing.T) {
	boom := errors.New("upload dial refused")
	rt := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.Method == http.MethodGet {
			return downloadResponse(req, newTrackingBody("")), nil
		}
		return nil, boom
	})
	c := newDownloadTestClient(t, context.Background(), rt)
	conn, err := c.dialStreamUp(context.Background(), "sess")
	if err == nil {
		_ = conn.Close()
		t.Fatal("dialStreamUp with a dead upload transport must fail")
	}
	if !strings.Contains(err.Error(), boom.Error()) {
		t.Fatalf("dial err = %v, want it to carry %v", err, boom)
	}
}

// Audit 11: the upload side is a bufferedPipe, so a Write returns once
// buffered even though nobody is consuming the request body yet. With
// the old unbuffered io.Pipe this Write blocked until the transport
// read.
func TestDialStreamUpWriteBuffered(t *testing.T) {
	rt := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.Method == http.MethodGet {
			return downloadResponse(req, newTrackingBody("")), nil
		}
		// Succeed without reading the request body.
		return downloadResponse(req, io.NopCloser(strings.NewReader(""))), nil
	})
	c := newDownloadTestClient(t, context.Background(), rt)
	conn, err := c.dialStreamUp(context.Background(), "sess")
	if err != nil {
		t.Fatalf("dialStreamUp: %v", err)
	}
	defer conn.Close()
	done := make(chan error, 1)
	go func() {
		_, err := conn.Write(make([]byte, 64*1024))
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Write: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Write blocked with no body consumer: upload pipe is not buffered")
	}
}
