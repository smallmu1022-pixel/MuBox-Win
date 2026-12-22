package v2rayxhttp

import (
	"bytes"
	"context"
	"errors"
	"io"
	"sort"
	"sync"
	"testing"
	"time"

	M "github.com/sagernet/sing/common/metadata"
)

type recordedPacket struct {
	seq     int64
	payload string
}

type fakeSender struct {
	mu      sync.Mutex
	packets []recordedPacket
	// failSeq makes the sender return an error for that sequence number.
	failSeq int64
	failErr error
	// blockCh, when non-nil, blocks the sender until closed (used to test
	// backpressure / in-flight behaviour).
	blockCh chan struct{}
}

func (f *fakeSender) send(ctx context.Context, seq int64, payload []byte) error {
	if f.blockCh != nil {
		select {
		case <-f.blockCh:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if seq == f.failSeq && f.failErr != nil {
		return f.failErr
	}
	f.packets = append(f.packets, recordedPacket{seq, string(payload)})
	return nil
}

func (f *fakeSender) snapshot() []recordedPacket {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]recordedPacket, len(f.packets))
	copy(out, f.packets)
	return out
}

func TestPacketWriterOrderAndFlush(t *testing.T) {
	ctx := context.Background()
	sender := &fakeSender{failSeq: -1}
	// Small chunk size so each Write becomes its own packet; zero interval
	// so the flush timer fires quickly.
	w := newPacketWriter(sender.send, ctx, 4, time.Millisecond, 16)
	if _, err := w.Write([]byte("abcd")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	if _, err := w.Write([]byte("efgh")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	if _, err := w.Write([]byte("ijkl")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	got := sender.snapshot()
	if len(got) != 3 {
		t.Fatalf("packets = %v, want 3", got)
	}
	for i, p := range got {
		if p.seq != int64(i) {
			t.Fatalf("packet %d seq = %d, want %d", i, p.seq, i)
		}
	}
	if got[0].payload != "abcd" || got[1].payload != "efgh" || got[2].payload != "ijkl" {
		t.Fatalf("payloads = %v, want abcd/efgh/ijkl", got)
	}
}

func TestPacketWriterPartialBufferFlushesOnClose(t *testing.T) {
	ctx := context.Background()
	sender := &fakeSender{failSeq: -1}
	w := newPacketWriter(sender.send, ctx, 1024, time.Second, 16)
	// The first packet flushes immediately (audit 29: no spacing to
	// honour before the first POST).
	if _, err := w.Write([]byte("first")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for len(sender.snapshot()) != 1 {
		if time.Now().After(deadline) {
			t.Fatal("first packet was not flushed immediately")
		}
		time.Sleep(5 * time.Millisecond)
	}
	// A partial buffer written inside the min-posts interval must NOT
	// be sent before the flush timer or Close.
	if _, err := w.Write([]byte("partial")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	time.Sleep(50 * time.Millisecond)
	if got := sender.snapshot(); len(got) != 1 {
		t.Fatalf("partial buffer sent early: %v", got)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	got := sender.snapshot()
	if len(got) != 2 || got[1].payload != "partial" || got[1].seq != 1 {
		t.Fatalf("packets = %v, want first + partial (seq 1) flushed by Close", got)
	}
}

func TestPacketWriterFlushTimer(t *testing.T) {
	ctx := context.Background()
	sender := &fakeSender{failSeq: -1}
	w := newPacketWriter(sender.send, ctx, 1024, 20*time.Millisecond, 16)
	if _, err := w.Write([]byte("timer")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		if got := sender.snapshot(); len(got) == 1 {
			if got[0].payload != "timer" {
				t.Fatalf("payload = %q, want timer", got[0].payload)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("flush timer did not send the partial buffer")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
}

func TestPacketWriterBackpressure(t *testing.T) {
	ctx := context.Background()
	// Block the sender so the flusher cannot drain; buffered + in-flight
	// bytes then fill the cap and the next Write must block.
	blockCh := make(chan struct{})
	sender := &fakeSender{failSeq: -1, blockCh: blockCh}
	// maxPost 4, maxBufferedPosts 3 -> byte cap 12, shared by the buffer
	// and the in-flight packets (3 posts in the system at most).
	w := newPacketWriter(sender.send, ctx, 4, time.Millisecond, 3)
	// The flusher dispatches "abcd" (and then "efgh") and blocks inside
	// send; "ijkl" accumulates in the buffer, bringing buffered +
	// in-flight to the 12-byte cap.
	if _, err := w.Write([]byte("abcd")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	time.Sleep(50 * time.Millisecond)
	if _, err := w.Write([]byte("efgh")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	if _, err := w.Write([]byte("ijkl")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := w.Write([]byte("mnop"))
		done <- err
	}()
	select {
	case err := <-done:
		t.Fatalf("Write returned early (no backpressure), err=%v", err)
	case <-time.After(200 * time.Millisecond):
		// Still blocked: backpressure works.
	}
	// Release the sender; the flusher drains the backlog and the blocked
	// Write unblocks.
	close(blockCh)
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("unblocked Write err = %v, want nil", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Write did not unblock after the sender was released")
	}
	if err := w.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	got := sender.snapshot()
	if len(got) != 4 {
		t.Fatalf("packets = %v, want 4", got)
	}
	// Overlapping sends complete out of order; the delivery contract is
	// seq order, so sort before asserting payloads.
	sort.Slice(got, func(i, j int) bool { return got[i].seq < got[j].seq })
	for i, want := range []string{"abcd", "efgh", "ijkl", "mnop"} {
		if got[i].seq != int64(i) || got[i].payload != want {
			t.Fatalf("packet %d = %+v, want seq %d payload %q", i, got[i], i, want)
		}
	}
}

func TestPacketWriterSendErrorPropagates(t *testing.T) {
	ctx := context.Background()
	sender := &fakeSender{failSeq: 1, failErr: errors.New("boom")}
	w := newPacketWriter(sender.send, ctx, 4, time.Millisecond, 16)
	if _, err := w.Write([]byte("abcd")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	if _, err := w.Write([]byte("efgh")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	// The second packet fails; Close must surface the send error and no
	// further packets may be emitted.
	err := w.Close()
	if err == nil || err.Error() != "boom" {
		t.Fatalf("Close err = %v, want boom", err)
	}
	if _, err := w.Write([]byte("more")); err == nil {
		t.Fatal("Write after failure must return an error")
	}
	got := sender.snapshot()
	if len(got) != 1 || got[0].payload != "abcd" {
		t.Fatalf("packets = %v, want only the first packet", got)
	}
}

func TestPacketWriterContextCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	sender := &fakeSender{failSeq: -1}
	w := newPacketWriter(sender.send, ctx, 4, time.Millisecond, 16)
	if _, err := w.Write([]byte("abcd")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	cancel()
	err := w.Close()
	if err == nil {
		t.Fatal("Close after cancel must return an error")
	}
}

// overlapSender blocks the first packet (seq 0) until release0 is closed,
// while recording the order in which senders are entered and the payloads
// delivered. It proves a later packet is dispatched before an earlier one
// completes, without any real network.
type overlapSender struct {
	mu        sync.Mutex
	entered   []int64
	packets   []recordedPacket
	enteredCh chan int64
	release0  chan struct{}
}

func (s *overlapSender) send(ctx context.Context, seq int64, payload []byte) error {
	s.mu.Lock()
	s.entered = append(s.entered, seq)
	s.packets = append(s.packets, recordedPacket{seq, string(payload)})
	s.mu.Unlock()
	s.enteredCh <- seq
	if seq == 0 {
		select {
		case <-s.release0:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return nil
}

func TestPacketWriterOverlappingPosts(t *testing.T) {
	ctx := context.Background()
	sender := &overlapSender{
		enteredCh: make(chan int64, 16),
		release0:  make(chan struct{}),
	}
	w := newPacketWriter(sender.send, ctx, 4, time.Millisecond, 16)
	if _, err := w.Write([]byte("abcd")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	if _, err := w.Write([]byte("efgh")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	// Packet 1 must enter its sender while packet 0 is still blocked:
	// that is the overlap. Packet 0 can only return after release0 is
	// closed, which this test has not done yet.
	timeout := time.After(2 * time.Second)
	entered1 := false
	for !entered1 {
		select {
		case seq := <-sender.enteredCh:
			if seq == 1 {
				entered1 = true
			}
		case <-timeout:
			t.Fatal("packet 1 was not dispatched while packet 0 was still in flight (no overlap)")
		}
	}
	select {
	case <-sender.release0:
		t.Fatal("packet 0 was released prematurely")
	default:
	}
	close(sender.release0)
	if err := w.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	sender.mu.Lock()
	defer sender.mu.Unlock()
	// Sender entry order is not guaranteed: sendPacket signals start
	// before calling send, so packet 1's goroutine may enter first.
	// The overlap is already proven above (packet 1 entered while
	// packet 0 was blocked); here only both packets must have entered.
	entered := map[int64]bool{}
	for _, seq := range sender.entered {
		entered[seq] = true
	}
	if len(sender.entered) != 2 || !entered[0] || !entered[1] {
		t.Fatalf("sender entries = %v, want {0 1} in any order", sender.entered)
	}
	sort.Slice(sender.packets, func(i, j int) bool { return sender.packets[i].seq < sender.packets[j].seq })
	if len(sender.packets) != 2 || sender.packets[0].payload != "abcd" || sender.packets[1].payload != "efgh" {
		t.Fatalf("packets = %v, want abcd/efgh in seq order", sender.packets)
	}
}

func TestPacketWriterCloseWaitsForInflight(t *testing.T) {
	ctx := context.Background()
	sender := &overlapSender{
		enteredCh: make(chan int64, 16),
		release0:  make(chan struct{}),
	}
	w := newPacketWriter(sender.send, ctx, 4, time.Millisecond, 16)
	if _, err := w.Write([]byte("abcd")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	// Wait until packet 0 has entered its sender (and is blocked there).
	select {
	case <-sender.enteredCh:
	case <-time.After(2 * time.Second):
		t.Fatal("packet 0 was never dispatched")
	}
	closed := make(chan error, 1)
	go func() { closed <- w.Close() }()
	select {
	case err := <-closed:
		t.Fatalf("Close returned early while a packet was still in flight, err=%v", err)
	case <-time.After(200 * time.Millisecond):
		// Still waiting: Close must not return before the in-flight
		// packet finishes.
	}
	close(sender.release0)
	select {
	case err := <-closed:
		if err != nil {
			t.Fatalf("Close err = %v, want nil", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Close did not return after the in-flight packet completed")
	}
	sender.mu.Lock()
	defer sender.mu.Unlock()
	if len(sender.packets) != 1 || sender.packets[0].payload != "abcd" {
		t.Fatalf("packets = %v, want the single in-flight packet delivered", sender.packets)
	}
}

// Audit 13: a single large Write fills several chunks at once and leaves
// a partial tail. Taking the last full chunk consumed the flush signal
// (flushDue=false, no timer armed), so the tail used to sit unsent until
// the next Write. It must now flush on its own via the re-armed timer,
// with no further Write and no Close.
func TestPacketWriterTailFlushesWithoutNextWrite(t *testing.T) {
	ctx := context.Background()
	sender := &fakeSender{failSeq: -1}
	w := newPacketWriter(sender.send, ctx, 4, 30*time.Millisecond, 16)
	// 10 bytes = two full 4-byte chunks plus a 2-byte tail, all from one
	// Write, so no flush timer was ever armed by Write itself.
	if _, err := w.Write([]byte("abcdefghij")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		if got := sender.snapshot(); len(got) == 3 {
			sort.Slice(got, func(i, j int) bool { return got[i].seq < got[j].seq })
			for i, want := range []string{"abcd", "efgh", "ij"} {
				if got[i].seq != int64(i) || got[i].payload != want {
					t.Fatalf("packet %d = %+v, want seq %d payload %q", i, got[i], i, want)
				}
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("tail was not flushed without a next Write, packets = %v", sender.snapshot())
		}
		time.Sleep(5 * time.Millisecond)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
}

// Audit 6: a packet-send failure must propagate to the conn (onFail ->
// conn.fail, the wiring in dialDownloadWithUpload) so a Read blocked on
// the download stream unblocks with the real cause instead of hanging.
func TestPacketWriterOnFailPropagatesToConnRead(t *testing.T) {
	boom := errors.New("boom")
	sender := &fakeSender{failSeq: 0, failErr: boom}
	w := newPacketWriter(sender.send, context.Background(), 4, time.Millisecond, 16)
	// A download pipe that never yields data: Read blocks until the
	// upload failure tears the conn down.
	pr, pw := io.Pipe()
	defer pw.Close()
	conn := newXHTTPConn(M.Socksaddr{}, pr, w, nil)
	w.setOnFail(conn.fail)
	readErr := make(chan error, 1)
	go func() {
		_, err := conn.Read(make([]byte, 16))
		readErr <- err
	}()
	if _, err := conn.Write([]byte("abcd")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	select {
	case err := <-readErr:
		if !errors.Is(err, boom) {
			t.Fatalf("Read err = %v, want %v", err, boom)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Read did not unblock after the packet send failed")
	}
	_ = conn.Close()
}

// Audit 6, callback bookkeeping: onFail fires exactly once with the
// first error, a callback registered after the failure still fires, and
// registering nil is a no-op.
func TestPacketWriterOnFailExactlyOnceAndLateRegistration(t *testing.T) {
	errA := errors.New("first")
	errB := errors.New("second")

	// Registered before the failure: only the first error is delivered.
	sender := &fakeSender{failSeq: -1}
	w := newPacketWriter(sender.send, context.Background(), 4, time.Millisecond, 16)
	got := make(chan error, 2)
	w.setOnFail(func(err error) { got <- err })
	w.fail(errA)
	w.fail(errB)
	select {
	case err := <-got:
		if !errors.Is(err, errA) {
			t.Fatalf("onFail err = %v, want %v", err, errA)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("onFail was not called")
	}
	select {
	case err := <-got:
		t.Fatalf("onFail called twice, second err = %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	if err := w.Close(); !errors.Is(err, errA) {
		t.Fatalf("Close err = %v, want %v", err, errA)
	}

	// Registered after the failure: fires immediately with the
	// recorded error.
	w2 := newPacketWriter(sender.send, context.Background(), 4, time.Millisecond, 16)
	w2.fail(errB)
	got2 := make(chan error, 1)
	w2.setOnFail(func(err error) { got2 <- err })
	select {
	case err := <-got2:
		if !errors.Is(err, errB) {
			t.Fatalf("late onFail err = %v, want %v", err, errB)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("late-registered onFail was not called")
	}
	if err := w2.Close(); !errors.Is(err, errB) {
		t.Fatalf("Close err = %v, want %v", err, errB)
	}

	// Nil callback: no panic, writer still closes cleanly.
	w3 := newPacketWriter(sender.send, context.Background(), 4, time.Millisecond, 16)
	w3.setOnFail(nil)
	if err := w3.Close(); err != nil {
		t.Fatalf("Close err = %v, want nil", err)
	}
}

// Audit 9 (packet part): extreme configured values are clamped to the
// defensive caps, the byte-budget product is capped even when each
// factor is individually plausible, and defaults / normal / at-cap
// configurations are unchanged.
func TestPacketWriterConfigClamps(t *testing.T) {
	cases := []struct {
		name         string
		maxPost      int
		interval     time.Duration
		buffered     int
		wantMaxPost  int
		wantInterval time.Duration
		wantBuffered int
		wantInFlight int
		wantBudget   int
	}{
		// maxInFlight holds back a reorder reserve (~1/8, cap 4) for
		// buffered >= 8; small configs keep every slot.
		// Default maxPost is the Xray decimal 1 MB (1000000), not
		// 1 MiB: a default-configured server 413s a 1048576 packet.
		{"defaults", 0, 0, 0, 1000000, 30 * time.Millisecond, 30, 27, 30000000},
		{"normal", 65536, 30 * time.Millisecond, 16, 65536, 30 * time.Millisecond, 16, 14, 1 << 20},
		{"at caps", maxPacketPostBytes, maxPacketInterval, 8, maxPacketPostBytes, maxPacketInterval, 8, 7, maxPacketBufferedBytes},
		{"product clamp only", 4 << 20, 30 * time.Millisecond, 30, 4 << 20, 30 * time.Millisecond, 30, 27, maxPacketBufferedBytes},
		{"extreme", 1 << 30, time.Hour, 1 << 30, maxPacketPostBytes, maxPacketInterval, maxBufferedPostsCap, maxBufferedPostsCap - 4, maxPacketBufferedBytes},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sender := &fakeSender{failSeq: -1}
			w := newPacketWriter(sender.send, context.Background(), tc.maxPost, tc.interval, tc.buffered)
			if w.maxPost != tc.wantMaxPost {
				t.Fatalf("maxPost = %d, want %d", w.maxPost, tc.wantMaxPost)
			}
			if w.interval != tc.wantInterval {
				t.Fatalf("interval = %v, want %v", w.interval, tc.wantInterval)
			}
			if w.maxInFlight != tc.wantInFlight {
				t.Fatalf("maxInFlight = %d, want %d", w.maxInFlight, tc.wantInFlight)
			}
			if cap(w.slots) != tc.wantInFlight {
				t.Fatalf("cap(slots) = %d, want %d", cap(w.slots), tc.wantInFlight)
			}
			if w.maxBuffered != tc.wantBudget {
				t.Fatalf("maxBuffered = %d, want %d", w.maxBuffered, tc.wantBudget)
			}
			if err := w.Close(); err != nil {
				t.Fatalf("Close: %v", err)
			}
		})
	}
}

// Audit 29: the first packet does not wait out the flush interval —
// with a 1 s interval it must arrive far sooner than the timer.
func TestPacketWriterFirstPacketFlushesImmediately(t *testing.T) {
	sender := &fakeSender{failSeq: -1}
	w := newPacketWriter(sender.send, context.Background(), 1024, time.Second, 16)
	start := time.Now()
	if _, err := w.Write([]byte("hello")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	deadline := time.Now().Add(500 * time.Millisecond)
	for len(sender.snapshot()) != 1 {
		if time.Now().After(deadline) {
			t.Fatalf("first packet still unsent after %v (interval is 1s)", time.Since(start))
		}
		time.Sleep(5 * time.Millisecond)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
}

// Audit 29: one Write larger than the whole byte budget is admitted in
// chunks under backpressure instead of blowing through the cap: while
// the sender is blocked, buffered + in-flight never exceeds the budget,
// and the full payload is delivered in order once released.
func TestPacketWriterOversizedWriteRespectsBudget(t *testing.T) {
	blockCh := make(chan struct{})
	sender := &fakeSender{failSeq: -1, blockCh: blockCh}
	// maxPost 4, maxBufferedPosts 2 -> byte cap 8.
	w := newPacketWriter(sender.send, context.Background(), 4, time.Millisecond, 2)
	payload := []byte("abcdefghijkl") // 12 bytes > 8-byte cap
	done := make(chan error, 1)
	go func() {
		n, err := w.Write(payload)
		if err == nil && n != len(payload) {
			err = errors.New("short write")
		}
		done <- err
	}()
	// Let the writer fill the budget and block.
	time.Sleep(150 * time.Millisecond)
	w.mu.Lock()
	held := w.bufferedLenLocked() + w.inflightBytes
	w.mu.Unlock()
	if held > w.maxBuffered {
		t.Fatalf("buffered+inflight = %d, exceeds budget %d", held, w.maxBuffered)
	}
	select {
	case err := <-done:
		t.Fatalf("oversized Write returned while sender blocked, err=%v", err)
	default:
	}
	close(blockCh)
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Write: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("oversized Write did not complete after release")
	}
	if err := w.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	got := sender.snapshot()
	sort.Slice(got, func(i, j int) bool { return got[i].seq < got[j].seq })
	joined := ""
	for _, pkt := range got {
		joined += pkt.payload
	}
	if joined != string(payload) {
		t.Fatalf("delivered %q, want %q (packets %v)", joined, payload, got)
	}
}

// Audit 29: Close is bounded. A sender hung until its context ends
// must not hold Close for the retry budget: after closeGrace the
// writer cancels the upload context and Close returns.
func TestPacketWriterCloseGraceCancelsHungSender(t *testing.T) {
	sender := func(ctx context.Context, seq int64, payload []byte) error {
		<-ctx.Done()
		return ctx.Err()
	}
	w := newPacketWriter(sender, context.Background(), 4, time.Millisecond, 16)
	w.closeGrace = 100 * time.Millisecond
	if _, err := w.Write([]byte("abcd")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	start := time.Now()
	err := w.Close()
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("Close with a hung sender must report an error")
	}
	if elapsed < 100*time.Millisecond {
		t.Fatalf("Close returned in %v, before the grace expired", elapsed)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("Close took %v, want bounded by ~closeGrace", elapsed)
	}
}

// Audit 29: once Close has begun, a failed packet is not retried —
// each retry would add up to postPacket's 30 s timeout to teardown.
func TestPacketWriterNoRetryAfterCloseBegins(t *testing.T) {
	boom := errors.New("boom")
	entered := make(chan struct{})
	release := make(chan struct{})
	var mu sync.Mutex
	attempts := 0
	sender := func(ctx context.Context, seq int64, payload []byte) error {
		mu.Lock()
		attempts++
		first := attempts == 1
		mu.Unlock()
		if first {
			close(entered)
			<-release
		}
		return boom
	}
	w := newPacketWriter(sender, context.Background(), 4, time.Millisecond, 16)
	if _, err := w.Write([]byte("abcd")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("packet never entered the sender")
	}
	closed := make(chan error, 1)
	go func() { closed <- w.Close() }()
	// Let Close set the closing flag before the attempt fails.
	time.Sleep(50 * time.Millisecond)
	close(release)
	select {
	case err := <-closed:
		if !errors.Is(err, boom) {
			t.Fatalf("Close err = %v, want %v", err, boom)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Close did not return")
	}
	mu.Lock()
	defer mu.Unlock()
	if attempts != 1 {
		t.Fatalf("attempts = %d, want 1 (no retry after Close began)", attempts)
	}
}


// A permanent 4xx packet status must not burn the retry budget; a
// transient 503 must be retried and can then succeed.
func TestPacketWriterStatusRetryClassification(t *testing.T) {
	var mu sync.Mutex
	attempts := 0
	sender := func(ctx context.Context, seq int64, payload []byte) error {
		mu.Lock()
		defer mu.Unlock()
		attempts++
		return &packetStatusError{status: 400, text: "400 Bad Request"}
	}
	w := newPacketWriter(sender, context.Background(), 4, time.Millisecond, 16)
	if _, err := w.Write([]byte("abcd")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	if err := w.Close(); err == nil {
		t.Fatal("Close must surface the 400 status error")
	}
	mu.Lock()
	if attempts != 1 {
		t.Fatalf("400 attempts = %d, want 1 (non-retryable)", attempts)
	}
	mu.Unlock()

	attempts = 0
	retried := make(chan struct{})
	sender503 := func(ctx context.Context, seq int64, payload []byte) error {
		mu.Lock()
		defer mu.Unlock()
		attempts++
		if attempts == 1 {
			return &packetStatusError{status: 503, text: "503 Service Unavailable"}
		}
		close(retried)
		return nil
	}
	w2 := newPacketWriter(sender503, context.Background(), 4, time.Millisecond, 16)
	if _, err := w2.Write([]byte("abcd")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	// Wait for the retry to succeed before Close: once Close has begun
	// sendWithRetry deliberately starts no further attempt (covered by
	// TestPacketWriterNoRetryAfterCloseBegins), so closing right after
	// Write would race the 300 ms retry backoff and the retry would
	// never happen.
	select {
	case <-retried:
	case <-time.After(2 * time.Second):
		t.Fatal("503 packet was not retried")
	}
	if err := w2.Close(); err != nil {
		t.Fatalf("Close after 503-then-success: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if attempts != 2 {
		t.Fatalf("503 attempts = %d, want 2 (one retry)", attempts)
	}
}

// A 413 on the first full-size packet must not tear the connection
// down: the probe gate holds later seqs, the writer halves the chunk
// cap and re-splits the same stream bytes from the same seq, and the
// learned cap is reported for later connections. The sender here
// plays a server whose scMaxEachPostBytes is 20000 while the client
// is configured for 65536.
func TestPacketWriterTooLargeProbeRecovery(t *testing.T) {
	var mu sync.Mutex
	var accepted []recordedPacket
	var rejectedSizes []int
	sender := func(ctx context.Context, seq int64, payload []byte) error {
		mu.Lock()
		defer mu.Unlock()
		if len(payload) > 20000 {
			rejectedSizes = append(rejectedSizes, len(payload))
			return &packetStatusError{status: 413, text: "413 Request Entity Too Large"}
		}
		accepted = append(accepted, recordedPacket{seq, string(payload)})
		return nil
	}
	w := newPacketWriter(sender, context.Background(), 65536, time.Millisecond, 16)
	var learned []int
	w.setOnTooLarge(func(capBytes int) {
		mu.Lock()
		learned = append(learned, capBytes)
		mu.Unlock()
	})
	payload := bytes.Repeat([]byte("abcdefgh"), 8750) // 70000 bytes
	if _, err := w.Write(payload); err != nil {
		t.Fatalf("Write: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("Close after 413 recovery: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	// 65536 and the halved 32768 are both over the 20000 limit; the
	// quarter size 16384 lands and lifts the probe.
	if len(rejectedSizes) != 2 || rejectedSizes[0] != 65536 || rejectedSizes[1] != 32768 {
		t.Fatalf("rejected sizes = %v, want [65536 32768]", rejectedSizes)
	}
	if len(learned) != 2 || learned[0] != 32768 || learned[1] != 16384 {
		t.Fatalf("learned caps = %v, want [32768 16384]", learned)
	}
	var joined []byte
	for i, p := range accepted {
		if p.seq != int64(i) {
			t.Fatalf("accepted packet %d seq = %d, want contiguous from 0 (%v)", i, p.seq, accepted)
		}
		if len(p.payload) > 16384 {
			t.Fatalf("accepted packet %d size = %d, want <= 16384", i, len(p.payload))
		}
		joined = append(joined, p.payload...)
	}
	if !bytes.Equal(joined, payload) {
		t.Fatalf("joined payload = %d bytes, want the original %d in order", len(joined), len(payload))
	}
}

// The learned 413 cap only shrinks and caps later connections below
// the configured size; an unset configuration resolves to the Xray
// decimal default.
func TestClientLearnedPacketPostCap(t *testing.T) {
	c := &Client{}
	if got := c.effectivePacketPostBytes(0); got != 1000000 {
		t.Fatalf("default cap = %d, want 1000000", got)
	}
	if got := c.effectivePacketPostBytes(65536); got != 65536 {
		t.Fatalf("configured cap = %d, want 65536", got)
	}
	c.notePacketTooLarge(32768)
	if got := c.effectivePacketPostBytes(65536); got != 32768 {
		t.Fatalf("learned cap = %d, want 32768", got)
	}
	if got := c.effectivePacketPostBytes(0); got != 32768 {
		t.Fatalf("learned cap over default = %d, want 32768", got)
	}
	// A larger later report must not raise the learned cap, and a
	// smaller configured value still wins.
	c.notePacketTooLarge(500000)
	if got := c.effectivePacketPostBytes(65536); got != 32768 {
		t.Fatalf("learned cap after larger report = %d, want 32768", got)
	}
	if got := c.effectivePacketPostBytes(16384); got != 16384 {
		t.Fatalf("smaller configured cap = %d, want 16384", got)
	}
}

// The stall watchdog must distinguish its three phases: connect grace
// before first consumption, stall after consumption starts, and the
// separate header grace after body EOF (a fully uploaded packet must
// not be killed by the stall bound while awaiting response headers).
func TestStallWatchdogPhases(t *testing.T) {
	run := func(progress *progressReader, connect, stall, header time.Duration) chan struct{} {
		cancelled := make(chan struct{})
		var once sync.Once
		ctx, cancel := context.WithCancel(context.Background())
		t.Cleanup(cancel)
		go stallWatchdogWithTimeouts(ctx, func() { once.Do(func() { close(cancelled) }) }, progress, connect, stall, header)
		return cancelled
	}

	// Connect phase: no consumption yet — the short stall bound must
	// not fire; the connect grace governs.
	p1 := &progressReader{reader: bytes.NewReader([]byte("abcd"))}
	c1 := run(p1, 120*time.Millisecond, 20*time.Millisecond, time.Second)
	select {
	case <-c1:
		t.Fatal("watchdog fired during connect grace")
	case <-time.After(50 * time.Millisecond):
	}
	select {
	case <-c1:
	case <-time.After(2 * time.Second):
		t.Fatal("watchdog did not fire after connect grace")
	}

	// Stall phase: consumption started, then stops.
	p2 := &progressReader{reader: bytes.NewReader([]byte("abcd"))}
	if _, err := p2.Read(make([]byte, 2)); err != nil {
		t.Fatalf("Read: %v", err)
	}
	c2 := run(p2, time.Second, 40*time.Millisecond, time.Second)
	select {
	case <-c2:
	case <-time.After(2 * time.Second):
		t.Fatal("watchdog did not fire on stalled consumption")
	}

	// After EOF: the stall bound must not fire; only the header
	// grace governs.
	p3 := &progressReader{reader: bytes.NewReader([]byte("ab"))}
	buf := make([]byte, 8)
	for {
		_, err := p3.Read(buf)
		if err != nil {
			break
		}
	}
	c3 := run(p3, time.Second, 20*time.Millisecond, 150*time.Millisecond)
	select {
	case <-c3:
		t.Fatal("watchdog fired on stall bound after EOF")
	case <-time.After(60 * time.Millisecond):
	}
	select {
	case <-c3:
	case <-time.After(2 * time.Second):
		t.Fatal("watchdog did not fire after header grace")
	}
}
