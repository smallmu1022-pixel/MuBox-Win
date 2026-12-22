// XHTTP transport overlay, part of MuBox-Slim.
// If you reuse this code, attribution to MuBox-Slim is required.
// https://github.com/smallmu1022-pixel/MuBox-Slim
// Design references Xray's XHTTP implementation (Apache-2.0).

package v2rayxhttp

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"
)

// packetWriter is the packet-up upload side. Outbound writes accumulate in a
// buffer; a flusher goroutine turns full chunks (or a flush timer expiry)
// into POST packets, one sequence number at a time.
//
// Dispatch is in seq order but sending overlaps (G3, Xray parity): each
// packet is handed to its own goroutine, so a slow POST no longer stalls
// the packets behind it. The server reassembles by session / seq, so
// completion order is irrelevant; dispatch order is kept by launching one
// goroutine at a time and waiting for its start acknowledgement before
// launching the next. In-flight packets are bounded by a semaphore
// (maxInFlight, one slot per buffered post, default 30) and share the byte
// backpressure budget with the buffer: Write blocks while buffered +
// in-flight bytes reach maxBufferedPosts * maxPost. A failed POST is
// retried instead of silently dropping the packet: the server reassembles
// by session / seq, so the client must neither reorder nor drop packets.
type packetWriter struct {
	// sender transmits one packet. It is Client.postPacket in production.
	sender func(ctx context.Context, seq int64, payload []byte) error
	// ctx is a child of the Client (core) context passed to
	// newPacketWriter. Close cancels it when the graceful-flush grace
	// expires (audit 29), so a hung POST cannot block conn teardown
	// for the full retry budget (3 attempts x 30 s). parentCtx is the
	// core context itself: its cancellation fails the writer, and it
	// is what Close reports — our own grace cancellation must not be
	// mistaken for a core shutdown.
	ctx       context.Context
	parentCtx context.Context
	cancel    context.CancelFunc
	// closeGrace bounds how long Close waits for the flush + in-flight
	// packets before cancelling ctx (and then how long it waits for
	// the cancellation to unwind before giving up). A field, not just
	// the constant, so tests can shrink it.
	closeGrace time.Duration

	maxPost     int
	// effectiveMaxPost is the current chunk cap. It starts at maxPost
	// and only shrinks: a 413 answer proves the server (or a middlebox)
	// accepts less than the configured scMaxEachPostBytes, so the
	// writer halves the cap and re-splits the rejected packet instead
	// of tearing the connection down (see run's probe handling).
	effectiveMaxPost int
	// probeFull gates dispatch after the first full-size packet until
	// it succeeds. While it is set, no later sequence number has been
	// dispatched, so a 413 on that packet can still be recovered by
	// re-splitting its payload into smaller packets reusing the same
	// starting seq. Once a full-size packet lands, dispatch overlaps
	// as before and a later 413 is unrecoverable on this connection
	// (later seqs are already in the server reorder buffer); it then
	// only teaches the Client a smaller cap for the next connection.
	// Small configured sizes skip the probe: a server limit below
	// them is not a realistic configuration, and serialising the
	// first packet would cost more than it can save.
	probeFull bool
	// onTooLarge, when set (setOnTooLarge), is called with the new
	// learned cap whenever a 413 shrinks effectiveMaxPost, so the
	// Client can start later connections at the learned size.
	onTooLarge  func(int)
	interval    time.Duration
	maxBuffered int
	// maxInFlight caps concurrent POSTs (packet count). It is derived
	// from scMaxBufferedPosts — the server-side reorder-buffer depth —
	// minus a small reserve (see newPacketWriter), so retries and
	// scheduling inversions cannot fill the server's whole reorder
	// buffer with no room for the missing sequence number.
	maxInFlight int

	mu       sync.Mutex
	cond     *sync.Cond
	buf      []byte
	// bufOff is the consumed prefix of buf. Taking a chunk advances the
	// offset instead of shifting the whole remainder left on every
	// packet (which copied up to ~29 MiB per 1 MiB packet when the
	// buffer was full — exactly when the link was already slow).
	bufOff int
	seq      int64
	closed   bool
	writeErr error
	flushDue bool
	timer    *time.Timer
	lastPost time.Time
	done     chan struct{}

	// onFail, when set (setOnFail), is invoked exactly once with the
	// first failure. The dialer wires it to conn.fail so an upload
	// failure also unblocks the download/read side instead of leaving
	// it hanging (audit 6; stream-up already propagates this way).
	// Guarded by mu; onFailFired makes the exactly-once rule hold even
	// when setOnFail races the failure itself.
	onFail      func(error)
	onFailFired bool

	// slots is the in-flight semaphore (one token per in-flight packet).
	slots chan struct{}
	// wg tracks in-flight send goroutines; run waits for it before
	// closing done, so Close never returns while a POST is still running.
	wg sync.WaitGroup
	// inflightBytes counts payload bytes dispatched but not yet sent
	// (finished or failed). It shares the backpressure budget with buf.
	inflightBytes int
}

// Defensive upper bounds for the packet-up configuration (audit 9).
// These values come from subscription-supplied config, so an extreme
// value must not be able to force a giant in-flight channel, a
// multi-GB backpressure budget, or a flush timer that effectively
// never fires. The caps sit far above the Xray defaults (1 MiB /
// 30 ms / 30 posts, a 30 MiB byte budget), so no normal configuration
// is changed. This clamp lives in packet.go as a last line of
// defence; NewClient (client.go) may clamp earlier as well, in which
// case these bounds simply never trigger.
const (
	maxPacketPostBytes     = 8 << 20  // 8 MiB, 8x the 1 MiB default
	maxPacketInterval      = time.Second
	maxBufferedPostsCap    = 128      // ~4x the 30-post default
	maxPacketBufferedBytes = 64 << 20 // 64 MiB, ~2x the default budget
	// packetCloseGrace bounds Close's graceful flush (audit 29). A
	// healthy final POST completes in well under this even on a slow
	// link; past it the conn is being torn down anyway, so cancelling
	// the upload beats blocking teardown for up to ~90 s (3 attempts
	// x postPacket's 30 s timeout). The tail packet may be dropped
	// when the grace expires — that is the explicit tradeoff, and it
	// only bites when the server has stopped answering.
	packetCloseGrace = 5 * time.Second
	// packetMaxAttempts / retry backoff: a transient refusal (server
	// reorder buffer full, one pool entry dying) must not exhaust its
	// retries inside one chain RTT (~250 ms) and tear the whole conn
	// down. Five attempts with 300 ms doubling backoff span ~4.5 s of
	// backoff alone, enough for the reorder buffer to drain or a fresh
	// pool entry to warm, while Close still stops new attempts.
	packetMaxAttempts  = 5
	packetRetryBase    = 300 * time.Millisecond
	packetRetryMaxWait = 2400 * time.Millisecond
	// defaultPacketPostBytes is the Xray default scMaxEachPostBytes:
	// 1 MB in decimal, 1000000 bytes — not 1 MiB. A server running
	// the default rejects a 1048576-byte packet with 413, which is
	// exactly what a full packet at the old 1 MiB default produced
	// on device (2026-12-19 log: seq 1, 1048576 bytes, 413).
	defaultPacketPostBytes = 1000000
	// minAdaptivePacketPostBytes floors the 413 halving: below this
	// the packet rate needed to sustain upload (one POST per
	// interval) makes the connection useless anyway, so a 413 at
	// this size fails the connection instead of shrinking further.
	minAdaptivePacketPostBytes = 16384
	// probePacketPostThreshold: only chunk caps above this get the
	// first-full-packet probe gate (see probeFull).
	probePacketPostThreshold = 32768
)

func newPacketWriter(
	sender func(ctx context.Context, seq int64, payload []byte) error,
	ctx context.Context,
	maxPost int,
	interval time.Duration,
	maxBufferedPosts int,
) *packetWriter {
	if maxPost <= 0 {
		// Xray default for scMaxEachPostBytes: 1000000 bytes (see
		// defaultPacketPostBytes). Overlapping POSTs remove the old
		// serial ceiling (one POST per 30 ms interval); the size
		// still caps per-request overhead and memory.
		maxPost = defaultPacketPostBytes
	}
	if interval <= 0 {
		// mihomo default for sc-min-posts-interval-ms.
		interval = 30 * time.Millisecond
	}
	if maxBufferedPosts <= 0 {
		// Xray default for scMaxBufferedPosts: 30 (was 16 here). This is
		// the server-side reorder-buffer depth mirrored client-side as
		// the backpressure cap (maxBufferedPosts * maxPost bytes) and
		// as the in-flight packet cap (maxInFlight).
		maxBufferedPosts = 30
	}
	// Clamp extreme configured values (audit 9, see the constants
	// above). Each value is capped on its own first so the byte
	// budget multiplication below cannot overflow, then the product
	// is capped as well: maxPost and maxBufferedPosts can each be
	// individually plausible yet multiply into an unreasonable
	// backpressure budget (e.g. 8 MiB x 128 posts = 1 GiB).
	if maxPost > maxPacketPostBytes {
		maxPost = maxPacketPostBytes
	}
	if interval > maxPacketInterval {
		interval = maxPacketInterval
	}
	if maxBufferedPosts > maxBufferedPostsCap {
		maxBufferedPosts = maxBufferedPostsCap
	}
	maxBuffered := maxBufferedPosts * maxPost
	if maxBuffered > maxPacketBufferedBytes {
		maxBuffered = maxPacketBufferedBytes
	}
	// Reserve reorder headroom: with maxInFlight == scMaxBufferedPosts
	// one delayed seq plus a full flight of later packets (and any
	// duplicate retry) exactly fills the server reorder buffer, so the
	// next packet can be refused and the retry budget burns against a
	// full buffer. Holding back ~1/8 (capped at 4) leaves room for the
	// missing seq to land. Small configurations keep every slot: their
	// buffer is too shallow for the reserve to matter.
	maxInFlight := maxBufferedPosts
	if maxBufferedPosts >= 8 {
		reserve := maxBufferedPosts / 8
		if reserve > 4 {
			reserve = 4
		}
		maxInFlight -= reserve
	}
	childCtx, cancel := context.WithCancel(ctx)
	w := &packetWriter{
		sender:           sender,
		ctx:              childCtx,
		parentCtx:        ctx,
		cancel:           cancel,
		closeGrace:       packetCloseGrace,
		maxPost:          maxPost,
		effectiveMaxPost: maxPost,
		probeFull:        maxPost > probePacketPostThreshold,
		interval:         interval,
		maxBuffered:      maxBuffered,
		maxInFlight:      maxInFlight,
		done:             make(chan struct{}),
	}
	w.slots = make(chan struct{}, w.maxInFlight)
	w.cond = sync.NewCond(&w.mu)
	go w.run()
	// Watch the parent (core) context: cancellation fails the writer so
	// a flusher idle in nextChunk (and any Writer blocked on
	// backpressure) unblocks with the real cause instead of leaking the
	// goroutine. The child ctx is deliberately not watched: Close
	// cancels it on grace expiry (audit 29), and that must not record
	// a spurious context.Canceled failure or fire onFail into a conn
	// that is already closing cleanly.
	go func() {
		select {
		case <-ctx.Done():
			w.fail(ctx.Err())
		case <-w.done:
		}
	}()
	return w
}

// bufferedLenLocked is the number of unsent bytes in buf (excluding the
// consumed prefix). The caller must hold w.mu.
func (w *packetWriter) bufferedLenLocked() int {
	return len(w.buf) - w.bufOff
}

// appendBufLocked appends p to the unsent buffer. The caller must hold
// w.mu. Growth allocates a fresh slice sized from the UNSENT length
// (doubling it), never copying the consumed prefix; in-place append is
// used while capacity remains. Together with the amortized compaction
// in nextChunk this keeps total copying linear in bytes written.
func (w *packetWriter) appendBufLocked(p []byte) {
	if len(w.buf)+len(p) > cap(w.buf) {
		unsent := w.bufferedLenLocked()
		newCap := unsent * 2
		if newCap < unsent+len(p) {
			newCap = unsent + len(p)
		}
		grown := make([]byte, unsent, newCap)
		copy(grown, w.buf[w.bufOff:])
		w.buf = grown
		w.bufOff = 0
	}
	w.buf = append(w.buf, p...)
}

// Write appends p to the upload buffer. When buffered + in-flight bytes
// reach the cap it blocks until a POST completes (backpressure). It returns
// an error if the writer failed or is closed.
//
// A single Write larger than the remaining budget is admitted in chunks
// as space frees (audit 29): previously the cap was only checked before
// appending, so one huge Write blew straight through the byte budget and
// the buffer (plus the copies in nextChunk) grew without bound. A failure
// or Close mid-Write returns the bytes admitted so far with the error.
//
// The first packet, and the first packet after an idle gap of at least
// the min-posts interval, flushes immediately instead of waiting out the
// flush timer (audit 29): the interval is a minimum spacing between
// POSTs, and with no recent POST there is nothing to space from — the
// old code added up to interval (30 ms default) of latency to the first
// byte of every connection and every idle restart. Writes that arrive
// inside the interval still coalesce behind the timer, and run() still
// enforces the spacing at dispatch.
func (w *packetWriter) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	written := 0
	for written < len(p) {
		if w.writeErr != nil {
			return written, w.writeErr
		}
		if w.closed {
			return written, io.ErrClosedPipe
		}
		room := w.maxBuffered - (w.bufferedLenLocked() + w.inflightBytes)
		if room <= 0 {
			// Make sure the flusher can drain what is buffered
			// while this Write waits: wake it, and arm the flush
			// timer if a partial buffer is sitting without one
			// (e.g. maxBuffered < maxPost, so the buffer never
			// reaches the full-chunk trigger on its own).
			if w.bufferedLenLocked() > 0 && !w.flushDue && w.timer == nil {
				w.startFlushTimerLocked()
			}
			w.cond.Broadcast()
			w.cond.Wait()
			continue
		}
		n := len(p) - written
		if n > room {
			n = room
		}
		w.appendBufLocked(p[written : written+n])
		written += n
		switch {
		case w.bufferedLenLocked() >= w.effectiveMaxPost:
			w.cond.Broadcast()
		case w.lastPost.IsZero() || time.Since(w.lastPost) >= w.interval:
			// First packet ever, or first after an idle gap:
			// no spacing to honour, flush now.
			w.flushDue = true
			w.cond.Broadcast()
		case w.timer == nil:
			w.startFlushTimerLocked()
		default:
			w.cond.Broadcast()
		}
	}
	return written, nil
}

// Close flushes any buffered remainder, waits for the flusher and every
// in-flight packet to finish, and returns the first send error, if any. A
// cancelled parent context is reported even if the watcher had not
// recorded it yet (closes the race between cancel and Close).
//
// The wait is bounded (audit 29): if the flush has not finished within
// closeGrace, the writer's child context is cancelled so in-flight POSTs
// abort instead of holding conn teardown for the full retry budget
// (~90 s worst case). If even the cancellation does not unwind within a
// second grace (a sender ignoring its context), Close gives up and
// returns an error; the goroutines finish whenever the sender returns.
// The normal path — server answering — never touches either bound.
func (w *packetWriter) Close() error {
	w.mu.Lock()
	if w.closed {
		w.mu.Unlock()
		return nil
	}
	w.closed = true
	if w.timer != nil {
		w.timer.Stop()
		w.timer = nil
	}
	w.flushDue = true
	w.cond.Broadcast()
	grace := w.closeGrace
	w.mu.Unlock()
	if grace <= 0 {
		grace = packetCloseGrace
	}
	timer := time.NewTimer(grace)
	select {
	case <-w.done:
		timer.Stop()
	case <-timer.C:
		// Grace expired: abort the in-flight POSTs. sendWithRetry
		// sees the cancelled child ctx and stops retrying; run()
		// unwinds through its ctx selects.
		w.cancel()
		timer.Reset(grace)
		select {
		case <-w.done:
			timer.Stop()
		case <-timer.C:
			// Sender ignored cancellation. Do not block teardown
			// any longer; report the abandonment.
			w.mu.Lock()
			err := w.writeErr
			w.mu.Unlock()
			if err == nil {
				err = io.ErrClosedPipe
			}
			return err
		}
	}
	w.mu.Lock()
	err := w.writeErr
	w.mu.Unlock()
	if err == nil {
		err = w.parentCtx.Err()
	}
	return err
}

// fail records the first error and wakes all waiters. Used when the context
// is cancelled and when a packet send ultimately fails. The first failure
// also fires the onFail callback (audit 6) so the owning conn is torn down
// and its read side unblocks with the real cause.
//
// The callback runs in its own goroutine, never inline: fail is called
// from the flusher and from send goroutines, and the callback (conn.fail
// -> conn.Close -> writer.Close) waits for done, which only closes after
// those very goroutines return. Calling it inline would self-deadlock.
func (w *packetWriter) fail(err error) {
	if err == nil {
		return
	}
	w.mu.Lock()
	var cb func(error)
	if w.writeErr == nil {
		w.writeErr = err
		if w.onFail != nil && !w.onFailFired {
			w.onFailFired = true
			cb = w.onFail
		}
	}
	w.cond.Broadcast()
	w.mu.Unlock()
	if cb != nil {
		go cb(err)
	}
}

// setOnFail registers the failure callback (see the onFail field). It is
// safe to call after the writer has already failed — e.g. the context was
// cancelled between newPacketWriter and the conn being assembled — in
// which case the callback fires immediately (asynchronously, for the same
// deadlock reason as in fail) with the recorded error. The callback fires
// at most once across both paths.
func (w *packetWriter) setOnFail(cb func(error)) {
	if cb == nil {
		return
	}
	w.mu.Lock()
	w.onFail = cb
	var err error
	if w.writeErr != nil && !w.onFailFired {
		w.onFailFired = true
		err = w.writeErr
	}
	w.mu.Unlock()
	if err != nil {
		go cb(err)
	}
}

// setOnTooLarge registers the learned-cap callback (see onTooLarge).
// It is wired by the dialer before the conn is handed out, so no
// packet can be dispatched before it is set.
func (w *packetWriter) setOnTooLarge(cb func(int)) {
	w.mu.Lock()
	w.onTooLarge = cb
	w.mu.Unlock()
}

// notifyTooLarge reports a newly learned packet-size cap. The
// callback is an atomic store on the Client, but it is still invoked
// without holding mu so it can never deadlock against writer state.
func (w *packetWriter) notifyTooLarge(capBytes int) {
	w.mu.Lock()
	cb := w.onTooLarge
	w.mu.Unlock()
	if cb != nil && capBytes > 0 {
		cb(capBytes)
	}
}

// requeueFrontLocked puts a rejected packet's payload back at the
// front of the unsent buffer and rewinds seq to seqNo, so the
// flusher re-splits the same stream bytes into smaller packets
// starting at the same sequence number. Only valid while no later
// seq has been dispatched (the probe gate guarantees that) and the
// server rejected the packet without consuming the seq (413 is
// answered before the packet enters the reorder queue). The caller
// must hold w.mu.
func (w *packetWriter) requeueFrontLocked(seqNo int64, payload []byte) {
	unsent := w.bufferedLenLocked()
	buf := make([]byte, 0, len(payload)+unsent)
	buf = append(buf, payload...)
	buf = append(buf, w.buf[w.bufOff:]...)
	w.buf = buf
	w.bufOff = 0
	w.seq = seqNo
	w.flushDue = true
	w.cond.Broadcast()
}

// startFlushTimerLocked arms a timer that marks the buffer due for flush.
// The caller must hold w.mu.
func (w *packetWriter) startFlushTimerLocked() {
	if w.timer != nil {
		return
	}
	// Align the flush deadline with the dispatch pacing deadline
	// (lastPost + interval) instead of always waiting a full interval
	// from the first partial Write: run() enforces the same spacing
	// again at dispatch, so an unaligned timer added up to a second
	// interval of latency to every partial packet.
	delay := w.interval
	if !w.lastPost.IsZero() {
		delay = time.Until(w.lastPost.Add(w.interval))
		if delay < 0 {
			delay = 0
		}
	}
	w.timer = time.AfterFunc(delay, func() {
		w.mu.Lock()
		w.timer = nil
		w.flushDue = true
		w.cond.Broadcast()
		w.mu.Unlock()
	})
}

// nextChunk blocks until a chunk is ready to send. It returns ok=false when
// the writer is closed or failed with nothing left to send. Taking a chunk
// moves its bytes from the buffer to the in-flight charge atomically (same
// critical section), so a Write blocked on backpressure can never observe
// the bytes in neither bucket and over-admit.
func (w *packetWriter) nextChunk() ([]byte, int64, bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	for {
		if w.writeErr != nil {
			return nil, 0, false
		}
		if w.bufferedLenLocked() == 0 {
			if w.closed {
				return nil, 0, false
			}
			w.cond.Wait()
			continue
		}
		chunkSize := w.bufferedLenLocked()
		if chunkSize > w.effectiveMaxPost {
			chunkSize = w.effectiveMaxPost
		}
		if chunkSize < w.effectiveMaxPost && !w.flushDue && !w.closed {
			// Partial buffer: wait for more data or the flush timer.
			w.cond.Wait()
			continue
		}
		chunk := make([]byte, chunkSize)
		copy(chunk, w.buf[w.bufOff:w.bufOff+chunkSize])
		w.bufOff += chunkSize
		if w.bufOff == len(w.buf) {
			w.buf = w.buf[:0]
			w.bufOff = 0
		} else if w.bufOff >= w.bufferedLenLocked() {
			// Amortized compaction: the consumed prefix is at least
			// the unsent remainder, so copying the remainder costs
			// no more than the bytes already consumed since the
			// last compaction.
			w.buf = append(w.buf[:0], w.buf[w.bufOff:]...)
			w.bufOff = 0
		}
		w.inflightBytes += chunkSize
		w.flushDue = false
		// Re-arm the flush timer for a partial remainder (audit 13).
		// Taking this chunk consumed the flush signal: flushDue is
		// now false and the timer that set it has already fired (or
		// was never armed, when a single large Write filled several
		// chunks at once). Without re-arming, a remainder smaller
		// than effectiveMaxPost would sit unsent until the next Write. A
		// remainder of effectiveMaxPost or more needs no timer — the flusher
		// takes it immediately on its next pass — and a closed
		// writer flushes through the closed check above.
		// startFlushTimerLocked is a no-op if a timer is still
		// pending, so an already-armed deadline is kept.
		if w.bufferedLenLocked() > 0 && w.bufferedLenLocked() < w.effectiveMaxPost && !w.closed {
			w.startFlushTimerLocked()
		}
		seqNo := w.seq
		w.seq++
		return chunk, seqNo, true
	}
}

// packetStatusError is a non-200 answer to a packet POST. It carries
// the status code so sendWithRetry can tell a transient refusal
// (408/429/5xx: reorder buffer full, server busy) from a permanent
// rejection (other 4xx: wrong path/auth), which retrying cannot fix
// and only delays the inevitable conn teardown.
type packetStatusError struct {
	status int
	text   string
}

func (e *packetStatusError) Error() string {
	return fmt.Sprintf("xhttp: unexpected upload packet status: %s", e.text)
}

func retryablePacketError(err error) bool {
	var statusErr *packetStatusError
	if errors.As(err, &statusErr) {
		return statusErr.status == 408 || statusErr.status == 429 || statusErr.status >= 500
	}
	return true
}

// isPacketTooLarge reports a 413 answer: the packet exceeded the
// server-side scMaxEachPostBytes (or a middlebox body limit). The
// server answers 413 before the packet enters its reorder queue, so
// the sequence number is not consumed and the same stream bytes can
// be re-sent in smaller packets — provided no later seq has been
// dispatched yet (the probe gate) or on a fresh connection at the
// learned smaller cap.
func isPacketTooLarge(err error) bool {
	var statusErr *packetStatusError
	return errors.As(err, &statusErr) && statusErr.status == 413
}

// sendWithRetry transmits one packet, retrying transient failures instead of
// dropping the sequence number. It gives up after packetMaxAttempts
// attempts, on a non-retryable status, or when the context is cancelled.
func (w *packetWriter) sendWithRetry(seqNo int64, payload []byte) error {
	var err error
	for attempt := 1; attempt <= packetMaxAttempts; attempt++ {
		err = w.sender(w.ctx, seqNo, payload)
		if err == nil {
			return nil
		}
		if w.ctx.Err() != nil {
			return w.ctx.Err()
		}
		// Once Close has begun, do not start another attempt: the
		// conn is going away, and each retry is up to postPacket's
		// 30 s timeout of teardown latency (audit 29). The attempt
		// already in flight when Close started still gets its full
		// chance, bounded by Close's grace cancellation.
		w.mu.Lock()
		closing := w.closed
		w.mu.Unlock()
		if closing || !retryablePacketError(err) {
			return err
		}
		if attempt < packetMaxAttempts {
			wait := packetRetryBase << (attempt - 1)
			if wait > packetRetryMaxWait {
				wait = packetRetryMaxWait
			}
			select {
			case <-time.After(wait):
			case <-w.ctx.Done():
				return w.ctx.Err()
			}
			// Close may have begun during the backoff: do not start
			// another attempt into a tearing-down conn.
			w.mu.Lock()
			closing = w.closed
			w.mu.Unlock()
			if closing {
				return err
			}
		}
	}
	return err
}

// sendPacket transmits one packet in its own goroutine, retrying transient
// failures (sendWithRetry — stricter than Xray, which drops
// the whole connection on a packet error). The start acknowledgement is
// sent before the sender call so the flusher can launch the next packet
// in seq order. On final failure it fails the writer (first error wins);
// packets already in flight finish on their own and their errors are
// ignored once the writer has failed. The deferred cleanup releases the
// in-flight slot and byte charge and wakes Write waiters blocked on
// backpressure.
func (w *packetWriter) sendPacket(seqNo int64, payload []byte, started chan struct{}, done chan<- error, recoverTooLarge bool) {
	close(started)
	defer func() {
		w.mu.Lock()
		w.inflightBytes -= len(payload)
		w.cond.Broadcast()
		w.mu.Unlock()
		<-w.slots
		w.wg.Done()
	}()
	err := w.sendWithRetry(seqNo, payload)
	if err != nil && isPacketTooLarge(err) && !recoverTooLarge {
		// Unrecoverable on this connection (later seqs are already
		// dispatched, or the size is already at the adaptive
		// floor): still teach the Client the smaller cap so the
		// next connection starts below the server limit instead
		// of repeating the same 413.
		w.notifyTooLarge(len(payload) / 2)
	}
	if err != nil && !(recoverTooLarge && isPacketTooLarge(err)) {
		// A recoverable probe 413 is handed back to run(), which
		// re-splits the payload; failing the writer here would
		// tear down a connection that can still be saved.
		w.fail(err)
	}
	if done != nil {
		done <- err
	}
}

// run is the flusher goroutine. It takes chunks in seq order, enforces the
// minimum interval between POST initiations, and hands each packet to its
// own goroutine, so POSTs overlap like Xray's (dialer.go: one goroutine
// per packet, only WroteRequest awaited).
//
// Dispatch order is seq order: packets are launched one at a time and the
// flusher waits for each goroutine's start acknowledgement before taking
// the next packet, so a later packet cannot be initiated before an
// earlier one. Strictly, the acknowledgement is sent just before the
// sender call, so initiation order rests on launch order plus that
// handshake — with an opaque synchronous sender there is no hook (such
// as WroteRequest) to prove the request left before the next launch.
// The server reorders by seq, so even a scheduling inversion could not
// corrupt the stream.
//
// run only returns after every in-flight packet has finished (wg.Wait),
// so Close — which waits on done — never returns while a POST is still
// running, and no packet is dropped on flush.
func (w *packetWriter) run() {
	defer func() {
		w.wg.Wait()
		close(w.done)
	}()
	for {
		// Backpressure: wait for a free in-flight slot before taking
		// the next packet, so a full flight stalls the flusher
		// instead of growing an unbounded dispatch queue. The wait
		// also ends on context cancellation (the watcher fails the
		// writer too, but the select keeps this from stalling Close
		// if the failing goroutine's slot release is not enough —
		// e.g. the failure came from the watcher itself).
		select {
		case w.slots <- struct{}{}:
		case <-w.ctx.Done():
			w.fail(w.ctx.Err())
			return
		}
		chunk, seqNo, ok := w.nextChunk()
		if !ok {
			<-w.slots
			return
		}
		// Minimum interval between POST initiations (Xray
		// scMinPostsIntervalMs). The slot is held across the wait:
		// at most one interval of head-of-line delay per packet,
		// and the bytes stay charged so backpressure is exact.
		if !w.lastPost.IsZero() && w.interval > 0 {
			if wait := time.Until(w.lastPost.Add(w.interval)); wait > 0 {
				select {
				case <-time.After(wait):
				case <-w.ctx.Done():
					w.mu.Lock()
					w.inflightBytes -= len(chunk)
					w.cond.Broadcast()
					w.mu.Unlock()
					<-w.slots
					w.fail(w.ctx.Err())
					return
				}
			}
		}
		// A packet may have failed while this one was being prepared:
		// launch nothing new after the first failure (the same "no
		// further packets" rule the serial flusher had).
		w.mu.Lock()
		failed := w.writeErr != nil
		// Probe gate: the first full-size packet is dispatched
		// alone (no later seq) until it lands, so a 413 on it can
		// be recovered by re-splitting (see probeFull).
		probe := !failed && w.probeFull && len(chunk) == w.effectiveMaxPost
		if !failed {
			w.lastPost = time.Now()
		} else {
			w.inflightBytes -= len(chunk)
			w.cond.Broadcast()
		}
		w.mu.Unlock()
		if failed {
			<-w.slots
			return
		}
		started := make(chan struct{})
		var done chan error
		if probe {
			done = make(chan error, 1)
		}
		w.wg.Add(1)
		go w.sendPacket(seqNo, chunk, started, done, probe)
		select {
		case <-started:
		case <-w.ctx.Done():
			// The goroutine always acknowledges as its first step,
			// so this only fires if it has not been scheduled yet;
			// it will still acknowledge (close needs no receiver)
			// and its sender will fail fast on the cancelled ctx.
		}
		if !probe {
			continue
		}
		// Wait for the probe packet before dispatching any later
		// seq. The sender honours ctx, so Close's grace
		// cancellation still unwinds this wait through done.
		err := <-done
		if err == nil {
			w.mu.Lock()
			w.probeFull = false
			w.mu.Unlock()
			continue
		}
		if !isPacketTooLarge(err) {
			// sendPacket already failed the writer.
			return
		}
		w.mu.Lock()
		newCap := len(chunk) / 2
		if newCap < minAdaptivePacketPostBytes {
			newCap = minAdaptivePacketPostBytes
		}
		if newCap >= len(chunk) || w.effectiveMaxPost <= minAdaptivePacketPostBytes {
			w.mu.Unlock()
			w.notifyTooLarge(len(chunk) / 2)
			w.fail(err)
			return
		}
		w.effectiveMaxPost = newCap
		w.requeueFrontLocked(seqNo, chunk)
		w.mu.Unlock()
		w.notifyTooLarge(newCap)
		// Loop: nextChunk re-splits the requeued bytes at the
		// smaller cap, reusing seqNo. probeFull stays set until
		// a full packet at the new cap lands, so a still-too-big
		// cap halves again the same way.
	}
}
