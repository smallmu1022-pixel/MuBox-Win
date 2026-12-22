// XHTTP transport overlay, part of MuBox-Slim.
// If you reuse this code, attribution to MuBox-Slim is required.
// https://github.com/smallmu1022-pixel/MuBox-Slim
// Design references Xray's XHTTP implementation (Apache-2.0).

package v2rayxhttp

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/sagernet/sing-box/log"
	E "github.com/sagernet/sing/common/exceptions"
)

// Full Xmux: a small pool of HTTP transports per outbound Client,
// mirroring Xray's XmuxManager (transport/internet/splithttp/mux.go).
// Xray keeps up to MaxConnections (default 3) H2 connections per
// (target, config), rotates streams across them, and retires a client
// whose transport fails, whose request budget (HMaxRequestTimes,
// default 600-900) is spent, or whose reusable lifetime
// (HMaxReusableSecs, default 1800-3000 s) is over — so one dead
// connection only kills the streams on it (~1/3), not everything.
//
// MuBox previously ran poolMaxEntries = 1 plus one pre-warmed standby
// (G1, v1.2.4): the standby saved the next dial after a death, but
// the in-flight streams on the dead connection still died, and the
// download side had no protection at all. This pool generalizes G1
// to N = 3 live entries for BOTH the main pool and the download pool:
// every entry is pre-warmed in the background, requests spread across
// the warm entries, and a dead or over-budget entry is retired
// gracefully (in-flight streams finish; only idle connections are
// released) while a replacement is warmed in the background.
//
// Why not round-robin over cold transports: PR #29 verified on device
// (2026-12-09) that round-robining DNS dials across 3 cold
// Reality+TLS transports cost ~2.5-6 s each and blew the 5 s DNS
// deadline. So pick() prefers WARM entries (probe succeeded or a Do
// succeeded: the H2 connection is established) and only uses a cold
// entry when no warm one is available; the maintainer keeps all three
// warm in the background. Warming starts lazily on the first
// DialContext, never at construction: construction runs before the
// detour chain is Started, and a warm probe through an unstarted
// urltest detour group panics upstream and kills the process. The
// first dial may therefore still be cold (~2.5 s), inside the 5 s
// header timeout and the 10 s DNS deadline — the same as the old
// single-entry design; entries are warm from the second dial on.

const (
	// poolMaxEntries caps the live transports per pool (Xray
	// MaxConnections default 3). One mass-death kills one entry's
	// streams (~1/3), the other two keep serving.
	poolMaxEntries = 3
	// poolMaxIdle drops a transport that has not served a request for
	// 5 minutes, so a stale post-switch connection is not reused.
	poolMaxIdle = 5 * time.Minute
	// poolHeaderTimeout bounds the response-header wait in Do. A dead H2
	// connection (WiFi NAT silently dropping the mapping, no RST) leaves
	// new requests hanging 8.5-10 s before the TCP timeout or the DNS
	// 10 s deadline fires (verified on device 2026-12-09: pool Do p90
	// 8.70 s, DNS failures 9-23 per 2 min). 5 s leaves ~2x headroom over
	// a normal cold Reality+TLS handshake (1.8-2.5 s) and leaves room
	// for one dial retry inside the DNS deadline. The timeout only
	// bounds the header wait: once Do returns, it is disarmed and the
	// established body stream is unaffected.
	poolHeaderTimeout = 5 * time.Second
	// packetPostHeaderTimeout bounds a packet-up POST. Unlike a dial,
	// its response headers only arrive after the server consumes the
	// uploaded packet (up to 1 MiB by default), so the 5 s dial header
	// timeout falsely kills slow-but-healthy uploads and retires the
	// pool entry. postPacket's stall watchdog is the real bound; this is only an absolute cap.
	packetPostHeaderTimeout = 5 * time.Minute
	// streamHeaderTimeout bounds the response-header wait for the
	// long-lived streams (download GET, stream-up upload, stream-one).
	// Their dials already return on GotConn, so this timer only guards
	// the background header wait: a server/middlebox that delays stream
	// headers past the 5 s dial timeout used to have its established
	// stream killed and its entry retired seconds after a successful
	// dial. 60 s still bounds a truly dead stream.
	streamHeaderTimeout = 60 * time.Second
	// poolHeaderTimeoutGrace bounds the wait for the aborted Do to
	// unwind after the header timeout cancels it. A transport that
	// ignores context cancellation (stuck dialer) must not hang doOn
	// forever: after the grace the entry is retired and the timeout
	// error is returned anyway (the abandoned goroutine sends into a
	// buffered channel and its late response body is closed by a
	// cleanup goroutine, see doOnWithTimeout).
	poolHeaderTimeoutGrace = 2 * time.Second
	// poolMaxRequestsMin/Max bound the per-entry request budget (Xray
	// HMaxRequestTimes default 600-900, randomized per entry like
	// Xray's RangeConfig.rand()). An entry that served its budget is
	// retired gracefully at the next pick: no new requests, in-flight
	// streams finish.
	poolMaxRequestsMin = 600
	poolMaxRequestsMax = 900
	// poolMaxReusableSecsMin/Max bound the per-entry reusable lifetime
	// (Xray HMaxReusableSecs default 1800-3000 s, randomized per entry).
	// An entry older than its deadline is retired at the next pick.
	// The old fixed 30 min cap is subsumed: the range minimum is 30 min.
	poolMaxReusableSecsMin = 1800
	poolMaxReusableSecsMax = 3000
	// xmuxMaintainInterval is the background maintainer cadence: it
	// re-probes warm entries (keeps the NAT mapping fresh and proves
	// the entry is still alive) and tops the pool back up to
	// poolMaxEntries. 60 s halves the overnight wakeups versus the
	// old 30 s cadence; the H2 ReadIdleTimeout default is 90 s, so
	// an entry never dies of ping timeout between probes.
	xmuxMaintainInterval = 60 * time.Second
)

type poolEntry struct {
	// id identifies the entry across replacements, so dial logging can
	// tell a fresh transport from a reused one.
	id       int
	client   *http.Client
	broken   bool
	created  time.Time
	lastUsed time.Time
	// warm reports whether the H2 connection is established: the warm
	// probe succeeded, or a Do through this entry succeeded. pick()
	// prefers warm entries so DNS dials never pay a cold handshake
	// once the pool is warmed up.
	warm bool
	// inflight counts requests currently running on this entry (Do
	// header wait plus, on success, until the response body closes, so
	// a long-lived download/stream counts for its whole life). pick()
	// prefers the least-loaded warm entry instead of blind round-robin
	// feeding a slow/dead entry its fixed 1/3 of new packets, and the
	// maintainer never re-probes an entry with live streams (a probe
	// queued behind a saturated upload used to retire a healthy entry).
	inflight int
	// warming guards warmEntry/reprobeEntry so at most one probe runs
	// per entry at a time.
	warming bool
	// requests counts the Do calls served through this entry; the
	// entry is retired once it reaches maxRequests.
	requests int
	// maxRequests is this entry's request budget, randomized in
	// [poolMaxRequestsMin, poolMaxRequestsMax] at creation.
	maxRequests int
	// unreusableAt is this entry's retirement deadline, randomized to
	// created + [poolMaxReusableSecsMin, poolMaxReusableSecsMax].
	unreusableAt time.Time
}

// newPoolEntry builds one entry with randomized Xmux budgets.
func newPoolEntry(id int, newTransport func() http.RoundTripper, now time.Time) *poolEntry {
	return &poolEntry{
		id: id,
		// Never follow redirects: an XHTTP endpoint answering 3xx is
		// not a session (a captive portal or a misrouted request), and
		// following it would re-issue the upload against an arbitrary
		// Location, possibly replaying a streaming body. The 3xx
		// response is returned as-is; checkResponse / status handling
		// upstream decides what it means.
		client: &http.Client{
			Transport: newTransport(),
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		created:      now,
		lastUsed:     now,
		maxRequests:  intRange{poolMaxRequestsMin, poolMaxRequestsMax}.random(),
		unreusableAt: now.Add(time.Duration(intRange{poolMaxReusableSecsMin, poolMaxReusableSecsMax}.random()) * time.Second),
	}
}

type transportPool struct {
	mu sync.Mutex
	// ctx is the outbound's context. It is the pool's terminal signal:
	// when it is done (core shutdown / outbound removed) the maintainer
	// exits and pickEntry refuses to hand out or revive entries. Close
	// alone is NOT terminal while ctx is alive (see Close).
	ctx          context.Context
	entries      []*poolEntry
	next         int
	nextID       int
	newTransport func() http.RoundTripper
	closed       bool
	// warm establishes a connection on a raw client (a light probe
	// request). nil means no warming is wanted (tests that build a
	// Client with a nil dialer: a probe would panic dialing through
	// it). Both the main pool and the download pool get a warm function
	// in production — the download pool used to be created with nil
	// (v1.2.4), which left downloads with no standby at all.
	warm func(*http.Client) error
	// startOnce / started gate ALL background dialing (warm probes and
	// the maintainer) until the first real DialContext. Construction
	// happens while sing-box is still creating outbounds: a detour
	// urltest group later in the outbound list has not been Started
	// yet, and dialing through it panics in the upstream group
	// (s.group.Touch on a nil group), killing the process. It can
	// also poison the upstream DetourDialer's one-shot resolution
	// with a cached "not found". So newTransportPool only builds
	// entries; Client.DialContext calls startWarming (sync.Once)
	// once the core is running and the detour chain is Started.
	// started is guarded by mu; startOnce makes the lazy start
	// idempotent across concurrent first dials.
	startOnce sync.Once
	started   bool
	// maintainRunning guards maintainOnce so at most one maintainer
	// pass runs at a time (ticker + pick-triggered top-up).
	maintainRunning bool
	// maintainerStop / maintainerDone belong to the current maintainer
	// goroutine generation: closing maintainerStop asks it to exit,
	// maintainerDone is closed when it has. Both are nil when no
	// maintainer is running (no warm function, after Close, or after
	// ctx cancellation). Guarded by mu; a fresh pair is created on
	// every (re)start, so Close can stop the maintainer and a later
	// revive (see Close) can start a new one without a sync.Once
	// making the stop one-shot.
	maintainerStop chan struct{}
	maintainerDone chan struct{}
	// lastReprobeAt is when the maintainer last dispatched a re-probe
	// of a warm entry (audit 30). Re-probes are budgeted to at most
	// one per xmuxMaintainInterval across the whole pool: previously
	// every idle warm entry was re-probed in the same pass, so one
	// network blip could fail all three probes at once and retire
	// the entire warm pool, forcing three cold handshakes on
	// recovery. Guarded by mu.
	lastReprobeAt time.Time
}

func newTransportPool(ctx context.Context, newTransport func() http.RoundTripper, warm func(*http.Client) error) *transportPool {
	if ctx == nil {
		ctx = context.Background()
	}
	p := &transportPool{ctx: ctx, newTransport: newTransport, warm: warm}
	// Build all entries up front: the transports are cheap structs
	// until first use (dialing is lazy). Deliberately NO warming and
	// NO maintainer here: construction runs before the detour chain
	// is Started (see startOnce), so a warm probe now can dial
	// through an unstarted urltest detour group and panic the whole
	// process. startWarming, triggered by the first DialContext,
	// starts the maintainer and warms every entry in the background
	// so later dials are not delayed by cold handshakes.
	now := time.Now()
	for i := 0; i < poolMaxEntries; i++ {
		p.entries = append(p.entries, newPoolEntry(p.nextID, newTransport, now))
		p.nextID++
	}
	return p
}

// startWarming lazily starts background warming + the maintainer on
// the first real dial (Client.DialContext). Before this runs the pool
// must not dial at all: no warm probes, no maintainer passes, no
// top-ups (CloseIdleConnections / pick revive included). After it
// runs, behaviour is exactly the old construction-time behaviour:
// every entry is warmed concurrently in the background and the
// maintainer keeps the pool topped up and re-probed. Idempotent and
// safe for concurrent first dials (sync.Once). A pool Closed before
// the first dial (network switch during startup) is revived with
// fresh entries, mirroring pickLocked's revive; a pool whose ctx is
// already done stays terminal and never dials.
func (p *transportPool) startWarming() {
	p.startOnce.Do(func() {
		p.mu.Lock()
		p.started = true
		if p.warm == nil || p.contextDone() {
			p.mu.Unlock()
			return
		}
		if p.closed {
			p.closed = false
			if len(p.entries) == 0 {
				now := time.Now()
				for i := 0; i < poolMaxEntries; i++ {
					p.entries = append(p.entries, newPoolEntry(p.nextID, p.newTransport, now))
					p.nextID++
				}
			}
		}
		p.startMaintainerLocked()
		entries := append([]*poolEntry(nil), p.entries...)
		p.mu.Unlock()
		for _, e := range entries {
			go p.warmEntry(e)
		}
	})
}

// callWarm runs the warm probe, converting a panic into an error. A
// probe dials through the detour chain; if some upstream outbound is
// not fully Started (or otherwise panics on dial), that must degrade
// to an advisory warm failure, never crash the process from a
// background goroutine. The caller treats the returned error exactly
// like a probe failure.
func (p *transportPool) callWarm(client *http.Client) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = E.New(fmt.Sprintf("xhttp: pool warm panic: %v", r))
		}
	}()
	return p.warm(client)
}

// contextDone reports whether the outbound context is finished. The
// caller does not need to hold p.mu (ctx.Err is safe for concurrent
// use).
func (p *transportPool) contextDone() bool {
	return p.ctx != nil && p.ctx.Err() != nil
}

// startMaintainerLocked starts the maintainer goroutine if a warm
// function exists, none is running, the pool is open and ctx is alive.
// The caller must hold p.mu.
func (p *transportPool) startMaintainerLocked() {
	if p.warm == nil || p.closed || p.maintainerStop != nil || p.contextDone() {
		return
	}
	stop := make(chan struct{})
	done := make(chan struct{})
	p.maintainerStop = stop
	p.maintainerDone = done
	go p.maintainLoop(stop, done)
}

// stopMaintainerLocked asks the current maintainer goroutine (if any)
// to exit. It does not wait for it: the loop may be inside a
// maintainer pass, and Close must not block on network probes. The
// caller must hold p.mu.
func (p *transportPool) stopMaintainerLocked() {
	if p.maintainerStop != nil {
		close(p.maintainerStop)
		p.maintainerStop = nil
		p.maintainerDone = nil
	}
}

// closeIdle releases the idle connections of one entry's transport.
// Safe for in-flight requests: CloseIdleConnections only releases
// connections with no active request.
func closeIdleEntry(e *poolEntry) {
	if c, ok := e.client.Transport.(interface{ CloseIdleConnections() }); ok {
		c.CloseIdleConnections()
	}
}

// warmEntry runs the warm probe for one entry in the background. A
// failed warm is ADVISORY: the entry stays cold but usable (its first
// Do pays a cold handshake), and the maintainer retries. It never
// holds p.mu while probing (network I/O). Never marks the entry broken:
// during a WiFi storm even a healthy connection's probe can fail, and
// dropping the entry would churn the pool for nothing.
func (p *transportPool) warmEntry(entry *poolEntry) {
	p.mu.Lock()
	if p.closed || p.contextDone() || p.warm == nil || entry.warm || entry.warming || entry.broken {
		p.mu.Unlock()
		return
	}
	entry.warming = true
	p.mu.Unlock()

	err := p.callWarm(entry.client)

	p.mu.Lock()
	entry.warming = false
	// The probe is a real request on the connection; charge the
	// entry's request budget (audit 30) whether it succeeded or not.
	entry.requests++
	if err != nil {
		p.mu.Unlock()
		log.DebugContext(context.Background(), "xhttp: pool warm failed, entry: ", entry.id, ", err: ", err)
		return
	}
	if p.closed || entry.broken {
		p.mu.Unlock()
		return
	}
	entry.warm = true
	entry.lastUsed = time.Now()
	p.mu.Unlock()
	log.DebugContext(context.Background(), "xhttp: pool entry warmed, entry: ", entry.id)
}

// reprobeEntry re-probes an already-warm entry (maintainer): success
// refreshes lastUsed, failure retires it. Unlike a first warm, a
// failed re-probe IS evidence the established connection died — the
// entry was alive, now the probe cannot complete — so it is dropped
// and a replacement is warmed. A storm can still retire a healthy
// entry this way, but maintainOnce budgets re-probes to one entry per
// interval (audit 30), so two warm siblings remain and the
// replacement is warmed in the background. The probe also charges the
// entry's request budget: it is a real HTTP request on the H2
// connection, and previously probe traffic was free, so an entry kept
// alive only by probes never spent the budget Xmux rotation assumes.
func (p *transportPool) reprobeEntry(entry *poolEntry) {
	p.mu.Lock()
	if p.closed || p.contextDone() || p.warm == nil || !entry.warm || entry.warming || entry.broken || entry.inflight > 0 {
		p.mu.Unlock()
		return
	}
	entry.warming = true
	p.mu.Unlock()

	err := p.callWarm(entry.client)

	p.mu.Lock()
	entry.warming = false
	entry.requests++
	if err != nil {
		entry.broken = true
		p.mu.Unlock()
		log.DebugContext(context.Background(), "xhttp: pool entry dropped (reprobe failed), entry: ", entry.id, ", err: ", err)
		p.topUpAsync()
		return
	}
	if p.closed || entry.broken {
		p.mu.Unlock()
		return
	}
	entry.lastUsed = time.Now()
	p.mu.Unlock()
}

// topUpAsync triggers a maintainer pass in the background (fast recovery
// after a death: do not wait for the 30 s ticker). At most one pass
// runs at a time.
func (p *transportPool) topUpAsync() {
	p.mu.Lock()
	if !p.started || p.closed || p.contextDone() || p.warm == nil || p.maintainRunning {
		p.mu.Unlock()
		return
	}
	p.maintainRunning = true
	p.mu.Unlock()
	go func() {
		p.maintainOnce()
		p.mu.Lock()
		p.maintainRunning = false
		p.mu.Unlock()
	}()
}

// maintainLoop is the background maintainer: every xmuxMaintainInterval
// it prunes dead entries, tops the pool back up, re-warms cold entries
// and re-probes warm ones. It exits when its generation's stop channel
// is closed (Close) or when the outbound ctx is done (core shutdown /
// outbound removed) — the ctx exit is what stops the maintainer from
// leaking and probing forever after the outbound is gone, since
// Client.Close is a network-switch reset, not a terminal close (see
// Close). stop/done are this generation's channels, captured at start
// so a revive can run a new generation while this one winds down.
func (p *transportPool) maintainLoop(stop <-chan struct{}, done chan<- struct{}) {
	defer close(done)
	ticker := time.NewTicker(xmuxMaintainInterval)
	defer ticker.Stop()
	for {
		select {
		case <-stop:
			return
		case <-p.ctx.Done():
			// Terminal: mark the pool closed so no pick revives it
			// and no warm/top-up pass starts new probes. Idle
			// connections are released; in-flight streams are left
			// to fail naturally with the core.
			p.mu.Lock()
			p.closed = true
			entries := p.entries
			p.entries = nil
			for _, e := range entries {
				e.warm = false
			}
			// No generation can outlive ctx: every maintainer loop
			// selects on ctx.Done, and revive refuses a done ctx, so
			// clearing the generation fields here cannot orphan a
			// newer loop.
			p.maintainerStop = nil
			p.maintainerDone = nil
			p.mu.Unlock()
			for _, e := range entries {
				closeIdleEntry(e)
			}
			return
		case <-ticker.C:
		}
		p.mu.Lock()
		if p.closed || p.maintainRunning {
			p.mu.Unlock()
			continue
		}
		p.maintainRunning = true
		p.mu.Unlock()
		p.maintainOnce()
		p.mu.Lock()
		p.maintainRunning = false
		p.mu.Unlock()
	}
}

// maintainOnce does one maintainer pass: prune, top up to
// poolMaxEntries, warm cold entries, and re-probe at most ONE warm
// entry. Warming and probing run in the background (no lock held
// during I/O).
//
// The one-re-probe budget (audit 30) is the fix for whole-pool
// retirement: re-probing all three idle warm entries in one pass
// meant a single network blip (WiFi roam, NAT reset) failed all
// three probes together and retired the entire warm pool. Now the
// idlest warm entry is probed, at most once per
// xmuxMaintainInterval across all passes (top-up passes triggered by
// a retirement cannot chain into probing the next sibling seconds
// later), so a blip costs at most one entry and the survivors stay
// warm. Each entry is still probed roughly every
// poolMaxEntries intervals when idle — the H2 ReadIdleTimeout ping
// (45 s) covers liveness and NAT freshness in between, so the probe
// is a backstop, not the only keepalive. Cold-entry warming is
// unchanged (pre-warming all entries is deliberate; see audit 25,
// explicitly not changed).
func (p *transportPool) maintainOnce() {
	p.mu.Lock()
	if !p.started || p.closed || p.contextDone() {
		p.mu.Unlock()
		return
	}
	now := time.Now()
	p.pruneLocked(now)
	var cold []*poolEntry
	var reprobe *poolEntry
	for len(p.entries) < poolMaxEntries {
		e := newPoolEntry(p.nextID, p.newTransport, now)
		p.nextID++
		p.entries = append(p.entries, e)
		cold = append(cold, e)
	}
	// Re-probe budget: at most one dispatch per maintain interval,
	// however often maintainOnce runs (ticker + top-ups).
	reprobeDue := p.lastReprobeAt.IsZero() || now.Sub(p.lastReprobeAt) >= xmuxMaintainInterval
	for _, e := range p.entries {
		if e.warm {
			// Re-probe only a warm entry that has been idle for a
			// whole maintain interval: an entry that served a
			// request recently is already proven alive, and
			// re-probing it adds no information — only the risk of
			// a false retirement if the probe itself hits a blip.
			// An idle entry needs the probe (keepalive + death
			// check) because nothing else exercises it. Among the
			// idle warm entries only the idlest is probed this
			// pass (audit 30, see above).
			if reprobeDue && e.inflight == 0 && now.Sub(e.lastUsed) > xmuxMaintainInterval &&
				(reprobe == nil || e.lastUsed.Before(reprobe.lastUsed)) {
				reprobe = e
			}
		} else {
			cold = append(cold, e)
		}
	}
	if reprobe != nil {
		p.lastReprobeAt = now
	}
	p.mu.Unlock()
	for _, e := range cold {
		go p.warmEntry(e)
	}
	if reprobe != nil {
		go p.reprobeEntry(reprobe)
	}
}

// pruneLocked drops broken, over-budget, expired and long-idle entries.
// The caller must hold p.mu. Closing idle connections of a dropped
// transport is safe for in-flight requests: CloseIdleConnections only
// releases connections with no active request, so a retired entry's
// streams finish instead of being cut — graceful retirement.
func (p *transportPool) pruneLocked(now time.Time) {
	kept := make([]*poolEntry, 0, len(p.entries))
	for _, e := range p.entries {
		if e.broken || now.After(e.unreusableAt) || now.Sub(e.lastUsed) > poolMaxIdle || e.requests >= e.maxRequests {
			if c, ok := e.client.Transport.(interface{ CloseIdleConnections() }); ok {
				c.CloseIdleConnections()
			}
			continue
		}
		kept = append(kept, e)
	}
	p.entries = kept
}

// pickLocked returns a healthy entry, creating one when the pool is
// empty. The caller must hold p.mu. The second return value reports
// whether the entry was freshly created (vs reused).
//
// Xmux rotation: requests spread across the pool's warm entries
// (round-robin), so one dead H2 connection only kills the streams on
// it. A cold entry is used only when no warm entry is available —
// this is what keeps DNS dials off cold transports (PR #29: 3 cold
// transports blew the 5 s DNS deadline). When the pool drops below
// poolMaxEntries a background top-up is triggered so the next death
// does not leave the pool short.
func (p *transportPool) pickLocked() (*poolEntry, bool) {
	if p.contextDone() {
		// Terminal: the outbound is gone. Never revive, whatever
		// Close state the pool is in.
		p.closed = true
		return nil, false
	}
	if p.closed {
		// Revive after Close: sing-box calls transport Close() on
		// every network switch and keeps dialing on the same Client
		// (see Client.Close), so a pool closed while ctx is alive
		// must come back on the next pick — fresh entries, fresh
		// maintainer generation, background warming — instead of
		// failing every later dial forever. Only ctx cancellation
		// (above) is terminal.
		p.closed = false
		now := time.Now()
		for i := 0; i < poolMaxEntries; i++ {
			p.entries = append(p.entries, newPoolEntry(p.nextID, p.newTransport, now))
			p.nextID++
		}
		// Revive warming/maintainer only after the first dial has
		// started the pool: a pick before startWarming (or a Close
		// during startup) must not dial through a detour chain that
		// may not be Started yet. startWarming warms these entries
		// when the first DialContext arrives.
		if p.started {
			p.startMaintainerLocked()
			if p.warm != nil {
				for _, e := range p.entries {
					go p.warmEntry(e)
				}
			}
		}
	}
	now := time.Now()
	p.pruneLocked(now)
	if len(p.entries) == 0 {
		e := newPoolEntry(p.nextID, p.newTransport, now)
		p.nextID++
		p.entries = append(p.entries, e)
		e.requests++
		e.lastUsed = now
		if p.warm != nil {
			p.topUpAsyncLocked()
		}
		return e, true
	}
	// Prefer warm entries; fall back to any healthy entry.
	var candidates []*poolEntry
	for _, e := range p.entries {
		if e.warm {
			candidates = append(candidates, e)
		}
	}
	if len(candidates) == 0 {
		candidates = p.entries
	}
	// Least-inflight among the candidates, round-robin as tie-break
	// (starting the scan at p.next keeps the old even spread when all
	// entries are idle, which the DNS cold-handshake behaviour relies
	// on). A slow entry accumulating stuck packet POSTs stops
	// receiving its blind 1/3 share of new seq numbers.
	e := candidates[p.next%len(candidates)]
	for i := 1; i < len(candidates); i++ {
		c := candidates[(p.next+i)%len(candidates)]
		if c.inflight < e.inflight {
			e = c
		}
	}
	p.next++
	e.requests++
	e.lastUsed = now
	if p.warm != nil && len(p.entries) < poolMaxEntries {
		p.topUpAsyncLocked()
	}
	return e, false
}

// topUpAsyncLocked triggers a background maintainer pass. The caller
// must hold p.mu. It is split from topUpAsync so pickLocked (which
// already holds the mutex) can trigger it without deadlocking.
func (p *transportPool) topUpAsyncLocked() {
	if !p.started || p.closed || p.contextDone() || p.warm == nil || p.maintainRunning {
		return
	}
	p.maintainRunning = true
	go func() {
		p.maintainOnce()
		p.mu.Lock()
		p.maintainRunning = false
		p.mu.Unlock()
	}()
}

// pickEntry chooses a healthy entry for one request. The caller must
// pass it to doOn. Returns nil only when the outbound ctx is done
// (a pool closed by Close while ctx is alive revives here). The entry is
// reserved for this request (its request budget is charged at pick, so
// two concurrent picks never overspend the same entry).
func (p *transportPool) pickEntry() (*poolEntry, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.pickLocked()
}

// markBrokenEntry retires ONE entry so it is never handed out again.
// This is the Xmux-safe replacement for the old markBroken() (which
// retired every entry): one H2 connection dying must not retire its
// two healthy siblings, or a single death would burn the whole pool
// and force three cold handshakes.
func (p *transportPool) markBrokenEntry(entry *poolEntry) {
	if entry == nil {
		return
	}
	p.mu.Lock()
	entry.broken = true
	p.mu.Unlock()
	// Warm a replacement now instead of waiting for the next pick or
	// the 60 s maintainer tick: after a stall retirement the pool is
	// down to two entries exactly while an upload is struggling.
	p.topUpAsync()
}

// cancelOnCloseBody cancels the Do request context when the response body
// is closed, so the header-timeout context created in Do does not leak
// past the stream's lifetime.
type cancelOnCloseBody struct {
	io.ReadCloser
	cancel  context.CancelFunc
	onClose func()
	once    sync.Once
}

func (b *cancelOnCloseBody) Close() error {
	b.cancel()
	if b.onClose != nil {
		b.once.Do(b.onClose)
	}
	return b.ReadCloser.Close()
}

// doOn sends the request through the given entry. A transport error
// retires that entry only (a broken transport is never retried); the
// next dial then picks a healthy sibling. Errors caused by our own
// context (cancellation, deadline) do not retire the transport: a slow
// server must not burn the pool.
//
// The response-header wait is bounded by poolHeaderTimeout (5 s): doOn
// runs in a goroutine and a timer aborts a hung header wait, retiring
// the entry. Once doOn returns headers, the timeout is disarmed — the
// body stream is wrapped so closing it cancels the timeout context,
// and the timeout never fires against an established stream.
func (p *transportPool) doOn(entry *poolEntry, req *http.Request) (*http.Response, error) {
	return p.doOnWithTimeout(entry, req, poolHeaderTimeout, poolHeaderTimeoutGrace)
}

// doOnStream is doOn for the long-lived streams (download GET,
// stream-up, stream-one): the header wait gets streamHeaderTimeout
// instead of the 5 s dial bound (see the constant). The dial itself
// already returned on GotConn, so the longer bound cannot stall it.
func (p *transportPool) doOnStream(entry *poolEntry, req *http.Request) (*http.Response, error) {
	return p.doOnWithTimeout(entry, req, streamHeaderTimeout, poolHeaderTimeoutGrace)
}

// doOnWithTimeout is doOn with explicit header timeout and unwind
// grace, split out so tests can simulate a transport that ignores
// cancellation without waiting out the production 5 s + 2 s.
func (p *transportPool) doOnWithTimeout(entry *poolEntry, req *http.Request, headerTimeout, grace time.Duration) (*http.Response, error) {
	start := time.Now()
	p.mu.Lock()
	entry.inflight++
	p.mu.Unlock()
	// releaseInflight runs exactly once: on every error return below,
	// or from the response body's Close on success (so a long-lived
	// stream keeps counting against the entry for its whole life).
	releaseInflight := func() {
		p.mu.Lock()
		entry.inflight--
		p.mu.Unlock()
	}
	doCtx, cancel := context.WithCancel(req.Context())
	type doResult struct {
		resp *http.Response
		err  error
	}
	done := make(chan doResult, 1)
	go func() {
		resp, err := entry.client.Do(req.WithContext(doCtx))
		done <- doResult{resp, err}
	}()
	var result doResult
	select {
	case result = <-done:
		// Headers arrived (or Do failed fast). The timeout is disarmed
		// by wrapping the body: closing it cancels doCtx. doCtx is a
		// child of req.Context() and is also cancelled when the caller
		// cancels, so nothing leaks past the request's lifetime.
	case <-time.After(headerTimeout):
		// Header timeout: abort the hung Do and retire the entry.
		// The unwind wait is itself bounded by grace: a transport
		// that ignores context cancellation (stuck dialer) must not
		// hang doOn forever. If the grace expires, a cleanup
		// goroutine closes the late response body whenever the Do
		// eventually returns (done is buffered, so that goroutine
		// never blocks the abandoned Do).
		cancel()
		select {
		case result = <-done:
			if result.err == nil {
				result.resp.Body.Close()
			}
		case <-time.After(grace):
			go func() {
				late := <-done
				if late.err == nil && late.resp != nil && late.resp.Body != nil {
					late.resp.Body.Close()
				}
			}()
			unwindErr := req.Context().Err()
			if unwindErr == nil {
				unwindErr = E.New("xhttp: pool header timeout")
			}
			result = doResult{err: unwindErr}
		}
		duration := time.Since(start)
		if req.Context().Err() == nil {
			// The header wait timed out on our side, not a caller
			// cancellation: report it as a header timeout, not as the
			// context.Canceled the in-flight Do returns after we
			// cancel it. DialContext retries when the dial context is
			// still alive, so this is retried once on a fresh entry.
			p.mu.Lock()
			p.markBrokenLocked(entry)
			p.mu.Unlock()
			log.DebugContext(req.Context(), "xhttp: pool entry broken (header timeout), entry: ", entry.id, ", duration: ", duration)
			releaseInflight()
			return nil, E.New("xhttp: pool header timeout")
		}
		releaseInflight()
		return nil, result.err
	}
	duration := time.Since(start)
	if result.err != nil {
		cancel() // Do failed; no body to protect.
		releaseInflight()
		// REFUSED_STREAM is the server declining ONE stream (usually
		// its concurrent-stream limit), not a dead connection:
		// retiring the whole entry for it forces a cold handshake and
		// shrinks the pool exactly when streams are contended. The
		// caller retries the request on a sibling entry.
		if req.Context().Err() == nil && !isRefusedStreamError(result.err) {
			p.mu.Lock()
			p.markBrokenLocked(entry)
			p.mu.Unlock()
			log.DebugContext(req.Context(), "xhttp: pool entry broken, entry: ", entry.id, ", duration: ", duration, ", err: ", result.err)
		}
		return nil, result.err
	}
	p.mu.Lock()
	entry.lastUsed = time.Now()
	entry.warm = true
	p.mu.Unlock()
	log.DebugContext(req.Context(), "xhttp: pool Do finish, entry: ", entry.id, ", duration: ", duration)
	result.resp.Body = &cancelOnCloseBody{ReadCloser: result.resp.Body, cancel: cancel, onClose: releaseInflight}
	return result.resp, nil
}

// isRefusedStreamError reports whether err is an HTTP/2 REFUSED_STREAM
// (x/net/http2 surfaces it as a StreamError whose text carries the code
// name; the stdlib transport wraps it, so match on the text).
func isRefusedStreamError(err error) bool {
	return err != nil && strings.Contains(err.Error(), "REFUSED_STREAM")
}

// markBrokenLocked retires an entry so it is never handed out again. The
// caller must hold p.mu.
func (p *transportPool) markBrokenLocked(entry *poolEntry) {
	entry.broken = true
}

// Do sends the request through a pooled transport and returns the entry
// it used, so the caller can retire exactly that entry when a body read
// later fails (see conn.go onTransportError). The entry is non-nil
// whenever a transport was picked, even when Do itself failed; it is
// nil only when the outbound ctx is done.
func (p *transportPool) Do(req *http.Request) (*http.Response, *poolEntry, error) {
	return p.DoWithHeaderTimeout(req, poolHeaderTimeout)
}

// DoWithHeaderTimeout is Do with an explicit response-header timeout,
// for requests whose headers legitimately arrive late (packet-up
// upload POSTs: the server answers only after consuming the packet).
func (p *transportPool) DoWithHeaderTimeout(req *http.Request, headerTimeout time.Duration) (*http.Response, *poolEntry, error) {
	entry, fresh := p.pickEntry()
	if entry == nil {
		return nil, nil, E.New("xhttp: transport pool closed or exhausted")
	}
	log.DebugContext(req.Context(), "xhttp: pool Do start, entry: ", entry.id, ", fresh: ", fresh)
	resp, err := p.doOnWithTimeout(entry, req, headerTimeout, poolHeaderTimeoutGrace)
	return resp, entry, err
}

// CloseIdleConnections releases idle connections on every pooled
// transport. The entries stay in the pool but are no longer warm —
// their connections are gone, so claiming warm would make pick()
// prefer a dead entry and slow the first dial after a network switch
// (the warm flag must not lie). A background maintainer pass re-warms
// them on the new interface.
func (p *transportPool) CloseIdleConnections() {
	p.mu.Lock()
	entries := append([]*poolEntry(nil), p.entries...)
	for _, e := range entries {
		e.warm = false
	}
	p.mu.Unlock()
	for _, e := range entries {
		closeIdleEntry(e)
	}
	p.topUpAsync()
}

// Close stops the maintainer goroutine, drops every entry (clearing
// warm first, so a held entry reference never claims a connection
// that was just released) and releases idle connections. It is
// idempotent: closing an already-closed pool is a no-op.
//
// Close is a reset, not a terminal state, while the outbound ctx is
// alive: sing-box calls transport Close() on every network switch and
// keeps dialing on the SAME Client afterwards (see Client.Close), so
// the next pickEntry revives the pool with fresh entries and a fresh
// maintainer generation. The terminal signal is ctx cancellation:
// once ctx is done the maintainer exits on its own and pickEntry
// refuses to revive. That pairing is what fixes the maintainer leak
// (a pool abandoned without Close still stops probing when its
// outbound dies) without breaking network-switch recovery.
func (p *transportPool) Close() {
	p.mu.Lock()
	p.closed = true
	p.stopMaintainerLocked()
	entries := p.entries
	p.entries = nil
	for _, e := range entries {
		e.warm = false
	}
	p.mu.Unlock()
	for _, e := range entries {
		closeIdleEntry(e)
	}
}
