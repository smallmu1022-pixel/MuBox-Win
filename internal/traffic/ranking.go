package traffic

import (
	"sort"
	"strings"
)

// Unknown is the bucket name used when a connection carries no usable
// domain / process / outbound attribution.
const Unknown = "未知"

// Other is the overflow bucket: once a dimension holds
// MaxRankingBuckets keys, new keys fold into Other instead of
// growing the map (and traffic.json) without bound — a day of
// browsing can mint tens of thousands of distinct domains.
// Totals are preserved; only per-key attribution past the cap
// is merged.
const Other = "其他"

// MaxRankingBuckets caps each ranking dimension's key count
// (including Unknown/Other).
const MaxRankingBuckets = 512

// MaxTrackedConnections caps live per-connection baselines kept
// from one snapshot; excess new connections are not attributed
// (their bytes still count in the Observe totals).
const MaxTrackedConnections = 8192

// Connection is one entry of the clash_api /connections snapshot. The
// JSON tags match the kernel payload, so the caller can decode
// {"connections":[...]} straight into []Connection and hand it to
// ObserveConnections.
//
// Domain/Process/Outbound are caller overrides (not part of the kernel
// payload): when set they win over the metadata/chains derivation.
// Outbound exists because chain ordering is a kernel convention
// (chains[0] is the outbound that actually carried the connection in
// clash_api); if a future kernel reports it differently the caller can
// pin the right name per connection instead of forking this package.
type Connection struct {
	ID       string             `json:"id"`
	Upload   int64              `json:"upload"`   // cumulative bytes for this connection
	Download int64              `json:"download"` // cumulative bytes for this connection
	Chains   []string           `json:"chains"`
	Metadata ConnectionMetadata `json:"metadata"`

	Domain   string `json:"-"`
	Process  string `json:"-"`
	Outbound string `json:"-"`
}

// ConnectionMetadata is the subset of clash_api connection metadata
// used for attribution. Process/ProcessPath are only populated when
// the kernel resolves the owning process; both may be empty.
type ConnectionMetadata struct {
	Host          string `json:"host"`
	DestinationIP string `json:"destinationIP"`
	Process       string `json:"process"`
	ProcessPath   string `json:"processPath"`
}

// domainName resolves the ranking key for the domain dimension: the
// sniffed/requested host, else the destination IP, else Unknown.
func (c Connection) domainName() string {
	if s := strings.TrimSpace(c.Domain); s != "" {
		return strings.ToLower(s)
	}
	host := strings.TrimSpace(c.Metadata.Host)
	// clash_api hosts normally carry no port; strip one defensively
	// (but keep bare IPv6 literals, which contain several colons).
	if i := strings.LastIndex(host, ":"); i > 0 && strings.Count(host, ":") == 1 {
		host = host[:i]
	}
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if host != "" {
		return host
	}
	if ip := strings.TrimSpace(c.Metadata.DestinationIP); ip != "" {
		return ip
	}
	return Unknown
}

// processName resolves the ranking key for the process dimension: the
// process name, else the base name of its path (Windows or POSIX
// separators), else Unknown.
func (c Connection) processName() string {
	if s := strings.TrimSpace(c.Process); s != "" {
		return s
	}
	if s := strings.TrimSpace(c.Metadata.Process); s != "" {
		return s
	}
	p := strings.TrimSpace(c.Metadata.ProcessPath)
	if p != "" {
		if i := strings.LastIndexAny(p, `\/`); i >= 0 {
			p = p[i+1:]
		}
		if p != "" {
			return p
		}
	}
	return Unknown
}

// outboundName resolves the ranking key for the outbound dimension:
// the caller override, else chains[0] (the outbound that carried the
// connection), else Unknown.
func (c Connection) outboundName() string {
	if s := strings.TrimSpace(c.Outbound); s != "" {
		return s
	}
	for _, ch := range c.Chains {
		if s := strings.TrimSpace(ch); s != "" {
			return s
		}
	}
	return Unknown
}

// Bucket is the accumulated today-traffic for one ranking key.
type Bucket struct {
	Upload   int64 `json:"upload"`
	Download int64 `json:"download"`
}

// Total is Upload+Download, the ranking sort key.
func (b Bucket) Total() int64 { return b.Upload + b.Download }

// Entry is one row of a ranking.
type Entry struct {
	Name     string `json:"name"`
	Upload   int64  `json:"upload"`
	Download int64  `json:"download"`
	Total    int64  `json:"total"`
}

// Dimension selects which attribution a ranking is grouped by.
type Dimension int

const (
	ByDomain Dimension = iota
	ByProcess
	ByOutbound
)

// Rankings bundles the three dimensions for one UI refresh.
type Rankings struct {
	Domains   []Entry `json:"domains"`
	Processes []Entry `json:"processes"`
	Outbounds []Entry `json:"outbounds"`
}

// connBaseline is the last cumulative counters seen for one live
// connection, plus the attribution captured when it was first seen
// (so a mid-connection chain change cannot split its bytes across
// buckets inconsistently with its earlier deltas).
type connBaseline struct {
	up, down                  int64
	domain, process, outbound string
}

func (t *Tracker) ensureRankingMaps() {
	if t.byDomain == nil {
		t.byDomain = make(map[string]Bucket)
	}
	if t.byProcess == nil {
		t.byProcess = make(map[string]Bucket)
	}
	if t.byOutbound == nil {
		t.byOutbound = make(map[string]Bucket)
	}
	if t.connSeen == nil {
		t.connSeen = make(map[string]connBaseline)
	}
}

// clearRanking drops all buckets and per-connection baselines. Called
// on Clear and on midnight rollover; the next snapshot then only
// re-baselines live connections, so pre-clear / yesterday bytes never
// come back.
func (t *Tracker) clearRanking() {
	t.byDomain = nil
	t.byProcess = nil
	t.byOutbound = nil
	t.connSeen = nil
}

func addTo(m map[string]Bucket, key string, up, down int64) {
	if _, ok := m[key]; !ok && key != Other {
		// Reserve one slot for Other itself: folding only at
		// len == cap would let Other become bucket cap+1.
		_, hasOther := m[Other]
		if len(m) >= MaxRankingBuckets || (!hasOther && len(m) >= MaxRankingBuckets-1) {
			key = Other
		}
	}
	b := m[key]
	b.Upload += up
	b.Download += down
	m[key] = b
}

// capBuckets folds an oversized loaded bucket map down to
// MaxRankingBuckets keys, keeping the largest and merging the
// rest into Other (a traffic.json written before the cap, or by
// hand, must not resurrect an unbounded map).
func capBuckets(m map[string]Bucket) map[string]Bucket {
	if len(m) <= MaxRankingBuckets {
		return m
	}
	type kv struct {
		k string
		b Bucket
	}
	all := make([]kv, 0, len(m))
	for k, b := range m {
		if k != Other {
			all = append(all, kv{k, b})
		}
	}
	sort.Slice(all, func(i, j int) bool {
		if all[i].b.Total() != all[j].b.Total() {
			return all[i].b.Total() > all[j].b.Total()
		}
		return all[i].k < all[j].k
	})
	out := make(map[string]Bucket, MaxRankingBuckets)
	keep := MaxRankingBuckets - 1 // reserve one slot for Other
	if keep > len(all) {
		keep = len(all)
	}
	for _, e := range all[:keep] {
		out[e.k] = e.b
	}
	other := m[Other]
	for _, e := range all[keep:] {
		other.Upload += e.b.Upload
		other.Download += e.b.Download
	}
	out[Other] = other
	return out
}

// ObserveConnections folds one full clash_api /connections snapshot
// into today's per-domain / per-process / per-outbound buckets.
//
// Semantics mirror Observe: the first time a connection id is seen it
// only sets a baseline — bytes it carried before this app session,
// before midnight, or before a Clear are never attributed. Later
// snapshots add only the increment since the previous snapshot, so
// re-feeding the same snapshot adds nothing. A counter going
// backwards (kernel restart reusing an id) resets the baseline
// without subtracting. Connections absent from the snapshot are
// forgotten (their final bytes between the last poll and close are
// inherently unobservable by polling; a connection that opens and
// closes entirely between two polls contributes nothing).
//
// Pass the complete snapshot, not a filtered subset: absence is read
// as "closed". Connections with an empty id are skipped (they cannot
// be deduplicated). Like Observe, this is not goroutine-safe; the
// caller serializes access.
func (t *Tracker) ObserveConnections(conns []Connection) {
	t.rollover()
	t.ensureRankingMaps()
	present := make(map[string]struct{}, len(conns))
	for _, c := range conns {
		if c.ID == "" {
			continue
		}
		present[c.ID] = struct{}{}
		up, down := c.Upload, c.Download
		if up < 0 {
			up = 0
		}
		if down < 0 {
			down = 0
		}
		base, seen := t.connSeen[c.ID]
		if !seen && len(t.connSeen) >= MaxTrackedConnections {
			continue // over cap: totals still count via Observe
		}
		if !seen {
			t.connSeen[c.ID] = connBaseline{
				up: up, down: down,
				domain: c.domainName(), process: c.processName(), outbound: c.outboundName(),
			}
			continue
		}
		var dUp, dDown int64
		if up >= base.up {
			dUp = up - base.up
		}
		if down >= base.down {
			dDown = down - base.down
		}
		if dUp > 0 || dDown > 0 {
			addTo(t.byDomain, base.domain, dUp, dDown)
			addTo(t.byProcess, base.process, dUp, dDown)
			addTo(t.byOutbound, base.outbound, dUp, dDown)
		}
		base.up, base.down = up, down
		t.connSeen[c.ID] = base
	}
	for id := range t.connSeen {
		if _, ok := present[id]; !ok {
			delete(t.connSeen, id)
		}
	}
}

// RankingBy returns one dimension sorted by Total descending (ties:
// Download descending, then Name ascending, so the order is stable
// across refreshes). topN <= 0 returns every entry. The result is a
// fresh slice and never nil. Midnight rollover is applied first, so
// yesterday's ranking never leaks into today.
func (t *Tracker) RankingBy(dim Dimension, topN int) []Entry {
	t.rollover()
	var m map[string]Bucket
	switch dim {
	case ByProcess:
		m = t.byProcess
	case ByOutbound:
		m = t.byOutbound
	default:
		m = t.byDomain
	}
	out := make([]Entry, 0, len(m))
	for name, b := range m {
		out = append(out, Entry{Name: name, Upload: b.Upload, Download: b.Download, Total: b.Total()})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Total != out[j].Total {
			return out[i].Total > out[j].Total
		}
		if out[i].Download != out[j].Download {
			return out[i].Download > out[j].Download
		}
		return out[i].Name < out[j].Name
	})
	if topN > 0 && len(out) > topN {
		out = out[:topN]
	}
	return out
}

// Ranking returns all three dimensions at once, each truncated to
// topN entries (topN <= 0 means no truncation).
func (t *Tracker) Ranking(topN int) Rankings {
	return Rankings{
		Domains:   t.RankingBy(ByDomain, topN),
		Processes: t.RankingBy(ByProcess, topN),
		Outbounds: t.RankingBy(ByOutbound, topN),
	}
}
