package traffic

import (
	"encoding/json"
	"testing"
	"time"
)

func conn(id string, up, down int64, host, process, outbound string) Connection {
	return Connection{
		ID: id, Upload: up, Download: down,
		Chains:   []string{outbound, "PROXY"},
		Metadata: ConnectionMetadata{Host: host, Process: process},
	}
}

func TestRankingIncrementsAndDedup(t *testing.T) {
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.Local)
	tr := NewWithClock(func() time.Time { return now })
	snap1 := []Connection{
		conn("a", 1000, 5000, "Example.COM", "chrome.exe", "node-uk"),
		conn("b", 0, 0, "video.example.com", "chrome.exe", "node-uk"),
		conn("c", 100, 100, "api.example.com", "telegram.exe", "direct"),
	}
	tr.ObserveConnections(snap1) // first sight: baselines only
	if r := tr.Ranking(0); len(r.Domains) != 0 || len(r.Processes) != 0 || len(r.Outbounds) != 0 {
		t.Fatalf("first sight must only baseline: %+v", r)
	}
	snap2 := []Connection{
		conn("a", 1300, 9000, "example.com", "chrome.exe", "node-uk"),       // +300/+4000
		conn("b", 200, 20000, "video.example.com", "chrome.exe", "node-uk"), // +200/+20000
		conn("c", 100, 100, "api.example.com", "telegram.exe", "direct"),    // no change
	}
	tr.ObserveConnections(snap2)
	tr.ObserveConnections(snap2) // same snapshot again: dedup, adds nothing

	r := tr.Ranking(0)
	if len(r.Domains) != 2 || r.Domains[0].Name != "video.example.com" || r.Domains[0].Total != 20200 ||
		r.Domains[1].Name != "example.com" || r.Domains[1].Upload != 300 || r.Domains[1].Download != 4000 {
		t.Fatalf("domain ranking wrong: %+v", r.Domains)
	}
	if len(r.Processes) != 1 || r.Processes[0].Name != "chrome.exe" || r.Processes[0].Total != 24500 {
		t.Fatalf("process ranking wrong: %+v", r.Processes)
	}
	if len(r.Outbounds) != 1 || r.Outbounds[0].Name != "node-uk" || r.Outbounds[0].Total != 24500 {
		t.Fatalf("outbound ranking wrong: %+v", r.Outbounds)
	}
	// topN truncation + RankingBy.
	if top := tr.RankingBy(ByDomain, 1); len(top) != 1 || top[0].Name != "video.example.com" {
		t.Fatalf("topN wrong: %+v", top)
	}
	if all := tr.Ranking(1); len(all.Domains) != 1 {
		t.Fatalf("Ranking topN wrong: %+v", all)
	}
}

func TestRankingClosedAndReusedID(t *testing.T) {
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.Local)
	tr := NewWithClock(func() time.Time { return now })
	tr.ObserveConnections([]Connection{conn("a", 0, 0, "x.com", "p.exe", "n1")})
	tr.ObserveConnections([]Connection{conn("a", 10, 90, "x.com", "p.exe", "n1")})
	// Connection closes (absent): forgotten. Same id reappearing with
	// fresh counters re-baselines instead of double-counting.
	tr.ObserveConnections(nil)
	tr.ObserveConnections([]Connection{conn("a", 500, 500, "x.com", "p.exe", "n1")})
	tr.ObserveConnections([]Connection{conn("a", 550, 700, "x.com", "p.exe", "n1")})
	// Counter going backwards on a live id: reset, no subtract.
	tr.ObserveConnections([]Connection{conn("a", 5, 5, "x.com", "p.exe", "n1")})
	tr.ObserveConnections([]Connection{conn("a", 15, 25, "x.com", "p.exe", "n1")})
	// Empty id is skipped entirely.
	tr.ObserveConnections([]Connection{conn("", 9999, 9999, "y.com", "p.exe", "n1")})

	d := tr.RankingBy(ByDomain, 0)
	if len(d) != 1 || d[0].Upload != 10+50+10 || d[0].Download != 90+200+20 {
		t.Fatalf("closed/reused handling wrong: %+v", d)
	}
}

func TestRankingAttributionFallbacks(t *testing.T) {
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.Local)
	tr := NewWithClock(func() time.Time { return now })
	mk := func(up, down int64) []Connection {
		return []Connection{
			{ID: "ip", Upload: up, Download: down, Metadata: ConnectionMetadata{DestinationIP: "203.0.113.7", ProcessPath: `C:\Apps\Foo\bar.exe`}},
			{ID: "none", Upload: up, Download: down},
			{ID: "ovr", Upload: up, Download: down, Domain: "Override.COM", Process: "o.exe", Outbound: "pinned",
				Chains: []string{"chain-first"}, Metadata: ConnectionMetadata{Host: "ignored.com", Process: "ignored.exe"}},
			{ID: "port", Upload: up, Download: down, Metadata: ConnectionMetadata{Host: "Host.Example.com.:443"}},
		}
	}
	tr.ObserveConnections(mk(0, 0))
	tr.ObserveConnections(mk(10, 10))
	r := tr.Ranking(0)
	domains := map[string]bool{}
	for _, e := range r.Domains {
		domains[e.Name] = true
	}
	for _, want := range []string{"203.0.113.7", Unknown, "override.com", "host.example.com"} {
		if !domains[want] {
			t.Fatalf("domain %q missing: %+v", want, r.Domains)
		}
	}
	procs := map[string]bool{}
	for _, e := range r.Processes {
		procs[e.Name] = true
	}
	if !procs["bar.exe"] || !procs["o.exe"] || !procs[Unknown] {
		t.Fatalf("process fallback wrong: %+v", r.Processes)
	}
	outs := map[string]bool{}
	for _, e := range r.Outbounds {
		outs[e.Name] = true
	}
	if !outs["pinned"] || !outs[Unknown] || outs["chain-first"] {
		t.Fatalf("outbound override wrong: %+v", r.Outbounds)
	}
}

func TestRankingSortTieBreak(t *testing.T) {
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.Local)
	tr := NewWithClock(func() time.Time { return now })
	base := []Connection{
		conn("1", 0, 0, "b.com", "p", "n"),
		conn("2", 0, 0, "a.com", "p", "n"),
		conn("3", 0, 0, "c.com", "p", "n"),
	}
	tr.ObserveConnections(base)
	tr.ObserveConnections([]Connection{
		conn("1", 50, 50, "b.com", "p", "n"), // total 100, down 50
		conn("2", 50, 50, "a.com", "p", "n"), // total 100, down 50 -> name asc first
		conn("3", 10, 90, "c.com", "p", "n"), // total 100, down 90 -> first
	})
	d := tr.RankingBy(ByDomain, 0)
	if len(d) != 3 || d[0].Name != "c.com" || d[1].Name != "a.com" || d[2].Name != "b.com" {
		t.Fatalf("tie-break wrong: %+v", d)
	}
}

func TestRankingMidnightAndClear(t *testing.T) {
	now := time.Date(2026, 12, 23, 23, 59, 0, 0, time.Local)
	tr := NewWithClock(func() time.Time { return now })
	tr.ObserveConnections([]Connection{conn("a", 0, 0, "x.com", "p", "n")})
	tr.ObserveConnections([]Connection{conn("a", 100, 100, "x.com", "p", "n")})
	if len(tr.RankingBy(ByDomain, 0)) != 1 {
		t.Fatal("pre-midnight ranking missing")
	}
	now = time.Date(2026, 12, 24, 0, 1, 0, 0, time.Local)
	if d := tr.RankingBy(ByDomain, 0); len(d) != 0 {
		t.Fatalf("midnight must clear ranking: %+v", d)
	}
	// Still-live connection re-baselines; yesterday's bytes stay gone.
	tr.ObserveConnections([]Connection{conn("a", 100, 100, "x.com", "p", "n")})
	tr.ObserveConnections([]Connection{conn("a", 130, 180, "x.com", "p", "n")})
	if d := tr.RankingBy(ByDomain, 0); len(d) != 1 || d[0].Total != 110 {
		t.Fatalf("new-day ranking wrong: %+v", d)
	}
	// Clear: buckets gone, live connection re-baselines.
	tr.Clear()
	if d := tr.RankingBy(ByDomain, 0); len(d) != 0 {
		t.Fatalf("clear must empty ranking: %+v", d)
	}
	tr.ObserveConnections([]Connection{conn("a", 130, 180, "x.com", "p", "n")})
	tr.ObserveConnections([]Connection{conn("a", 140, 200, "x.com", "p", "n")})
	if d := tr.RankingBy(ByDomain, 0); len(d) != 1 || d[0].Upload != 10 || d[0].Download != 20 {
		t.Fatalf("post-clear ranking wrong: %+v", d)
	}
}

func TestRankingPersistenceAndOldFormat(t *testing.T) {
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.Local)
	tr := NewWithClock(func() time.Time { return now })
	tr.Observe(0, 0)
	tr.Observe(500, 1500)
	tr.ObserveConnections([]Connection{conn("a", 0, 0, "x.com", "p.exe", "n1")})
	tr.ObserveConnections([]Connection{conn("a", 500, 1500, "x.com", "p.exe", "n1")})
	raw, err := tr.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	// Round-trip into a fresh tracker (app restart).
	tr2 := NewWithClock(func() time.Time { return now })
	if err := tr2.Unmarshal(raw); err != nil {
		t.Fatal(err)
	}
	if up, down := tr2.Today(); up != 500 || down != 1500 {
		t.Fatalf("restored totals wrong: %d %d", up, down)
	}
	if d := tr2.RankingBy(ByDomain, 0); len(d) != 1 || d[0].Total != 2000 {
		t.Fatalf("restored ranking wrong: %+v", d)
	}
	// Live connection after restart re-baselines: no double count.
	tr2.ObserveConnections([]Connection{conn("a", 500, 1500, "x.com", "p.exe", "n1")})
	tr2.ObserveConnections([]Connection{conn("a", 600, 2000, "x.com", "p.exe", "n1")})
	if d := tr2.RankingBy(ByDomain, 0); len(d) != 1 || d[0].Upload != 600 || d[0].Download != 2000 {
		t.Fatalf("post-restart ranking wrong: %+v", d)
	}

	// Old format (pre-ranking) loads with empty rankings, and a
	// tracker with no ranking marshals back to the old shape.
	tr3 := NewWithClock(func() time.Time { return now })
	if err := tr3.Unmarshal([]byte(`{"day":"2026-12-23","upload":7,"download":8}`)); err != nil {
		t.Fatal(err)
	}
	if up, down := tr3.Today(); up != 7 || down != 8 {
		t.Fatalf("old-format totals wrong: %d %d", up, down)
	}
	if r := tr3.Ranking(0); len(r.Domains) != 0 || r.Domains == nil {
		t.Fatalf("old-format ranking must be empty non-nil: %+v", r)
	}
	raw3, err := tr3.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if string(raw3) != `{"day":"2026-12-23","upload":7,"download":8}` {
		t.Fatalf("no-ranking marshal must match old format: %s", raw3)
	}

	// Stale day with buckets: everything cleared on load.
	stale, _ := json.Marshal(map[string]any{
		"day": "2026-12-22", "upload": 1, "download": 2,
		"domains": map[string]Bucket{"x.com": {Upload: 1, Download: 2}},
	})
	tr4 := NewWithClock(func() time.Time { return now })
	if err := tr4.Unmarshal(stale); err != nil {
		t.Fatal(err)
	}
	if up, down := tr4.Today(); up != 0 || down != 0 || len(tr4.RankingBy(ByDomain, 0)) != 0 {
		t.Fatalf("stale day must clear totals+ranking: %d %d %+v", up, down, tr4.Ranking(0))
	}
}

func TestConnectionDecodesClashPayload(t *testing.T) {
	// The exact shape clash_api /connections returns; the caller
	// decodes it straight into []Connection.
	payload := []byte(`{"uploadTotal":100,"downloadTotal":200,"connections":[
		{"id":"abc","metadata":{"host":"example.com","destinationIP":"203.0.113.7","processPath":"C:\\Apps\\chrome.exe"},
		 "upload":10,"download":20,"chains":["node-uk","PROXY"],"rule":"MATCH"}]}`)
	var body struct {
		Connections []Connection `json:"connections"`
	}
	if err := json.Unmarshal(payload, &body); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.Local)
	tr := NewWithClock(func() time.Time { return now })
	tr.ObserveConnections(body.Connections)
	body.Connections[0].Upload, body.Connections[0].Download = 60, 220
	tr.ObserveConnections(body.Connections)
	r := tr.Ranking(0)
	if len(r.Domains) != 1 || r.Domains[0].Name != "example.com" || r.Domains[0].Total != 250 ||
		len(r.Processes) != 1 || r.Processes[0].Name != "chrome.exe" ||
		len(r.Outbounds) != 1 || r.Outbounds[0].Name != "node-uk" {
		t.Fatalf("clash payload attribution wrong: %+v", r)
	}
}

// Bucket cap: distinct domains past MaxRankingBuckets fold into
// Other with totals preserved; loaded oversized maps are capped.
func TestRankingBucketCap(t *testing.T) {
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.Local)
	tr := NewWithClock(func() time.Time { return now })
	total := MaxRankingBuckets + 50
	var snap []Connection
	for i := 0; i < total; i++ {
		snap = append(snap, conn(string(rune('a'))+itoa(i), 0, 0,
			"host"+itoa(i)+".example", "p.exe", "proxy"))
	}
	tr.ObserveConnections(snap) // baselines
	for i := range snap {
		snap[i].Download = 100
	}
	tr.ObserveConnections(snap)
	domains := tr.RankingBy(ByDomain, 0)
	if len(domains) > MaxRankingBuckets {
		t.Fatalf("domain buckets = %d, cap %d", len(domains), MaxRankingBuckets)
	}
	var sum int64
	foundOther := false
	for _, e := range domains {
		sum += e.Total
		if e.Name == Other {
			foundOther = true
		}
	}
	if !foundOther || sum != int64(total)*100 {
		t.Fatalf("other=%v sum=%d want %d", foundOther, sum, int64(total)*100)
	}
	// Oversized persisted map is folded on load.
	big := map[string]Bucket{}
	for i := 0; i < MaxRankingBuckets+10; i++ {
		big["d"+itoa(i)] = Bucket{Download: int64(i + 1)}
	}
	data, _ := json.Marshal(map[string]any{
		"day": now.Format("2006-01-02"), "domains": big})
	tr2 := NewWithClock(func() time.Time { return now })
	if err := tr2.Unmarshal(data); err != nil {
		t.Fatal(err)
	}
	if got := len(tr2.RankingBy(ByDomain, 0)); got > MaxRankingBuckets {
		t.Fatalf("loaded buckets = %d, cap %d", got, MaxRankingBuckets)
	}
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var b []byte
	for i > 0 {
		b = append([]byte{byte('0' + i%10)}, b...)
		i /= 10
	}
	return string(b)
}
