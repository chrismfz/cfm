package webdetector

import (
	"testing"
	"time"
)

// The short window's own share: the edge's own challenge flow (the exact
// challenge page and verify, query cut) over every request of the vhost. A
// path that only looks like it (a trailing slash) is the site's.
func TestOwnFracShortWindow(t *testing.T) {
	e := NewEngine(Config{Every: time.Second, Window: 2 * time.Minute})
	ts := float64(time.Now().Unix())
	rec := func(ip, method, uri string, status int) LogRec {
		return LogRec{TS: ts, IP: ip, Host: "shop.gr", Method: method, URI: uri, Status: status, UA: "mozilla/5.0 (windows nt 10.0)"}
	}
	for i := 0; i < 6; i++ { // the site's pages
		e.ingest(rec("79.129.88.1", "get", "/product/1", 200), "raw")
	}
	e.ingest(rec("79.129.88.2", "get", "/__cfm_challenge/", 404), "raw") // not the exact location
	e.ingest(rec("79.129.88.2", "get", "/__cfm_challenge?next=%2Fproduct%2F1", 200), "raw")
	e.ingest(rec("79.129.88.2", "post", "/__cfm_verify", 302), "raw")
	e.ingest(rec("79.129.88.3", "get", "/__cfm_challenge", 200), "raw")

	e.mu.Lock()
	m := e.snapshotMiniLocked(time.Now(), false, nil)["shop.gr"]
	e.mu.Unlock()
	if want := 3.0 / 10; m.OwnFrac != want {
		t.Fatalf("OwnFrac = %.3f, want %.3f", m.OwnFrac, want)
	}
}

// Pooled over the long window's horizon like the exempt share, and rendered
// as a rounded percent.
func TestOwnFracLongWindowPooled(t *testing.T) {
	lw := NewLongWindow(10*time.Minute, time.Minute, NewScorer())
	now := time.Now()
	// Slot 1: 300 requests, 180 of them the challenge flow.
	lw.Tick(now, map[string]MiniMetrics{"armed.gr": {RPSTotal: 5, OwnFrac: 0.6}})
	// Slot 2: 120 requests, none.
	lw.Tick(now.Add(time.Minute), map[string]MiniMetrics{"armed.gr": {RPSTotal: 2}})
	row, ok := lw.OneFromCache(lw.SumAll(), "armed.gr")
	if !ok {
		t.Fatal("no row")
	}
	if want := 180.0 / 420; row.OwnFrac < want-0.001 || row.OwnFrac > want+0.001 {
		t.Fatalf("own %.4f, want %.4f (pooled)", row.OwnFrac, want)
	}
	if got := ownShareField(row); got != " own=43 score_no_own=0.00 uniq_no_own=0" {
		t.Fatalf("render %q", got)
	}
	if !row.OwnKnown {
		t.Fatal("OwnKnown false on a row with requests")
	}
	// No row, or a row that summed nothing: not reported, never a zero.
	if got := ownShareField(SuspiciousRow{Host: "gone.gr"}); got != " own=- score_no_own=- uniq_no_own=-" {
		t.Fatalf("unknown %q", got)
	}
	if got := ownShareField(SuspiciousRow{OwnKnown: true}); got != " own=0 score_no_own=- uniq_no_own=-" {
		t.Fatalf("measured zero %q", got)
	}
	one, _ := lw.One("armed.gr")
	if one.OwnFrac != row.OwnFrac {
		t.Fatalf("One %.4f vs OneFromCache %.4f", one.OwnFrac, row.OwnFrac)
	}
}
