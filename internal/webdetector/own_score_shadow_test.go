package webdetector

import (
	"math"
	"strconv"
	"testing"
	"time"
)

// The short window's NoOwn equals the metrics of the same traffic without
// the own requests: an engine that saw the site's requests plus the
// challenge flow reads, without it, what an engine that saw only the site's
// requests reads.
func TestMiniNoOwnEqualsTheSiteAlone(t *testing.T) {
	ts := float64(time.Now().Unix())
	rec := func(ip, method, uri string, status int, ua string, bytes int64) LogRec {
		return LogRec{TS: ts, IP: ip, Host: "shop.gr", Method: method, URI: uri, Status: status, UA: ua, Bytes: bytes}
	}
	const browser = "mozilla/5.0 (windows nt 10.0; win64; x64) chrome/146.0"
	site := []LogRec{
		rec("79.129.88.1", "get", "/product/1", 200, browser, 5000),
		rec("79.129.88.1", "get", "/product/2", 200, browser, 5000),
		rec("79.129.88.1", "post", "/cart", 302, browser, 300),
		rec("79.129.88.4", "get", "/wp-login.php", 404, "curl/8.0", 100),
		rec("79.129.88.5", "get", "/", 200, "googlebot/2.1", 9000),
		rec("79.129.88.2", "get", "/product/1", 200, browser, 5000),
		rec("79.129.88.6", "post", "/wp-login.php", 401, browser, 100),
		rec("79.129.88.6", "get", "/slow", 504, browser, 100),
		rec("79.129.88.7", "get", "/err", 502, browser, 100),
		rec("79.129.88.7", "get", "/gone", 499, browser, 0),
	}
	own := []LogRec{
		// the challenged clients: page, verify (303 / 403), and one client
		// that sent nothing else
		rec("79.129.88.2", "get", "/__cfm_challenge?next=%2Fproduct%2F1", 403, browser, 4000),
		rec("79.129.88.2", "post", "/__cfm_verify", 303, browser, 200),
		rec("203.0.113.9", "get", "/__cfm_challenge", 403, "mozilla/5.0 (x11; linux x86_64) farm", 4000),
		rec("203.0.113.9", "post", "/__cfm_verify", 403, "mozilla/5.0 (x11; linux x86_64) farm", 200),
		rec("203.0.113.10", "post", "/__cfm_verify?x=1", 403, "googlebot/2.1", 200),
		rec("79.129.88.7", "get", "/__cfm_challenge", 502, browser, 100),
	}
	mk := func(recs ...[]LogRec) MiniMetrics {
		e := NewEngine(Config{Every: time.Second, Window: 2 * time.Minute})
		for _, rs := range recs {
			for _, r := range rs {
				e.ingest(r, "raw")
			}
		}
		e.mu.Lock()
		defer e.mu.Unlock()
		return e.snapshotMiniLocked(time.Now(), true, nil)["shop.gr"]
	}
	alone := mk(site)
	both := mk(site, own)
	// Not built when not asked for (TopShort's snapshot).
	{
		e := NewEngine(Config{Every: time.Second, Window: 2 * time.Minute})
		for _, r := range append(append([]LogRec{}, site...), own...) {
			e.ingest(r, "raw")
		}
		e.mu.Lock()
		m := e.snapshotMiniLocked(time.Now(), false, nil)["shop.gr"]
		e.mu.Unlock()
		if m.NoOwn != nil {
			t.Fatal("NoOwn built without noOwn")
		}
	}
	if both.NoOwn == nil {
		t.Fatal("no NoOwn")
	}
	if both.OwnFrac == 0 || both.RPSTotal == alone.RPSTotal {
		t.Fatalf("setup: the own requests did not count (own %.2f)", both.OwnFrac)
	}
	x := *both.NoOwn
	a := alone
	a.NoOwn, x.NoOwn = nil, nil
	a.BotRatioNC, a.ExemptFrac, a.OwnFrac = 0, 0, 0
	if !sameMini(a, x) {
		t.Fatalf("NoOwn differs from the site alone:\n got %+v\nwant %+v", x, a)
	}
	// No own request: nil (the long window sums the row's own metrics).
	if alone.NoOwn != nil {
		t.Fatalf("no own requests: NoOwn %+v", alone.NoOwn)
	}
	// Only own requests: nothing left, nil.
	if m := mk(own); m.NoOwn != nil {
		t.Fatalf("only own requests: NoOwn %+v", m.NoOwn)
	}
}

func sameMini(a, b MiniMetrics) bool {
	f := func(x, y float64) bool { return math.Abs(x-y) < 1e-9 }
	return f(a.RPSTotal, b.RPSTotal) && f(a.RPS2xx, b.RPS2xx) && f(a.RPS3xx, b.RPS3xx) && f(a.RPS4xx, b.RPS4xx) && f(a.RPS5xx, b.RPS5xx) &&
		f(a.RPS50x, b.RPS50x) && f(a.RPS504, b.RPS504) && f(a.RPS401, b.RPS401) && f(a.RPS403, b.RPS403) &&
		f(a.RPS404, b.RPS404) && f(a.RPS499, b.RPS499) && f(a.ErrRatio, b.ErrRatio) && f(a.Auth401Ratio, b.Auth401Ratio) &&
		a.UniqueIPs == b.UniqueIPs && f(a.MedianPerIPRPS, b.MedianPerIPRPS) && f(a.BytesRPS, b.BytesRPS) &&
		a.HotIPs == b.HotIPs && f(a.BotRatio, b.BotRatio) && f(a.PathDiversity, b.PathDiversity) &&
		f(a.UADiversity, b.UADiversity) && f(a.PostRatio, b.PostRatio)
}

// The long window sums NoOwn per slot like the live bucket and scores it
// with the same scorer: a row's score_no_own is the score of the horizon
// without the own requests; "-" when no tick carried one.
func TestScoreNoOwnLongWindow(t *testing.T) {
	site := MiniMetrics{RPSTotal: 2, RPS4xx: 0.1, ErrRatio: 0.05, UniqueIPs: 40, BotRatio: 0.1, PathDiversity: 0.3, UADiversity: 0.1, PostRatio: 0.02}
	armed := MiniMetrics{RPSTotal: 6, RPS4xx: 2.5, RPS403: 2.4, ErrRatio: 0.45, UniqueIPs: 400, BotRatio: 0.04, PathDiversity: 0.1, UADiversity: 0.2, PostRatio: 0.33, OwnFrac: 0.66}
	cp := site
	armed.NoOwn = &cp

	ref := NewLongWindow(10*time.Minute, time.Minute, NewScorer())
	lw := NewLongWindow(10*time.Minute, time.Minute, NewScorer())
	now := time.Now()
	for i := 0; i < 3; i++ {
		at := now.Add(time.Duration(i) * time.Minute)
		ref.Tick(at, map[string]MiniMetrics{"armed.gr": site})
		lw.Tick(at, map[string]MiniMetrics{"armed.gr": armed})
	}
	want, _ := ref.One("armed.gr")
	row, ok := lw.OneFromCache(lw.SumAll(), "armed.gr")
	if !ok || !row.NoOwnKnown {
		t.Fatalf("row %v known %v", ok, row.NoOwnKnown)
	}
	if row.ScoreNoOwn != want.Score {
		t.Fatalf("score_no_own %.4f, want the site's own score %.4f", row.ScoreNoOwn, want.Score)
	}
	if row.Score <= row.ScoreNoOwn {
		t.Fatalf("setup: the own flow did not raise the live score (%.2f vs %.2f)", row.Score, row.ScoreNoOwn)
	}
	for name, r := range map[string]SuspiciousRow{"One": func() SuspiciousRow { r, _ := lw.One("armed.gr"); return r }()} {
		if r.ScoreNoOwn != row.ScoreNoOwn || !r.NoOwnKnown {
			t.Errorf("%s: %.4f", name, r.ScoreNoOwn)
		}
	}
	top := lw.SuspiciousTop(10, 0)
	if len(top) != 1 || top[0].ScoreNoOwn != row.ScoreNoOwn {
		t.Fatalf("SuspiciousTop: %+v", top)
	}
	if row.UniqNoOwn != site.UniqueIPs {
		t.Fatalf("uniq_no_own %d, want %d", row.UniqNoOwn, site.UniqueIPs)
	}
	if got, w := ownShareField(row), " own=66 score_no_own="+strconv.FormatFloat(want.Score, 'f', 2, 64)+" uniq_no_own=40"; got != w {
		t.Fatalf("render %q, want %q", got, w)
	}
	// Only own requests (OwnFrac 1, no NoOwn): not reported.
	old := NewLongWindow(10*time.Minute, time.Minute, NewScorer())
	old.Tick(now, map[string]MiniMetrics{"armed.gr": {RPSTotal: 5, OwnFrac: 1}})
	if r, _ := old.One("armed.gr"); r.NoOwnKnown || ownShareField(r) != " own=100 score_no_own=- uniq_no_own=-" {
		t.Fatalf("only own: known %v %q", r.NoOwnKnown, ownShareField(r))
	}
	// No own request (OwnFrac 0, no NoOwn): the live metrics.
	plain := NewLongWindow(10*time.Minute, time.Minute, NewScorer())
	plain.Tick(now, map[string]MiniMetrics{"armed.gr": site})
	if r, _ := plain.One("armed.gr"); !r.NoOwnKnown || r.ScoreNoOwn != r.Score || r.UniqNoOwn != r.UniqueIPs {
		t.Fatalf("no own: %+v", r)
	}
	// Summing does not alias the slot's bucket: a second SumAll reads the same.
	if r2, _ := lw.OneFromCache(lw.SumAll(), "armed.gr"); r2.ScoreNoOwn != row.ScoreNoOwn {
		t.Fatal("SumAll changed the slots")
	}
}

// An exempt client (the uniqIP exemption) whose own requests are exempt too: leaving its own requests
// out leaves its exempt ones out with them, so the address count without the
// own requests equals the site alone.
func TestMiniNoOwnExemptClient(t *testing.T) {
	in := miniInputs{tot: 6, c2: 6, winSec: 1,
		ipCounts:     map[string]int{"A": 5, "B": 1},
		exemptCounts: map[string]int{"A": 3},
		uaCounts:     map[string]int{"ua": 6}, uniquePaths: 3}
	own := &ownTally{}
	for i := 0; i < 3; i++ {
		own.note(200, "get", "A", "/__cfm_challenge", 0, true)
	}
	m := miniNoOwn(in, own, 3, map[string]int{"ua": 3})
	// A: 2 site requests, 0 of them exempt; B: 1. Both count.
	if m == nil || m.UniqueIPs != 2 {
		t.Fatalf("UniqueIPs %v", m)
	}
	// Not exempt own requests: A's 3 exempt site requests cover its 2 left.
	own2 := &ownTally{}
	for i := 0; i < 3; i++ {
		own2.note(200, "get", "A", "/__cfm_challenge", 0, false)
	}
	if m := miniNoOwn(in, own2, 3, nil); m.UniqueIPs != 1 {
		t.Fatalf("UniqueIPs %d, want 1 (A exempt)", m.UniqueIPs)
	}
}
