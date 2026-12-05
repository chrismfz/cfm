package webdetector

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func newPostSolveEngine(on bool) *Engine {
	return NewEngine(Config{
		Every:                time.Second * 5,
		Window:               2 * time.Minute,
		AbuseShadow:          on,
		AbuseShadowPostSolve: on,
	})
}

func psRec(at time.Time, ip, host, uri, ref, up string, status int) LogRec {
	return LogRec{TS: float64(at.UnixNano()) / 1e9, IP: ip, Host: host, Method: "get", URI: uri,
		Ref: ref, Status: status, UpstreamName: up, Upstream: true, UA: "mozilla/5.0"}
}

// The two shapes the signal exists for: the 2026-11-28 farm (one page twice,
// its static, no referer, gone in seconds) and a reader (several pages, each
// with a same-host referer, minutes long).
func TestPostSolveFarmVersusReader(t *testing.T) {
	e := newPostSolveEngine(true)
	t0 := time.Unix(1795893000, 0)
	host := "www.mathematica.gr"
	e.postSolve.start(ChallengeSolve{IP: "79.196.35.46", Host: host, TLSFP: "c28caa00", CountryISO: "DE",
		V2Grain: "vhost", HumanityScored: true, DevNets: 31, DevNetsKnown: true}, t0)
	e.postSolve.start(ChallengeSolve{IP: "89.210.68.173", Host: host, TLSFP: "1f24b650", CountryISO: "GR",
		HumanityScored: true, HumanityScore: 0}, t0)

	farm := []LogRec{
		// The verify POST that made the solve is logged after it: not counted.
		psRec(t0.Add(50*time.Millisecond), "79.196.35.46", host, "/__cfm_verify?next=%2Fforum", "", "cfm_apache", 303),
		psRec(t0.Add(1*time.Second), "79.196.35.46", host, "/favicon.ico", "", "cfm_apache_static", 200),
		psRec(t0.Add(1*time.Second), "79.196.35.46", host, "/forum/memberlist.php?mode=viewprofile&u=20376", "", "cfm_apache", 403),
		psRec(t0.Add(2*time.Second), "79.196.35.46", host, "/forum/memberlist.php?mode=viewprofile&u=20376", "", "cfm_apache", 403),
		psRec(t0.Add(3*time.Second), "79.196.35.46", host, "/forum/styles/x.css", "https://www.mathematica.gr/forum/memberlist.php", "cfm_apache_static", 200),
		psRec(t0.Add(4*time.Second), "79.196.35.46", host, "/forum/x.js", "", "cfm_apache_static", 200),
	}
	reader := []LogRec{
		psRec(t0.Add(2*time.Second), "89.210.68.173", host, "/forum/app.php/portal", "", "cfm_apache", 200),
		psRec(t0.Add(40*time.Second), "89.210.68.173", host, "/forum/viewtopic.php?t=1", "https://www.mathematica.gr/forum/app.php/portal", "cfm_apache", 200),
		psRec(t0.Add(90*time.Second), "89.210.68.173", host, "/forum/viewtopic.php?t=2", "https://www.mathematica.gr/forum/viewtopic.php?t=1", "cfm_apache", 200),
		psRec(t0.Add(91*time.Second), "89.210.68.173", host, "/forum/img.png", "https://www.mathematica.gr/forum/viewtopic.php?t=2", "cfm_apache_static", 200),
		psRec(t0.Add(100*time.Second), "89.210.68.173", host, "/__cfm_challenge?next=%2F", "", "cfm_apache", 200),
		psRec(t0.Add(120*time.Second), "89.210.68.173", host, "/forum/search.php", "https://www.google.com/", "cfm_challenge", 302),
		psRec(t0.Add(130*time.Second), "89.210.68.173", host, "/forum/ucp.php", "https://www.google.com/", "cfm_apache", 502),
		// At the window's end: counted; past it: not.
		psRec(t0.Add(postSolveWindow), "89.210.68.173", host, "/forum/faq.php", "", "cfm_apache", 200),
		psRec(t0.Add(postSolveWindow+time.Second), "89.210.68.173", host, "/forum/viewtopic.php?t=3", "", "cfm_apache", 200),
		// Another host: not this entry.
		psRec(t0.Add(3*time.Second), "89.210.68.173", "other.gr", "/", "", "cfm_apache", 200),
	}
	for _, r := range append(farm, reader...) {
		e.ingest(r, "raw")
	}

	// The log has passed the window's end (the reader's t0+window+1s line).
	lines, dropped := e.postSolve.due(t0.Add(time.Second), nil)
	if len(lines) != 2 || dropped != 0 || strings.Contains(strings.Join(lines, " "), "partial") {
		t.Fatalf("lines=%d dropped=%d, want 2 complete, 0: %v", len(lines), dropped, lines)
	}
	got := map[string]string{}
	for _, l := range lines {
		if strings.Contains(l, "ip=79.196.35.46") {
			got["farm"] = l
		} else {
			got["reader"] = l
		}
	}
	wantFarm := "[abuse-shadow] signal=post_solve host=www.mathematica.gr ip=79.196.35.46 fp=c28caa00 cc=DE v2=vhost hs=0 window=5m0s reqs=5 pages=2 distinct=1 assets=3 ref_same=0 ref_other=0 ref_none=2 s4xx=2 s5xx=0 rechallenged=0 first_s=1 last_s=4 dev_nets=31"
	if got["farm"] != wantFarm {
		t.Errorf("farm line:\n got  %s\n want %s", got["farm"], wantFarm)
	}
	for _, sub := range []string{" fp=1f24b650 cc=GR v2=- hs=0 ", " reqs=7 pages=5 distinct=4 assets=1 ", " ref_same=2 ref_other=1 ref_none=2 ", " s4xx=0 s5xx=1 ", " rechallenged=1 ", " first_s=2 last_s=300"} {
		if !strings.Contains(got["reader"], sub) {
			t.Errorf("reader line %q lacks %q", got["reader"], sub)
		}
	}
	if strings.Contains(got["reader"], "dev_nets=") {
		t.Errorf("unknown readings rendered: %q", got["reader"])
	}
	// Written once: the entries are gone.
	if lines, _ := e.postSolve.due(t0.Add(time.Hour), nil); len(lines) != 0 {
		t.Fatalf("written twice: %v", lines)
	}
}

func TestPostSolveNoRequestsAndReplace(t *testing.T) {
	tr := newPostSolveTracker()
	t0 := time.Unix(1795893000, 0)
	tr.start(ChallengeSolve{IP: "1.2.3.4", Host: "A.gr"}, t0)
	// A later solve by the same client on the same host replaces the entry.
	tr.start(ChallengeSolve{IP: "1.2.3.4", Host: "a.gr", TLSFP: "x"}, t0.Add(time.Minute))
	// The log reaches the first solve's window end: the replaced entry waits.
	tr.observe(psRec(t0.Add(postSolveWindow), "9.9.9.9", "a.gr", "/", "", "cfm_apache", 200), "a.gr", t0.Add(postSolveWindow))
	if lines, _ := tr.due(t0.Add(postSolveWindow), nil); len(lines) != 0 {
		t.Fatalf("the replaced entry kept the old start: %v", lines)
	}
	tr.observe(psRec(t0.Add(time.Minute+postSolveWindow), "9.9.9.9", "a.gr", "/", "", "cfm_apache", 200), "a.gr", t0.Add(time.Minute+postSolveWindow))
	lines, _ := tr.due(t0.Add(time.Minute+postSolveWindow), nil)
	if len(lines) != 1 || !strings.Contains(lines[0], " fp=x ") || !strings.Contains(lines[0], " reqs=0 ") ||
		!strings.Contains(lines[0], " first_s=- last_s=-") || !strings.Contains(lines[0], " hs=- ") {
		t.Fatalf("no-request line = %v", lines)
	}
	// No IP or host, or a panel port's solve: nothing tracked.
	tr.start(ChallengeSolve{Host: "a.gr"}, t0)
	tr.start(ChallengeSolve{IP: "1.2.3.4"}, t0)
	tr.start(ChallengeSolve{IP: "1.2.3.4", Host: "a.gr", Scope: "panel:2083"}, t0)
	if len(tr.open) != 0 {
		t.Fatalf("tracked a solve without ip/host")
	}
}

func TestPostSolveCapAndDistinct(t *testing.T) {
	tr := newPostSolveTracker()
	t0 := time.Unix(1795893000, 0)
	for i := 0; i < postSolveMaxEntries; i++ {
		tr.start(ChallengeSolve{IP: fmt.Sprintf("10.%d.%d.1", i/256, i%256), Host: "a.gr"}, t0)
	}
	tr.start(ChallengeSolve{IP: "9.9.9.9", Host: "a.gr"}, t0)
	if _, ok := tr.open[postSolveKey("9.9.9.9", "a.gr")]; ok {
		t.Fatalf("tracked past the cap")
	}
	// The distinct-path set is capped; pages still count.
	k := postSolveKey("10.0.0.1", "a.gr")
	for i := 0; i < postSolveMaxPaths+10; i++ {
		tr.observe(psRec(t0.Add(time.Second), "10.0.0.1", "a.gr", fmt.Sprintf("/p%d?x=1", i), "", "cfm_apache", 200), "a.gr", t0.Add(time.Second))
	}
	if e := tr.open[k]; e.pages != postSolveMaxPaths+10 || e.npaths != postSolveMaxPaths {
		t.Fatalf("pages=%d distinct=%d", e.pages, e.npaths)
	}
	tr.observe(psRec(t0.Add(postSolveWindow), "9.9.9.9", "a.gr", "/", "", "cfm_apache", 200), "a.gr", t0.Add(postSolveWindow))
	lines, dropped := tr.due(t0.Add(postSolveWindow), nil)
	if len(lines) != postSolveMaxEntries || dropped != 1 {
		t.Fatalf("lines=%d dropped=%d", len(lines), dropped)
	}
}

func TestRefHost(t *testing.T) {
	for ref, want := range map[string]string{
		"":                               "",
		"-":                              "",
		"https://WWW.Mathematica.gr/x?y": "www.mathematica.gr",
		"https://www.google.com/":        "www.google.com",
		"android-app://com.google.app/":  "com.google.app",
		"not a url":                      "?",
		"https://shop.gr:8443/cart":      "shop.gr",
	} {
		if got := refHost(ref); got != want {
			t.Errorf("refHost(%q) = %q, want %q", ref, got, want)
		}
	}
}

// Off (the master or the signal's own knob), nothing is tracked or written.
func TestPostSolveGates(t *testing.T) {
	t0 := time.Unix(1795893000, 0)
	for _, e := range []*Engine{newPostSolveEngine(false), NewEngine(Config{Every: 5 * time.Second, Window: time.Minute, AbuseShadow: true})} {
		e.RecordPostSolve(ChallengeSolve{IP: "1.2.3.4", Host: "a.gr"})
		e.postSolve.start(ChallengeSolve{IP: "5.6.7.8", Host: "a.gr"}, t0)
		e.ingest(psRec(t0.Add(time.Second), "5.6.7.8", "a.gr", "/", "", "cfm_apache", 200), "raw")
		if _, ok := e.postSolve.open[postSolveKey("1.2.3.4", "a.gr")]; ok {
			t.Errorf("RecordPostSolve tracked while off")
		}
		if en := e.postSolve.open[postSolveKey("5.6.7.8", "a.gr")]; en == nil || en.reqs != 0 {
			t.Errorf("ingest observed while off")
		}
	}
	// On, RecordPostSolve tracks.
	on := newPostSolveEngine(true)
	on.RecordPostSolve(ChallengeSolve{IP: "1.2.3.4", Host: "a.gr"})
	if _, ok := on.postSolve.open[postSolveKey("1.2.3.4", "a.gr")]; !ok {
		t.Errorf("RecordPostSolve did not track while on")
	}
}

// The rendered readings: hs from a no-payload solve is unknown, a capped
// dev_nets is a floor, a line the log never completed is partial=1, and a
// dropped count is a note line of its own.
func TestPostSolveLineAndEmit(t *testing.T) {
	e := newPostSolveEngine(true)
	// No log line has reached the window's end: written at the hard limit,
	// partial=1.
	t0 := time.Now().Add(-postSolveHardLimit - time.Second)
	e.postSolve.start(ChallengeSolve{IP: "1.2.3.4", Host: "a.gr", HumanityScored: true, HumanityNoPayload: true,
		DevNets: devRepeatMaxNets + 1, DevNetsCapped: true, DevNetsKnown: true, Scope: "web", V2ConfirmShadow: confirmShadowKeyOnly}, t0)
	e.postSolve.dropped = 2
	var got []string
	old := abuseShadowPostSolveLogf
	abuseShadowPostSolveLogf = func(f string, a ...interface{}) { got = append(got, fmt.Sprintf(f, a...)) }
	t.Cleanup(func() { abuseShadowPostSolveLogf = old })
	e.emitAbuseShadowPostSolve(time.Now())
	if len(got) != 2 || !strings.Contains(got[0], " hs=- ") || !strings.HasSuffix(got[0], " dev_nets=64+ v2_confirm_shadow=key_only partial=1") ||
		got[1] != "[abuse-shadow] signal=post_solve note=dropped dropped=2 max=20000" {
		t.Fatalf("emit = %v", got)
	}
	got = nil
	e.postSolve.dropped = 3
	e.emitAbuseShadowPostSolve(time.Now())
	if len(got) != 1 || got[0] != "[abuse-shadow] signal=post_solve note=dropped dropped=3 max=20000" {
		t.Fatalf("note = %v", got)
	}
	// Off, the emit writes nothing.
	got = nil
	off := newPostSolveEngine(false)
	off.postSolve.dropped = 1
	off.emitAbuseShadowPostSolve(time.Now())
	if len(got) != 0 {
		t.Fatalf("emit while off = %v", got)
	}
}

// A second-resolution log stamps a request in the solve's own second before
// it: within postSolveSlack it counts, earlier it does not. A re-challenge is
// counted even on a CFM path (the check order).
func TestPostSolveSlackAndOrder(t *testing.T) {
	tr := newPostSolveTracker()
	t0 := time.Unix(1795893000, 0).Add(700 * time.Millisecond)
	tr.start(ChallengeSolve{IP: "1.2.3.4", Host: "a.gr"}, t0)
	sec := time.Unix(1795893000, 0)
	tr.observe(psRec(sec, "1.2.3.4", "a.gr", "/page", "", "cfm_apache", 200), "a.gr", sec)
	tr.observe(psRec(t0.Add(-2*time.Second), "1.2.3.4", "a.gr", "/early", "", "cfm_apache", 200), "a.gr", t0.Add(-2*time.Second))
	tr.observe(psRec(t0.Add(time.Second), "1.2.3.4", "a.gr", "/__cfm_challenge", "", "cfm_challenge", 302), "a.gr", t0.Add(time.Second))
	e := tr.open[postSolveKey("1.2.3.4", "a.gr")]
	if e.pages != 1 || e.reqs != 2 || e.rechallenged != 1 {
		t.Fatalf("pages=%d reqs=%d rechallenged=%d, want 1 2 1", e.pages, e.reqs, e.rechallenged)
	}
	// Paths are held as hashes: a long URI costs eight bytes.
	long := "/" + strings.Repeat("x", 60000)
	tr.observe(psRec(t0.Add(2*time.Second), "1.2.3.4", "a.gr", long, "", "cfm_apache", 200), "a.gr", t0.Add(2*time.Second))
	tr.observe(psRec(t0.Add(3*time.Second), "1.2.3.4", "a.gr", long+"?q=1", "", "cfm_apache", 200), "a.gr", t0.Add(3*time.Second))
	if e.npaths != 2 {
		t.Fatalf("distinct = %d, want 2 (/page and the long path once)", e.npaths)
	}
}

// A line waits for the access log, not the wall clock: a lagging tailer
// holds it until its request times reach the window's end, and only the hard
// limit writes it short (partial=1). The challenged request a solve answered,
// logged within the slack before it, is not a re-challenge.
func TestPostSolveWaitsForTheLog(t *testing.T) {
	if postSolveHardLimit != 15*time.Minute || postSolveWindow != 5*time.Minute {
		t.Fatalf("window/hard limit changed: %v / %v", postSolveWindow, postSolveHardLimit)
	}
	tr := newPostSolveTracker()
	t0 := time.Unix(1795893000, 0)
	tr.start(ChallengeSolve{IP: "1.2.3.4", Host: "a.gr"}, t0)
	tr.observe(psRec(t0.Add(-300*time.Millisecond), "1.2.3.4", "a.gr", "/page", "", "cfm_challenge", 302), "a.gr", t0.Add(-300*time.Millisecond))
	tr.observe(psRec(t0.Add(time.Minute), "8.8.8.8", "a.gr", "/", "", "cfm_apache", 200), "a.gr", t0.Add(time.Minute))
	// Wall clock far past the window, the log only at +1m: not written.
	if lines, _ := tr.due(t0.Add(10*time.Minute), nil); len(lines) != 0 {
		t.Fatalf("written before the log reached the window's end: %v", lines)
	}
	tr.observe(psRec(t0.Add(postSolveWindow), "8.8.8.8", "a.gr", "/", "", "cfm_apache", 200), "a.gr", t0.Add(postSolveWindow))
	lines, _ := tr.due(t0.Add(10*time.Minute), nil)
	if len(lines) != 1 || strings.Contains(lines[0], "partial") || !strings.Contains(lines[0], " reqs=0 ") || !strings.Contains(lines[0], " rechallenged=0 ") {
		t.Fatalf("complete line = %v", lines)
	}
	// With no log progress, the hard limit writes it, partial.
	tr.start(ChallengeSolve{IP: "1.2.3.4", Host: "b.gr"}, t0.Add(10*time.Minute))
	if lines, _ := tr.due(t0.Add(10*time.Minute+postSolveHardLimit-time.Second), nil); len(lines) != 0 {
		t.Fatalf("written before the hard limit: %v", lines)
	}
	if lines, _ := tr.due(t0.Add(10*time.Minute+postSolveHardLimit), nil); len(lines) != 1 || !strings.HasSuffix(lines[0], " partial=1") {
		t.Fatalf("hard-limit line = %v", lines)
	}
}

// A request time ahead of the wall clock (a clock that stepped back) never
// raises the high-water mark, so it cannot complete entries early.
func TestPostSolveHighWaterIgnoresTheFuture(t *testing.T) {
	tr := newPostSolveTracker()
	now := time.Now()
	tr.start(ChallengeSolve{IP: "1.2.3.4", Host: "a.gr"}, now)
	future := now.Add(time.Hour)
	tr.observe(psRec(future, "8.8.8.8", "a.gr", "/", "", "cfm_apache", 200), "a.gr", future)
	if !tr.hw.IsZero() {
		t.Fatalf("hw moved to a future time: %v", tr.hw)
	}
	if lines, _ := tr.due(now.Add(time.Minute), nil); len(lines) != 0 {
		t.Fatalf("completed early: %v", lines)
	}
}

// isCFMOwnPath: CFM's own and cPanel's paths are never part of a visit.
func TestIsCFMOwnPath(t *testing.T) {
	for p, want := range map[string]bool{
		"/__cfm_verify": true, "/__cfm_challenge": true, "/cfm-admin/": true,
		"/cpanelwebcall/x": true, "/cpsess123/frontend": true,
		"/": false, "/wp-admin/admin-ajax.php": false, "/cfm": false, "/shop/cpsess": false,
	} {
		if got := isCFMOwnPath(p); got != want {
			t.Errorf("%s: %v, want %v", p, got, want)
		}
	}
}
