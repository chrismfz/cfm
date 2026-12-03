package webdetector

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

const clDesktopUA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/137.0.0.0 Safari/537.36"

// clSolve is a web solve with the given device shape and input readings
// (input < 0: ptr/tch/key not reported).
func clSolve(ip, host, fp string, dm float64, input int, hsAdd bool) ChallengeSolve {
	s := ChallengeSolve{IP: ip, Host: host, TLSFP: fp, Scope: "web", HumanityScored: true, UA: clDesktopUA}
	if input >= 0 {
		s.sig = append(s.sig, sigField{key: "ptr", val: float64(input)}, sigField{key: "tch", val: 0}, sigField{key: "key", val: 0})
	}
	s.sig = append(s.sig, sigField{key: "hc", val: 8})
	if dm >= 0 {
		s.sig = append(s.sig, sigField{key: "dm", val: dm})
	}
	s.sig = append(s.sig, sigField{key: "dpr", val: 1})
	if hsAdd {
		s.HSAddBy = "ua_ch_none"
	}
	return s
}

func clusterLines(t *testing.T, e *Engine, now time.Time) []string {
	t.Helper()
	var got []string
	old := abuseShadowClusterLogf
	abuseShadowClusterLogf = func(f string, a ...interface{}) { got = append(got, fmt.Sprintf(f, a...)) }
	t.Cleanup(func() { abuseShadowClusterLogf = old })
	e.emitAbuseShadowCluster(now)
	return got
}

func newClusterEngine(on bool) *Engine {
	return NewEngine(Config{Every: 5 * time.Second, Window: 2 * time.Minute,
		AbuseShadow: on, AbuseShadowPostSolve: on, AbuseShadowCluster: on})
}

func TestClusterKeyOf(t *testing.T) {
	s := clSolve("1.2.3.4", "WWW.Example.GR", "c28caa00", 32, 0, false)
	k, _, ok := clusterKeyOf(s)
	if !ok || k != "www.example.gr|c28caa00|8|32|1" {
		t.Fatalf("key = %q %v", k, ok)
	}
	// No dm (an iPhone population): never counted.
	if _, _, ok := clusterKeyOf(clSolve("1.2.3.4", "x.gr", "fp", -1, 0, false)); ok {
		t.Fatal("a solve without dm was keyed")
	}
	// Not web, no host, no address: never counted.
	p := clSolve("1.2.3.4", "x.gr", "", 8, 0, false)
	p.Scope = "panel"
	if _, _, ok := clusterKeyOf(p); ok {
		t.Fatal("a panel solve was keyed")
	}
	if _, _, ok := clusterKeyOf(clSolve("", "x.gr", "", 8, 0, false)); ok {
		t.Fatal("a solve without an address was keyed")
	}
	// A phone (or no) UA claim: never counted.
	for _, ua := range []string{"Mozilla/5.0 (Linux; Android 14; SM-A546B) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/137.0.0.0 Mobile Safari/537.36", ""} {
		m := clSolve("1.2.3.4", "x.gr", "", 8, 0, false)
		m.UA = ua
		if _, _, ok := clusterKeyOf(m); ok {
			t.Fatalf("UA %q was keyed", ua)
		}
	}
	if _, _, ok := clusterKeyOf(clSolve("1.2.3.4", strings.Repeat("a", clusterMaxHostLen+1), "", 8, 0, false)); ok {
		t.Fatal("an overlong host was keyed")
	}
	if k, _, _ := clusterKeyOf(clSolve("1.2.3.4", "x.gr", "", 8, 0, false)); k != "x.gr|-|8|8|1" {
		t.Fatalf("no fp key = %q", k)
	}
}

func TestClusterSolveInput(t *testing.T) {
	cases := []struct {
		input             int
		known, none, some bool
	}{{0, true, true, false}, {7, true, false, true}, {-1, false, false, false}}
	for _, c := range cases {
		k, n, s := clSolve("1.2.3.4", "x.gr", "", 8, c.input, false).solveInput()
		if k != c.known || n != c.none || s != c.some {
			t.Fatalf("input %d: %v %v %v", c.input, k, n, s)
		}
	}
	// Two of three reported: not known, so never "no input".
	s := ChallengeSolve{sig: []sigField{{key: "ptr", val: 0}, {key: "tch", val: 0}}}
	if k, n, _ := s.solveInput(); k || n {
		t.Fatal("a partial report read as no input")
	}
}

// A farm shape (20 clients, no input, a shadow-score member on every solve)
// is written once as suspect and once more as closed when its window ends.
func TestClusterSuspectByHSAdd(t *testing.T) {
	e := newClusterEngine(true)
	t0 := time.Unix(1795893000, 0)
	for i := 0; i < 19; i++ {
		e.clusters.observeSolve(clSolve(fmt.Sprintf("10.0.0.%d", i), "shop.gr", "c28caa00", 32, 0, true), t0)
	}
	if got := clusterLines(t, e, t0.Add(time.Minute)); len(got) != 0 {
		t.Fatalf("19 clients wrote %v", got)
	}
	e.clusters.observeSolve(clSolve("10.0.0.19", "shop.gr", "c28caa00", 32, 0, true), t0.Add(time.Minute))
	got := clusterLines(t, e, t0.Add(2*time.Minute))
	want := "[abuse-shadow] signal=cluster_suspect state=suspect host=shop.gr fp=c28caa00 hc=8 dm=32 dpr=1 window=1h0m0s age_s=120 solves=20 ips=20 no_input=1.00 input_known=1.00 with_input=0 hs_add=1.00 why=hs_add"
	if len(got) != 1 || got[0] != want {
		t.Fatalf("got %q\nwant %q", got, want)
	}
	// Once per window.
	if got := clusterLines(t, e, t0.Add(3*time.Minute)); len(got) != 0 {
		t.Fatalf("written twice: %v", got)
	}
	// The window ends; its closed line waits for the window's visits.
	if got := clusterLines(t, e, t0.Add(clusterWindow)); len(got) != 0 {
		t.Fatalf("closed before the visits were in: %v", got)
	}
	got = clusterLines(t, e, t0.Add(clusterWindow+postSolveHardLimit))
	if len(got) != 1 || !strings.Contains(got[0], "state=closed") || !strings.HasSuffix(got[0], " suspect=1 why=hs_add") {
		t.Fatalf("close = %v", got)
	}
	if len(e.clusters.m) != 0 || len(e.clusters.closing) != 0 {
		t.Fatal("closed cluster kept")
	}
}

// Volume and no input alone are not enough: no second signal, no line; a
// cluster that never qualified closes silently.
func TestClusterNeedsASecondSignal(t *testing.T) {
	e := newClusterEngine(true)
	t0 := time.Unix(1795893000, 0)
	for i := 0; i < 50; i++ {
		s := clSolve(fmt.Sprintf("10.0.1.%d", i), "x.gr", "", 8, 0, false)
		s.DevNets, s.DevNetsKnown = 30, true // dev_nets alone is not a second signal
		e.clusters.observeSolve(s, t0)
	}
	if got := clusterLines(t, e, t0.Add(time.Minute)); len(got) != 0 {
		t.Fatalf("no second signal wrote %v", got)
	}
	if got := clusterLines(t, e, t0.Add(clusterWindow+postSolveHardLimit)); len(got) != 0 {
		t.Fatalf("an unreported cluster closed loudly: %v", got)
	}
}

// Below the no-input share (people with input in the shape), or with the
// input not reported: no line.
func TestClusterNoInputShare(t *testing.T) {
	for name, input := range map[string]int{"with input": 5, "unreported": -1} {
		e := newClusterEngine(true)
		t0 := time.Unix(1795893000, 0)
		for i := 0; i < 30; i++ {
			in := 0
			if i%5 == 0 {
				in = input
			}
			e.clusters.observeSolve(clSolve(fmt.Sprintf("10.0.2.%d", i), "x.gr", "", 8, in, true), t0)
		}
		if got := clusterLines(t, e, t0.Add(time.Minute)); len(got) != 0 {
			t.Fatalf("%s: %v", name, got)
		}
	}
}

// An IPv6 client is its /64: 30 addresses in one /64 are one client.
func TestClusterIPv6CountsPer64(t *testing.T) {
	e := newClusterEngine(true)
	t0 := time.Unix(1795893000, 0)
	for i := 0; i < 30; i++ {
		e.clusters.observeSolve(clSolve(fmt.Sprintf("2001:db8:1:2::%x", i+1), "x.gr", "", 8, 0, true), t0)
	}
	if n := len(e.clusters.m["x.gr|-|8|8|1"].ips); n != 1 {
		t.Fatalf("clients = %d", n)
	}
}

// Bounds: clients cap at clusterIPCap (ips=256+), clusters at
// clusterMaxClusters (a note line counts the dropped).
func TestClusterBounds(t *testing.T) {
	e := newClusterEngine(true)
	t0 := time.Unix(1795893000, 0)
	for i := 0; i < clusterIPCap+10; i++ {
		e.clusters.observeSolve(clSolve(fmt.Sprintf("10.1.%d.%d", i/256, i%256), "big.gr", "fp", 32, 0, true), t0)
	}
	for i := 0; i < clusterMaxClusters+2; i++ {
		e.clusters.observeSolve(clSolve("10.9.9.9", fmt.Sprintf("h%d.gr", i), "fp", 32, 0, false), t0)
	}
	got := clusterLines(t, e, t0.Add(time.Minute))
	if len(got) != 2 || !strings.Contains(got[0], " ips=64+ ") ||
		got[1] != fmt.Sprintf("[abuse-shadow] signal=cluster_suspect note=dropped dropped=3 max=%d max_per_host=%d", clusterMaxClusters, clusterMaxPerHost) {
		t.Fatalf("got %v", got)
	}
}

// psSolves opens n no-input solves plus one person with input on host at t0,
// counted in the ledger and the post_solve tracker.
func psSolves(e *Engine, host string, n int, hsAdd bool, t0 time.Time) (farm []ChallengeSolve, person ChallengeSolve) {
	for i := 0; i < n; i++ {
		farm = append(farm, clSolve(fmt.Sprintf("10.3.0.%d", i), host, "", 8, 0, hsAdd))
	}
	person = clSolve("10.3.1.1", host, "", 8, 9, hsAdd)
	for _, s := range append(append([]ChallengeSolve{}, farm...), person) {
		e.clusters.observeSolve(s, t0)
		e.postSolve.start(s, t0)
	}
	return farm, person
}

// visit logs one page, no referer, at 2 s, for each solve.
func psVisits(e *Engine, host string, solves []ChallengeSolve, t0 time.Time) {
	for _, s := range solves {
		e.ingest(psRec(t0.Add(2*time.Second), s.IP, host, "/members", "", "cfm_apache", 200), "raw")
	}
}

// A no-input solve's post_solve line carries cluster=suspect once its
// cluster qualifies; a solve with input never does.
func TestClusterTagsOnlyNoInputVisits(t *testing.T) {
	e := newClusterEngine(true)
	t0 := time.Now().Add(-10 * time.Minute)
	host := "forum.gr"
	farm, person := psSolves(e, host, 20, true, t0) // qualifies through hs_add
	psVisits(e, host, append(farm, person), t0)
	e.ingest(psRec(t0.Add(postSolveWindow+time.Second), "10.9.9.9", host, "/", "", "cfm_apache", 200), "raw")
	lines, _ := e.postSolve.due(t0.Add(postSolveWindow+2*time.Second), e.clusters)
	tagged := 0
	for _, l := range lines {
		if strings.HasSuffix(l, " cluster=suspect") {
			tagged++
			if strings.Contains(l, " ip="+person.IP+" ") {
				t.Fatal("a solve with input was tagged")
			}
		}
	}
	if len(lines) != 21 || tagged != 20 {
		t.Fatalf("tagged %d of %d lines", tagged, len(lines))
	}
}

// The post_solve leg on its own: farm-shaped visits qualify a cluster.
func TestClusterPostSolveLeg(t *testing.T) {
	e := newClusterEngine(true)
	t0 := time.Now().Add(-10 * time.Minute)
	host := "forum.gr"
	farm, person := psSolves(e, host, 20, false, t0)
	if got := clusterLines(t, e, t0.Add(time.Minute)); len(got) != 0 {
		t.Fatalf("qualified before any visit: %v", got)
	}
	psVisits(e, host, append(farm, person), t0)
	e.ingest(psRec(t0.Add(postSolveWindow+time.Second), "10.9.9.9", host, "/", "", "cfm_apache", 200), "raw")
	e.postSolve.due(t0.Add(postSolveWindow+2*time.Second), e.clusters)
	got := clusterLines(t, e, t0.Add(postSolveWindow+3*time.Second))
	if len(got) != 1 || !strings.Contains(got[0], " ps=21 ps_ref_none=1.00 ps_fast=1.00 why=post_solve") {
		t.Fatalf("got %v", got)
	}
}

// A partial visit (the log never reached its window's end) is not folded:
// its short count is the farm's shape.
func TestClusterIgnoresPartialVisits(t *testing.T) {
	e := newClusterEngine(true)
	t0 := time.Now().Add(-20 * time.Minute)
	host := "forum.gr"
	farm, person := psSolves(e, host, 20, false, t0)
	psVisits(e, host, append(farm, person), t0)
	// No log line past the window: every entry ends partial at the limit.
	lines, _ := e.postSolve.due(t0.Add(postSolveHardLimit), e.clusters)
	if len(lines) != 21 || !strings.HasSuffix(lines[0], " partial=1") {
		t.Fatalf("lines %v", lines)
	}
	if c := e.clusters.m[host+"|-|8|8|1"]; c == nil || c.ps != 0 {
		t.Fatalf("partial visits folded: %+v", c)
	}
}

// A visit is folded into the window its solve fell in, even after that
// window closed and a new one opened under the same key.
func TestClusterVisitFoldsIntoItsSolvesWindow(t *testing.T) {
	l := newClusterLedger()
	t0 := time.Unix(1795893000, 0)
	s := clSolve("10.5.0.1", "x.gr", "", 8, 0, false)
	key, _, _ := clusterKeyOf(s)
	for i := 0; i < clusterMinIPs; i++ { // one that can still qualify
		l.observeSolve(clSolve(fmt.Sprintf("10.5.1.%d", i), "x.gr", "", 8, 0, false), t0)
	}
	l.observeSolve(clSolve("10.5.0.2", "x.gr", "", 8, 0, false), t0.Add(clusterWindow+time.Minute)) // a new window
	old, cur := l.closing[key], l.m[key]
	if old == nil || cur == nil || old == cur {
		t.Fatal("no new window")
	}
	late := &postSolveEntry{at: t0.Add(clusterWindow - time.Minute), pages: 1, refNone: 1}
	l.observeVisit(key, late, true)
	if old.ps != 1 || cur.ps != 0 {
		t.Fatalf("old ps %d cur ps %d", old.ps, cur.ps)
	}
	// Before every window: folded nowhere.
	l.observeVisit(key, &postSolveEntry{at: t0.Add(-time.Minute)}, true)
	if old.ps != 1 || cur.ps != 0 {
		t.Fatal("a visit before the window was folded")
	}
}

// px_load_nofetch alone is no second signal (a CDN caching the pixel fires
// it for every proxied visitor); another member is.
func TestClusterHSAddIgnoresPixelOnly(t *testing.T) {
	if hsAddCounts("px_load_nofetch") || hsAddCounts("") || !hsAddCounts("ua_ch_none+px_load_nofetch") || !hsAddCounts("cv_nets_hi") {
		t.Fatal("hsAddCounts")
	}
	e := newClusterEngine(true)
	t0 := time.Unix(1795893000, 0)
	for i := 0; i < 30; i++ {
		s := clSolve(fmt.Sprintf("10.6.0.%d", i), "cdn.gr", "", 8, 0, false)
		s.HSAddBy = "px_load_nofetch"
		e.clusters.observeSolve(s, t0)
	}
	if got := clusterLines(t, e, t0.Add(time.Minute)); len(got) != 0 {
		t.Fatalf("pixel-only wrote %v", got)
	}
}

// One host holds at most clusterMaxPerHost shapes: a client varying its
// reported dpr cannot fill the ledger for every vhost.
func TestClusterPerHostCap(t *testing.T) {
	l := newClusterLedger()
	t0 := time.Unix(1795893000, 0)
	for i := 0; i < clusterMaxPerHost+5; i++ {
		s := clSolve("10.7.0.1", "one.gr", "", 8, 0, false)
		s.sig[len(s.sig)-1] = sigField{key: "dpr", val: 1 + float64(i)/100}
		l.observeSolve(s, t0)
	}
	l.observeSolve(clSolve("10.7.0.1", "two.gr", "", 8, 0, false), t0)
	if len(l.m) != clusterMaxPerHost+1 || l.dropped != 5 {
		t.Fatalf("clusters %d dropped %d", len(l.m), l.dropped)
	}
	// Closed for good, the host's slots come back.
	l.tick(t0.Add(clusterWindow))
	l.tick(t0.Add(clusterWindow + postSolveHardLimit))
	if len(l.m) != 0 || len(l.closing) != 0 || len(l.perHost) != 0 {
		t.Fatalf("left %d %d %v", len(l.m), len(l.closing), l.perHost)
	}
}

// A cluster that can no longer qualify is not kept closing (no slot held).
func TestClusterRetireDropsHopeless(t *testing.T) {
	l := newClusterLedger()
	t0 := time.Unix(1795893000, 0)
	l.observeSolve(clSolve("10.8.0.1", "x.gr", "", 8, 0, false), t0)
	l.tick(t0.Add(clusterWindow))
	if len(l.m) != 0 || len(l.closing) != 0 || len(l.perHost) != 0 {
		t.Fatalf("kept %d %d %v", len(l.m), len(l.closing), l.perHost)
	}
	// One that still can (20 clients, no input) waits for its visits.
	for i := 0; i < 20; i++ {
		l.observeSolve(clSolve(fmt.Sprintf("10.8.1.%d", i), "y.gr", "", 8, 0, false), t0)
	}
	l.tick(t0.Add(clusterWindow))
	if len(l.closing) != 1 {
		t.Fatalf("closing %d", len(l.closing))
	}
}

// Off (the knob or the master): nothing is counted or written.
func TestClusterOff(t *testing.T) {
	for _, e := range []*Engine{newClusterEngine(false), NewEngine(Config{Every: 5 * time.Second, Window: 2 * time.Minute,
		AbuseShadow: true, AbuseShadowPostSolve: true})} {
		for i := 0; i < 30; i++ {
			e.RecordClusterSolve(clSolve(fmt.Sprintf("10.4.0.%d", i), "x.gr", "", 8, 0, true))
		}
		if len(e.clusters.m) != 0 {
			t.Fatal("counted while off")
		}
		if got := clusterLines(t, e, time.Now()); len(got) != 0 {
			t.Fatalf("wrote while off: %v", got)
		}
	}
}

// The click after a would_ask ask (askEchoed) is not counted again: the ask
// already reached Signal L on the withheld stream.
func TestClusterSkipsAskEchoedClick(t *testing.T) {
	e := newClusterEngine(true)
	s := clSolve("10.4.9.1", "x.gr", "", 8, 0, true)
	s.askEchoed = true
	e.RecordClusterSolve(s)
	if len(e.clusters.m) != 0 {
		t.Fatal("an echoed click was counted")
	}
	s.askEchoed = false
	e.RecordClusterSolve(s)
	if len(e.clusters.m) != 1 {
		t.Fatalf("the control solve: %d clusters", len(e.clusters.m))
	}
}
