package webdetector

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestChromeMajorOf(t *testing.T) {
	cases := []struct {
		family string
		major  int
		want   int
	}{
		{"Chrome", 138, 138}, {"CriOS", 157, 157}, {"Firefox", 140, 0}, {"Safari", 18, 0}, {"", 0, 0},
	}
	for _, c := range cases {
		if got := chromeMajorOf(c.family, c.major); got != c.want {
			t.Errorf("chromeMajorOf(%q, %d) = %d, want %d", c.family, c.major, got, c.want)
		}
	}
}

func TestChromeCurrentTracker(t *testing.T) {
	var tr chromeCurrentTracker
	t0 := time.Date(2026, 11, 28, 21, 0, 0, 0, time.UTC)
	seq, now := 0, t0
	add := func(major int) { // each from its own /24
		seq++
		tr.add(major, networkPrefix(netip.AddrFrom4([4]byte{10, byte(seq >> 8), byte(seq), 1})), now)
	}
	if _, known := tr.lag(140); known {
		t.Fatalf("known with no sample")
	}
	for i := 0; i < chromeCurrentMin-1; i++ {
		add(158)
	}
	if _, known := tr.lag(140); known {
		t.Fatalf("known below chromeCurrentMin")
	}
	add(158)
	if lag, known := tr.lag(140); !known || lag != 18 {
		t.Fatalf("lag = %d known=%v, want 18 true", lag, known)
	}
	if lag, known := tr.lag(160); !known || lag != -2 {
		t.Fatalf("ahead of the median: lag = %d known=%v, want -2", lag, known)
	}
	if _, known := tr.lag(0); known {
		t.Fatalf("a UA with no major got a lag")
	}
	add(0)
	add(chromeMaxMajor)
	if tr.n != chromeCurrentMin {
		t.Fatalf("out-of-range majors joined the sample: n=%d", tr.n)
	}
	// One network adds one sample per window: replaying from it moves nothing.
	one := networkPrefix(netip.MustParseAddr("192.0.2.1"))
	for i := 0; i < 500; i++ {
		tr.add(100, one, t0.Add(time.Duration(i)*time.Second))
	}
	if tr.n != chromeCurrentMin+1 || tr.counts[100] != 1 {
		t.Fatalf("one network added n=%d counts[100]=%d, want one sample", tr.n, tr.counts[100])
	}
	tr.add(100, one, t0.Add(devRepeatWindow+time.Second))
	if tr.counts[100] != 2 {
		t.Fatalf("after the window the network adds again: counts[100]=%d", tr.counts[100])
	}
	// The upper median and the ring's eviction, on a fresh tracker.
	tr = chromeCurrentTracker{}
	seq = 0
	for i := 0; i < chromeCurrentMin; i++ {
		add(158)
	}
	for i := 0; i < chromeCurrentMin+1; i++ {
		add(150)
	}
	if lag, _ := tr.lag(140); lag != 10 {
		t.Fatalf("median with 101 entries: lag = %d, want 10", lag)
	}
	// The per-network table holds chromeCurrentRing networks: a full one
	// admits a new network only once old ones age out.
	for i := 0; tr.n < chromeCurrentRing && i < chromeCurrentRing; i++ {
		add(1)
	}
	before := tr.counts[1]
	add(1)
	if tr.counts[1] != before {
		t.Fatalf("a full per-network table admitted a new network")
	}
	for i := 0; i < chromeCurrentRing; i++ {
		now = now.Add(devRepeatWindow)
		add(156)
	}
	if lag, _ := tr.lag(140); lag != 16 {
		t.Fatalf("after the ring wrapped, lag = %d, want 16", lag)
	}
}

func TestDevRepeatTracker(t *testing.T) {
	var tr devRepeatTracker
	t0 := time.Date(2026, 11, 28, 21, 0, 0, 0, time.UTC)
	k := "c28caa00|4|32|1"
	obs := func(key, ip string, at time.Time) int {
		t.Helper()
		n, _, ok := tr.observe(key, ip, at)
		if !ok {
			t.Fatalf("observe(%s, %s) unknown", key, ip)
		}
		return n
	}
	if n := obs(k, "79.196.35.46", t0); n != 1 {
		t.Fatalf("first = %d", n)
	}
	if n := obs(k, "79.196.35.200", t0.Add(time.Minute)); n != 1 {
		t.Fatalf("same /24 = %d, want 1", n)
	}
	if n := obs(k, "92.209.154.130", t0.Add(2*time.Minute)); n != 2 {
		t.Fatalf("second /24 = %d, want 2", n)
	}
	if n := obs(k, "::ffff:92.209.154.7", t0.Add(3*time.Minute)); n != 2 {
		t.Fatalf("mapped v4 = %d, want 2", n)
	}
	if n := obs(k, "2a02:587:1:2::1", t0.Add(4*time.Minute)); n != 3 {
		t.Fatalf("v6 = %d, want 3", n)
	}
	if n := obs(k, "2a02:587:1:ffff::9", t0.Add(4*time.Minute)); n != 3 {
		t.Fatalf("same /48 = %d, want 3", n)
	}
	if n := obs("c28caa00|8|8|1", "92.209.154.130", t0.Add(4*time.Minute)); n != 1 {
		t.Fatalf("other key = %d, want 1", n)
	}
	// Past the window the 79.196.35 /24 (last seen t0+1m) drops out.
	if n := obs(k, "5.5.5.5", t0.Add(11*time.Minute+time.Second)); n != 3 {
		t.Fatalf("after expiry = %d, want 3", n)
	}
	if tr.entries != 4 {
		t.Fatalf("entries = %d, want 4 (3 for k, 1 for the other key)", tr.entries)
	}
	if _, _, ok := tr.observe(k, "not-an-ip", t0); ok {
		t.Fatalf("a bad address was counted")
	}
}

func TestDevRepeatTrackerCaps(t *testing.T) {
	var tr devRepeatTracker
	t0 := time.Date(2026, 11, 28, 21, 0, 0, 0, time.UTC)
	// The per-reading cap: the count reaches it, then reads as a floor.
	for i := 0; i < devRepeatMaxNets-1; i++ {
		if _, capped, _ := tr.observe("k", fmt.Sprintf("10.0.%d.1", i), t0); capped {
			t.Fatalf("capped at %d networks", i+1)
		}
	}
	if n, capped, _ := tr.observe("k", "10.1.0.1", t0); n != devRepeatMaxNets || !capped {
		t.Fatalf("at the cap: n=%d capped=%v", n, capped)
	}
	if n, capped, _ := tr.observe("k", "10.2.0.1", t0); n != devRepeatMaxNets+1 || !capped {
		t.Fatalf("past the cap: n=%d capped=%v", n, capped)
	}
	if tr.entries != devRepeatMaxNets {
		t.Fatalf("a network past the cap was held: entries=%d", tr.entries)
	}
	// The global budget: fill it, then a new reading is refused until the
	// held networks expire (and a sweep runs).
	tr2 := devRepeatTracker{}
	for i := 0; i < devRepeatMaxEntries; i++ {
		tr2.observe(fmt.Sprintf("r%d", i/devRepeatMaxNets), fmt.Sprintf("10.%d.%d.1", (i%devRepeatMaxNets)/256, i%256), t0)
	}
	if tr2.entries != devRepeatMaxEntries {
		t.Fatalf("entries = %d, want %d", tr2.entries, devRepeatMaxEntries)
	}
	if _, _, ok := tr2.observe("new", "1.1.1.1", t0); ok {
		t.Fatalf("a new reading was admitted past the budget")
	}
	// An existing reading still counts, as a floor, without growing the table.
	if n, capped, ok := tr2.observe("r0", "9.9.9.9", t0); !ok || !capped || n != devRepeatMaxNets+1 {
		t.Fatalf("existing reading at the budget: n=%d capped=%v ok=%v", n, capped, ok)
	}
	// A reading below its cap, refused a network by the budget, is absent
	// (never a farm-like 64+).
	tr2.keys["small"] = map[netip.Prefix]time.Time{networkPrefix(netip.MustParseAddr("8.8.8.8")): t0}
	tr2.entries++
	if _, _, ok := tr2.observe("small", "8.8.4.4", t0); ok {
		t.Fatalf("a small reading at the budget rendered a count")
	}
	later := t0.Add(devRepeatWindow + time.Second)
	if n, _, ok := tr2.observe("new", "1.1.1.1", later); !ok || n != 1 {
		t.Fatalf("after expiry and a sweep: n=%d ok=%v", n, ok)
	}
	if tr2.entries != 1 || len(tr2.keys) != 1 {
		t.Fatalf("sweep left entries=%d keys=%d", tr2.entries, len(tr2.keys))
	}
	// Sweeps are rate-limited: a refused reading inside the gap does not sweep.
	tr2.lastSweep = later
	tr2.entries = devRepeatMaxEntries
	if _, _, ok := tr2.observe("other", "2.2.2.2", later.Add(time.Second)); ok {
		t.Fatalf("admitted without a sweep")
	}
}

func TestDeviceKeyAndInput(t *testing.T) {
	farm := &humanitySignals{HC: iptr(4), DM: fptr(32), DPR: fptr(1), RAF: fptr(16.7), PTR: iptr(0), TCH: iptr(0), KEY: iptr(0)}
	if k := deviceKey("c28caa00", farm.sigFields()); k != "c28caa00|4|32|1" {
		t.Errorf("deviceKey = %q (raf must not be part of it)", k)
	}
	if hasTrustedInput(farm) {
		t.Errorf("all-zero ptr/tch/key read as input")
	}
	partial := &humanitySignals{HC: iptr(8), KEY: iptr(2)}
	if k := deviceKey("", partial.sigFields()); k != "-|8|-|-" {
		t.Errorf("partial deviceKey = %q", k)
	}
	if !hasTrustedInput(partial) || hasTrustedInput(nil) {
		t.Errorf("hasTrustedInput")
	}
	if k := deviceKey("c28caa00", (&humanitySignals{RAF: fptr(16.7)}).sigFields()); k != "" {
		t.Errorf("a raf-only report was pooled as %q", k)
	}
	if hasRealPointerInput(&humanitySignals{PTR: iptr(rescueMinPointerEvents - 1), MV: fptr(1000)}) ||
		!hasRealPointerInput(&humanitySignals{PTR: iptr(rescueMinPointerEvents), MV: fptr(rescueMinMovePx)}) {
		t.Errorf("hasRealPointerInput bar")
	}
}

// observeCorpus reads before it adds, feeds the median only from a passing
// web solve with real pointer input, and pools device readings either way.
func TestObserveCorpus(t *testing.T) {
	resetCorpusTrackersForTest()
	t.Cleanup(resetCorpusTrackersForTest)
	now := time.Date(2026, 11, 28, 21, 0, 0, 0, time.UTC)
	human := &humanitySignals{PTR: iptr(40), MV: fptr(800), HC: iptr(8), DM: fptr(8), DPR: fptr(1)}
	for i := 0; i < chromeCurrentMin; i++ {
		s := ChallengeSolve{IP: fmt.Sprintf("79.166.%d.1", i), Scope: "web", UAMajor: 158, sig: human.sigFields()}
		s.observeCorpus(human, true, now)
	}
	// Panel scope, a reject and no-input solves never join the sample.
	for i := 0; i < 3*chromeCurrentMin; i++ {
		(&ChallengeSolve{IP: "1.1.1.1", Scope: "panel:2083", UAMajor: 100}).observeCorpus(human, true, now)
		(&ChallengeSolve{IP: "1.1.1.1", Scope: "web", UAMajor: 100}).observeCorpus(human, false, now)
		(&ChallengeSolve{IP: "1.1.1.1", Scope: "web", UAMajor: 100}).observeCorpus(&humanitySignals{PTR: iptr(0)}, true, now)
	}
	farm := &humanitySignals{PTR: iptr(0), TCH: iptr(0), KEY: iptr(0), HC: iptr(4), DM: fptr(32), DPR: fptr(1)}
	var last ChallengeSolve
	for i := 0; i < 3; i++ {
		last = ChallengeSolve{IP: fmt.Sprintf("92.209.%d.1", i), TLSFP: "c28caa00", Scope: "web", UAMajor: 138, sig: farm.sigFields(), HumanityScored: true,
			UA: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/138.0.0.0 Safari/537.36"}
		last.observeCorpus(farm, true, now)
	}
	// dev_nets is read before the shadow score, so the desktop farm shape
	// from 3 networks fires would_ask's dev_nets_desk.
	if got := last.CorpusSuffix(); got != " ua_lag=20 dev_nets=3 would_confirm=hw would_ask=hw+dev_nets_desk" {
		t.Fatalf("farm solve suffix = %q", got)
	}
}

func TestCorpusSuffixOnTheLines(t *testing.T) {
	s := ChallengeSolve{IP: "79.196.35.46", Host: "www.mathematica.gr", HumanityScored: true, V2Grain: "vhost",
		UALag: 20, UALagKnown: true, DevNets: 31, DevNetsKnown: true}
	if got := s.CorpusSuffix(); got != " ua_lag=20 dev_nets=31" {
		t.Fatalf("CorpusSuffix = %q", got)
	}
	if h := s.HumanitySuffix(); !strings.HasSuffix(h, " v2=vhost ua_lag=20 dev_nets=31") {
		t.Errorf("HumanitySuffix = %q, want the readings last", h)
	}
	if r := s.RejectLine(); !strings.HasSuffix(r, " ua_lag=20 dev_nets=31") {
		t.Errorf("RejectLine = %q, want the readings last", r)
	}
	s.DevNets, s.DevNetsCapped = devRepeatMaxNets+1, true
	if got := s.CorpusSuffix(); got != " ua_lag=20 dev_nets=64+" {
		t.Errorf("capped suffix = %q", got)
	}
	s.UALagKnown, s.DevNetsKnown = false, false
	if got := s.CorpusSuffix(); got != "" {
		t.Errorf("unknown readings rendered %q", got)
	}
	u := ChallengeSolve{UALag: 3, UALagKnown: true}
	if got := u.CorpusSuffix(); got != "" {
		t.Errorf("unscored solve rendered %q", got)
	}
}
