package webdetector

import (
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Two corpus readings on the ChallengeV2 solve and reject lines, measured by
// the node and SCORED BY NOTHING (the "Report what was reported" rule): a tell
// is written from the corpus, never from memory, and these exist so the reads
// can measure the farm that passed v2 on 2026-11-28 (a German residential
// pool on www.mathematica.gr: tls_fp c28caa00, hs 0, no input, the UA's
// Chrome major spread evenly over 133-156 while the vhost's Greek visitors ran
// 157-158, and the same device readings from thousands of addresses).
//
//   - ua_lag=N: how many Chrome majors the solve's UA is behind the node's
//     current one. "Current" is the median Chrome major of the last
//     chromeCurrentRing web solves that PASSED with real pointer input (the
//     real-input rescue's bar, hasRealPointerInput), so it follows the
//     browsers people run and is never a hardcoded version. One network
//     adds at most one sample per devRepeatWindow. The input is
//     client-reported: a farm that scripts pointer events through passing
//     solves from enough networks can move the median, so a read must not
//     take it as ground truth. uaplausible's Chrome family is every Blink
//     UA (Edge, Opera, Samsung Internet, WebViews), and the older Chromium
//     of Samsung Internet or an in-app WebView reads as a large lag too.
//     Absent when the UA names no Chrome/CriOS major (the uaplausible
//     parse, which leaves HeadlessChrome out) or fewer than
//     chromeCurrentMin such solves were seen since the daemon started.
//     Negative when the UA is ahead of the median.
//   - dev_nets=N: how many distinct networks (an IPv4 /24, an IPv6 /48,
//     networkPrefix) sent a solve with the same device reading — tls_fp,
//     hc, dm and dpr as reported — in the last devRepeatWindow, this solve
//     included. raf is left out: a real screen's frame delta drifts between
//     solves (16.5-17.2 ms at 60 Hz) while a replayed profile does not, so
//     keying on it would split real devices and inflate the contrast the
//     reading measures. One person's device sits on one network; a farm
//     replays one profile from a proxy pool. A common hardware profile is
//     shared by many people too, so the count is a population size, not a
//     verdict on its own: since 2026-12-04 it asks (one click, on a suspect
//     vhost only) as would_ask's dev_nets_desk member, on a desktop claim
//     with a dm reading (challenge_v2_wouldask.go). It saturates: "64+" once devRepeatMaxNets networks are held
//     for the reading. Absent when the solve carried no readings, or when the
//     table is at its budget and this network is not held for the reading.
//
// Observed once per verify outcome (the solved path and the reject path,
// not the under-attack or fallback asks or re-asks; the would_ask ask
// observes them on every ask, challenge_confirm_ask.go; a PoW reused within its TTL is
// observed again on each verify), web and panel scopes alike; only a passing
// web solve feeds the median. Log lines only: not in the history payload.

const (
	chromeCurrentRing = 2000
	chromeCurrentMin  = 50
	chromeMaxMajor    = 512

	devRepeatWindow     = 10 * time.Minute
	devRepeatMaxNets    = 64    // per reading; rendered "64+" at the cap
	devRepeatMaxEntries = 65536 // networks held over every reading
	devRepeatSweepGap   = 10 * time.Second
)

// chromeCurrentTracker keeps the Chrome majors of recent passing solves with
// real pointer input: a ring for eviction and a count per major, so the
// median is a walk over the counts, never a sort. One network adds at most
// one sample per devRepeatWindow, so moving the median quickly takes
// networks, not replayed requests (on a slow node, where the ring spans
// days, one network still adds a sample each window).
type chromeCurrentTracker struct {
	mu     sync.Mutex
	ring   []int
	next   int
	n      int
	counts [chromeMaxMajor]int
	added  map[netip.Prefix]time.Time
}

// lag returns major's distance below the current median (known=false when
// major is unknown or the sample is too small).
func (t *chromeCurrentTracker) lag(major int) (int, bool) {
	if major <= 0 || major >= chromeMaxMajor {
		return 0, false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.n < chromeCurrentMin {
		return 0, false
	}
	// The upper median: the major holding the (n/2)-th entry, 0-based.
	want, seen := t.n/2, 0
	for m := 1; m < chromeMaxMajor; m++ {
		seen += t.counts[m]
		if seen > want {
			return m - major, true
		}
	}
	return 0, false
}

// add puts major into the sample, evicting the oldest entry once full; a
// network that added a sample within devRepeatWindow adds none.
func (t *chromeCurrentTracker) add(major int, net netip.Prefix, now time.Time) {
	if major <= 0 || major >= chromeMaxMajor {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.added == nil {
		t.added = make(map[netip.Prefix]time.Time)
	}
	if at, ok := t.added[net]; ok && now.Sub(at) < devRepeatWindow {
		return
	}
	if len(t.added) >= chromeCurrentRing {
		for p, at := range t.added {
			if now.Sub(at) >= devRepeatWindow {
				delete(t.added, p)
			}
		}
		if len(t.added) >= chromeCurrentRing {
			return
		}
	}
	t.added[net] = now
	if t.ring == nil {
		t.ring = make([]int, chromeCurrentRing)
	}
	if t.n == chromeCurrentRing {
		t.counts[t.ring[t.next]]--
	} else {
		t.n++
	}
	t.ring[t.next] = major
	t.counts[major]++
	t.next = (t.next + 1) % chromeCurrentRing
}

// networkPrefix is the network a client address is counted in for a
// population count: its IPv4 /24 or IPv6 /48 (an IPv4-mapped address is its
// IPv4 /24). Not ipkey.Client: that is a per-client key (an IPv6 /64), this
// groups clients by network.
func networkPrefix(a netip.Addr) netip.Prefix {
	a = a.Unmap()
	bits := 48
	if a.Is4() {
		bits = 24
	}
	p, _ := a.Prefix(bits)
	return p
}

// devRepeatTracker counts distinct networks per device reading, under one
// budget of networks held across every reading.
type devRepeatTracker struct {
	mu        sync.Mutex
	keys      map[string]map[netip.Prefix]time.Time
	entries   int
	lastSweep time.Time
}

// observe records (key, ip) at now and returns how many distinct networks
// sent key within devRepeatWindow, this one included, and whether that count
// reached devRepeatMaxNets (a floor then). known=false when ip does not
// parse, or the table is at its budget and this network is not held.
func (t *devRepeatTracker) observe(key, ip string, now time.Time) (n int, capped, known bool) {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return 0, false, false
	}
	net := networkPrefix(addr)
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.keys == nil {
		t.keys = make(map[string]map[netip.Prefix]time.Time)
	}
	cutoff := now.Add(-devRepeatWindow)
	nets, ok := t.keys[key]
	if !ok && t.entries >= devRepeatMaxEntries {
		// At the budget: sweep the expired networks, at most once per
		// devRepeatSweepGap so a stream of new readings cannot make every
		// verify walk the table.
		if now.Sub(t.lastSweep) >= devRepeatSweepGap {
			t.sweepLocked(cutoff)
			t.lastSweep = now
		}
		if t.entries >= devRepeatMaxEntries {
			return 0, false, false
		}
	}
	if !ok {
		nets = make(map[netip.Prefix]time.Time)
		t.keys[key] = nets
	}
	for p, seen := range nets {
		if !seen.After(cutoff) {
			delete(nets, p)
			t.entries--
		}
	}
	if _, seen := nets[net]; seen {
		nets[net] = now
	} else if len(nets) >= devRepeatMaxNets {
		// The reading's cap: not held, and the count is a floor.
		return len(nets) + 1, true, true
	} else if t.entries >= devRepeatMaxEntries {
		// The table's budget, below the reading's cap: the count would
		// understate, so the reading is absent, as for a new one.
		return 0, false, false
	} else {
		nets[net] = now
		t.entries++
	}
	return len(nets), len(nets) >= devRepeatMaxNets, true
}

// sweepLocked drops every expired network, and every reading left with none.
func (t *devRepeatTracker) sweepLocked(cutoff time.Time) {
	for k, nets := range t.keys {
		for p, seen := range nets {
			if !seen.After(cutoff) {
				delete(nets, p)
				t.entries--
			}
		}
		if len(nets) == 0 {
			delete(t.keys, k)
		}
	}
}

var (
	chromeCurrent chromeCurrentTracker
	devRepeat     devRepeatTracker
	// cvRepeat counts the networks per canvas hash (cv_nets,
	// challenge_v2_consistency.go): the same type with its OWN budget, so a
	// flood of distinct client-chosen hashes cannot crowd dev_nets out.
	cvRepeat devRepeatTracker
)

// resetCorpusTrackersForTest empties the package-level trackers.
func resetCorpusTrackersForTest() {
	chromeCurrent.mu.Lock()
	chromeCurrent.ring, chromeCurrent.next, chromeCurrent.n = nil, 0, 0
	chromeCurrent.counts = [chromeMaxMajor]int{}
	chromeCurrent.added = nil
	chromeCurrent.mu.Unlock()
	devRepeat.mu.Lock()
	devRepeat.keys, devRepeat.entries, devRepeat.lastSweep = nil, 0, time.Time{}
	devRepeat.mu.Unlock()
	challengePixels.reset()
	pixelRates.reset()
	trapRates.reset()
	resetTrapLogForTest()
	resetResourcesForTest()
	cvRepeat.mu.Lock()
	cvRepeat.keys, cvRepeat.entries, cvRepeat.lastSweep = nil, 0, time.Time{}
	cvRepeat.mu.Unlock()
}

// deviceKey is the device reading dev_nets groups by: tls_fp and the hc, dm
// and dpr readings as rendered on the line ("-" for one not reported). ""
// when none of the three was reported, so a no-payload solve is not pooled.
func deviceKey(tlsFP string, sig []sigField) string {
	vals := map[string]string{"hc": "-", "dm": "-", "dpr": "-"}
	reported := false
	for _, f := range sig {
		if _, want := vals[f.key]; want {
			vals[f.key] = f.render()
			reported = true
		}
	}
	if !reported {
		return ""
	}
	fp := tlsFP
	if fp == "" {
		fp = "-"
	}
	return strings.Join([]string{fp, vals["hc"], vals["dm"], vals["dpr"]}, "|")
}

// chromeMajorOf is the Chrome major the uaplausible parse found ("Chrome" or
// "CriOS" family), else 0.
func chromeMajorOf(family string, major int) int {
	if family == "Chrome" || family == "CriOS" {
		return major
	}
	return 0
}

// observeCorpus fills the solve's corpus readings at its outcome: the
// consistency, pixel and resource readings, the shadow score and confirm,
// ua_lag and dev_nets; passed says the solve earned its clearance, and a passing web
// solve with real pointer input then joins the median's sample (after its
// own lag was read, so it never measures itself).
func (s *ChallengeSolve) observeCorpus(sig *humanitySignals, passed bool, now time.Time) {
	s.observeConsistency(sig, now)
	s.observePixelVoicesPow(sig, now)
	s.observeResources(sig, now)
	s.refJoined = refJoins.noteSolve(s, sig, passed, now)
	// dev_nets before the shadow score: would_ask's dev_nets_desk member
	// reads it (challenge_v2_wouldask.go).
	if k := deviceKey(s.TLSFP, s.sig); k != "" {
		s.DevNets, s.DevNetsCapped, s.DevNetsKnown = devRepeat.observe(k, s.IP, now)
	}
	s.observeShadowScore(sig, passed)
	s.V2Clk = clickReading(sig)
	s.UALag, s.UALagKnown = chromeCurrent.lag(s.UAMajor)
	if passed && s.Scope == "web" && hasRealPointerInput(sig) {
		if a, err := netip.ParseAddr(s.IP); err == nil {
			chromeCurrent.add(s.UAMajor, networkPrefix(a), now)
		}
	}
}

// CorpusSuffix renders " ua_lag=N dev_nets=N" (dev_nets "64+" at its cap),
// each only when known, then the consistency readings (ConsistencySuffix),
// the pixel readings (PixelSuffix), the shadow score (ShadowScoreSuffix),
// the resources reading (res=, challenge_v2_resources.go) and re_solve=
// (challenge_v2_resolve.go), then ask_skip= (a solve the ask_clk skip
// cleared, challenge_confirm_ask_clk.go), last;
// "" for an unscored solve (HumanityScored false), like every humanity field.
func (s ChallengeSolve) CorpusSuffix() string {
	if !s.HumanityScored {
		return ""
	}
	var out string
	if s.UALagKnown {
		out += " ua_lag=" + strconv.Itoa(s.UALag)
	}
	if s.DevNetsKnown {
		if s.DevNetsCapped {
			out += " dev_nets=" + strconv.Itoa(devRepeatMaxNets) + "+"
		} else {
			out += " dev_nets=" + strconv.Itoa(s.DevNets)
		}
	}
	return out + s.ConsistencySuffix() + s.PixelSuffix() + s.ShadowScoreSuffix() + s.ResourcesSuffix() + s.ReSolveSuffix() + s.AskSkipSuffix()
}
