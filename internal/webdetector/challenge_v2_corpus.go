package webdetector

import (
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"
)

// A corpus reading on the ChallengeV2 solve and reject lines, measured by
// the node. The humanity score does not read it; would_ask does (dev_nets
// below), which asks for a click and never rejects. A tell
// is written from the corpus, never from memory, and it exists so the reads
// can measure the farm that passed v2 on 2026-11-28 (a German residential
// pool on www.mathematica.gr: tls_fp c28caa00, hs 0, no input, and the same
// device readings from thousands of addresses).
//
// ua_lag= (the UA's Chrome major behind the median of passing real-input
// solves) was retired 2026-12-04: a fleet read (6 nodes) found it on 1 of 8
// nodes only (its sample needed 50 real-input Chrome solves since a daemon
// start), and there it read 11 % of people and 11 % of farms at >= 4.
//
//   - dev_nets=N: how many distinct networks (an IPv4 /24, an IPv6 /48,
//     networkPrefix) sent a solve with the same device reading — tls_fp,
//     hc, dm and dpr as reported — in the last devRepeatWindow, this solve
//     included. (The frame delta, raf, was left out while the page still
//     sent it: a real screen's drifts between solves, so keying on it would
//     split real devices.) One person's device sits on one network; a farm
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
// observed again on each verify), web and panel scopes alike. Log lines
// only: not in the history payload.

const (
	// chromeMaxMajor bounds a reported Chrome major (the uab reading's
	// ceiling, challenge_v2_consistency.go).
	chromeMaxMajor = 512

	devRepeatWindow     = 10 * time.Minute
	devRepeatMaxNets    = 64    // per reading; rendered "64+" at the cap
	devRepeatMaxEntries = 65536 // networks held over every reading
	devRepeatSweepGap   = 10 * time.Second
)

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
	devRepeat devRepeatTracker
	// cvRepeat counts the networks per canvas hash (cv_nets,
	// challenge_v2_consistency.go): the same type with its OWN budget, so a
	// flood of distinct client-chosen hashes cannot crowd dev_nets out.
	cvRepeat devRepeatTracker
)

// resetCorpusTrackersForTest empties the package-level trackers.
func resetCorpusTrackersForTest() {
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
// and dev_nets; passed says the solve earned its clearance.
func (s *ChallengeSolve) observeCorpus(sig *humanitySignals, passed bool, now time.Time) {
	s.observeConsistency(sig, now)
	s.observePixelVoices(sig, now)
	s.observeResources(sig, now)
	s.refJoined = refJoins.noteSolve(s, sig, passed, now)
	// dev_nets before the shadow score: would_ask's dev_nets_desk member
	// reads it (challenge_v2_wouldask.go).
	if k := deviceKey(s.TLSFP, s.sig); k != "" {
		s.DevNets, s.DevNetsCapped, s.DevNetsKnown = devRepeat.observe(k, s.IP, now)
	}
	s.observeShadowScore(sig, passed)
	s.V2Clk = clickReading(sig)
}

// CorpusSuffix renders " dev_nets=N" ("64+" at its cap) when known, then
// the consistency readings (ConsistencySuffix),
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
	if s.DevNetsKnown {
		if s.DevNetsCapped {
			out += " dev_nets=" + strconv.Itoa(devRepeatMaxNets) + "+"
		} else {
			out += " dev_nets=" + strconv.Itoa(s.DevNets)
		}
	}
	out += s.ConsistencySuffix() + s.PixelSuffix() + s.ShadowScoreSuffix() + s.ResourcesSuffix() + s.ReSolveSuffix() + s.AskSkipSuffix() + s.AskNoCtxSuffix()
	if s.WouldGroup != "" { // G1 shadow (challenge_groups_shadow.go)
		out += " would_group=" + s.WouldGroup
	}
	out += s.SFSuffix()    // challenge_sf_shadow.go
	out += s.SegSuffix()   // challenge_seg_shadow.go
	out += s.OSLieSuffix() // challenge_v2_oslie.go
	return out
}
