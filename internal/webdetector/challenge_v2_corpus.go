package webdetector

import (
	"net/netip"
	"regexp"
	"sort"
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
//     chromeCurrentRing solves that carried trusted input (pointer, touch or
//     key events), so it follows the browsers people actually run and is
//     never a hardcoded version; a farm with no input does not move it.
//     Absent when the UA names no Chrome major or fewer than
//     chromeCurrentMin input solves have been seen since the daemon started.
//     A negative lag (a UA ahead of the median) is logged as is.
//   - dev24=N: how many distinct /24 (IPv4) or /48 (IPv6) networks sent a
//     solve with the same device reading — tls_fp, hc, dm, dpr and raf, as
//     reported — in the last devRepeatWindow, this solve included. One
//     person's device sits on one network; a farm replays one profile from a
//     proxy pool. A common hardware profile is shared by many people too, so
//     the count is a population size, not a verdict. Absent when the solve
//     carried no readings, or when the table was full and this reading was
//     new to it.
//
// Both are observed on every scored verify, rejected solves included (they
// are the population the corpus exists to characterise). Log lines only: not
// in the history payload.

const (
	chromeCurrentRing = 2000
	chromeCurrentMin  = 50

	devRepeatWindow  = 10 * time.Minute
	devRepeatMaxKeys = 8192
	devRepeatMaxNets = 512
)

var chromeMajorRe = regexp.MustCompile(`(?:Chrome|CriOS)/(\d{2,3})\.`)

// chromeMajor returns the Chrome major a UA names, or 0.
func chromeMajor(ua string) int {
	m := chromeMajorRe.FindStringSubmatch(ua)
	if m == nil {
		return 0
	}
	n, err := strconv.Atoi(m[1])
	if err != nil {
		return 0
	}
	return n
}

// chromeCurrentTracker keeps the Chrome majors of recent input-bearing solves.
type chromeCurrentTracker struct {
	mu   sync.Mutex
	ring []int
	next int
	full bool
}

// observe returns the solve's lag against the current median (known=false
// when the UA names no major or the sample is too small), then, if the solve
// carried trusted input, adds its major to the sample. The lag is read
// before the solve is added, so a solve never measures itself.
func (t *chromeCurrentTracker) observe(major int, input bool) (lag int, known bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if major > 0 {
		if cur, ok := t.medianLocked(); ok {
			lag, known = cur-major, true
		}
	}
	if major > 0 && input {
		if t.ring == nil {
			t.ring = make([]int, chromeCurrentRing)
		}
		t.ring[t.next] = major
		t.next = (t.next + 1) % chromeCurrentRing
		if t.next == 0 {
			t.full = true
		}
	}
	return lag, known
}

func (t *chromeCurrentTracker) medianLocked() (int, bool) {
	n := t.next
	if t.full {
		n = chromeCurrentRing
	}
	if n < chromeCurrentMin {
		return 0, false
	}
	s := make([]int, n)
	copy(s, t.ring[:n])
	sort.Ints(s)
	return s[n/2], true
}

// devRepeatTracker counts distinct networks per device reading.
type devRepeatTracker struct {
	mu   sync.Mutex
	keys map[string]map[netip.Prefix]time.Time
}

// observe records (key, ip) at now and returns how many distinct networks
// sent key within devRepeatWindow, this one included; known=false when the
// table is full and key is new, or ip does not parse.
func (t *devRepeatTracker) observe(key, ip string, now time.Time) (n int, known bool) {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return 0, false
	}
	addr = addr.Unmap()
	bits := 24
	if addr.Is6() {
		bits = 48
	}
	net, err := addr.Prefix(bits)
	if err != nil {
		return 0, false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.keys == nil {
		t.keys = make(map[string]map[netip.Prefix]time.Time)
	}
	cutoff := now.Add(-devRepeatWindow)
	nets, ok := t.keys[key]
	if !ok {
		if len(t.keys) >= devRepeatMaxKeys {
			t.sweepLocked(cutoff)
			if len(t.keys) >= devRepeatMaxKeys {
				return 0, false
			}
		}
		nets = make(map[netip.Prefix]time.Time)
		t.keys[key] = nets
	}
	for p, seen := range nets {
		if !seen.After(cutoff) {
			delete(nets, p)
		}
	}
	if _, seen := nets[net]; seen || len(nets) < devRepeatMaxNets {
		nets[net] = now
	}
	if _, seen := nets[net]; !seen {
		// The per-key cap was reached: this network is not tracked, but it
		// still counts for this solve.
		return len(nets) + 1, true
	}
	return len(nets), true
}

// sweepLocked drops every key with no network inside the window.
func (t *devRepeatTracker) sweepLocked(cutoff time.Time) {
	for k, nets := range t.keys {
		live := false
		for _, seen := range nets {
			if seen.After(cutoff) {
				live = true
				break
			}
		}
		if !live {
			delete(t.keys, k)
		}
	}
}

var (
	chromeCurrent chromeCurrentTracker
	devRepeat     devRepeatTracker
)

// deviceKey is the device reading dev24 groups by: tls_fp and the hc, dm, dpr
// and raf readings as rendered on the line ("-" for one not reported). ""
// when no reading was reported at all, so a no-payload solve is not pooled.
func deviceKey(tlsFP string, sig []sigField) string {
	vals := map[string]string{"hc": "-", "dm": "-", "dpr": "-", "raf": "-"}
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
	return strings.Join([]string{fp, vals["hc"], vals["dm"], vals["dpr"], vals["raf"]}, "|")
}

// sigInput reports whether the readings carry trusted input (ptr, tch or key
// above 0), the same events the confirm step and the no_input amplifier read.
func sigInput(sig []sigField) bool {
	for _, f := range sig {
		switch f.key {
		case "ptr", "tch", "key":
			if f.val > 0 {
				return true
			}
		}
	}
	return false
}

// observeCorpus fills the solve's ua_lag and dev24 readings at verify.
func (s *ChallengeSolve) observeCorpus(now time.Time) {
	s.UALag, s.UALagKnown = chromeCurrent.observe(chromeMajor(s.UA), sigInput(s.sig))
	if k := deviceKey(s.TLSFP, s.sig); k != "" {
		s.Dev24, s.Dev24Known = devRepeat.observe(k, s.IP, now)
	}
}

// CorpusSuffix renders " ua_lag=N dev24=N", each only when known; "" for an
// unscored solve (HumanityScored false), like every humanity field.
func (s ChallengeSolve) CorpusSuffix() string {
	if !s.HumanityScored {
		return ""
	}
	var out string
	if s.UALagKnown {
		out += " ua_lag=" + strconv.Itoa(s.UALag)
	}
	if s.Dev24Known {
		out += " dev24=" + strconv.Itoa(s.Dev24)
	}
	return out
}
