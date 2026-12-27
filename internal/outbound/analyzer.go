// Package outbound implements cfm's Outbound Abuse Sentinel.
//
// Phase 1 is observe-only: it reads NFLOG events for new outbound connections
// produced by the cfm_outbound_observe nft chain, classifies each event by
// destination port group (SMTP / SCAN / HTTP), maintains per-uid sliding
// window counters, and emits a forensic warning to cfm.smtp.log plus an admin
// notification when a uid crosses a configured threshold. Nothing here drops,
// throttles or suspends — those actions belong to phase 2 (enforcer).
package outbound

import (
	"net"
	"sort"
	"strings"
	"sync"
	"time"
)

// Signal identifies which class of outbound traffic a counter tracks.
type Signal string

const (
	SignalSMTP    Signal = "smtp"     // outbound 25/465/587 (mail flood)
	SignalSCAN    Signal = "scan"     // outbound 22/23/3389 (brute-force / scanner)
	SignalHTTP    Signal = "http"     // outbound 80/443/8080/8443 (POST flood / botnet C2)
	SignalUNIQDST Signal = "uniq_dst" // unique destination IPs across all ports (horizontal scan)
	// SignalHTTPSelf is HTTP to one of the node's OWN addresses: a site
	// fetching its own pages or images, wp-cron, cPanel's AutoSSL check. It
	// never leaves the server, so it is logged with its cause and never
	// notified (orion, Dec 2026: a third of all outbound alerts). SMTP and
	// scans to the node itself stay SMTP and SCAN: a hacked site mailing
	// through its own server is abuse.
	SignalHTTPSelf Signal = "http_self"
)

// AllSignals is iteration order for analyzer ticks and reset.
var AllSignals = []Signal{SignalSMTP, SignalSCAN, SignalHTTP, SignalUNIQDST, SignalHTTPSelf}

// Thresholds returns the configured per-window threshold for a signal.
// Returns 0 (disabled) for unknown signals.
func Thresholds(cfg Runtime) map[Signal]int {
	return map[Signal]int{
		SignalSMTP:     cfg.SMTPPerWindow,
		SignalSCAN:     cfg.UniqueDstPerWindow, // scan reuses uniq-dst threshold; flagged separately
		SignalHTTP:     cfg.HTTPPerWindow,
		SignalUNIQDST:  cfg.UniqueDstPerWindow,
		SignalHTTPSelf: cfg.HTTPPerWindow,
	}
}

// Runtime is the resolved, validated config the analyzer/collector consume.
// It is independent of config.OutboundConfig so test code can build one
// directly without parsing.
type Runtime struct {
	Window             time.Duration
	SMTPPerWindow      int
	UniqueDstPerWindow int
	HTTPPerWindow      int
	DedupCooldown      time.Duration
	QueueSampleLimit   int
	NotifySeverity     string
	SMTPPorts          map[uint16]struct{}
	ScanPorts          map[uint16]struct{}
	HTTPPorts          map[uint16]struct{}
	AllowUIDs          map[uint32]struct{}
	AllowGIDs          map[uint32]struct{}
	Enrich             bool
}

// Event is one classified outbound connection observation.
type Event struct {
	When   time.Time
	UID    uint32
	GID    uint32
	IPVer  int
	SrcIP  [16]byte
	DstIP  [16]byte
	SPort  uint16
	DPort  uint16
	IsUDP  bool
	Signal Signal
}

// Verdict is what the analyzer hands to the alerter when a threshold is
// crossed and dedup permits emission. Counts are at the moment of the trip.
type Verdict struct {
	When       time.Time
	UID        uint32
	GID        uint32
	Signal     Signal
	Count      int
	Threshold  int
	Window     time.Duration
	UniqueDsts int        // distinct destination IPs in this window for this uid (any signal but http_self)
	Dsts       []DstCount // where the window's connections went, the busiest first (at most topDsts)
	Procs      []procSample
	Severity   string
}

// DstCount is one destination and its connections in the window.
type DstCount struct {
	IP    net.IP
	Port  uint16
	Count int
}

const (
	topDsts = 5
	// Who opens the connections is looked up while the burst builds up, not
	// once when it trips: most of them live a few milliseconds.
	sampleFrom    = 4  // from 1/4 of the threshold
	sampleEvery   = 20 // at least every 1/20 of the window (3 s of 60) ...
	sampleStep    = 8  // ... or every 1/8 of the threshold, in a fast burst
	maxProcSample = 12 // per signal and window: each one walks /proc
)

// hit is one connection in the window.
type hit struct {
	at   time.Time
	dst  string // ipKey
	port uint16
}

// uidState tracks per-uid sliding-window data for every signal.
type uidState struct {
	gid uint32
	// per-signal ring of connections (oldest -> newest); we use a slice and
	// expire from the head on every push. Capacity is bounded by threshold*2
	// so a runaway abuser doesn't grow the slice unboundedly: we cap at the
	// largest plausible threshold and drop excess from the head.
	hits map[Signal][]hit

	// distinct destination IPs in window (string keys keep IPv4/IPv6 uniform).
	dstWindow map[string]time.Time

	// who had the connections open, looked up during the window (SampleDue).
	procs map[Signal][]procSample
	// connections of each signal since its last lookup
	sinceSample map[Signal]int

	// last verdict emission per signal — used for dedup.
	lastEmit map[Signal]time.Time
}

func newUIDState() *uidState {
	return &uidState{
		hits:        make(map[Signal][]hit, len(AllSignals)),
		dstWindow:   make(map[string]time.Time, 32),
		procs:       make(map[Signal][]procSample, len(AllSignals)),
		sinceSample: make(map[Signal]int, len(AllSignals)),
		lastEmit:    make(map[Signal]time.Time, len(AllSignals)),
	}
}

// Analyzer maintains sliding-window counters across all observed uids and
// produces verdicts when thresholds trip.
type Analyzer struct {
	cfg        Runtime
	thresholds map[Signal]int
	mu         sync.Mutex
	uids       map[uint32]*uidState
}

// NewAnalyzer constructs an analyzer bound to a runtime config.
func NewAnalyzer(cfg Runtime) *Analyzer {
	return &Analyzer{
		cfg:        cfg,
		thresholds: Thresholds(cfg),
		uids:       make(map[uint32]*uidState),
	}
}

// Observe records one event and returns a Verdict if it crosses a threshold
// AND the per-uid+signal dedup cooldown has elapsed. nil otherwise.
//
// Concurrency: safe for concurrent callers (single mutex; analyzer is not
// expected to be a hot path — outbound NFLOG is gated to ct state new on a
// small set of ports).
func (a *Analyzer) Observe(ev Event) *Verdict {
	if a == nil || ev.Signal == "" {
		return nil
	}
	thr := a.thresholds[ev.Signal]
	if thr <= 0 {
		// Signal not configured — record nothing, emit nothing.
		return nil
	}

	a.mu.Lock()
	defer a.mu.Unlock()

	st, ok := a.uids[ev.UID]
	if !ok {
		st = newUIDState()
		st.gid = ev.GID
		a.uids[ev.UID] = st
	}
	st.gid = ev.GID // keep latest gid known for this uid

	cutoff := ev.When.Add(-a.cfg.Window)

	// Append to per-signal window and drop expired entries from the head.
	dstKey := ipKey(ev.IPVer, ev.DstIP)
	hits := append(st.hits[ev.Signal], hit{ev.When, dstKey, ev.DPort})
	for len(hits) > 0 && hits[0].at.Before(cutoff) {
		hits = hits[1:]
	}
	// Bound memory: keep at most 2*thr + 8 (safe slack). If we exceed, the
	// uid is plainly tripping anyway and older entries don't add information.
	if cap(hits) > 0 && len(hits) > 2*thr+8 {
		hits = hits[len(hits)-(2*thr+8):]
	}
	st.hits[ev.Signal] = hits

	st.sinceSample[ev.Signal]++

	// Maintain per-uid distinct destination set across all signals (the node
	// itself is no destination of a scan).
	if ev.Signal != SignalHTTPSelf {
		st.dstWindow[dstKey] = ev.When
	}
	for k, t := range st.dstWindow {
		if t.Before(cutoff) {
			delete(st.dstWindow, k)
		}
	}

	// Threshold check for this signal.
	count := len(hits)
	uniq := len(st.dstWindow)

	// Special-case UNIQDST: that signal is driven by uniq, not by len(hits).
	tripped := false
	tripCount := count
	switch ev.Signal {
	case SignalUNIQDST:
		tripCount = uniq
		tripped = uniq >= a.cfg.UniqueDstPerWindow
	default:
		tripped = count >= thr
	}
	if !tripped {
		// Even if THIS signal didn't trip, a horizontal scan might still trip
		// UNIQDST as a side effect (a SCAN/SMTP burst across many destinations).
		// Check uniq separately — distinct dst threshold uses UNIQDST cooldown.
		if ev.Signal != SignalHTTPSelf && uniq >= a.cfg.UniqueDstPerWindow && a.dedupOK(st, SignalUNIQDST, ev.When) {
			st.lastEmit[SignalUNIQDST] = ev.When
			return a.makeVerdict(ev, SignalUNIQDST, uniq, a.cfg.UniqueDstPerWindow, st, uniq)
		}
		return nil
	}

	if !a.dedupOK(st, ev.Signal, ev.When) {
		return nil
	}
	st.lastEmit[ev.Signal] = ev.When

	return a.makeVerdict(ev, ev.Signal, tripCount, thr, st, uniq)
}

func (a *Analyzer) dedupOK(st *uidState, sig Signal, now time.Time) bool {
	last, ok := st.lastEmit[sig]
	if !ok {
		return true
	}
	return now.Sub(last) >= a.cfg.DedupCooldown
}

func (a *Analyzer) makeVerdict(ev Event, sig Signal, count, thr int, st *uidState, uniq int) *Verdict {
	v := &Verdict{
		When:       ev.When,
		UID:        ev.UID,
		GID:        st.gid,
		Signal:     sig,
		Count:      count,
		Threshold:  thr,
		Window:     a.cfg.Window,
		UniqueDsts: uniq,
		Dsts:       st.topDsts(sig, ev.When.Add(-a.cfg.Window)),
		Procs:      st.samples(sig, ev.When.Add(-a.cfg.Window)),
		Severity:   a.computeSeverity(),
	}
	return v
}

// each calls fn for the signals a verdict's signal is made of: itself, or
// every one that leaves the node for the distinct-destination count.
func (st *uidState) each(sig Signal, fn func(Signal)) {
	if sig != SignalUNIQDST {
		fn(sig)
		return
	}
	for _, s := range AllSignals {
		if s != SignalHTTPSelf {
			fn(s)
		}
	}
}

func (st *uidState) topDsts(sig Signal, cutoff time.Time) []DstCount {
	type key struct {
		dst  string
		port uint16
	}
	n := map[key]int{}
	st.each(sig, func(s Signal) {
		for _, h := range st.hits[s] {
			if !h.at.Before(cutoff) {
				n[key{h.dst, h.port}]++
			}
		}
	})
	out := make([]DstCount, 0, len(n))
	for k, c := range n {
		out = append(out, DstCount{IP: net.IP(k.dst), Port: k.port, Count: c})
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Count != b.Count {
			return a.Count > b.Count
		}
		if c := strings.Compare(string(a.IP), string(b.IP)); c != 0 {
			return c < 0
		}
		return a.Port < b.Port
	})
	if len(out) > topDsts {
		out = out[:topDsts]
	}
	return out
}

func (st *uidState) samples(sig Signal, cutoff time.Time) []procSample {
	var out []procSample
	st.each(sig, func(s Signal) {
		for _, p := range st.procs[s] {
			if !p.at.Before(cutoff) {
				out = append(out, p)
			}
		}
	})
	sort.SliceStable(out, func(i, j int) bool { return out[i].at.Before(out[j].at) })
	return out
}

// SampleDue reports whether this connection's process should be looked up
// now, before Observe takes the event: only while the uid is on its way to a
// verdict that can be emitted, and a bounded number of times per window.
func (a *Analyzer) SampleDue(ev Event) bool {
	if a == nil {
		return false
	}
	thr := a.thresholds[ev.Signal]
	if thr <= 0 {
		return false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	cutoff := ev.When.Add(-a.cfg.Window)
	n, uniq := 1, 0
	var ps []procSample
	st := a.uids[ev.UID]
	if st != nil {
		for _, h := range st.hits[ev.Signal] {
			if !h.at.Before(cutoff) {
				n++
			}
		}
		uniq = len(st.dstWindow)
		ps = st.procs[ev.Signal]
	}
	// on its way to the signal's own threshold, or to the distinct
	// destinations' (a scan of many hosts, a few connections each)
	far := n*sampleFrom < thr || !a.emitSoon(st, ev.Signal, ev.When)
	farUniq := ev.Signal == SignalHTTPSelf || (uniq+1)*sampleFrom < a.cfg.UniqueDstPerWindow ||
		!a.emitSoon(st, SignalUNIQDST, ev.When)
	if far && farUniq {
		return false
	}
	recent := 0
	for _, p := range ps {
		if !p.at.Before(cutoff) {
			recent++
		}
	}
	if recent == 0 {
		return true
	}
	if recent >= maxProcSample {
		return false
	}
	return ev.When.Sub(ps[len(ps)-1].at) >= a.cfg.Window/sampleEvery ||
		(st.sinceSample[ev.Signal]+1)*sampleStep >= thr
}

// emitSoon: the signal's dedup lets a verdict through within one window.
func (a *Analyzer) emitSoon(st *uidState, sig Signal, now time.Time) bool {
	if st == nil {
		return true
	}
	last, ok := st.lastEmit[sig]
	return !ok || now.Sub(last) >= a.cfg.DedupCooldown-a.cfg.Window
}

// AddSample records what the lookup SampleDue asked for found.
func (a *Analyzer) AddSample(ev Event, p procSample) {
	a.mu.Lock()
	defer a.mu.Unlock()
	st := a.uids[ev.UID]
	if st == nil {
		st = newUIDState()
		a.uids[ev.UID] = st
	}
	cutoff := ev.When.Add(-a.cfg.Window)
	ps := append(st.procs[ev.Signal], p)
	for len(ps) > 0 && ps[0].at.Before(cutoff) {
		ps = ps[1:]
	}
	st.procs[ev.Signal] = ps
	st.sinceSample[ev.Signal] = 0
}

func (a *Analyzer) computeSeverity() string {
	if a.cfg.NotifySeverity == "" {
		return "warning"
	}
	return a.cfg.NotifySeverity
}

// IsAllowed reports whether the analyzer should skip a uid+gid combo entirely.
// Root (uid=0) is always exempt: kernel-originated packets, cfm itself, and
// system services would otherwise dominate the signal.
func (a *Analyzer) IsAllowed(uid, gid uint32) bool {
	if uid == 0 {
		return true
	}
	if _, ok := a.cfg.AllowUIDs[uid]; ok {
		return true
	}
	if _, ok := a.cfg.AllowGIDs[gid]; ok {
		return true
	}
	return false
}

func ipKey(ipver int, b [16]byte) string {
	if ipver == 4 {
		return string(b[12:16])
	}
	return string(b[:])
}
