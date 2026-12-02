package webdetector

import (
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"cfm/internal/logging"
)

// The ref join (signal=ref_join, 2026-12-02), LOG-ONLY in
// cfm.abuse_shadow.log: a solve whose page's resources were fetched, with that
// page's signature, from ANOTHER network. It decides nothing and is a member of
// nothing yet; a read decides whether it becomes one.
//
// Why: res_pg= reads the page-signature fetches AT the verify, but the
// c28caa00 farm on mail.mathematica.gr (orion, 2026-12-02) verified first and
// fetched the stylesheet through another proxy exit about a second later, so
// the solve line read res_pg=--- and only the res_orphan=othertok line that
// followed (same ref=) showed it: 516 of its solves in one night joined that
// way, and one person (several office PCs behind a public-sector NAT pool,
// one /24 and one ASN) did too. This join waits for both sides, in either
// order, and counts only a fetch from another NETWORK: another /24 (IPv4) or
// /48 (IPv6) than the solving address (networkPrefix), AND another ASN when
// both are known; with either ASN unknown, another /16 (IPv4) or /32 (IPv6)
// as well. A load-balanced egress inside one network or one ASN never joins.
//
// One line per page signature, the first time both sides are seen:
//
//	[abuse-shadow] signal=ref_join host=<host> ref=<ref> ip=<solving ip>
//	  asn=<n|-> fp=<tls fp|-> input=<0|1> result=<solved|v2_reject>
//	  away_ip=<fetching ip> away_asn=<n|-> kind=<css|bg|font> lag_ms=<n>
//
// lag_ms is the fetch's time minus the solve's (negative: the fetch came
// first). input=1 is a solve with trusted input as the confirm step reads it
// (hasTrustedInput): the people-cost column of a read.
//
// Bounds: refJoinMaxEntries signatures for refJoinTTL (a page's resources
// come within seconds of its verify, before or after), refJoinMaxFetches
// distinct fetching clients per signature. Full, a new signature is not
// tracked (no line, never a decision), and the drop is counted on the next
// line written (dropped=). The ASN of a fetching address is read (a live
// mmdb read, no DNS) only for a fetch from another /24 once the solve is
// known, so a flood of fetches for pages nobody solved costs no lookup.
//
// HONEST LIMITS: the page signature is in the page's HTML, so another
// machine handed the page reads as a join too (a shared link to a cached
// challenge page: edge_health Check F); a person whose page and stylesheet
// went over two different providers at once (a dual-SIM phone, a VPN that
// splits by app) joins. A farm that fetches everything from the solving
// address, or nothing, never joins. Knob: ABUSE_SHADOW_REF_JOIN (under the
// ABUSE_SHADOW master).

const (
	refJoinTTL        = 3 * time.Minute
	refJoinMaxEntries = 65536
	refJoinMaxFetches = 4
	refJoinSweepGap   = 5 * time.Second
)

// refJoinFetch is one page-signature fetch: who, when, which kind.
type refJoinFetch struct {
	at   time.Time
	ip   string
	kind int
}

// refJoinSolve is the solve side of a page signature.
type refJoinSolve struct {
	at                time.Time
	ip, host, fp, ref string
	asn               uint
	input, passed     bool
}

type refJoinEntry struct {
	exp     time.Time
	fetches []refJoinFetch
	solve   *refJoinSolve
	done    bool
}

type refJoinLedger struct {
	mu        sync.Mutex
	m         map[[16]byte]*refJoinEntry
	lastSweep time.Time
	dropped   int
}

var refJoins refJoinLedger

// refJoinOn is the knob (ABUSE_SHADOW && ABUSE_SHADOW_REF_JOIN), set on
// every engine build; refJoinASN the ASN-only resolver (0: unknown).
var (
	refJoinOn  atomic.Bool
	refJoinASN atomic.Pointer[func(ip string) uint]
)

// ConfigureRefJoin sets the knob and the ASN resolver (nil: every ASN reads
// unknown).
func ConfigureRefJoin(on bool, asn func(ip string) uint) {
	refJoinOn.Store(on)
	if asn == nil {
		refJoinASN.Store(nil)
		return
	}
	refJoinASN.Store(&asn)
}

// refJoinLog writes a ref_join line (a variable so tests can read it).
var refJoinLog = func(line string) { logging.LogfABUSESHADOW("%s", line) }

func refJoinASNOf(ip string) uint {
	if p := refJoinASN.Load(); p != nil {
		return (*p)(ip)
	}
	return 0
}

// refJoinAway reports a fetch from ip as another network than the solve's
// (the asn lookup runs only past the /24 test).
func refJoinAway(s *refJoinSolve, ip string) (bool, uint) {
	a, err1 := netip.ParseAddr(s.ip)
	b, err2 := netip.ParseAddr(ip)
	if err1 != nil || err2 != nil {
		return false, 0
	}
	a, b = a.Unmap(), b.Unmap()
	if a.Is4() != b.Is4() {
		// Another address family: the same machine over IPv4 and IPv6
		// (Happy Eyeballs), never read as another network.
		return false, 0
	}
	if networkPrefix(a) == networkPrefix(b) {
		return false, 0
	}
	bASN := refJoinASNOf(ip)
	if s.asn != 0 && bASN != 0 {
		return s.asn != bASN, bASN
	}
	wide := 16
	if !a.Is4() {
		wide = 32
	}
	pa, _ := a.Prefix(wide)
	pb, _ := b.Prefix(wide)
	return pa != pb, bASN
}

// entryLocked returns key's entry, creating it when there is room (o.mu
// held); nil when full.
func (o *refJoinLedger) entryLocked(key [16]byte, now time.Time) *refJoinEntry {
	if o.m == nil {
		o.m = make(map[[16]byte]*refJoinEntry)
	}
	if e, ok := o.m[key]; ok && now.Before(e.exp) {
		return e
	}
	if len(o.m) >= refJoinMaxEntries && now.Sub(o.lastSweep) >= refJoinSweepGap {
		for k, e := range o.m {
			if !now.Before(e.exp) {
				delete(o.m, k)
			}
		}
		o.lastSweep = now
	}
	if len(o.m) >= refJoinMaxEntries {
		o.dropped++
		return nil
	}
	e := &refJoinEntry{exp: now.Add(refJoinTTL)}
	o.m[key] = e
	return e
}

// noteFetch records a page-signature fetch (serveResource) and writes the
// line when this fetch completes a join.
func (o *refJoinLedger) noteFetch(sig string, kind int, ip string, now time.Time) {
	if !refJoinOn.Load() || !resPageSigOK(sig) || ip == "" {
		return
	}
	o.mu.Lock()
	e := o.entryLocked(resPageTrackKey(sig), now)
	if e == nil || e.done {
		o.mu.Unlock()
		return
	}
	f := refJoinFetch{at: now, ip: ip, kind: kind}
	seen := false
	for _, x := range e.fetches {
		if x.ip == ip {
			seen = true
			break
		}
	}
	if !seen && len(e.fetches) < refJoinMaxFetches {
		e.fetches = append(e.fetches, f)
	}
	s := e.solve
	o.mu.Unlock()
	if s != nil {
		o.tryJoin(sig, s, []refJoinFetch{f})
	}
}

// noteSolve records a web verify's page signature (observeCorpus) and writes
// the line when a fetch already seen completes the join.
func (o *refJoinLedger) noteSolve(s ChallengeSolve, input, passed bool, now time.Time) {
	if !refJoinOn.Load() || !resPageSigOK(s.pageSig) || s.Scope != "web" || s.IP == "" {
		return
	}
	sv := &refJoinSolve{at: now, ip: s.IP, host: s.Host, fp: s.TLSFP, ref: s.Ref,
		asn: s.ASN, input: input, passed: passed}
	o.mu.Lock()
	e := o.entryLocked(resPageTrackKey(s.pageSig), now)
	if e == nil || e.done || e.solve != nil {
		// One solve per page: a confirm re-post of the same page keeps the
		// first.
		o.mu.Unlock()
		return
	}
	e.solve = sv
	fs := append([]refJoinFetch(nil), e.fetches...)
	o.mu.Unlock()
	o.tryJoin(s.pageSig, sv, fs)
}

// tryJoin writes the line for the first fetch in fs from another network,
// once per signature. The ASN lookups run outside the lock.
func (o *refJoinLedger) tryJoin(sig string, s *refJoinSolve, fs []refJoinFetch) {
	for _, f := range fs {
		away, asn := refJoinAway(s, f.ip)
		if !away {
			continue
		}
		o.mu.Lock()
		e := o.m[resPageTrackKey(sig)]
		if e == nil || e.done {
			o.mu.Unlock()
			return
		}
		e.done = true
		dropped := o.dropped
		o.dropped = 0
		o.mu.Unlock()
		refJoinLog(refJoinLine(s, f, asn, dropped))
		return
	}
}

func refJoinLine(s *refJoinSolve, f refJoinFetch, awayASN uint, dropped int) string {
	asnStr := func(n uint) string {
		if n == 0 {
			return "-"
		}
		return strconv.FormatUint(uint64(n), 10)
	}
	fp := s.fp
	if fp == "" {
		fp = "-"
	}
	in, res := "0", "v2_reject"
	if s.input {
		in = "1"
	}
	if s.passed {
		res = "solved"
	}
	line := "[abuse-shadow] signal=ref_join host=" + logToken(truncateForLog(s.host, 120)) + " ref=" + s.ref +
		" ip=" + s.ip + " asn=" + asnStr(s.asn) + " fp=" + logToken(fp) + " input=" + in + " result=" + res +
		" away_ip=" + f.ip + " away_asn=" + asnStr(awayASN) + " kind=" + [resKinds]string{"css", "bg", "font"}[f.kind] +
		" lag_ms=" + strconv.FormatInt(f.at.Sub(s.at).Milliseconds(), 10)
	if dropped > 0 {
		line += " dropped=" + strconv.Itoa(dropped)
	}
	return line
}

func (o *refJoinLedger) reset() {
	o.mu.Lock()
	o.m, o.lastSweep, o.dropped = nil, time.Time{}, 0
	o.mu.Unlock()
}
