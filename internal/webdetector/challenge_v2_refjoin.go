package webdetector

import (
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"cfm/internal/logging"
)

// The ref join (signal=ref_join, 2026-12-02), logged in
// cfm.abuse_shadow.log: a solve whose page's resources were fetched, with that
// page's signature, from ANOTHER network. Since 2026-12-03 it feeds the
// automatic confirm (challenge_confirm_ask.go, CHALLENGE_V2_CONFIRM_ASK): a
// join completed at the verify is the would_ask member res_join, and every
// join counts its client for the vhost's ask_ctx join (refJoinHosts).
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
// One line per page signature and refJoinTTL window (a browser whose cookie
// lives on can write another after it), the first time both sides are seen:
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
// fetches per signature, one per network (networkPrefix: four addresses of
// one NAT pool keep room for a fetch from elsewhere). Anyone can send a
// well-formed p= (it cannot be checked without the page's inputs), so a
// flood can fill the ledger with fetch-only entries; a verify (which costs
// a PoW) then evicts one of them rather than being dropped. Full, a new
// fetch is not tracked (no line, never a decision); the attempts not
// tracked are written as a line of their own at most once a minute
// (state=full dropped=<attempts>), so a full ledger never reads as "no
// joins". The ASN of a fetching address is read (the ASN database alone,
// no DNS) only for a fetch from another network (networkPrefix) once the
// solve is known, so a
// flood of fetches for pages nobody solved costs no lookup.
//
// HONEST LIMITS: the page signature is in the page's HTML, so another
// machine handed the page reads as a join too (a shared link to a cached
// challenge page: edge_health Check F; an inline web gateway or AV web
// shield, Zscaler, Netskope and the like, that fetches the page's
// stylesheet from its own cloud: read the away_asn spread before trusting
// a join); a person whose page and stylesheet went over two different
// providers at once (a dual-SIM phone, a VPN that splits by app) joins.
// Without the ASN database every join is decided by the /16 rule, so a
// carrier-grade NAT pool spanning several /16s can join (asn=- away_asn=-
// says so on the line). result= is the solve's outcome as observeCorpus
// saw it: v2_reject for a Rung-1 reject; a solve the gate withheld (an
// unsolicited one) reads solved. A farm that fetches everything from the solving
// address, or nothing, never joins. Knob: ABUSE_SHADOW_REF_JOIN (under the
// ABUSE_SHADOW master).

const (
	refJoinTTL        = 3 * time.Minute
	refJoinMaxEntries = 65536
	refJoinMaxFetches = 4
	refJoinSweepGap   = 5 * time.Second
	refJoinFullGap    = time.Minute
	// refJoinIdleSweep: expired entries are swept this often whatever the
	// size, so a busy node holds about refJoinTTL of pages, not the cap.
	refJoinIdleSweep = 30 * time.Second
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
	dropped   int       // attempts not tracked since the last state=full line
	lastFull  time.Time // when the last state=full line was written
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
	if !on {
		refJoins.reset() // off, nothing sweeps: let the entries go
	}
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
// held); nil when full. An expired entry of the same key is reused in
// place. forSolve: a full ledger evicts a fetch-only entry for it.
func (o *refJoinLedger) entryLocked(key [16]byte, now time.Time, forSolve bool) *refJoinEntry {
	if o.m == nil {
		o.m = make(map[[16]byte]*refJoinEntry)
	}
	if e, ok := o.m[key]; ok {
		if !now.Before(e.exp) {
			*e = refJoinEntry{exp: now.Add(refJoinTTL)}
		}
		return e
	}
	if (len(o.m) >= refJoinMaxEntries && now.Sub(o.lastSweep) >= refJoinSweepGap) || now.Sub(o.lastSweep) >= refJoinIdleSweep {
		for k, e := range o.m {
			if !now.Before(e.exp) {
				delete(o.m, k)
			}
		}
		o.lastSweep = now
	}
	if len(o.m) >= refJoinMaxEntries && forSolve {
		// A bounded scan (map order is random): a map full of solved
		// entries must not cost a full scan per verify under the lock.
		n := 0
		for k, e := range o.m {
			if e.solve == nil {
				delete(o.m, k)
				break
			}
			if n++; n >= 64 {
				break
			}
		}
	}
	if len(o.m) >= refJoinMaxEntries {
		o.dropped++
		return nil
	}
	e := &refJoinEntry{exp: now.Add(refJoinTTL)}
	o.m[key] = e
	return e
}

// fullLineLocked is the state=full line due now ("" for none; o.mu held).
func (o *refJoinLedger) fullLineLocked(now time.Time) string {
	if o.dropped == 0 || now.Sub(o.lastFull) < refJoinFullGap {
		return ""
	}
	l := "[abuse-shadow] signal=ref_join state=full dropped=" + strconv.Itoa(o.dropped) +
		" max=" + strconv.Itoa(refJoinMaxEntries)
	o.dropped, o.lastFull = 0, now
	return l
}

// noteFetch records a page-signature fetch (serveResource) and writes the
// line when this fetch completes a join.
func (o *refJoinLedger) noteFetch(sig string, kind int, ip string, now time.Time) {
	if !refJoinOn.Load() || !resPageSigOK(sig) || ip == "" {
		return
	}
	f := refJoinFetch{at: now, ip: ip, kind: kind}
	net := refJoinNet(ip)
	o.mu.Lock()
	e := o.entryLocked(resPageTrackKey(sig), now, false)
	full := o.fullLineLocked(now)
	if e == nil || e.done {
		o.mu.Unlock()
		if full != "" {
			refJoinLog(full)
		}
		return
	}
	seen := false
	for _, x := range e.fetches {
		if refJoinNet(x.ip) == net {
			seen = true
			break
		}
	}
	if !seen && len(e.fetches) < refJoinMaxFetches {
		e.fetches = append(e.fetches, f)
	}
	s := e.solve
	o.mu.Unlock()
	if full != "" {
		refJoinLog(full)
	}
	if s != nil {
		o.tryJoin(sig, s, []refJoinFetch{f})
	}
}

// refJoinNet is an address's network key (networkPrefix), "" when it does
// not parse.
func refJoinNet(ip string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return ""
	}
	return networkPrefix(a).String()
}

// noteSolve records a scored web verify's page signature (observeCorpus) and
// writes the line when a fetch already seen completes the join.
//
// It reports whether the join completed now, from a fetch that came before
// the verify, or the page already joined for this client within the window
// (a retry after the ask) (would_ask's res_join member); most of a farm's come a second
// after it, and those count for the vhost's join context.
func (o *refJoinLedger) noteSolve(s *ChallengeSolve, sig *humanitySignals, passed bool, now time.Time) bool {
	if !refJoinOn.Load() || s == nil || !resPageSigOK(s.pageSig) || s.Scope != "web" || s.IP == "" {
		return false
	}
	sv := &refJoinSolve{at: now, ip: s.IP, host: s.Host, fp: s.TLSFP, ref: s.Ref,
		asn: s.ASN, input: hasTrustedInput(sig), passed: passed}
	o.mu.Lock()
	e := o.entryLocked(resPageTrackKey(s.pageSig), now, true)
	full := o.fullLineLocked(now)
	// One solve per page signature (IP, UA and cfm_chal: every reload and
	// tab of that browser while the cookie lives) and window: the first,
	// except that a pass replaces a recorded reject not yet joined (a
	// Rung-1 reject, then a pass). The window restarts at the verify, so a
	// fetch up to refJoinTTL after it still joins.
	// A re-verify of a page that already joined (the farm ignoring the
	// ask's token, a reload) is still joined for its own client: the
	// res_join member must not lapse on a retry.
	if e != nil && e.done && e.solve != nil && e.solve.ip == s.IP {
		o.mu.Unlock()
		if full != "" {
			refJoinLog(full)
		}
		return true
	}
	if e == nil || e.done || (e.solve != nil && (e.solve.passed || !passed)) {
		o.mu.Unlock()
		if full != "" {
			refJoinLog(full)
		}
		return false
	}
	e.solve = sv
	e.exp = now.Add(refJoinTTL)
	fs := append([]refJoinFetch(nil), e.fetches...)
	o.mu.Unlock()
	if full != "" {
		refJoinLog(full)
	}
	return o.tryJoin(s.pageSig, sv, fs)
}

// tryJoin writes the line for the first fetch in fs from another network,
// once per signature. The ASN lookups run outside the lock.
func (o *refJoinLedger) tryJoin(sig string, s *refJoinSolve, fs []refJoinFetch) bool {
	for _, f := range fs {
		away, asn := refJoinAway(s, f.ip)
		if !away {
			continue
		}
		o.mu.Lock()
		e := o.m[resPageTrackKey(sig)]
		if e == nil || e.done || e.solve != s {
			o.mu.Unlock()
			return false
		}
		e.done = true
		o.mu.Unlock()
		refJoinLog(refJoinLine(s, f, asn))
		// The vhost's join context (ask_ctx join): distinct verifying
		// NETWORKS (/24, /48) whose passing no-input solve joined, timed at
		// the join (the later of the fetch and the verify), so each counts
		// the full window. Not a rejected or input-bearing solve, and not
		// per address: three solves from one rented /24 never make it.
		if s.passed && !s.input {
			at := f.at
			if s.at.After(at) {
				at = s.at
			}
			if n := refJoinNet(s.ip); n != "" {
				refJoinHosts.note(s.host, n, at)
			}
		}
		return true
	}
	return false
}

// refJoinHosts counts, per vhost, the distinct verifying networks (/24,
// /48) whose passing no-input solve joined (the orphan ledger's type:
// bounded hosts and keys, 10 minutes); refJoinCtxMin of them put join in
// the vhost's ask_ctx (wouldAskCtx). Unlike orph, a third party cannot make
// it with fetches alone: each counted network costs a passing PoW solve
// from that network and a fetch from another network and ASN, so a griefer
// needs addresses in three networks per vhost. One who pays that gets the
// vhost's no-input visitors with a member one click each, nothing more.
var refJoinHosts orphanLedger

const refJoinCtxMin = 3

func refJoinLine(s *refJoinSolve, f refJoinFetch, awayASN uint) string {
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
		" away_ip=" + f.ip + " away_asn=" + asnStr(awayASN) + " kind=" + resKindNames[f.kind] +
		" lag_ms=" + strconv.FormatInt(f.at.Sub(s.at).Milliseconds(), 10)
	return line
}

func (o *refJoinLedger) reset() {
	o.mu.Lock()
	o.m, o.lastSweep, o.dropped, o.lastFull = nil, time.Time{}, 0, time.Time{}
	refJoinHosts.reset()
	o.mu.Unlock()
}
