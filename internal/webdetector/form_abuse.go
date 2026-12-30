package webdetector

import (
	"encoding/json"
	"fmt"
	"hash/maphash"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"

	"cfm/internal/ipkey"
	"cfm/internal/logging"
)

// The form_abuse signal (docs/form-abuse.md §4, P9 F0). It reads
// the POSTs a vhost's form endpoints receive (registration, password reset,
// contact, newsletter; form_abuse_endpoints.go names them) and writes where an
// arm WOULD be proposed: a [abuse-shadow] signal=form_abuse line, a daily
// form_abuse detection_history row, and the readings in the admin-only
// vhost-profile. The signal itself challenges nothing; since 2026-12-11 the
// would_arm readings tick() returns feed the automatic form arm
// (form_autoarm.go, applyFormArms; kill switch CHALLENGE_V2_AUTO_FORM = 0).
//
// Package state (formAbuse), not the Engine's: a detectors.conf reload builds
// a new Engine and must not lose the 14-day baseline, which is also saved to
// FormAbusePath every FormAbuseSaveEvery (cmd/cfm/form_abuse_persist.go).
//
// Doctrine: a network or a fingerprint is a population, so a network's
// reading is its share against the vhost's own readers (lift), never its
// name; GR/CY is never a criterion; an unknown reading (no readers yet, no
// timed POST) never satisfies a rule.

// FormAbusePath is the baseline snapshot the daemon saves and restores (a var
// so the tests point it at a temp dir, CLAUDE.md §5).
var FormAbusePath = "/var/lib/cfm/form_abuse.json"

// FormAbuseSaveEvery is the daemon's save period.
const FormAbuseSaveEvery = 5 * time.Minute

// formAbuseOn is [webdetector] FORM_ABUSE_SHADOW (default on; every reload).
var formAbuseOn atomic.Bool

func init() { formAbuseOn.Store(true) }

// ConfigureFormAbuseShadow applies [webdetector] FORM_ABUSE_SHADOW.
func ConfigureFormAbuseShadow(on bool) { formAbuseOn.Store(on) }

const (
	formMaxEndpoints        = 2000 // per node
	formMaxEndpointsPerHost = 32
	formMaxLearnedPerHost   = 16
	formMaxLearnedPerNet    = 4 // endpoints one /24 (/48) may create on one vhost while it may still create a learned one
	formMaxCreatePerNet     = 8 // endpoints of any kind one /24 (/48) may create on one vhost
	formMaxCreateKeys       = 50000
	formSetCap              = 64 // clients of an endpoint
	formNetSetCap           = 16 // networks and ASNs of an endpoint (the top and a count)
	formBaseDaysMax         = 14
	formBaseDaysYoung       = 7 // fewer clean days: the baseline is young (base_young)
	formFloor24h            = 10
	formLineEvery           = 10 * time.Minute
	formLearnedIdle         = 48 * time.Hour
	formKnownIdle           = 15 * 24 * time.Hour

	// The readers (a vhost's document GETs per network, today and yesterday).
	formReaderNetsPerHost = 256
	formReadersMin        = 20 // fewer: lift unknown
	formASNCacheMax       = 65536

	// The "last document GET" memory: one slot per ipkey.Client, two
	// generations (a slot lives 5-10 minutes), a cap per generation and per
	// network per generation.
	formDocGen         = 5 * time.Minute
	formDocMaxPerGen   = 100000
	formDocMaxPerNet   = 256
	formDocMaxAge      = 10 * time.Minute
	formDocMaxPrevSeen = 0xffff

	// The candidate rules (§4 "The candidate rules"): a starting point for
	// the F0 read, not decided. Carried in every row's thresholds.
	formRelMult       = 5
	formMinClients    = 3
	formFastBarMs     = 3000 // the `fast` bar with no site reading, and its ceiling
	formLiftArm       = 8.0
	formLiftSharePct  = 50
	formSeqPct        = 80
	formAbsOK         = 5
	formAbsReadersDay = 500 // a "small reader audience": fewer document GETs a day
	// formYoungOK: the young rule (2026-12-14), an endpoint with fewer than
	// formBaseDaysYoung clean baseline days (new, partial-heavy or often
	// armed: formBaseline) and this many successes in 24 h, from
	// formMinClients clients, a lifted network and the absolute rule's
	// reader bar (no yesterday term). The fleet replay of 12-14 (8 nodes, 15-29 days of form_abuse
	// lines, 356 endpoints): at 50 only dreamworld.gr's registration farm
	// (52 at 02:26 on 12-14, 22 h before it was armed by hand), at 20 two
	// more registration forms, at 100 none.
	//
	// 50 → 10, and lift or h10 (or a registration's fast) instead of lift
	// alone (2026-12-16; the kinds' tells: rulesLocked): a
	// farm that is the site's audience reads its own network as the readers
	// (ikteorodopis.gr: AS25159 99 % of the POSTs and lift 1.4, because each
	// registration also fetched two other pages; every POST HTTP/1.0).
	formYoungOK = 10
	// formMarkArm: the mark rule (2026-12-16), a registration endpoint with
	// this many clients each holding formMarkOK+ successes in 24 h, lift or
	// not (a person does not register twice). The replay: ikteorodopis.gr
	// (15), eydamth.gr (5), dreamworld.gr (5) and planetgym.gr's member form
	// (3, people, or Joomla's 303 back to the form read as a success).
	formMarkArm = 3
	// formH10Pct: the share of HTTP/1.0 browser-UA POSTs that is the h10
	// term (a tell like fast and seq, for the relative and young rules).
	formH10Pct   = 50
	formGuardPct = 10 // JSON / non-browser share that keeps an endpoint unarmed
	formMarkOK   = 2  // successes from one client in 24 h: would_mark
	// posts to one known endpoint from one client in a day that write a
	// form_abuse_client row on their own (a person sends a form once or
	// twice, or a few more times past a validation error)
	formClientRowPosts = 5
	formSiteReaderMin  = 3 // a network with this many document GETs is the site's own
	// formLiftMemSec: how long an endpoint remembers the network and ASN
	// whose known lift made it read would_arm (lift_mem, readLocked).
	formLiftMemSec = 7 * 86400
)

// The per-hour counters of an endpoint.
const (
	fcPosts = iota
	fcOK
	fcTimed    // a matching document GET before the POST (delay known)
	fcFast     // timed and under the fast bar
	fcSeq      // the client's only document request on the host was the form page (or none)
	fcSeqKnown // the client's document requests were known (seq's base)
	fcAJAX
	fcJSON
	fcNonBrowser
	fcChal  // answered with the challenge (stored for replay, or the page)
	fcEdge  // answered by the edge itself (WAF / IP block)
	fcSt200 // origin status classes
	fcSt3xx
	fcSt4xx
	fcSt5xx
	fcStOther
	// fcFacts: POSTs that carried the edge's form facts (cfm-edge's line, column
	// 15); the automatic form arm needs them to know the AJAX share. Last,
	// so a snapshot from before it loads (a shorter array) and an older
	// daemon reads a newer one (the extra element is dropped).
	fcFacts
	// fcH10: POSTs over HTTP/1.0 whose UA claims a browser. No browser speaks
	// HTTP/1.0: a script that dresses as one (ikteorodopis.gr's registration
	// farm, 2026-12-16). Last, for the same snapshot reason as fcFacts.
	fcH10
	fcN
)

// formDelayBounds are the delay histogram's bin upper bounds (ms); the last
// bin is everything above.
var formDelayBounds = [...]int{500, 1000, 2000, 3000, 5000, 10000, 30000, 60000, 300000}

const formDelayBins = len(formDelayBounds) + 1

// formHourRing is 24 hourly slots, indexed by hour number (unix/3600).
type formHourRing struct {
	at int64
	c  [24][fcN]uint32
	// d: the delay histograms, [0] every timed POST, [1] those from the
	// site's own networks (formSiteReaderMin readers).
	d [24][2][formDelayBins]uint16
}

func (r *formHourRing) slot(h int64) int {
	if h > r.at {
		n := h - r.at
		if n > 24 {
			n = 24
		}
		for i := int64(1); i <= n; i++ {
			s := (r.at + i) % 24
			r.c[s] = [fcN]uint32{}
			r.d[s] = [2][formDelayBins]uint16{}
		}
		r.at = h
	}
	if h <= r.at-24 {
		return -1
	}
	return int(h % 24)
}

// valid reports whether slot hour r.at-i is inside the 24 h ending at h.
func (r *formHourRing) valid(i, h int64) bool {
	hr := r.at - i
	return hr > h-24 && hr <= h
}

// posts is the POSTs of the 24 h ending at hour h (the cheap read).
func (r *formHourRing) posts(h int64) int {
	n := 0
	for i := int64(0); i < 24; i++ {
		if !r.valid(i, h) {
			continue
		}
		if s := (r.at - i) % 24; s >= 0 {
			n += int(r.c[s][fcPosts])
		}
	}
	return n
}

func (r *formHourRing) sum(h int64) (c [fcN]int, d [2][formDelayBins]int) {
	for i := int64(0); i < 24; i++ {
		if !r.valid(i, h) {
			continue
		}
		s := (r.at - i) % 24
		if s < 0 {
			continue
		}
		for k := 0; k < fcN; k++ {
			c[k] += int(r.c[s][k])
		}
		for w := 0; w < 2; w++ {
			for b := 0; b < formDelayBins; b++ {
				d[w][b] += int(r.d[s][w][b])
			}
		}
	}
	return
}

// formMinRing is 10 one-minute slots of posts and successes.
type formMinRing struct {
	at int64
	c  [10][2]uint32
}

func (r *formMinRing) add(m int64, ok bool) {
	if m > r.at {
		n := m - r.at
		if n > 10 {
			n = 10
		}
		for i := int64(1); i <= n; i++ {
			r.c[(r.at+i)%10] = [2]uint32{}
		}
		r.at = m
	}
	if m <= r.at-10 {
		return
	}
	s := m % 10
	r.c[s][0]++
	if ok {
		r.c[s][1]++
	}
}

func (r *formMinRing) sum(m int64) (posts, ok int) {
	for i := int64(0); i < 10; i++ {
		mn := r.at - i
		if mn <= m-10 || mn > m {
			continue
		}
		s := mn % 10
		posts += int(r.c[s][0])
		ok += int(r.c[s][1])
	}
	return
}

// formMember is one client, network or ASN of an endpoint: its posts and a
// second count (successes for a client and an ASN, fast POSTs for a
// network) per hour.
type formMember struct {
	at   int64
	n    [24][2]uint16
	last int64
	d    formDayPair
	// cm: a client's last address and ASN (a client is an IPv6 /64, a row
	// names a real address); nil for a network or an ASN
	cm *formClientMeta
}

type formClientMeta struct {
	ip  string
	asn uint32
}

// formDayPair is a member's posts and second count for the UTC day being
// counted and the one before: a day's own numbers at its close (the hourly
// ring's window ends at the close, so it misses the day's first hour).
type formDayPair struct {
	day       int64
	cur, prev [2]uint16
}

func (p *formDayPair) add(day int64, second bool) {
	if day > p.day {
		if day == p.day+1 {
			p.prev = p.cur
		} else {
			p.prev = [2]uint16{}
		}
		p.cur, p.day = [2]uint16{}, day
	}
	t := &p.cur
	switch day {
	case p.day:
	case p.day - 1:
		t = &p.prev // a late record from yesterday
	default:
		return
	}
	if t[0] < 0xffff {
		t[0]++
	}
	if second && t[1] < 0xffff {
		t[1]++
	}
}

// of is day's counts (zero when it is neither the current day nor the one
// before).
func (p *formDayPair) of(day int64) (a, b int) {
	switch day {
	case p.day:
		return int(p.cur[0]), int(p.cur[1])
	case p.day - 1:
		return int(p.prev[0]), int(p.prev[1])
	}
	return 0, 0
}

// formDayCounts is an endpoint's posts, successes and fast POSTs for the UTC
// day being counted and the one before.
type formDayCounts struct {
	day       int64
	cur, prev [3]uint32
}

func (c *formDayCounts) add(day int64, ok, fast bool) {
	if day > c.day {
		if day == c.day+1 {
			c.prev = c.cur
		} else {
			c.prev = [3]uint32{}
		}
		c.cur, c.day = [3]uint32{}, day
	}
	t := &c.cur
	switch day {
	case c.day:
	case c.day - 1:
		t = &c.prev // a late record from yesterday
	default:
		return
	}
	t[0]++
	if ok {
		t[1]++
	}
	if fast {
		t[2]++
	}
}

func (c *formDayCounts) of(day int64) (posts, ok, fast int) {
	switch day {
	case c.day:
		return int(c.cur[0]), int(c.cur[1]), int(c.cur[2])
	case c.day - 1:
		return int(c.prev[0]), int(c.prev[1]), int(c.prev[2])
	}
	return 0, 0, 0
}

func (m *formMember) add(h int64, second bool) {
	if h > m.at {
		n := h - m.at
		if n > 24 {
			n = 24
		}
		for i := int64(1); i <= n; i++ {
			m.n[(m.at+i)%24] = [2]uint16{}
		}
		m.at = h
	}
	if h <= m.at-24 {
		return
	}
	s := h % 24
	if m.n[s][0] < 0xffff {
		m.n[s][0]++
	}
	if second && m.n[s][1] < 0xffff {
		m.n[s][1]++
	}
}

func (m *formMember) sum(h int64) (a, b int) {
	for i := int64(0); i < 24; i++ {
		hr := m.at - i
		if hr <= h-24 || hr > h {
			continue
		}
		s := hr % 24
		a += int(m.n[s][0])
		b += int(m.n[s][1])
	}
	return
}

// formSet is a capped set of members: at formSetCap, the member with the
// fewest posts in the last 24 h (the oldest on a tie) makes room.
type formSet map[string]*formMember

func (s formSet) add(key string, h, unix int64, second bool, max int) {
	day := unix / 86400
	m := s[key]
	if m == nil {
		if len(s) >= max {
			var vk string
			vn, vl := -1, int64(0)
			for k, x := range s {
				n, _ := x.sum(h)
				if vn < 0 || n < vn || (n == vn && x.last < vl) {
					vk, vn, vl = k, n, x.last
				}
			}
			delete(s, vk)
		}
		m = &formMember{at: h}
		s[strings.Clone(key)] = m
	}
	m.last = unix
	m.add(h, second)
	m.d.add(day, second)
}

// prune drops the members with nothing in the last 24 h nor today or
// yesterday (the day counters): sets shrink as an attack ends.
func (s formSet) prune(h, day int64) {
	for k, m := range s {
		if a, _ := m.sum(h); a > 0 {
			continue
		}
		if a, _ := m.d.of(day); a > 0 {
			continue
		}
		if a, _ := m.d.of(day - 1); a > 0 {
			continue
		}
		delete(s, k)
	}
}

func (ep *formEP) prune(unix int64) {
	h, day := unix/3600, unix/86400
	ep.clients.prune(h, day)
	ep.nets.prune(h, day)
	ep.asns.prune(h, day)
}

// formDay is one finished day of an endpoint (the baseline's input).
type formDay struct {
	Day   int64 `json:"day"` // unix/86400 (UTC)
	Posts int   `json:"posts"`
	OK    int   `json:"ok"`
	// Clean: the day's POSTs that were not suspect (not fast, not from a
	// network with lift >= formLiftArm).
	Clean int  `json:"clean"`
	Arm   bool `json:"arm,omitempty"` // the day read would_arm=1: never a baseline day
	// Partial: the windows did not cover the whole day (the daemon started
	// after its first hour, the close came more than an hour late, or days
	// were missed): the counts are a part of the day, never a baseline day.
	Partial bool `json:"partial,omitempty"`
}

type formEP struct {
	host, key, kind string
	learned         bool
	// page: matched by a known line with no query (key == path): the key
	// is the form's page. A query-routed or learned endpoint has none (its
	// path is a front controller, or any page: /index.php?route=…, /?na=s)
	page     bool
	hr       formHourRing
	min      formMinRing
	clients  formSet
	nets     formSet
	asns     formSet
	days     []formDay
	dc       formDayCounts
	day      int64 // the UTC day being accumulated
	armToday bool
	armRule  string // the rule and terms of the day's first would_arm reading
	armWhy   string
	// memNet / memASN: the top network and ASN (the ASN as digits) whose
	// KNOWN lift last made this endpoint read would_arm, until memUntil
	// (unix): the remembered lift (lift_mem, readLocked)
	memNet, memASN string
	memUntil       int64
	creator        string // the learnNet key that created it ("" after a load)
	lastLine       int64
	lastSeen       int64
}

type formReaders struct {
	day              int64
	cur, prev        map[string]uint32
	curOther, prevOt uint32
	curTot, prevTot  uint32
}

func (r *formReaders) roll(day int64) {
	// never back: a late record (a lagging log line read after the
	// midnight tick rolled) must not wipe the readers (addAt)
	if day <= r.day {
		return
	}
	if r.day == day-1 {
		r.prev, r.prevOt, r.prevTot = r.cur, r.curOther, r.curTot
	} else {
		r.prev, r.prevOt, r.prevTot = map[string]uint32{}, 0, 0
	}
	r.cur, r.curOther, r.curTot = map[string]uint32{}, 0, 0
	r.day = day
}

func (r *formReaders) add(net string) {
	r.cur, r.curOther = formReaderAdd(r.cur, r.curOther, net)
	r.curTot++
}

// addAt counts a read of day: today's, or yesterday's for a record that
// arrives after the roll; an older one is dropped.
func (r *formReaders) addAt(net string, day int64) {
	switch {
	case day >= r.day:
		r.roll(day)
		r.add(net)
	case day == r.day-1:
		r.prev, r.prevOt = formReaderAdd(r.prev, r.prevOt, net)
		r.prevTot++
	}
}

func formReaderAdd(m map[string]uint32, other uint32, net string) (map[string]uint32, uint32) {
	if m == nil {
		m = map[string]uint32{}
	}
	if n, ok := m[net]; ok {
		m[net] = n + 1
		return m, other
	}
	if len(m) >= formReaderNetsPerHost {
		return m, other + 1
	}
	m[strings.Clone(net)] = 1
	return m, other
}

func (r *formReaders) of(net string) int { return int(r.cur[net] + r.prev[net]) }

// overflow reports whether some networks' reads were counted only in the
// total (past formReaderNetsPerHost): a network or an ASN read as 0 is then
// unknown, never "never read the site".
func (r *formReaders) overflow() bool { return r.curOther+r.prevOt > 0 }
func (r *formReaders) total() int     { return int(r.curTot + r.prevTot) }

// formDocSlot is one client's last document GET: which host and page (hashes),
// when (unix ms), and how many document GETs it made on that host.
type formDocSlot struct {
	host, path uint64
	at         int64
	docs       uint16
}

type formDocMem struct {
	mu                sync.Mutex
	cur, prev         map[string]formDocSlot
	curNets, prevNets map[string]uint16
	rotated           int64 // unix ms: the current generation's start
	prevStart         int64 // the previous generation's start
	dropped           uint64
}

func (m *formDocMem) rotateLocked(nowMs int64) {
	m.prev, m.prevNets = m.cur, m.curNets
	m.cur = make(map[string]formDocSlot, 1024)
	m.curNets = make(map[string]uint16, 256)
	m.prevStart, m.rotated = m.rotated, nowMs
	if m.prev == nil {
		m.prevStart = nowMs
	}
}

func (m *formDocMem) note(client, net string, host, path uint64, atMs int64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.cur == nil || atMs-m.rotated >= formDocGen.Milliseconds() || len(m.cur) >= formDocMaxPerGen {
		m.rotateLocked(atMs)
	}
	if s, ok := m.cur[client]; ok {
		if atMs < s.at && s.at-atMs <= time.Hour.Milliseconds() {
			return // a late GET: the slot keeps the newer read
		}
		// (over an hour older: the clock stepped back; the new read wins)
		if s.host == host {
			if s.docs < formDocMaxPrevSeen {
				s.docs++
			}
		} else {
			s.docs = 1
		}
		s.host, s.path, s.at = host, path, atMs
		m.cur[client] = s
		return
	}
	if m.curNets[net] >= formDocMaxPerNet {
		m.dropped++
		return
	}
	s := formDocSlot{host: host, path: path, at: atMs, docs: 1}
	if p, ok := m.prev[client]; ok && p.host == host && p.docs < formDocMaxPrevSeen {
		s.docs = p.docs + 1
	}
	m.cur[strings.Clone(client)] = s
	m.curNets[strings.Clone(net)]++
}

// get is a client's last document GET. known=false when its absence means
// nothing: the client's network reached the per-network cap, or the
// previous generation is shorter than formDocGen (the start, or a rotation
// forced by the per-generation cap under load), so the memory may cover less
// than formDocGen. Known, an absence means no document GET in the last
// 5-10 minutes.
func (m *formDocMem) get(client, net string, atMs int64) (s formDocSlot, found, known bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.cur[client]
	if !ok {
		s, ok = m.prev[client]
	}
	if ok && atMs-s.at <= formDocMaxAge.Milliseconds() && s.at <= atMs+1000 {
		return s, true, true
	}
	if m.cur == nil || m.curNets[net] >= formDocMaxPerNet || m.prevNets[net] >= formDocMaxPerNet ||
		m.rotated-m.prevStart < formDocGen.Milliseconds() {
		return formDocSlot{}, false, false
	}
	return formDocSlot{}, false, true
}

type formLedger struct {
	mu       sync.Mutex
	eps      map[string]*formEP // host + "\x00" + key
	perHost  map[string]int
	learned  map[string]int // host -> learned endpoints
	learnNet map[string]int // host + "\x00" + net -> live endpoints (any kind) it created
	// fullUntil: a host ("" = the node) at its endpoint cap with nothing to
	// evict is not scanned again before this time (an endpoint flood costs
	// one scan a minute, not one a POST)
	fullUntil map[string]int64
	readers   map[string]*formReaders
	// formPages: host + "\x00" + a known endpoint's page path -> endpoints
	// on it. A GET of that page is not a read of the site (formPageKey).
	formPages map[string]int
	asnCache  map[string]uint // reader network -> ASN (current generation)
	asnPrev   map[string]uint
	tracked   atomic.Pointer[map[string]struct{}]
	docs      formDocMem
	asnFn     atomic.Pointer[func(string) uint]
	emit      atomic.Pointer[func(HistoryEvent)]
	seed      maphash.Seed
	// started is the time of the first request this process observed (rec
	// time): a day that began more than an hour before it was not wholly
	// counted (formDay.Partial).
	started atomic.Int64
	lastAt  atomic.Int64
	// clock caches formNow's second: a record is checked against it, and
	// the wall clock is read again only when a record looks ahead of it
	clock atomic.Int64
	// trackSince: when each tracked host's document GETs began to be
	// remembered (unix ms); before formDocMaxAge of it, a POST with no GET
	// remembered is unknown, not "read nothing".
	trackSince map[string]int64
}

var formAbuse = newFormLedger()

// formNow is the wall clock a record's time is checked against
// (formTestLedger pins it).
var formNow = time.Now

// aheadOfClock reports whether unix is more than an hour ahead of the wall
// clock, reading the clock only when the cached second says so.
func (l *formLedger) aheadOfClock(unix int64) bool {
	if unix <= l.clock.Load()+3600 {
		return false
	}
	now := formNow().Unix()
	l.clock.Store(now)
	return unix > now+3600
}

func newFormLedger() *formLedger {
	l := &formLedger{
		eps:        map[string]*formEP{},
		perHost:    map[string]int{},
		learned:    map[string]int{},
		learnNet:   map[string]int{},
		fullUntil:  map[string]int64{},
		readers:    map[string]*formReaders{},
		formPages:  map[string]int{},
		asnCache:   map[string]uint{},
		trackSince: map[string]int64{},
		seed:       maphash.MakeSeed(),
	}
	empty := map[string]struct{}{}
	l.tracked.Store(&empty)
	return l
}

// configure hands the ledger the current Engine's ASN reader and history
// sink (every reload; nil clears).
func (l *formLedger) configure(asn func(string) uint, emit func(HistoryEvent)) {
	if asn == nil {
		l.asnFn.Store(nil)
	} else {
		l.asnFn.Store(&asn)
	}
	if emit == nil {
		l.emit.Store(nil)
	} else {
		l.emit.Store(&emit)
	}
}

func (l *formLedger) asnOf(ip string) uint {
	if f := l.asnFn.Load(); f != nil && *f != nil {
		return (*f)(ip)
	}
	return 0
}

func (l *formLedger) hash(s string) uint64 { return maphash.String(l.seed, s) }

func (l *formLedger) isTracked(host string) bool {
	_, ok := (*l.tracked.Load())[host]
	return ok
}

// retrackLocked republishes the tracked-host set (the hosts with an endpoint),
// read lock-free by every GET.
func (l *formLedger) retrackLocked() {
	m := make(map[string]struct{}, len(l.perHost))
	for h, n := range l.perHost {
		if n > 0 {
			m[h] = struct{}{}
		}
	}
	l.tracked.Store(&m)
}

// formClientNet is a request's client key (ipkey.Client) and network (/24,
// /48); ok=false for an address netip cannot parse.
func formClientNet(ip string) (client, network string, ok bool) {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return "", "", false
	}
	return ipkey.Client(ip), networkPrefix(a).String(), true
}

// formDocPath is the path of a GET that counts as a document: not an asset,
// not CFM's own, not an edge endpoint.
func formDocPath(uri string) (string, bool) {
	p, _, _ := strings.Cut(uri, "?")
	if p == "" || isStaticAssetPath(p) || isCFMOwnPath(p) || isEdgeOwnEndpoint(uri) {
		return "", false
	}
	return p, true
}

// formBrowserUA: a UA that claims a browser and no bot.
func formBrowserUA(ua string) bool {
	return strings.Contains(strings.ToLower(ua), "mozilla/") && !isBotUA(ua)
}

// observe is the per-request hook (Engine.ingest), off the engine lock.
func (l *formLedger) observe(rec LogRec, host string, at time.Time, bypassed func(string) bool) {
	if !formAbuseOn.Load() || rec.Bypass || host == "" {
		return
	}
	// Coverage: a first request, or one after more than an hour with none
	// observed (the daemon or a switch was off), starts it anew, so a day
	// that began before it is partial (formDay.Partial).
	unix := at.Unix()
	if unix <= 0 || l.aheadOfClock(unix) {
		return // no time, or one ahead of the clock: never counted
	}
	prev := l.lastAt.Load()
	if prev != 0 && unix < prev-2*86400 {
		// Days older than the newest record: a backlog, or the clock
		// stepped back after running ahead. The wall clock tells them
		// apart (read only here): after a step back the newest is trusted
		// no more, or every record would read as days old until a restart.
		now := formNow().Unix()
		l.clock.Store(now)
		if prev <= now+3600 {
			return // a backlog record: not this ledger's days
		}
		l.lastAt.CompareAndSwap(prev, 0)
		prev = l.lastAt.Load()
	}
	for unix > prev {
		if l.lastAt.CompareAndSwap(prev, unix) {
			if prev == 0 || unix-prev > 3600 {
				l.started.Store(unix)
			}
			break
		}
		prev = l.lastAt.Load()
	}
	// The parsers lowercase the method (parseTSVCols, the log adapter).
	switch strings.ToLower(rec.Method) {
	case "get":
		l.observeGet(rec, host, at)
	case "post":
		if bypassed != nil && bypassed(rec.IP) {
			return
		}
		l.observePost(rec, host, at)
	}
}

func (l *formLedger) observeGet(rec LogRec, host string, at time.Time) {
	if !l.isTracked(host) || rec.Status >= 400 {
		return
	}
	p, ok := formDocPath(rec.URI)
	if !ok || !formBrowserUA(rec.UA) {
		return
	}
	client, network, ok := formClientNet(rec.IP)
	if !ok {
		return
	}
	np := formNormPath(p)
	l.docs.note(client, network, l.hash(host), l.hash(np), at.UnixMilli())
	day := at.Unix() / 86400
	l.mu.Lock()
	if l.formPages[host+"\x00"+np] > 0 {
		// the form's own page: the pool that posts to it fetches it first,
		// and counted as a reader it made itself the site's audience
		l.mu.Unlock()
		return
	}
	r := l.readers[host]
	if r == nil {
		r = &formReaders{}
		l.readers[host] = r
	}
	r.addAt(network, day)
	l.mu.Unlock()
}

// formLearnable reports whether a POST no known line names may be a learned
// endpoint: not an admin, login, cron, XML-RPC, cart or REST call, not an
// asset or CFM's own, and answered by the origin with a 200 or a redirect.
func formLearnable(rec LogRec, path string) bool {
	if isStaticAssetPath(path) || isCFMOwnPath(path) || isEdgeOwnEndpoint(rec.URI) {
		return false
	}
	for _, w := range [...]string{"/wp-admin", "/wp-login", "login", "/wp-cron", "xmlrpc", "/wp-json", "/administrator", "/cart"} {
		if strings.Contains(path, w) {
			return false
		}
	}
	if strings.Contains(rec.URI, "wc-ajax=") || strings.Contains(rec.URI, "rest_route=") {
		return false
	}
	// (A client that is not a browser creates no learned endpoint either:
	// observePost.)
	if formScriptPath(path) {
		return false
	}
	if !formFromOrigin(rec) {
		return false
	}
	return rec.Status == 200 || (rec.Status >= 301 && rec.Status <= 303)
}

// formScriptPath reports a path that is not a form a person fills: a
// plugin's or WordPress's own script (LiteSpeed Cache's guest.vary.php,
// which every visitor posts; TranslatePress' trp-ajax.php) or an API. The
// first fleet read (2026-12-10) filled the learned slots with them.
func formScriptPath(path string) bool {
	for _, w := range [...]string{"/wp-content/", "/wp-includes/", "/api/"} {
		if strings.Contains(path, w) {
			return true
		}
	}
	return strings.HasSuffix(path, "/api")
}

func formFromOrigin(rec LogRec) bool {
	return strings.HasPrefix(rec.UpstreamName, "cfm_apache") || (rec.UpstreamName == "" && rec.Upstream)
}

// formKindOf is a POST's kind: the known table's, the account page's split by
// the edge's form facts, or "learned"; ok=false when it is not counted.
//
// pathOnly: a known line whose pattern names no query keys the endpoint on
// its path alone, so a client cannot split one form into many keys by
// changing a routing value (/register?action=x0, x1, …).
func formKindOf(rec LogRec, path, rawQuery string, ff formField, hasFF bool) (kind string, pathOnly, ok bool) {
	line, known := formClassify(path, rawQuery)
	if known {
		if line.Exclude {
			return "", false, false
		}
		pathOnly = !strings.Contains(line.Pattern, "?")
		if line.Kind == "reset" && formResetTwoStep(line.Pattern) && hasFF && ff.BodyRead && len(ff.Fields) == 0 {
			// A reset flow posts twice to the same endpoint: the request
			// (user_login, and WooCommerce's nonce: the mail goes out) and,
			// from the mailed link, the new password (reset_key, password_1,
			// pass1, rp_key, …, none of them a FORM_FIELDS name; WooCommerce's
			// action=newaccount too). Only the request can mail anyone;
			// counting both read every person twice (tiefagasimero.com
			// 2026-12-11: ~8 people, 16 POSTs). The step is a body carrying
			// no form-field name at all: a registration, contact or
			// newsletter body posted to the reset URL (their handlers run on
			// any URL) still counts when it carries a FORM_FIELDS name, and so does a POST with no facts (b=0).
			// Never keyed on the query: PHP acts on the last `action=`.
			return "", false, false
		}
		if formAccountPage(line.Pattern) && hasFF && ff.BodyRead {
			switch {
			case ff.has("woocommerce-lost-password-nonce"):
				return "reset", pathOnly, true
			case ff.has("register") || ff.has("woocommerce-register-nonce"):
				return "register", pathOnly, true
			default:
				// a login (or any other form) on the account page: the
				// login ledger's, not this signal's
				return "", false, false
			}
		}
		if formAccountPage(line.Pattern) {
			// The account page carries the login form too: with no facts
			// (b=0, an older edge) the POST is unknown, never a registration.
			return "", false, false
		}
		return line.Kind, pathOnly, true
	}
	if formLearnable(rec, path) {
		return "learned", false, true
	}
	return "", false, false
}

func (l *formLedger) observePost(rec LogRec, host string, at time.Time) {
	key, path, q := formEndpointKey(rec.URI)
	ff, hasFF := parseFormField(rec.Form)
	if hasFF && ff.AjaxAction != "" && formAdminAjaxPath(path) && !formKeyHasAction(key) {
		// An AJAX form submit with its action in the BODY (the edge's aa=):
		// keyed per action. Only on a URL whose query carries no `action`:
		// where it does, the key stays the query's, as before aa existed.
		// admin-ajax would run the body's (PHP's request_order "GP"), but
		// the edge reads the name lowercased and cannot see an `action[]`
		// array, so a crafted body field could otherwise move a query-routed
		// endpoint's flood (the Newsletter's action=tnp, which arms) to
		// another key, or out of the ledger.
		q = "action=" + ff.AjaxAction
		key = path + "?" + q
	}
	kind, pathOnly, ok := formKindOf(rec, path, q, ff, hasFF)
	if !ok {
		return
	}
	if pathOnly {
		key = path
	}
	client, network, ok := formClientNet(rec.IP)
	if !ok {
		return
	}
	asn := l.asnOf(rec.IP)
	atMs := at.UnixMilli()
	unix := at.Unix()
	hour := unix / 3600
	hostH := l.hash(host)

	// The delay since the client's GET of the page the POST was sent from:
	// its Referer's path on this host, or the POST's own path without one.
	delay := -1
	slot, found, docsKnown := l.docs.get(client, network, atMs)
	seq := !found // no document GET remembered: read nothing (when known)
	if found && slot.host != hostH {
		found, seq = false, true // its last read was another vhost
	}
	if found {
		s := slot
		seq = s.docs <= 1
		want := uint64(0)
		if rp, ok := formRefPath(rec.Ref, host); ok {
			want = l.hash(rp)
		} else if rec.Ref == "" || rec.Ref == "-" {
			want = l.hash(path)
		}
		if want != 0 && s.path == want && atMs >= s.at {
			delay = int(atMs - s.at)
		}
	}

	origin := formFromOrigin(rec)
	chal := strings.HasPrefix(rec.UpstreamName, "cfm_challenge")
	// An AJAX form submit's answer is a 200 JSON whether the plugin took the
	// submit or rejected it (formAjaxFormKey): only a login cookie on it (an
	// account created and logged in) is a known success there; its status
	// never is.
	ajaxForm := formAjaxFormKey(key)
	success := origin && ((hasFF && ff.LoggedIn) || (!ajaxForm &&
		((rec.Status >= 301 && rec.Status <= 303) ||
			(rec.Status == 200 && (kind == "contact" || kind == "newsletter" || kind == "learned")))))

	l.mu.Lock()
	defer l.mu.Unlock()
	ek := host + "\x00" + key
	ep := l.eps[ek]
	if ep == nil {
		// Only an answer the site (or the challenge) gave creates an
		// endpoint: an edge block or an origin 4xx/5xx to a path nobody
		// serves (POST /x0/register) takes no slot.
		if !(chal || (origin && rec.Status < 400)) {
			return
		}
		nk := host + "\x00" + network
		if l.learnNet[nk] >= formMaxCreatePerNet || (l.learnNet[nk] == 0 && len(l.learnNet) >= formMaxCreateKeys) {
			return
		}
		if kind == "learned" && (l.learned[host] >= formMaxLearnedPerHost || l.learnNet[nk] >= formMaxLearnedPerNet) {
			return
		}
		// Only a browser creates a learned endpoint: an app, a device, a
		// licence check or the site's own cron posting to a script is not
		// a form (the 2026-12-10 fleet read). Once a browser has created
		// it, every client's POST counts, scripted ones included.
		if kind == "learned" && !formBrowserUA(rec.UA) {
			return
		}
		if l.perHost[host] >= formMaxEndpointsPerHost && !l.evictOrFullLocked(host, unix) {
			return
		}
		if len(l.eps) >= formMaxEndpoints && !l.evictOrFullLocked("", unix) {
			return
		}
		if kind == "learned" {
			l.learned[host]++
		}
		l.learnNet[nk]++
		ep = &formEP{host: host, key: key, kind: kind, learned: kind == "learned", creator: nk,
			page:    kind != "learned" && pathOnly && !strings.Contains(key, "?"),
			clients: formSet{}, nets: formSet{}, asns: formSet{}, day: unix / 86400}
		l.eps[ek] = ep
		l.perHost[host]++
		l.pageAddLocked(ep, 1)
		if l.perHost[host] == 1 {
			l.trackSince[host] = atMs
			l.retrackLocked()
		}
	}
	if since, ok := l.trackSince[host]; !ok || atMs-since < formDocMaxAge.Milliseconds() {
		docsKnown = found // before the memory covered this host, an absence is unknown
	}
	// One key, one endpoint: the account page's register and reset POSTs
	// (/my-account and /my-account/lost-password are two keys) never share
	// one, so the first kind names it.
	if unix > ep.lastSeen {
		ep.lastSeen = unix // a late record never moves it back
	}
	s := ep.hr.slot(hour)
	if s < 0 {
		return
	}
	c := &ep.hr.c[s]
	c[fcPosts]++
	ep.dc.add(unix/86400, success, delay >= 0 && delay < formFastBarMs)
	ep.min.add(unix/60, success)
	if success {
		c[fcOK]++
	}
	fast := false
	siteOwn := false
	if r := l.readers[host]; r != nil && r.of(network) >= formSiteReaderMin {
		siteOwn = true
	}
	if delay >= 0 {
		c[fcTimed]++
		b := formDelayBin(delay)
		if ep.hr.d[s][0][b] < 0xffff {
			ep.hr.d[s][0][b]++
		}
		if siteOwn && ep.hr.d[s][1][b] < 0xffff {
			ep.hr.d[s][1][b]++
		}
		if delay < formFastBarMs {
			fast = true
			c[fcFast]++
		}
	}
	if docsKnown {
		c[fcSeqKnown]++
		if seq {
			c[fcSeq]++
		}
	}
	if hasFF {
		c[fcFacts]++
	}
	if hasFF && ff.AJAX {
		c[fcAJAX]++
	}
	if hasFF && ff.JSON {
		c[fcJSON]++
	}
	if !formBrowserUA(rec.UA) {
		c[fcNonBrowser]++
	} else if strings.EqualFold(rec.Proto, "http/1.0") {
		c[fcH10]++
	}
	switch {
	case chal:
		c[fcChal]++
	case !origin:
		c[fcEdge]++
	case rec.Status >= 200 && rec.Status < 300:
		c[fcSt200]++
	case rec.Status >= 300 && rec.Status < 400:
		c[fcSt3xx]++
	case rec.Status >= 400 && rec.Status < 500:
		c[fcSt4xx]++
	case rec.Status >= 500:
		c[fcSt5xx]++
	default:
		c[fcStOther]++
	}
	ep.clients.add(client, hour, unix, success, formSetCap)
	if m := ep.clients[client]; m != nil && (m.cm == nil || m.cm.ip != rec.IP) {
		m.cm = &formClientMeta{ip: strings.Clone(rec.IP), asn: uint32(asn)}
	}
	ep.nets.add(network, hour, unix, fast, formNetSetCap)
	if asn != 0 {
		ep.asns.add(strconv.FormatUint(uint64(asn), 10), hour, unix, success, formNetSetCap)
	}
}

// formRefPath is a Referer's normalised path when it names this host.
func formRefPath(ref, host string) (string, bool) {
	if ref == "" || ref == "-" {
		return "", false
	}
	r := strings.ToLower(ref)
	switch {
	case strings.HasPrefix(r, "https://"):
		r = r[8:]
	case strings.HasPrefix(r, "http://"):
		r = r[7:]
	default:
		return "", false
	}
	h, p, _ := strings.Cut(r, "/")
	if i := strings.IndexByte(h, '@'); i >= 0 {
		h = h[i+1:]
	}
	if normalizeHost(h) != host {
		return "", false
	}
	p, _, _ = strings.Cut("/"+p, "?")
	p, _, _ = strings.Cut(p, "#")
	return formNormPath(p), true
}

func formDelayBin(ms int) int {
	for i, b := range formDelayBounds {
		if ms < b {
			return i
		}
	}
	return len(formDelayBounds)
}

// formHistP50 is a histogram's median as its bin's upper bound (ms); -1 when
// empty, and the last bound + 1 for the open bin.
func formHistP50(h [formDelayBins]int) int {
	n := 0
	for _, x := range h {
		n += x
	}
	if n == 0 {
		return -1
	}
	acc := 0
	for i, x := range h {
		acc += x
		if acc*2 >= n {
			if i < len(formDelayBounds) {
				return formDelayBounds[i]
			}
			return formDelayBounds[len(formDelayBounds)-1] + 1
		}
	}
	return -1
}

// FormAbuseReading is one endpoint's readings (the line, the daily row and
// the vhost-profile's forms block).
type FormAbuseReading struct {
	Host     string `json:"host"`
	Path     string `json:"path"`
	Kind     string `json:"kind"`
	Posts10m int    `json:"posts10m"`
	OK10m    int    `json:"ok10m"`
	Posts24h int    `json:"posts24h"`
	OK24h    int    `json:"ok24h"`
	// Base is the 25th percentile of the clean daily counts (0 counts as 1);
	// BaseDays the clean days it was read from (fewer than 7: young).
	Base        int    `json:"base"`
	BaseDays    int    `json:"base_days"`
	Clients     int    `json:"clients"`
	Nets        int    `json:"nets"`
	ASNs        int    `json:"asns"`
	Timed       int    `json:"timed"`
	FastP50     int    `json:"fast_p50_ms"`      // -1 unknown
	FastSiteP50 int    `json:"fast_site_p50_ms"` // -1 unknown
	SeqPct      int    `json:"seq_pct"`          // of SeqKnown
	SeqKnown    int    `json:"seq_known"`        // POSTs whose client's document GETs were known
	AJAXPct     int    `json:"ajax_pct"`
	JSONPct     int    `json:"json_pct"`
	NonBrowser  int    `json:"non_browser_pct"`
	H10Pct      int    `json:"h10_pct"` // POSTs over HTTP/1.0 with a browser UA
	Status      string `json:"st"`
	Readers     int    `json:"readers"`
	TopNet      string `json:"top_net,omitempty"`
	LiftNet     string `json:"lift_net,omitempty"` // <net>:<lift>:<pct of posts>; lift "?" unknown
	TopASN      string `json:"top_asn,omitempty"`
	LiftASN     string `json:"lift_asn,omitempty"`
	// the top network (ASN) read lifted: lift >= formLiftArm with
	// formLiftSharePct of the POSTs (its lift_net / lift_asn term)
	liftedNet, liftedASN bool
	// the AJAX POSTs and the POSTs that carried form facts in 24 h (the
	// automatic form arm's guards, form_autoarm.go)
	ajaxPosts, factsPosts int
	WouldArm              bool   `json:"would_arm"`
	Rule                  string `json:"rule,omitempty"`
	Why                   string `json:"why"`
	WouldMark             int    `json:"would_mark"` // clients with formMarkOK+ successes in 24 h (register)
}

func formPct(a, b int) int {
	if b <= 0 {
		return 0
	}
	return a * 100 / b
}

// formBaseline is the 25th percentile of the clean counts of the finished
// days that did not read would_arm, and how many there were.
func formBaseline(days []formDay) (base, n int) {
	var xs []int
	for _, d := range days {
		if !d.Arm && !d.Partial {
			xs = append(xs, d.Clean)
		}
	}
	if len(xs) == 0 {
		return 1, 0
	}
	sort.Ints(xs)
	b := xs[(len(xs)-1)/4]
	if b < 1 {
		b = 1
	}
	return b, len(xs)
}

// readLocked computes an endpoint's readings at now (l.mu held).
func (l *formLedger) readLocked(ep *formEP, now time.Time, readerASN func(string) map[string]int) FormAbuseReading {
	unix := now.Unix()
	hour := unix / 3600
	c, d := ep.hr.sum(hour)
	r := FormAbuseReading{Host: ep.host, Path: ep.key, Kind: ep.kind}
	r.Posts10m, r.OK10m = ep.min.sum(unix / 60)
	r.Posts24h, r.OK24h = c[fcPosts], c[fcOK]
	r.Base, r.BaseDays = formBaseline(ep.days)
	r.Timed = c[fcTimed]
	r.FastP50 = formHistP50(d[0])
	r.FastSiteP50 = formHistP50(d[1])
	r.SeqPct = formPct(c[fcSeq], c[fcSeqKnown])
	r.SeqKnown = c[fcSeqKnown]
	r.AJAXPct = formPct(c[fcAJAX], c[fcPosts])
	r.ajaxPosts, r.factsPosts = c[fcAJAX], c[fcFacts]
	r.JSONPct = formPct(c[fcJSON], c[fcPosts])
	r.NonBrowser = formPct(c[fcNonBrowser], c[fcPosts])
	r.H10Pct = formPct(c[fcH10], c[fcPosts])
	r.Status = fmt.Sprintf("2xx:%d,3xx:%d,4xx:%d,5xx:%d,other:%d,chal:%d,edge:%d", c[fcSt200], c[fcSt3xx], c[fcSt4xx], c[fcSt5xx], c[fcStOther], c[fcChal], c[fcEdge])

	for _, m := range ep.clients {
		if a, ok := m.sum(hour); a > 0 {
			r.Clients++
			if ep.kind == "register" && ok >= formMarkOK {
				r.WouldMark++
			}
		}
	}
	lv := l.liftViewLocked(ep.host, unix/86400, readerASN)
	r.Readers = lv.total
	topN, topNPosts := "", 0
	for k, m := range ep.nets {
		a, _ := m.sum(hour)
		if a == 0 {
			continue
		}
		r.Nets++
		if a > topNPosts || (a == topNPosts && k < topN) {
			topN, topNPosts = k, a
		}
	}
	topA, topAPosts := "", 0
	for k, m := range ep.asns {
		a, _ := m.sum(hour)
		if a == 0 {
			continue
		}
		r.ASNs++
		if a > topAPosts || (a == topAPosts && k < topA) {
			topA, topAPosts = k, a
		}
	}
	var why []string
	lifted, mem := false, false
	// The remembered lift (2026-12-16): a top network or ASN whose lift is
	// unknown now ONLY because the vhost's readers were measured but not
	// all counted (the reader table past its cap, or a reader network's ASN
	// unresolved), and which is the one whose known lift made this endpoint
	// arm (a logged would_arm, noteLiftMemLocked) in the last
	// formLiftMemSec, holding the same share of the POSTs, reads as lifted
	// for the relative rule only (why lift_mem). Too few readers, or none,
	// is no measurement and never takes the memory. A lift known now, high
	// or low, is never overridden: a network that reads the site today is
	// the site's. e-athlos.com, 12-14: the arm lapsed while AS6079's farm
	// went on, every reading's lift unknown all day (the table overflowed),
	// ~120 POSTs reached the site before the next day's table re-armed it.
	memOK := unix < ep.memUntil && lv.known()
	if topN != "" {
		x, known := lv.net(topN, topNPosts, r.Posts24h)
		r.TopNet = topN
		r.LiftNet = formLiftStr(topN, x, known, topNPosts, r.Posts24h)
		share := formPct(topNPosts, r.Posts24h) >= formLiftSharePct
		if known && x >= formLiftArm && share {
			lifted, r.liftedNet = true, true
			why = append(why, "lift_net")
		} else if !known && share && memOK && lv.overflow && topN == ep.memNet {
			mem = true
		}
	}
	if topA != "" {
		x, known := lv.asn(topA, topAPosts, r.Posts24h)
		r.TopASN = "AS" + topA
		r.LiftASN = formLiftStr("AS"+topA, x, known, topAPosts, r.Posts24h)
		share := formPct(topAPosts, r.Posts24h) >= formLiftSharePct
		if known && x >= formLiftArm && share {
			lifted, r.liftedASN = true, true
			why = append(why, "lift_asn")
		} else if !known && share && memOK && (lv.overflow || (lv.asnReads[""] > 0 && lv.asnReads[""] < lv.total)) && topA == ep.memASN {
			mem = true
		}
	}
	if mem && !lifted {
		why = append(why, "lift_mem")
	}
	if !lv.known() {
		why = append(why, "readers_unknown")
	}
	l.rulesLocked(ep, &r, lifted, mem && !lifted, lv, why)
	return r
}

// noteLiftMemLocked remembers the top network and ASN of a logged would_arm
// reading whose lift was KNOWN (tick's line path only: a vhost profile's
// read never writes it). A reading lifted by the memory alone never extends
// it, so it ends formLiftMemSec after the last arm a known lift carried.
func (ep *formEP) noteLiftMemLocked(r FormAbuseReading, unix int64) {
	if !r.WouldArm || !(r.liftedNet || r.liftedASN) {
		return
	}
	ep.memNet, ep.memASN = "", ""
	if r.liftedNet {
		ep.memNet = r.TopNet
	}
	if r.liftedASN {
		ep.memASN = strings.TrimPrefix(r.TopASN, "AS")
	}
	ep.memUntil = unix + formLiftMemSec
}

// formLiftView is a vhost's readers as the lift reads them.
type formLiftView struct {
	rd       *formReaders
	total    int
	asnReads map[string]int
	overflow bool // some networks were counted only in the total
}

func (l *formLedger) liftViewLocked(host string, day int64, readerASN func(string) map[string]int) formLiftView {
	v := formLiftView{rd: l.readers[host]}
	if v.rd != nil {
		v.rd.roll(day)
		v.total = v.rd.total()
		v.overflow = v.rd.overflow()
		if readerASN != nil && v.known() {
			v.asnReads = readerASN(host)
		}
	}
	return v
}

func (v formLiftView) known() bool { return v.total >= formReadersMin }

// formLift is a network's (or ASN's) share of the POSTs over its share of
// the readers. known=false with too few readers, or when the readers it
// would be compared against were not all counted (past the network cap, or
// an ASN some reader networks could not be resolved for) and it read as 0:
// an unknown never reads as "never read the site".
func formLift(posts, postsTotal, reads, readsTotal int, partial bool) (float64, bool) {
	if postsTotal == 0 || readsTotal < formReadersMin || (reads == 0 && partial) {
		return 0, false
	}
	rs := float64(reads)
	if rs < 0.5 {
		rs = 0.5
	}
	return (float64(posts) / float64(postsTotal)) / (rs / float64(readsTotal)), true
}

func (v formLiftView) net(net string, posts, postsTotal int) (float64, bool) {
	if v.rd == nil {
		return 0, false
	}
	return formLift(posts, postsTotal, v.rd.of(net), v.total, v.overflow)
}

func (v formLiftView) asn(asn string, posts, postsTotal int) (float64, bool) {
	if v.asnReads == nil {
		return 0, false
	}
	return formLift(posts, postsTotal, v.asnReads[asn], v.total, v.overflow || v.asnReads[""] > 0)
}

func formLiftStr(key string, x float64, known bool, posts, total int) string {
	if !known {
		return key + ":?:" + strconv.Itoa(formPct(posts, total))
	}
	return fmt.Sprintf("%s:%.1f:%d", key, x, formPct(posts, total))
}

// formFastBar is the `fast` bar (ms): half the site's own median delay,
// never above formFastBarMs. The medians are histogram bin upper bounds
// (formHistP50), compared against it as such. Uncapped, a slow site median
// loosened it: on 2026-12-11 tiefagasimero.com's site median read 30 s, the bar
// 15 s, and people filling its reset form in 5–10 s read `fast` and armed
// the relative rule for 80 minutes, and a would_arm line now writes the
// automatic form arm (form_autoarm.go). A form filled in more than 3 s is
// taken as a person's pace whatever the site's median. A farm slower than
// that reads the relative rule only through `seq` (one that reads the form
// page first is left to the absolute rule); in the fleet's logs to
// 2026-12-12 the one farm that read fast above 3 s also armed on seq, 1 h
// 45 m later.
func formFastBar(siteP50 int) int {
	if siteP50 > 0 && siteP50/2 < formFastBarMs {
		return siteP50 / 2
	}
	return formFastBarMs
}

// formIsFast reports the `fast` term: a known median delay at or under the
// bar (formFastBar). An unknown median (-1) is never fast.
func formIsFast(p50, siteP50 int) bool {
	return p50 >= 0 && p50 <= formFastBar(siteP50)
}

// rulesLocked applies the candidate rules (§4) to a reading.
// liftMem: the remembered lift (readLocked), which only the relative rule
// takes.
func (l *formLedger) rulesLocked(ep *formEP, r *FormAbuseReading, lifted, liftMem bool, lv formLiftView, why []string) {
	fast := formIsFast(r.FastP50, r.FastSiteP50)
	if fast {
		why = append(why, "fast")
	}
	seq := r.Clients >= formMinClients && r.SeqKnown >= formMinClients && r.SeqPct >= formSeqPct
	if seq {
		why = append(why, "seq")
	}
	h10 := r.Clients >= formMinClients && r.H10Pct >= formH10Pct
	if h10 {
		why = append(why, "h10")
	}
	if r.BaseDays < formBaseDaysYoung {
		why = append(why, "base_young")
	}
	rel := r.Posts24h >= formFloor24h && r.Posts24h >= formRelMult*r.Base &&
		r.Clients >= formMinClients && (fast || seq || h10) && (lifted || liftMem)
	// yesterday's successes; a partial yesterday (a restart, a late close)
	// counts as what it saw: a lower bound, so >= formAbsOK there is >=
	// formAbsOK for the whole day (a partial day is still never a baseline
	// day). Excluded, every deploy day failed the rule: on 12-14 the fleet
	// restarted four times, and dreamworld.gr's farm read no full day.
	prevOK := -1
	if n := len(ep.days); n > 0 && ep.days[n-1].Day == ep.day-1 {
		prevOK = ep.days[n-1].OK
	}
	abs := r.OK24h >= formAbsOK && prevOK >= formAbsOK && lifted &&
		lv.known() && r.Readers/2 < formAbsReadersDay
	// young: fewer than formBaseDaysYoung clean baseline days (a new
	// endpoint, but also one on a quiet node whose days read partial, or
	// one armed most of the fortnight: the replay read the logged
	// base_days, so it measured those too), under a farm that reads the
	// form page and waits (neither fast nor seq): many successes from a
	// small audience's site. Since 2026-12-16 (formYoungOK) the lift is one
	// tell of three: a farm that is most of a small site's traffic is its
	// own readers (ikteorodopis.gr, lift 1.4), and its HTTP/1.0 or its pace
	// tells it apart instead. With none of them (a small business's contact
	// form, a dozen people from a dozen networks) it stays unarmed.
	//
	// Which tell counts depends on the kind (the review of 2026-12-16):
	//   - reset: never young. A small shop's customers on one office /24
	//     after a mailing read lifted, and a reset farm is rare;
	//   - contact / newsletter: lifted or h10, never fast alone (a
	//     one-field form filled by autofill posts in 2 s);
	//   - register: lifted, h10, or fast over at least formMinClients
	//     timed POSTs (one remembered GET is no pace).
	youngTell := lifted || h10
	if ep.kind == "register" && fast && r.Timed >= formMinClients {
		youngTell = true
	}
	young := ep.kind != "reset" && r.BaseDays < formBaseDaysYoung && r.OK24h >= formYoungOK &&
		r.Clients >= formMinClients && youngTell && lv.known() && r.Readers/2 < formAbsReadersDay
	// mark: registrations, formMarkArm clients with formMarkOK+ successes
	// each in 24 h (would_mark), whatever the lift, the baseline or the
	// audience
	mark := ep.kind == "register" && r.WouldMark >= formMarkArm
	switch {
	case rel:
		r.Rule = "relative"
		why = append(why, "x_base")
	case abs:
		r.Rule = "absolute"
		why = append(why, "ok_days")
	case young:
		r.Rule = "young"
		why = append(why, "ok_young")
	case mark:
		r.Rule = "mark"
		why = append(why, "ok_mark")
	}
	if formAjaxFormKey(ep.key) {
		// ok24h counts only logged-in answers there (a registration that
		// logs the user in); a 0 is "not known", never "none went through",
		// so the absolute, young and mark rules mostly cannot read it
		why = append(why, "ok_unknown")
	}
	guard := false
	if ep.learned {
		why = append(why, "!learned")
		guard = true
	}
	if r.JSONPct >= formGuardPct {
		why = append(why, "!json")
		guard = true
	}
	if r.NonBrowser >= formGuardPct {
		why = append(why, "!non_browser")
		guard = true
	}
	r.WouldArm = (rel || abs || young || mark) && !guard
	if len(why) == 0 {
		why = append(why, "-")
	}
	r.Why = strings.Join(why, ",")
}

// closeDayLocked is a finished day's numbers from the day counters (the
// hourly ring's window ends at the close, so it would miss the day's first
// hour): its POSTs, successes, and the clean ones (not fast, not from a
// network whose lift is known and >= formLiftArm).
func (l *formLedger) closeDayLocked(ep *formEP, day int64, now time.Time, readerASN func(string) map[string]int) (posts, ok, clean int) {
	posts, ok, fast := ep.dc.of(day)
	lv := l.liftViewLocked(ep.host, now.Unix()/86400, readerASN)
	liftedPosts, liftedFast := 0, 0
	for k, m := range ep.nets {
		a, f := m.d.of(day)
		if a == 0 {
			continue
		}
		if x, known := lv.net(k, a, posts); known && x >= formLiftArm {
			liftedPosts += a
			liftedFast += f
		}
	}
	clean = posts - fast - (liftedPosts - liftedFast)
	if clean < 0 {
		clean = 0
	}
	return posts, ok, clean
}

// clientRowsLocked is a known endpoint's form_abuse_client rows for a closed
// day: one per client (at most formSetCap) that posted that day and
//   - is in the network (/24, IPv6 /48) or ASN the endpoint's own reading
//     at the close read lifted (r: the top one, lift >= formLiftArm with
//     formLiftSharePct of the POSTs, its lift_net / lift_asn term), or
//   - posted formClientRowPosts+ times, or
//   - (register) succeeded formMarkOK+ times that day.
//
// A network is a population: a client is named for its network only when
// that network, as a whole, dominated the endpoint. A per-network lift
// alone was tried and read people (three visitors of one office /24, a
// phone moving inside its carrier's /24): a network whose only readers are
// its posters reads lifted on any vhost with ~100 reads a post. Evidence
// for the fleet's per-IP reputation, never a verdict: the site's answer is
// a field (ok), not a filter, and nothing here acts on it.
func (l *formLedger) clientRowsLocked(ep *formEP, day int64, dayPosts int, partial bool, r FormAbuseReading, now time.Time) []HistoryEvent {
	if dayPosts <= 0 {
		return nil
	}
	var out []HistoryEvent
	for _, m := range ep.clients {
		p, ok := m.d.of(day)
		if p == 0 || m.cm == nil {
			continue
		}
		_, network, valid := formClientNet(m.cm.ip)
		if !valid {
			continue
		}
		var why []string
		liftNet, liftASN, asn := "-", "-", ""
		if r.liftedNet && network == r.TopNet {
			liftNet = r.LiftNet
			why = append(why, "lift_net")
		}
		if m.cm.asn != 0 {
			asn = "AS" + strconv.FormatUint(uint64(m.cm.asn), 10)
			if r.liftedASN && asn == r.TopASN {
				liftASN = r.LiftASN
				why = append(why, "lift_asn")
			}
		}
		if p >= formClientRowPosts {
			why = append(why, "posts")
		}
		if ep.kind == "register" && ok >= formMarkOK {
			why = append(why, "mark")
		}
		if len(why) == 0 {
			continue
		}
		out = append(out, HistoryEvent{
			TsUnix: now.Unix(), Type: "form_abuse_client", IP: m.cm.ip, Host: ep.host, Mode: "shadow",
			Reason: ep.kind,
			Payload: map[string]interface{}{
				"path": ep.key, "kind": ep.kind, "day": time.Unix(day*86400, 0).UTC().Format("2006-01-02"),
				"posts": p, "ok": ok, "endpoint_posts": dayPosts, "asn": asn,
				"lift_net": liftNet, "lift_asn": liftASN, "why": strings.Join(why, ","),
				"partial": b01(partial),
			},
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].IP < out[j].IP })
	return out
}

// formThresholds is the rules' thresholds, carried in every row (operator
// policy: withheld from scoped callers).
func formThresholds() string {
	return fmt.Sprintf("floor=%d,rel=%dx,clients=%d,fast_ms=%d,lift=%.0f,lift_share=%d,seq=%d,abs_ok=%d,abs_readers=%d,young_ok=%d,guard=%d,mark=%d,mark_arm=%d,h10=%d",
		formFloor24h, formRelMult, formMinClients, formFastBarMs, formLiftArm, formLiftSharePct, formSeqPct, formAbsOK, formAbsReadersDay, formYoungOK, formGuardPct, formMarkOK, formMarkArm, formH10Pct)
}

// netASNLocked is a reader network's ASN from a two-generation cache (a
// full generation is moved aside, never wiped with the one in use); 0, an
// unresolved lookup (no mmdb), is not cached.
func (l *formLedger) netASNLocked(net string) uint {
	if asn, ok := l.asnCache[net]; ok {
		return asn
	}
	if asn, ok := l.asnPrev[net]; ok {
		l.asnPutLocked(net, asn)
		return asn
	}
	var asn uint
	if p, err := netip.ParsePrefix(net); err == nil {
		asn = l.asnOf(p.Addr().Next().String())
	}
	if asn != 0 {
		l.asnPutLocked(net, asn)
	}
	return asn
}

func (l *formLedger) asnPutLocked(net string, asn uint) {
	if len(l.asnCache) >= formASNCacheMax/2 {
		l.asnPrev, l.asnCache = l.asnCache, map[string]uint{}
	}
	l.asnCache[net] = asn
}

// readerASNFn returns a per-tick memo of a host's document GETs per ASN (the
// reader networks' ASNs, cached node-wide), l.mu held.
func (l *formLedger) readerASNFn() func(string) map[string]int {
	memo := map[string]map[string]int{}
	return func(host string) map[string]int {
		if m, ok := memo[host]; ok {
			return m
		}
		m := map[string]int{}
		if rd := l.readers[host]; rd != nil {
			for _, mp := range []map[string]uint32{rd.cur, rd.prev} {
				for net, n := range mp {
					asn := l.netASNLocked(net)
					if asn == 0 {
						m[""] += int(n) // unresolved: an ASN read as 0 is then unknown
						continue
					}
					m[strconv.FormatUint(uint64(asn), 10)] += int(n)
				}
			}
		}
		memo[host] = m
		return m
	}
}

var formAbuseLogf = logging.LogfABUSESHADOW

// tick is the AbuseShadow block's emitter: closes finished days (the daily
// row and the baseline), writes the lines, drops idle endpoints.
// tick returns the readings that read would_arm=1 this pass (a line was
// written for them), for the automatic form arm (form_autoarm.go). A learned
// endpoint is never among them.
func (l *formLedger) tick(now time.Time) (arms []FormAbuseReading) {
	if !formAbuseOn.Load() {
		return nil
	}
	var emit func(HistoryEvent)
	if f := l.emit.Load(); f != nil {
		emit = *f
	}
	// The rows are written after the lock: a history INSERT never holds up
	// the per-request hook.
	var rows []HistoryEvent
	defer func() {
		if emit != nil {
			for _, r := range rows {
				emit(r)
			}
		}
	}()
	l.mu.Lock()
	defer l.mu.Unlock()
	unix := now.Unix()
	day := unix / 86400
	ra := l.readerASNFn()
	removed := false
	if l.lastAt.Load() > unix+3600 {
		// the clock stepped back after running ahead (by any amount): the
		// newest time and the cached clock are trusted no more
		l.lastAt.Store(0)
		l.clock.Store(unix)
	}
	// the clock stepped back after running ahead: the windows written in
	// that future start anew, and the day is partial for every endpoint
	// (decided before the loop, whatever order the map gives)
	for _, ep := range l.eps {
		if ep.lastSeen > unix+3600 {
			l.started.Store(unix)
			break
		}
	}
	for ek, ep := range l.eps {
		if ep.lastSeen > unix+3600 {
			ep.resetAheadLocked(unix)
		}
		idle := formKnownIdle
		if ep.learned {
			idle = formLearnedIdle
		}
		if unix-ep.lastSeen > int64(idle/time.Second) {
			l.dropLocked(ek, ep)
			removed = true
			continue
		}
		if ep.day == 0 {
			ep.day = day
		}
		if ep.day < day {
			posts, ok, clean := l.closeDayLocked(ep, ep.day, now, ra)
			arm := ep.armToday
			dayStart := ep.day * 86400
			started := l.started.Load()
			// late: the close came more than an hour into the next day (the
			// row's other readings are then not that day's); lost: the day
			// counters no longer hold it.
			late := unix > dayStart+86400+3600
			lost := ep.dc.day > ep.day+1
			partial := late || lost || started == 0 || started > dayStart+3600
			if lost {
				posts, ok, clean = 0, 0, 0
			}
			ep.days = append(ep.days, formDay{Day: ep.day, Posts: posts, OK: ok, Clean: clean, Arm: arm, Partial: partial})
			if len(ep.days) > formBaseDaysMax {
				ep.days = ep.days[len(ep.days)-formBaseDaysMax:]
			}
			if !late && !lost && (posts >= formFloor24h || arm) {
				// the row's readings are the close's; its verdict, rule and
				// terms are the day's first would_arm reading's, never mixed
				r := l.readLocked(ep, now, ra)
				r.Posts24h, r.OK24h = posts, ok
				r.Rule, r.Why = "", ""
				if arm {
					r.Rule, r.Why = ep.armRule, ep.armWhy
				}
				rows = append(rows, formHistoryRow(r, ep.day, arm, now))
				if !ep.learned {
					rows = append(rows, l.clientRowsLocked(ep, ep.day, posts, partial, r, now)...)
				}
			}
			ep.day, ep.armToday, ep.armRule, ep.armWhy = day, false, "", ""
			ep.prune(unix)
		}
		// a learned endpoint writes no line (2026-12-10: a quarter to half
		// of the log was apps' and panels' own POSTs); it never arms, its
		// readings stay in the vhost profile and its daily row is kept
		if ep.learned {
			continue
		}
		hour := unix / 3600
		if ep.hr.at < hour-24 || unix-ep.lastLine < int64(formLineEvery/time.Second) {
			continue
		}
		// the cheap read first: most endpoints are under the floor
		if ep.hr.posts(hour) < formFloor24h {
			continue
		}
		ep.prune(unix)
		r := l.readLocked(ep, now, ra)
		ep.lastLine = unix
		if r.WouldArm && !ep.armToday {
			ep.armToday, ep.armRule, ep.armWhy = true, r.Rule, r.Why
		}
		ep.noteLiftMemLocked(r, unix)
		if r.WouldArm {
			arms = append(arms, r)
		}
		formAbuseLogf("%s", formLine(r))
	}
	if removed {
		l.retrackLocked()
	}
	for h, rd := range l.readers {
		if l.perHost[h] == 0 {
			delete(l.readers, h)
			continue
		}
		if rd.day > day {
			*rd = formReaders{} // the clock stepped back after running ahead
		}
		rd.roll(day)
	}
	return arms
}

func (l *formLedger) dropLocked(ek string, ep *formEP) {
	delete(l.eps, ek)
	l.pageAddLocked(ep, -1)
	if ep.creator != "" {
		if l.learnNet[ep.creator]--; l.learnNet[ep.creator] <= 0 {
			delete(l.learnNet, ep.creator)
		}
	}
	if ep.learned {
		if l.learned[ep.host]--; l.learned[ep.host] <= 0 {
			delete(l.learned, ep.host)
		}
	}
	if l.perHost[ep.host]--; l.perHost[ep.host] <= 0 {
		delete(l.perHost, ep.host)
		delete(l.trackSince, ep.host)
		delete(l.readers, ep.host)
		delete(l.fullUntil, ep.host)
		// learnNet is a count per (host, network) of the live endpoints it
		// created (an endpoint restored from disk has no creator): cleared
		// with the host's last endpoint
		pfx := ep.host + "\x00"
		for k := range l.learnNet {
			if strings.HasPrefix(k, pfx) {
				delete(l.learnNet, k)
			}
		}
	}
}

// formPageKey is the page a known endpoint's form is on: its key, for an
// endpoint a path-only line matched (ep.page). A query-routed one has none
// (/index.php?route=account/register: the page is the shop's front
// controller, every page of a shop without friendly URLs), nor has one a
// line matches on any path (/?na=s: one POST to /shop/?na=s would take
// /shop's readers away), a learned one (any page) or one on "/".
func formPageKey(ep *formEP) (string, bool) {
	if !ep.page || ep.learned || ep.key == "" || ep.key == "/" || strings.Contains(ep.key, "?") {
		return "", false
	}
	return ep.host + "\x00" + ep.key, true
}

// formWindowsDropped: the last save left the windows out (logged once per
// transition, in the daemon log).
var formWindowsDropped atomic.Bool

// formKeyIsPage reports whether a restored key is a path-only known
// endpoint's (what observePost marks page): its own line has no query. A
// key whose POST matched a query line may, alone, match a path-only line
// (/el/my-account/login from ?create_account=1): it then gets a page after
// a restart that it had not before; the page is still that key's own path.
func formKeyIsPage(key string, learned bool) bool {
	if learned || strings.Contains(key, "?") {
		return false
	}
	line, ok := formClassify(key, "")
	return ok && !line.Exclude && !strings.Contains(line.Pattern, "?")
}

// pageAddLocked counts ep's page in or out of formPages.
func (l *formLedger) pageAddLocked(ep *formEP, d int) {
	k, ok := formPageKey(ep)
	if !ok {
		return
	}
	if l.formPages[k] += d; l.formPages[k] <= 0 {
		delete(l.formPages, k)
	}
}

// evictOrFullLocked evicts for host ("" = the node), at most one failed
// scan a minute.
func (l *formLedger) evictOrFullLocked(host string, unix int64) bool {
	if t, ok := l.fullUntil[host]; ok {
		if unix < t {
			return false
		}
		delete(l.fullUntil, host)
	}
	if l.evictLocked(host, unix) {
		return true
	}
	l.fullUntil[host] = unix + 60
	return false
}

// evictLocked makes room for a new endpoint, on host (or node-wide when host
// is ""): it drops the endpoint with the fewest POSTs in the last 24 h, if
// that one is under the floor and was not posted to in the last hour. An
// active endpoint is never evicted: at the cap, the new one is not counted.
func (l *formLedger) evictLocked(host string, unix int64) bool {
	h := unix / 3600
	var vk string
	var vep *formEP
	vn := -1
	for k, ep := range l.eps {
		if host != "" && ep.host != host {
			continue
		}
		if unix-ep.lastSeen < 3600 {
			continue
		}
		n := ep.hr.posts(h)
		if n >= formFloor24h {
			continue
		}
		if vn < 0 || n < vn || (n == vn && ep.lastSeen < vep.lastSeen) {
			vk, vep, vn = k, ep, n
		}
	}
	if vep == nil {
		return false
	}
	l.dropLocked(vk, vep)
	return true
}

func b01(b bool) int {
	if b {
		return 1
	}
	return 0
}

// formLine is the [abuse-shadow] line: every value space-free
// (abuseshadow.Parse splits on spaces).
func formLine(r FormAbuseReading) string {
	sp := func(s string) string {
		if s == "" {
			return "-"
		}
		// every space and non-printable rune (strings.Fields also splits on
		// \v, \f, U+0085, U+00A0): a decoded path never adds a field
		return strings.Map(func(c rune) rune {
			if unicode.IsSpace(c) || !unicode.IsPrint(c) {
				return '_'
			}
			return c
		}, s)
	}
	verdict := "would_shadow"
	if r.WouldArm {
		verdict = "would_arm"
	}
	return fmt.Sprintf("[abuse-shadow] signal=form_abuse verdict=%s host=%s path=%s kind=%s posts10m=%d posts24h=%d ok24h=%d base=%d base_days=%d clients=%d nets=%d asns=%d fast_p50=%d fast_site_p50=%d timed=%d seq=%d ajax=%d json=%d non_browser=%d h10=%d st=%s readers=%d lift_net=%s lift_asn=%s would_arm=%d would_mark=%d rule=%s why=%s",
		verdict, sp(r.Host), sp(r.Path), r.Kind, r.Posts10m, r.Posts24h, r.OK24h, r.Base, r.BaseDays, r.Clients, r.Nets, r.ASNs,
		r.FastP50, r.FastSiteP50, r.Timed, r.SeqPct, r.AJAXPct, r.JSONPct, r.NonBrowser, r.H10Pct, r.Status, r.Readers,
		sp(r.LiftNet), sp(r.LiftASN), b01(r.WouldArm), r.WouldMark, sp(r.Rule), sp(r.Why))
}

// formHistoryRow is the daily form_abuse row. top_net, top_asn, lift_net,
// lift_asn, why and thresholds are withheld from scoped callers
// (scopedRedactedPayloadKeys).
func formHistoryRow(r FormAbuseReading, day int64, arm bool, now time.Time) HistoryEvent {
	return HistoryEvent{
		TsUnix: now.Unix(), Type: "form_abuse", Host: r.Host, Mode: "shadow",
		Reason: r.Kind,
		Payload: map[string]interface{}{
			"path": r.Path, "kind": r.Kind, "day": time.Unix(day*86400, 0).UTC().Format("2006-01-02"),
			"posts": r.Posts24h, "ok": r.OK24h, "base": r.Base, "base_days": r.BaseDays,
			"clients": r.Clients, "nets": r.Nets, "asns": r.ASNs,
			"fast_p50_ms": r.FastP50, "fast_site_p50_ms": r.FastSiteP50, "seq_pct": r.SeqPct,
			"ajax_pct": r.AJAXPct, "json_pct": r.JSONPct, "non_browser_pct": r.NonBrowser, "h10_pct": r.H10Pct,
			"st": r.Status, "readers": r.Readers, "would_arm": b01(arm), "rule": r.Rule,
			"would_mark": r.WouldMark,
			"top_net":    r.TopNet, "top_asn": r.TopASN, "lift_net": r.LiftNet, "lift_asn": r.LiftASN,
			"why": r.Why, "thresholds": formThresholds(),
		},
	}
}

// readings returns a host's endpoint readings (the vhost-profile), sorted by
// posts.
func (l *formLedger) readings(host string, now time.Time) []FormAbuseReading {
	if !formAbuseOn.Load() {
		return []FormAbuseReading{}
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	ra := l.readerASNFn()
	out := []FormAbuseReading{}
	for _, ep := range l.eps {
		if ep.host == host {
			out = append(out, l.readLocked(ep, now, ra))
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Posts24h != out[j].Posts24h {
			return out[i].Posts24h > out[j].Posts24h
		}
		return out[i].Path < out[j].Path
	})
	return out
}

// ── persistence (the daemon: cmd/cfm/form_abuse_persist.go) ───────────────

const (
	formSnapVersion  = 1
	formSnapMaxBytes = 16 << 20
	formSnapMaxCount = 1 << 30 // a day's count past it is not this ledger's
)

type formSnapEP struct {
	Host    string `json:"host"`
	Key     string `json:"key"`
	Kind    string `json:"kind"`
	Learned bool   `json:"learned,omitempty"`
	// Browser: a learned endpoint a browser's POST created. A learned
	// entry without it is from a build before 2026-12-10, when any client
	// created one (an app, a licence check, a crawler posting to /): it is
	// dropped at load, since one still being posted to never goes idle.
	Browser  bool   `json:"browser,omitempty"`
	Day      int64  `json:"day"`
	ArmToday bool   `json:"arm_today,omitempty"`
	ArmRule  string `json:"arm_rule,omitempty"`
	ArmWhy   string `json:"arm_why,omitempty"`
	// the remembered lift (formEP.memNet / memASN / memUntil); absent in a
	// file from before 2026-12-16
	MemNet   string `json:"mem_net,omitempty"`
	MemASN   string `json:"mem_asn,omitempty"`
	MemUntil int64  `json:"mem_until,omitempty"`
	// the day counts: the day's row keeps the POSTs counted before a restart
	// (the day itself is partial unless the start was in its first hour)
	DCDay    int64     `json:"dc_day,omitempty"`
	DCCur    [3]uint32 `json:"dc_cur,omitempty"`
	DCPrev   [3]uint32 `json:"dc_prev,omitempty"`
	LastSeen int64     `json:"last_seen"`
	Days     []formDay `json:"days"`
	// Win: the 24 h windows (form_abuse_win24.go); absent in a file from
	// before 2026-12-10, whose load starts them empty as before
	Win *formSnapWin `json:"win,omitempty"`
}

type formSnapshot struct {
	Version   int          `json:"version"`
	Saved     time.Time    `json:"saved"`
	Endpoints []formSnapEP `json:"endpoints"`
	// Readers: the tracked vhosts' readers (the lift's denominator)
	Readers []formSnapReaders `json:"readers,omitempty"`
}

// SaveFormAbuse writes every endpoint's identity, finished days (the
// baseline) and 24 h windows, and the vhosts' readers, to FormAbusePath,
// atomically (temp file, fsync, rename). A restart restores the windows, so
// an endpoint does not fall under the floor after every deploy; should the
// windows push the file past its cap, the baseline is saved without them.
// Before LoadFormAbuse has run it saves nothing: a stop signal caught while
// the daemon starts must not write an empty ledger over the baseline.
func SaveFormAbuse() error {
	if !formAbuseLoaded.Load() {
		return nil
	}
	return formAbuse.saveTo(FormAbusePath, time.Now())
}

// formAbuseLoaded: LoadFormAbuse has run (whatever it found).
var formAbuseLoaded atomic.Bool

// LoadFormAbuse restores the baseline from FormAbusePath (start), first
// removing a killed save's temp files; a missing file is an empty ledger.
func LoadFormAbuse() (int, error) {
	matches, _ := filepath.Glob(filepath.Join(filepath.Dir(FormAbusePath), ".form_abuse-*.json"))
	for _, m := range matches {
		_ = os.Remove(m)
	}
	defer formAbuseLoaded.Store(true)
	return formAbuse.loadFrom(FormAbusePath, time.Now())
}

func (l *formLedger) saveTo(path string, now time.Time) error {
	l.mu.Lock()
	snap := formSnapshot{Version: formSnapVersion, Saved: now}
	hour := now.Unix() / 3600
	for _, ep := range l.eps {
		// Browser: only a browser's POST creates a learned endpoint
		// (observePost), and loadFrom keeps only those
		snap.Endpoints = append(snap.Endpoints, formSnapEP{Host: ep.host, Key: ep.key, Kind: ep.kind,
			Learned: ep.learned, Browser: ep.learned, Day: ep.day, ArmToday: ep.armToday, ArmRule: ep.armRule, ArmWhy: ep.armWhy,
			MemNet: ep.memNet, MemASN: ep.memASN, MemUntil: ep.memUntil,
			DCDay: ep.dc.day, DCCur: ep.dc.cur, DCPrev: ep.dc.prev, LastSeen: ep.lastSeen,
			Days: append([]formDay(nil), ep.days...), Win: ep.snapWindowsLocked(hour)})
	}
	snap.Readers = l.snapReadersLocked()
	l.mu.Unlock()
	sort.Slice(snap.Endpoints, func(i, j int) bool {
		a, b := snap.Endpoints[i], snap.Endpoints[j]
		if a.Host != b.Host {
			return a.Host < b.Host
		}
		return a.Key < b.Key
	})
	b, err := json.Marshal(snap)
	if err != nil {
		return err
	}
	dropped := len(b) > formSnapMaxBytes
	if dropped {
		// the windows never cost the baseline: save it without them
		if !formWindowsDropped.Swap(true) {
			logging.Logf("[form_abuse] snapshot %d bytes, over %d: saving the baseline without the 24 h windows (a restart starts them empty)", len(b), formSnapMaxBytes)
		}
		for i := range snap.Endpoints {
			snap.Endpoints[i].Win = nil
		}
		snap.Readers = nil
		if b, err = json.Marshal(snap); err != nil {
			return err
		}
	}
	if len(b) > formSnapMaxBytes {
		return fmt.Errorf("form_abuse snapshot is %d bytes, over %d", len(b), formSnapMaxBytes)
	}
	if !dropped {
		formWindowsDropped.Store(false) // logged again on the next transition
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".form_abuse-*.json")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(b); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return err
	}
	// the rename itself, durable
	if d, err := os.Open(filepath.Dir(path)); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

func (l *formLedger) loadFrom(path string, now time.Time) (int, error) {
	fi, err := os.Stat(path)
	if os.IsNotExist(err) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	if fi.Size() > formSnapMaxBytes {
		return 0, fmt.Errorf("snapshot %s is %d bytes, over %d: not loaded", path, fi.Size(), formSnapMaxBytes)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	var snap formSnapshot
	if err := json.Unmarshal(b, &snap); err != nil {
		return 0, err
	}
	if snap.Version != formSnapVersion {
		return 0, fmt.Errorf("snapshot %s has version %d, not %d: not loaded", path, snap.Version, formSnapVersion)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	unix := now.Unix()
	n := 0
	for _, s := range snap.Endpoints {
		host := normalizeHost(s.Host)
		if host == "" || s.Key == "" || len(s.Key) > formKeyMaxPath+200 {
			continue
		}
		switch s.Kind {
		case "register", "reset", "contact", "newsletter", "learned":
		default:
			continue
		}
		if s.Learned != (s.Kind == "learned") || s.Day <= 0 || s.LastSeen <= 0 {
			continue
		}
		// a time ahead of now (a clock step back) would never close the day
		// nor let the endpoint go idle
		if s.LastSeen > unix {
			s.LastSeen = unix
		}
		if s.Day > unix/86400 {
			s.Day = unix / 86400
		}
		idle := formKnownIdle
		if s.Learned {
			idle = formLearnedIdle
		}
		if unix-s.LastSeen > int64(idle/time.Second) {
			continue
		}
		ek := host + "\x00" + s.Key
		if l.eps[ek] != nil || len(l.eps) >= formMaxEndpoints || l.perHost[host] >= formMaxEndpointsPerHost {
			continue
		}
		if s.Learned && l.learned[host] >= formMaxLearnedPerHost {
			continue
		}
		// a learned endpoint an older build kept that is no form (a
		// snapshot from before the 2026-12-10 excludes), or that a client
		// that is not a browser created, takes no slot
		if p, _, _ := strings.Cut(s.Key, "?"); s.Learned && (!s.Browser || formScriptPath(p)) {
			continue
		}
		var days []formDay
		for _, d := range s.Days {
			if d.Day <= 0 || d.Day >= s.Day || d.Posts < 0 || d.OK < 0 || d.Clean < 0 || d.Clean > d.Posts ||
				d.Posts > formSnapMaxCount || d.OK > formSnapMaxCount {
				continue
			}
			days = append(days, d)
		}
		// in day order, one entry a day (a hand-edited file): the rules
		// read the last one as yesterday
		sort.SliceStable(days, func(i, j int) bool { return days[i].Day < days[j].Day })
		uniq := days[:0]
		for _, d := range days {
			if len(uniq) > 0 && uniq[len(uniq)-1].Day == d.Day {
				uniq[len(uniq)-1] = d
				continue
			}
			uniq = append(uniq, d)
		}
		days = uniq
		if len(days) > formBaseDaysMax {
			days = days[len(days)-formBaseDaysMax:]
		}
		ep := &formEP{host: host, key: s.Key, kind: s.Kind, learned: s.Learned,
			clients: formSet{}, nets: formSet{}, asns: formSet{},
			days: append([]formDay(nil), days...), day: s.Day, armToday: s.ArmToday, lastSeen: s.LastSeen}
		if s.ArmToday {
			ep.armRule, ep.armWhy = formSnapWord(s.ArmRule), formSnapWord(s.ArmWhy)
		}
		ep.memNet, ep.memASN, ep.memUntil = formSnapMem(s.MemNet, s.MemASN, s.MemUntil, unix)
		// the day counts only for the day being accumulated (or the one
		// before it) and never past the day's own POSTs
		if (s.DCDay == s.Day || s.DCDay == s.Day+1) && s.DCDay <= unix/86400 &&
			s.DCCur[0] <= formSnapMaxCount && s.DCPrev[0] <= formSnapMaxCount &&
			s.DCCur[1] <= s.DCCur[0] && s.DCCur[2] <= s.DCCur[0] && s.DCPrev[1] <= s.DCPrev[0] && s.DCPrev[2] <= s.DCPrev[0] {
			ep.dc = formDayCounts{day: s.DCDay, cur: s.DCCur, prev: s.DCPrev}
		}
		ep.page = formKeyIsPage(s.Key, s.Learned)
		ep.restoreWindows(s.Win, unix/3600, unix/86400)
		l.eps[ek] = ep
		l.perHost[host]++
		l.pageAddLocked(ep, 1)
		if l.perHost[host] == 1 {
			l.trackSince[host] = now.UnixMilli() // the document memory starts empty
		}
		if s.Learned {
			l.learned[host]++
		}
		n++
	}
	l.restoreReadersLocked(snap.Readers, unix/86400)
	l.retrackLocked()
	return n, nil
}

// formSnapWord keeps a restored rule or terms list only when it is the
// ledger's own shape (lowercase words, "_", ",", "!" and "-"; at most 200
// bytes): a hand-edited file cannot put other text in a row.
func formSnapWord(v string) string {
	if len(v) > 200 {
		return ""
	}
	for _, c := range v {
		if !(c >= 'a' && c <= 'z' || c == '_' || c == ',' || c == '!' || c == '-') {
			return ""
		}
	}
	return v
}

// resetAheadLocked empties an endpoint's windows, sets and day counts after
// the clock stepped back (they were written at a time still ahead), keeping
// the finished days before today.
func (ep *formEP) resetAheadLocked(unix int64) {
	day := unix / 86400
	ep.hr, ep.min, ep.dc = formHourRing{}, formMinRing{}, formDayCounts{}
	ep.clients, ep.nets, ep.asns = formSet{}, formSet{}, formSet{}
	kept := ep.days[:0]
	for _, d := range ep.days {
		if d.Day < day {
			kept = append(kept, d)
		}
	}
	ep.days = kept
	if ep.day > day {
		ep.day, ep.armToday, ep.armRule, ep.armWhy = day, false, "", ""
	}
	if ep.memUntil > unix+formLiftMemSec {
		ep.memNet, ep.memASN, ep.memUntil = "", "", 0
	}
	ep.lastSeen, ep.lastLine = unix, 0
}

// formSnapMem is a loaded remembered lift, or none: a live until no further
// than formLiftMemSec ahead, a network that is a client network key
// (formClientNet's /24 or /48) and an ASN of digits.
func formSnapMem(network, asn string, until, unix int64) (string, string, int64) {
	if until <= unix || until > unix+formLiftMemSec {
		return "", "", 0
	}
	if network != "" {
		pfx, err := netip.ParsePrefix(network)
		if err != nil || pfx.Masked() != pfx || (pfx.Addr().Is4() && pfx.Bits() != 24) || (!pfx.Addr().Is4() && pfx.Bits() != 48) {
			network = ""
		}
	}
	if asn != "" {
		if v, err := strconv.ParseUint(asn, 10, 32); err != nil || v == 0 || strconv.FormatUint(v, 10) != asn {
			asn = ""
		}
	}
	if network == "" && asn == "" {
		return "", "", 0
	}
	return network, asn, until
}
