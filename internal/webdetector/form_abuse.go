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

	"cfm/internal/ipkey"
	"cfm/internal/logging"
)

// The form_abuse signal (docs/form-abuse.md §4, P9 F0): SHADOW ONLY. It reads
// the POSTs a vhost's form endpoints receive (registration, password reset,
// contact, newsletter; form_abuse_endpoints.go names them) and writes where an
// arm WOULD be proposed: a [abuse-shadow] signal=form_abuse line, a daily
// form_abuse detection_history row, and the readings in the admin-only
// vhost-profile. It decides, challenges and blocks nothing.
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
	formMaxEndpoints        = 8000 // per node
	formMaxEndpointsPerHost = 32
	formMaxLearnedPerHost   = 16
	formMaxLearnedPerNet    = 4 // learned endpoints one /24 (/48) may create on one vhost
	formSetCap              = 64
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
	formFastBarMs     = 3000 // provisional `fast` bar with no site reading
	formLiftArm       = 10.0
	formLiftSharePct  = 50
	formSeqPct        = 80
	formAbsOK         = 5
	formAbsReadersDay = 500 // a "small reader audience": fewer document GETs a day
	formGuardPct      = 10  // JSON / non-browser share that keeps an endpoint unarmed
	formMarkOK        = 2   // successes from one client in 24 h: would_mark
	formSiteReaderMin = 3   // a network with this many document GETs is the site's own
)

// The per-hour counters of an endpoint.
const (
	fcPosts = iota
	fcOK
	fcTimed // a matching document GET before the POST (delay known)
	fcFast  // timed and under the fast bar
	fcSeq   // the client's only document request on the host was the form page (or none)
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

func (s formSet) add(key string, h, unix int64, second bool) {
	m := s[key]
	if m == nil {
		if len(s) >= formSetCap {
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
	hr              formHourRing
	min             formMinRing
	clients         formSet
	nets            formSet
	asns            formSet
	days            []formDay
	day             int64 // the UTC day being accumulated
	armToday        bool
	lastLine        int64
	lastSeen        int64
}

type formReaders struct {
	day              int64
	cur, prev        map[string]uint32
	curOther, prevOt uint32
	curTot, prevTot  uint32
}

func (r *formReaders) roll(day int64) {
	if r.day == day {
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
	r.curTot++
	if n, ok := r.cur[net]; ok {
		r.cur[net] = n + 1
		return
	}
	if len(r.cur) >= formReaderNetsPerHost {
		r.curOther++
		return
	}
	r.cur[strings.Clone(net)] = 1
}

func (r *formReaders) of(net string) int { return int(r.cur[net] + r.prev[net]) }
func (r *formReaders) total() int        { return int(r.curTot + r.prevTot) }

// formDocSlot is one client's last document GET: which host and page (hashes),
// when (unix ms), and how many document GETs it made on that host.
type formDocSlot struct {
	host, path uint64
	at         int64
	docs       uint16
}

type formDocMem struct {
	mu        sync.Mutex
	cur, prev map[string]formDocSlot
	curNets   map[string]uint16
	rotated   int64 // unix ms
	dropped   uint64
}

func (m *formDocMem) rotateLocked(nowMs int64) {
	m.prev = m.cur
	m.cur = make(map[string]formDocSlot, 1024)
	m.curNets = make(map[string]uint16, 256)
	m.rotated = nowMs
}

func (m *formDocMem) note(client, net string, host, path uint64, atMs int64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.cur == nil || atMs-m.rotated >= formDocGen.Milliseconds() || len(m.cur) >= formDocMaxPerGen {
		m.rotateLocked(atMs)
	}
	if s, ok := m.cur[client]; ok {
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

func (m *formDocMem) get(client string, atMs int64) (formDocSlot, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.cur[client]
	if !ok {
		s, ok = m.prev[client]
	}
	if !ok || atMs-s.at > formDocMaxAge.Milliseconds() || s.at > atMs+1000 {
		return formDocSlot{}, false
	}
	return s, true
}

type formLedger struct {
	mu        sync.Mutex
	eps       map[string]*formEP // host + "\x00" + key
	perHost   map[string]int
	learned   map[string]int // host -> learned endpoints
	learnNet  map[string]int // host + "\x00" + net -> learned endpoints it created
	readers   map[string]*formReaders
	asnCache  map[string]uint // reader network -> ASN
	tracked   atomic.Pointer[map[string]struct{}]
	docs      formDocMem
	asnFn     atomic.Pointer[func(string) uint]
	emit      atomic.Pointer[func(HistoryEvent)]
	seed      maphash.Seed
	// started is the time of the first request this process observed (rec
	// time): a day that began more than an hour before it was not wholly
	// counted (formDay.Partial).
	started atomic.Int64
}

var formAbuse = newFormLedger()

func newFormLedger() *formLedger {
	l := &formLedger{
		eps:      map[string]*formEP{},
		perHost:  map[string]int{},
		learned:  map[string]int{},
		learnNet: map[string]int{},
		readers:  map[string]*formReaders{},
		asnCache: map[string]uint{},
		seed:     maphash.MakeSeed(),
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
	if f := l.asnFn.Load(); f != nil {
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
	if l.started.Load() == 0 {
		l.started.CompareAndSwap(0, at.Unix())
	}
	switch rec.Method {
	case "GET":
		l.observeGet(rec, host, at)
	case "POST":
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
	l.docs.note(client, network, l.hash(host), l.hash(formNormPath(p)), at.UnixMilli())
	day := at.Unix() / 86400
	l.mu.Lock()
	r := l.readers[host]
	if r == nil {
		r = &formReaders{}
		l.readers[host] = r
	}
	r.roll(day)
	r.add(network)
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
	if !formFromOrigin(rec) {
		return false
	}
	return rec.Status == 200 || (rec.Status >= 301 && rec.Status <= 303)
}

func formFromOrigin(rec LogRec) bool {
	return strings.HasPrefix(rec.UpstreamName, "cfm_apache") || (rec.UpstreamName == "" && rec.Upstream)
}

// formKindOf is a POST's kind: the known table's, the account page's split by
// the edge's form facts, or "learned"; ok=false when it is not counted.
func formKindOf(rec LogRec, path, rawQuery string, ff formField, hasFF bool) (string, bool) {
	line, known := formClassify(path, rawQuery)
	if known {
		if line.Exclude {
			return "", false
		}
		if formAccountPage(line.Pattern) && hasFF && ff.BodyRead {
			switch {
			case ff.has("woocommerce-lost-password-nonce"):
				return "reset", true
			case ff.has("register") || ff.has("woocommerce-register-nonce"):
				return "register", true
			default:
				// a login (or any other form) on the account page: the
				// login ledger's, not this signal's
				return "", false
			}
		}
		return line.Kind, true
	}
	if formLearnable(rec, path) {
		return "learned", true
	}
	return "", false
}

func (l *formLedger) observePost(rec LogRec, host string, at time.Time) {
	key, path, q := formEndpointKey(rec.URI)
	ff, hasFF := parseFormField(rec.Form)
	kind, ok := formKindOf(rec, path, q, ff, hasFF)
	if !ok {
		return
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
	seq := true
	if s, ok := l.docs.get(client, atMs); ok && s.host == hostH {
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
	success := origin && ((hasFF && ff.LoggedIn) ||
		(rec.Status >= 301 && rec.Status <= 303) ||
		(rec.Status == 200 && (kind == "contact" || kind == "newsletter" || kind == "learned")))

	l.mu.Lock()
	defer l.mu.Unlock()
	ek := host + "\x00" + key
	ep := l.eps[ek]
	if ep == nil {
		if len(l.eps) >= formMaxEndpoints || l.perHost[host] >= formMaxEndpointsPerHost {
			return
		}
		if kind == "learned" {
			nk := host + "\x00" + network
			if l.learned[host] >= formMaxLearnedPerHost || l.learnNet[nk] >= formMaxLearnedPerNet {
				return
			}
			l.learned[host]++
			l.learnNet[nk]++
		}
		ep = &formEP{host: host, key: key, kind: kind, learned: kind == "learned",
			clients: formSet{}, nets: formSet{}, asns: formSet{}, day: unix / 86400}
		l.eps[ek] = ep
		if l.perHost[host] == 0 {
			l.perHost[host]++
			l.retrackLocked()
		} else {
			l.perHost[host]++
		}
	}
	// One key, one endpoint: the account page's register and reset POSTs
	// (/my-account and /my-account/lost-password are two keys) never share
	// one, so the first kind names it.
	ep.lastSeen = unix
	s := ep.hr.slot(hour)
	if s < 0 {
		return
	}
	c := &ep.hr.c[s]
	c[fcPosts]++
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
	if seq {
		c[fcSeq]++
	}
	if hasFF && ff.AJAX {
		c[fcAJAX]++
	}
	if hasFF && ff.JSON {
		c[fcJSON]++
	}
	if !formBrowserUA(rec.UA) {
		c[fcNonBrowser]++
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
	ep.clients.add(client, hour, unix, success)
	ep.nets.add(network, hour, unix, fast)
	if asn != 0 {
		ep.asns.add(strconv.FormatUint(uint64(asn), 10), hour, unix, success)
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
	SeqPct      int    `json:"seq_pct"`
	AJAXPct     int    `json:"ajax_pct"`
	JSONPct     int    `json:"json_pct"`
	NonBrowser  int    `json:"non_browser_pct"`
	Status      string `json:"st"`
	Readers     int    `json:"readers"`
	TopNet      string `json:"top_net,omitempty"`
	LiftNet     string `json:"lift_net,omitempty"` // <net>:<lift>:<pct of posts>; lift "?" unknown
	TopASN      string `json:"top_asn,omitempty"`
	LiftASN     string `json:"lift_asn,omitempty"`
	WouldArm    bool   `json:"would_arm"`
	Rule        string `json:"rule,omitempty"`
	Why         string `json:"why"`
	WouldMark   int    `json:"would_mark"` // clients with formMarkOK+ successes in 24 h (register)

	liftedPosts, liftedFast int // posts (and fast ones) from networks with lift >= formLiftArm
	posts24Fast             int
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
	r.posts24Fast = c[fcFast]
	r.Base, r.BaseDays = formBaseline(ep.days)
	r.Timed = c[fcTimed]
	r.FastP50 = formHistP50(d[0])
	r.FastSiteP50 = formHistP50(d[1])
	r.SeqPct = formPct(c[fcSeq], c[fcPosts])
	r.AJAXPct = formPct(c[fcAJAX], c[fcPosts])
	r.JSONPct = formPct(c[fcJSON], c[fcPosts])
	r.NonBrowser = formPct(c[fcNonBrowser], c[fcPosts])
	r.Status = fmt.Sprintf("2xx:%d,3xx:%d,4xx:%d,5xx:%d,chal:%d,edge:%d", c[fcSt200], c[fcSt3xx], c[fcSt4xx], c[fcSt5xx], c[fcChal], c[fcEdge])

	for _, m := range ep.clients {
		if a, ok := m.sum(hour); a > 0 {
			r.Clients++
			if ep.kind == "register" && ok >= formMarkOK {
				r.WouldMark++
			}
		}
	}
	rd := l.readers[ep.host]
	if rd != nil {
		rd.roll(unix / 86400)
		r.Readers = rd.total()
	}
	readersKnown := r.Readers >= formReadersMin
	lift := func(posts, readers int) float64 {
		share := float64(posts) / float64(r.Posts24h)
		rs := float64(readers)
		if rs < 0.5 {
			rs = 0.5
		}
		return share / (rs / float64(r.Readers))
	}
	liftStr := func(key string, posts, readers int) string {
		if !readersKnown || r.Posts24h == 0 {
			return key + ":?:" + strconv.Itoa(formPct(posts, r.Posts24h))
		}
		return fmt.Sprintf("%s:%.1f:%d", key, lift(posts, readers), formPct(posts, r.Posts24h))
	}
	topN, topNPosts := "", 0
	for k, m := range ep.nets {
		a, f := m.sum(hour)
		if a == 0 {
			continue
		}
		r.Nets++
		if a > topNPosts || (a == topNPosts && k < topN) {
			topN, topNPosts = k, a
		}
		if readersKnown && r.Posts24h > 0 && lift(a, rd.of(k)) >= formLiftArm {
			r.liftedPosts += a
			r.liftedFast += f
		}
	}
	if topN != "" {
		nr := 0
		if rd != nil {
			nr = rd.of(topN)
		}
		r.TopNet = topN
		r.LiftNet = liftStr(topN, topNPosts, nr)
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
	if topA != "" {
		ar := 0
		if readersKnown && readerASN != nil {
			ar = readerASN(ep.host)[topA]
		}
		r.TopASN = "AS" + topA
		r.LiftASN = liftStr("AS"+topA, topAPosts, ar)
	}
	l.rulesLocked(ep, &r, readersKnown, topNPosts, topAPosts, rd, readerASN, topN, topA)
	return r
}

// rulesLocked applies the candidate rules (§4) to a reading.
func (l *formLedger) rulesLocked(ep *formEP, r *FormAbuseReading, readersKnown bool, topNPosts, topAPosts int, rd *formReaders, readerASN func(string) map[string]int, topN, topA string) {
	var why []string
	lifted := false
	if readersKnown && r.Posts24h > 0 {
		share := func(p int) int { return formPct(p, r.Posts24h) }
		lf := func(posts, readers int) float64 {
			rs := float64(readers)
			if rs < 0.5 {
				rs = 0.5
			}
			return (float64(posts) / float64(r.Posts24h)) / (rs / float64(r.Readers))
		}
		if topN != "" && share(topNPosts) >= formLiftSharePct && lf(topNPosts, rd.of(topN)) >= formLiftArm {
			lifted = true
			why = append(why, "lift_net")
		}
		if topA != "" && readerASN != nil && share(topAPosts) >= formLiftSharePct && lf(topAPosts, readerASN(ep.host)[topA]) >= formLiftArm {
			lifted = true
			why = append(why, "lift_asn")
		}
	} else {
		why = append(why, "readers_unknown")
	}
	fastBar := formFastBarMs
	if r.FastSiteP50 > 0 {
		fastBar = r.FastSiteP50 / 2
	}
	fast := r.FastP50 >= 0 && r.FastP50 <= fastBar
	if fast {
		why = append(why, "fast")
	}
	seq := r.Clients >= formMinClients && r.SeqPct >= formSeqPct
	if seq {
		why = append(why, "seq")
	}
	if r.BaseDays < formBaseDaysYoung {
		why = append(why, "base_young")
	}
	rel := r.Posts24h >= formFloor24h && r.Posts24h >= formRelMult*r.Base &&
		r.Clients >= formMinClients && (fast || seq) && lifted
	prevOK := -1
	if n := len(ep.days); n > 0 && ep.days[n-1].Day == ep.day-1 {
		prevOK = ep.days[n-1].OK
	}
	abs := r.OK24h >= formAbsOK && prevOK >= formAbsOK && lifted &&
		readersKnown && r.Readers/2 < formAbsReadersDay
	switch {
	case rel:
		r.Rule = "relative"
		why = append(why, "x_base")
	case abs:
		r.Rule = "absolute"
		why = append(why, "ok_days")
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
	r.WouldArm = (rel || abs) && !guard
	if len(why) == 0 {
		why = append(why, "-")
	}
	r.Why = strings.Join(why, ",")
}

// formThresholds is the rules' thresholds, carried in every row (operator
// policy: withheld from scoped callers).
func formThresholds() string {
	return fmt.Sprintf("floor=%d,rel=%dx,clients=%d,fast_ms=%d,lift=%.0f,lift_share=%d,seq=%d,abs_ok=%d,abs_readers=%d,guard=%d,mark=%d",
		formFloor24h, formRelMult, formMinClients, formFastBarMs, formLiftArm, formLiftSharePct, formSeqPct, formAbsOK, formAbsReadersDay, formGuardPct, formMarkOK)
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
					asn, ok := l.asnCache[net]
					if !ok {
						if p, err := netip.ParsePrefix(net); err == nil {
							asn = l.asnOf(p.Addr().Next().String())
						}
						if len(l.asnCache) >= formASNCacheMax {
							l.asnCache = map[string]uint{}
						}
						l.asnCache[net] = asn
					}
					if asn != 0 {
						m[strconv.FormatUint(uint64(asn), 10)] += int(n)
					}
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
func (l *formLedger) tick(now time.Time) {
	if !formAbuseOn.Load() {
		return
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
	for ek, ep := range l.eps {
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
			r := l.readLocked(ep, now, ra)
			clean := r.Posts24h - r.posts24Fast - (r.liftedPosts - r.liftedFast)
			if clean < 0 {
				clean = 0
			}
			arm := ep.armToday || r.WouldArm
			dayStart := ep.day * 86400
			started := l.started.Load()
			stale := ep.day < day-1 || unix > dayStart+86400+3600
			partial := stale || started == 0 || started > dayStart+3600
			ep.days = append(ep.days, formDay{Day: ep.day, Posts: r.Posts24h, OK: r.OK24h, Clean: clean, Arm: arm, Partial: partial})
			if len(ep.days) > formBaseDaysMax {
				ep.days = ep.days[len(ep.days)-formBaseDaysMax:]
			}
			// A stale close's readings are the last 24 h, not that day's:
			// no row.
			if !stale && (r.Posts24h >= formFloor24h || arm) {
				rows = append(rows, formHistoryRow(r, ep.day, arm, now))
			}
			ep.day, ep.armToday = day, false
		}
		if ep.hr.at < unix/3600-24 {
			continue
		}
		if unix-ep.lastLine < int64(formLineEvery/time.Second) {
			continue
		}
		r := l.readLocked(ep, now, ra)
		if r.Posts24h < formFloor24h {
			continue
		}
		ep.lastLine = unix
		if r.WouldArm {
			ep.armToday = true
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
		rd.roll(day)
	}
}

func (l *formLedger) dropLocked(ek string, ep *formEP) {
	delete(l.eps, ek)
	if l.perHost[ep.host]--; l.perHost[ep.host] <= 0 {
		delete(l.perHost, ep.host)
	}
	if ep.learned {
		if l.learned[ep.host]--; l.learned[ep.host] <= 0 {
			delete(l.learned, ep.host)
		}
		// learnNet is a lifetime count per (host, network): cleared with
		// the host's last learned endpoint
		if l.learned[ep.host] == 0 {
			pfx := ep.host + "\x00"
			for k := range l.learnNet {
				if strings.HasPrefix(k, pfx) {
					delete(l.learnNet, k)
				}
			}
		}
	}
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
		return strings.Map(func(c rune) rune {
			if c == ' ' || c == '\t' || c == '\n' || c == '\r' {
				return '_'
			}
			return c
		}, s)
	}
	verdict := "would_shadow"
	if r.WouldArm {
		verdict = "would_arm"
	}
	return fmt.Sprintf("[abuse-shadow] signal=form_abuse verdict=%s host=%s path=%s kind=%s posts10m=%d posts24h=%d ok24h=%d base=%d base_days=%d clients=%d nets=%d asns=%d fast_p50=%d fast_site_p50=%d timed=%d seq=%d ajax=%d json=%d non_browser=%d st=%s readers=%d lift_net=%s lift_asn=%s would_arm=%d would_mark=%d rule=%s why=%s",
		verdict, sp(r.Host), sp(r.Path), r.Kind, r.Posts10m, r.Posts24h, r.OK24h, r.Base, r.BaseDays, r.Clients, r.Nets, r.ASNs,
		r.FastP50, r.FastSiteP50, r.Timed, r.SeqPct, r.AJAXPct, r.JSONPct, r.NonBrowser, r.Status, r.Readers,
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
			"ajax_pct": r.AJAXPct, "json_pct": r.JSONPct, "non_browser_pct": r.NonBrowser,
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
)

type formSnapEP struct {
	Host     string    `json:"host"`
	Key      string    `json:"key"`
	Kind     string    `json:"kind"`
	Learned  bool      `json:"learned,omitempty"`
	Day      int64     `json:"day"`
	ArmToday bool      `json:"arm_today,omitempty"`
	LastSeen int64     `json:"last_seen"`
	Days     []formDay `json:"days"`
}

type formSnapshot struct {
	Version   int          `json:"version"`
	Saved     time.Time    `json:"saved"`
	Endpoints []formSnapEP `json:"endpoints"`
}

// SaveFormAbuse writes every endpoint's identity and finished days (the
// baseline) to FormAbusePath, atomically (temp file, fsync, rename). The
// rings are not saved: a restart starts the windows empty.
func SaveFormAbuse() error { return formAbuse.saveTo(FormAbusePath, time.Now()) }

// LoadFormAbuse restores the baseline from FormAbusePath (start), first
// removing a killed save's temp files; a missing file is an empty ledger.
func LoadFormAbuse() (int, error) {
	matches, _ := filepath.Glob(filepath.Join(filepath.Dir(FormAbusePath), ".form_abuse-*.json"))
	for _, m := range matches {
		_ = os.Remove(m)
	}
	return formAbuse.loadFrom(FormAbusePath, time.Now())
}

func (l *formLedger) saveTo(path string, now time.Time) error {
	l.mu.Lock()
	snap := formSnapshot{Version: formSnapVersion, Saved: now}
	for _, ep := range l.eps {
		snap.Endpoints = append(snap.Endpoints, formSnapEP{Host: ep.host, Key: ep.key, Kind: ep.kind,
			Learned: ep.learned, Day: ep.day, ArmToday: ep.armToday, LastSeen: ep.lastSeen,
			Days: append([]formDay(nil), ep.days...)})
	}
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
	if len(b) > formSnapMaxBytes {
		return fmt.Errorf("form_abuse snapshot is %d bytes, over %d", len(b), formSnapMaxBytes)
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
	return os.Rename(tmp.Name(), path)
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
		days := s.Days
		if len(days) > formBaseDaysMax {
			days = days[len(days)-formBaseDaysMax:]
		}
		ep := &formEP{host: host, key: s.Key, kind: s.Kind, learned: s.Learned,
			clients: formSet{}, nets: formSet{}, asns: formSet{},
			days: append([]formDay(nil), days...), day: s.Day, armToday: s.ArmToday, lastSeen: s.LastSeen}
		l.eps[ek] = ep
		l.perHost[host]++
		if s.Learned {
			l.learned[host]++
		}
		n++
	}
	l.retrackLocked()
	return n, nil
}
