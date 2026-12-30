package webdetector

import (
	"hash/maphash"
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"cfm/internal/ipkey"
	"cfm/internal/logging"
)

// signal=distributed_vhost (2026-12-22, cfm.abuse_shadow.log;
// docs/challenge-arming.md §5.3): which clients a challenge keyed on ONE
// EXACT browser UA on ONE vhost would meet, decided while the population is
// there. The crowd challenge acts on it (challenge_crowd_gate.go,
// CHALLENGE_CROWD_ARM, default off), with exceptions of its own: this count and
// its lines stay the reading, whatever that switch says.
//
// Why: the hourly distributed tell (abuse_shadow_distributed.go) read 9,202
// farm clients and 1 person among the flagged clients that met a challenge
// (the 12-22 review), and 43 % of the clients it covered reached the site
// with no challenge. It speaks after the hour closed and for the UA
// node-wide, so it cannot say what acting on it would do. This does.
//
// The rule, per (vhost, UA) over the last dvBuckets buckets of dvBucketSec
// (10 to 15 minutes, the newest bucket being partial): dvMinIPs+
// clients (ipkey.Client: an IPv6 /64 is one), under dvMaxReqPerIP requests
// each, under dvMaxEvidence of what a person's browser sends (static, POST,
// XHR: tmHumanEvidence). While it holds, and dvHold after it last did, every
// dynamic request of that UA on that vhost is one the challenge would meet.
// The clients seen before the rule fired are not counted: they got through.
// "Exact" is the lower-cased UA's first tmMaxClientLen bytes. A pair too big
// to keep is sampled by the client's hash, the same clients in every bucket:
// keeping whoever came first in each would split a steady visitor's requests
// over buckets that did not all keep them, and read ordinary visitors of a
// busy site as a population. No episode opens on a vhost in the first window
// it is seen (dvWarm: after a start, or a silence as long as the window):
// with no history a visitor's first page looks the same. So a burst shorter
// than that window on a vhost with no other counted traffic is not read, and
// no line says so; after a silence of 10 to 15 minutes the history can be
// empty and the vhost still counts as warm.
//
// The bar, from a replay of the edge logs (2026-12-22, 8 nodes, 3 to 22 h
// each; 10 / 15 / 30 min by 20 / 30 / 50 clients): at 15 min and 30 clients it
// would have met 112,557 clients, 42,468 of them served by the origin. On
// seven nodes 6 of them browsed; on the eighth 346 did: Google's and Baidu's
// machines on one shop, and about 140 on another where Greek visitors wear
// the same Chrome as a crowd of scrapers. That last case is what a week of
// browse= has to size before anything acts. The replay had no dvWarm, so the
// live totals read lower than its.
//
// Left out, neither counted nor hit: a request relayed by a trusted proxy
// (Cloudflare serves its visitors' static files, so people read no evidence
// there), a bypass-list client, a bot UA, and the edge's own challenge
// endpoints (a solve's POST is no sign of a person here). Not left out,
// because the log does not say so: a client holding a clearance, which a
// real challenge would let through.
//
// A UA is a population, never one client: the same string is worn by
// visitors. So the key is never the UA node-wide, and the lines carry what
// the reader needs to see them: browse= (hit clients that then loaded 3+
// static files over 2+ dynamic requests) and host_ev= (the evidence share of
// every OTHER browser UA on the vhost: near 0 means its static files live
// elsewhere and the rule proves nothing there).
//
//	[abuse-shadow] signal=distributed_vhost state=<on|run|off> host= ua=
//	  for=<m> ips= req= req_per_ip= evidence= host_ev=<share>|- capped=<0|1>
//	  hit= met= reached= browse= hit_req= reached_req= origin_s=
//
//	state        on: the rule fired. run: every dvReport while it lasts.
//	             off: dvHold passed without it.
//	ua           query-escaped (url.QueryUnescape reads it back)
//	for          minutes since state=on
//	ips … evidence  the window the rule last held on; capped=1: sampled,
//	             ips is an estimate and req_per_ip the sample's
//	host_ev      "-" with no other browser traffic in the window
//	hit          the clients a challenge would have met since the last line
//	             ("+" past dvMaxClients or dvClientBudget); met: of them, answered by a
//	             challenge anyway; reached: of them, answered by the origin
//	             at least once; browse: see above. The rest were answered
//	             by the edge in another way (a block, a 429, a redirect)
//	hit_req reached_req origin_s  their dynamic requests, of them the ones
//	             the origin answered, and its seconds
//
// hit … origin_s count since the previous line of the episode, so an
// episode's totals are the sum of its lines. A client seen in two periods
// counts twice, and one hit just before a line whose files come after it is
// missed by browse= (it reads low, once an hour). A line past dvMaxLines is
// lost with its counts (lines_dropped). Per client, the client ledger's line carries dv= (the
// dynamic request, counted from 1, that would have met the challenge), to be
// joined with the client's outcome.
//
// A new daemon starts with no windows and writes no "off" for the episodes
// the old one had open; the same after a switch off, which forgets them, and
// for a pair whose times are ahead of a clock that came back.
//
//	[abuse-shadow] signal=distributed_vhost_caps lines_dropped=
//	  requests_uncounted= pairs_evicted= top=<host>:<n>,…
//
// At most once an hour, when a cap was reached. A full cap first evicts half
// of its small pairs (under dvSmall clients, no episode), those with the
// fewest clients and then the longest unseen first: one client rotating its
// UA or Host makes pairs of one client that never return, a real crowd's
// pair gains a second one. What still finds no room is requests_uncounted.
// top= names the five vhosts with the most of both (an estimate past
// dvMaxRefused vhosts). How to read it:
//   - requests_uncounted > 0: on those vhosts a missing episode is unknown,
//     not quiet.
//   - only pairs_evicted: ordinary on a busy shop (in-app browsers' UAs are
//     near unique); at most the start of a slow crowd was lost there.
//   - a large pairs_evicted over names nobody knows: rotated Hosts filled the
//     node-wide cap, and a slow crowd on ANY vhost, named or not, can be
//     missing.
//
// [webdetector] DISTRIBUTED_VHOST_SHADOW (default 1) switches it off;
// ABUSE_SHADOW off switches it off too. Both switch the crowd challenge off.
const (
	dvBucketSec   = 300
	dvBuckets     = 3
	dvMinIPs      = 30
	dvMaxReqPerIP = 3.0
	dvMaxEvidence = 0.10
	dvHold        = 15 * time.Minute
	dvEvalEvery   = 10 * time.Second
	dvReport      = time.Hour
	dvWarm        = dvBuckets * dvBucketSec * time.Second
	// dvSkew: how far ahead of the wall clock a record may be.
	dvSkew = time.Minute

	// Bounds. Host and UA are the client's, so every map is capped.
	dvMaxIPsPerBucket = 512   // clients kept per (vhost, UA) and bucket
	dvMaxKeys         = 20000 // (vhost, UA) pairs
	dvMaxKeysPerHost  = 512
	dvMaxHosts        = 8192
	dvMaxClients      = 5000 // hit clients kept per period
	dvMaxLines        = 300  // lines per flush
	// dvClientBudget bounds the hit clients kept node-wide (~50 bytes each).
	dvClientBudget = 200000
	dvSmall        = 5               // clients under which a pair may be evicted
	dvEvictEvery   = 2 * time.Second // per vhost, and node-wide
	dvMaxHostLen   = 253
	dvMaxRefused   = 64 // vhosts named by the caps line's counts
)

var distributedVhostOn atomic.Bool

func init() { distributedVhostOn.Store(true) }

// ConfigureDistributedVhostShadow applies DISTRIBUTED_VHOST_SHADOW (every
// reload; default on).
func ConfigureDistributedVhostShadow(on bool) { distributedVhostOn.Store(on) }

type dvKey struct{ host, ua string }

type dvBucket struct {
	id      int64
	req, ev int64
	ips     map[uint64]int32    // client hash -> requests
	nets    map[uint64]struct{} // the networks that asked for a page, at most crowdMinNets (challenge_crowd_gate.go)
	level   uint8               // kept: the clients whose hash ends in level zero bits
}

// dvKept reports whether a client is in the sample of a level.
func dvKept(client uint64, level uint8) bool { return client&(1<<level-1) == 0 }

func (b *dvBucket) add(client uint64) {
	if !dvKept(client, b.level) {
		return
	}
	b.ips[client]++
	for len(b.ips) > dvMaxIPsPerBucket {
		b.level++
		for c := range b.ips {
			if !dvKept(c, b.level) {
				delete(b.ips, c)
			}
		}
	}
}

// dvCount is a vhost's browser traffic per bucket, every UA.
type dvCount struct {
	id      int64
	req, ev int64
}

type dvClient struct {
	dyn, static  uint8 // saturating
	met, reached bool
}

type dvReading struct {
	ips             int
	req             int64
	perIP, evidence float64
	hostEv          float64 // -1: no other browser traffic
	capped          bool
}

type dvEntry struct {
	buckets  [dvBuckets]dvBucket
	seen     time.Time
	nextEval time.Time
	last     dvReading // the window the rule last held on

	since, until, reported time.Time     // since zero: no episode open
	openUntil              *atomic.Int64 // until, as published (crowded); nil: no episode open

	// the period since the last line
	clients                      map[uint64]dvClient
	clientsCapped                bool
	hitReq, reachedReq, originMs int64
}

type dvHost struct {
	keys    int
	buckets [dvBuckets]dvCount
	first   time.Time // the start of its history (dvWarm)
	seen    time.Time
	evicted time.Time
}

type distributedVhostT struct {
	mu      sync.Mutex
	seed    maphash.Seed
	entries map[dvKey]*dvEntry
	hosts   map[string]*dvHost
	warm    time.Duration // dvWarm (the tests shorten it)
	kept    int           // hit clients held by every entry (dvClientBudget)
	evicted time.Time
	pending []string // lines written by the next flush (never under mu)
	// open holds the pairs with an open episode and the unix second each
	// holds until, for crowded: the map is replaced, never written.
	// 0 until the crowd spans crowdMinNets networks.
	open atomic.Pointer[map[dvKey]*atomic.Int64]

	// since the last caps line
	dropped, refused, evictions int
	refusedBy                   map[string]int // per vhost, at most dvMaxRefused
	capsAt                      time.Time
}

var distributedVhost = newDistributedVhost()

func newDistributedVhost() *distributedVhostT {
	return &distributedVhostT{seed: maphash.MakeSeed(), warm: dvWarm, entries: map[dvKey]*dvEntry{},
		hosts: map[string]*dvHost{}, refusedBy: map[string]int{}}
}

// distributedVhostLog writes a line (a var so tests read it).
var distributedVhostLog = func(line string) { logging.LogfABUSESHADOW("%s", line) }

// observe books one request on host (normalised) and reports whether it is a
// request the challenge would meet. browser is the caller's NormalizeUA
// class ("mozilla").
func (d *distributedVhostT) observe(rec LogRec, host string, browser bool, at time.Time) bool {
	if !browser || !distributedVhostOn.Load() || rec.IP == "" || host == "" || rec.UA == "" ||
		len(host) > dvMaxHostLen || at.Unix() <= 0 ||
		rec.Pixel || rec.Proxied || rec.Bypass || isEdgeOwnEndpoint(rec.URI) || isBotUA(rec.UA) {
		return false
	}
	if now := time.Now(); at.After(now.Add(dvSkew)) {
		at = now
	}
	path, _, _ := strings.Cut(rec.URI, "?")
	static := isStaticAssetPath(path)
	ev := static || tmHumanEvidence(rec.Method, rec.URI)
	key := dvKey{host, dvUAKey(rec.UA)}
	id := at.Unix() / dvBucketSec
	slot := int(id % dvBuckets)
	client := maphash.String(d.seed, ipkey.Client(rec.IP))

	d.mu.Lock()
	defer d.mu.Unlock()
	h := d.hosts[host]
	if h == nil {
		if len(d.hosts) >= dvMaxHosts {
			d.evict("", at)
		}
		if len(d.hosts) >= dvMaxHosts {
			d.refuse(host)
			return false
		}
		h = &dvHost{first: at}
		d.hosts[strings.Clone(host)] = h
	} else if at.Sub(h.seen) >= dvWarm {
		h.first = at
	}
	if at.After(h.seen) {
		h.seen = at
	}
	if hb := &h.buckets[slot]; hb.id <= id {
		if hb.id != id {
			*hb = dvCount{id: id}
		}
		hb.req++
		if ev {
			hb.ev++
		}
	}
	e := d.entries[key]
	if e == nil {
		if h.keys >= dvMaxKeysPerHost {
			d.evict(host, at)
		}
		if len(d.entries) >= dvMaxKeys {
			d.evict("", at)
		}
		if h.keys >= dvMaxKeysPerHost || len(d.entries) >= dvMaxKeys {
			d.refuse(host)
			return false
		}
		if d.hosts[host] == nil { // the node-wide eviction took it
			d.hosts[strings.Clone(host)] = h
		}
		e = &dvEntry{}
		d.entries[dvKey{strings.Clone(host), strings.Clone(key.ua)}] = e
		h.keys++
	}
	if at.After(e.seen) {
		e.seen = at
	}
	// The hit is decided before this request is booked: the challenge answers
	// a request on what was known when it came.
	hit := !static && !e.since.IsZero() && !at.After(e.until)
	d.book(e, rec, client, static, hit)

	if b := &e.buckets[slot]; b.id <= id {
		if b.id != id {
			*b = dvBucket{id: id, ips: map[uint64]int32{}, nets: map[uint64]struct{}{}}
		}
		b.req++
		if ev {
			b.ev++
		}
		b.add(client)
		if !ev && (rec.Accept == 0 || rec.Accept == 'h') && len(b.nets) < crowdMinNets {
			b.nets[maphash.String(d.seed, crowdNet(rec.IP))] = struct{}{}
		}
	}
	if !at.Before(e.nextEval) && at.Sub(h.first) >= d.warm {
		e.nextEval = at.Add(dvEvalEvery)
		if r, ok := d.read(e, h, id); ok {
			e.last = r
			if e.since.IsZero() {
				e.since, e.reported = at, at
				e.openUntil = new(atomic.Int64)
				d.publish()
				d.line("on", key, e, at)
			}
			if u := at.Add(dvHold); u.After(e.until) {
				e.until = u
				if e.crowdNets(id) >= crowdMinNets {
					e.openUntil.Store(u.Unix())
				}
			}
		}
	}
	return hit
}

// book counts a request of an open episode's client: a hit opens the client,
// and what a client already hit does next tells a visitor from a scraper.
func (d *distributedVhostT) book(e *dvEntry, rec LogRec, client uint64, static, hit bool) {
	if e.since.IsZero() {
		return
	}
	c, known := e.clients[client]
	if hit {
		e.hitReq++
		ms := tmOriginMs(rec)
		if ms >= 0 {
			e.reachedReq++
			e.originMs += ms
		}
		if !known {
			if len(e.clients) >= dvMaxClients || d.kept >= dvClientBudget {
				e.clientsCapped = true
				return
			}
			d.kept++
		}
		if c.dyn < 255 {
			c.dyn++
		}
		if ms >= 0 {
			c.reached = true
		}
		if strings.HasPrefix(rec.UpstreamName, "cfm_challenge") {
			c.met = true
		}
		e.clients[client] = c
		return
	}
	if known && static && c.static < 255 {
		c.static++
		e.clients[client] = c
	}
}

// read evaluates the rule on the window ending with bucket id.
func (d *distributedVhostT) read(e *dvEntry, h *dvHost, id int64) (dvReading, bool) {
	var r dvReading
	var ev, sampled, hReq, hEv int64
	var level uint8
	n := 0
	for i := range e.buckets {
		if b := &e.buckets[i]; b.id > id-dvBuckets && b.id <= id {
			n += len(b.ips)
			r.req += b.req
			ev += b.ev
			level = max(level, b.level)
		}
		if hb := &h.buckets[i]; hb.id > id-dvBuckets && hb.id <= id {
			hReq += hb.req
			hEv += hb.ev
		}
	}
	// n counts a client once per bucket, so it bounds the union from above:
	// the cheap way out for every pair that is no population.
	if n < dvMinIPs || float64(ev) >= dvMaxEvidence*float64(r.req) {
		return r, false
	}
	union := make(map[uint64]struct{}, n)
	for i := range e.buckets {
		if b := &e.buckets[i]; b.id > id-dvBuckets && b.id <= id {
			for c, n := range b.ips {
				if dvKept(c, level) {
					union[c] = struct{}{}
					sampled += int64(n)
				}
			}
		}
	}
	if len(union) < dvMinIPs {
		return r, false
	}
	r.perIP = float64(sampled) / float64(len(union))
	r.ips, r.capped = len(union)<<level, level > 0
	r.evidence = float64(ev) / float64(r.req)
	r.hostEv = -1
	if rest := hReq - r.req; rest > 0 {
		r.hostEv = float64(hEv-ev) / float64(rest)
	}
	return r, r.perIP < dvMaxReqPerIP
}

// line queues a line for the next flush and starts a new period. Caller
// holds mu.
func (d *distributedVhostT) line(state string, k dvKey, e *dvEntry, at time.Time) {
	var met, reached, browse int
	for _, c := range e.clients {
		if c.met {
			met++
		}
		if c.reached {
			reached++
		}
		if c.static >= 3 && c.dyn >= 2 {
			browse++
		}
	}
	hit := strconv.Itoa(len(e.clients))
	if e.clientsCapped {
		hit += "+"
	}
	host := k.host
	if !distributedHostOK(host) {
		host = "-"
	}
	hostEv := "-"
	if e.last.hostEv >= 0 {
		hostEv = strconv.FormatFloat(e.last.hostEv, 'f', 3, 64)
	}
	capped := "0"
	if e.last.capped {
		capped = "1"
	}
	l := "[abuse-shadow] signal=distributed_vhost state=" + state +
		" host=" + host +
		" ua=" + url.QueryEscape(k.ua) +
		" for=" + strconv.Itoa(int(at.Sub(e.since)/time.Minute)) +
		" ips=" + strconv.Itoa(e.last.ips) +
		" req=" + strconv.FormatInt(e.last.req, 10) +
		" req_per_ip=" + strconv.FormatFloat(e.last.perIP, 'f', 2, 64) +
		" evidence=" + strconv.FormatFloat(e.last.evidence, 'f', 3, 64) +
		" host_ev=" + hostEv +
		" capped=" + capped +
		" hit=" + hit +
		" met=" + strconv.Itoa(met) +
		" reached=" + strconv.Itoa(reached) +
		" browse=" + strconv.Itoa(browse) +
		" hit_req=" + strconv.FormatInt(e.hitReq, 10) +
		" reached_req=" + strconv.FormatInt(e.reachedReq, 10) +
		" origin_s=" + strconv.FormatFloat(float64(e.originMs)/1000, 'f', 0, 64)
	if len(d.pending) < dvMaxLines {
		d.pending = append(d.pending, l)
	} else {
		d.dropped++
	}
	e.reported = at
	d.kept -= len(e.clients)
	e.clients = map[uint64]dvClient{}
	e.clientsCapped = false
	e.hitReq, e.reachedReq, e.originMs = 0, 0, 0
}

// flush closes the episodes the rule left dvHold ago, reports the long ones,
// drops the idle pairs and returns the lines to write.
func (d *distributedVhostT) flush(now time.Time) []string {
	idle := now.Add(-dvWarm)
	ahead := now.Add(dvSkew + dvEvalEvery)
	d.mu.Lock()
	defer d.mu.Unlock()
	var due []dvKey
	for k, e := range d.entries {
		switch {
		case e.seen.After(ahead) || e.nextEval.After(ahead):
			// The clock was ahead and came back: these times would hold the
			// pair until it gets there again.
			d.drop(k)
		case !e.since.IsZero() && (now.After(e.until) || now.Sub(e.reported) >= dvReport):
			due = append(due, k)
		case e.since.IsZero() && e.seen.Before(idle):
			d.drop(k)
		}
	}
	sort.Slice(due, func(i, j int) bool {
		if due[i].host != due[j].host {
			return due[i].host < due[j].host
		}
		return due[i].ua < due[j].ua
	})
	closed := false
	for _, k := range due {
		e := d.entries[k]
		if now.After(e.until) {
			d.line("off", k, e, now)
			e.since, e.until, e.reported, e.clients = time.Time{}, time.Time{}, time.Time{}, nil // line emptied clients
			e.openUntil = nil
			closed = true
			continue
		}
		d.line("run", k, e, now)
	}
	if closed {
		d.publish()
	}
	for h, v := range d.hosts {
		if v.keys == 0 && (v.seen.Before(idle) || v.seen.After(ahead)) {
			delete(d.hosts, h)
		} else if v.seen.After(ahead) {
			v.first, v.seen, v.evicted, v.buckets = now, now, time.Time{}, [dvBuckets]dvCount{}
		}
	}
	if d.evicted.After(ahead) {
		d.evicted = time.Time{}
	}
	out := d.pending
	d.pending = nil
	if (d.dropped > 0 || d.refused > 0 || d.evictions > 0) && (now.Sub(d.capsAt) >= dvReport || d.capsAt.After(ahead)) {
		out = append(out, d.capsLine())
		d.dropped, d.refused, d.evictions, d.refusedBy, d.capsAt = 0, 0, 0, map[string]int{}, now
	}
	return out
}

// capsLine says what the caps refused and evicted (the file header).
func (d *distributedVhostT) capsLine() string {
	hosts := make([]string, 0, len(d.refusedBy))
	for h := range d.refusedBy {
		hosts = append(hosts, h)
	}
	sort.Slice(hosts, func(i, j int) bool {
		if a, b := d.refusedBy[hosts[i]], d.refusedBy[hosts[j]]; a != b {
			return a > b
		}
		return hosts[i] < hosts[j]
	})
	top := make([]string, 0, 5)
	for _, h := range hosts[:min(5, len(hosts))] {
		top = append(top, h+":"+strconv.Itoa(d.refusedBy[h]))
	}
	if len(top) == 0 {
		top = append(top, "-")
	}
	return "[abuse-shadow] signal=distributed_vhost_caps lines_dropped=" + strconv.Itoa(d.dropped) +
		" requests_uncounted=" + strconv.Itoa(d.refused) + " pairs_evicted=" + strconv.Itoa(d.evictions) + " top=" + strings.Join(top, ",")
}

// refuse counts a request no cap had room for. Caller holds mu.
func (d *distributedVhostT) refuse(host string) {
	d.refused++
	d.blame(host)
}

// blame counts host for the caps line. With the names full, the least
// counted one gives its place and its count, so 64 rotated Hosts do not keep
// a real vhost out. Caller holds mu.
func (d *distributedVhostT) blame(host string) {
	if !distributedHostOK(host) {
		return
	}
	if _, ok := d.refusedBy[host]; !ok && len(d.refusedBy) >= dvMaxRefused {
		low, n := "", 0
		for h, c := range d.refusedBy {
			if low == "" || c < n {
				low, n = h, c
			}
		}
		delete(d.refusedBy, low)
		d.refusedBy[strings.Clone(host)] = n + 1
		return
	}
	d.refusedBy[strings.Clone(host)]++
}

// evict drops half of the small pairs of host, or of every vhost with host
// "" (then also the vhosts left with none), at most every dvEvictEvery; which
// ones: the file header. Caller holds mu.
func (d *distributedVhostT) evict(host string, at time.Time) {
	last := &d.evicted
	if host != "" {
		last = &d.hosts[host].evicted
	}
	if at.Sub(*last) < dvEvictEvery {
		return
	}
	*last = at
	type small struct {
		k       dvKey
		clients int
		seen    time.Time
	}
	var pairs []small
	for k, e := range d.entries {
		if host != "" && k.host != host || !e.since.IsZero() {
			continue
		}
		n := 0
		for i := range e.buckets {
			n = max(n, len(e.buckets[i].ips))
		}
		if n < dvSmall {
			pairs = append(pairs, small{k, n, e.seen})
		}
	}
	sort.Slice(pairs, func(i, j int) bool {
		if pairs[i].clients != pairs[j].clients {
			return pairs[i].clients < pairs[j].clients
		}
		return pairs[i].seen.Before(pairs[j].seen)
	})
	for _, p := range pairs[:(len(pairs)+1)/2] {
		d.drop(p.k)
		d.evictions++
		d.blame(p.k.host)
	}
	if host == "" {
		for h, v := range d.hosts {
			if v.keys == 0 {
				delete(d.hosts, h)
			}
		}
	}
}

// reset forgets everything (the shadow switched off).
func (d *distributedVhostT) reset() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.entries, d.hosts, d.refusedBy = map[dvKey]*dvEntry{}, map[string]*dvHost{}, map[string]int{}
	d.evicted, d.capsAt = time.Time{}, time.Time{}
	d.kept, d.dropped, d.refused, d.evictions, d.pending = 0, 0, 0, 0, nil
	d.publish()
}

// drop forgets a pair. Caller holds mu.
func (d *distributedVhostT) drop(k dvKey) {
	e := d.entries[k]
	if e != nil {
		d.kept -= len(e.clients)
	}
	delete(d.entries, k)
	if e != nil && e.openUntil != nil {
		d.publish()
	}
	if h := d.hosts[k.host]; h != nil {
		h.keys--
	}
}

// dvUAKey is a UA as the pair's key: the parser lower-cases a log line's.
func dvUAKey(ua string) string {
	return cutUTF8(strings.ToLower(strings.TrimSpace(ua)), tmMaxClientLen)
}

// crowdNets counts the networks of the window ending with bucket id, up to
// crowdMinNets a bucket.
func (e *dvEntry) crowdNets(id int64) int {
	union := map[uint64]struct{}{}
	for i := range e.buckets {
		if b := &e.buckets[i]; b.id > id-dvBuckets && b.id <= id {
			for n := range b.nets {
				union[n] = struct{}{}
			}
		}
	}
	return len(union)
}

// crowdNet is the network an address counts under: its IPv4 /24 or IPv6 /32.
func crowdNet(ip string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return ""
	}
	a = a.Unmap()
	n := 32
	if a.Is4() {
		n = 24
	}
	p, _ := a.Prefix(n)
	return p.String()
}

// publish renews the pairs crowded reads. Caller holds mu.
func (d *distributedVhostT) publish() {
	open := map[dvKey]*atomic.Int64{}
	for k, e := range d.entries {
		if e.openUntil != nil {
			open[k] = e.openUntil
		}
	}
	d.open.Store(&open)
}

// crowded reports whether an episode of this UA on host (normalised) is open
// and spans crowdMinNets networks.
// Lock-free: it runs on every decision.
func (d *distributedVhostT) crowded(host, ua string, now time.Time) bool {
	open := d.open.Load()
	if open == nil || len(*open) == 0 || ua == "" {
		return false
	}
	until := (*open)[dvKey{host, dvUAKey(ua)}]
	return until != nil && now.Unix() <= until.Load()
}

// flushDistributedVhost writes the shadow's lines (the tick loop, next to the
// client ledger's flush).
func (e *Engine) flushDistributedVhost(now time.Time) {
	if !e.cfg.AbuseShadow || !distributedVhostOn.Load() {
		distributedVhost.reset()
		return
	}
	for _, l := range distributedVhost.flush(now) {
		distributedVhostLog(l)
	}
}
