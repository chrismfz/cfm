package webdetector

import (
	"hash/maphash"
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

// signal=distributed_vhost (2026-12-22, SHADOW, cfm.abuse_shadow.log;
// docs/challenge-arming.md §5.3): which clients a challenge keyed on ONE
// EXACT browser UA on ONE vhost would meet, decided while the population is
// there. Nothing reads it to act.
//
// Why: the hourly distributed tell (abuse_shadow_distributed.go) read 9,202
// farm clients and 1 person among the flagged clients that met a challenge
// (the 12-22 review), and 43 % of the clients it covered reached the site
// with no challenge. It speaks after the hour closed and for the UA
// node-wide, so it cannot say what acting on it would do. This does.
//
// The rule, per (vhost, UA) over the last dvBuckets*dvBucketSec: dvMinIPs+
// clients (ipkey.Client: an IPv6 /64 is one), under dvMaxReqPerIP requests
// each, under dvMaxEvidence of what a person's browser sends (static, POST,
// XHR: tmHumanEvidence). While it holds, and dvHold after it last did, every
// dynamic request of that UA on that vhost is one the challenge would meet.
// The clients seen before the rule fired are not counted: they got through.
//
// The bar, from a replay of the edge logs (2026-12-22, 8 nodes, 3 to 22 h
// each; 10 / 15 / 30 min by 20 / 30 / 50 clients): at 15 min and 30 clients it
// would have met 112,557 clients, 42,468 of them served by the origin. On
// seven nodes 6 of them browsed; on the eighth 346 did: Google's and Baidu's
// machines on one shop, and about 140 on another where Greek visitors wear
// the same Chrome as a crowd of scrapers. That last case is what a week of
// browse= has to size before anything acts.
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
//	ips … evidence  the window the rule last held on; capped=1 when a
//	             bucket was full, so ips is a sample and req_per_ip its own
//	host_ev      "-" with no other browser traffic in the window
//	hit          the clients a challenge would have met since the last line
//	             ("+" past dvMaxClients); met: of them, answered by a
//	             challenge anyway; reached: of them, answered by the origin
//	             at least once; browse: see above
//	hit_req reached_req origin_s  their dynamic requests, of them the ones
//	             the origin answered, and its seconds
//
// hit … origin_s count since the previous line of the episode, so an
// episode's totals are the sum of its lines, a client seen in two periods
// counting twice. Per client, the client ledger's line carries dv= (the
// dynamic request, counted from 1, that would have met the challenge), to be
// joined with the client's outcome.
//
// A new daemon starts with no windows and writes no "off" for the episodes
// the old one had open. [webdetector] DISTRIBUTED_VHOST_SHADOW (default 1)
// switches it off; ABUSE_SHADOW off switches it off too.
const (
	dvBucketSec   = 300
	dvBuckets     = 3
	dvMinIPs      = 30
	dvMaxReqPerIP = 3.0
	dvMaxEvidence = 0.10
	dvHold        = 15 * time.Minute
	dvEvalEvery   = 10 * time.Second
	dvReport      = time.Hour

	// Bounds. Host and UA are the client's, so every map is capped.
	dvMaxIPsPerBucket = 512   // clients kept per (vhost, UA) and bucket
	dvMaxKeys         = 20000 // (vhost, UA) pairs
	dvMaxKeysPerHost  = 512
	dvMaxHosts        = 8192
	dvMaxClients      = 5000 // hit clients kept per period
	dvMaxLines        = 300  // lines per flush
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
	sampled int64            // requests of the clients kept in ips
	ips     map[uint64]int32 // client hash -> requests
	full    bool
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

	since, until, reported time.Time // since zero: no episode open

	// the period since the last line
	clients                      map[uint64]*dvClient
	clientsCapped                bool
	hitReq, reachedReq, originMs int64
}

type dvHost struct {
	keys    int
	buckets [dvBuckets]dvCount
	seen    time.Time
}

type distributedVhostT struct {
	mu      sync.Mutex
	seed    maphash.Seed
	entries map[dvKey]*dvEntry
	hosts   map[string]*dvHost
	pending []string // lines written by the next flush (never under mu)
	dropped int      // lines past dvMaxLines, and new pairs past a cap
	refused int
}

var distributedVhost = newDistributedVhost()

func newDistributedVhost() *distributedVhostT {
	return &distributedVhostT{seed: maphash.MakeSeed(), entries: map[dvKey]*dvEntry{}, hosts: map[string]*dvHost{}}
}

// distributedVhostLog writes a line (a var so tests read it).
var distributedVhostLog = func(line string) { logging.LogfABUSESHADOW("%s", line) }

// observe books one request on host (normalised) and reports whether it is a
// request the challenge would meet. browser is the caller's NormalizeUA
// class ("mozilla").
func (d *distributedVhostT) observe(rec LogRec, host string, browser bool, at time.Time) bool {
	if !browser || !distributedVhostOn.Load() || rec.IP == "" || host == "" || rec.UA == "" ||
		rec.Pixel || rec.Proxied || rec.Bypass || isEdgeOwnEndpoint(rec.URI) || isBotUA(rec.UA) {
		return false
	}
	path, _, _ := strings.Cut(rec.URI, "?")
	static := isStaticAssetPath(path)
	ev := static || tmHumanEvidence(rec.Method, rec.URI)
	key := dvKey{host, cutUTF8(rec.UA, tmMaxClientLen)}
	id := at.Unix() / dvBucketSec
	slot := int(id % dvBuckets)
	client := maphash.String(d.seed, ipkey.Client(rec.IP))

	d.mu.Lock()
	defer d.mu.Unlock()
	h := d.hosts[host]
	if h == nil {
		if len(d.hosts) >= dvMaxHosts {
			d.refused++
			return false
		}
		h = &dvHost{}
		d.hosts[strings.Clone(host)] = h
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
		if len(d.entries) >= dvMaxKeys || h.keys >= dvMaxKeysPerHost {
			d.refused++
			return false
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
			*b = dvBucket{id: id, ips: map[uint64]int32{}}
		}
		b.req++
		if ev {
			b.ev++
		}
		if _, ok := b.ips[client]; ok || len(b.ips) < dvMaxIPsPerBucket {
			b.ips[client]++
			b.sampled++
		} else {
			b.full = true
		}
	}
	if !at.Before(e.nextEval) {
		e.nextEval = at.Add(dvEvalEvery)
		if r, ok := d.read(e, h, id); ok {
			e.last = r
			if e.since.IsZero() {
				e.since, e.reported = at, at
				e.clients = map[uint64]*dvClient{}
				d.line("on", key, e, at)
			}
			if u := at.Add(dvHold); u.After(e.until) {
				e.until = u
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
	c := e.clients[client]
	if hit {
		e.hitReq++
		ms := tmOriginMs(rec)
		if ms >= 0 {
			e.reachedReq++
			e.originMs += ms
		}
		if c == nil {
			if len(e.clients) >= dvMaxClients {
				e.clientsCapped = true
				return
			}
			c = &dvClient{}
			e.clients[client] = c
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
		return
	}
	if c != nil && static && c.static < 255 {
		c.static++
	}
}

// read evaluates the rule on the window ending with bucket id.
func (d *distributedVhostT) read(e *dvEntry, h *dvHost, id int64) (dvReading, bool) {
	var r dvReading
	var ev, sampled, hReq, hEv int64
	n := 0
	for i := range e.buckets {
		if b := &e.buckets[i]; b.id > id-dvBuckets && b.id <= id {
			n += len(b.ips)
			r.req += b.req
			ev += b.ev
			sampled += b.sampled
			r.capped = r.capped || b.full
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
			for c := range b.ips {
				union[c] = struct{}{}
			}
		}
	}
	r.ips = len(union)
	r.perIP = float64(sampled) / float64(r.ips)
	r.evidence = float64(ev) / float64(r.req)
	r.hostEv = -1
	if rest := hReq - r.req; rest > 0 {
		r.hostEv = float64(hEv-ev) / float64(rest)
	}
	return r, r.ips >= dvMinIPs && r.perIP < dvMaxReqPerIP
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
	e.clients = map[uint64]*dvClient{}
	e.clientsCapped = false
	e.hitReq, e.reachedReq, e.originMs = 0, 0, 0
}

// flush closes the episodes the rule left dvHold ago, reports the long ones,
// drops the idle pairs and returns the lines to write.
func (d *distributedVhostT) flush(now time.Time) []string {
	idle := now.Add(-dvBuckets * dvBucketSec * time.Second)
	d.mu.Lock()
	defer d.mu.Unlock()
	var due []dvKey
	for k, e := range d.entries {
		switch {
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
	for _, k := range due {
		e := d.entries[k]
		if now.After(e.until) {
			d.line("off", k, e, now)
			e.since, e.until, e.reported, e.clients = time.Time{}, time.Time{}, time.Time{}, nil
			continue
		}
		d.line("run", k, e, now)
	}
	for h, v := range d.hosts {
		if v.keys == 0 && v.seen.Before(idle) {
			delete(d.hosts, h)
		}
	}
	out := d.pending
	d.pending = nil
	if d.dropped > 0 || d.refused > 0 {
		out = append(out, "[abuse-shadow] signal=distributed_vhost_caps lines_dropped="+strconv.Itoa(d.dropped)+
			" requests_uncounted="+strconv.Itoa(d.refused))
		d.dropped, d.refused = 0, 0
	}
	return out
}

// drop forgets a pair. Caller holds mu.
func (d *distributedVhostT) drop(k dvKey) {
	delete(d.entries, k)
	if h := d.hosts[k.host]; h != nil {
		h.keys--
	}
}

// flushDistributedVhost writes the shadow's lines (the tick loop, next to the
// client ledger's flush).
func (e *Engine) flushDistributedVhost(now time.Time) {
	if !e.cfg.AbuseShadow || !distributedVhostOn.Load() {
		return
	}
	for _, l := range distributedVhost.flush(now) {
		distributedVhostLog(l)
	}
}
