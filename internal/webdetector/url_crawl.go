package webdetector

import (
	"hash/maphash"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"cfm/internal/ipkey"
	"cfm/internal/logging"
)

// signal=url_crawl (2026-12-26, SHADOW, cfm.abuse_shadow.log;
// docs/challenge-arming.md §5.3): which part of a shop a crowd is walking,
// one URL each: the product filters, a brand or category listing, the
// products. Nothing reads it to act; it is the corpus for an emergency
// recipe and a path-scoped arm.
//
// Why: on qualityweb (2026-12-25, 14 shops, eight hours) ~49,700 filter
// requests came from clients that loaded no file of the site and ~710 from
// clients that did. A list of filter names cannot find them: they are query
// keys on one platform (filter_color, orderby, q, features_hash) and path
// segments on another (/brand/, /ell/categories/X/all/A_B_C/1). So the rule
// is blind to names: it asks who walks a part of the site, and how.
//
// A request belongs to these patterns (ucPatterns):
//   - with query keys: one per key family, at most ucMaxKeys. The family is
//     the key up to its first "_" or "-", digits as N: filter_color and
//     filter_size are ?filter_*. Click ids, campaign tags and cache busters
//     are no keys (ucNoKey).
//   - without: its section, the first path segment (the second after a
//     language or index.php), and the whole site, "/*", which finds a crawl
//     spread over more sections than any one shows.
//   - a cart or wishlist link: none (WAF rules 530 and 531 have those).
//
// The rule, per (vhost, pattern) over 10 to 15 minutes (ucBuckets buckets of
// ucBucketSec, the newest partial): ucMinIPs+ clients (ipkey.Client: an IPv6
// /64 is one), ucMinUniq+ of the requests a URL of their own, and at most
// ucMaxPeople of them from clients that also sent what a person's browser
// sends on that vhost in the window (ucEvidence: a page's file, a POST, an
// XHR; not robots.txt, a sitemap or a pdf, which crawlers fetch too). It
// holds ucHold past the last time that was true. The bar is the fleet
// inventory's of 2026-12-25/26 (8 nodes, 99 sections flagged), there over
// single 5-minute buckets.
//
// Left out, as distributed_vhost.go does: a request relayed by a trusted
// proxy (its visitors' files are answered there), a bypass-list client, a
// bot UA, the edge's own endpoints, anything but GET / HEAD; and a request
// the site answered with a redirect: a vhost that only sends its visitors on
// (shop.gr to www.shop.gr) never serves them a file. No episode opens in the
// first window a vhost is seen (ucWarm). Missed: a crawl that asks for each
// URL again (a retry after a 429 or a 508), which reads as shared pages.
//
// How to misread it: a challenged client never gets a page, so it never
// loads a file. On a vhost already under challenge people who did not solve
// count as crawlers, and people= is a floor: read it next to met=. A vhost
// whose files live on another name (a CDN, a static subdomain) shows hardly
// any person (a favicon, a form, an XHR still come here): host_people= is 0
// or a handful in every line, by day too, and the rule proves nothing there.
// One such line may as well be a crawl with no visitor around. The patterns overlap (a request with two key families is in both, a section's
// is also in "/*"): never add them up.
//
//	[abuse-shadow] signal=url_crawl state=<on|run|off> host= pattern=
//	  kind=<query|section|site> for=<m> ips= req= uniq= people_req=
//	  host_people= capped=<0|1> shape= names= hit= people= met= reached= hit_req=
//	  reached_req= origin_s= s404= s429= s5xx=
//
//	state     on: the rule fired (shape= and names= still "-"). run: after
//	          ucFirst, then every ucReport. off: ucHold passed without it
//	pattern shape names  ucEscape'd (url.PathUnescape reads them back)
//	for       minutes since state=on
//	ips req uniq people_req  the window the rule last held on: clients,
//	          requests, the share with a URL of their own, the share from
//	          clients with a person's evidence. capped=1: clients or URLs
//	          were sampled, ips, uniq and people_req are estimates (uniq
//	          to about 3 %, one standard deviation)
//	host_people  the vhost's clients with a person's evidence in that
//	          window, whatever they asked for
//	shape     the paths' common form, a varying part as "*", from the first
//	          ucMaxPaths of the period (none over ucMaxPathLen bytes or
//	          ucMaxSegs deep): decoded as a traffic rule's path_any
//	          takes it, but in lower case, like every logged URL, while a
//	          rule reads the path as sent
//	names     the exact query keys behind a ?family (lower case, as a rule
//	          reads them) and their requests, at most ucTopNames ("-" on a
//	          path pattern): a rule names a key exactly, it has no key
//	          wildcard
//	hit       the clients a challenge on the pattern would have met since the
//	          last line ("+" past ucMaxClients or ucClientBudget); people: of
//	          them, with a person's evidence before or after; met: answered
//	          by a challenge anyway; reached: answered by the origin at least
//	          once
//	hit_req reached_req origin_s  their requests, of them the ones the origin
//	          answered, and its seconds
//	s404 s429 s5xx  of hit_req, by status (508 is in s5xx)
//
// shape … s5xx count since the previous line of the episode. Per client, the
// client ledger's line carries uc= (the pattern) and uc_n= (the page of the
// visit, counted from 1, that a challenge on it would have met first).
//
//	[abuse-shadow] signal=url_crawl_caps lines_dropped= requests_uncounted=
//	  pairs_evicted= unjudged= top=<host>:<n>,…
//
// At most once an hour, when a cap was reached. requests_uncounted or
// unjudged > 0: on the vhosts named a missing episode is unknown, not quiet
// (unjudged: more people than ucMaxPeopleIPs in five minutes, so who is one
// is not fully known: no episode opens, and an open one is held). Only
// pairs_evicted:
// ordinary, unless it is large over unknown names (rotated Hosts).
//
// [webdetector] URL_CRAWL_SHADOW (default 1) switches it off; ABUSE_SHADOW
// off switches it off too.
const (
	ucBucketSec = 300
	ucBuckets   = 3
	ucMinIPs    = 30
	ucMinUniq   = 0.90
	ucMaxPeople = 0.10
	ucHold      = 15 * time.Minute
	ucEvalEvery = 10 * time.Second
	ucReport    = time.Hour
	ucFirst     = 10 * time.Minute // an episode's first run line: its shape= and names= are what a recipe needs
	ucWarm      = ucBuckets * ucBucketSec * time.Second

	// Bounds. Host, path and query are the client's, so every map is capped.
	ucMaxKeys        = 4     // query patterns per request
	ucMaxParams      = 32    // query parameters read per request
	ucMaxFamLen      = 48    // bytes of a key family / path segment
	ucMaxNameLen     = 96    // a longer query key is not named
	ucMaxURLs        = 2048  // URLs kept per pair and bucket
	ucMaxPairs       = 20000 // (vhost, pattern) pairs
	ucMaxPairsHost   = 512
	ucMaxHosts       = 8192
	ucMaxPeopleIPs   = 8192   // clients with evidence per vhost and bucket
	ucPeopleBudget   = 400000 // the same node-wide
	ucMaxClients     = 5000   // hit clients kept per period
	ucClientBudget   = 200000 // the same node-wide
	ucMaxPaths       = 64     // paths kept per period for shape=
	ucMaxPathLen     = 256
	ucMaxSegs        = 12 // a deeper path is not kept for shape=
	ucMaxNames       = 32 // query keys counted per period
	ucTopNames       = 5
	ucMaxLines       = 300 // lines per flush
	ucSmall          = 5   // clients under which a pair may be evicted
	ucEvictEvery     = 2 * time.Second
	ucMaxRefusedHost = 64 // vhosts named by the caps line's counts
)

var urlCrawlOn atomic.Bool

func init() { urlCrawlOn.Store(true) }

// ConfigureURLCrawlShadow applies URL_CRAWL_SHADOW (every reload; default on).
func ConfigureURLCrawlShadow(on bool) { urlCrawlOn.Store(on) }

// ucPattern is one pattern of a request; names are the query keys of it that
// fall in the family.
type ucPattern struct {
	key   string
	names []string
}

const ucSite = "/*"

// ucNoKey reports a query key that says nothing about what is asked for: a
// click id, a campaign tag, a cache buster, CFM's own.
func ucNoKey(k string) bool {
	switch k {
	case "", "_", "v", "ver", "nocache", "ref", "sa", "ved", "usg", "igsh", "_gl", "_ga", "epik":
		return true
	}
	return slices.Contains(volClickIDs, k) || strings.HasPrefix(k, "utm_") || strings.HasPrefix(k, "gad_") ||
		strings.HasPrefix(k, "mc_") || strings.HasPrefix(k, "hsa_") || strings.HasPrefix(k, "cfm_")
}

// ucDigits writes each run of digits as N.
func ucDigits(s string) string {
	if !strings.ContainsAny(s, "0123456789") {
		return s
	}
	var b strings.Builder
	in := false
	for i := 0; i < len(s); i++ {
		if d := s[i] >= '0' && s[i] <= '9'; !d {
			b.WriteByte(s[i])
			in = false
		} else if !in {
			b.WriteByte('N')
			in = true
		}
	}
	return b.String()
}

// ucFamily is a query key's family: up to its first "_" or "-".
func ucFamily(k string) string {
	if i := strings.IndexAny(k, "_-"); i > 0 {
		return "?" + ucDigits(cutUTF8(k[:i], ucMaxFamLen)) + k[i:i+1] + "*"
	}
	return "?" + ucDigits(cutUTF8(k, ucMaxFamLen))
}

// ucLocale reports a path segment that only picks a language or the front
// controller ("el", "ell", "en-us", "index.php").
func ucLocale(s string) bool {
	if s == "index.php" {
		return true
	}
	if len(s) == 5 && (s[2] == '-' || s[2] == '_') {
		s = s[:2] + s[3:]
	} else if len(s) != 2 && len(s) != 3 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 'a' || s[i] > 'z' {
			return false
		}
	}
	return true
}

// ucEvidence reports what a person's browser sends (evidence), and page,
// what counts as asking for a URL. Neither: a file crawlers fetch as well.
func ucEvidence(method, uri string) (evidence, page bool) {
	path, _, _ := strings.Cut(uri, "?")
	for _, ext := range []string{".txt", ".xml", ".xml.gz", ".pdf"} {
		if strings.HasSuffix(path, ext) && !strings.EqualFold(method, "post") {
			return false, false
		}
	}
	if tmHumanEvidence(method, uri) {
		return true, false
	}
	return false, strings.EqualFold(method, "get") || strings.EqualFold(method, "head")
}

// ucRedirect reports a redirect the site (or the edge for it) answered, not
// the challenge's.
func ucRedirect(rec LogRec) bool {
	return rec.Status >= 301 && rec.Status <= 308 && rec.Status != 304 && !strings.HasPrefix(rec.UpstreamName, "cfm_challenge")
}

// ucPatterns returns a request's patterns, the narrower first (the file
// header), and the URL as uniq= tells URLs apart: without the keys that say
// nothing (ucNoKey), or every visitor of one shared link has his own. uri is
// lower-cased by the parser.
func ucPatterns(uri string) (out []ucPattern, asked string) {
	path, q, _ := strings.Cut(uri, "?")
	asked = path
	for n := 0; q != "" && n < ucMaxParams; n++ {
		var kv string
		kv, q, _ = strings.Cut(q, "&")
		k, _, _ := strings.Cut(kv, "=")
		k = strings.ToLower(decodeQueryComponent(k))
		base := k
		if i := strings.IndexByte(k, '['); i > 0 {
			base = k[:i]
		}
		if base == "add-to-cart" || base == "add_to_wishlist" {
			return nil, ""
		}
		if ucNoKey(base) {
			continue
		}
		asked += "&" + kv
		fam := ucFamily(base)
		i := slices.IndexFunc(out, func(p ucPattern) bool { return p.key == fam })
		if i < 0 {
			if len(out) >= ucMaxKeys {
				continue
			}
			i = len(out)
			out = append(out, ucPattern{key: fam})
		}
		if len(k) <= ucMaxNameLen && !slices.Contains(out[i].names, k) {
			out[i].names = append(out[i].names, k)
		}
	}
	if len(out) > 0 {
		return out, asked + q
	}
	path = strings.Trim(path, "/")
	if path == "" {
		return nil, ""
	}
	first, rest, more := strings.Cut(path, "/")
	pre := "/"
	if more && ucLocale(first) {
		pre += first + "/"
		first, _, more = strings.Cut(strings.TrimLeft(rest, "/"), "/")
	}
	if more {
		out = append(out, ucPattern{key: pre + ucDigits(cutUTF8(ucUnescape(first), ucMaxFamLen)) + "/*"})
	} else if pre != "/" {
		out = append(out, ucPattern{key: pre + "*"})
	}
	return append(out, ucPattern{key: ucSite}), asked
}

type ucKey struct{ host, pattern string }

// ucBucket counts clients and URLs, by a sample of them once there are too
// many (dvBucket's: the same ones in every bucket).
type ucBucket struct {
	id            int64
	clients, urls dvBucket
}

// addURL books a URL; the coarser sample of a big bucket keeps ucMaxURLs/2
// or so.
func (b *ucBucket) addURL(u uint64) {
	if !dvKept(u, b.urls.level) {
		return
	}
	b.urls.ips[u]++
	for len(b.urls.ips) > ucMaxURLs {
		b.urls.level++
		for c := range b.urls.ips {
			if !dvKept(c, b.urls.level) {
				delete(b.urls.ips, c)
			}
		}
	}
}

type ucClient struct{ people, met, reached bool }

type ucReading struct {
	ips          int
	req          int64
	uniq, people float64
	hostPeople   int
	capped       bool
}

type ucEntry struct {
	buckets  [ucBuckets]ucBucket
	seen     time.Time
	nextEval time.Time
	last     ucReading // the window the rule last held on

	since, until, reported time.Time // since zero: no episode open

	// the period since the last line
	clients                      map[uint64]ucClient
	clientsCapped                bool
	hitReq, reachedReq, originMs int64
	s404, s429, s5xx             int64
	paths                        map[string]struct{}
	names                        map[string]int64
}

// ucPeople is a vhost's clients that sent a person's evidence in one bucket.
type ucPeople struct {
	id   int64
	ips  map[uint64]struct{}
	full bool
}

type ucHost struct {
	pairs   int
	people  [ucBuckets]ucPeople
	open    map[ucKey]*ucEntry
	first   time.Time // the start of its history (ucWarm)
	seen    time.Time
	evicted time.Time
}

type urlCrawlT struct {
	mu      sync.Mutex
	seed    maphash.Seed
	entries map[ucKey]*ucEntry
	hosts   map[string]*ucHost
	warm    time.Duration // ucWarm (the tests shorten it)
	kept    int           // hit clients held by every entry (ucClientBudget)
	people  int           // evidence clients held by every vhost (ucPeopleBudget)
	evicted time.Time
	pending []string // lines written by the next flush (never under mu)

	// since the last caps line
	dropped, refused, evictions, unjudged int
	refusedBy                             map[string]int // per vhost, at most ucMaxRefusedHost
	capsAt                                time.Time
}

var urlCrawl = newURLCrawl()

func newURLCrawl() *urlCrawlT {
	return &urlCrawlT{seed: maphash.MakeSeed(), warm: ucWarm, entries: map[ucKey]*ucEntry{},
		hosts: map[string]*ucHost{}, refusedBy: map[string]int{}}
}

// urlCrawlLog writes a line (a var so tests read it).
var urlCrawlLog = func(line string) { logging.LogfABUSESHADOW("%s", line) }

// observe books one request on host (normalised) and returns the narrowest
// pattern a challenge would have met it under, "" for none. browser is the
// caller's NormalizeUA class ("mozilla").
func (d *urlCrawlT) observe(rec LogRec, host string, browser bool, at time.Time) string {
	if !browser || !urlCrawlOn.Load() || rec.IP == "" || host == "" || rec.UA == "" || rec.URI == "" ||
		len(host) > dvMaxHostLen || at.Unix() <= 0 ||
		rec.Pixel || rec.Proxied || rec.Bypass || isEdgeOwnEndpoint(rec.URI) || isBotUA(rec.UA) {
		return ""
	}
	if now := time.Now(); at.After(now.Add(dvSkew)) {
		at = now
	}
	ev, page := ucEvidence(rec.Method, rec.URI)
	if !ev && (!page || ucRedirect(rec)) {
		return ""
	}
	var pats []ucPattern
	var asked string
	if page {
		pats, asked = ucPatterns(rec.URI)
	}
	challenged := strings.HasPrefix(rec.UpstreamName, "cfm_challenge")
	if challenged {
		// The page a solve then gets is not the same URL asked twice.
		asked = "c " + asked
	}
	id := at.Unix() / ucBucketSec
	client := maphash.String(d.seed, ipkey.Client(rec.IP))
	url := maphash.String(d.seed, asked)
	path, _, _ := strings.Cut(rec.URI, "?")

	d.mu.Lock()
	defer d.mu.Unlock()
	h := d.host(host, at)
	if h == nil {
		return ""
	}
	if ev {
		d.addPeople(h, client, id)
		for _, e := range h.open {
			if c, ok := e.clients[client]; ok && !c.people {
				c.people = true
				e.clients[client] = c
			}
		}
		return ""
	}
	hit := ""
	for _, p := range pats {
		k := ucKey{host, p.key}
		e := d.entry(k, h, at)
		if e == nil {
			continue
		}
		// Decided before this request is booked: a challenge answers a
		// request on what was known when it came.
		if !e.since.IsZero() && !at.After(e.until) {
			if hit == "" {
				hit = p.key
			}
			d.book(e, rec, client, h.isPerson(client, id), challenged, path, p.names)
		}
		if b := &e.buckets[id%ucBuckets]; b.id <= id {
			if b.id != id {
				*b = ucBucket{id: id, clients: dvBucket{ips: map[uint64]int32{}}, urls: dvBucket{ips: map[uint64]int32{}}}
			}
			b.clients.req++
			b.clients.add(client)
			b.addURL(url)
		}
		if !at.Before(e.nextEval) && at.Sub(h.first) >= d.warm {
			e.nextEval = at.Add(ucEvalEvery)
			d.judge(k, e, h, id, at)
		}
	}
	return hit
}

// host returns the vhost's state, nil past the caps. Caller holds mu.
func (d *urlCrawlT) host(host string, at time.Time) *ucHost {
	h := d.hosts[host]
	if h == nil {
		if len(d.hosts) >= ucMaxHosts {
			d.evict("", at)
		}
		if len(d.hosts) >= ucMaxHosts {
			d.refuse(host)
			return nil
		}
		h = &ucHost{first: at, open: map[ucKey]*ucEntry{}}
		d.hosts[strings.Clone(host)] = h
	} else if at.Sub(h.seen) >= ucWarm {
		h.first = at
	}
	if at.After(h.seen) {
		h.seen = at
	}
	return h
}

// entry returns a pair's state, nil past the caps. Caller holds mu.
func (d *urlCrawlT) entry(k ucKey, h *ucHost, at time.Time) *ucEntry {
	e := d.entries[k]
	if e == nil {
		if h.pairs >= ucMaxPairsHost {
			d.evict(k.host, at)
		}
		if len(d.entries) >= ucMaxPairs {
			d.evict("", at)
		}
		if h.pairs >= ucMaxPairsHost || len(d.entries) >= ucMaxPairs {
			d.refuse(k.host)
			return nil
		}
		if d.hosts[k.host] == nil { // the node-wide eviction took it, and its people
			h.first = at
			d.hosts[strings.Clone(k.host)] = h
		}
		e = &ucEntry{}
		d.entries[ucKey{strings.Clone(k.host), strings.Clone(k.pattern)}] = e
		h.pairs++
	}
	if at.After(e.seen) {
		e.seen = at
	}
	return e
}

func (d *urlCrawlT) addPeople(h *ucHost, client uint64, id int64) {
	b := &h.people[id%ucBuckets]
	if b.id > id {
		return
	}
	if b.id != id {
		d.people -= len(b.ips)
		*b = ucPeople{id: id, ips: map[uint64]struct{}{}}
	}
	if _, ok := b.ips[client]; ok {
		return
	}
	if len(b.ips) >= ucMaxPeopleIPs || d.people >= ucPeopleBudget {
		b.full = true
		return
	}
	b.ips[client] = struct{}{}
	d.people++
}

// isPerson reports a client that sent a person's evidence in the window
// ending with bucket id.
func (h *ucHost) isPerson(client uint64, id int64) bool {
	for i := range h.people {
		if b := &h.people[i]; b.id > id-ucBuckets && b.id <= id {
			if _, ok := b.ips[client]; ok {
				return true
			}
		}
	}
	return false
}

// book counts a hit of an open episode.
func (d *urlCrawlT) book(e *ucEntry, rec LogRec, client uint64, person, met bool, path string, names []string) {
	e.hitReq++
	ms := tmOriginMs(rec)
	if ms >= 0 {
		e.reachedReq++
		e.originMs += ms
	}
	switch {
	case rec.Status == 404:
		e.s404++
	case rec.Status == 429:
		e.s429++
	case rec.Status >= 500 && rec.Status < 600:
		e.s5xx++
	}
	if len(e.paths) < ucMaxPaths && len(path) <= 3*ucMaxPathLen {
		// Bounded as decoded: a Greek letter is six bytes escaped, %2f one more segment.
		if p := ucUnescape(path); len(p) <= ucMaxPathLen && strings.Count(p, "/") <= ucMaxSegs {
			e.paths[strings.Clone(p)] = struct{}{}
		}
	}
	for _, n := range names {
		if _, ok := e.names[n]; ok {
			e.names[n]++
		} else if len(e.names) < ucMaxNames {
			e.names[strings.Clone(n)] = 1
		}
	}
	c, known := e.clients[client]
	if !known {
		if len(e.clients) >= ucMaxClients || d.kept >= ucClientBudget {
			e.clientsCapped = true
			return
		}
		d.kept++
	}
	c.people = c.people || person
	c.reached = c.reached || ms >= 0
	c.met = c.met || met
	e.clients[client] = c
}

// judge reads the rule on the window ending with bucket id, and opens or
// prolongs the episode. Caller holds mu.
func (d *urlCrawlT) judge(k ucKey, e *ucEntry, h *ucHost, id int64, at time.Time) {
	r, ok, known := e.read(h, id)
	if !known {
		d.unjudged++
		d.blame(k.host)
		if !e.since.IsZero() { // unknown is not over
			if u := at.Add(ucHold); u.After(e.until) {
				e.until = u
			}
		}
	}
	if !ok {
		return
	}
	e.last = r
	if e.since.IsZero() {
		e.since, e.reported = at, at
		k = ucKey{strings.Clone(k.host), strings.Clone(k.pattern)}
		h.open[k] = e
		e.period()
		d.line("on", k, e, at)
	}
	if u := at.Add(ucHold); u.After(e.until) {
		e.until = u
	}
}

// ucUnion merges the window's buckets at their coarsest sample.
func ucUnion(bs []*dvBucket) (m map[uint64]int64, sum int64, level uint8) {
	for _, b := range bs {
		level = max(level, b.level)
	}
	m = map[uint64]int64{}
	for _, b := range bs {
		for c, n := range b.ips {
			if dvKept(c, level) {
				m[c] += int64(n)
				sum += int64(n)
			}
		}
	}
	return m, sum, level
}

// read evaluates the rule. known is false when the window has a crowd of its
// own but who is a person there is not fully kept.
func (e *ucEntry) read(h *ucHost, id int64) (r ucReading, ok, known bool) {
	var cl, ur []*dvBucket
	n, u := 0, int64(0)
	for i := range e.buckets {
		b := &e.buckets[i]
		if b.id <= id-ucBuckets || b.id > id || b.clients.ips == nil {
			continue
		}
		cl, ur = append(cl, &b.clients), append(ur, &b.urls)
		n += len(b.clients.ips)
		u += int64(len(b.urls.ips)) << b.urls.level
		r.req += b.clients.req
	}
	// n and u count a client or a URL once per bucket, so they bound the
	// union from above: the cheap way out for nearly every pair.
	if n < ucMinIPs || float64(u) < ucMinUniq*float64(r.req) {
		return r, false, true
	}
	clients, sum, clevel := ucUnion(cl)
	if len(clients) < ucMinIPs {
		return r, false, true
	}
	// Against every request, not the sampled URLs' own: one page half the
	// requests ask for is in the sample or not, and either way would hide it.
	urls, _, ulevel := ucUnion(ur)
	r.uniq = min(1, float64(int64(len(urls))<<ulevel)/float64(r.req))
	if r.uniq < ucMinUniq {
		return r, false, true
	}
	var person int64
	for c, n := range clients {
		if h.isPerson(c, id) {
			person += n
		}
	}
	r.ips, r.capped = len(clients)<<clevel, clevel > 0 || ulevel > 0
	r.people = float64(person) / float64(sum)
	if r.people > ucMaxPeople {
		return r, false, true
	}
	for i := range h.people {
		if b := &h.people[i]; b.full && b.id > id-ucBuckets && b.id <= id {
			return r, false, false
		}
	}
	seen := map[uint64]struct{}{}
	for i := range h.people {
		if b := &h.people[i]; b.id > id-ucBuckets && b.id <= id {
			for c := range b.ips {
				seen[c] = struct{}{}
			}
		}
	}
	r.hostPeople = len(seen)
	return r, true, true
}

// period starts a new period's counts.
func (e *ucEntry) period() {
	e.clients, e.clientsCapped = map[uint64]ucClient{}, false
	e.hitReq, e.reachedReq, e.originMs, e.s404, e.s429, e.s5xx = 0, 0, 0, 0, 0, 0
	e.paths, e.names = map[string]struct{}{}, map[string]int64{}
}

// ucShape is the common form of paths: of those with the commonest number of
// segments, a segment that 9 in 10 share stays, any other is "*" (a run of
// them one "*", which matches "/" too in a traffic rule). A closing "/" stays
// when 9 in 10 have it, and is left open when only some do. "-" for none.
func ucShape(paths map[string]struct{}) string {
	byLen := map[int][][]string{}
	slash := map[int]int{}
	best := 0
	for p := range paths {
		s := strings.Split(strings.Trim(p, "/"), "/")
		if strings.HasSuffix(p, "/") {
			slash[len(s)]++
		}
		byLen[len(s)] = append(byLen[len(s)], s)
		if c := len(byLen[len(s)]); c > len(byLen[best]) || c == len(byLen[best]) && len(s) < best {
			best = len(s)
		}
	}
	if best == 0 {
		return "-"
	}
	group := byLen[best]
	out := ""
	for i := 0; i < best; i++ {
		count := map[string]int{}
		seg := "*"
		for _, s := range group {
			count[s[i]]++
			// a literal ? or * means something else in a rule
			if count[s[i]]*10 >= len(group)*9 && !strings.ContainsAny(s[i], "?*") {
				seg = s[i]
			}
		}
		if seg == "*" && strings.HasSuffix(out, "/*") {
			continue
		}
		out += "/" + seg
	}
	// A shape with no "*" is a prefix in a rule: it needs no closing part.
	if strings.Contains(out, "*") && !strings.HasSuffix(out, "*") {
		if n := slash[best]; n*10 >= len(group)*9 {
			out += "/"
		} else if n*10 > len(group) {
			out += "*"
		}
	}
	return out
}

// ucEscape keeps a client's text one field of the line: printable ASCII but
// the characters the line and names= are built from.
func ucEscape(s string) string {
	const hex = "0123456789ABCDEF"
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if c := s[i]; c <= ' ' || c >= 0x7f || strings.IndexByte("%=\",:\\", c) >= 0 {
			b.WriteByte('%')
			b.WriteByte(hex[c>>4])
			b.WriteByte(hex[c&15])
		} else {
			b.WriteByte(c)
		}
	}
	return b.String()
}

func ucTop(m map[string]int64) string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if a, b := m[keys[i]], m[keys[j]]; a != b {
			return a > b
		}
		return keys[i] < keys[j]
	})
	out := make([]string, 0, ucTopNames)
	for _, k := range keys[:min(ucTopNames, len(keys))] {
		out = append(out, ucEscape(k)+":"+strconv.FormatInt(m[k], 10))
	}
	if len(out) == 0 {
		return "-"
	}
	return strings.Join(out, ",")
}

// line queues a line for the next flush and starts a new period. Caller
// holds mu.
func (d *urlCrawlT) line(state string, k ucKey, e *ucEntry, at time.Time) {
	if len(d.pending) < ucMaxLines {
		d.pending = append(d.pending, e.text(state, k, at))
	} else {
		d.dropped++ // not built either: the ingest waits on mu
	}
	e.reported = at
	d.kept -= len(e.clients)
	e.period()
}

func (e *ucEntry) text(state string, k ucKey, at time.Time) string {
	var people, met, reached int
	for _, c := range e.clients {
		if c.people {
			people++
		}
		if c.met {
			met++
		}
		if c.reached {
			reached++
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
	kind := "section"
	if k.pattern == ucSite {
		kind = "site"
	} else if k.pattern[0] == '?' {
		kind = "query"
	}
	capped := "0"
	if e.last.capped {
		capped = "1"
	}
	i64 := func(n int64) string { return strconv.FormatInt(n, 10) }
	share := func(f float64) string { return strconv.FormatFloat(f, 'f', 3, 64) }
	return "[abuse-shadow] signal=url_crawl state=" + state +
		" host=" + ucEscape(host) +
		" pattern=" + ucEscape(k.pattern) +
		" kind=" + kind +
		" for=" + strconv.Itoa(int(at.Sub(e.since)/time.Minute)) +
		" ips=" + strconv.Itoa(e.last.ips) +
		" req=" + i64(e.last.req) +
		" uniq=" + share(e.last.uniq) +
		" people_req=" + share(e.last.people) +
		" host_people=" + strconv.Itoa(e.last.hostPeople) +
		" capped=" + capped +
		" shape=" + ucEscape(ucShape(e.paths)) +
		" names=" + ucTop(e.names) +
		" hit=" + hit +
		" people=" + strconv.Itoa(people) +
		" met=" + strconv.Itoa(met) +
		" reached=" + strconv.Itoa(reached) +
		" hit_req=" + i64(e.hitReq) +
		" reached_req=" + i64(e.reachedReq) +
		" origin_s=" + strconv.FormatFloat(float64(e.originMs)/1000, 'f', 0, 64) +
		" s404=" + i64(e.s404) + " s429=" + i64(e.s429) + " s5xx=" + i64(e.s5xx)
}

// flush closes the episodes the rule left ucHold ago, reports the long ones,
// drops the idle pairs and returns the lines to write.
func (d *urlCrawlT) flush(now time.Time) []string {
	idle := now.Add(-ucWarm)
	ahead := now.Add(dvSkew + ucEvalEvery)
	d.mu.Lock()
	defer d.mu.Unlock()
	var due []ucKey
	for k, e := range d.entries {
		switch {
		case e.seen.After(ahead) || e.nextEval.After(ahead):
			d.drop(k) // the clock was ahead and came back
		case !e.since.IsZero() && (now.After(e.until) || now.Sub(e.reported) >= ucReport || e.reported.Equal(e.since) && now.Sub(e.since) >= ucFirst):
			due = append(due, k)
		case e.since.IsZero() && e.seen.Before(idle):
			d.drop(k)
		}
	}
	sort.Slice(due, func(i, j int) bool {
		if due[i].host != due[j].host {
			return due[i].host < due[j].host
		}
		return due[i].pattern < due[j].pattern
	})
	for _, k := range due {
		e := d.entries[k]
		if now.After(e.until) {
			d.line("off", k, e, now)
			e.since, e.until, e.reported = time.Time{}, time.Time{}, time.Time{}
			e.clients, e.paths, e.names = nil, nil, nil // line emptied them
			if h := d.hosts[k.host]; h != nil {
				delete(h.open, k)
			}
			continue
		}
		d.line("run", k, e, now)
	}
	for name, h := range d.hosts {
		if h.pairs == 0 && (h.seen.Before(idle) || h.seen.After(ahead)) {
			d.dropHost(name)
		} else if h.seen.After(ahead) {
			d.forgetPeople(h)
			h.first, h.seen, h.evicted = now, now, time.Time{}
		}
	}
	if d.evicted.After(ahead) {
		d.evicted = time.Time{}
	}
	out := d.pending
	d.pending = nil
	if (d.dropped > 0 || d.refused > 0 || d.evictions > 0 || d.unjudged > 0) &&
		(now.Sub(d.capsAt) >= ucReport || d.capsAt.After(ahead)) {
		top := map[string]int64{}
		for h, n := range d.refusedBy {
			top[h] = int64(n)
		}
		out = append(out, "[abuse-shadow] signal=url_crawl_caps lines_dropped="+strconv.Itoa(d.dropped)+
			" requests_uncounted="+strconv.Itoa(d.refused)+" pairs_evicted="+strconv.Itoa(d.evictions)+
			" unjudged="+strconv.Itoa(d.unjudged)+" top="+ucTop(top))
		d.dropped, d.refused, d.evictions, d.unjudged, d.refusedBy, d.capsAt = 0, 0, 0, 0, map[string]int{}, now
	}
	return out
}

// refuse counts a request no cap had room for. Caller holds mu.
func (d *urlCrawlT) refuse(host string) {
	d.refused++
	d.blame(host)
}

// blame counts host for the caps line; with the names full, the least
// counted one gives its place and its count. Caller holds mu.
func (d *urlCrawlT) blame(host string) {
	if !distributedHostOK(host) {
		return
	}
	if _, ok := d.refusedBy[host]; ok || len(d.refusedBy) < ucMaxRefusedHost {
		d.refusedBy[strings.Clone(host)]++
		return
	}
	low, n := "", 0
	for h, c := range d.refusedBy {
		if low == "" || c < n {
			low, n = h, c
		}
	}
	delete(d.refusedBy, low)
	d.refusedBy[strings.Clone(host)] = n + 1
}

// evict drops half of the small pairs of host (under ucSmall clients, no
// episode), or of every vhost with host "" (then also the vhosts left with
// none), at most every ucEvictEvery: the fewest clients first, then the
// longest unseen. One client making up paths, keys or Hosts makes pairs of
// one client; a crowd's gain a second. Caller holds mu.
func (d *urlCrawlT) evict(host string, at time.Time) {
	last := &d.evicted
	if host != "" {
		last = &d.hosts[host].evicted
	}
	if at.Sub(*last) < ucEvictEvery {
		return
	}
	*last = at
	type small struct {
		k       ucKey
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
			n = max(n, len(e.buckets[i].clients.ips))
		}
		if n < ucSmall {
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
		for name, h := range d.hosts {
			if h.pairs == 0 {
				d.dropHost(name)
			}
		}
	}
}

// drop forgets a pair. Caller holds mu.
func (d *urlCrawlT) drop(k ucKey) {
	if e := d.entries[k]; e != nil {
		d.kept -= len(e.clients)
	}
	delete(d.entries, k)
	if h := d.hosts[k.host]; h != nil {
		h.pairs--
		delete(h.open, k)
	}
}

func (d *urlCrawlT) forgetPeople(h *ucHost) {
	for i := range h.people {
		d.people -= len(h.people[i].ips)
		h.people[i] = ucPeople{}
	}
}

func (d *urlCrawlT) dropHost(name string) {
	d.forgetPeople(d.hosts[name])
	delete(d.hosts, name)
}

// reset forgets everything (the shadow switched off).
func (d *urlCrawlT) reset() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.entries, d.hosts, d.refusedBy = map[ucKey]*ucEntry{}, map[string]*ucHost{}, map[string]int{}
	d.evicted, d.capsAt = time.Time{}, time.Time{}
	d.kept, d.people, d.dropped, d.refused, d.evictions, d.unjudged, d.pending = 0, 0, 0, 0, 0, 0, nil
}

// flushURLCrawl writes the shadow's lines (the tick loop, next to
// distributed_vhost's).
func (e *Engine) flushURLCrawl(now time.Time) {
	if !e.cfg.AbuseShadow || !urlCrawlOn.Load() {
		urlCrawl.reset()
		return
	}
	for _, l := range urlCrawl.flush(now) {
		urlCrawlLog(l)
	}
}

// ucUnescape percent-decodes a path segment; it reads ucEscape back too.
func ucUnescape(s string) string {
	if u, err := url.PathUnescape(s); err == nil {
		return u
	}
	return s
}
