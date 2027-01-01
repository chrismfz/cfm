package webdetector

import (
	"hash/fnv"
	"math/bits"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"cfm/internal/ipkey"
)

// The crowd challenge (2026-12-30; docs/challenge-arming.md §4.5),
// CHALLENGE_CROWD_ARM, default on since 2027-01-01: while distributed_vhost.go reads a crowd
// (many clients of ONE EXACT browser UA on ONE vhost, a page or two each,
// almost none loading a file of the site), a page request of that UA on that
// vhost is challenged. The rest of the vhost is not: it is the arm that
// replaces "challenge the whole site" for a farm that rotates addresses and
// networks but not its browser.
//
// The read it rests on (12-23 to 12-30, 8 nodes, the ledger's dv=): 2,770,484
// visits of the pair, 57 % of which met a challenge anyway, 3,202 with a
// person's signs, 41 of those on a GR/CY home ISP, each at its first page.
//
// A UA is a population, so the crowd alone never challenges a client that has
// shown what the crowd does not. Left out (crowd_spared= why=):
//   - loaded_files: the client loaded crowdMinFiles different files of this
//     vhost, and asked it for something in the last crowdMemory: it browses. (A
//     client holding a clearance never reaches the decision.)
//   - clean_asn: an ASN the node's own outcomes read as people's (the segment
//     arm's clean rule, asn_rep.go; it needs no CHALLENGE_VHOST_SEGMENT).
//   - no_visitors: the rule reads "loads nothing", which proves nothing where a
//     visitor loads nothing either: a site whose files live on another name (a
//     CDN), a name that only redirects, a page shown inside other sites. Who is a
//     visitor is asked of the clean ASNs: of their clients that were served a
//     page here (no admin one, crowdAdminPath: staff load files anywhere) in the
//     last crowdVisitorMemory, crowdMinVisitors and a share must have loaded
//     files: half while they are up to crowdFewPeople, crowdMinShare from
//     crowdManyPeople on, in between in between. Measured 2026-12-30, share of them
//     per vhost: 27 to 93 % on nearly every shop a crowd was read on, 0 to 13 %
//     on the news sites and the CDN ones. A restart keeps them
//     (challenge_crowd_persist.go).
//   - unknown: this vhost's or the node's client table is full, so whether
//     this client loaded files is not known.
//   - relay_net, no_asn, vhost_excluded: as the group challenge's
//     (groupArmSpares).
//
// A crowd acts only while it spans crowdMinNets networks (an IPv4 /24, an IPv6
// /32), counted on requests for a page as a browser asks one: thirty addresses
// of one block wearing a visitor's browser do not challenge that visitor, and
// neither do the thirty browsers that load an image script from here.
//
// Left out without a line: a request through a trusted proxy (the crowd's
// count leaves those out too), and one that is no page (groupArmPage: a form
// POST, a known XHR or API endpoint, a static or crawler file).
//
// It acts as a vhost challenge for that one client, as the group challenge
// does, with the same lifts and the same rung; challenge only, never a block
// or a ban of its own. An outcome that only it (or it and the group
// challenge) covers is not booked in the ASN reputation (onlyTargetedSrc), so a network never
// becomes clean by solving this one.
//
// What it does not change: a client it holds still counts in the vhost's
// uniqIP, so a crowd over the bar arms the whole vhost as before.
//
// Known limits. A client on an unknown network with the crowd's browser and no
// file loaded yet meets one challenge. The networks and the clients of a crowd
// include real visitors wearing its browser, so faking a crowd in a visitor's
// browser takes outweighing them, not ten networks. A line on a clean ASN can
// stand the challenge down on a vhost by asking pages from many addresses.
// An iframe or a script endpoint of an app
// no list names reads as a page. A farm escapes with a UA of its own per
// address or three files from each, and one address that loads many files (or
// asks many pages) with the crowd's UA hides the crowd: the reading's bars are
// shares of requests. All of these end at what happens without this challenge.
//
// It needs ABUSE_SHADOW and DISTRIBUTED_VHOST_SHADOW: without them there is no
// reading and nothing is challenged. A crowd is over 15 minutes after its last
// reading; its challenged requests keep it read, so it does not flap.
//
// Lines, on the challenges log, once per client and vhost per 10 minutes, 600
// a minute node-wide (the rest counted, crowd_challenge_suppressed=); <ua> is
// the UA's hash (crowdUAHash):
//
//	[challenge] crowd_challenge=<ua> ip= host= path= cc= asn=
//	[challenge] crowd_spared=<ua> ip= host= path= cc= asn= why=
//
// The outcome is the solve / reject line's src=crowd.
const (
	crowdMinFiles      = 3
	crowdMinVisitors   = 5
	crowdMinShare      = 0.25
	crowdFewPeople     = 20
	crowdManyPeople    = 60
	crowdMinNets       = 10
	crowdMemory        = time.Hour
	crowdVisitorMemory = 24 * time.Hour

	crowdMaxHosts   = 8192
	crowdMaxPeople  = 256    // clean ASNs' clients kept per vhost, the latest
	crowdMaxClients = 8192   // clients kept per vhost
	crowdBudget     = 200000 // clients kept node-wide
	crowdSweepEvery = 10 * time.Second
	crowdDropEvery  = 2  // seconds between two scans for passers
	crowdFullMemory = 60 // seconds a refused client makes the strangers unknown
)

var crowdArmOn atomic.Bool

// ConfigureChallengeCrowdArm applies CHALLENGE_CROWD_ARM (every reload;
// the key's default is on, webdetector_register.go).
func ConfigureChallengeCrowdArm(on bool) { crowdArmOn.Store(on) }

type crowdClient struct {
	mask uint64 // the files loaded, a bit by each one's hash
	at   int64
}

func (c crowdClient) browses() bool { return bits.OnesCount64(c.mask) >= crowdMinFiles }

// crowdPerson is a clean ASN's client that was served a page.
type crowdPerson struct {
	files bool
	at    int64
}

type crowdHost struct {
	clients map[uint64]crowdClient
	people  map[uint64]crowdPerson
	full    int64 // the last time a client found no room
	dropped int64 // the last dropPassers
	seen    int64
}

// crowdFilesT remembers which clients loaded files of which vhost. It runs
// with the crowd's reading, so it knows the visitors when the switch goes on,
// and is kept across a restart (challenge_crowd_persist.go).
type crowdFilesT struct {
	mu                    sync.Mutex
	hosts                 map[string]*crowdHost
	kept                  int   // clients of every vhost
	full                  int64 // the last time crowdBudget refused one
	swept                 int64
	dropped, namesDropped int64 // the last dropPassers of every vhost, the last scan for names nobody browses
}

var crowdFiles = newCrowdFiles()

func newCrowdFiles() *crowdFilesT {
	return &crowdFilesT{hosts: map[string]*crowdHost{}}
}

// crowdAdminPath: an application's back office, whose files its staff load from
// the site itself even where the pages' files live elsewhere.
var crowdAdminPath = regexp.MustCompile(`^/([^/]+/)?(wp-admin|wp-login\.php|administrator|admin[a-z0-9_-]*|backend|dashboard)(/|$)`)

// crowdFile reports a static file; .avif is one isStaticAssetPath does not name.
func crowdFile(path string) bool { return groupStaticFile(path) || strings.HasSuffix(path, ".avif") }

// crowdFileBit is a file's bit in a client's mask, the same after a restart.
func crowdFileBit(path string) uint64 {
	h := fnv.New32a()
	h.Write([]byte(path))
	return 1 << (h.Sum32() >> 26)
}

// observe books what a browser was served on host (normalised): a file, or a
// page to a client of a clean ASN (clean, asked only when it matters).
func (s *crowdFilesT) observe(rec LogRec, host string, browser bool, at time.Time, clean func(ip string) bool) {
	if !browser || !distributedVhostOn.Load() || rec.IP == "" || host == "" || len(host) > dvMaxHostLen || at.Unix() <= 0 ||
		rec.Pixel || rec.Proxied || rec.Bypass || isBotUA(rec.UA) || isEdgeOwnEndpoint(rec.URI) {
		return
	}
	now := min(at.Unix(), time.Now().Unix()) // a clock ahead must not hold a client longer
	client, ok := packClientKey(ipkey.Client(rec.IP))
	if !ok {
		return
	}
	path, qs, _ := strings.Cut(rec.URI, "?")
	file := crowdFile(path)
	if !strings.EqualFold(rec.Method, "get") || rec.Status != 200 && rec.Status != 206 && rec.Status != 304 ||
		strings.HasPrefix(rec.UpstreamName, "cfm_challenge") || crowdAdminPath.MatchString(path) ||
		!file && !groupArmPage("GET", path, qs) {
		s.mu.Lock()
		s.stillHere(host, client, now)
		s.mu.Unlock()
		return
	}
	if file {
		s.mu.Lock()
		s.file(host, client, crowdFileBit(path), now)
		s.mu.Unlock()
		return
	}
	s.mu.Lock()
	s.stillHere(host, client, now)
	h := s.hosts[host]
	known := false
	if h != nil {
		var p crowdPerson
		if p, known = h.people[client]; known {
			p.at = max(p.at, now)
			h.people[client] = p
			h.seen = max(h.seen, now)
		}
	}
	s.mu.Unlock()
	if known || clean == nil || !clean(rec.IP) { // never under mu: an ASN lookup
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if h = s.host(host, now); h == nil {
		return
	}
	if len(h.people) >= crowdMaxPeople {
		h.dropOldPeople()
	}
	h.people[client] = crowdPerson{files: h.clients[client].browses(), at: now}
}

// stillHere keeps a client that browses: whatever it asks for (a page with its
// files cached, an XHR, a POST) renews it, and earns nothing for another.
// Caller holds mu.
func (s *crowdFilesT) stillHere(host string, client uint64, now int64) {
	if h := s.hosts[host]; h != nil {
		if c, ok := h.clients[client]; ok && c.browses() && now-c.at < int64(crowdMemory/time.Second) {
			c.at = max(c.at, now)
			h.clients[client] = c
		}
	}
}

// file books a file loaded. Caller holds mu.
func (s *crowdFilesT) file(host string, client, bit uint64, now int64) {
	h := s.host(host, now)
	if h == nil {
		return
	}
	c, ok := h.clients[client]
	if !ok {
		if len(h.clients) >= crowdMaxClients || s.kept >= crowdBudget {
			s.sweep(now)
		}
		if len(h.clients) >= crowdMaxClients && now-h.dropped >= crowdDropEvery {
			h.dropped = now
			s.dropPassers(h)
		}
		if s.kept >= crowdBudget && now-s.dropped >= crowdDropEvery {
			s.dropped = now
			for _, v := range s.hosts {
				s.dropPassers(v)
			}
		}
		if len(h.clients) >= crowdMaxClients {
			h.full = now
			return
		}
		if s.kept >= crowdBudget {
			s.full = now
			return
		}
		s.kept++
	} else if now-c.at >= int64(crowdMemory/time.Second) {
		c.mask = 0
	}
	c.at = max(c.at, now)
	c.mask |= bit
	h.clients[client] = c
	if p, ok := h.people[client]; ok && !p.files && c.browses() {
		p.files = true
		h.people[client] = p
	}
}

// host returns the vhost's state, nil when there is no room. Names nobody
// browses (a wildcard domain's invented ones) give way first. Caller holds mu.
func (s *crowdFilesT) host(name string, now int64) *crowdHost {
	h := s.hosts[name]
	if h == nil {
		if len(s.hosts) >= crowdMaxHosts {
			s.sweep(now)
		}
		if len(s.hosts) >= crowdMaxHosts && now-s.namesDropped >= crowdDropEvery {
			s.namesDropped = now
			n := 0
			for k, v := range s.hosts {
				if len(v.people) == 0 && len(v.clients) <= 1 {
					s.kept -= len(v.clients)
					delete(s.hosts, k)
					if n++; n >= crowdMaxHosts/2 {
						break
					}
				}
			}
		}
		if len(s.hosts) >= crowdMaxHosts {
			return nil
		}
		h = &crowdHost{clients: map[uint64]crowdClient{}, people: map[uint64]crowdPerson{}}
		s.hosts[strings.Clone(name)] = h
	}
	h.seen = max(h.seen, now)
	return h
}

// dropPassers makes room in a vhost: the clients that never loaded
// crowdMinFiles. Caller holds mu.
func (s *crowdFilesT) dropPassers(h *crowdHost) {
	for c, v := range h.clients {
		if !v.browses() {
			delete(h.clients, c)
			s.kept--
		}
	}
}

// dropOldPeople keeps the latest half.
func (h *crowdHost) dropOldPeople() {
	at := make([]int64, 0, len(h.people))
	for _, p := range h.people {
		at = append(at, p.at)
	}
	slices.Sort(at)
	mid, drop := at[len(at)/2], len(at)/2
	for c, p := range h.people {
		if drop > 0 && p.at <= mid {
			delete(h.people, c)
			drop--
		}
	}
}

// sweep forgets what is past its memory, at most every crowdSweepEvery.
// Caller holds mu.
func (s *crowdFilesT) sweep(now int64) {
	if d := now - s.swept; d >= 0 && d < int64(crowdSweepEvery/time.Second) {
		return
	}
	s.swept = now
	for name, h := range s.hosts {
		for c, v := range h.clients {
			if now-v.at >= int64(crowdMemory/time.Second) {
				delete(h.clients, c)
				s.kept--
			}
		}
		for c, p := range h.people {
			if now-p.at >= int64(crowdVisitorMemory/time.Second) {
				delete(h.people, c)
			}
		}
		// never the vhost being booked: its caller holds h
		if len(h.clients) == 0 && len(h.people) == 0 && now-h.seen >= int64(crowdMemory/time.Second) {
			delete(s.hosts, name)
		}
	}
}

// spares is why the files a client or a vhost's visitors loaded leave this
// client out, "" when they do not.
func (s *crowdFilesT) spares(host, ip string, at time.Time) string {
	now := at.Unix()
	full := func(t int64) bool { return t > 0 && now-t < crowdFullMemory }
	s.mu.Lock()
	defer s.mu.Unlock()
	h := s.hosts[host]
	if h == nil {
		return "no_visitors"
	}
	client, _ := packClientKey(ipkey.Client(ip))
	if c, ok := h.clients[client]; ok {
		if c.browses() && now-c.at < int64(crowdMemory/time.Second) {
			return "loaded_files"
		}
	} else if full(h.full) || full(s.full) {
		return "unknown"
	}
	people, files := 0, 0
	for _, p := range h.people {
		if now-p.at < int64(crowdVisitorMemory/time.Second) {
			people++
			if p.files {
				files++
			}
		}
	}
	few := float64(crowdManyPeople-people) / (crowdManyPeople - crowdFewPeople) // 1: few, 0: many
	share := crowdMinShare + (0.5-crowdMinShare)*max(0, min(1, few))
	if files < crowdMinVisitors || float64(files) < share*float64(people) {
		return "no_visitors"
	}
	return ""
}

func (s *crowdFilesT) reset() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.hosts, s.kept, s.full, s.swept, s.dropped, s.namesDropped = map[string]*crowdHost{}, 0, 0, 0, 0, 0
}

// observeCrowdFiles is the ingest's call.
func (e *Engine) observeCrowdFiles(rec LogRec, host string, at time.Time) {
	crowdFiles.observe(rec, host, NormalizeUA(rec.UA) == "mozilla", at, func(ip string) bool {
		return e.nginxBridge != nil && asnRep.clean(uint(e.nginxBridge.chalExcludeASN(ip)), time.Now())
	})
}

// flushCrowdFiles forgets the old ones on the tick loop, everything while the
// crowd's reading is off.
func (e *Engine) flushCrowdFiles(now time.Time) {
	if !e.cfg.AbuseShadow || !distributedVhostOn.Load() {
		crowdFiles.reset()
		return
	}
	crowdFiles.mu.Lock()
	defer crowdFiles.mu.Unlock()
	if now.Unix()-crowdFiles.swept >= 300 || crowdFiles.swept > now.Unix() {
		crowdFiles.swept = 0
		crowdFiles.sweep(now.Unix())
	}
}

// crowdArmSpares is why the crowd challenge leaves this client out, "" when it
// does not.
func (b *NginxBridge) crowdArmSpares(host, ip string, asn uint32, now time.Time) string {
	if why := b.groupArmSpares(host, asn); why != "" {
		return why
	}
	if asnRep.clean(uint(asn), now) {
		return "clean_asn"
	}
	return crowdFiles.spares(host, ip, now)
}

var crowdArmLog = newPreLogLimiter("crowd_challenge")

// crowdUAHash names a UA in a line: 8 hex digits of its lower-cased first
// tmMaxClientLen bytes, the crowd's key.
func crowdUAHash(ua string) string {
	h := fnv.New32a()
	_, _ = h.Write([]byte(dvUAKey(ua)))
	s := strconv.FormatUint(uint64(h.Sum32()), 16)
	return strings.Repeat("0", 8-len(s)) + s
}

// noteCrowdChallenge records that the crowd challenge covers this request, as
// noteGroupChallenge does: without the note a failing solve on an unarmed
// vhost would read as unsolicited.
func noteCrowdChallenge(ip, host, uri, qs, ua, cc string, asn uint32, now time.Time) {
	challengeCrowdNotes.put(challengeV2MarkKey(ip, host), "1", now)
	logTargetedArm(crowdArmLog, "crowd_challenge", []string{crowdUAHash(ua)}, ip, host, uri, qs, cc, asn, "", now)
}

// challengeCrowdNotes: the crowd challenge recently covered (ip, host), read
// by challengeSources only. The knobs of challengeGroupNotes.
var challengeCrowdNotes = pairTTLStore[string]{
	m:          map[string]time.Time{},
	vals:       map[string]string{},
	ttl:        challengeV2MarkTTL,
	maxKeys:    50000,
	minRefresh: time.Minute,
	sweepEvery: time.Second,
	fullMsg:    "[challenge] crowd challenge note store full (%d) — new solves lose src=crowd and read as unsolicited until pressure drops",
}
