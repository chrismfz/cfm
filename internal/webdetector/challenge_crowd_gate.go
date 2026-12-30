package webdetector

import (
	"hash/fnv"
	"hash/maphash"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"cfm/internal/ipkey"
)

// The crowd challenge (2026-12-30; docs/challenge-arming.md §4.5),
// CHALLENGE_CROWD_ARM, default OFF: while distributed_vhost.go reads a crowd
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
//   - loaded_files: the client loaded crowdMinFiles files of this vhost in the
//     last crowdMemory: it browses. (A client holding a clearance never
//     reaches the decision.)
//   - no_visitors: fewer than crowdMinVisitors clients loaded that many files
//     of this vhost in the last crowdVisitorMemory. The rule reads "loads
//     nothing", which proves nothing where nobody can: a site whose files live
//     on another name, a name that only redirects. A restart forgets them, so
//     the challenge starts on a vhost once its visitors are seen again.
//   - unknown: this vhost's or the node's client table is full, so whether
//     this client loaded files is not known.
//   - clean_asn: an ASN the node's own outcomes read as people's (the segment
//     arm's clean rule, asn_rep.go; it needs no CHALLENGE_VHOST_SEGMENT).
//   - relay_net, no_asn, vhost_excluded: as the group challenge's
//     (groupArmSpares).
//
// Left out without a line: a request through a trusted proxy (the crowd's
// count leaves those out too), and one that is no page (groupArmPage: a form
// POST, a known XHR or API endpoint, a static or crawler file).
//
// It acts as a vhost challenge for that one client, as the group challenge
// does, with the same lifts and the same rung; challenge only, never a block
// or a ban of its own. An outcome that only it (or it and the group
// challenge) covers is not booked in the ASN reputation: onlyTargetedSrc.
//
// What it does not change: a client it holds still counts in the vhost's
// uniqIP, so a crowd over the bar arms the whole vhost as before.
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
	crowdMemory        = time.Hour
	crowdVisitorMemory = 24 * time.Hour

	crowdMaxHosts   = 8192
	crowdMaxClients = 8192   // clients kept per vhost
	crowdBudget     = 200000 // clients kept node-wide
	crowdSweepEvery = 10 * time.Second
)

var crowdArmOn atomic.Bool

// ConfigureChallengeCrowdArm applies CHALLENGE_CROWD_ARM (every reload;
// default off).
func ConfigureChallengeCrowdArm(on bool) { crowdArmOn.Store(on) }

type crowdClient struct {
	files uint8
	at    int64
}

type crowdHost struct {
	clients  map[uint64]crowdClient
	visitors map[uint64]int64 // at most crowdMinVisitors, the latest
	full     int64            // the last time a client found no room
	seen     int64
}

// crowdFilesT remembers which clients loaded files of which vhost. It runs
// with the crowd's reading, so it knows the visitors when the switch goes on.
type crowdFilesT struct {
	mu    sync.Mutex
	seed  maphash.Seed
	hosts map[string]*crowdHost
	kept  int
	full  int64 // the last time a vhost or a client found no room node-wide
	swept int64
}

var crowdFiles = newCrowdFiles()

func newCrowdFiles() *crowdFilesT {
	return &crowdFilesT{seed: maphash.MakeSeed(), hosts: map[string]*crowdHost{}}
}

// observe books a static file served to a browser on host (normalised).
func (s *crowdFilesT) observe(rec LogRec, host string, browser bool, at time.Time) {
	if !browser || !distributedVhostOn.Load() || rec.IP == "" || host == "" || len(host) > dvMaxHostLen || at.Unix() <= 0 ||
		rec.Pixel || rec.Proxied || rec.Bypass || isBotUA(rec.UA) ||
		rec.Status != 200 && rec.Status != 206 && rec.Status != 304 {
		return
	}
	if path, _, _ := strings.Cut(rec.URI, "?"); !groupStaticFile(path) || isEdgeOwnEndpoint(rec.URI) {
		return
	}
	now := min(at.Unix(), time.Now().Unix()) // a clock ahead must not hold a client longer
	client := maphash.String(s.seed, ipkey.Client(rec.IP))
	s.mu.Lock()
	defer s.mu.Unlock()
	h := s.hosts[host]
	if h == nil {
		if len(s.hosts) >= crowdMaxHosts {
			s.sweep(now)
		}
		if len(s.hosts) >= crowdMaxHosts {
			s.full = now
			return
		}
		h = &crowdHost{clients: map[uint64]crowdClient{}, visitors: map[uint64]int64{}}
		s.hosts[strings.Clone(host)] = h
	}
	h.seen = max(h.seen, now)
	c, ok := h.clients[client]
	if !ok {
		if len(h.clients) >= crowdMaxClients || s.kept >= crowdBudget {
			s.sweep(now)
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
		c.files = 0
	}
	c.at = max(c.at, now)
	if c.files < crowdMinFiles {
		c.files++
	}
	h.clients[client] = c
	if c.files >= crowdMinFiles {
		h.visit(client, now)
	}
}

// visit keeps the crowdMinVisitors latest visitors.
func (h *crowdHost) visit(client uint64, now int64) {
	if _, ok := h.visitors[client]; !ok && len(h.visitors) >= crowdMinVisitors {
		var old uint64
		oldest := int64(0)
		for c, at := range h.visitors {
			if oldest == 0 || at < oldest {
				old, oldest = c, at
			}
		}
		if now < oldest {
			return
		}
		delete(h.visitors, old)
	}
	h.visitors[client] = now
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
		if now-h.seen >= int64(crowdVisitorMemory/time.Second) {
			s.kept -= len(h.clients)
			delete(s.hosts, name)
		}
	}
}

// spares is why the files a client or a vhost loaded leave this client out,
// "" when they do not.
func (s *crowdFilesT) spares(host, ip string, at time.Time) string {
	now := at.Unix()
	fresh := func(t int64) bool { return t > 0 && now-t < int64(crowdMemory/time.Second) }
	s.mu.Lock()
	defer s.mu.Unlock()
	h := s.hosts[host]
	if h == nil {
		if fresh(s.full) {
			return "unknown"
		}
		return "no_visitors"
	}
	if c, ok := h.clients[maphash.String(s.seed, ipkey.Client(ip))]; ok {
		if c.files >= crowdMinFiles && fresh(c.at) {
			return "loaded_files"
		}
	} else if fresh(h.full) || fresh(s.full) {
		return "unknown"
	}
	n := 0
	for _, t := range h.visitors {
		if now-t < int64(crowdVisitorMemory/time.Second) {
			n++
		}
	}
	if n < crowdMinVisitors {
		return "no_visitors"
	}
	return ""
}

func (s *crowdFilesT) reset() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.hosts, s.kept, s.full, s.swept = map[string]*crowdHost{}, 0, 0, 0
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
	if why := crowdFiles.spares(host, ip, now); why != "" {
		return why
	}
	if asnRep.clean(uint(asn), now) {
		return "clean_asn"
	}
	return ""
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
