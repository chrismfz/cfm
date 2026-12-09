package webdetector

// G1, shadow (docs/challenge-arming.md §4.4): would a live challenge group
// (challenge_groups.go) have caught this client? Log only — nothing decides
// from it; a group is a population, so G2 (acting on a group) waits on what
// these lines show about the people it would catch.
//
//   - after the challenge (G1a): every solved / reject / confirm line whose
//     key is a live group carries would_group=<id> (CorpusSuffix);
//   - before the challenge (G1b): at the bridge's decision, a request whose
//     pre-challenge signature matches a live group writes one
//     `[challenge] would_group_pre=<id>[+<id>…] ip= host= path= tls_fp= dev=`
//     line per client and pre-key (tls_fp, device, host) per
//     groupPreLogEvery, listing every group it matches, at most
//     groupPreLogPerMin lines a minute node-wide (the rest counted on a
//     would_group_pre_suppressed= line). What is knowable then is
//     only part of the key: the handshake's tls_fp (the edge sends it as
//     fp=, the raw cfm_tlsfp tuple), mobile/desktop from the UA, the host
//     (one of the group's hosts) and the path family (one of the group's
//     paths, unless the group rotates paths: then the host alone). scr, fnt,
//     cvh and the time zone come only from the challenge page. A client
//     with no tls_fp (plain HTTP, a trusted-proxy relay) is never matched:
//     with the fingerprint gone the rest is the whole vhost's audience.
//
// The pre-challenge match reads a read-only snapshot of the groups' pre
// signatures, rebuilt at most every groupPreRefresh, never the store's lock
// per request (one rebuild every groupPreRefresh holds it briefly). With
// [webdetector] FP_POLICY = 0 the edge's Step 0c computes no tuple, so no
// fp= arrives and G1b writes nothing. [webdetector] CHALLENGE_GROUP_SHADOW (default 1) switches
// both off.

import (
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"cfm/internal/ipkey"
	"cfm/internal/logging"
	"cfm/internal/tlsfp"
)

const (
	groupPreRefresh   = 10 * time.Second
	groupPreLogEvery  = 10 * time.Minute // one pre line per client and pre-key
	groupPreLogMax    = 50000            // (client, group) pairs remembered
	groupPreMaxGroups = 200              // groups in the pre snapshot (most rejects first)
	groupPreLogPerMin = 600              // pre lines a minute, node-wide (the rest counted)
)

var challengeGroupShadowOn atomic.Bool

func init() { challengeGroupShadowOn.Store(true) }

// ConfigureChallengeGroupShadow applies CHALLENGE_GROUP_SHADOW (every reload).
func ConfigureChallengeGroupShadow(on bool) { challengeGroupShadowOn.Store(on) }

// wouldGroupOf is the live group the solve's key belongs to ("" when none,
// or the shadow is off).
func wouldGroupOf(s ChallengeSolve) string {
	if !challengeGroupShadowOn.Load() || !s.HumanityScored {
		return ""
	}
	key, _ := groupKeyOf(s)
	return challengeGroups.liveGroupID(key)
}

func (st *challengeGroupStore) liveGroupID(key string) string {
	st.mu.Lock()
	defer st.mu.Unlock()
	// a group past its TTL is not live, swept or not
	if e := st.keys[key]; e != nil && e.isGroup() && time.Since(e.Last) <= groupTTL {
		return e.ID
	}
	return ""
}

// preGroup is one group's pre-challenge signature in the snapshot.
type preGroup struct {
	id    string
	paths map[string]bool // nil: the group rotates paths (host alone)
}

// preSnapshot indexes the live groups by tls_fp|device|host; hosts lets a
// request on no group's host skip the fingerprint parse.
type preSnapshot struct {
	built time.Time
	idx   map[string][]preGroup
	hosts map[string]bool
}

var (
	preSnap     atomic.Pointer[preSnapshot]
	preBuilding sync.Mutex
)

// preSnapshotNow returns the snapshot, rebuilding it when older than
// groupPreRefresh (one rebuild at a time; the others read the old one).
func preSnapshotNow(now time.Time) *preSnapshot {
	cur := preSnap.Load()
	if cur != nil && now.Sub(cur.built) < groupPreRefresh {
		return cur
	}
	if !preBuilding.TryLock() {
		return cur
	}
	defer preBuilding.Unlock()
	next := challengeGroups.buildPreSnapshot(now)
	preSnap.Store(next)
	return next
}

func (st *challengeGroupStore) buildPreSnapshot(now time.Time) *preSnapshot {
	snap := &preSnapshot{built: now, idx: map[string][]preGroup{}, hosts: map[string]bool{}}
	st.mu.Lock()
	defer st.mu.Unlock()
	var groups []*groupEntry
	for _, e := range st.keys {
		if e.isGroup() && now.Sub(e.Last) <= groupTTL && e.Parts.TLSFP != "-" {
			groups = append(groups, e)
		}
	}
	if len(groups) > groupPreMaxGroups {
		sortGroupsByRejects(groups)
		groups = groups[:groupPreMaxGroups]
	}
	for _, e := range groups {
		pg := preGroup{id: e.ID}
		if paths := e.Sets["path"]; len(paths) <= groupPathsDiverse && e.SetsDropped["path"] == 0 {
			pg.paths = make(map[string]bool, len(paths))
			for p := range paths {
				pg.paths[p] = true
			}
		}
		for host := range e.Sets["host"] {
			k := e.Parts.TLSFP + "|" + e.Parts.Device + "|" + host
			snap.idx[k] = append(snap.idx[k], pg)
			snap.hosts[host] = true
		}
	}
	return snap
}

// preLogLimiter remembers when a (client, group) pair last wrote a pre line.
type preLogLimiter struct {
	mu   sync.Mutex
	last map[string]time.Time
	// the node-wide line budget (budget)
	minute            time.Time
	spent, suppressed int
}

var preLog = &preLogLimiter{last: map[string]time.Time{}}

func (l *preLogLimiter) allow(k string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if t, ok := l.last[k]; ok && now.Sub(t) < groupPreLogEvery {
		return false
	}
	if len(l.last) >= groupPreLogMax {
		for c, t := range l.last { // drop the expired; if none, start over
			if now.Sub(t) >= groupPreLogEvery {
				delete(l.last, c)
			}
		}
		if len(l.last) >= groupPreLogMax {
			l.last = map[string]time.Time{}
		}
	}
	l.last[k] = now
	return true
}

// preLogLine is the shadow line (a var so tests read it).
var preLogLine = func(line string) { logging.LogfCHALLENGES("%s", line) }

// noteGroupPreMatch is the bridge decision's G1b hook: fpRaw is the edge's
// cfm_tlsfp tuple (fp=), uri the decoded path, qs the raw query.
func noteGroupPreMatch(ip, host, uri, qs, ua, fpRaw string, now time.Time) {
	if !challengeGroupShadowOn.Load() || fpRaw == "" || ip == "" {
		return
	}
	snap := preSnapshotNow(now)
	if snap == nil || len(snap.idx) == 0 {
		return
	}
	// the host as the verify side stores it (lower case, no trailing dot)
	host = cutUTF8(strings.TrimSuffix(strings.ToLower(host), "."), groupMaxHost)
	if !snap.hosts[host] {
		return // no group on this host: skip the fingerprint parse
	}
	p, ok := tlsfp.Parse(fpRaw)
	if !ok || p.ID == "" {
		return
	}
	dev := uaDevice(ua)
	cands := snap.idx[p.ID+"|"+dev+"|"+host]
	if len(cands) == 0 {
		return
	}
	// uri is nginx's decoded $uri, qs the raw query: the same family the
	// verify side builds from its raw request_uri (pathFamily)
	fam := familyOf(uri, qs)
	var ids []string
	for _, g := range cands {
		if g.paths == nil || g.paths[fam] {
			ids = append(ids, g.id)
		}
	}
	if len(ids) == 0 {
		return
	}
	// one line per client and pre-key (all the groups it matches, joined by
	// "+"), at most groupPreLogPerMin lines a minute node-wide
	if !preLog.allow(ipkey.Client(ip)+"|"+p.ID+"|"+dev+"|"+host, now) {
		return
	}
	if !preLog.budget(now) {
		return
	}
	preLogLine("[challenge] would_group_pre=" + strings.Join(ids, "+") + " ip=" + logToken(ip) + " host=" + logToken(host) +
		" path=" + LogURI(fam) + " tls_fp=" + logToken(p.ID) + " dev=" + dev)
}

// budget spends one of the minute's groupPreLogPerMin lines; a minute that
// ran out writes one would_group_pre_suppressed=<n> line when the next one
// starts (an unknown never reads as quiet).
func (l *preLogLimiter) budget(now time.Time) bool {
	l.mu.Lock()
	minute := now.Truncate(time.Minute)
	var suppressed int
	if !minute.Equal(l.minute) {
		suppressed, l.suppressed = l.suppressed, 0
		l.minute, l.spent = minute, 0
	}
	ok := l.spent < groupPreLogPerMin
	if ok {
		l.spent++
	} else {
		l.suppressed++
	}
	l.mu.Unlock()
	if suppressed > 0 {
		preLogLine("[challenge] would_group_pre_suppressed=" + strconv.Itoa(suppressed) + " per_min=" + strconv.Itoa(groupPreLogPerMin))
	}
	return ok
}
