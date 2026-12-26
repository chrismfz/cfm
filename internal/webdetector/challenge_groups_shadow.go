package webdetector

// G1, shadow (docs/challenge-arming.md §4.4): would a live challenge group
// (challenge_groups.go) have caught this client? The lines written here
// decide nothing. The same match decides elsewhere, on what those lines
// showed: G2, the confirm ask (challenge_confirm_ask.go), and G3, the group
// challenge, on both stack tells (challenge_group_gate.go).
//
//   - after the challenge (G1a): every solved / reject / confirm line whose
//     key is a live group carries would_group=<id> (CorpusSuffix);
//   - before the challenge (G1b): at the bridge's decision, a request whose
//     pre-challenge signature matches a live group writes one
//     `[challenge] would_group_pre=<id>[+<id>…] ip= host= path= tls_fp=
//     dev= ja4= ja4n= [would_group_pre_ja4n=<id>[+<id>…]]` line listing the groups it matches that this client has not been
//     listed under within groupPreLogEvery (each group once per client per
//     window), at most
//     groupPreLogPerMin lines a minute node-wide (the rest counted on a
//     would_group_pre_suppressed= line). What is knowable then is
//     only part of the key: the handshake's tls_fp (the edge sends it as
//     fp=, the raw cfm_tlsfp tuple), mobile/desktop from the UA, the host
//     (one of the group's hosts) and the path family (one of the group's
//     paths, unless the group rotates paths: then the host alone). scr, fnt,
//     cvh and the time zone come only from the challenge page. A client
//     with no tls_fp (plain HTTP, a trusted-proxy relay) is never matched:
//     with the fingerprint gone the rest is the whole vhost's audience.
//   - G1b with the JA4 (2026-12-11, shadow): the G1 read showed the tls_fp
//     key is the vhost's audience (5 % people), while the full JA4 split the
//     groups in part (one farm JA4 carried 0 people). The line adds the
//     client's JA4 and JA4N (the tuple's fields 8 and 9, from the edge's
//     ssl_client_hello hook; "-" unknown) and would_group_pre_ja4n=, the
//     matched groups whose reject JA4Ns (each at groupPreJA4MinPct % or more
//     of the group's rejects with a known JA4N, among the values the group
//     kept) hold the client's. JA4N, not JA4: one browser has two JA4s, a
//     fresh and a resumed handshake (extension 41), and a farm on a proxy
//     pool always handshakes fresh, so a JA4 key would split people by
//     resumption instead of by stack. The read: the people among
//     would_group_pre_ja4n clients. An unknown JA4N never matches.
//   - G1c, the stack (2026-12-13, shadow; docs/challenge-arming.md §4.4):
//     the edge also sends the connection's tls_rtt and tcpfp (rtt=, tcp=,
//     cfm-edge's patches 0003 / 0004, only with fp=; checked against
//     internal/tlsfp's field shapes here again), so the client's own stack
//     is known at its first request. The line adds c_relay= and
//     c_syn_mis= (1, 0, or "-" not reported: an older cfm-edge, HTTP/3, a
//     tls_rtt without the TCP figure, a UA naming no OS, a SYN of none of
//     the three families; "c_" because auto_on_ctx's relay= / syn_mis= on
//     the same log are a vhost's shares, pct/n) and
//     would_group_pre_stack=, the matched groups whose rejects carry a
//     stack tell the client shows too: groupPreStackMinPct % or more of at
//     least groupPreStackMinN rejects with that reading known read relay
//     (or SYN mismatch), and the client reads the same. The 12-13 read on
//     challenge lines: people with input 0-5 % SYN mismatch and 13 % relay,
//     the farm's passes ~50 % and 60-73 %; a vhost share does not separate
//     (bots fill every vhost), a group's does. An unknown reading never
//     matches, and a tell is never one reading alone: the group key must
//     match first. The read: the people among would_group_pre_stack
//     clients (joined to their outcome as in G1).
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
	groupPreLogEvery  = 10 * time.Minute // each group on a pre line once per client
	groupPreLogMax    = 50000            // (client, group) pairs remembered
	groupPreMaxGroups = 200              // groups in the pre snapshot (most rejects first)
	groupPreLogPerMin = 600              // pre lines a minute, node-wide (the rest counted)
	// groupPreJA4MinPct: a JA4 is one of a group's when it carried at least
	// this share of the group's rejects (G1b with the JA4, shadow).
	groupPreJA4MinPct = 10
	// groupPreStackMinN / groupPreStackMinPct: a group has a stack tell
	// (relay, SYN mismatch) when at least this many of its rejects had the
	// reading known and this share of them read it (G1c, shadow).
	groupPreStackMinN   = 10
	groupPreStackMinPct = 50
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
	// ja4n: the JA4Ns that carried groupPreJA4MinPct % or more of the
	// group's rejects (G1b with the JA4, 2026-12-11, shadow). Empty: no JA4N
	// known (an edge without the ssl_client_hello hook), never a match.
	ja4n map[string]bool
	// relay / synMis: the group's stack tells (G1c): its rejects read relay
	// (SYN mismatch) at groupPreStackMinPct % of groupPreStackMinN or more
	// known.
	relay, synMis bool
}

// stackTell reports whether known readings, of which hit read the tell,
// make a group tell.
func stackTell(hit, known int) bool {
	return known >= groupPreStackMinN && hit*100 >= known*groupPreStackMinPct
}

// preGroupJA4s is a group's JA4N set: the reject JA4Ns at or above
// groupPreJA4MinPct of the known ones the group kept ("-", unknown, never
// counts; a value first seen after the set was full is not kept).
func preGroupJA4s(set map[string]int) map[string]bool {
	total := 0
	for k, n := range set {
		if k != "-" && k != "" {
			total += n
		}
	}
	if total == 0 {
		return nil
	}
	out := map[string]bool{}
	for k, n := range set {
		if k != "-" && k != "" && n*100 >= total*groupPreJA4MinPct {
			out[k] = true
		}
	}
	return out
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
		pg := preGroup{id: e.ID, ja4n: preGroupJA4s(e.Sets["ja4n"]),
			relay: stackTell(e.Stack.Relay, e.Stack.RelayKnown), synMis: stackTell(e.Stack.SynMis, e.Stack.SynKnown)}
		if !e.rotatesPaths() {
			pg.paths = make(map[string]bool, len(e.Sets["path"]))
			for p := range e.Sets["path"] {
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

// preLogLimiter remembers when a (client, group) pair last appeared on a pre
// line. A log dedupe, not enforcement: a client is ipkey.Client (an IPv6 /64
// counts once; ip= shows the address that wrote the line).
type preLogLimiter struct {
	mu   sync.Mutex
	last map[string]time.Time
	// the node-wide line budget (budget)
	minute            time.Time
	spent, suppressed int
	field             string // the lines' key, for <field>_suppressed=
}

var preLog = newPreLogLimiter("would_group_pre")

func newPreLogLimiter(field string) *preLogLimiter {
	return &preLogLimiter{last: map[string]time.Time{}, field: field}
}

// fresh returns the ids this client has not appeared under within
// groupPreLogEvery; nothing is recorded (record does, once the line is
// written, so a line the budget refused never silences its client).
func (l *preLogLimiter) fresh(client string, ids []string, now time.Time) []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []string
	for _, id := range ids {
		if t, ok := l.last[client+"|"+id]; ok && now.Sub(t) < groupPreLogEvery {
			continue
		}
		out = append(out, id)
	}
	return out
}

// record marks the ids written for this client. A full map drops the
// expired; when that frees under a tenth it starts over, so a sustained
// churn never pays a whole-map sweep per line.
func (l *preLogLimiter) record(client string, ids []string, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.last)+len(ids) > groupPreLogMax {
		for c, t := range l.last {
			if now.Sub(t) >= groupPreLogEvery {
				delete(l.last, c)
			}
		}
		if len(l.last)+len(ids) > groupPreLogMax*9/10 {
			l.last = map[string]time.Time{}
		}
	}
	for _, id := range ids {
		l.last[client+"|"+id] = now
	}
}

// preLogLine is the shadow line (a var so tests read it).
var preLogLine = func(line string) { logging.LogfCHALLENGES("%s", line) }

// noteGroupPreMatch is noteGroupPreStack with no stack reported.
func noteGroupPreMatch(ip, host, uri, qs, ua, fpRaw string, now time.Time) {
	noteGroupPreStack(ip, host, uri, qs, ua, fpRaw, "", "", now)
}

// preStack is a client's stack at its decision (G1c): 1 the reading's tell,
// 0 not, -1 not reported.
func preStack(ua, rtt, tcp string) (relay, synMis int8) {
	relay, synMis = -1, -1
	// the edge checks the shapes; read them here again (internal/tlsfp, the
	// ingest's own checks): anything else is "not reported"
	rtt, tcp = tlsfp.TLSRTTField(rtt), tlsfp.TCPFPField(tcp)
	if rtt != "" {
		if r, known := relayOf(rtt); known {
			relay = 0
			if r {
				relay = 1
			}
		}
	}
	if tcp != "" {
		if m, known := synMismatch(uaOSFamily(strings.ToLower(ua)), synFamily(tcp)); known {
			synMis = 0
			if m {
				synMis = 1
			}
		}
	}
	return relay, synMis
}

// stackToken renders a preStack value for the line.
func stackToken(v int8) string {
	switch v {
	case 1:
		return "1"
	case 0:
		return "0"
	}
	return "-"
}

// noteGroupPreStack is the bridge decision's G1b / G1c hook: fpRaw is the
// edge's cfm_tlsfp tuple (fp=), uri the decoded path, qs the raw query, rtt
// and tcp the connection's tls_rtt and tcpfp (rtt=, tcp=; "" not reported).
//
// It returns the matched groups whose stack tell the client shows (the line's
// would_group_pre_stack=, whether or not a line is due) when the client shows
// BOTH tells, else nil: what the group challenge reads (challenge_group_gate.go).
func noteGroupPreStack(ip, host, uri, qs, ua, fpRaw, rtt, tcp string, now time.Time) (both []string) {
	if !challengeGroupShadowOn.Load() || fpRaw == "" || ip == "" {
		return
	}
	snap := preSnapshotNow(now)
	if snap == nil || len(snap.idx) == 0 {
		return
	}
	// the host as the verify side stores it
	host = cutUTF8(normalizeClearanceHost(host), groupMaxHost)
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
	ja4nOf := map[string]bool{}  // the matched groups whose JA4N set holds the client's
	stackOf := map[string]bool{} // the matched groups with a stack tell the client shows (G1c)
	relay, synMis := preStack(ua, rtt, tcp)
	for _, g := range cands {
		if g.paths == nil || g.paths[fam] {
			ids = append(ids, g.id)
			if p.JA4N != "" && g.ja4n[p.JA4N] {
				ja4nOf[g.id] = true
			}
			if (g.relay && relay == 1) || (g.synMis && synMis == 1) {
				stackOf[g.id] = true
				if relay == 1 && synMis == 1 {
					both = append(both, g.id)
				}
			}
		}
	}
	if len(ids) == 0 {
		return
	}
	both = sortedIDs(both)
	// each group at most once per client per groupPreLogEvery (the groups
	// not yet logged, joined by "+"), at most groupPreLogPerMin lines a
	// minute node-wide
	client := ipkey.Client(ip)
	if ids = preLog.fresh(client, ids, now); len(ids) == 0 {
		return
	}
	if !preLog.budget(now) {
		return
	}
	preLog.record(client, ids, now)
	// G1b with the JA4 (shadow): the client's JA4 and JA4N (fields 8 and 9
	// of the tuple, "-" unknown) and the groups among ids whose JA4N set
	// holds its JA4N. The read is how many people this narrower key still
	// catches.
	var jids, sids []string
	for _, id := range ids {
		if ja4nOf[id] {
			jids = append(jids, id)
		}
		if stackOf[id] {
			sids = append(sids, id)
		}
	}
	line := "[challenge] would_group_pre=" + strings.Join(ids, "+") + " ip=" + logToken(ip) + " host=" + logToken(host) +
		" path=" + LogURI(fam) + " tls_fp=" + logToken(p.ID) + " dev=" + dev +
		" ja4=" + logToken(orDash(p.JA4)) + " ja4n=" + logToken(orDash(p.JA4N)) +
		" c_relay=" + stackToken(relay) + " c_syn_mis=" + stackToken(synMis)
	if len(jids) > 0 {
		line += " would_group_pre_ja4n=" + strings.Join(jids, "+")
	}
	if len(sids) > 0 {
		line += " would_group_pre_stack=" + strings.Join(sids, "+")
	}
	preLogLine(line)
	return
}

// budget spends one of the minute's groupPreLogPerMin lines; a minute that
// ran out writes one <field>_suppressed=<n> line with the first
// match of a later minute (a flood is never silent; a burst with no match
// behind it, or a restart, leaves its last count unwritten — documented).
func (l *preLogLimiter) budget(now time.Time) bool {
	l.mu.Lock()
	minute := now.Truncate(time.Minute)
	var suppressed int
	var overMinute time.Time
	if !minute.Equal(l.minute) {
		suppressed, l.suppressed, overMinute = l.suppressed, 0, l.minute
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
		preLogLine("[challenge] " + l.field + "_suppressed=" + strconv.Itoa(suppressed) + " per_min=" + strconv.Itoa(groupPreLogPerMin) +
			" min=" + overMinute.UTC().Format(time.RFC3339)) // the minute it counts, not the line's
	}
	return ok
}
