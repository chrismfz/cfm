package webdetector

// Challenge groups (G0.1; docs/challenge-arming.md §4.4).
//
// Every ChallengeV2 reject is filed under a group key built from what the
// verify already read:
//
//	tls_fp | tells (no_input left out) | m/d | scr | fnt | cvh | tz region
//
// The fleet read of 2026-12-08 (G0a / G0b) found this key keeps each farm
// image in one cell without splitting it: the fields a farm rotates (tz city,
// dm, UA major, cc, ASN, lang, voices, h2fp, the JA4 variant) are kept as
// SETS, never in the key, and ja4 / h2fp separate nothing (stock Chrome, a
// population). A key becomes a GROUP once it has groupMinRejects rejects from
// groupMinNets distinct networks while it lives; below that it is a
// candidate. A key lives groupTTL after its last reject (each reject renews
// it).
//
// Solves sharing a live key are split at read time, an ESTIMATE from
// client-reported readings: people-like (real input — the input rescue's
// bar, or touch — or a path none of the group's rejects used), the farm that
// got through (no real input, on one of the group's paths) and undetermined
// (no real input, and the path unknown: none recorded, or the group's path
// set capped), each with its grain and v2_rescued. The country is shown as a
// column only, never used to decide (doctrine: GR/CY is never a criterion).
//
// The rejects' stack (2026-12-13): relay (tls_rtt) and SYN
// family mismatch (tcpfp against the UA's OS), the same definitions as the
// vhost readings (stack_readings.go), as shares of the rejects that carried
// them, and the SYNs (tlsfp.SYNStack) as a set. Per client they
// separate: on the 12-13 reads people with input showed 0-5 % SYN mismatch,
// farm passes ~50 % (the vhost-level share does not: bots fill every
// vhost). The groups' pre-challenge key (G1c) and the group challenge read
// them.
//
// What reads the groups, each with its own switch: the confirm ask
// (would_ask's group member, CHALLENGE_V2_ASK_GROUP) and the group challenge
// (challenge_group_gate.go, CHALLENGE_GROUP_ARM). Neither a score nor a ban
// does: a group is a population (cvh is a software renderer's hash, the
// tls_fp stock Chrome's). Bounded: groupMaxKeys keys (a full store evicts a candidate before a
// group, then the key with the fewest networks), groupNewKeysPerNet new keys
// per network an hour (a client field rotated per reject would open a key
// each time), groupMaxMembers members and solvers per group, groupMaxSet
// values per set; the rest is counted, never kept. The solver split is an
// ESTIMATE from client-reported readings, labelled so on every surface.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"cfm/internal/ipkey"
	"cfm/internal/tlsfp"
)

const (
	groupMinRejects    = 20             // rejects while the key lives before it is a group
	groupMinNets       = 5              // distinct /24 (IPv4) or /48 (IPv6) networks
	groupTTL           = 24 * time.Hour // a key lives this long after its last reject
	groupMaxKeys       = 2000           // groups and candidates together
	groupMaxMembers    = 500            // rejected clients kept per group (the rest counted)
	groupMaxSolvers    = 500            // solving clients kept per group
	groupMaxNets       = 500            // networks kept per group (the count stops there)
	groupCandMax       = 32             // members, solvers and networks kept per CANDIDATE
	groupMaxHost       = 120            // a host is cut to this (as the path family)
	groupMaxNewKeyNets = 50000          // networks tracked by the hourly new-key cap
	groupPathsDiverse  = 16             // a group with more path families than this rotates paths
	groupMaxSet        = 64             // values kept per set (tz city, ASN, host, …)
	groupNewKeysPerNet = 20             // new keys one network may open per hour (a key flood)
	groupListMax       = 200            // groups returned by a list read
	groupSnapMax       = 200            // groups saved in the snapshot (candidates are not)
	groupSnapMaxBytes  = 32 << 20       // a snapshot larger than this is not loaded
	groupSweepEvery    = time.Minute
)

// groupStoreBudget is the members + solvers kept across the whole store (a
// var so a test can lower it): with every key a full group the per-key caps
// alone would allow ~0.75 GB. Networks and sets stay per-key caps, so the
// measured ceiling with 2 000 full groups and the budget full is ~230 MB
// (2026-12-09 probe, before the tcpfp set added up to ~8 MB more); the
// fleet's farms are a handful of groups.
var groupStoreBudget = 100000

// ChallengeGroupsPath is the snapshot the daemon saves and restores (a var so
// tests point it at a temp dir; CLAUDE.md §5).
var ChallengeGroupsPath = "/var/lib/cfm/challenge_groups.json"

// ChallengeGroupsSaveEvery is the periodic save's interval.
const ChallengeGroupsSaveEvery = 5 * time.Minute

// groupObs is one verify outcome's reading, everything the store needs.
type groupObs struct {
	key       string
	parts     GroupKeyParts
	client    string // ipkey.Client: an IPv6 client is its /64
	net       string // /24 or /48
	host      string
	pathFam   string
	cc        string
	asn       int
	tzCity    string
	dm        string
	uaMajor   string
	lang      string
	voices    string
	h2fp      string
	ja4       string
	ja4n      string // JA4 without the resumption extensions: the same stack fresh or resumed
	tcpfp     string // the SYN without TTL and flags, tlsfp.SYNStack ("-" none)
	relay     int8   // tls_rtt: 1 a relay, 0 direct, -1 not read (no figure, or no TCP one)
	relayUnk  bool   // tls_rtt carried, without the TCP figure
	synMis    int8   // the UA's OS against the SYN family: 1 mismatch, 0 agree, -1 unknown
	tzMis     bool
	realInput bool
	grain     string
	rescued   string
	at        time.Time
}

// GroupKeyParts are the group key's fields, shown as the signature.
type GroupKeyParts struct {
	TLSFP    string `json:"tls_fp"`
	Tells    string `json:"tells"`
	Device   string `json:"device"` // m (mobile UA) / d
	Scr      string `json:"scr"`
	Fnt      string `json:"fnt"`
	CVH      string `json:"cvh"`
	TZRegion string `json:"tz_region"`
}

// groupStack counts the stack readings of a group's rejects (the same definitions as the vhost readings' relay / syn_mis,
// stack_readings.go): relay and SYN family mismatch over the rejects that
// carried them, the rejects whose tls_rtt had no TCP figure, and both at once
// over the rejects that carried both.
type groupStack struct {
	RelayKnown int `json:"relay_known,omitempty"`
	Relay      int `json:"relay,omitempty"`
	RelayUnk   int `json:"relay_unk,omitempty"`
	SynKnown   int `json:"syn_known,omitempty"`
	SynMis     int `json:"syn_mis,omitempty"`
	JointKnown int `json:"joint_known,omitempty"`
	Joint      int `json:"joint,omitempty"`
}

type groupMember struct {
	First time.Time `json:"first"`
	Last  time.Time `json:"last"`
	N     int       `json:"n"`
	Net   string    `json:"net"`
}

type groupSolver struct {
	Last      time.Time `json:"last"`
	N         int       `json:"n"`
	RealInput bool      `json:"real_input,omitempty"`
	PathFam   string    `json:"path_fam"`
	Grain     string    `json:"grain"`
	Rescued   string    `json:"rescued,omitempty"`
	CC        string    `json:"cc,omitempty"`
	Host      string    `json:"host"`
}

// groupEntry is one key's state; JSON for the snapshot.
type groupEntry struct {
	ID             string                    `json:"id"`
	Parts          GroupKeyParts             `json:"parts"`
	First          time.Time                 `json:"first"`
	Last           time.Time                 `json:"last"`
	Rejects        int                       `json:"rejects"`
	TZMismatch     int                       `json:"tz_mismatch"`
	Members        map[string]*groupMember   `json:"members"`
	MembersDropped int                       `json:"members_dropped"`
	Nets           map[string]int            `json:"nets"`
	Hours          [24]int                   `json:"hours"` // UTC
	Sets           map[string]map[string]int `json:"sets"`
	SetsDropped    map[string]int            `json:"sets_dropped,omitempty"`
	Solvers        map[string]*groupSolver   `json:"solvers"`
	SolversDropped int                       `json:"solvers_dropped"`
	Stack          groupStack                `json:"stack"`
}

type challengeGroupStore struct {
	mu        sync.Mutex
	keys      map[string]*groupEntry
	lastSweep time.Time
	// new keys opened per network in the current hour: rotating a client
	// field (scr, cvh) opens a new key per reject, so one network may open
	// at most groupNewKeysPerNet an hour and cannot flood the key slots
	newKeys      map[string]int
	newKeysReset time.Time
	// kept is the members + solvers held across every key, against
	// groupStoreBudget: past it a new client replaces the key's oldest (or,
	// on an empty key, is only counted), so memory is bounded store-wide,
	// not only per key
	kept int
}

var challengeGroups = newChallengeGroupStore()

func newChallengeGroupStore() *challengeGroupStore {
	return &challengeGroupStore{keys: map[string]*groupEntry{}, newKeys: map[string]int{}}
}

func (e *groupEntry) isGroup() bool {
	return e.Rejects >= groupMinRejects && len(e.Nets) >= groupMinNets
}

// groupKeyOf builds the key and its id from a solve.
func groupKeyOf(s ChallengeSolve) (string, GroupKeyParts) {
	p := GroupKeyParts{
		TLSFP:    orDash(s.TLSFP),
		Tells:    tellsWithoutNoInput(s.HumanityTells),
		Device:   uaDevice(s.UA),
		Scr:      orDash(s.Scr),
		Fnt:      orDash(s.Fnt),
		CVH:      orDash(s.CVH),
		TZRegion: tzRegion(s.TZ),
	}
	k := strings.Join([]string{p.TLSFP, p.Tells, p.Device, p.Scr, p.Fnt, p.CVH, p.TZRegion}, "|")
	return k, p
}

func groupIDOf(key string) string {
	h := sha256.Sum256([]byte(key))
	return hex.EncodeToString(h[:5])
}

func tellsWithoutNoInput(tells string) string {
	if tells == "" || tells == "-" {
		return "-"
	}
	var out []string
	for _, t := range strings.Split(tells, ",") {
		if t != "" && t != "no_input" {
			out = append(out, t)
		}
	}
	if len(out) == 0 {
		return "-"
	}
	return strings.Join(out, ",")
}

func uaDevice(ua string) string {
	u := strings.ToLower(ua)
	for _, m := range []string{"mobi", "iphone", "android", "ipad"} {
		if strings.Contains(u, m) {
			return "m"
		}
	}
	return "d"
}

// solveUAMajor is the UA family and major the verify already parsed
// (UAFamily / UAMajor), never a second UA parser.
func solveUAMajor(s ChallengeSolve) string {
	if s.UAFamily == "" {
		return "-"
	}
	if s.UAMajor > 0 {
		return s.UAFamily + "/" + strconv.Itoa(s.UAMajor)
	}
	return s.UAFamily
}

// tzRegion is the IANA zone's area (America/New_York → America).
func tzRegion(tz string) string {
	if tz == "" || tz == "-" {
		return "-"
	}
	if i := strings.IndexByte(tz, '/'); i > 0 {
		return tz[:i]
	}
	return tz
}

// cutUTF8 cuts s to at most n bytes without splitting a character.
func cutUTF8(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return strings.ToValidUTF8(s[:n], "")
}

// groupCap is a per-key map's cap: the full one for a group, a small one for
// a candidate (most keys never become a group).
func (e *groupEntry) groupCap(full int) int {
	if e.isGroup() {
		return full
	}
	return groupCandMax
}

// groupNet is the client's network for the spread count: /24 or /48.
func groupNet(ip string) string {
	a := net.ParseIP(ip)
	if a == nil {
		return "-"
	}
	if v4 := a.To4(); v4 != nil {
		return (&net.IPNet{IP: v4.Mask(net.CIDRMask(24, 32)), Mask: net.CIDRMask(24, 32)}).String()
	}
	return (&net.IPNet{IP: a.Mask(net.CIDRMask(48, 128)), Mask: net.CIDRMask(48, 128)}).String()
}

// pathFamily is a raw URI's shape (the verify side's s.URI, the
// request_uri carried in next=): the path is percent-decoded and its repeated
// slashes merged first, as nginx's $uri is, so the family matches the
// decision side's (familyOf over the decoded path) — `/%CE%B5…` and `/ε…`
// are one family.
func pathFamily(uri string) string {
	if uri == "" || uri == "-" {
		return "-"
	}
	path, query, _ := strings.Cut(uri, "?")
	if p, err := url.PathUnescape(path); err == nil {
		path = p
	}
	for strings.Contains(path, "//") {
		path = strings.ReplaceAll(path, "//", "/")
	}
	return familyOf(path, query)
}

// familyOf is a decoded path and a raw query as a family: the first path
// segment (with "/.." when more follow) and the sorted query keys
// (`/3338-zeno?q`, `/index.php/..`, `/product-category?filter_color,filter_size`);
// the challenge's own keys (cfm_rt, cfm_nc) are left out.
func familyOf(path, query string) string {
	if path == "" {
		return "-"
	}
	segs := strings.Split(strings.Trim(path, "/"), "/")
	fam := "/" + segs[0]
	if len(segs) > 1 {
		fam += "/.."
	}
	if query != "" {
		var keys []string
		seen := map[string]bool{}
		for _, kv := range strings.Split(query, "&") {
			k, _, _ := strings.Cut(kv, "=")
			if k != "" && !seen[k] && k != "cfm_rt" && k != "cfm_nc" {
				seen[k] = true
				keys = append(keys, k)
			}
		}
		sort.Strings(keys)
		if len(keys) > 8 {
			keys = append(keys[:8], "…")
		}
		if len(keys) > 0 {
			fam += "?" + strings.Join(keys, ",")
		}
	}
	return cutUTF8(fam, 120)
}

// groupObsOf reads one verify outcome. sig may be nil (no payload).
func groupObsOf(s ChallengeSolve, sig *humanitySignals, at time.Time) groupObs {
	key, parts := groupKeyOf(s)
	o := groupObs{
		key: key, parts: parts,
		client: ipkey.Client(s.IP), net: groupNet(s.IP),
		host: orDash(cutUTF8(s.Host, groupMaxHost)), pathFam: pathFamily(s.URI),
		cc: orDash(s.CountryISO), asn: int(s.ASN),
		tzCity: orDash(s.TZ), uaMajor: solveUAMajor(s), lang: orDash(s.Lang),
		voices: orDash(s.Voices), h2fp: orDash(s.H2FP), ja4: orDash(s.JA4), ja4n: orDash(s.JA4N),
		tcpfp: "-", relay: -1, synMis: -1,
		tzMis:   s.TZCC == "mismatch",
		grain:   orDash(s.V2Grain),
		rescued: s.V2Rescued,
		dm:      "-",
		at:      at,
	}
	if s.TLSRTT != "" {
		if relay, known := relayOf(s.TLSRTT); known {
			o.relay = 0
			if relay {
				o.relay = 1
			}
		} else {
			o.relayUnk = true
		}
	}
	if s.TCPFP != "" {
		if j := tlsfp.SYNStack(s.TCPFP); j != "" {
			o.tcpfp = cutUTF8(j, 64)
		}
		if mis, known := synMismatch(uaOSFamily(strings.ToLower(s.UA)), synFamily(s.TCPFP)); known {
			o.synMis = 0
			if mis {
				o.synMis = 1
			}
		}
	}
	if sig != nil {
		o.realInput = hasRealPointerInput(sig) || (sig.TCH != nil && *sig.TCH > 0)
		if sig.DM != nil {
			o.dm = strconv.FormatFloat(*sig.DM, 'f', -1, 64)
		}
	}
	return o
}

// noteChallengeGroupReject files a ChallengeV2 reject (the verify path).
func noteChallengeGroupReject(s ChallengeSolve, sig *humanitySignals, at time.Time) {
	if !s.HumanityScored {
		return
	}
	challengeGroups.noteReject(groupObsOf(s, sig, at))
}

// noteChallengeGroupSolve files a solve under its key when the key is known
// (a group or a candidate); a solve never creates a key.
func noteChallengeGroupSolve(s ChallengeSolve, sig *humanitySignals, at time.Time) {
	if !s.HumanityScored {
		return
	}
	challengeGroups.noteSolve(groupObsOf(s, sig, at))
}

func (st *challengeGroupStore) noteReject(o groupObs) {
	st.mu.Lock()
	defer st.mu.Unlock()
	st.sweepLocked(o.at)
	e := st.keys[o.key]
	if e == nil {
		if o.at.Sub(st.newKeysReset) >= time.Hour || o.at.Before(st.newKeysReset) {
			st.newKeys, st.newKeysReset = map[string]int{}, o.at
		}
		if st.newKeys[o.net] >= groupNewKeysPerNet {
			return
		}
		if _, known := st.newKeys[o.net]; !known && len(st.newKeys) >= groupMaxNewKeyNets {
			return // a wide flood this hour: no new network opens a key
		}
		if len(st.keys) >= groupMaxKeys && !st.evictLocked() {
			return
		}
		st.newKeys[o.net]++
		e = &groupEntry{
			ID: groupIDOf(o.key), Parts: o.parts, First: o.at,
			Members: map[string]*groupMember{}, Nets: map[string]int{},
			Sets: map[string]map[string]int{}, Solvers: map[string]*groupSolver{},
		}
		st.keys[o.key] = e
	}
	e.Last = o.at
	e.Rejects++
	if o.tzMis {
		e.TZMismatch++
	}
	e.Hours[o.at.Hour()]++
	m := e.Members[o.client]
	if m == nil {
		full := len(e.Members) >= e.groupCap(groupMaxMembers) || st.kept >= groupStoreBudget
		switch {
		case !full:
			st.kept++
			m = &groupMember{First: o.at, Net: o.net}
		case len(e.Members) > 0:
			evictOldestMember(e.Members) // a replacement: kept unchanged
			e.MembersDropped++
			m = &groupMember{First: o.at, Net: o.net}
		default:
			e.MembersDropped++ // an empty key past the store budget: counted only
		}
		if m != nil {
			e.Members[o.client] = m
		}
	}
	if m != nil {
		m.Last = o.at
		m.N++
	}
	if _, ok := e.Nets[o.net]; ok || len(e.Nets) < e.groupCap(groupMaxNets) {
		e.Nets[o.net]++
	}
	e.Stack.note(o)
	for k, v := range map[string]string{
		"host": o.host, "path": o.pathFam, "cc": o.cc, "asn": strconv.Itoa(o.asn),
		"tz": o.tzCity, "dm": o.dm, "ua": o.uaMajor, "lang": o.lang,
		"voices": o.voices, "h2fp": o.h2fp, "ja4": o.ja4, "ja4n": o.ja4n,
		"tcpfp": o.tcpfp,
	} {
		e.addSet(k, v)
	}
}

func (st *challengeGroupStore) noteSolve(o groupObs) {
	st.mu.Lock()
	defer st.mu.Unlock()
	st.sweepLocked(o.at)
	e := st.keys[o.key]
	if e == nil {
		return
	}
	sv := e.Solvers[o.client]
	if sv == nil {
		full := len(e.Solvers) >= e.groupCap(groupMaxSolvers) || st.kept >= groupStoreBudget
		switch {
		case !full:
			st.kept++
		case len(e.Solvers) > 0:
			evictOldestSolver(e.Solvers) // a replacement: kept unchanged
			e.SolversDropped++
		default:
			e.SolversDropped++ // an empty key past the store budget: counted only
			return
		}
		sv = &groupSolver{}
		e.Solvers[o.client] = sv
	}
	sv.Last, sv.N = o.at, sv.N+1
	sv.RealInput = sv.RealInput || o.realInput
	sv.PathFam, sv.Grain, sv.Rescued, sv.CC, sv.Host = o.pathFam, o.grain, o.rescued, o.cc, o.host
}

func (st *groupStack) note(o groupObs) {
	if o.relay >= 0 {
		st.RelayKnown++
		st.Relay += int(o.relay)
	}
	if o.relayUnk {
		st.RelayUnk++
	}
	if o.synMis >= 0 {
		st.SynKnown++
		st.SynMis += int(o.synMis)
	}
	if o.relay >= 0 && o.synMis >= 0 {
		st.JointKnown++
		if o.relay == 1 && o.synMis == 1 {
			st.Joint++
		}
	}
}

func (e *groupEntry) addSet(name, v string) {
	s := e.Sets[name]
	if s == nil {
		s = map[string]int{}
		e.Sets[name] = s
	}
	if _, ok := s[v]; ok || len(s) < groupMaxSet {
		s[v]++
		return
	}
	if e.SetsDropped == nil {
		e.SetsDropped = map[string]int{}
	}
	e.SetsDropped[name]++
}

func evictOldestMember(m map[string]*groupMember) {
	var k string
	var t time.Time
	for c, v := range m {
		if k == "" || v.Last.Before(t) {
			k, t = c, v.Last
		}
	}
	delete(m, k)
}

func evictOldestSolver(m map[string]*groupSolver) {
	var k string
	var t time.Time
	for c, v := range m {
		if k == "" || v.Last.Before(t) {
			k, t = c, v.Last
		}
	}
	delete(m, k)
}

// evictLocked frees one key slot: a candidate before a group, then the key
// with the fewest networks, then the fewest rejects, then the least recently
// seen — so a flood of one-network keys never pushes out a key that many
// networks share. false when the store is empty.
func (st *challengeGroupStore) evictLocked() bool {
	var victim string
	var v *groupEntry
	worse := func(a, b *groupEntry) bool { // a is a better victim than b
		if a.isGroup() != b.isGroup() {
			return !a.isGroup()
		}
		if len(a.Nets) != len(b.Nets) {
			return len(a.Nets) < len(b.Nets)
		}
		if a.Rejects != b.Rejects {
			return a.Rejects < b.Rejects
		}
		return a.Last.Before(b.Last)
	}
	for k, e := range st.keys {
		if v == nil || worse(e, v) {
			victim, v = k, e
		}
	}
	if v == nil {
		return false
	}
	st.kept -= len(v.Members) + len(v.Solvers)
	delete(st.keys, victim)
	return true
}

func (st *challengeGroupStore) sweepLocked(now time.Time) {
	if now.Sub(st.lastSweep) < groupSweepEvery {
		return
	}
	st.lastSweep = now
	for k, e := range st.keys {
		if now.Sub(e.Last) > groupTTL {
			st.kept -= len(e.Members) + len(e.Solvers)
			delete(st.keys, k)
		}
	}
}

// ── reads ───────────────────────────────────────────────────────────────────

// GroupCount is one value of a set with its count.
type GroupCount struct {
	V string `json:"v"`
	N int    `json:"n"`
}

// GroupSolverSide is one part of the solver column.
type GroupSolverSide struct {
	Clients int            `json:"clients"`
	ByGrain map[string]int `json:"by_grain"`
	Rescued map[string]int `json:"rescued"`
	CC      []GroupCount   `json:"cc"`
}

// GroupShare is a share of a group's rejects: pct of n (n = the rejects
// that carried the reading).
type GroupShare struct {
	Pct int `json:"pct"`
	N   int `json:"n"`
}

// GroupStack is the stack readings of a group's rejects, as the API shows
// them.
type GroupStack struct {
	Relay    GroupShare `json:"relay"`
	RelayUnk int        `json:"relay_unk"`
	SynMis   GroupShare `json:"syn_mis"`
	Joint    GroupShare `json:"relay_and_syn_mis"`
}

// ChallengeGroup is one group as the API shows it.
type ChallengeGroup struct {
	ID            string                  `json:"id"`
	Signature     GroupKeyParts           `json:"signature"`
	First         time.Time               `json:"first_seen"`
	Last          time.Time               `json:"last_seen"`
	Rejects       int                     `json:"rejects"`
	Clients       int                     `json:"clients"`
	ClientsCapped bool                    `json:"clients_capped,omitempty"` // clients is a floor (the kept members)
	NetsCapped    bool                    `json:"nets_capped,omitempty"`    // nets is a floor
	Nets          int                     `json:"nets"`
	TZMismatchPct int                     `json:"tz_mismatch_pct"`
	Hours         [24]int                 `json:"hours_utc"`
	TopHost       GroupCount              `json:"top_host"`
	TopHostPct    int                     `json:"top_host_pct"`
	TopPath       GroupCount              `json:"top_path"`
	TopPathPct    int                     `json:"top_path_pct"`
	Sets          map[string][]GroupCount `json:"sets"`
	PeopleLike    GroupSolverSide         `json:"solvers_people_like"`
	FarmThrough   GroupSolverSide         `json:"solvers_farm_through"`
	Undetermined  GroupSolverSide         `json:"solvers_undetermined"` // no real input, path unknown
	PathSetCapped bool                    `json:"path_set_capped,omitempty"`
	SolversCapped bool                    `json:"solvers_capped,omitempty"` // the solver parts are floors
	Members       []string                `json:"members,omitempty"`
	// Stack: the rejects' relay / SYN mismatch shares (rejects only, never
	// the group's solvers); absent when no reject gave a relay or SYN reading
	// (no tls_rtt and no tcpfp: an older cfm-edge, plain HTTP, a relayed
	// request; or a tcpfp whose family or UA OS is unknown, which still fills
	// sets.tcpfp).
	Stack *GroupStack `json:"stack,omitempty"`
}

// topN sorts a set by count, most first, then by value.
func topN(m map[string]int, n int) []GroupCount {
	out := make([]GroupCount, 0, len(m))
	for v, c := range m {
		out = append(out, GroupCount{V: v, N: c})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].N != out[j].N {
			return out[i].N > out[j].N
		}
		return out[i].V < out[j].V
	})
	if n > 0 && len(out) > n {
		out = out[:n]
	}
	return out
}

func groupPct(a, b int) int {
	if b <= 0 {
		return 0
	}
	return a * 100 / b
}

func (e *groupEntry) view(withMembers bool) ChallengeGroup {
	g := ChallengeGroup{
		ID: e.ID, Signature: e.Parts, First: e.First, Last: e.Last,
		Rejects: e.Rejects, Clients: len(e.Members),
		ClientsCapped: e.MembersDropped > 0, Nets: len(e.Nets),
		NetsCapped:    len(e.Nets) >= groupMaxNets,
		TZMismatchPct: groupPct(e.TZMismatch, e.Rejects), Hours: e.Hours,
		Sets: map[string][]GroupCount{},
	}
	for name, s := range e.Sets {
		g.Sets[name] = topN(s, 5)
	}
	if t := topN(e.Sets["host"], 1); len(t) == 1 {
		g.TopHost, g.TopHostPct = t[0], groupPct(t[0].N, e.Rejects)
	}
	if t := topN(e.Sets["path"], 1); len(t) == 1 {
		g.TopPath, g.TopPathPct = t[0], groupPct(t[0].N, e.Rejects)
	}
	// a solve's path is off the group's family only when none of the group's
	// rejects used it; with the path set capped that is unknown (not off)
	paths := e.Sets["path"]
	people, farm, undet := solverSideBuilder{}, solverSideBuilder{}, solverSideBuilder{}
	for _, sv := range e.Solvers {
		switch {
		case sv.RealInput: // people-like: real input
			people.add(sv)
		case sv.PathFam == "-" || sv.PathFam == "":
			undet.add(sv) // no path recorded: it cannot tell
		case paths[sv.PathFam] > 0: // one of the group's paths: the farm
			farm.add(sv)
		case e.rotatesPaths():
			// the path set is full, or the group rotates paths: a new path
			// says nothing (an unknown never reads as people)
			undet.add(sv)
		default: // a path none of a path-stable group's rejects used
			people.add(sv)
		}
	}
	g.PeopleLike, g.FarmThrough, g.Undetermined = people.side(), farm.side(), undet.side()
	if st := e.Stack; st.RelayKnown+st.RelayUnk+st.SynKnown > 0 {
		g.Stack = &GroupStack{
			Relay:    GroupShare{Pct: groupPct(st.Relay, st.RelayKnown), N: st.RelayKnown},
			RelayUnk: st.RelayUnk,
			SynMis:   GroupShare{Pct: groupPct(st.SynMis, st.SynKnown), N: st.SynKnown},
			Joint:    GroupShare{Pct: groupPct(st.Joint, st.JointKnown), N: st.JointKnown},
		}
	}
	g.PathSetCapped = e.SetsDropped["path"] > 0
	g.SolversCapped = e.SolversDropped > 0
	if withMembers {
		for c := range e.Members {
			g.Members = append(g.Members, c)
		}
		sort.Strings(g.Members)
	}
	return g
}

type solverSideBuilder struct {
	n       int
	grain   map[string]int
	rescued map[string]int
	cc      map[string]int
}

func (b *solverSideBuilder) add(sv *groupSolver) {
	if b.grain == nil {
		b.grain, b.rescued, b.cc = map[string]int{}, map[string]int{}, map[string]int{}
	}
	b.n++
	b.grain[sv.Grain]++
	if sv.Rescued != "" {
		b.rescued[sv.Rescued]++
	}
	b.cc[orDash(sv.CC)]++
}

func (b *solverSideBuilder) side() GroupSolverSide {
	s := GroupSolverSide{Clients: b.n, ByGrain: b.grain, Rescued: b.rescued, CC: topN(b.cc, 5)}
	if s.ByGrain == nil {
		s.ByGrain, s.Rescued = map[string]int{}, map[string]int{}
	}
	return s
}

// sortGroupsByRejects orders entries most rejects first, then by id.
func sortGroupsByRejects(groups []*groupEntry) {
	sort.Slice(groups, func(i, j int) bool {
		if groups[i].Rejects != groups[j].Rejects {
			return groups[i].Rejects > groups[j].Rejects
		}
		return groups[i].ID < groups[j].ID
	})
}

// List returns the live groups (candidates left out), most rejects first, at
// most limit (groupListMax when 0 or above it).
func (st *challengeGroupStore) List(now time.Time, limit int) []ChallengeGroup {
	if limit <= 0 || limit > groupListMax {
		limit = groupListMax
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	st.lastSweep = time.Time{}
	st.sweepLocked(now)
	// pick the groups first, build views only for the ones returned
	var groups []*groupEntry
	for _, e := range st.keys {
		if e.isGroup() {
			groups = append(groups, e)
		}
	}
	sort.Slice(groups, func(i, j int) bool {
		if groups[i].Rejects != groups[j].Rejects {
			return groups[i].Rejects > groups[j].Rejects
		}
		return groups[i].ID < groups[j].ID
	})
	if len(groups) > limit {
		groups = groups[:limit]
	}
	out := make([]ChallengeGroup, 0, len(groups))
	for _, e := range groups {
		out = append(out, e.view(false))
	}
	return out
}

// Get returns one live group by id, with its member clients.
func (st *challengeGroupStore) Get(id string, now time.Time) (ChallengeGroup, bool) {
	st.mu.Lock()
	defer st.mu.Unlock()
	st.lastSweep = time.Time{}
	st.sweepLocked(now)
	for _, e := range st.keys {
		if e.ID == id && e.isGroup() {
			return e.view(true), true
		}
	}
	return ChallengeGroup{}, false
}

// Candidates is the number of keys below the group bar (shown as a count).
func (st *challengeGroupStore) Candidates() int {
	st.mu.Lock()
	defer st.mu.Unlock()
	n := 0
	for _, e := range st.keys {
		if !e.isGroup() {
			n++
		}
	}
	return n
}

// ── persistence (the daemon: cmd/cfm/challenge_groups_persist.go) ──────────

type groupSnapshot struct {
	Version int           `json:"version"`
	Saved   time.Time     `json:"saved"`
	Entries []*groupEntry `json:"entries"`
}

// SaveChallengeGroups writes the live groups (candidates left out, at most
// groupSnapMax, most rejects first) to ChallengeGroupsPath: copied under the
// lock, encoded and written outside it, atomically (temp file, fsync,
// rename), so a save never holds up a verify.
func SaveChallengeGroups() error { return challengeGroups.saveTo(ChallengeGroupsPath, time.Now()) }

// LoadChallengeGroups restores the groups from ChallengeGroupsPath (start),
// first removing the temp files of a save the daemon was killed in; a
// missing file is an empty store.
func LoadChallengeGroups() (int, error) {
	removeStaleGroupTemps(ChallengeGroupsPath)
	return challengeGroups.loadFrom(ChallengeGroupsPath, time.Now())
}

func removeStaleGroupTemps(path string) {
	matches, _ := filepath.Glob(filepath.Join(filepath.Dir(path), ".challenge_groups-*.json"))
	for _, m := range matches {
		_ = os.Remove(m)
	}
}

func (e *groupEntry) clone() *groupEntry {
	c := *e
	c.Members = make(map[string]*groupMember, len(e.Members))
	for k, m := range e.Members {
		mm := *m
		c.Members[k] = &mm
	}
	c.Solvers = make(map[string]*groupSolver, len(e.Solvers))
	for k, sv := range e.Solvers {
		ss := *sv
		c.Solvers[k] = &ss
	}
	c.Nets = make(map[string]int, len(e.Nets))
	for k, n := range e.Nets {
		c.Nets[k] = n
	}
	c.Sets = make(map[string]map[string]int, len(e.Sets))
	for name, set := range e.Sets {
		cs := make(map[string]int, len(set))
		for k, n := range set {
			cs[k] = n
		}
		c.Sets[name] = cs
	}
	if e.SetsDropped != nil {
		c.SetsDropped = make(map[string]int, len(e.SetsDropped))
		for k, n := range e.SetsDropped {
			c.SetsDropped[k] = n
		}
	}
	return &c
}

func (st *challengeGroupStore) saveTo(path string, now time.Time) error {
	st.mu.Lock()
	var groups []*groupEntry
	for _, e := range st.keys {
		if e.isGroup() {
			groups = append(groups, e)
		}
	}
	sort.Slice(groups, func(i, j int) bool { return groups[i].Rejects > groups[j].Rejects })
	if len(groups) > groupSnapMax {
		groups = groups[:groupSnapMax]
	}
	snap := groupSnapshot{Version: 1, Saved: now}
	for _, e := range groups {
		snap.Entries = append(snap.Entries, e.clone())
	}
	st.mu.Unlock()
	b, err := json.Marshal(snap)
	// never write a file the load refuses: drop the smallest groups until it fits
	for err == nil && len(b) > groupSnapMaxBytes && len(snap.Entries) > 1 {
		snap.Entries = snap.Entries[:len(snap.Entries)/2]
		b, err = json.Marshal(snap)
	}
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".challenge_groups-*.json")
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

// loadFrom restores a snapshot: past-TTL, malformed (a nil member or solver)
// or excess entries are dropped, every map is capped as the live store caps
// it, and a file over groupSnapMaxBytes is refused.
func (st *challengeGroupStore) loadFrom(path string, now time.Time) (int, error) {
	fi, err := os.Stat(path)
	if os.IsNotExist(err) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	if fi.Size() > groupSnapMaxBytes {
		return 0, fmt.Errorf("snapshot %s is %d bytes, over %d: not loaded", path, fi.Size(), groupSnapMaxBytes)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	var snap groupSnapshot
	if err := json.Unmarshal(b, &snap); err != nil {
		return 0, err
	}
	if snap.Version != 1 {
		return 0, fmt.Errorf("snapshot %s is version %d, want 1: not loaded", path, snap.Version)
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	n := 0
	for _, e := range snap.Entries {
		if n >= groupSnapMax || len(st.keys) >= groupMaxKeys || st.kept >= groupStoreBudget {
			break
		}
		if e == nil || now.Sub(e.Last) > groupTTL || e.Last.After(now.Add(time.Hour)) {
			continue
		}
		key := strings.Join([]string{e.Parts.TLSFP, e.Parts.Tells, e.Parts.Device, e.Parts.Scr, e.Parts.Fnt, e.Parts.CVH, e.Parts.TZRegion}, "|")
		if groupIDOf(key) != e.ID {
			continue // a snapshot from another key layout
		}
		if _, ok := st.keys[key]; ok {
			continue // counted since start: keep the live one
		}
		sanitizeGroupEntry(e)
		st.keys[key] = e
		st.kept += len(e.Members) + len(e.Solvers)
		n++
	}
	return n, nil
}

// sanitizeGroupEntry drops nil members and solvers and caps every map.
func sanitizeGroupEntry(e *groupEntry) {
	members := map[string]*groupMember{}
	for k, m := range e.Members {
		if m != nil && len(members) < groupMaxMembers {
			members[k] = m
		}
	}
	e.Members = members
	solvers := map[string]*groupSolver{}
	for k, sv := range e.Solvers {
		if sv != nil && len(solvers) < groupMaxSolvers {
			solvers[k] = sv
		}
	}
	e.Solvers = solvers
	nets := map[string]int{}
	for k, n := range e.Nets {
		if len(nets) < groupMaxNets {
			nets[k] = n
		}
	}
	e.Nets = nets
	sets := map[string]map[string]int{}
	for name, set := range e.Sets {
		if set == nil || len(sets) >= 32 {
			continue
		}
		cs := map[string]int{}
		for k, n := range set {
			if name == "tcpfp" { // one written in the older layout
				k = tlsfp.SYNStackAs(k)
			}
			if _, ok := cs[k]; ok || len(cs) < groupMaxSet {
				cs[k] += n
			}
		}
		sets[name] = cs
	}
	e.Sets = sets
	// a hand-edited snapshot: a count never negative, a part never above
	// its whole
	st := &e.Stack
	for _, p := range []*int{&st.RelayKnown, &st.Relay, &st.RelayUnk, &st.SynKnown, &st.SynMis, &st.JointKnown, &st.Joint} {
		if *p < 0 {
			*p = 0
		}
	}
	st.Relay = min(st.Relay, st.RelayKnown)
	st.SynMis = min(st.SynMis, st.SynKnown)
	st.Joint = min(st.Joint, st.JointKnown)
}

// rotatesPaths: the group's path set says nothing about a new path, because
// it is full (capped) or holds more families than a path-stable group would
// (the G0 solver split and the G1 pre match read the same answer).
func (e *groupEntry) rotatesPaths() bool {
	return e.SetsDropped["path"] > 0 || len(e.Sets["path"]) > groupPathsDiverse
}
