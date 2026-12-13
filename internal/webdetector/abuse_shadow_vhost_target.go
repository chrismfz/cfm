package webdetector

import (
	crand "crypto/rand"
	"encoding/binary"
	"fmt"
	"hash/fnv"
	"math"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"cfm/internal/logging"
)

// action=would_target (P8 S0, 2026-12-07, SHADOW, cfm.challenges.log): which
// segments of an automatically armed vhost's crowd (an ASN, a /24, a UA, a
// country) a targeted arm would have challenged instead of the whole vhost,
// or that it would have fallen back to the whole vhost, and why
// (docs/challenge-arming.md §5.3). It decides nothing: no arm, lift, verdict
// or ban reads it, and nothing here changes what the existing lines carry.
//
// Doctrine (CLAUDE.md §6, docs/challenge-arming.md §5.1), pinned by
// TestWouldTarget_DoctrineSource:
//   - a segment is a population, never a client; S0 only names it;
//   - the selection reads the crowd against the vhost's OWN normal, never a
//     datacenter list (no IsDatacenter) and never a country by name (no
//     country literal): a GR segment with lift 3 is picked exactly like a CN
//     one, and a datacenter ASN alone drives nothing;
//   - it reads automatic arms only: the at=arm line is written by the arm
//     ledger's auto_on (and uniqpaths_short's), the run lines only for a
//     vhost whose state is chal=auto.
//
// The line (every value space-free; "-" = not measured / not applicable):
//
//	[challenge][vhost] action=would_target host=<h> at=<arm|run>
//	  trigger=<uniqip_max|uniqip_on|score_on|uniqpaths_short|-> arm_min=<m|->
//	  clients=<n>/<all>[+] normal=<runs|-> segs=<tok,…|-> cover=<pct|->
//	  excess=<pct|-> fallback=<-|vhost> why=<-|few_clients|no_normal|no_shift|no_set>
//	  top=<tok,…|-> ua=<query-escaped UA|->
//
// A token is kind:key:share:lift (share of the sampled clients, percent;
// lift = share over the normal share floored at 1 %, an integer, "-" with no
// normal). Parse it by the first colon and the last two: an IPv6 /48 key has
// colons. The ua key is the 16-hex FNV-1a-64 of the lowercased UA (the
// ingest's hash64), and ua= is the first ua token's UA string (segs first,
// else top), query-escaped and cut to targetUAMaxBytes. clients= is the
// sampled clients over all the browser clients; "+" when a bucket's bot-UA
// set hit its cap (bot addresses past it count as clients). trigger and
// arm_min on a run line come from the ledger arm of the row's OWN host (a
// www. row does not inherit its apex's); "-" with none (a lost arm, an
// arm of another process, a uniqpaths_short arm, which the ledger does not
// book).
//
// Gated on ABUSE_SHADOW (the normal is fed from the vhost_features run) and
// CHALLENGE_LOG (the file). At most one line per arm and targetMaxRunLines
// run lines per vhost_features run.
const (
	targetMinClients  = 20   // browser clients the table needs (few_clients)
	targetMaxClients  = 400  // clients per table, sampled by segSampleHash(CountKey)
	targetMinExcess   = 0.10 // the crowd's excess over its normal (no_shift)
	targetMinShare    = 0.25 // a candidate segment's share of the clients
	targetMinLift     = 3.0  // ...and its lift over the normal
	targetLiftFloor   = 0.01 // the normal share a lift is divided by, at least
	targetCoverGoal   = 0.80 // the excess the picked segments must cover
	targetMaxSegs     = 3
	targetRedundant   = 0.90 // a candidate this much inside the picks adds nothing
	targetMaxRunLines = 20
	targetUAMaxBytes  = 256
)

// The segment kinds, in print order.
const (
	segKindASN = iota
	segKindNet
	segKindUA
	segKindCC
	segKinds
)

var segKindNames = [segKinds]string{"asn", "net", "ua", "cc"}

// segLookup returns an address's ASN (0 = unknown) and country (ISO code;
// anything but two letters is unknown). The Engine's is the short window's
// memoised LookupGeoFast (mmdb only, no DNS).
type segLookup func(ip string) (asn uint, cc string)

// segTable is one vhost's browser clients (firewall.CountKey of the
// addresses with no bot UA: an IPv6 /64 is one client), sampled in
// segSampleHash(key) order up to targetMaxClients (unbiased by request
// volume, and keyed per process so a farm cannot choose addresses that fill
// the sample), each with the attributes of its busiest address. An unknown
// attribute is never a key.
type segTable struct {
	n, all   int  // sampled clients, all browser clients
	capped   bool // a bucket's bot-UA set hit its cap
	measured [segKinds]bool
	// members: per kind, per key, the sampled clients (indices) carrying it.
	members [segKinds]map[string][]int
}

// segUAKey renders a UA hash as 16 hex digits.
func segUAKey(h uint64) string { return fmt.Sprintf("%016x", h) }

// segSampleSeed keys the table's sample order: drawn once per process from
// crypto/rand, so the order (which clients fill the 400) cannot be chosen
// from outside. setSegSampleSeedForTest fixes it.
var segSampleSeed atomic.Uint64

func init() {
	var b [8]byte
	if _, err := crand.Read(b[:]); err != nil {
		binary.LittleEndian.PutUint64(b[:], uint64(time.Now().UnixNano()))
	}
	segSampleSeed.Store(binary.LittleEndian.Uint64(b[:]))
}

// setSegSampleSeedForTest fixes the sample order's key and returns the
// previous one.
func setSegSampleSeedForTest(seed uint64) uint64 { return segSampleSeed.Swap(seed) }

// segSampleHash is FNV-1a-64 over the process seed and the client key.
func segSampleHash(k string) uint64 {
	var b [8]byte
	binary.LittleEndian.PutUint64(b[:], segSampleSeed.Load())
	h := fnv.New64a()
	_, _ = h.Write(b[:])
	_, _ = h.Write([]byte(k))
	return h.Sum64()
}

// segTableFrom builds the table from a short window. lookup nil (no
// enricher) leaves the ASN and country kinds unmeasured; the UA kind is
// measured when the window kept its shadow UA map (vhostProfileShortTarget:
// the per-bucket ipsUA, kept with ABUSE_SHADOW; never the UA-churn rule's
// ipsUniqUA).
func segTableFrom(v *vhostShort, lookup segLookup) *segTable {
	t := &segTable{}
	for k := range t.members {
		t.members[k] = map[string][]int{}
	}
	if v == nil {
		return t
	}
	t.measured[segKindNet] = true
	t.measured[segKindASN] = lookup != nil
	t.measured[segKindCC] = lookup != nil
	t.measured[segKindUA] = v.uaOn
	t.capped = v.botIPsCapped
	busiest := map[string]string{}
	for ip, n := range v.ips {
		if v.isBotIP(ip) {
			continue
		}
		k := v.countKey(ip)
		cur, ok := busiest[k]
		if !ok || n > v.ips[cur] || (n == v.ips[cur] && ip < cur) {
			busiest[k] = ip
		}
	}
	t.all = len(busiest)
	type hk struct {
		h uint64
		k string
	}
	order := make([]hk, 0, len(busiest))
	for k := range busiest {
		order = append(order, hk{segSampleHash(k), k})
	}
	sort.Slice(order, func(i, j int) bool {
		if order[i].h != order[j].h {
			return order[i].h < order[j].h
		}
		return order[i].k < order[j].k
	})
	if len(order) > targetMaxClients {
		order = order[:targetMaxClients]
	}
	add := func(kind int, key string, i int) {
		t.members[kind][key] = append(t.members[kind][key], i)
	}
	for i, c := range order {
		ip := busiest[c.k]
		if lookup != nil {
			asn, cc := lookup(ip)
			if asn != 0 {
				add(segKindASN, "AS"+strconv.FormatUint(uint64(asn), 10), i)
			}
			if cc = strings.ToUpper(strings.TrimSpace(cc)); armCCOK(cc) {
				add(segKindCC, cc, i)
			}
		}
		if net := refJoinNet(ip); net != "" {
			add(segKindNet, net, i)
		}
		if v.uaOn {
			if h := v.ipUA[ip]; h != 0 {
				add(segKindUA, segUAKey(h), i)
			}
		}
	}
	t.n = len(order)
	return t
}

// segLookupFor is the Engine's lookup over v's memoised geo reads, nil
// without an enricher. The render memoises at most vhostProfileASNLookups
// (200) busiest addresses per crowd; the table may look up to
// targetMaxClients (400) more, its sample being by hash, not by volume, and
// rttFields up to rttClientsMax (400), by the same hash.
func (e *Engine) segLookupFor(v *vhostShort) segLookup {
	if e.enr == nil || v == nil {
		return nil
	}
	return func(ip string) (uint, string) {
		g := v.geo(e, ip)
		return g.ASN, g.CountryISO
	}
}

// ---- the vhost's normal ----

// segNormals is the per-vhost categorical normal: per kind, the decayed
// share of the clients each key held over the runs the vhost was quiet
// (chal=none, no ledger arm covering it, and no badge tell but possibly
// "bots"). P8 (would_target) reads it for the lift of a segment and the
// crowd's excess. It is the CATEGORICAL part P6 can read (cc / asn / net /
// ua shift-style features, docs/challenge-arming.md §5.3) through snapshot,
// with no store of its own; P6's numeric features (oneshot, noasset, ...)
// need their own bins, which this store does not hold.
//
// Decay: a 24 h half-life (segNormalHalfLife), chosen so a day's cycle of a
// site's audience is in the normal and a change in it (a new ISP, a new
// browser release) is learned within a day or two, while one burst weighs
// about 1/400 of a mature normal (one 5-minute run against ~416 of decayed
// weight).
//
// Keys: per kind a working set of segNormalWorkKeys keys with Space-Saving
// replacement: when it is full, a new key replaces the current minimum
// (never a heavier key of the same run) and takes over its sum plus its own
// share, so a key that grows heavy later always gets in. Its sum is then
// overestimated by the key it took over: typically the global minimum,
// about 1/segNormalWorkKeys of the weight (a q of ~0.5 %, under the 1 %
// lift floor). Keys of the current run are never evicted, so a run that
// brings segNormalWorkKeys+ keys of a kind can evict above the global
// minimum (measured: still under 0.4 %).
// Readers (snapshot, so pickTargets and P6) see only the segNormalMaxKeys
// largest; the rest is the "other" bin. The epsilon drops a key under
// segNormalEpsilon of the weight, never one seen in the latest run. Memory:
// at most segNormalMaxHosts hosts x segKinds kinds x segNormalWorkKeys keys
// (1000 x 4 x 192, ~770k entries at the worst, a few tens of MB), in
// practice a fraction (most vhosts have a few keys per kind).
//
// Readiness is per kind, on the effective weight: a run weighs
// min(1, n/targetMinClients), so a small vhost's thin quiet runs (5+
// clients) feed it too, slower; a kind is read once its weight reaches
// segNormalReadyWeight (12 full runs: an hour at the 5-minute run).
//
// In memory only (operator decision 2026-12-07). Separate from
// vhost_baseline.go. Not fed from a chal=auto / manual / attack crowd or an
// anomalous one, which keeps most attacks out; it can still learn a
// persistent farm under every bar, a crowd ramping before its arm, a www.
// host under its apex's uniqpaths_short arm (not booked by the ledger) or
// an arm the ledger lost. Each fails safe: the farm reads as normal, so no
// segment is named and the line reads fallback=vhost (the whole vhost, as
// today).
const (
	segNormalHalfLife    = 24 * time.Hour
	segNormalMaxKeys     = 48                   // per kind per host: the keys readers see
	segNormalWorkKeys    = 4 * segNormalMaxKeys // per kind per host: the working set
	segNormalEpsilon     = 1e-3                 // a key under this share of the weight is dropped
	segNormalMaxHosts    = 1000                 // the least recently updated host goes first
	segNormalStale       = 72 * time.Hour
	segNormalMinFeed     = 5  // browser clients a quiet run needs to feed the normal
	segNormalReadyWeight = 12 // effective weight (full runs) before a kind is read
)

type segNormal struct {
	sum [segKinds]map[string]float64
	// known: the decayed sum of each run's known share (every key's share
	// together), so the tail outside the readers' keys stays in the
	// histogram as one "other" bin (segNormalSnap.Other).
	known    [segKinds]float64
	weight   [segKinds]float64 // decayed effective weight of the runs that measured the kind
	kindRuns [segKinds]int     // runs that measured the kind
	runs     int               // observed runs
	lastObs  time.Time         // the last observe (the decay's clock)
	last     time.Time         // the last observe or touch (stale prune, LRU)
}

type segNormalStore struct {
	mu    sync.Mutex
	hosts map[string]*segNormal
}

var segNormals = newSegNormalStore()

func newSegNormalStore() *segNormalStore {
	return &segNormalStore{hosts: map[string]*segNormal{}}
}

func (s *segNormalStore) reset() {
	s.mu.Lock()
	s.hosts = map[string]*segNormal{}
	s.mu.Unlock()
}

func finite(f float64) bool { return !math.IsNaN(f) && !math.IsInf(f, 0) }

// segFeedWeight is a quiet run's weight in the normal: a full run from
// targetMinClients clients, less below it, none under segNormalMinFeed.
func segFeedWeight(n int) float64 {
	if n < segNormalMinFeed {
		return 0
	}
	return math.Min(1, float64(n)/float64(targetMinClients))
}

// observe feeds one quiet run's table into the host's normal, weighted by
// segFeedWeight. It refuses a table under segNormalMinFeed clients and any
// non-finite share or decay (false: nothing fed). The non-finite guard is
// defensive: shares are counts over n > 0 and the decay is a power of 0.5,
// so no real input reaches it today; it keeps a future change from writing
// NaN into a histogram P6 can read.
func (s *segNormalStore) observe(host string, t *segTable, now time.Time) bool {
	if host == "" || t == nil {
		return false
	}
	w := segFeedWeight(t.n)
	if w <= 0 {
		return false
	}
	type kp struct {
		k string
		p float64
	}
	var add [segKinds][]kp
	var known [segKinds]float64
	for k := 0; k < segKinds; k++ {
		if !t.measured[k] {
			continue
		}
		add[k] = make([]kp, 0, len(t.members[k]))
		for key, m := range t.members[k] {
			p := float64(len(m)) / float64(t.n)
			if !finite(p) || p < 0 {
				return false
			}
			add[k] = append(add[k], kp{key, p * w})
			known[k] += p * w
		}
		// The heaviest first: a run's light keys never push its heavy
		// ones out of a full working set.
		sort.Slice(add[k], func(i, j int) bool {
			if add[k][i].p != add[k][j].p {
				return add[k][i].p > add[k][j].p
			}
			return add[k][i].k < add[k][j].k
		})
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	nm := s.hosts[host]
	f := 1.0
	if nm != nil && !nm.lastObs.IsZero() {
		f = halfLifeDecayFactor(now.Sub(nm.lastObs), segNormalHalfLife)
	}
	if !finite(f) || f < 0 {
		return false
	}
	if nm == nil {
		if len(s.hosts) >= segNormalMaxHosts {
			s.evictLocked()
		}
		nm = &segNormal{}
		s.hosts[host] = nm
	}
	for k := 0; k < segKinds; k++ {
		if f != 1 {
			for key := range nm.sum[k] {
				nm.sum[k][key] *= f
			}
			nm.known[k] *= f
			nm.weight[k] *= f
		}
		if add[k] == nil {
			continue
		}
		if nm.sum[k] == nil {
			nm.sum[k] = make(map[string]float64, len(add[k]))
		}
		// done: this run's keys already added (the heavier ones), which
		// a lighter key of the same run never pushes out.
		done := make(map[string]struct{}, len(add[k]))
		for _, x := range add[k] {
			nm.addKey(k, x.k, x.p, done)
			done[x.k] = struct{}{}
		}
		nm.known[k] += known[k]
		nm.weight[k] += w
		nm.kindRuns[k]++
		nm.pruneKind(k, done)
	}
	nm.runs++
	nm.lastObs, nm.last = now, now
	return true
}

// addKey adds p to key's sum. A new key in a full working set replaces the
// smallest key and takes over its sum (Space-Saving), never a key this run
// already added (done: heavier, as a run's keys come heaviest first); with
// none left it goes to the other bin.
func (nm *segNormal) addKey(k int, key string, p float64, done map[string]struct{}) {
	m := nm.sum[k]
	if _, ok := m[key]; ok || len(m) < segNormalWorkKeys {
		m[key] += p
		return
	}
	minK, minX := "", math.Inf(1)
	for k2, x := range m {
		if _, now := done[k2]; now {
			continue
		}
		if x < minX || (x == minX && k2 < minK) {
			minK, minX = k2, x
		}
	}
	if minK == "" {
		return
	}
	delete(m, minK)
	m[key] = minX + p
}

// pruneKind drops the keys under segNormalEpsilon of the kind's weight,
// never one seen in the latest run.
func (nm *segNormal) pruneKind(k int, seen map[string]struct{}) {
	floor := segNormalEpsilon * nm.weight[k]
	for key, x := range nm.sum[k] {
		if _, now := seen[key]; !now && x < floor {
			delete(nm.sum[k], key)
		}
	}
}

// evictLocked drops the least recently updated host.
func (s *segNormalStore) evictLocked() {
	old, oldAt := "", time.Time{}
	for h, nm := range s.hosts {
		if old == "" || nm.last.Before(oldAt) || (nm.last.Equal(oldAt) && h < old) {
			old, oldAt = h, nm.last
		}
	}
	if old != "" {
		delete(s.hosts, old)
	}
}

// touch keeps a host's normal from going stale while it is not observed (an
// armed or anomalous crowd): it feeds nothing. A host with no normal stays
// without one.
func (s *segNormalStore) touch(host string, now time.Time) {
	s.mu.Lock()
	if nm := s.hosts[host]; nm != nil && now.After(nm.last) {
		nm.last = now
	}
	s.mu.Unlock()
}

// prune drops the hosts neither observed nor touched for segNormalStale.
func (s *segNormalStore) prune(now time.Time) {
	s.mu.Lock()
	for h, nm := range s.hosts {
		if now.Sub(nm.last) > segNormalStale {
			delete(s.hosts, h)
		}
	}
	s.mu.Unlock()
}

// segNormalSnap is one host's normal as a reader takes it, per kind: the
// normal share of the clients for each of the segNormalMaxKeys largest keys
// (nil: the kind was never measured), the "other" bin (the known share
// outside those keys: the long tail of /24s and UA strings), the shares of
// the whole working set (All, read only by shift=), the effective weight
// and the runs that measured it; and the observed runs.
type segNormalSnap struct {
	Q [segKinds]map[string]float64
	// All: the whole working set's normal shares (a superset of Q, up to
	// segNormalWorkKeys keys): shift= reads it for a concentrated window
	// key just outside the readers' keys. pickTargets does not read it.
	All      [segKinds]map[string]float64
	Other    [segKinds]float64
	W        [segKinds]float64
	KindRuns [segKinds]int
	Runs     int
}

// ready: the kind's normal has the weight to be read.
func (sn segNormalSnap) ready(k int) bool {
	return sn.Q[k] != nil && sn.W[k] >= segNormalReadyWeight
}

// snapshot is the store's read API (P8 now, P6's categorical features
// next): a copy, safe to read without the lock.
func (s *segNormalStore) snapshot(host string) segNormalSnap {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out segNormalSnap
	nm := s.hosts[host]
	if nm == nil {
		return out
	}
	out.Runs = nm.runs
	for k := 0; k < segKinds; k++ {
		w := nm.weight[k]
		out.W[k], out.KindRuns[k] = w, nm.kindRuns[k]
		if w <= 0 || nm.sum[k] == nil {
			continue
		}
		type kv struct {
			k string
			x float64
		}
		all := make([]kv, 0, len(nm.sum[k]))
		for key, x := range nm.sum[k] {
			all = append(all, kv{key, x})
		}
		sort.Slice(all, func(i, j int) bool {
			if all[i].x != all[j].x {
				return all[i].x > all[j].x
			}
			return all[i].k < all[j].k
		})
		full := make(map[string]float64, len(all))
		for _, x := range all {
			full[x.k] = x.x / w
		}
		out.All[k] = full
		if len(all) > segNormalMaxKeys {
			all = all[:segNormalMaxKeys]
		}
		q := make(map[string]float64, len(all))
		tot := 0.0
		for _, x := range all {
			q[x.k] = x.x / w
			tot += x.x / w
		}
		out.Q[k] = q
		if o := nm.known[k]/w - tot; o > 0 {
			out.Other[k] = o
		}
	}
	return out
}

// ---- the selection ----

// segTok is one segment as the line prints it.
type segTok struct {
	kind  int
	key   string
	count int
	share int // percent of the sampled clients
	lift  int // -1 = "-"
}

func (t segTok) String() string {
	lift := "-"
	if t.lift >= 0 {
		lift = strconv.Itoa(t.lift)
	}
	return segKindNames[t.kind] + ":" + t.key + ":" + strconv.Itoa(t.share) + ":" + lift
}

// targetPick is the reading pickTargets returns.
type targetPick struct {
	n, all   int
	capped   bool
	runs     int
	segs     []segTok
	top      []segTok
	cover    int // percent, -1 = "-"
	excess   int // percent, -1 = "-"
	fallback string
	why      string
}

// pickTargets chooses the segments (pure: no lookup, no lock, no
// datacenter list, no country by name). The steps (docs/challenge-arming.md
// §5.5, "Reading would_target"):
//  1. under targetMinClients clients: few_clients;
//  2. no measured kind whose normal is ready (segNormalReadyWeight of
//     effective weight): no_normal (lifts "-", top still printed); an
//     unready kind is left out of every step below (lift "-");
//  3. per kind, the excess of the shares p over the normal q: the sum of
//     max(0, p - q) over the normal's keys, plus the "other" bin's (the keys
//     the normal does not hold, against its tail); the crowd's excess E is
//     the largest kind's;
//  4. E under targetMinExcess: no_shift;
//  5. candidates: share >= targetMinShare and lift >= targetMinLift, by
//     share, then kind order, then key;
//  6. greedy, at most targetMaxSegs, the NARROW kinds first (asn, net, ua):
//     a candidate whose clients are targetRedundant inside the picks is
//     skipped; covered = the picks' clients / n minus their normal shares
//     (conservative); cover = covered / E; stop at targetCoverGoal. Only
//     when they cannot reach it on their own, and a pick is left under the
//     cap, one country candidate may be added as the last pick (operator
//     decision 2026-12-07: P8 narrows, and a country holds that country's
//     people too; a country holds its ASNs, so share-first alone would name
//     the country whenever a farm comes from one);
//  7. reached: segs, fallback "-"; else no_set with the best cover reached.
//
// Every why but "-" falls back to the whole vhost (fallback=vhost).
func pickTargets(t *segTable, norm segNormalSnap) targetPick {
	p := targetPick{cover: -1, excess: -1, fallback: "vhost", runs: norm.Runs}
	if t == nil {
		p.why = "few_clients"
		return p
	}
	p.n, p.all, p.capped = t.n, t.all, t.capped
	// Readiness is per kind (a kind measured later, or a thin vhost, has
	// its own weight): an unready kind's keys read lift "-" and are never
	// candidates; the ready kinds are still read.
	ready := func(k int) bool { return t.measured[k] && norm.ready(k) }
	anyReady := false
	for k := 0; k < segKinds; k++ {
		anyReady = anyReady || ready(k)
	}
	n := float64(t.n)
	tok := func(kind int, key string, count int) segTok {
		lift := -1
		if ready(kind) {
			share := float64(count) / n
			lift = int(math.Round(share / math.Max(norm.Q[kind][key], targetLiftFloor)))
		}
		return segTok{kind: kind, key: key, count: count, share: vpPctInt(count, t.n), lift: lift}
	}
	// top: each measured kind's largest key.
	for k := 0; k < segKinds; k++ {
		if !t.measured[k] {
			continue
		}
		best, bestN := "", 0
		for key, m := range t.members[k] {
			if len(m) > bestN || (len(m) == bestN && key < best) {
				best, bestN = key, len(m)
			}
		}
		if bestN > 0 {
			p.top = append(p.top, tok(k, best, bestN))
		}
	}
	if t.n < targetMinClients {
		p.why = "few_clients"
		return p
	}
	if !anyReady {
		p.why = "no_normal"
		return p
	}
	// The crowd's excess over its normal.
	e := 0.0
	for k := 0; k < segKinds; k++ {
		if !ready(k) {
			continue
		}
		ex, other := 0.0, 0.0
		for key, m := range t.members[k] {
			share := float64(len(m)) / n
			if q, ok := norm.Q[k][key]; ok {
				ex += math.Max(0, share-q)
			} else {
				other += share
			}
		}
		ex += math.Max(0, other-norm.Other[k])
		if ex > e {
			e = ex
		}
	}
	p.excess = int(math.Round(e * 100))
	if e < targetMinExcess {
		p.why = "no_shift"
		return p
	}
	// Candidates.
	type cand struct {
		tok     segTok
		q       float64
		members []int
	}
	var cands []cand
	for k := 0; k < segKinds; k++ {
		if !ready(k) {
			continue
		}
		for key, m := range t.members[k] {
			share := float64(len(m)) / n
			q := norm.Q[k][key]
			if share >= targetMinShare && share/math.Max(q, targetLiftFloor) >= targetMinLift {
				cands = append(cands, cand{tok(k, key, len(m)), q, m})
			}
		}
	}
	sort.Slice(cands, func(i, j int) bool {
		a, b := cands[i].tok, cands[j].tok
		if a.count != b.count {
			return a.count > b.count
		}
		if a.kind != b.kind {
			return a.kind < b.kind
		}
		return a.key < b.key
	})
	in := make([]bool, t.n)
	inN, sumQ, best := 0, 0.0, math.Inf(-1)
	var picks []segTok
	reached := false
	// try adds c unless it is redundant; it reports whether c was picked.
	try := func(c cand) bool {
		inside := 0
		for _, i := range c.members {
			if in[i] {
				inside++
			}
		}
		if inN > 0 && float64(inside) >= targetRedundant*float64(len(c.members)) {
			return false
		}
		for _, i := range c.members {
			if !in[i] {
				in[i] = true
				inN++
			}
		}
		sumQ += c.q
		picks = append(picks, c.tok)
		cover := (float64(inN)/n - sumQ) / e
		if cover > best {
			best = cover
		}
		reached = cover >= targetCoverGoal
		return true
	}
	// The narrow kinds first.
	for _, c := range cands {
		if reached || len(picks) >= targetMaxSegs {
			break
		}
		if c.tok.kind != segKindCC {
			try(c)
		}
	}
	// A country only as the last pick, when the narrow ones fall short.
	for _, c := range cands {
		if reached || len(picks) >= targetMaxSegs {
			break
		}
		if c.tok.kind == segKindCC && try(c) {
			break
		}
	}
	if len(picks) > 0 {
		// Clamped to 0..100: covered is conservative (the picks' normal
		// shares come off), so a pick of the site's own audience can read
		// below 0, and picks holding more than the excess above 100.
		p.cover = int(math.Round(math.Max(0, math.Min(best, 1)) * 100))
	}
	if reached {
		p.segs, p.fallback, p.why = picks, "-", "-"
		return p
	}
	p.why = "no_set"
	return p
}

// fields renders the reading from clients= to top= (the line's middle and
// the compact form the arm's outcome row keeps).
func (p targetPick) fields() string {
	clients := strconv.Itoa(p.n) + "/" + strconv.Itoa(p.all)
	if p.capped {
		clients += "+"
	}
	normal := "-"
	if p.runs > 0 {
		normal = strconv.Itoa(p.runs)
	}
	pct := func(x int) string {
		if x < 0 {
			return "-"
		}
		return strconv.Itoa(x)
	}
	return "clients=" + clients +
		" normal=" + normal +
		" segs=" + segTokens(p.segs) +
		" cover=" + pct(p.cover) +
		" excess=" + pct(p.excess) +
		" fallback=" + p.fallback +
		" why=" + p.why +
		" top=" + segTokens(p.top)
}

func segTokens(ts []segTok) string {
	if len(ts) == 0 {
		return "-"
	}
	parts := make([]string, len(ts))
	for i, t := range ts {
		parts[i] = t.String()
	}
	return strings.Join(parts, ",")
}

// targetUA is ua=: the first ua token's UA string (segs first, else top),
// query-escaped and cut to targetUAMaxBytes (never inside a %XX escape);
// "-" with no ua token or no UA in the window with its hash.
func targetUA(v *vhostShort, p targetPick) string {
	key := ""
	for _, set := range [][]segTok{p.segs, p.top} {
		for _, t := range set {
			if t.kind == segKindUA {
				key = t.key
				break
			}
		}
		if key != "" {
			break
		}
	}
	if key == "" || v == nil {
		return "-"
	}
	ua, best := "", 0
	for s, n := range v.uaCounts {
		if segUAKey(hash64(s)) == key && (ua == "" || n > best || (n == best && s < ua)) {
			ua, best = s, n
		}
	}
	if ua == "" {
		return "-"
	}
	q := url.QueryEscape(ua)
	if len(q) > targetUAMaxBytes {
		q = q[:targetUAMaxBytes]
		if i := strings.LastIndexByte(q, '%'); i >= 0 && i > len(q)-3 {
			q = q[:i]
		}
	}
	return q
}

// wouldTargetLog writes a line (a variable so tests can read it).
var wouldTargetLog = func(line string) { logging.LogfCHALLENGES("%s", line) }

// wouldTargetOn: the shadow's gate (the normal's feed and the file).
func (e *Engine) wouldTargetOn() bool { return e.cfg.ChallengeLog && e.cfg.AbuseShadow }

// logWouldTarget reads host's crowd from its short window v (taken with
// vhostProfileShortTarget) against its normal, writes the line, and returns
// the compact reading (fields) for the ledger; "" when nothing was written.
// armMin < 0 prints "-". A host that could forge fields is refused.
func (e *Engine) logWouldTarget(host, at, trigger string, armMin int, v *vhostShort) string {
	return e.logWouldTargetTable(host, at, trigger, armMin, v, segTableFrom(v, e.segLookupFor(v)))
}

func (e *Engine) logWouldTargetTable(host, at, trigger string, armMin int, v *vhostShort, t *segTable) string {
	if !armHostOK(host) {
		return ""
	}
	if !targetTriggerOK(trigger) {
		trigger = "-"
	}
	am := "-"
	if armMin >= 0 {
		am = strconv.Itoa(armMin)
	}
	p := pickTargets(t, segNormals.snapshot(host))
	f := p.fields()
	wouldTargetLog("[challenge][vhost] action=would_target host=" + host + " at=" + at +
		" trigger=" + trigger + " arm_min=" + am + " " + f + " ua=" + targetUA(v, p))
	return f
}

// targetTriggerOK: the triggers the line names (the automatic arms').
func targetTriggerOK(trigger string) bool {
	switch trigger {
	case "uniqip_max", "uniqip_on", "score_on", "uniqpaths_short":
		return true
	}
	return false
}

// logWouldTargetUniqPaths is the at=arm line of a uniqpaths_short arm (no
// ledger state: that path is not booked). Its table is the vhost's short
// window like any other: the targetMaxClients lowest-hash clients
// (segSampleHash), not the busiest ones.
func (e *Engine) logWouldTargetUniqPaths(host string) {
	if !e.wouldTargetOn() || !armHostOK(host) {
		return
	}
	e.logWouldTarget(host, "arm", "uniqpaths_short", 0, e.vhostProfileShortTarget(host))
}

// targetQuiet: the badge read nothing about the crowd (no tell, or only
// "bots", which is no anomaly of the people).
func targetQuiet(tells []string) bool {
	return len(tells) == 0 || (len(tells) == 1 && tells[0] == tellBots)
}

// targetRun is one vhost_features row's part. A quiet crowd (chal=none, no
// ledger arm covering it, and no badge tell but possibly "bots") with
// segNormalMinFeed+ clients feeds the normal, weighted by its size
// (segFeedWeight); any other row keeps the normal alive (touch). A window
// whose bot-UA set hit its cap never feeds it (the badge reads no tell then,
// and bot addresses past the cap count as browser clients). That keeps
// most attacks out of the normal, not all: a persistent farm under every
// bar, a crowd ramping before its arm, a www. host under its apex's
// uniqpaths_short arm (no ledger arm), an arm the ledger lost, or a run
// under anomalyMinClients browser clients (the badge reads no tell under
// it, so a small vhost's thin farm runs count as quiet) can still feed it.
// Each fails safe: the farm then reads as normal, so no segment is named
// and the line falls back to the whole vhost. An automatically armed
// row (chal=auto) writes a run line, at most targetMaxRunLines a run (*lines
// counts them). t is the row's segment table (the vhost_features run builds
// it once and reads shift= from it first); nil builds it here.
func (e *Engine) targetRun(host, chal string, tells []string, v *vhostShort, t *segTable, lines *int, now time.Time) {
	// A www. host reads chal=none while its apex's automatic arm challenges
	// its requests (the bridge expands an apex arm): the ledger's arm for
	// it (its own or its apex's) keeps that crowd out of the normal too.
	observe := chal == "none" && targetQuiet(tells) && (v == nil || !v.botIPsCapped) && !vhostArms.hasArmFor(host)
	runLine := chal == "auto" && e.cfg.ChallengeLog && *lines < targetMaxRunLines
	if !observe && !runLine {
		segNormals.touch(host, now)
		return
	}
	if t == nil {
		t = segTableFrom(v, e.segLookupFor(v))
	}
	if !observe || !segNormals.observe(host, t, now) {
		segNormals.touch(host, now)
	}
	if !runLine {
		return
	}
	trigger, armMin, ok := vhostArms.ownArm(host, now)
	if !ok {
		trigger, armMin = "-", -1
	}
	if e.logWouldTargetTable(host, "run", trigger, armMin, v, t) != "" {
		*lines++
	}
}
