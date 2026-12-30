package webdetector

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	core "cfm/internal/detectors/core"
	"cfm/internal/ipkey"
)

// HasRealInput reports a solve whose client reported real input (pointer,
// touch or keys: inputReading), the people side of the ASN counts.
func (s ChallengeSolve) HasRealInput() bool { return s.HumanityInput == core.HumanityInputSome }

// ASN reputation, per node (2026-12-15). Scored by nothing; since 2026-12-19
// the segment arm reads its clean rule (on by default).
//
// Per ASN and per UTC day, the last asnRepDays days: the clients that solved
// a challenge with real input (people: an upper bound, a farm can fake
// input; people_strong: those whose input was more than a token event,
// strongInput, which the segment arm's clean rule reads) and the clients rejected at the ChallengeV2 humanity gate (farm),
// each client (ipkey.Client) counted once a day per process: the day's
// dedupe is not saved, so a restart mid-day can count a client again (the
// share holds; the >= 20 floor can be crossed sooner). Only challenged
// clients produce outcomes, so the counts describe the ASN's challenged
// clients, not its whole audience; an unsolicited-grain reject counts as
// farm too, and an outcome only the group challenge covers is not counted
// (challenge_group_gate.go: it samples farm-like clients only; its
// verify_rejects still are). The fleet replay of 12-15
// (8 nodes, 3 days: 1,954 people, 12,212 farm clients with an ASN) found a
// list of ASNs at >= 90 % farm on >= 2 nodes covering 90 % of the farm and
// 112 people (9 GR/CY): docs/challenge-arming.md P10.
//
// What reads it:
//   - GET /api/v1/webdet/asn_rep (MCP asn_reputation), admin only: the
//     counts, for cfm-web's fleet ASN Reputation page to merge;
//   - seg= on the solve / reject / ask lines under a vhost arm
//     (challenge_seg_shadow.go): the node's own suspect list and clean rule;
//   - the segment arm (vhost_segment.go, CHALLENGE_VHOST_SEGMENT): the clean
//     rule, to lift an automatic vhost challenge.
//
// An ASN is a population, never one client: nothing arms on it.
//
// verify_reject (2026-12-15, most of the replay's farm): on web scope and
// not relayed by a trusted proxy (verifyRejectKind), no token or no PoW (the
// page's script never ran: no browser a person uses) counts as farm; a bad
// token or PoW is booked apart as early, reported and outside the share and
// the suspect rule, because a person gets one too (an address change between
// page and verify on a mobile network or NAT pool, a stale or throttled
// tab); a missing cookie and pow_disabled are not counted. Rejects are
// counted only for a line the verify_reject throttle writes: when its store
// is full (a large flood) they go uncounted while solves keep counting, so
// the share then leans to people.

const (
	asnRepDays     = 7
	asnRepMaxASNs  = 20000  // distinct ASNs kept (the least seen dropped first)
	asnRepMaxSeen  = 400000 // per-day dedupe entries; past it a new key counts on every note (inflates its own ASN only), a strong one never
	asnRepNameMax  = 40
	asnRepSaveVers = 1
)

// AsnRepPath is the store (a var so the tests point it at a temp dir; set by
// the webdetector TestMain).
var AsnRepPath = "/var/lib/cfm/asn_rep.json"

// AsnRepSaveEvery is the periodic save (cmd/cfm).
const AsnRepSaveEvery = 5 * time.Minute

type asnDay struct {
	Day    int64 `json:"day"` // unix day (UTC)
	People int32 `json:"people"`
	Farm   int32 `json:"farm"`
	Early  int32 `json:"early,omitempty"` // bad token / PoW verify_rejects: reported, not in the share
	// Strong are the people among People whose input was more than a token
	// event (strongInput): the clean rule's evidence. Absent on a day saved
	// by an older daemon: such a day adds its farm but no strong people, so
	// for a week after the upgrade the clean rule errs to challenging.
	Strong int32 `json:"people_strong,omitempty"`
}

// asnKind is the side an outcome is booked on.
type asnKind byte

const (
	asnPeople asnKind = 'p' // a solve with real input
	asnFarm   asnKind = 'f' // a humanity reject, or a verify that never ran the page's script
	asnEarly  asnKind = 'e' // a bad token or PoW (a person can get one too): reported only
	asnStrong asnKind = 's' // a solve with strong input (strongInput), booked next to its asnPeople
)

type asnRec struct {
	Name string   `json:"name,omitempty"`
	Days []asnDay `json:"days"` // oldest first, at most asnRepDays
}

type asnRepStore struct {
	mu      sync.Mutex
	asns    map[uint]*asnRec
	seenDay int64
	seen    map[string]struct{} // "p|f" + asn + client, for seenDay
	loaded  atomic.Bool
	clock   func() time.Time // the wall clock the window is pruned by (tests set it)
}

var asnRep = newAsnRepStore()

func newAsnRepStore() *asnRepStore {
	return &asnRepStore{asns: map[uint]*asnRec{}, seen: map[string]struct{}{}, clock: time.Now}
}

// note books one outcome of kind (asnPeople, asnStrong, asnFarm, asnEarly), once per
// client, kind and day.
func (s *asnRepStore) note(asn uint, name, ip string, kind asnKind, at time.Time) {
	if asn == 0 || ip == "" {
		return
	}
	day := at.UTC().Unix() / 86400
	clock := s.clock
	if clock == nil {
		clock = time.Now
	}
	today := clock().UTC().Unix() / 86400
	if day > today+1 || day <= today-asnRepDays {
		return // a clock far ahead of the wall clock, or a day already out of the window
	}
	if kind != asnPeople && kind != asnFarm && kind != asnEarly && kind != asnStrong {
		return
	}
	key := string(kind) + strconv.FormatUint(uint64(asn), 10) + "|" + ipkey.Client(ip)
	s.mu.Lock()
	defer s.mu.Unlock()
	// A late line of the day before (a verify that started before
	// midnight) counts without the dedupe, whose set is the new day's; any
	// other change of day (a new day, a clock set back further) starts the
	// day's dedupe over and drops the records with no day left in the window.
	late := s.seenDay != 0 && day == s.seenDay-1
	if !late && day != s.seenDay {
		s.seenDay, s.seen = day, map[string]struct{}{}
		s.pruneLocked(today)
	}
	if !late {
		if _, dup := s.seen[key]; dup {
			return
		}
		if len(s.seen) < asnRepMaxSeen {
			s.seen[key] = struct{}{}
		} else if kind == asnStrong {
			return // not deduped any more: one client could clear its ASN
		}
	}
	r := s.asns[asn]
	if r == nil {
		if len(s.asns) >= asnRepMaxASNs {
			s.evictLocked(today)
		}
		r = &asnRec{}
		s.asns[asn] = r
	}
	if name != "" {
		r.Name = cutUTF8(name, asnRepNameMax)
	}
	i := sort.Search(len(r.Days), func(i int) bool { return r.Days[i].Day >= day })
	if i == len(r.Days) || r.Days[i].Day != day {
		r.Days = append(r.Days, asnDay{})
		copy(r.Days[i+1:], r.Days[i:])
		r.Days[i] = asnDay{Day: day}
		if len(r.Days) > asnRepDays {
			drop := len(r.Days) - asnRepDays
			r.Days = append([]asnDay(nil), r.Days[drop:]...)
			i -= drop
			if i < 0 {
				return // older than every kept day
			}
		}
	}
	switch kind {
	case asnPeople:
		r.Days[i].People++
	case asnFarm:
		r.Days[i].Farm++
	case asnEarly:
		r.Days[i].Early++
	case asnStrong:
		r.Days[i].Strong++
	}
}

// pruneLocked drops the days outside the window ending today, and the
// records left with none.
func (s *asnRepStore) pruneLocked(today int64) {
	for a, r := range s.asns {
		k := 0
		for _, d := range r.Days {
			if d.Day > today-asnRepDays && d.Day <= today+1 {
				r.Days[k] = d
				k++
			}
		}
		r.Days = r.Days[:k]
		if k == 0 {
			delete(s.asns, a)
		}
	}
}

// evictLocked drops the ASN with the fewest outcomes in the window ending
// today (an old record is never kept over a current one). O(ASNs), once per
// new ASN past the cap; the cap is far above a node's distinct ASNs a week.
func (s *asnRepStore) evictLocked(today int64) {
	var low uint
	lowN := int64(-1)
	for a, r := range s.asns {
		p, f, e := s.totalsLocked(r, today)
		if t := p + f + e; lowN < 0 || t < lowN {
			low, lowN = a, t
		}
	}
	delete(s.asns, low)
}

// totals sums asn's days within the window ending today.
func (s *asnRepStore) totalsLocked(r *asnRec, today int64) (people, farm, early int64) {
	for _, d := range r.Days {
		if d.Day > today-asnRepDays && d.Day <= today {
			people += int64(d.People)
			farm += int64(d.Farm)
			early += int64(d.Early)
		}
	}
	return
}

// strongLocked sums the people with strong input within the window ending
// today.
func (s *asnRepStore) strongLocked(r *asnRec, today int64) (n int64) {
	for _, d := range r.Days {
		if d.Day > today-asnRepDays && d.Day <= today {
			n += int64(d.Strong)
		}
	}
	return
}

// The node's own suspect rule (shadow): at least asnSuspectMinFarm farm
// clients in the window and a farm share of at least asnSuspectShare.
const (
	asnSuspectMinFarm = 20
	asnSuspectShare   = 0.90
)

// suspect reports whether asn reads suspect by the node's own counts;
// known false when the node has no count for it.
func (s *asnRepStore) suspect(asn uint, now time.Time) (suspect, known bool) {
	if asn == 0 {
		return false, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.asns[asn]
	if r == nil {
		return false, true // seen by no outcome: not suspect
	}
	p, f, _ := s.totalsLocked(r, now.UTC().Unix()/86400)
	return f >= asnSuspectMinFarm && float64(f) >= asnSuspectShare*float64(p+f), true
}

// The segment arm's "clean" rule (vhost_segment.go): an ASN is spared only on
// its own evidence of people, at least asnCleanMinPeople people with STRONG
// input (strongInput) in the window and fewer farm than such people. Any
// input is not enough: on 2026-12-16/17 a farm of ~1,800 addresses, one solve
// each with one pointer event of no movement, made 80 foreign networks read
// clean on one node. A "person" is a client counted once a day, so one
// regular visitor can count on several days. No count, a thin one or a
// mixed one is not clean: the client is challenged as before, and its
// outcome then feeds the counts. A clean ASN's clients are spared by the
// segment arm and so solve less: its count can run out after 7 days, and it is
// challenged again until it has 5 new ones.
const asnCleanMinPeople = 5

// clean reports whether asn reads clean by the node's own counts.
func (s *asnRepStore) clean(asn uint, now time.Time) bool {
	if asn == 0 {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.asns[asn]
	if r == nil {
		return false
	}
	today := now.UTC().Unix() / 86400
	_, f, _ := s.totalsLocked(r, today)
	p := s.strongLocked(r, today)
	return p >= asnCleanMinPeople && f < p
}

// AsnRepRow is one ASN in the API answer.
type AsnRepRow struct {
	ASN     uint     `json:"asn"`
	Name    string   `json:"name,omitempty"`
	People  int64    `json:"people"`
	Strong  int64    `json:"people_strong"` // of them, with strong input (the clean rule's)
	Farm    int64    `json:"farm"`
	Early   int64    `json:"early"` // bad token / PoW verify_rejects, outside the share
	Share   float64  `json:"farm_share"`
	Suspect bool     `json:"suspect"`
	Days    []asnDay `json:"days"`
}

// list returns the ASNs with at least minFarm farm clients in the window
// (minFarm 0: every ASN with any outcome, an early-only one included, its
// share 0), most farm first (then most early), at most limit.
func (s *asnRepStore) list(now time.Time, minFarm int64, limit int) []AsnRepRow {
	today := now.UTC().Unix() / 86400
	s.mu.Lock()
	out := make([]AsnRepRow, 0, len(s.asns))
	for a, r := range s.asns {
		p, f, e := s.totalsLocked(r, today)
		if f < minFarm || p+f+e == 0 {
			continue
		}
		row := AsnRepRow{ASN: a, Name: r.Name, People: p, Strong: s.strongLocked(r, today), Farm: f, Early: e}
		if p+f > 0 {
			row.Share = float64(f) / float64(p+f)
		}
		for _, d := range r.Days {
			if d.Day > today-asnRepDays && d.Day <= today {
				row.Days = append(row.Days, d)
			}
		}
		row.Suspect = f >= asnSuspectMinFarm && row.Share >= asnSuspectShare
		out = append(out, row)
	}
	s.mu.Unlock()
	sort.Slice(out, func(i, j int) bool {
		if out[i].Farm != out[j].Farm {
			return out[i].Farm > out[j].Farm
		}
		if out[i].Early != out[j].Early {
			return out[i].Early > out[j].Early
		}
		return out[i].ASN < out[j].ASN
	})
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out
}

type asnRepFile struct {
	Version int                `json:"version"`
	Saved   time.Time          `json:"saved"`
	ASNs    map[string]*asnRec `json:"asns"`
}

// SaveAsnRep writes the store to AsnRepPath atomically. Before LoadAsnRep
// has run it saves nothing (a stop during the start must not overwrite the
// file the start has yet to read).
func SaveAsnRep() error {
	if !asnRep.loaded.Load() {
		return nil
	}
	now := time.Now().UTC()
	f := asnRepFile{Version: asnRepSaveVers, Saved: now, ASNs: map[string]*asnRec{}}
	asnRep.mu.Lock()
	asnRep.pruneLocked(now.Unix() / 86400)
	for a, r := range asnRep.asns {
		f.ASNs[strconv.FormatUint(uint64(a), 10)] = &asnRec{Name: r.Name, Days: append([]asnDay(nil), r.Days...)}
	}
	asnRep.mu.Unlock()
	b, err := json.Marshal(f)
	if err != nil {
		return err
	}
	return writeFileAtomic(AsnRepPath, ".asn_rep-*.json", b)
}

// LoadAsnRep reads AsnRepPath (start); a missing file is an empty store.
//
// A file that cannot be read (EIO, EACCES) leaves the store unloaded, so no
// save replaces it until the next start; a corrupt file or another version
// is logged and replaced by the first save.
func LoadAsnRep() (int, error) {
	removeStaleTemps(AsnRepPath, ".asn_rep-*.json")
	b, err := os.ReadFile(AsnRepPath)
	if os.IsNotExist(err) {
		asnRep.loaded.Store(true)
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	defer asnRep.loaded.Store(true)
	var f asnRepFile
	if err := json.Unmarshal(b, &f); err != nil {
		return 0, fmt.Errorf("asn_rep: %w", err)
	}
	if f.Version != asnRepSaveVers {
		return 0, fmt.Errorf("asn_rep version %d, want %d", f.Version, asnRepSaveVers)
	}
	m := make(map[uint]*asnRec, len(f.ASNs))
	for k, r := range f.ASNs {
		a, err := strconv.ParseUint(k, 10, 32)
		if err != nil || a == 0 || r == nil {
			continue
		}
		r.Days = mergeASNDays(r.Days, nil) // sorted, one entry a day, at most asnRepDays
		r.Name = cutUTF8(r.Name, asnRepNameMax)
		m[uint(a)] = r
		if len(m) >= asnRepMaxASNs {
			break
		}
	}
	asnRep.mu.Lock()
	// what the daemon counted before the load stays (merged per day)
	for a, r := range asnRep.asns {
		if old := m[a]; old != nil {
			old.Days = mergeASNDays(old.Days, r.Days)
			if r.Name != "" {
				old.Name = r.Name
			}
		} else {
			m[a] = r
		}
	}
	asnRep.asns = m
	asnRep.pruneLocked(time.Now().UTC().Unix() / 86400)
	n := len(asnRep.asns)
	asnRep.mu.Unlock()
	return n, nil
}

func mergeASNDays(a, b []asnDay) []asnDay {
	byDay := map[int64]*asnDay{}
	for _, d := range append(append([]asnDay(nil), a...), b...) {
		x := byDay[d.Day]
		if x == nil {
			x = &asnDay{Day: d.Day}
			byDay[d.Day] = x
		}
		x.People += d.People
		x.Farm += d.Farm
		x.Early += d.Early
		x.Strong += d.Strong
	}
	out := make([]asnDay, 0, len(byDay))
	for _, d := range byDay {
		out = append(out, *d)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Day < out[j].Day })
	if len(out) > asnRepDays {
		out = out[len(out)-asnRepDays:]
	}
	return out
}

// handleAsnRep is GET /api/v1/webdet/asn_rep[?min_farm=N&limit=N]: the
// node's per-ASN outcome counts. Admin/loopback only: the outcomes are of
// every tenant's clients.
func (e *Engine) handleAsnRep(w http.ResponseWriter, r *http.Request) {
	if !RequireAdmin(w, r) {
		return
	}
	q := r.URL.Query()
	minFarm, limit := int64(1), 500
	if v, err := strconv.ParseInt(strings.TrimSpace(q.Get("min_farm")), 10, 64); err == nil && v >= 0 {
		minFarm = v
	}
	if v, err := strconv.Atoi(strings.TrimSpace(q.Get("limit"))); err == nil && v > 0 {
		limit = min(v, 5000)
	}
	now := time.Now()
	writeJSON(w, http.StatusOK, map[string]any{
		"asns": asnRep.list(now, minFarm, limit),
		"rules": map[string]any{
			"window_days": asnRepDays, "people": "solved a challenge with real input (an upper bound)",
			"people_strong": "of them, with more than a token event (movement, or repeated touches or keys); the segment arm's clean rule reads these; counted since this node's upgrade (2026-12-22 or later)",
			"farm": "rejected at the ChallengeV2 humanity gate, or a web verify with no token or PoW (the page's script never ran; not relayed by a proxy)",
			"early": "a web verify with a bad token or PoW (a person can get one: an address change, a stale tab); outside farm_share", "unit": "a client (ipkey.Client) once per day",
			"suspect_min_farm": asnSuspectMinFarm, "suspect_share": asnSuspectShare,
		},
		"loaded": asnRep.loaded.Load(),
	})
}
