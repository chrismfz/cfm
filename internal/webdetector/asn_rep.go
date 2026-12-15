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

// ASN reputation, per node (2026-12-15, SHADOW: scored by nothing).
//
// Per ASN and per UTC day, the last asnRepDays days: the clients that solved
// a challenge with real input (people: an upper bound, a farm can fake
// input) and the clients rejected at the ChallengeV2 humanity gate (farm),
// each client (ipkey.Client) counted once a day. The fleet replay of 12-15
// (8 nodes, 3 days: 1,954 people, 12,212 farm clients with an ASN) found a
// list of ASNs at >= 90 % farm on >= 2 nodes covering 90 % of the farm and
// 112 people (9 GR/CY): docs/challenge-arming.md P10.
//
// What reads it:
//   - GET /api/v1/webdet/asn_rep (MCP asn_reputation), admin only: the
//     counts, for cfm-web's fleet ASN Reputation page to merge;
//   - seg= on the solve / reject lines under a vhost arm
//     (challenge_seg_shadow.go): the node's own suspect list.
//
// An ASN is a population, never one client: nothing arms on it. A
// verify_reject (a failed PoW or token) carries no geo and is not counted.

const (
	asnRepDays     = 7
	asnRepMaxASNs  = 20000  // distinct ASNs kept (the least seen dropped first)
	asnRepMaxSeen  = 400000 // per-day dedupe entries; past it a client may count twice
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
}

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
}

var asnRep = &asnRepStore{asns: map[uint]*asnRec{}, seen: map[string]struct{}{}}

// note books one outcome: people (a solve with real input) or farm (a
// humanity reject), once per client and day.
func (s *asnRepStore) note(asn uint, name, ip string, people bool, at time.Time) {
	if asn == 0 || ip == "" {
		return
	}
	day := at.UTC().Unix() / 86400
	kind := "f"
	if people {
		kind = "p"
	}
	key := kind + strconv.FormatUint(uint64(asn), 10) + "|" + ipkey.Client(ip)
	s.mu.Lock()
	defer s.mu.Unlock()
	if day != s.seenDay {
		if day < s.seenDay {
			return // a line from before the day the store has moved past
		}
		s.seenDay, s.seen = day, map[string]struct{}{}
	}
	if _, dup := s.seen[key]; dup {
		return
	}
	if len(s.seen) < asnRepMaxSeen {
		s.seen[key] = struct{}{}
	}
	r := s.asns[asn]
	if r == nil {
		if len(s.asns) >= asnRepMaxASNs {
			s.evictLocked()
		}
		r = &asnRec{}
		s.asns[asn] = r
	}
	if name != "" {
		r.Name = cutUTF8(name, asnRepNameMax)
	}
	n := len(r.Days)
	if n == 0 || r.Days[n-1].Day != day {
		r.Days = append(r.Days, asnDay{Day: day})
		if len(r.Days) > asnRepDays {
			r.Days = append([]asnDay(nil), r.Days[len(r.Days)-asnRepDays:]...)
		}
		n = len(r.Days)
	}
	if people {
		r.Days[n-1].People++
	} else {
		r.Days[n-1].Farm++
	}
}

// evictLocked drops the ASN with the fewest outcomes in the window.
func (s *asnRepStore) evictLocked() {
	var low uint
	lowN := int64(-1)
	for a, r := range s.asns {
		var t int64
		for _, d := range r.Days {
			t += int64(d.People) + int64(d.Farm)
		}
		if lowN < 0 || t < lowN {
			low, lowN = a, t
		}
	}
	delete(s.asns, low)
}

// totals sums asn's days within the window ending today.
func (s *asnRepStore) totalsLocked(r *asnRec, today int64) (people, farm int64) {
	for _, d := range r.Days {
		if d.Day > today-asnRepDays {
			people += int64(d.People)
			farm += int64(d.Farm)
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
	p, f := s.totalsLocked(r, now.UTC().Unix()/86400)
	return f >= asnSuspectMinFarm && float64(f) >= asnSuspectShare*float64(p+f), true
}

// AsnRepRow is one ASN in the API answer.
type AsnRepRow struct {
	ASN     uint     `json:"asn"`
	Name    string   `json:"name,omitempty"`
	People  int64    `json:"people"`
	Farm    int64    `json:"farm"`
	Share   float64  `json:"farm_share"`
	Suspect bool     `json:"suspect"`
	Days    []asnDay `json:"days"`
}

// list returns the ASNs with at least minFarm farm clients in the window,
// most farm first, at most limit.
func (s *asnRepStore) list(now time.Time, minFarm int64, limit int) []AsnRepRow {
	today := now.UTC().Unix() / 86400
	s.mu.Lock()
	out := make([]AsnRepRow, 0, len(s.asns))
	for a, r := range s.asns {
		p, f := s.totalsLocked(r, today)
		if f < minFarm || p+f == 0 {
			continue
		}
		row := AsnRepRow{ASN: a, Name: r.Name, People: p, Farm: f,
			Share: float64(f) / float64(p+f), Days: append([]asnDay(nil), r.Days...)}
		row.Suspect = f >= asnSuspectMinFarm && row.Share >= asnSuspectShare
		out = append(out, row)
	}
	s.mu.Unlock()
	sort.Slice(out, func(i, j int) bool {
		if out[i].Farm != out[j].Farm {
			return out[i].Farm > out[j].Farm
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
	f := asnRepFile{Version: asnRepSaveVers, Saved: time.Now().UTC(), ASNs: map[string]*asnRec{}}
	asnRep.mu.Lock()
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
func LoadAsnRep() (int, error) {
	defer asnRep.loaded.Store(true)
	removeStaleTemps(AsnRepPath, ".asn_rep-*.json")
	b, err := os.ReadFile(AsnRepPath)
	if os.IsNotExist(err) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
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
		if len(r.Days) > asnRepDays {
			r.Days = r.Days[len(r.Days)-asnRepDays:]
		}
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
	asnRep.mu.Unlock()
	return len(m), nil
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
			"farm": "rejected at the ChallengeV2 humanity gate", "unit": "a client (ipkey.Client) once per day",
			"suspect_min_farm": asnSuspectMinFarm, "suspect_share": asnSuspectShare,
		},
		"loaded": asnRep.loaded.Load(),
	})
}
