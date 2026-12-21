package paneltakeover

// history.go — each cPanel account's login history: the countries and the
// networks (ASNs) it logged in from, by distinct day, over HISTORY_DAYS
// (docs/panel-takeover.md "The history"). It answers the one question a
// session is judged on: has this account been used from here before?
//
// Countries and ASNs are kept, never addresses: a home connection changes
// address every few days, its country and network do not. A day counts once
// however many sessions it had. The store also holds the logs' read
// positions, so a restart resumes where the last save left off, and the
// history and the positions it was built from are always saved together.

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"time"
)

// HistoryPath is the store's file. A var so tests point it at a temp dir
// (CLAUDE.md §5: tests never touch CFM's live system paths).
var HistoryPath = "/var/lib/cfm/panel_takeover.json"

const (
	historyVersion = 1
	// bounds: a flood of new accounts or networks must not grow the file
	// without end; the least recently seen goes first.
	maxAccounts       = 50000
	maxCountriesPerAc = 64
	maxASNsPerAc      = 64
	// maxDaysKept bounds a day list whatever HISTORY_DAYS says
	maxDaysKept = 400
	dayLayout   = "2006-01-02"
)

// dayNum is a time's day number (UTC).
func dayNum(t time.Time) int32 { return int32(t.UTC().Unix() / 86400) }

// seen is one country or ASN of one account: the days it was seen on, as
// day numbers (days since 1970-01-01 UTC), sorted, at most HISTORY_DAYS of
// them (prune drops the older).
type seen struct {
	Days []int32 `json:"d"`
}

func (s *seen) last() int32 {
	if len(s.Days) == 0 {
		return 0
	}
	return s.Days[len(s.Days)-1]
}

// add records day once, in order; false when it was there.
func (s *seen) add(day int32) bool {
	i := sort.Search(len(s.Days), func(i int) bool { return s.Days[i] >= day })
	if i < len(s.Days) && s.Days[i] == day {
		return false
	}
	if len(s.Days) >= maxDaysKept {
		if i == 0 {
			return false // older than everything kept
		}
		s.Days = s.Days[1:]
		i--
	}
	s.Days = append(s.Days, 0)
	copy(s.Days[i+1:], s.Days[i:])
	s.Days[i] = day
	return true
}

// dropBefore forgets the days before cut.
func (s *seen) dropBefore(cut int32) bool {
	i := sort.Search(len(s.Days), func(i int) bool { return s.Days[i] >= cut })
	if i == 0 {
		return false
	}
	s.Days = append(s.Days[:0], s.Days[i:]...)
	return true
}

// account is one account's history: the days it logged in on (any place),
// and per country and per ASN the days it logged in from there.
type account struct {
	seen
	CC  map[string]*seen `json:"cc,omitempty"`
	ASN map[string]*seen `json:"asn,omitempty"` // "AS<n>"
}

// filePos is a log's read position.
type filePos struct {
	Inode  uint64 `json:"inode"`
	Offset uint64 `json:"offset"`
}

// history is the whole store.
type history struct {
	Version  int                 `json:"version"`
	Since    time.Time           `json:"since"`    // what it covers: nothing before
	SavedAt  time.Time           `json:"saved_at"` // the last save
	Accounts map[string]*account `json:"accounts"`
	Pos      map[string]filePos  `json:"pos,omitempty"`
	// Published: the findings' keys, with when (unix), for publishedKeep: a
	// restart (or a config change rebuilding the detector) inside a
	// session's window must not publish it again
	Published map[string]int64 `json:"published,omitempty"`
	dirty     bool
}

const publishedKeep = 48 * time.Hour

func newHistory(now time.Time) *history {
	return &history{Version: historyVersion, Since: now, Accounts: map[string]*account{}, Pos: map[string]filePos{}, Published: map[string]int64{}}
}

// loadHistory reads the store; ok=false when there is none or it cannot be
// read (a new store then covers nothing yet).
func loadHistory(path string, now time.Time) (*history, bool) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return newHistory(now), false
	}
	var h history
	if json.Unmarshal(raw, &h) != nil || h.Version != historyVersion || h.Accounts == nil || h.Since.IsZero() || h.Since.After(now.Add(time.Hour)) {
		return newHistory(now), false
	}
	if h.Pos == nil {
		h.Pos = map[string]filePos{}
	}
	if h.Published == nil {
		h.Published = map[string]int64{}
	}
	for _, a := range h.Accounts {
		if a.CC == nil {
			a.CC = map[string]*seen{}
		}
		if a.ASN == nil {
			a.ASN = map[string]*seen{}
		}
	}
	return &h, true
}

// save writes the store atomically (0600: it says where every account logs
// in from).
func (h *history) save(path string, now time.Time) error {
	h.SavedAt = now
	raw, err := json.Marshal(h)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".panel_takeover-*.tmp")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if _, err := tmp.Write(raw); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(name, path); err != nil {
		return err
	}
	h.dirty = false
	return nil
}

func asnKey(asn uint) string { return fmt.Sprintf("AS%d", asn) }

// learn records one day of use of acct from a place. An unknown country or
// ASN ("", 0) still counts the day.
func (h *history) learn(acct, cc string, asn uint, at time.Time) {
	if acct == "" {
		return
	}
	day := dayNum(at)
	a := h.Accounts[acct]
	if a == nil {
		if len(h.Accounts) >= maxAccounts {
			h.evictAccount()
		}
		a = &account{CC: map[string]*seen{}, ASN: map[string]*seen{}}
		h.Accounts[acct] = a
	}
	changed := a.add(day)
	if cc != "" {
		changed = touch(a.CC, cc, day, maxCountriesPerAc) || changed
	}
	if asn != 0 {
		changed = touch(a.ASN, asnKey(asn), day, maxASNsPerAc) || changed
	}
	if changed {
		h.dirty = true
	}
}

func touch(m map[string]*seen, k string, day int32, max int) bool {
	s := m[k]
	if s == nil {
		if len(m) >= max {
			oldest := ""
			for x, o := range m {
				if oldest == "" || o.last() < m[oldest].last() {
					oldest = x
				}
			}
			delete(m, oldest)
		}
		s = &seen{}
		m[k] = s
	}
	return s.add(day)
}

func (h *history) evictAccount() {
	oldest := ""
	for k, a := range h.Accounts {
		if oldest == "" || a.last() < h.Accounts[oldest].last() {
			oldest = k
		}
	}
	delete(h.Accounts, oldest)
}

// prune forgets the days more than keepDays ago, and what has none left.
func (h *history) prune(now time.Time, keepDays int) {
	if keepDays <= 0 {
		return
	}
	for k, at := range h.Published {
		if now.Sub(time.Unix(at, 0)) > publishedKeep {
			delete(h.Published, k)
			h.dirty = true
		}
	}
	cut := dayNum(now) - int32(keepDays)
	for k, a := range h.Accounts {
		if a.dropBefore(cut) {
			h.dirty = true
		}
		if len(a.Days) == 0 {
			delete(h.Accounts, k)
			continue
		}
		for _, m := range []map[string]*seen{a.CC, a.ASN} {
			for x, s := range m {
				if s.dropBefore(cut) {
					h.dirty = true
				}
				if len(s.Days) == 0 {
					delete(m, x)
				}
			}
		}
	}
}

// view is what a session is judged against: a copy of the account's history
// as it stood when the session started.
type view struct {
	Days      int
	Countries []string // sorted, each with its days in CCDays
	CCDays    map[string]int
	ASNs      map[string]int
}

func (h *history) view(acct string) view {
	v := view{CCDays: map[string]int{}, ASNs: map[string]int{}}
	a := h.Accounts[acct]
	if a == nil {
		return v
	}
	v.Days = len(a.Days)
	for cc, s := range a.CC {
		v.Countries = append(v.Countries, cc)
		v.CCDays[cc] = len(s.Days)
	}
	sort.Strings(v.Countries)
	for k, s := range a.ASN {
		v.ASNs[k] = len(s.Days)
	}
	return v
}

// singleASN names the account's one network when every login it remembers
// came from it, on at least minDays days; "" otherwise.
func (v view) singleASN(minDays int) string {
	if minDays <= 0 || len(v.ASNs) != 1 {
		return ""
	}
	for k, d := range v.ASNs {
		if d >= minDays {
			return k
		}
	}
	return ""
}
