package takeover

// history.go — each login's history: the countries and the networks (ASNs)
// it came from, by distinct day, over HISTORY_DAYS (docs/account-takeover.md
// "The history"). It answers the one question a login is judged on: has this
// one been used from here before?
//
// It is keyed by whoever logs in: a system user (cPanel account, ssh user and
// FTP user of one name are one password, so one entry), or an FTP virtual
// user ("ftp:dev@example.gr"), or a WordPress site ("wp:shop.example.gr": the
// edge sees no user name). Places are kept per credential: what the
// password was used from, and apart from it what each ssh key was used from,
// or a deploy key run from a US build service would make the US a usual
// place of the account's password.
//
// Countries and ASNs are kept, never addresses. A day counts once however
// many logins it had. The store also holds the logs' read positions, saved
// together with the history built from them.

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"time"

	"cfm/internal/logging"
)

// HistoryPath is the store's file. A var so tests point it at a temp dir
// (CLAUDE.md §5: tests never touch CFM's live system paths).
var HistoryPath = "/var/lib/cfm/account_takeover.json"

const (
	historyVersion = 1
	// bounds: a flood of new accounts or networks must not grow the file
	// without end; the least recently seen goes first.
	maxAccounts       = 50000
	maxCountriesPerAc = 64
	maxASNsPerAc      = 64
	maxKeysPerAc      = 64
	// maxDaysKept bounds a day list whatever HISTORY_DAYS says
	maxDaysKept = 400
)

// dayNum is a time's day number (UTC).
func dayNum(t time.Time) int32 { return int32(t.UTC().Unix() / 86400) }

// seen is one country or ASN of one account: the days it was seen on, as
// day numbers (days since 1970-01-01 UTC), sorted, at most HISTORY_DAYS of
// them (prune drops the older).
type seen struct {
	Days []int32 `json:"d"`
	// Since: when it was first learned (unix); a place is known only once it
	// is settle old (ripe)
	Since int64 `json:"s,omitempty"`
}

// settle: a place learned this recently is not known yet. A thief's first
// session may well be a quiet one: it must not make the next, an hour later,
// come from a usual place. By the next day an owner's trip is known.
const settle = 24 * time.Hour

func (s *seen) ripe(at time.Time) bool { return at.Sub(time.Unix(s.Since, 0)) >= settle }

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

// account is one login's history: the days it was used on (any place, any
// credential), the places its password was used from, and each ssh key's.
type account struct {
	seen
	CC   map[string]*seen   `json:"cc,omitempty"`
	ASN  map[string]*seen   `json:"asn,omitempty"`  // "AS<n>"
	Keys map[string]*keyUse `json:"keys,omitempty"` // by fingerprint
}

// keyUse is where one ssh key logged in from.
type keyUse struct {
	seen
	CC map[string]*seen `json:"cc,omitempty"`
}

// row is one detection_history row.
type row struct {
	Severity string    `json:"sev"`
	Key      string    `json:"key"`
	Message  string    `json:"msg"`
	When     time.Time `json:"when"`
}

// incident is a published finding: one per account and place, so a thief
// seen on cPanel, webmail and ssh, from however many addresses, is one alert,
// sent again only when worse. A place that became a finding is never learned,
// so an owner behind a foreign VPN would otherwise alert at every address
// the VPN gives them (earth, Dec 2026: 7 times in 4 weeks).
type incident struct {
	First   int64  `json:"first"` // published
	At      int64  `json:"at"`    // last seen
	Sev     string `json:"sev"`
	Account string `json:"account"`
	CC      string `json:"cc,omitempty"`
}

const (
	// incidentQuiet: seen again within this long of the last time, and no
	// worse, it is not published again (as mail_hijack's hijackQuiet).
	incidentQuiet = 7 * 24 * time.Hour
	// incidentMax: however often it is seen, it is news again after this.
	incidentMax = 30 * 24 * time.Hour
)

// exemptKeep: longer than a cPanel session goes on unused.
const exemptKeep = 7 * 24 * time.Hour

func (in incident) fresh(now time.Time) bool {
	return now.Sub(time.Unix(in.At, 0)) <= incidentQuiet && now.Sub(time.Unix(in.First, 0)) <= incidentMax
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
	// Published: the findings still fresh, by key (incidentKey)
	Published map[string]incident `json:"published,omitempty"`
	// FirstKey: when the first ssh key login was seen (unix); keys are only
	// learned for LEARN_DAYS after it
	FirstKey int64 `json:"first_key,omitempty"`
	// Exempt: "token|user" of the sessions root opened from WHM, with their
	// last use: a session outlives its place in memory
	Exempt map[string]int64 `json:"exempt,omitempty"`
	// Open: the sessions from a new place still open at the save, and what a
	// restart needs to go on with them: the uploads' facts not matched yet,
	// and who opened the sessions WHM handed over
	Open    []*session          `json:"open,omitempty"`
	Uploads map[string][]upload `json:"uploads,omitempty"`
	Links   []sessionNew        `json:"links,omitempty"`
	// Rows: detection_history rows the store has not taken yet
	Rows []row `json:"rows,omitempty"`
	// CPanel: cPanel's history was built (its archives and access_log read)
	CPanel bool `json:"cpanel,omitempty"`
	dirty  bool
}

func newHistory(now time.Time) *history {
	return &history{Version: historyVersion, Since: now, Accounts: map[string]*account{}, Pos: map[string]filePos{}, Published: map[string]incident{}, Exempt: map[string]int64{}}
}

// loadHistory reads the store. ok=false is a node without one: a new store,
// covering nothing yet. An error is a store that is there and could not be
// read (try again later); one that does not parse is moved aside, never
// overwritten: the ssh and FTP history cannot be built again.
func loadHistory(path string, now time.Time) (h *history, ok bool, err error) {
	raw, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return newHistory(now), false, nil
	}
	if err != nil {
		return nil, false, err
	}
	h = &history{}
	if uerr := json.Unmarshal(raw, h); uerr != nil || h.Version != historyVersion || h.Accounts == nil {
		aside := fmt.Sprintf("%s.bad-%d", path, now.Unix())
		if err := os.Rename(path, aside); err != nil {
			return nil, false, fmt.Errorf("unreadable, and not moved aside: %w", err)
		}
		logging.Logf("[account_takeover] %s cannot be read (%v, version %d): kept as %s, starting over", path, uerr, h.Version, aside)
		return newHistory(now), false, nil
	}
	if h.Pos == nil {
		h.Pos = map[string]filePos{}
	}
	if h.Exempt == nil {
		h.Exempt = map[string]int64{}
	}
	if h.Published == nil {
		h.Published = map[string]incident{}
	}
	for _, a := range h.Accounts {
		if a.CC == nil {
			a.CC = map[string]*seen{}
		}
		if a.ASN == nil {
			a.ASN = map[string]*seen{}
		}
		for _, k := range a.Keys {
			if k.CC == nil {
				k.CC = map[string]*seen{}
			}
		}
	}
	return h, true, nil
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
	tmp, err := os.CreateTemp(filepath.Dir(path), ".account_takeover-*.tmp")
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
	if err := tmp.Sync(); err != nil { // a power cut must not leave an empty store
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

// learn records one day of use of acct from a place, with its password (key
// "") or with an ssh key. An unknown country or ASN ("", 0) still counts the
// day.
func (h *history) learn(acct, key, cc string, asn uint, at time.Time) {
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
	if key != "" {
		k := a.Keys[key]
		if k == nil {
			if a.Keys == nil {
				a.Keys = map[string]*keyUse{}
			}
			if len(a.Keys) >= maxKeysPerAc {
				oldest := ""
				for x, o := range a.Keys {
					if oldest == "" || o.last() < a.Keys[oldest].last() {
						oldest = x
					}
				}
				delete(a.Keys, oldest)
			}
			k = &keyUse{seen: seen{Since: at.Unix()}, CC: map[string]*seen{}}
			a.Keys[key] = k
		}
		changed = k.add(day) || changed
		if cc != "" {
			changed = touch(k.CC, cc, at, maxCountriesPerAc) || changed
		}
	} else {
		if cc != "" {
			changed = touch(a.CC, cc, at, maxCountriesPerAc) || changed
		}
		if asn != 0 {
			changed = touch(a.ASN, asnKey(asn), at, maxASNsPerAc) || changed
		}
	}
	if changed {
		h.dirty = true
	}
}

func touch(m map[string]*seen, k string, at time.Time, max int) bool {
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
		s = &seen{Since: at.Unix()}
		m[k] = s
	}
	if t := at.Unix(); t < s.Since {
		s.Since = t
	}
	return s.add(dayNum(at))
}

// forget takes back what a finding's country was learned from: at the
// session's start it was not known, so all of it came since.
func (h *history) forget(acct, key, cc string) {
	a := h.Accounts[acct]
	if a == nil {
		return
	}
	if key == "" {
		delete(a.CC, cc)
	} else if k := a.Keys[key]; k != nil {
		delete(k.CC, cc)
		if len(k.CC) == 0 {
			delete(a.Keys, key)
		}
	}
	h.dirty = true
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
	for k, in := range h.Published {
		if !in.fresh(now) {
			delete(h.Published, k)
			h.dirty = true
		}
	}
	for k, at := range h.Exempt {
		if now.Sub(time.Unix(at, 0)) > exemptKeep {
			delete(h.Exempt, k)
			h.dirty = true
		}
	}
	// Nothing seen for a month before now: the node was off that long, or
	// its clock is wrong. Forgetting can wait until logins come again.
	newest := int32(0)
	for _, a := range h.Accounts {
		newest = max(newest, a.last())
	}
	if dayNum(now)-newest > 31 {
		return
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
		maps := []map[string]*seen{a.CC, a.ASN}
		for x, k := range a.Keys {
			k.dropBefore(cut)
			if len(k.Days) == 0 {
				delete(a.Keys, x)
				continue
			}
			maps = append(maps, k.CC)
		}
		for _, m := range maps {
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

// view is what a login is judged against: a copy of its history as it stood
// when the session started.
type view struct {
	PwDays  int            // days the password was used from a known country
	AnyDays int            // the same, an ssh key's included
	CCDays  map[string]int // the password's countries, with their days
	ASNs    map[string]int // the password's networks
	KeyCC   map[string]int // the ssh keys' countries (the most days of any key)
	Keys    map[string]bool
}

// view is acct's history as known at at: what was learned within settle of it
// does not count yet.
func (h *history) view(acct string, at time.Time) view {
	v := view{CCDays: map[string]int{}, ASNs: map[string]int{}, KeyCC: map[string]int{}, Keys: map[string]bool{}}
	a := h.Accounts[acct]
	if a == nil {
		return v
	}
	days := map[int32]bool{}
	for cc, s := range a.CC {
		if !s.ripe(at) {
			continue
		}
		v.CCDays[cc] = len(s.Days)
		for _, d := range s.Days {
			days[d] = true
		}
	}
	v.PwDays = len(days)
	for k, s := range a.ASN {
		if s.ripe(at) {
			v.ASNs[k] = len(s.Days)
		}
	}
	for f, k := range a.Keys {
		if k.ripe(at) {
			v.Keys[f] = true
		}
		for cc, s := range k.CC {
			if !s.ripe(at) {
				continue
			}
			v.KeyCC[cc] = max(v.KeyCC[cc], len(s.Days))
			for _, d := range s.Days {
				days[d] = true
			}
		}
	}
	v.AnyDays = len(days)
	return v
}

// merge adds another login's history: an FTP virtual user is judged against
// its own places and its owner's.
func (v view) merge(o view) view {
	v.PwDays, v.AnyDays = max(v.PwDays, o.PwDays), max(v.AnyDays, o.AnyDays)
	for cc, d := range o.CCDays {
		v.CCDays[cc] = max(v.CCDays[cc], d)
	}
	for cc, d := range o.KeyCC {
		v.KeyCC[cc] = max(v.KeyCC[cc], d)
	}
	return v
}

// ownPlaces reports a login judged against the password's places alone: any
// cPanel session, and an ssh or FTP password used on minDays days or more.
// One used less (root, who logs in with keys, and once with a password) has
// no usual place of its own: the keys' count too, or it would not be judged.
func (v view) ownPlaces(cred string, cpanel bool, minDays int) bool {
	return cred == "" && (cpanel || v.PwDays >= minDays)
}

// places are the countries a login with cred is judged against: the
// password's (ownPlaces), else the password's and any key's.
func (v view) places(cred string, cpanel bool, minDays int) map[string]int {
	if v.ownPlaces(cred, cpanel, minDays) {
		return v.CCDays
	}
	out := map[string]int{}
	for cc, d := range v.CCDays {
		out[cc] = d
	}
	for cc, d := range v.KeyCC {
		out[cc] = max(out[cc], d)
	}
	return out
}

// days are the login days behind places: a login used on fewer than
// MIN_HISTORY_DAYS of them has no usual place yet.
func (v view) days(cred string, cpanel bool, minDays int) int {
	if v.ownPlaces(cred, cpanel, minDays) {
		return v.PwDays
	}
	return v.AnyDays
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
