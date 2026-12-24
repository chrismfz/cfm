package mailtraffic

// abuse_sources.go — each mailbox's login sources over a week, for the
// "logged in once each from many countries" hijack (docs/mail-abuse.md
// "One login each, from many countries").
//
// A stolen password used from a proxy pool logs in once per address, about
// once an hour, each address in another country, and never comes back. The
// owner's devices come back. So a mailbox's HOME is the countries of the
// sources that logged in twice or more within sourcesKeep; logins from
// awayMinCountries countries outside it, each from an address seen only once,
// within awayWindow, are no trip and no VPN.
//
// Measured on 8 nodes (13–19 Dec 2026, one week of logs, ~1 975 mailboxes):
// no ordinary mailbox reached 2 such countries in a day but one (3, a
// Gmail-fetched mailbox with one-shot logins from ID, DE, US, RS and CN that
// looks stolen itself); the known hijacks read 8 (earth, apostolos@ — a
// proxy pool reading only), 18 (rigel, info@areyoukiding.gr) and 3–4
// (orion, vassiliszoulias.com). Session shape was measured and is NOT a
// tell: 12 622 sessions closed after UID SEARCH on earth in one day, from
// ordinary mailboxes.

import (
	"encoding/json"
	"os"
	"sort"
	"time"
)

const (
	// sourcesKeep: how long a source is remembered after its last login; a
	// home address that logs in once a week still comes back within it.
	sourcesKeep = 7 * 24 * time.Hour
	// awayWindow / awayMinCountries: one-shot logins from this many
	// countries outside the mailbox's home within this long.
	awayWindow       = 24 * time.Hour
	awayMinCountries = 4
	// maxUserSources bounds one mailbox's memory (a proxy pool has more
	// addresses than this; the oldest go first).
	maxUserSources = 256
)

// srcSeen is one source of one mailbox.
type srcSeen struct {
	N    int       `json:"n"`  // logins (a session, or a message submitted) since remembered
	Last time.Time `json:"at"` // the latest
	CC   string    `json:"cc"`
	Via  uint8     `json:"via,omitempty"` // bit i: authVias[i]
	// Roam: a satellite or travel-eSIM network. It can be a home (the owner's
	// Starlink), never one of the foreign countries.
	Roam bool `json:"roam,omitempty"`
}

// sourceBook is every mailbox's sources. Since: what it covers (a new book
// covers nothing before it; a saved one survives a restart). The caller
// holds the tracker lock.
type sourceBook struct {
	Since time.Time                      `json:"since"`
	Users map[string]map[string]*srcSeen `json:"users"`
	path  string
	dirty bool
}

func newSourceBook(path string, now time.Time) *sourceBook {
	b := &sourceBook{Since: now, Users: map[string]map[string]*srcSeen{}, path: path}
	if path == "" {
		return b
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return b
	}
	var saved sourceBook
	if json.Unmarshal(raw, &saved) != nil || saved.Users == nil || saved.Since.IsZero() || saved.Since.After(now) {
		return b // unreadable: start over, covering nothing yet
	}
	saved.path = path
	return &saved
}

// add records one login of user from a source (sourceOf's answer); one
// with no country (a fetcher, a gateway) is not a place and is not kept. roam: a
// satellite or travel-eSIM network (logingeo.RoamingASN).
func (b *sourceBook) add(user, src, cc, via string, roam bool, at time.Time) {
	if src == "" || cc == "" {
		return
	}
	m := b.Users[user]
	if m == nil {
		if len(b.Users) >= maxTrackedUsers {
			return
		}
		m = map[string]*srcSeen{}
		b.Users[user] = m
	}
	s := m[src]
	if s == nil {
		if len(m) >= maxUserSources {
			oldest, at0 := "", time.Time{}
			for k, o := range m {
				if oldest == "" || o.Last.Before(at0) {
					oldest, at0 = k, o.Last
				}
			}
			delete(m, oldest)
		}
		s = &srcSeen{CC: cc}
		m[src] = s
	}
	s.Roam = roam
	s.N++
	if at.After(s.Last) {
		s.Last = at
	}
	if i := viaIndex(via); i >= 0 {
		s.Via |= 1 << i
	}
	b.dirty = true
}

func (b *sourceBook) prune(now time.Time) {
	for u, m := range b.Users {
		for k, s := range m {
			if now.Sub(s.Last) > sourcesKeep {
				delete(m, k)
				b.dirty = true
			}
		}
		if len(m) == 0 {
			delete(b.Users, u)
		}
	}
}

// awayFrom is what the rule saw for one mailbox.
type awayFrom struct {
	countries []string // sorted
	sources   int
	vias      []string
}

// away lists the mailboxes logged in, within awayWindow, from
// awayMinCountries countries outside their home, each from a source seen
// once. Nothing until the book covers awayWindow: before that the home is not
// known (a restart without the saved book, or a new node).
func (b *sourceBook) away(now time.Time) map[string]awayFrom {
	out := map[string]awayFrom{}
	if now.Sub(b.Since) < awayWindow {
		return out
	}
	for u, m := range b.Users {
		home := map[string]bool{}
		for _, s := range m {
			if s.N >= 2 {
				home[s.CC] = true
			}
		}
		ccs, vias := map[string]bool{}, map[string]bool{}
		n := 0
		for _, s := range m {
			if s.N != 1 || s.Roam || home[s.CC] || now.Sub(s.Last) > awayWindow || s.Last.After(now) {
				continue
			}
			ccs[s.CC] = true
			n++
			for i, v := range authVias {
				if s.Via&(1<<i) != 0 {
					vias[v] = true
				}
			}
		}
		if len(ccs) >= awayMinCountries {
			out[u] = awayFrom{countries: sortedKeys(ccs), sources: n, vias: sortedKeys(vias)}
		}
	}
	return out
}

// save writes the book when it changed (the mail-abuse check, every 5 min).
func (b *sourceBook) save() {
	if b.path == "" || !b.dirty {
		return
	}
	if writeState(b.path, b) {
		b.dirty = false
	}
}

func sortedAway(a map[string]awayFrom) []string {
	us := make([]string, 0, len(a))
	for u := range a {
		us = append(us, u)
	}
	sort.Strings(us)
	return us
}
