package webdetector

// What the Site Cache gave each site, for 30 days (cfm-edge NATIVE-CACHE.md, S4): per tier, people and bots
// apart, how many requests got a copy, the bytes and the site's time that saved, why a page
// was not asked of the cache, the names of the cookies that kept pages out
// (site_cache_cookies.go), and how often the owner's saves emptied it.
//
// Counted from the ingest lines (cfm-edge's line), as the live totals are (site_cache_stats.go). Counts only: nothing decides from them, and no address or URL is
// kept. "People" are the browsers volUAExcluded leaves: a bot that says it is a browser counts as one.

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"cfm/internal/logging"
)

// SiteCacheHistoryPath is the snapshot (a var so the tests point it at a temp dir).
var SiteCacheHistoryPath = "/var/lib/cfm/site_cache_history.json.gz"

// SiteCacheHistorySaveEvery is the periodic save (cmd/cfm).
const SiteCacheHistorySaveEvery = 5 * time.Minute

const (
	siteCacheHistHours   = 48
	siteCacheHistDays    = 30
	siteCacheHistWhys    = 24 // reasons a bucket names; the rest are "other"
	siteCacheHistVersion = 1
)

// SiteCacheCounts is one kind of visitor's.
type SiteCacheCounts struct {
	Copy    int `json:"copy"`             // a copy that was good
	Old     int `json:"old,omitempty"`    // an old copy, while a new one was fetched
	Fetched int `json:"fetched"`          // the site answered, and the cache was asked
	Passed  int `json:"passed,omitempty"` // a page the cache was not asked for (see Why)
	Parts   int `json:"parts,omitempty"`  // of Passed: no whole page (siteCacheNoPage)
}

func (c *SiteCacheCounts) add(o SiteCacheCounts) {
	c.Copy += o.Copy
	c.Old += o.Old
	c.Fetched += o.Fetched
	c.Passed += o.Passed
	c.Parts += o.Parts
}

// SiteCacheTierHist is one tier's.
type SiteCacheTierHist struct {
	People SiteCacheCounts `json:"people"`
	Bots   SiteCacheCounts `json:"bots"`
	// Bytes the copies held, FetchMS / FetchN the time the site took for what
	// was fetched.
	Bytes   int64          `json:"bytes,omitempty"`
	FetchMS int64          `json:"fetch_ms,omitempty"`
	FetchN  int            `json:"fetch_n,omitempty"`
	Why     map[string]int `json:"why,omitempty"`
}

func (t *SiteCacheTierHist) add(o SiteCacheTierHist) {
	t.People.add(o.People)
	t.Bots.add(o.Bots)
	t.Bytes += o.Bytes
	t.FetchMS += o.FetchMS
	t.FetchN += o.FetchN
	for w, n := range o.Why {
		t.why(w, n)
	}
}

func (t *SiteCacheTierHist) why(w string, n int) {
	if t.Why == nil {
		t.Why = map[string]int{}
	}
	if _, ok := t.Why[w]; !ok && len(t.Why) >= siteCacheHistWhys {
		w = "other"
	}
	t.Why[w] += n
}

func (t *SiteCacheTierHist) copies() int {
	return t.People.Copy + t.People.Old + t.Bots.Copy + t.Bots.Old
}

type siteCacheBucket struct {
	Pages  SiteCacheTierHist `json:"pages"`
	Static SiteCacheTierHist `json:"static"`
	Purges int               `json:"purges,omitempty"` // by the owner's saves
	// Cookies that kept pages out, by siteCacheCookieKey (site_cache_cookies.go).
	Cookies map[string]int `json:"cookies,omitempty"`
	// Opened: the whole pages people opened, each in one place (site_cache_advice.go); an hour's only.
	Opened *siteCacheOpened `json:"opened,omitempty"`
}

func (b *siteCacheBucket) add(o *siteCacheBucket) {
	b.Pages.add(o.Pages)
	b.Static.add(o.Static)
	b.Purges += o.Purges
	for k, n := range o.Cookies { // (into a reading's sum: every name)
		if b.Cookies == nil {
			b.Cookies = map[string]int{}
		}
		b.Cookies[k] += n
	}
}

// siteCacheSiteHist: by the hour (Unix hours) and by the day (Unix days, UTC).
type siteCacheSiteHist struct {
	Hours map[int64]*siteCacheBucket `json:"hours"`
	Days  map[int64]*siteCacheBucket `json:"days"`
	// Asked: the last day (Unix, UTC) of any request for the site, whatever became of it.
	Asked int64 `json:"asked,omitempty"`
}

type siteCacheHistStore struct {
	mu     sync.Mutex
	sites  map[string]*siteCacheSiteHist
	since  int64          // the hour from which on Opened was counted
	days   map[int64]bool // the days on which Asked was kept: a node that counted nothing knows nothing
	pruned int64          // the hour of the last prune
	loaded bool
}

// (package state: an Engine rebuild keeps it)
var siteCacheHist = siteCacheHistStore{sites: map[string]*siteCacheSiteHist{}}

// bucketsLocked are site's two open ones; nil: no room, or a time from beyond now.
func (s *siteCacheHistStore) bucketsLocked(site string, at, now time.Time) [2]*siteCacheBucket {
	hour := at.Unix() / 3600
	if h := now.Unix() / 3600; hour > h || hour <= h-siteCacheHistHours {
		return [2]*siteCacheBucket{}
	} else if h != s.pruned {
		s.pruned = h
		s.pruneLocked(h)
	}
	st := s.sites[site]
	if st == nil {
		if len(s.sites) >= maxSiteCacheEntries {
			return [2]*siteCacheBucket{}
		}
		st = &siteCacheSiteHist{Hours: map[int64]*siteCacheBucket{}, Days: map[int64]*siteCacheBucket{}}
		s.sites[site] = st
	}
	open := func(m map[int64]*siteCacheBucket, k int64) *siteCacheBucket {
		if m[k] == nil {
			m[k] = &siteCacheBucket{}
		}
		return m[k]
	}
	return [2]*siteCacheBucket{open(st.Hours, hour), open(st.Days, hour/24)}
}

func (s *siteCacheHistStore) pruneLocked(hour int64) {
	for site, st := range s.sites {
		maps.DeleteFunc(st.Hours, func(k int64, b *siteCacheBucket) bool { return b == nil || k <= hour-siteCacheHistHours || k > hour })
		maps.DeleteFunc(st.Days, func(k int64, b *siteCacheBucket) bool {
			return b == nil || k <= hour/24-siteCacheHistDays || k > hour/24
		})
		if len(st.Hours) == 0 && len(st.Days) == 0 && st.Asked <= hour/24-siteCacheHistDays {
			delete(s.sites, site)
		}
	}
	maps.DeleteFunc(s.days, func(d int64, _ bool) bool { return d < hour/24-siteCacheQuietDays || d > hour/24 })
}

func (s *siteCacheHistStore) notePurge(site string, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, b := range s.bucketsLocked(site, now, now) {
		if b != nil {
			b.Purges++
		}
	}
}

// noteSiteCache books one request, and tells the auto-purge of a save.
func (e *Engine) noteSiteCache(rec *LogRec) {
	if rec.CacheWrote > 0 {
		e.noteWrote(rec.Host, rec.CacheWrote)
	}
	e.noteSiteCacheGain(rec)
	e.noteSiteCacheAsked(rec.Host)
	if e.siteCache == nil || rec.CacheStatus == 0 && rec.CacheWhy == "" || rec.Status != 200 && rec.Status != 304 {
		return // nearly every request
	}
	now := time.Now()
	p := e.siteCache.policyOf(rec.Host, now)
	if p.host == "" || !p.micro && !p.static {
		return
	}
	if rec.CacheStatus != 0 && e.siteCacheStats != nil && !e.siteCacheStats.count(p.host, rec.CacheStatus) {
		e.siteCacheStats.maybePrune(now, e.armedCacheKeys) // no room
	}
	pages := rec.CacheWhy != "" || rec.UpstreamName == "cfm_apache_micro"
	if !pages && (rec.UpstreamName != "cfm_apache_static" || rec.CacheStatus == 'b') ||
		rec.Method != "get" && rec.Method != "head" || pages && !p.micro || !pages && !p.static {
		return
	}
	at := now
	if rec.TS > 0 {
		at = tsToTime(rec.TS)
	}
	bot := rec.Bypass || volUAExcluded(rec.UA)
	cookie, cut := "", false
	if pages {
		cookie, cut = siteCacheCookieKey(rec) // (a string of its own: a key must not pin the log line)
	}
	s := &siteCacheHist
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, b := range s.bucketsLocked(p.host, at, now) {
		if b == nil {
			return
		}
		if i == 0 && pages && !bot {
			b.opened(rec, cookie, cut)
		}
		t := &b.Static
		if pages {
			t = &b.Pages
		}
		if cookie != "" {
			b.Cookies = bookSiteCacheCookie(b.Cookies, cookie, cut, siteCacheHistCookies)
		}
		c := &t.People
		if bot {
			c = &t.Bots
		}
		switch rec.CacheStatus {
		case 'h', 'r':
			c.Copy++
			t.Bytes += rec.Bytes
		case 's', 'u':
			c.Old++
			t.Bytes += rec.Bytes
		case 0:
			c.Passed++
			if slices.Contains(siteCacheNoPage, rec.CacheWhy) {
				c.Parts++
			}
			t.why(strings.Clone(rec.CacheWhy), 1) // (a key must not pin the log line)
		default:
			c.Fetched++
			t.FetchMS += int64(rec.URT * 1000)
			t.FetchN++
		}
	}
}

// ---- its file

type siteCacheHistSnap struct {
	Version int                           `json:"v"`
	Sites   map[string]*siteCacheSiteHist `json:"sites"`
	Days    map[int64]bool                `json:"asked_days,omitempty"`
	Since   int64                         `json:"opened_since,omitempty"`
}

func (s *siteCacheHistStore) save(path string) error {
	s.mu.Lock()
	b, err := json.Marshal(siteCacheHistSnap{siteCacheHistVersion, s.sites, s.days, s.since})
	s.mu.Unlock()
	if err != nil {
		return err
	}
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write(b); err != nil {
		return err
	}
	if err := zw.Close(); err != nil {
		return err
	}
	return writeFileAtomic(path, ".site_cache_history-*.json.gz", buf.Bytes())
}

func (s *siteCacheHistStore) load(r io.Reader, now time.Time) (int, error) {
	zr, err := gzip.NewReader(r)
	if err != nil {
		return 0, err
	}
	var snap siteCacheHistSnap
	if err := json.NewDecoder(io.LimitReader(zr, 256<<20)).Decode(&snap); err != nil {
		return 0, err
	}
	if snap.Version != siteCacheHistVersion {
		return 0, fmt.Errorf("version %d, want %d", snap.Version, siteCacheHistVersion)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for site, st := range snap.Sites {
		if st == nil || len(s.sites) >= maxSiteCacheEntries {
			continue
		}
		if st.Hours == nil {
			st.Hours = map[int64]*siteCacheBucket{}
		}
		if st.Days == nil {
			st.Days = map[int64]*siteCacheBucket{}
		}
		if s.sites[site] == nil {
			s.sites[site] = st
		}
	}
	if snap.Since > 0 && (s.since == 0 || snap.Since < s.since) {
		s.since = snap.Since
	}
	for d := range snap.Days {
		s.dayLocked(d)
	}
	s.pruneLocked(now.Unix() / 3600)
	return len(s.sites), nil
}

// SaveSiteCacheHistory writes the store, once it was loaded.
func SaveSiteCacheHistory() error {
	siteCacheHist.mu.Lock()
	loaded := siteCacheHist.loaded
	siteCacheHist.mu.Unlock()
	if !loaded {
		return nil
	}
	return errors.Join(siteCacheHist.save(SiteCacheHistoryPath), siteCacheGains.save(SiteCacheGainPath))
}

// LoadSiteCacheHistory restores the store at start. A file it cannot read is moved
// aside (<path>.bad) before the first save replaces it.
func LoadSiteCacheHistory() (int, error) {
	defer func() {
		siteCacheHist.mu.Lock()
		siteCacheHist.loaded = true
		siteCacheHist.mu.Unlock()
	}()
	if err := siteCacheGains.load(SiteCacheGainPath, time.Now()); err != nil {
		logging.Logf("[site-cache] the numbers of the sites that would gain start anew: %v", err)
	}
	removeStaleTemps(SiteCacheHistoryPath, ".site_cache_history-*.json.gz")
	f, err := os.Open(SiteCacheHistoryPath)
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	n, err := siteCacheHist.load(f, time.Now())
	_ = f.Close()
	if err != nil {
		return 0, fmt.Errorf("site cache history: %w (moved aside: %v)", err, os.Rename(SiteCacheHistoryPath, SiteCacheHistoryPath+".bad") == nil)
	}
	return n, nil
}

// ---- the reading of it

// SiteCacheHistoryTier is a tier over the window, with what it saved.
type SiteCacheHistoryTier struct {
	SiteCacheTierHist
	// CopyPct: of the people whose request the tier could have served
	// (Copy + Old + Fetched + Passed), those who got a copy; nil: there were none.
	CopyPct *float64 `json:"people_copy_pct"`
	// SavedSeconds: the copies times what a fetch of the same site and tier took
	// in the window; nil: nothing was fetched to tell from.
	SavedSeconds *float64 `json:"saved_seconds"`
}

// SiteCacheHistoryPoint is one hour's or day's, for a chart: the pages of people and bots, the bots' of them, and what
// all copies held, those of static files too.
type SiteCacheHistoryPoint struct {
	At          int64 `json:"at"`
	Copies      int   `json:"copies"`
	Fetched     int   `json:"fetched"`
	Passed      int   `json:"passed"`
	BotsCopies  int   `json:"bots_copies,omitempty"`
	BotsFetched int   `json:"bots_fetched,omitempty"`
	BotsPassed  int   `json:"bots_passed,omitempty"`
	Parts       int   `json:"parts,omitempty"`      // of Passed: no whole page
	BotsParts   int   `json:"bots_parts,omitempty"` // of BotsPassed
	Bytes       int64 `json:"bytes,omitempty"`
	StaticBytes int64 `json:"static_bytes,omitempty"`
	Purges      int   `json:"purges,omitempty"`
}

type SiteCacheHistoryRow struct {
	Host   string                  `json:"host"`
	Pages  SiteCacheHistoryTier    `json:"pages"`
	Static SiteCacheHistoryTier    `json:"static"`
	Purges int                     `json:"auto_purges"`
	Points []SiteCacheHistoryPoint `json:"points,omitempty"` // of the pages, for one site
	// Cookies that kept pages out of the cache, the most first; CookiesOther: the pages of the rest.
	Cookies      []SiteCacheCookieRow `json:"cookies,omitempty"`
	CookiesOther int                  `json:"cookies_other,omitempty"`
}

func siteCacheHistoryTier(t SiteCacheTierHist) SiteCacheHistoryTier {
	out := SiteCacheHistoryTier{SiteCacheTierHist: t}
	round := func(v float64) *float64 { v = float64(int64(v*10+0.5)) / 10; return &v }
	if all := t.People.Copy + t.People.Old + t.People.Fetched + t.People.Passed; all > 0 {
		out.CopyPct = round(100 * float64(t.People.Copy+t.People.Old) / float64(all))
	}
	if t.FetchN > 0 {
		out.SavedSeconds = round(float64(t.copies()) * float64(t.FetchMS) / float64(t.FetchN) / 1000)
	}
	return out
}

// rows: every site's that want takes, over the last hours (by the hour up to 48, by the day above).
func (s *siteCacheHistStore) rows(hours int, points bool, want func(string) bool, now time.Time) []SiteCacheHistoryRow {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []SiteCacheHistoryRow{}
	unit, span, last := int64(3600), int64(hours), now.Unix()/3600
	if hours > siteCacheHistHours {
		unit, span, last = 86400, int64((hours+23)/24), now.Unix()/86400
	}
	for site, st := range s.sites {
		if !want(site) {
			continue
		}
		from := st.Hours
		if unit == 86400 {
			from = st.Days
		}
		var sum siteCacheBucket
		row, any := SiteCacheHistoryRow{Host: site}, false
		for k := last - span + 1; k <= last; k++ {
			b := from[k]
			if b != nil {
				sum.add(b)
				any = true
			}
			if points {
				p := SiteCacheHistoryPoint{At: k * unit}
				if b != nil {
					p.Copies, p.Purges = b.Pages.copies(), b.Purges
					p.Fetched = b.Pages.People.Fetched + b.Pages.Bots.Fetched
					p.Passed = b.Pages.People.Passed + b.Pages.Bots.Passed
					p.BotsCopies, p.BotsFetched, p.BotsPassed = b.Pages.Bots.Copy+b.Pages.Bots.Old, b.Pages.Bots.Fetched, b.Pages.Bots.Passed
					p.Parts, p.BotsParts = b.Pages.People.Parts+b.Pages.Bots.Parts, b.Pages.Bots.Parts
					p.Bytes, p.StaticBytes = b.Pages.Bytes+b.Static.Bytes, b.Static.Bytes
				}
				row.Points = append(row.Points, p)
			}
		}
		if !any {
			continue
		}
		row.Pages, row.Static, row.Purges = siteCacheHistoryTier(sum.Pages), siteCacheHistoryTier(sum.Static), sum.Purges
		row.Cookies, row.CookiesOther = siteCacheCookieRows(sum.Cookies)
		out = append(out, row)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Host < out[j].Host })
	return out
}

// GET /api/v1/site-cache/history[?host=<host>][&hours=<1..720>]
//
// Scope as handleSiteCacheStats: a scoped token sees its own hosts' rows only, and a
// host under a wildcard's row only when its scope holds that wildcard. With a host: also `policy`, the one that decides
// it ("": none, or not the caller's to see), the row's points, and the causes in `sites`.
func (e *Engine) handleSiteCacheHistory(w http.ResponseWriter, r *http.Request) {
	if e == nil || e.siteCache == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "engine unavailable"})
		return
	}
	if !RequireScopedOrAdmin(w, r) {
		return
	}
	hours := 24
	if v := r.URL.Query().Get("hours"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > siteCacheHistDays*24 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "hours: 1 to 720"})
			return
		}
		hours = n
	}
	scope := vhostScopeFromContext(r.Context())
	want := func(site string) bool { return vhostAllowed(site, scope) }
	host, policy := strings.TrimSpace(r.URL.Query().Get("host")), ""
	if host != "" {
		if !scopeAllowsVhosts(r, []string{host}) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "host not in scope"})
			return
		}
		site := siteCacheCanonHost(host)
		if _, p, ok := e.siteCache.PolicyFor(host); ok {
			if site = p.Host; want(site) {
				policy = site
			}
		}
		in := want
		want = func(s string) bool { return s == site && in(s) }
	}
	now := time.Now()
	rows := siteCacheHist.rows(hours, host != "", want, now)
	for i := range rows {
		entry, _ := e.siteCache.Get(rows[i].Host) // (none any more: as one that is off)
		for j := range rows[i].Cookies {
			rows[i].Cookies[j].ignorable(entry)
		}
	}
	out := map[string]any{"hours": hours, "rows": rows, "sites": e.siteCacheAdviceRows(want, host != "", now)}
	if host != "" {
		out["policy"] = policy
	}
	writeJSON(w, http.StatusOK, out)
}
