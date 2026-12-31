package webdetector

// Which sites would gain from the page cache: for each site without one, its pages of the last 24 hours and how many
// could have been copies, and, for a site on trial, what kept its pages out (docs/site-cache-runbook.md §7a).
//
// Two readings, never mixed up:
//   - every site: from the log line alone, which has no cookies in it. An upper bound: a page counts as one that could
//     be a copy when the same URL was fetched less than siteCacheGainLife before.
//   - a site on trial (SiteCacheEntry.TrialSince): cfm-edge judged each page by the rules (LogRec.CacheWhy "trial" is a
//     page that could be stored and given to others), so its number is what the page cache would have given.
//
// Counts only: nothing decides from them. No address or URL is kept, but for a hash of it in memory, for two hours.

import (
	"bytes"
	"cmp"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"hash/maphash"
	"io"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"cfm/internal/edgealone"
	"cfm/internal/edgenative"
	"cfm/internal/firewall/selfip"
	"cfm/internal/ipkey"
)

// SiteCacheGainPath is the snapshot (a var so the tests point it at a temp dir).
var SiteCacheGainPath = "/var/lib/cfm/site_cache_gain.json.gz"

const (
	siteCacheGainLife    = 3600    // s: how old a copy may be in these numbers, and the lifetime a trial is judged with
	siteCacheGainHours   = 24      // kept, by the hour
	siteCacheGainSites   = 5000    // a client chooses the hosts it asks for: with no room the least asked for go
	siteCacheGainSeen    = 200_000 // hashes an hour keeps, per kind
	siteCacheGainRows    = 50      // sites a reading gives, besides the trials
	siteCacheGainVersion = 1
	siteCacheTrialWhy    = "trial"   // cfm-edge's word for a page of a trial that could be stored
	siteCacheSelfWhy     = "self-ip" // the edge's for an address it leaves alone (siteCacheAlone), for which the page cache is never asked
)

// siteCacheGainHour is one hour of a site's pages.
type siteCacheGainHour struct {
	People      int   `json:"p,omitempty"`
	Bots        int   `json:"b,omitempty"`
	PeopleCould int   `json:"pc,omitempty"`
	BotsCould   int   `json:"bc,omitempty"`
	LoggedIn    int   `json:"in,omitempty"` // of People: by a client that used the site's admin pages
	MS          int64 `json:"ms,omitempty"` // the site's time for all of them
	SavedMS     int64 `json:"s,omitempty"`  // and for those that could be copies
	Bytes       int64 `json:"by,omitempty"` // what those held
	Sized       int   `json:"n,omitempty"`  // and how many of them that counts (none of before 2026-12-31)
}

func (h *siteCacheGainHour) add(o siteCacheGainHour) {
	h.People += o.People
	h.Bots += o.Bots
	h.PeopleCould += o.PeopleCould
	h.BotsCould += o.BotsCould
	h.LoggedIn += o.LoggedIn
	h.MS += o.MS
	h.SavedMS += o.SavedMS
	h.Bytes += o.Bytes
	h.Sized += o.Sized
}

// siteCacheTrial is a trial's count, from its start.
type siteCacheTrial struct {
	Since int64 `json:"since"` // Unix ms, the policy's: another trial starts anew
	// People's pages: a copy, the first request of one, a cookie in the way, another reason.
	Copies  int `json:"copies,omitempty"`
	First   int `json:"first,omitempty"`
	Cookie  int `json:"cookie,omitempty"`
	Other   int `json:"other,omitempty"`
	Bots    int `json:"bots,omitempty"`
	BotsHit int `json:"bots_copies,omitempty"`
	// Freed: of Cookie, what would have been a copy without it, where the site can stop giving it (siteCacheFreeable).
	Freed   int   `json:"freed,omitempty"`
	SavedMS int64 `json:"saved_ms,omitempty"` // by the copies, people's and bots'
	FreedMS int64 `json:"freed_ms,omitempty"`
	Bytes   int64 `json:"bytes,omitempty"` // what the copies held, people's and bots'
	Sized   int   `json:"sized,omitempty"` // how many of them that counts
	// Seen: the reasons and the cookies, people's and bots' (the bucket's Pages.Why and Cookies).
	Seen siteCacheBucket `json:"seen"`
}

type siteCacheGainSite struct {
	Hours map[int64]*siteCacheGainHour `json:"hours"` // by Unix hour
}

// siteCacheSeen remembers hashes and when, for the hour that runs and the one before.
type siteCacheSeen struct {
	hour     int64
	now, old map[uint64]uint32
}

func (s *siteCacheSeen) last(k uint64, at int64) int64 {
	if h := at / 3600; h > s.hour {
		if s.old = nil; h == s.hour+1 {
			s.old = s.now
		}
		s.hour, s.now = h, map[uint64]uint32{}
	}
	return int64(max(s.now[k], s.old[k]))
}

func (s *siteCacheSeen) put(k uint64, at int64) {
	if _, ok := s.now[k]; ok || len(s.now) < siteCacheGainSeen { // (full: such a page is not counted as one that could be a copy)
		s.now[k] = uint32(at)
	}
}

// copy: a page of this key was fetched less than a copy's life ago; else this is the fetch.
func (s *siteCacheSeen) copy(k uint64, at int64) bool {
	if l := s.last(k, at); l > 0 && at-l < siteCacheGainLife {
		return true
	}
	s.put(k, at)
	return false
}

type siteCacheGainStore struct {
	mu     sync.Mutex
	sites  map[string]*siteCacheGainSite
	trials map[string]*siteCacheTrial // by the policy's host: x and www.x may each have one
	pruned int64
	made   int64 // when room was last made, Unix s
	seed   maphash.Seed
	// any: a URL anyone fetched; judged: one of a trial that could be stored; admin: clients that used a site's admin pages.
	any, judged, admin siteCacheSeen
}

// (package state: an Engine rebuild keeps it)
var siteCacheGains = siteCacheGainStore{sites: map[string]*siteCacheGainSite{}, trials: map[string]*siteCacheTrial{}, seed: maphash.MakeSeed()}

func (s *siteCacheGainStore) key(parts ...string) uint64 {
	var h maphash.Hash
	h.SetSeed(s.seed)
	for _, p := range parts {
		_, _ = h.WriteString(p)
		_ = h.WriteByte(0)
	}
	return h.Sum64()
}

// siteCacheGainPanel: the first labels of cPanel's own names, which cfm-edge never caches (its cfm_cache, panel_host;
// TestSiteCacheGainPanelNames holds the two together).
var siteCacheGainPanel = []string{"cpanel", "whm", "webmail", "webdisk", "mail", "autodiscover", "autoconfig", "cpcalendars", "cpcontacts"}

// siteCacheGainName is a request host's site, x for www.x; "" for one that is no site's.
func siteCacheGainName(host string) string {
	h := siteCacheEdgeNormalizeHost(host)
	if len(h) > maxSiteCacheHostLen || !strings.Contains(h, ".") || net.ParseIP(h) != nil || siteCacheHostError(h) != nil {
		return ""
	}
	if label, _, _ := strings.Cut(h, "."); slices.Contains(siteCacheGainPanel, label) {
		return ""
	}
	if bare := siteCacheTwin(h); strings.HasPrefix(h, "www.") && bare != "" {
		return bare
	}
	return h
}

// siteCacheGainPage: what the log line alone tells of a request for a page. Not the rules (cfm-edge's, which a trial
// asks): only what is plainly no visitor's page, so that the list is not led by an API or an admin's.
func siteCacheGainPage(rec *LogRec) (page, admin bool) {
	path, args, _ := strings.Cut(siteCacheASCIILower(rec.URI), "?")
	if name, ok := strings.CutPrefix(path, "/wp-admin/"); ok {
		// WordPress sends a stranger to its login page; these three it answers for anyone
		return false, name != "admin-ajax.php" && name != "load-styles.php" && name != "load-scripts.php"
	}
	if strings.HasPrefix(path, "/administrator/") || strings.HasPrefix(path, "/admin/") {
		return false, false
	}
	return !strings.HasPrefix(path, "/.well-known/") && !strings.HasPrefix(path, "/__") && !strings.HasSuffix(path, ".php") &&
		!strings.Contains(args, "doing_wp_cron"), false
}

// siteCacheEdgeStats asks the running edge about itself (a seam for tests).
var siteCacheEdgeStats = func() (edgenative.Stats, error) { return edgenative.Fetch(context.Background(), nginxAdminHTTPPort()) }

// siteCacheEdgeKnows: does the running cfm-edge know of what? One that does not caches nothing for a site with it in its
// policy, its static files included.
func siteCacheEdgeKnows(what string, count func(*edgenative.Tables) *int) error {
	st, err := siteCacheEdgeStats()
	switch {
	case err != nil:
		return fmt.Errorf("cannot ask the edge whether it knows of %s, and an older one would stop caching this site's static files: %w", what, err)
	case st.Native == nil || st.Native.Cache == nil || st.Native.Cache.Loaded == nil:
		return errors.New("cfm-edge has no Site Cache policies loaded (edge_health native-cache says why)")
	case count(st.Native.Cache) == nil:
		return fmt.Errorf("this node's cfm-edge does not know of %s, and would stop caching this site's static files: upgrade cfm-edge first", what)
	}
	return nil
}

// siteCacheTrialEdge: may a trial start?
func siteCacheTrialEdge() error {
	return siteCacheEdgeKnows("trials", func(t *edgenative.Tables) *int { return t.Loaded.Trial })
}

// siteCacheViewedEdge: may a site ignore the "recently viewed" cookie? The edge does it only where its configuration
// hides the cookie from the site.
func siteCacheViewedEdge() error {
	hidden := false
	err := siteCacheEdgeKnows("ignore_recently_viewed", func(t *edgenative.Tables) *int {
		hidden = t.HideConsent != nil && *t.HideConsent
		return t.Loaded.Viewed
	})
	if err == nil && !hidden {
		err = errors.New("this node's edge configuration does not hide the cookie from the site (cfm_cache_hide_consent), so it cannot be ignored: deploy the packaged one")
	}
	return err
}

// siteCacheFreeable: a cookie that a site can stop giving to every visitor, so that its pages could be copies: a PHP
// session (mostly a plugin's), the "Recently viewed" widget's, one of ads or statistics. Not a login's or a cart's.
func siteCacheFreeable(key string) bool {
	_, name, _ := strings.Cut(key, ":")
	return strings.EqualFold(name, "PHPSESSID") || name == siteCacheViewedCookie || siteCacheTracks(siteCacheKnownTracking, name)
}

// siteCacheAlone: is it an address that the edge leaves alone (is_self_origin in cfm.lua): this server's own, or one of
// IGNORE_IPS / IGNORE_NETS? The edge never gives it a copy, so it is no visitor here either. Most of them are the server
// itself: a plugin that fills its own cache (WP Rocket's preload) asks for every page of its site, with a browser's
// user agent. The list is the one the edge has (edgealone); until the daemon has made it, the server's own addresses.
// (a var for the tests)
var siteCacheAlone = func(ip string) bool {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	if a = a.Unmap().WithZone(""); a.IsLoopback() || a.IsLinkLocalUnicast() {
		return true
	}
	l := siteCacheAloneNow.Load()
	if v := edgealone.Version(); l == nil || l.version != v {
		l = &siteCacheAloneList{version: v}
		l.nets, l.known = edgealone.Alone()
		siteCacheAloneNow.Store(l)
	}
	if !l.known {
		return siteCacheOwn.Contains(ip)
	}
	return slices.ContainsFunc(l.nets, func(p netip.Prefix) bool { return p.Contains(a) })
}

type siteCacheAloneList struct {
	version uint64
	nets    []netip.Prefix
	known   bool
}

var (
	siteCacheAloneNow atomic.Pointer[siteCacheAloneList] // of the version it says
	siteCacheOwn      = selfip.New()
)

// noteSiteCacheGain books one page of a site that has no page cache.
func (e *Engine) noteSiteCacheGain(rec *LogRec) {
	if e.siteCache == nil || rec.UpstreamName != "cfm_apache" || rec.Method != "get" || rec.Status != 200 && rec.Status != 304 {
		return
	}
	page, admin := siteCacheGainPage(rec)
	if !page && !admin {
		return
	}
	now := time.Now()
	p := e.siteCache.policyOf(rec.Host, now)
	if p.micro || p.host != "" && !p.static && p.trial == 0 { // it has one, or was opted out
		return
	}
	site := siteCacheGainName(rec.Host)
	if site == "" {
		return
	}
	at := now
	if rec.TS > 0 {
		at = tsToTime(rec.TS)
	}
	if d := now.Sub(at); d < -time.Minute || d >= siteCacheGainHours*time.Hour {
		return
	}
	if rec.CacheWhy == siteCacheSelfWhy || siteCacheAlone(rec.IP) {
		return
	}
	s := &siteCacheGains
	client := s.key(site, ipkey.Client(rec.IP), rec.UA)
	url := s.key(siteCacheEdgeNormalizeHost(rec.Host), rec.URI) // (x and www.x never share a copy: $host is in the key)
	bot, ms := rec.Bypass || volUAExcluded(rec.UA), int64(rec.URT*1000)
	s.mu.Lock()
	defer s.mu.Unlock()
	if admin {
		s.admin.last(client, at.Unix())
		s.admin.put(client, at.Unix())
		return
	}
	if h := now.Unix() / 3600; h != s.pruned {
		s.pruned = h
		s.pruneLocked(h)
		s.dropTrialsLocked(e.siteCache)
	}
	in := !bot && s.admin.last(client, at.Unix()) > 0
	could := !in && s.any.copy(url, at.Unix())
	if p.trial != 0 && rec.CacheWhy != "" {
		t := s.trials[p.host]
		if t == nil || t.Since != p.trial {
			t = &siteCacheTrial{Since: p.trial}
			s.trials[p.host] = t
		}
		could = s.trialLocked(t, rec, url, at.Unix(), bot, could, ms)
	}
	st := s.siteLocked(site, now)
	if st == nil {
		return
	}
	hour := at.Unix() / 3600
	h := st.Hours[hour]
	if h == nil {
		h = &siteCacheGainHour{}
		st.Hours[hour] = h
	}
	h.MS += ms
	if could {
		h.SavedMS += ms
		h.Bytes += rec.Bytes
		h.Sized++
	}
	count := func(all, some *int) {
		*all++
		if could {
			*some++
		}
	}
	if bot {
		count(&h.Bots, &h.BotsCould)
	} else {
		count(&h.People, &h.PeopleCould)
		if in {
			h.LoggedIn++
		}
	}
}

// trialLocked books a page cfm-edge judged; true: it would have been a copy. again: its URL was asked for before.
func (s *siteCacheGainStore) trialLocked(t *siteCacheTrial, rec *LogRec, url uint64, at int64, bot, again bool, ms int64) bool {
	key, cut := siteCacheCookieKey(rec)
	if key != "" {
		t.Seen.Cookies = bookSiteCacheCookie(t.Seen.Cookies, key, cut, siteCacheHistCookies)
	}
	if rec.CacheWhy != siteCacheTrialWhy {
		t.Seen.Pages.why(strings.Clone(rec.CacheWhy), 1) // (a key must not pin the log line)
		switch {
		case bot:
			t.Bots++
		case key == "":
			t.Other++
		default:
			t.Cookie++
			if again && siteCacheFreeable(key) {
				t.Freed++
				t.FreedMS += ms
			}
		}
		return false
	}
	if rec.Bypass {
		url++ // a crawler's copies are its own
	}
	if rec.Status == 304 && s.judged.last(url, at) == 0 {
		return false // "not changed" says nothing of whether the page could be stored
	}
	hit := s.judged.copy(url, at)
	switch {
	case bot && hit:
		t.Bots++
		t.BotsHit++
	case bot:
		t.Bots++
	case hit:
		t.Copies++
	default:
		t.First++
	}
	if hit {
		t.SavedMS += ms
		t.Bytes += rec.Bytes
		t.Sized++
	}
	return hit
}

func (s *siteCacheGainStore) siteLocked(site string, now time.Time) *siteCacheGainSite {
	st := s.sites[site]
	if st == nil && len(s.sites) >= siteCacheGainSites && now.Unix()-s.made >= 60 {
		s.made = now.Unix()
		s.roomLocked()
	}
	if st == nil && len(s.sites) < siteCacheGainSites {
		st = &siteCacheGainSite{Hours: map[int64]*siteCacheGainHour{}}
		s.sites[strings.Clone(site)] = st
	}
	return st
}

func (s *siteCacheGainStore) pruneLocked(hour int64) {
	for site, st := range s.sites {
		for h, b := range st.Hours {
			if b == nil || h <= hour-siteCacheGainHours || h > hour {
				delete(st.Hours, h)
			}
		}
		if len(st.Hours) == 0 {
			delete(s.sites, site)
		}
	}
}

// roomLocked drops the tenth of the sites with the fewest pages: names a client made up go before real sites.
func (s *siteCacheGainStore) roomLocked() {
	type site struct {
		name  string
		pages int
	}
	all := make([]site, 0, len(s.sites))
	for name, st := range s.sites {
		n := 0
		for _, h := range st.Hours {
			n += h.People + h.Bots
		}
		all = append(all, site{name, n})
	}
	slices.SortFunc(all, func(a, b site) int { return cmp.Or(a.pages-b.pages, strings.Compare(a.name, b.name)) })
	for _, x := range all[:len(all)/10] {
		delete(s.sites, x.name)
	}
}

// dropTrialsLocked forgets the trials that are over.
func (s *siteCacheGainStore) dropTrialsLocked(store *siteCacheStore) {
	for host, t := range s.trials {
		if e, ok := store.Get(host); t == nil || !ok || e.TrialSince == nil || e.TrialSince.UnixMilli() != t.Since {
			delete(s.trials, host)
		}
	}
}

// ---- its file

type siteCacheGainSnap struct {
	Version int                           `json:"v"`
	Sites   map[string]*siteCacheGainSite `json:"sites"`
	Trials  map[string]*siteCacheTrial    `json:"trials,omitempty"`
}

func (s *siteCacheGainStore) save(path string) error {
	s.mu.Lock()
	b, err := json.Marshal(siteCacheGainSnap{siteCacheGainVersion, s.sites, s.trials})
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
	return writeFileAtomic(path, ".site_cache_gain-*.json.gz", buf.Bytes())
}

// dropSelf takes out the requests of addresses the edge leaves alone, which a trial counted until 2026-12-31. The file
// says how many, not under which user agent: taken for people's first, as a preload's are. A site that curl or wget
// warms had them among the bots, and only a new trial puts that right.
func (t *siteCacheTrial) dropSelf() {
	n := t.Seen.Pages.Why[siteCacheSelfWhy]
	people := min(n, t.Other)
	t.Other -= people
	t.Bots -= min(n-people, t.Bots-t.BotsHit)
	delete(t.Seen.Pages.Why, siteCacheSelfWhy)
}

// load restores the numbers. A file it cannot read is replaced by the next save.
func (s *siteCacheGainStore) load(path string, now time.Time) error {
	removeStaleTemps(path, ".site_cache_gain-*.json.gz")
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	defer f.Close()
	zr, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	var snap siteCacheGainSnap
	if err := json.NewDecoder(io.LimitReader(zr, 64<<20)).Decode(&snap); err != nil {
		return err
	}
	if snap.Version != siteCacheGainVersion {
		return fmt.Errorf("version %d, want %d", snap.Version, siteCacheGainVersion)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for site, st := range snap.Sites {
		if st == nil || s.sites[site] != nil || len(s.sites) >= siteCacheGainSites {
			continue
		}
		if st.Hours == nil {
			st.Hours = map[int64]*siteCacheGainHour{}
		}
		s.sites[site] = st
	}
	for host, t := range snap.Trials {
		if t != nil && s.trials[host] == nil && len(s.trials) < maxSiteCacheEntries {
			t.dropSelf()
			s.trials[host] = t
		}
	}
	s.pruneLocked(now.Unix() / 3600)
	return nil
}

// ---- the reading of it

// SiteCacheTrialRow is a trial so far. People's pages: Copies + First + Cookie + Other.
type SiteCacheTrialRow struct {
	Since        time.Time            `json:"since"`
	Copies       int                  `json:"copies"`
	First        int                  `json:"first"`
	Cookie       int                  `json:"cookie"`
	Other        int                  `json:"other"`
	Freed        int                  `json:"freed"` // at most: copies more, if the site stopped giving everyone the cookies it can stop
	Bots         int                  `json:"bots"`
	BotsCopies   int                  `json:"bots_copies"`
	SavedSeconds float64              `json:"saved_seconds"`
	FreedSeconds float64              `json:"freed_seconds"`
	SavedBytes   *int64               `json:"saved_bytes"` // what the copies held; null: some of them were not measured
	Why          map[string]int       `json:"why,omitempty"`
	Cookies      []SiteCacheCookieRow `json:"cookies,omitempty"`
	CookiesOther int                  `json:"cookies_other,omitempty"`
}

// SiteCacheCandidate is a site without a page cache. Its counts are an upper bound but for the hours of a trial.
type SiteCacheCandidate struct {
	Host         string             `json:"host"`
	People       int                `json:"people"`
	PeopleCould  int                `json:"people_could"`
	Bots         int                `json:"bots"`
	BotsCould    int                `json:"bots_could"`
	LoggedIn     int                `json:"logged_in"`
	AvgMS        int64              `json:"avg_ms"`
	SavedSeconds float64            `json:"saved_seconds"`
	SavedBytes   *int64             `json:"saved_bytes"`      // null: some of them were not measured
	Static       bool               `json:"static,omitempty"` // its static files are cached
	Trial        *SiteCacheTrialRow `json:"trial,omitempty"`
}

// siteCacheSized: bytes, if all the copies were measured.
func siteCacheSized(bytes int64, sized, copies int) *int64 {
	if sized < copies {
		return nil
	}
	return &bytes
}

// row is the trial for a reader; e is the site's policy.
func (t *siteCacheTrial) row(e SiteCacheEntry) *SiteCacheTrialRow {
	r := &SiteCacheTrialRow{Since: *e.TrialSince}
	if t == nil || t.Since != e.TrialSince.UnixMilli() {
		return r
	}
	r.Copies, r.First, r.Cookie, r.Other, r.Freed, r.Bots, r.BotsCopies = t.Copies, t.First, t.Cookie, t.Other, t.Freed, t.Bots, t.BotsHit
	r.SavedSeconds, r.FreedSeconds, r.Why = float64(t.SavedMS)/1000, float64(t.FreedMS)/1000, maps.Clone(t.Seen.Pages.Why)
	r.SavedBytes = siteCacheSized(t.Bytes, t.Sized, t.Copies+t.BotsHit)
	r.Cookies, r.CookiesOther = siteCacheCookieRows(t.Seen.Cookies)
	e.Micro.Enabled = true // what the list could do about a cookie once the page cache is on
	for i := range r.Cookies {
		r.Cookies[i].ignorable(e)
	}
	return r
}

// candidates: the trials that run, then the sites that would save most time. A row has the name whose policy decides,
// if there is one: a trial is started and ended by that name. hostOf names a site without one for the caller, "" for one
// that is not theirs; may: whether they may act on this very name.
func (s *siteCacheGainStore) candidates(store *siteCacheStore, hostOf func(string) string, may func(string) bool, now time.Time) (rows []SiteCacheCandidate, hours int) {
	policies := store.List()
	last := now.Unix() / 3600
	first := last
	sums := map[string]siteCacheGainHour{}
	trials := map[string]*SiteCacheTrialRow{} // by the policy's host
	// The log reader waits for this lock: the policies of the sites, which take longer, are looked up after it.
	func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.pruneLocked(last)
		s.dropTrialsLocked(store)
		for site, st := range s.sites {
			var sum siteCacheGainHour
			for h, b := range st.Hours {
				first = min(first, h) // since when there are numbers at all
				sum.add(*b)
			}
			sums[site] = sum
		}
		for _, e := range policies {
			if e.TrialSince != nil && may(e.Host) {
				trials[e.Host] = s.trials[e.Host].row(e)
			}
		}
	}()
	row := func(site, host string, static bool) SiteCacheCandidate {
		sum := sums[site]
		r := SiteCacheCandidate{Host: host, Static: static, People: sum.People, PeopleCould: sum.PeopleCould, Bots: sum.Bots, BotsCould: sum.BotsCould,
			LoggedIn: sum.LoggedIn, SavedSeconds: float64(sum.SavedMS) / 1000, SavedBytes: siteCacheSized(sum.Bytes, sum.Sized, sum.PeopleCould+sum.BotsCould)}
		if n := sum.People + sum.Bots; n > 0 {
			r.AvgMS = sum.MS / int64(n)
		}
		return r
	}
	onTrial := map[string]bool{}
	for _, e := range policies {
		if t := trials[e.Host]; t != nil {
			site := siteCacheGainName(e.Host)
			onTrial[site] = true
			r := row(site, e.Host, e.Static.Enabled)
			r.Trial = t
			rows = append(rows, r)
		}
	}
	slices.SortFunc(rows, func(a, b SiteCacheCandidate) int {
		return cmp.Or(cmp.Compare(b.SavedSeconds, a.SavedSeconds), strings.Compare(a.Host, b.Host))
	})
	sites := slices.SortedFunc(maps.Keys(sums), func(a, b string) int {
		return cmp.Or(cmp.Compare(sums[b].SavedMS, sums[a].SavedMS), strings.Compare(a, b))
	})
	for n := 0; n < siteCacheGainRows && len(sites) > 0; sites = sites[1:] {
		site := sites[0]
		host := hostOf(site)
		if host == "" || onTrial[site] || sums[site].People+sums[site].Bots == 0 {
			continue
		}
		_, e, ok := store.PolicyFor(site)
		if ok && (e.Micro.Enabled || !e.Static.Enabled) {
			continue
		}
		if ok && !strings.HasPrefix(e.Host, "*.") {
			if host = e.Host; !may(host) {
				continue
			}
		}
		rows = append(rows, row(site, host, e.Static.Enabled))
		n++
	}
	return rows, int(last-first) + 1
}

// GET /api/v1/site-cache/candidates[?host=<host>]
//
// Scope: a scoped token gets its own hosts only: a site that has a policy when it holds that policy's name, else one by
// either of its two names. hours: how many of the last 24
// there are numbers of.
func (e *Engine) handleSiteCacheCandidates(w http.ResponseWriter, r *http.Request) {
	if e == nil || e.siteCache == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "engine unavailable"})
		return
	}
	if !RequireScopedOrAdmin(w, r) {
		return
	}
	only := ""
	if host := strings.TrimSpace(r.URL.Query().Get("host")); host != "" {
		if !scopeAllowsVhosts(r, []string{host}) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "host not in scope"})
			return
		}
		if only = siteCacheGainName(host); only == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "not a site's name"})
			return
		}
	}
	scope := vhostScopeFromContext(r.Context())
	hostOf := func(h string) string {
		if only != "" && siteCacheGainName(h) != only {
			return ""
		}
		for _, name := range []string{h, siteCacheTwin(h)} {
			if name != "" && vhostAllowed(name, scope) {
				return name
			}
		}
		return ""
	}
	may := func(h string) bool { return (only == "" || siteCacheGainName(h) == only) && vhostAllowed(h, scope) }
	rows, hours := siteCacheGains.candidates(e.siteCache, hostOf, may, time.Now())
	writeJSON(w, http.StatusOK, map[string]any{"rows": rows, "hours": hours, "copy_seconds": siteCacheGainLife})
}
