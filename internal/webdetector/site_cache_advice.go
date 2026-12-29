package webdetector

// Each site with the page cache on: does it gain from it, and what could be done next (GET /api/v1/site-cache/history,
// `sites`; the page, `cfm webtop site-cache history` and the MCP tool all say what is said here). Read from the site's
// own numbers over the window. Nothing is decided or changed: a step is the operator's.

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"
)

const (
	siteCacheAdvicePages = 200 // pages of people before their shares mean something
	siteCacheAdviceGood  = 40  // % of people's pages from a copy: nothing to do
	siteCacheAdviceSome  = 15
	siteCacheAdviceShare = 0.10 // of people's pages: below that a cause is not worth a step
	siteCacheQuietDays   = 7

	// A site's state.
	siteCacheStateOff    = "off"    // the page cache is switched off on this node
	siteCacheStateQuiet  = "quiet"  // nobody asked for the site here in a week
	siteCacheStateFew    = "few"    // too few pages to tell
	siteCacheStateGood   = "good"   // works well
	siteCacheStateSome   = "some"   // gains some
	siteCacheStateLittle = "little" // gains little

	// What to do next; "" is nothing.
	siteCacheStepDelete  = "delete"
	siteCacheStepWait    = "wait"    // changed a short time ago
	siteCacheStepLonger  = "longer"  // copies that live longer (Set)
	siteCacheStepPurges  = "purges"  // the owner's saves empty it: longer ones do not help
	siteCacheStepSession = "session" // the site opens a session for everyone
	siteCacheStepCookie  = "cookie"  // the site sets another cookie for everyone
	siteCacheStepIgnore  = "ignore"  // a cookie that may go on the tracking list (Ignore)
	siteCacheStepViewed  = "viewed"  // WooCommerce's "recently viewed" (IgnoreViewed)
	siteCacheStepHeader  = "header"  // the site's own headers say no
)

// siteCacheNoPage: reasons not to ask the cache that are of no whole page a visitor opens: a script's fetch of a part, an
// API or admin path, a file's range. They would make a site look worse than it is.
var siteCacheNoPage = []string{"fragment", "path", "method", "range", "event-stream", "authorization", "credential-header", "self-ip", "panel"}

// siteCacheStateText: the page has the same (site-cache-model.js SITE_STATES; TestSiteCacheStatesAreThePage).
var siteCacheStateText = map[string]string{
	siteCacheStateOff: "off here", siteCacheStateQuiet: "no traffic here", siteCacheStateFew: "too few pages yet",
	siteCacheStateGood: "works well", siteCacheStateSome: "gains some", siteCacheStateLittle: "gains little",
}

// SiteCacheAdvice is one site's.
type SiteCacheAdvice struct {
	Host  string `json:"host"`
	State string `json:"state"`
	// People: pages people opened, without siteCacheNoPage's; Copies: of them, from a copy.
	People int    `json:"people"`
	Copies int    `json:"copies"`
	Step   string `json:"step,omitempty"`
	// Say: the state's reason and the step, in a sentence or two.
	Say string `json:"say,omitempty"`
	// Pct: about how many of people's pages the step is about.
	Pct    int    `json:"pct,omitempty"`
	Cookie string `json:"cookie,omitempty"`
	Ignore string `json:"ignore,omitempty"` // the entry for the tracking list, for siteCacheStepIgnore
	// Set: what siteCacheStepLonger would send to /api/v1/site-cache/set.
	Set *SiteCachePatch `json:"set,omitempty"`
}

// siteCacheAdvise: e has the page cache on; row is its reading over the last hours, its cookies judged by e
// (SiteCacheCookieRow.ignorable). quiet: siteCacheHistStore.quiet.
func siteCacheAdvise(e SiteCacheEntry, row SiteCacheHistoryRow, hours int, off, quiet bool, now time.Time) SiteCacheAdvice {
	people, bots := row.Pages.People, row.Pages.Bots
	// The reasons and the cookies are counted for people and bots together: people's part of them is taken to be as
	// large as their part of the pages not asked of the cache, or fetched.
	part := func(n, of int) float64 { return float64(n) / float64(max(n+of, 1)) }
	passed, fetched := part(people.Passed, bots.Passed), part(people.Fetched, bots.Fetched)
	noPage := 0
	for _, w := range siteCacheNoPage {
		noPage += row.Pages.Why[w]
	}
	all := people.Copy + people.Old + people.Fetched + max(people.Passed-int(float64(noPage)*passed+0.5), 0)
	a := SiteCacheAdvice{Host: e.Host, People: all, Copies: people.Copy + people.Old}
	switch {
	case off:
		a.State, a.Say = siteCacheStateOff, "The page cache is switched off on this node."
		return a
	case quiet && e.UpdatedAt.Before(now.AddDate(0, 0, -siteCacheQuietDays)):
		a.State, a.Step = siteCacheStateQuiet, siteCacheStepDelete
		a.Say = fmt.Sprintf("Nobody asked for it here in %d days. If the site moved away, delete its policy.", siteCacheQuietDays)
		return a
	case all < siteCacheAdvicePages:
		a.State, a.Say = siteCacheStateFew, fmt.Sprintf("Only %d pages of people: too few to tell.", all)
		return a
	}
	copies := 100 * float64(a.Copies) / float64(all)
	switch {
	case copies >= siteCacheAdviceGood:
		a.State = siteCacheStateGood
		return a
	case copies >= siteCacheAdviceSome:
		a.State = siteCacheStateSome
	default:
		a.State = siteCacheStateLittle
	}
	if ago := now.Sub(e.UpdatedAt); ago < min(24*time.Hour, time.Duration(hours)*time.Hour) {
		a.Step, a.Say = siteCacheStepWait, "Changed or purged less than a day ago: these numbers are partly from before. Look again tomorrow."
		return a
	}

	sets := 0
	for _, c := range row.Cookies {
		if c.How == siteCacheCookieSet {
			sets += c.Pages
		}
	}
	// a page that sets a cookie is fetched once, then remembered as one not to ask for
	setPassed := min(row.Pages.Why["uncacheable/setcookie"], sets)
	setFetched := float64(sets-setPassed) * fetched
	setPart := (float64(setPassed)*passed + setFetched) / float64(max(sets, 1))

	type cause struct {
		SiteCacheAdvice
		pages float64
	}
	causes := map[string]*cause{}
	add := func(step, cookie, ignore string, pages float64) {
		c := causes[step+" "+cookie]
		if c == nil {
			c = &cause{SiteCacheAdvice: SiteCacheAdvice{Step: step, Cookie: cookie, Ignore: ignore}}
			causes[step+" "+cookie] = c
		}
		c.pages += pages
	}
	for _, c := range row.Cookies {
		p := passed
		if c.How == siteCacheCookieSet {
			p = setPart
		}
		if step := siteCacheCookieStep(c, e); step != "" {
			add(step, c.Cookie, c.Ignore, float64(c.Pages)*p)
		}
	}
	for why, n := range row.Pages.Why {
		if w, ok := strings.CutPrefix(why, "uncacheable/"); ok && w != "setcookie" {
			add(siteCacheStepHeader, w, "", float64(n)*passed)
		}
	}
	add(siteCacheStepLonger, "", "", float64(people.Fetched)-setFetched)

	keys := slices.SortedFunc(maps.Keys(causes), func(x, y string) int {
		return cmp.Or(cmp.Compare(causes[y].pages, causes[x].pages), strings.Compare(x, y))
	})
	for _, k := range keys {
		c := causes[k]
		if c.pages < siteCacheAdviceShare*float64(all) {
			break
		}
		c.Host, c.State, c.People, c.Copies, c.Pct = a.Host, a.State, a.People, a.Copies, int(100*c.pages/float64(all)+0.5)
		if c.say(e, row.Purges, hours) {
			return c.SiteCacheAdvice
		}
	}
	a.Say = "Nothing to do: the rest are one visitor's (a login, a cart), admin pages, or asked for too rarely."
	if e.StrictCookies {
		a.Say = "Strict cookies are on: every cookie that is on no list keeps its visitor's pages out."
	}
	return a
}

// siteCacheCookieStep: what can be done about a cookie that keeps pages out; "" for a login's or a cart's, and for one
// that is dealt with.
func siteCacheCookieStep(c SiteCacheCookieRow, e SiteCacheEntry) string {
	name := siteCacheEdgeCookieName(c.Cookie)
	switch {
	case c.Listed || c.How == siteCacheCookieStrict && !e.StrictCookies || name == siteCacheViewedCookie && e.IgnoreViewed:
		return ""
	case c.Setting != "":
		return siteCacheStepViewed
	case c.Ignore != "":
		return siteCacheStepIgnore
	case name == "phpsessid":
		return siteCacheStepSession
	case c.How != siteCacheCookieSet || strings.HasPrefix(name, siteCacheConsentPrefix) || siteCacheTrackingNameError(c.Cookie) != nil:
		return "" // (what it is called says that it is one visitor's)
	}
	return siteCacheStepCookie
}

// say words the step; false: there is none after all.
func (a *SiteCacheAdvice) say(e SiteCacheEntry, purges, hours int) bool {
	of := fmt.Sprintf("about %d %% of people's pages", a.Pct)
	switch a.Step {
	case siteCacheStepSession:
		a.Say = fmt.Sprintf("The site opens a session (%s) for its visitors: %s. Mostly a plugin does it; PixelYourSite has a setting for it. CFM never ignores this cookie, for a login may use it.", a.Cookie, of)
	case siteCacheStepCookie:
		a.Say = fmt.Sprintf("Pages set the cookie %s, so each is one visitor's: %s. Find what sets it, and whether everyone needs it.", a.Cookie, of)
	case siteCacheStepIgnore:
		a.Say = fmt.Sprintf("The cookie %s keeps out %s. If it is of ads or statistics, the site can ignore it.", a.Cookie, of)
	case siteCacheStepViewed:
		a.Say = fmt.Sprintf("WooCommerce's \"Recently viewed\" widget keeps out %s. The site can ignore its cookie; the widget is then empty in stored pages.", of)
	case siteCacheStepHeader:
		a.Say = fmt.Sprintf("The site's own answer says not to store it (%s): %s.", a.Cookie, of)
		a.Cookie = ""
	case siteCacheStepLonger:
		return a.longer(e, purges, hours, of)
	}
	return true
}

// longer: copies that live longer, in two steps and never over an hour (operator, 2026-12-29). A site whose copies do
// has nothing to gain here: its pages are asked for too rarely.
func (a *SiteCacheAdvice) longer(e SiteCacheEntry, purges, hours int, of string) bool {
	const hour = time.Hour
	life, old := siteCachePageLife(e.Micro), time.Duration(0)
	if e.Micro.Stale != "" {
		old, _ = parseCacheTTL(e.Micro.Stale)
	}
	to, ttl := 5*time.Minute, "5m"
	if life >= hour {
		return false
	} else if life >= to {
		to, ttl = hour, "1h"
	}
	if purges > 0 && time.Duration(hours)*hour/time.Duration(purges) < life {
		a.Step = siteCacheStepPurges
		a.Say = fmt.Sprintf("Its copies went %d times in %d hours because the owner saved or an order came in: longer ones would not help.", purges, hours)
		return true
	}
	a.Say = fmt.Sprintf("Copies end after %s, and %s were fetched anew. Try %s", siteCacheDur(life), of, ttl)
	if strings.HasPrefix(e.Host, "*.") {
		a.Say += ": a change of a site then shows that much later, for a wildcard has no auto-purge."
		return true
	}
	a.Set = &SiteCachePatch{Host: e.Host, Micro: &SiteCacheTierPatch{TTL: &ttl}}
	if stale := "1h"; old < hour {
		a.Set.Micro.Stale = &stale
		a.Say += ", with the old copy for up to 1h more while a new one is fetched"
	} else if old+to > 24*hour {
		a.Set = nil // (more than the edge takes)
	}
	a.Say += "."
	if saves := siteCacheAutoSaves; a.Set != nil && e.AutoPurge == "" {
		a.Set.AutoPurge = &saves
		a.Say += " Its pages would go when the owner saves (WordPress and WooCommerce; another app shows a change when the copy ends)."
	}
	return true
}

// siteCacheDur: "5m", not "5m0s".
func siteCacheDur(d time.Duration) string {
	s := d.String()
	if strings.HasSuffix(s, "m0s") {
		s = s[:len(s)-2]
	}
	if strings.HasSuffix(s, "h0m") {
		s = s[:len(s)-2]
	}
	return s
}

// quiet: the sites that nobody asked for in the last days, for a node that counted others then; nil: it did not, and
// nothing can be told.
func (s *siteCacheHistStore) quiet(sites []string, now time.Time) map[string]bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	today := now.Unix() / 86400
	counted := map[int64]bool{}
	asked := map[string]bool{}
	for site, st := range s.sites {
		for d := today - siteCacheQuietDays; d <= today; d++ { // (a week and the day that runs)
			if st.Days[d] != nil {
				counted[d], asked[site] = true, true
			}
		}
	}
	if len(counted) < siteCacheQuietDays {
		return nil
	}
	out := map[string]bool{}
	for _, h := range sites {
		out[h] = !asked[h]
	}
	return out
}

// siteCacheAdviceRows: every site with the page cache on that want takes, by the rows of the same window.
func (e *Engine) siteCacheAdviceRows(rows []SiteCacheHistoryRow, hours int, want func(string) bool, now time.Time) []SiteCacheAdvice {
	sw := publishedSiteCacheSwitches.Load()
	off := sw != nil && !(sw.SiteCache && sw.MicroCacheEnforce)
	by := map[string]SiteCacheHistoryRow{}
	for _, r := range rows {
		by[r.Host] = r
	}
	var entries []SiteCacheEntry
	var hosts []string
	for _, p := range e.siteCache.List() {
		if p.Micro.Enabled && want(p.Host) {
			entries, hosts = append(entries, p), append(hosts, p.Host)
		}
	}
	quiet := siteCacheHist.quiet(hosts, now)
	out := make([]SiteCacheAdvice, 0, len(entries))
	for _, p := range entries {
		out = append(out, siteCacheAdvise(p, by[p.Host], hours, off, quiet[p.Host], now))
	}
	return out
}
