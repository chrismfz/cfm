package webdetector

// Each site with the page cache on: does it gain from it, and what could be done next (GET /api/v1/site-cache/history,
// `sites`; the page, `cfm webtop site-cache history` and the MCP tool all say what is said here). Nothing is decided or
// changed: a step is the operator's.
//
// It has numbers of its own, not those of the history: only whole pages that people opened, each counted in one place,
// and only since the site's policy last changed. So a cause is measured, never guessed from people's and bots' together.

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
	"time"
)

const (
	siteCacheAdvicePages = 200 // pages before their shares mean something
	siteCacheAdviceGood  = 40  // % from a copy: nothing to do
	siteCacheAdviceSome  = 15
	siteCacheAdviceShare = 10 // % of the pages: below that a cause is not worth a step
	siteCacheQuietDays   = 7
	siteCacheOpenedNames = 8 // cookies an hour of it keeps: enough for the largest cause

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
	siteCacheStepHeader  = "header"  // the site's answers cannot be stored
)

// siteCacheNoPage: reasons not to ask the cache that are of no whole page a visitor opens: a script's fetch of a part, an
// API or admin path, a file's range. They would make a site look worse than it is.
var siteCacheNoPage = []string{"fragment", "path", "method", "range", "event-stream", "authorization", "credential-header", "self-ip", "selfip", "panel", "websocket"}

// siteCacheStateText: the page has the same (site-cache-model.js SITE_STATES; TestSiteCacheStatesAreThePage).
var siteCacheStateText = map[string]string{
	siteCacheStateOff: "off here", siteCacheStateQuiet: "no traffic here", siteCacheStateFew: "too few pages yet",
	siteCacheStateGood: "works well", siteCacheStateSome: "gains some", siteCacheStateLittle: "gains little",
}

// siteCacheOpened are the whole pages people opened. Each is in one place.
type siteCacheOpened struct {
	Copies int `json:"copies,omitempty"`
	// Anew: fetched, and nothing kept the answer from being stored: there was no copy, or it had ended.
	Anew    int            `json:"anew,omitempty"`
	Cookies map[string]int `json:"cookies,omitempty"` // kept out by a cookie, by siteCacheCookieKey
	Why     map[string]int `json:"why,omitempty"`     // by something else
}

func (o *siteCacheOpened) add(p *siteCacheOpened) {
	if p == nil {
		return
	}
	o.Copies += p.Copies
	o.Anew += p.Anew
	for _, m := range []struct{ to, from *map[string]int }{{&o.Cookies, &p.Cookies}, {&o.Why, &p.Why}} {
		for k, n := range *m.from {
			if *m.to == nil {
				*m.to = map[string]int{}
			}
			(*m.to)[k] += n
		}
	}
}

func (o *siteCacheOpened) all() int {
	n := o.Copies + o.Anew
	for _, m := range []map[string]int{o.Cookies, o.Why} {
		for _, c := range m {
			n += c
		}
	}
	return n
}

// opened books a page of people.
func (b *siteCacheBucket) opened(rec *LogRec, cookie string, cut bool) {
	if rec.CacheStatus == 0 && slices.Contains(siteCacheNoPage, rec.CacheWhy) {
		return
	}
	if b.Opened == nil {
		b.Opened = &siteCacheOpened{}
	}
	o := b.Opened
	switch {
	case strings.IndexByte("hrsu", rec.CacheStatus) >= 0:
		o.Copies++
	case cookie != "":
		o.Cookies = bookSiteCacheCookie(o.Cookies, cookie, cut, siteCacheOpenedNames)
	case rec.CacheWhy != "":
		t := SiteCacheTierHist{Why: o.Why} // (for its limit)
		t.why(strings.Clone(rec.CacheWhy), 1)
		o.Why = t.Why
	default:
		o.Anew++
	}
}

// noteSiteCacheAsked: somebody asked for the host today, whatever became of it. Once an hour for each.
func (e *Engine) noteSiteCacheAsked(host string) {
	if e.siteCache == nil || len(host) > 253 {
		return
	}
	now := time.Now()
	if !e.siteCache.firstAsk(host, now.Unix()/3600) {
		return
	}
	p := e.siteCache.policyOf(host, now)
	s, day := &siteCacheHist, now.Unix()/86400
	s.mu.Lock()
	defer s.mu.Unlock()
	s.dayLocked(day)
	if s.since == 0 {
		s.since = now.Unix() / 3600
	}
	if p.host == "" {
		return
	}
	st := s.sites[p.host]
	if st == nil {
		if len(s.sites) >= maxSiteCacheEntries {
			return
		}
		st = &siteCacheSiteHist{Hours: map[int64]*siteCacheBucket{}, Days: map[int64]*siteCacheBucket{}}
		s.sites[p.host] = st
	}
	st.Asked = max(st.Asked, day)
}

func (s *siteCacheHistStore) dayLocked(day int64) {
	if s.days == nil {
		s.days = map[int64]bool{}
	}
	s.days[day] = true
}

// SiteCacheAdvice is one site's.
type SiteCacheAdvice struct {
	Host  string `json:"host"`
	State string `json:"state"`
	// Pages people opened over the last Hours (at most 48, and only since the policy last changed), and the Copies among them.
	Pages  int `json:"pages"`
	Copies int `json:"copies"`
	Hours  int `json:"hours"`
	// Updated: the policy these were read under. Another one since: ask again before doing anything.
	Updated time.Time `json:"policy_updated_at"`
	Step    string    `json:"step,omitempty"`
	// Say: the state's reason and the step, in a sentence or two.
	Say string `json:"say,omitempty"`
	// Pct: how many of the pages the step is about.
	Pct    int    `json:"pct,omitempty"`
	Cookie string `json:"cookie,omitempty"`
	Ignore string `json:"ignore,omitempty"` // the entry for the tracking list, for siteCacheStepIgnore
	// Set: what siteCacheStepLonger would send to /api/v1/site-cache/set.
	Set *SiteCachePatch `json:"set,omitempty"`
	// Causes: where all the pages that were no copy went, the most first; when one site was asked for.
	Causes []SiteCacheCause `json:"causes,omitempty"`
}

// SiteCacheCause is why some of a site's pages were no copy. Each page is in one: with the Copies they are all the Pages.
type SiteCacheCause struct {
	Why    string `json:"why"`              // "anew" (no copy, or it had ended), "cookie", "cookies" (several, not named), or the edge's word
	Cookie string `json:"cookie,omitempty"` // for "cookie"
	How    string `json:"how,omitempty"`    // auth, strict: the visitor sent it; set: the page set it; empty: both
	Pages  int    `json:"pages"`
	Step   string `json:"step,omitempty"` // what can be done about it: ignore, viewed, session, cookie, header
	Ignore string `json:"ignore,omitempty"`
	// List: the entry for the tracking list of a cookie that CFM does not know. Only the site's owner or the operator can
	// tell whether it is of ads or statistics: nothing proposes it.
	List string `json:"list,omitempty"`
	Say  string `json:"say"`
}

// siteCacheOpenedRead is a site's numbers since its policy last changed.
type siteCacheOpenedRead struct {
	siteCacheOpened
	hours, purges int
	quiet         bool // nobody asked for it in a week
}

// openedSince reads a site. quiet needs a week of the node's own counting.
func (s *siteCacheHistStore) openedSince(site string, since, now time.Time) (r siteCacheOpenedRead) {
	s.mu.Lock()
	defer s.mu.Unlock()
	hour, day := now.Unix()/3600, now.Unix()/86400
	from := max(hour-siteCacheHistHours+1, since.Unix()/3600+1, s.since) // (the hour of the change is of both)
	r.hours = int(max(hour-from+1, 0))
	st, counted := s.sites[site], 0
	for d := day - siteCacheQuietDays; d <= day; d++ { // a week and the day that runs
		if s.days[d] {
			counted++
		}
	}
	r.quiet = counted >= siteCacheQuietDays && (st == nil || st.Asked < day-siteCacheQuietDays) && since.Before(now.AddDate(0, 0, -siteCacheQuietDays))
	if st == nil {
		return r
	}
	for h, b := range st.Hours {
		if h >= from && h <= hour && b != nil {
			r.add(b.Opened)
			r.purges += b.Purges
		}
	}
	return r
}

// siteCacheAdvise: e has the page cache on.
func siteCacheAdvise(e SiteCacheEntry, r siteCacheOpenedRead, off bool, now time.Time) SiteCacheAdvice {
	all := r.all()
	a := SiteCacheAdvice{Host: e.Host, Pages: all, Copies: r.Copies, Hours: r.hours, Updated: e.UpdatedAt}
	recent := now.Sub(e.UpdatedAt) < 24*time.Hour
	if recent {
		a.Step, a.Say = siteCacheStepWait, "Changed or purged less than a day ago: look again tomorrow."
	}
	copies := 100 * r.Copies / max(all, 1)
	switch {
	case off:
		a.State, a.Step, a.Say = siteCacheStateOff, "", "The page cache is switched off on this node."
		return a
	case r.quiet:
		a.State, a.Step = siteCacheStateQuiet, siteCacheStepDelete
		a.Say = fmt.Sprintf("Nobody asked for it here in %d days. If the site moved away, delete its policy.", siteCacheQuietDays)
		return a
	case all < siteCacheAdvicePages:
		if a.State = siteCacheStateFew; !recent {
			a.Say = fmt.Sprintf("People opened %d pages in %d hours: too few to tell.", all, r.hours)
		}
		return a
	case copies >= siteCacheAdviceGood:
		a.State, a.Step, a.Say = siteCacheStateGood, "", ""
		return a
	case copies >= siteCacheAdviceSome:
		a.State = siteCacheStateSome
	default:
		a.State = siteCacheStateLittle
	}
	if recent {
		return a
	}

	causes := siteCacheCausesOf(e, r)
	for _, c := range causes {
		b := a
		if b.Pct = 100 * c.pages / all; b.Pct < siteCacheAdviceShare {
			break
		}
		b.Step, b.Cookie, b.Ignore = c.step, c.cookie, c.ignore
		if c.step != "" && b.say(e, r.purges, r.hours) {
			return b
		}
	}
	a.Say = "Nothing to do here: what is left has many small causes, or is asked for too rarely."
	if c := causes[0]; c.step == "" && 100*c.pages/all >= siteCacheAdviceShare {
		a.Say = fmt.Sprintf("Nothing to do here: %s keeps out %d %% of the pages people open", c.what, 100*c.pages/all)
		if strings.HasPrefix(c.what, "the cookie") {
			a.Say += ", and may be a login's or a cart's"
		}
		a.Say += "."
		if e.StrictCookies && strings.HasPrefix(c.what, "the cookie") {
			a.Say = fmt.Sprintf("Strict cookies are on, and %s keeps out %d %% of the pages people open.", c.what, 100*c.pages/all)
		}
	}
	return a
}

// siteCacheCauseOf is a cause before it is worded.
type siteCacheCauseOf struct {
	step, cookie, ignore string
	pages                int
	what                 string // for one without a step
	why, how             string
	row                  SiteCacheCookieRow // for a cookie's
}

// siteCacheCausesOf: the most first.
func siteCacheCausesOf(e SiteCacheEntry, r siteCacheOpenedRead) []siteCacheCauseOf {
	causes := []siteCacheCauseOf{{step: siteCacheStepLonger, pages: r.Anew, why: "anew"}}
	rows, other := siteCacheCookieRows(r.Cookies)
	causes = append(causes, siteCacheCauseOf{pages: other, what: "several cookies", why: "cookies"})
	for _, c := range rows {
		c.ignorable(e)
		step := siteCacheCookieStep(c, e)
		if i := slices.IndexFunc(causes, func(x siteCacheCauseOf) bool { return x.cookie == c.Cookie && x.step == step }); i >= 0 {
			causes[i].pages += c.Pages // sent, and set
			causes[i].how = ""
		} else {
			causes = append(causes, siteCacheCauseOf{step, c.Cookie, c.Ignore, c.Pages, "the cookie " + c.Cookie, "cookie", c.How, c})
		}
	}
	for why, n := range r.Why {
		c := siteCacheCauseOf{cookie: why, pages: n, what: "\"" + why + "\"", why: why}
		if w, ok := strings.CutPrefix(why, "uncacheable/"); w == "setcookie" {
			c.what = "a cookie the pages set"
		} else if ok || strings.HasPrefix(w, "vary-") {
			c.step, c.cookie = siteCacheStepHeader, w
		}
		causes = append(causes, c)
	}
	slices.SortFunc(causes, func(x, y siteCacheCauseOf) int { return cmp.Or(y.pages-x.pages, strings.Compare(x.cookie, y.cookie)) })
	return causes
}

// siteCacheWhyText: a reason of the edge's that is no cookie's and no header's.
var siteCacheWhyText = map[string]string{
	"auth":                  "The visitor had a cookie of a login, a session or a cart.",
	"strict":                "The visitor had a cookie that strict cookies do not know.",
	"cookies":               "Several cookies that there was no room to name.",
	"uncacheable/setcookie": "The page set a cookie, so it is one visitor's.",
	"waf":                   "The WAF had something to say about the request, so its answer is not kept. As it should be.",
	"cookie-size":           "The visitor sent more cookies than the edge reads.",
	"other":                 "Several small reasons that there was no room to name.",
}

// siteCacheCauses words every cause for the page of one site. The proposal of a longer life stays with the site's Step.
func siteCacheCauses(e SiteCacheEntry, r siteCacheOpenedRead) []SiteCacheCause {
	out, all := []SiteCacheCause{}, r.all()
	for _, c := range siteCacheCausesOf(e, r) {
		if c.pages == 0 {
			continue
		}
		x := SiteCacheCause{Why: c.why, Pages: c.pages, Step: c.step, Ignore: c.ignore}
		if c.why == "cookie" {
			x.Cookie, x.How = c.cookie, c.how
		}
		switch {
		case c.why == "anew":
			x.Step = ""
			x.Say = fmt.Sprintf("Nobody had asked for the page a short time before, or its copy had ended: copies live %s", siteCacheDur(siteCachePageLife(e.Micro)))
			if e.Micro.Stale != "" {
				x.Say += ", and the old one " + e.Micro.Stale + " more"
			}
			x.Say += ". Every copy begins with one of these."
			if r.purges > 0 {
				x.Say += fmt.Sprintf(" In these %d hours the owner's saves emptied the site's pages %d times.", r.hours, r.purges)
			}
		case c.step != "":
			a := SiteCacheAdvice{Step: c.step, Pct: 100 * c.pages / all, Cookie: c.cookie}
			a.say(e, r.purges, r.hours)
			x.Say = a.Say
			if c.step == siteCacheStepCookie {
				if _, err := normalizeTrackingCookieNames(append(slices.Clone(e.TrackingCookies), c.cookie), e.AuthCookies); err == nil {
					x.List = c.cookie
					x.Say += " CFM does not know it: only if it is surely of ads or statistics may the site ignore it."
				}
			}
		case c.why == "cookie":
			x.Say = siteCacheKeptCookie(c.row, e)
		default:
			if x.Say = siteCacheWhyText[c.why]; x.Say == "" {
				x.Say = "The edge's reason: " + c.why + "."
			}
		}
		out = append(out, x)
	}
	return out
}

// siteCacheKeptCookie: a cookie that keeps pages out, and nothing to press.
func siteCacheKeptCookie(c SiteCacheCookieRow, e SiteCacheEntry) string {
	name := siteCacheEdgeCookieName(c.Cookie)
	switch {
	case c.Listed || name == siteCacheViewedCookie && e.IgnoreViewed:
		return "The site ignores this cookie now: these pages came before that, or could not be stored for a short time after."
	case siteCacheAuthHas(e.AuthCookies, name):
		return "It is on the site's list of auth cookies."
	case c.How == siteCacheCookieStrict:
		return "The visitor sent it, and strict cookies let by only the ones they know."
	case c.How == siteCacheCookieAuth:
		return "The visitor sent it. By its name it is a login's, a session's, a cart's, or changes the page for its visitor: as it should be."
	case strings.HasPrefix(name, siteCacheConsentPrefix):
		return "The page itself sets this visitor's answer to the consent banner, so it is never stored."
	case name == siteCacheViewedCookie:
		return "WooCommerce's \"Recently viewed\" widget sets it. A site with a policy of its own can ignore it; a wildcard's cannot."
	case siteCacheTrackingNameError(name) == nil: // (only its __Host- or __Secure- is in the way)
		return "The page sets it, so the page is one visitor's. Find what sets it, and whether everyone needs it."
	}
	return "The page sets it, and by its name it is one visitor's (a session, a login, a cart), so CFM never ignores it. Normal for who has a cart or logs in; " +
		"when most pages set it, a plugin or the theme gives it to everyone: find which."
}

// siteCacheSessions: cookies by which an app, or a plugin of one, knows every visitor, logged in or not; as
// siteCacheEdgeCookieName has them. "*": Joomla's, a name of random letters.
var siteCacheSessions = []string{"*", "phpsessid", "laravel_session", "ci_session", "ocsessid", "jsessionid", "asp_net_sessionid", "connect_sid", "sessionid", "sessid", "frontend", "moodlesession"}

func siteCacheOpensSession(name string) bool {
	return slices.Contains(siteCacheSessions, name) || strings.HasPrefix(name, "prestashop-") || strings.HasPrefix(name, "sess") ||
		strings.HasSuffix(name, "_session") || strings.HasSuffix(name, "_sid")
}

// siteCacheCookieStep: what can be done about a cookie that keeps pages out; "" for a login's or a cart's, and for one
// that is dealt with.
func siteCacheCookieStep(c SiteCacheCookieRow, e SiteCacheEntry) string {
	name := siteCacheEdgeCookieName(c.Cookie)
	switch {
	case c.Listed || name == siteCacheViewedCookie && e.IgnoreViewed:
		return ""
	case c.Setting != "":
		return siteCacheStepViewed
	case c.Ignore != "":
		return siteCacheStepIgnore
	case siteCacheAuthHas(e.AuthCookies, name): // (the site's own word)
		return ""
	case siteCacheOpensSession(name):
		return siteCacheStepSession
	case c.How != siteCacheCookieSet || strings.HasPrefix(name, siteCacheConsentPrefix) || siteCacheTrackingNameError(c.Cookie) != nil:
		return "" // (what it is called says that it is one visitor's)
	}
	return siteCacheStepCookie
}

// say words the step; false: there is none after all.
func (a *SiteCacheAdvice) say(e SiteCacheEntry, purges, hours int) bool {
	of := fmt.Sprintf("%d %% of the pages people open", a.Pct)
	if a.Pct == 0 { // (one of many causes: a step is about more)
		of = "under 1 % of the pages people open"
	}
	switch a.Step {
	case siteCacheStepSession:
		by := "Find what does: the app itself, or a plugin."
		if strings.EqualFold(a.Cookie, "PHPSESSID") {
			by = "Mostly a plugin does; PixelYourSite has a setting for it."
		}
		a.Say = fmt.Sprintf("The site opens a session (cookie %s) for its visitors, which keeps out %s. %s CFM never ignores this cookie, for a login may use it.", a.Cookie, of, by)
	case siteCacheStepCookie:
		a.Say = fmt.Sprintf("Pages set the cookie %s, so each is one visitor's: %s. Find what sets it, and whether everyone needs it.", a.Cookie, of)
	case siteCacheStepIgnore:
		a.Say = fmt.Sprintf("The cookie %s keeps out %s. If it is of ads or statistics, the site can ignore it.", a.Cookie, of)
	case siteCacheStepViewed:
		a.Say = fmt.Sprintf("WooCommerce's \"Recently viewed\" widget keeps out %s. The site can ignore its cookie; the widget is then empty in stored pages.", of)
	case siteCacheStepHeader:
		a.Say = fmt.Sprintf("The site's answers cannot be stored (%s): %s. Look at the headers it sends.", a.Cookie, of)
		if by, ok := strings.CutPrefix(a.Cookie, "vary-"); ok {
			a.Say = fmt.Sprintf("The site says that its pages differ by %s (header Vary), so a copy is good for few: %s.", by, of)
			if by == "user-agent" {
				a.Say += " Often a line of its .htaccess does (Header append Vary User-Agent), or a plugin for mobile pages."
			}
		}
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
		a.Say += ". A change of a site then shows that much later, for a wildcard has no auto-purge."
		return true
	}
	if old+to > 24*hour {
		a.Say += ", with a shorter time for the old copy: the two are at most 24h together."
		return true
	}
	a.Set = &SiteCachePatch{Host: e.Host, Micro: &SiteCacheTierPatch{TTL: &ttl}}
	if stale := "1h"; old < hour {
		a.Set.Micro.Stale = &stale
		a.Say += ", with the old copy for up to 1h more while a new one is fetched"
	}
	a.Say += "."
	if saves := siteCacheAutoSaves; e.AutoPurge == "" {
		a.Set.AutoPurge = &saves
		a.Say += " Its pages would go when the owner saves in WordPress or WooCommerce; any other change, an order too, shows when both times end."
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

// siteCacheAdviceRows: every site with the page cache on that want takes.
// causes: with where all its pages went.
func (e *Engine) siteCacheAdviceRows(want func(string) bool, causes bool, now time.Time) []SiteCacheAdvice {
	sw := publishedSiteCacheSwitches.Load()
	off := sw != nil && !(sw.SiteCache && sw.MicroCacheEnforce)
	out := []SiteCacheAdvice{}
	for _, p := range e.siteCache.List() {
		if p.Micro.Enabled && want(p.Host) {
			r := siteCacheHist.openedSince(p.Host, p.UpdatedAt, now)
			a := siteCacheAdvise(p, r, off, now)
			if causes {
				a.Causes = siteCacheCauses(p, r)
			}
			out = append(out, a)
		}
	}
	return out
}
