package webdetector

import (
	"encoding/json"
	"fmt"
	"maps"
	"net/http/httptest"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestSiteCacheAdvice(t *testing.T) {
	now := time.Now()
	entry := func(preset string, change ...func(*SiteCacheEntry)) SiteCacheEntry {
		e := SiteCacheEntry{Host: "a.test", UpdatedAt: now.AddDate(0, 0, -30)}
		if err := applySiteCachePreset(&e, preset); err != nil {
			t.Fatal(err)
		}
		for _, c := range change {
			c(&e)
		}
		return e
	}
	type counts = SiteCacheCounts
	reading := func(people, bots counts, why map[string]int, cookies ...SiteCacheCookieRow) SiteCacheHistoryRow {
		return SiteCacheHistoryRow{Pages: siteCacheHistoryTier(SiteCacheTierHist{People: people, Bots: bots, Why: why}), Cookies: cookies}
	}
	auth := func(name string, n int) SiteCacheCookieRow {
		return SiteCacheCookieRow{Cookie: name, How: siteCacheCookieAuth, Pages: n}
	}
	set := func(name string, n int) SiteCacheCookieRow {
		return SiteCacheCookieRow{Cookie: name, How: siteCacheCookieSet, Pages: n}
	}
	soon := reading(counts{Copy: 100, Fetched: 900}, counts{Fetched: 5000}, nil)
	purged := soon
	purged.Purges = 600
	wild := func(e *SiteCacheEntry) { e.Host = "*.a.test"; e.AutoPurge = "" }
	for name, c := range map[string]struct {
		e          SiteCacheEntry
		row        SiteCacheHistoryRow
		off, quiet bool
		want, set  string // state step pct cookie; the patch
	}{
		"off":                      {e: entry("safe"), row: soon, off: true, want: "off  0 "},
		"nobody":                   {e: entry("safe"), quiet: true, want: "quiet delete 0 "},
		"nobody, just made":        {e: entry("safe", func(e *SiteCacheEntry) { e.UpdatedAt = now.AddDate(0, 0, -2) }), quiet: true, want: "few  0 "},
		"few":                      {e: entry("safe"), row: reading(counts{Copy: 199}, counts{Copy: 5000}, nil), want: "few  0 "},
		"good":                     {e: entry("safe"), row: reading(counts{Copy: 350, Old: 50, Fetched: 600}, counts{}, nil), want: "good  0 "},
		"changed":                  {e: entry("safe", func(e *SiteCacheEntry) { e.UpdatedAt = now.Add(-time.Hour) }), row: soon, want: "little wait 0 "},
		"too soon":                 {e: entry("safe"), row: soon, want: "little longer 90 ", set: `{"host":"a.test","micro":{"ttl":"5m","stale":"1h"},"auto_purge":"saves"}`},
		"still":                    {e: entry("shop"), row: soon, want: "little longer 90 ", set: `{"host":"a.test","micro":{"ttl":"1h"}}`},
		"an hour is the most":      {e: entry("long"), row: soon, want: "little  0 "},
		"a wildcard":               {e: entry("safe", wild), row: soon, want: "little longer 90 "},
		"emptied by the owner":     {e: entry("shop"), row: purged, want: "little purges 90 "},
		"some, and bots do count":  {e: entry("safe"), row: reading(counts{Copy: 200, Fetched: 50, Passed: 750}, counts{Fetched: 9000, Passed: 250}, map[string]int{"auth": 1000}, auth("PHPSESSID", 1000)), want: "some session 75 PHPSESSID"},
		"a session, sent and set":  {e: entry("long"), row: reading(counts{Copy: 100, Fetched: 500, Passed: 400}, counts{}, map[string]int{"auth": 400}, auth("PHPSESSID", 400), set("PHPSESSID", 500)), want: "little session 90 PHPSESSID"},
		"set, then remembered":     {e: entry("safe"), row: reading(counts{Copy: 100, Fetched: 300, Passed: 600}, counts{}, map[string]int{"uncacheable/setcookie": 600}, set("my_lang", 900)), want: "little cookie 90 my_lang"},
		"logins and carts":         {e: entry("safe"), row: reading(counts{Copy: 100, Fetched: 50, Passed: 850}, counts{}, map[string]int{"auth": 850}, auth("wordpress_logged_in_*", 500), auth("woocommerce_items_in_cart", 350)), want: "little  0 "},
		"a cart the page gives":    {e: entry("safe"), row: reading(counts{Copy: 100, Fetched: 900}, counts{}, nil, set("wp_woocommerce_session_*", 900)), want: "little  0 "},
		"recently viewed":          {e: entry("safe"), row: reading(counts{Copy: 100, Fetched: 900}, counts{}, nil, set("woocommerce_recently_viewed", 850)), want: "little viewed 85 woocommerce_recently_viewed"},
		"recently viewed, ignored": {e: entry("long", func(e *SiteCacheEntry) { e.IgnoreViewed = true }), row: reading(counts{Copy: 100, Fetched: 900}, counts{}, nil, set("woocommerce_recently_viewed", 850)), want: "little  0 "},
		"statistics":               {e: entry("safe"), row: reading(counts{Copy: 100, Fetched: 900}, counts{}, nil, set("_clck", 850)), want: "little ignore 85 _clck"},
		"statistics, listed":       {e: entry("long", func(e *SiteCacheEntry) { e.TrackingCookies = []string{"_clck"} }), row: reading(counts{Copy: 100, Fetched: 900}, counts{}, nil, set("_clck", 850)), want: "little  0 "},
		"private":                  {e: entry("safe"), row: reading(counts{Copy: 100, Fetched: 100, Passed: 800}, counts{}, map[string]int{"uncacheable/cache-control": 800}), want: "little header 80 "},
		"parts of pages are none":  {e: entry("safe"), row: reading(counts{Copy: 500, Fetched: 500, Passed: 3000}, counts{Passed: 1000}, map[string]int{"fragment": 3000, "path": 1000}), want: "good  0 "},
		"only small causes":        {e: entry("long"), row: reading(counts{Copy: 200, Fetched: 730, Passed: 70}, counts{}, map[string]int{"auth": 70}, auth("PHPSESSID", 70)), want: "some  0 "},
	} {
		for i := range c.row.Cookies {
			c.row.Cookies[i].ignorable(c.e)
		}
		a := siteCacheAdvise(c.e, c.row, 24, c.off, c.quiet, now)
		if got := fmt.Sprintf("%s %s %d %s", a.State, a.Step, a.Pct, a.Cookie); got != c.want || a.Host != c.e.Host || a.Copies != c.row.Pages.People.Copy+c.row.Pages.People.Old {
			t.Errorf("%s: %q (%s), want %q", name, got, a.Say, c.want)
		}
		if (a.Say == "") != (a.State == siteCacheStateGood) || strings.Contains(a.Say, "m0s") {
			t.Errorf("%s says %q", name, a.Say)
		}
		if a.Step == siteCacheStepIgnore && a.Ignore == "" {
			t.Errorf("%s: nothing to list", name)
		}
		if a.Set == nil {
			if c.set != "" {
				t.Errorf("%s: no patch", name)
			}
			continue
		}
		b, _ := json.Marshal(a.Set)
		if string(b) != c.set {
			t.Errorf("%s: %s", name, b)
		}
		// the daemon takes what it proposes, and does not propose it again
		s := newTestSiteCacheStore(t)
		s.entries["a.test"] = c.e
		e, err := s.Apply(*a.Set, false)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if e.UpdatedAt = c.e.UpdatedAt; true {
			if again := siteCacheAdvise(e, c.row, 24, false, false, now); again.Set != nil && *again.Set.Micro.TTL == *a.Set.Micro.TTL {
				t.Errorf("%s: again", name)
			}
		}
	}
	// an old copy of nearly a day leaves no room for an hour more
	long := entry("normal", func(e *SiteCacheEntry) { e.Micro.Stale = "1430m" })
	if a := siteCacheAdvise(long, soon, 24, false, false, now); a.Step != siteCacheStepLonger || a.Set != nil {
		t.Errorf("%+v", a)
	}
	for d, want := range map[time.Duration]string{time.Minute: "1m", time.Hour: "1h", 5 * time.Second: "5s", 90 * time.Second: "1m30s", 90 * time.Minute: "1h30m", 10 * time.Minute: "10m", 20 * time.Hour: "20h"} {
		if got := siteCacheDur(d); got != want {
			t.Errorf("%v: %s", d, got)
		}
	}
}

func TestSiteCacheQuiet(t *testing.T) {
	now := time.Now()
	today := now.Unix() / 86400
	days := func(from, to int64) *siteCacheSiteHist {
		h := &siteCacheSiteHist{Days: map[int64]*siteCacheBucket{}}
		for d := from; d <= to; d++ {
			h.Days[today-d] = &siteCacheBucket{}
		}
		return h
	}
	s := siteCacheHistStore{sites: map[string]*siteCacheSiteHist{"busy.test": days(0, 20), "gone.test": days(8, 20), "once.test": days(7, 7)}}
	if q := s.quiet([]string{"busy.test", "gone.test", "once.test", "never.test"}, now); q["busy.test"] || !q["gone.test"] || q["once.test"] || !q["never.test"] {
		t.Errorf("%v", q)
	}
	// a node that counted nothing for days knows nothing
	s.sites["busy.test"] = days(0, 5)
	delete(s.sites, "once.test")
	if q := s.quiet([]string{"gone.test"}, now); q != nil {
		t.Errorf("%v", q)
	}
}

func TestSiteCacheAdviceRows(t *testing.T) {
	siteCacheHist.mu.Lock()
	siteCacheHist.sites = map[string]*siteCacheSiteHist{}
	siteCacheHist.mu.Unlock()
	old := publishedSiteCacheSwitches.Load()
	t.Cleanup(func() { publishedSiteCacheSwitches.Store(old) })
	s := newTestSiteCacheStore(t)
	siteCachePut(t, s, SiteCachePatch{Host: "a.test", Preset: "normal"})
	siteCachePut(t, s, SiteCachePatch{Host: "b.test", Preset: "normal"})
	siteCachePut(t, s, SiteCachePatch{Host: "static.test", Static: &SiteCacheTierPatch{Enabled: boolp(true), Recipe: strPtr("static_lean")}})
	siteCachePut(t, s, SiteCachePatch{Host: "try.test", Trial: boolp(true)})
	e := &Engine{siteCache: s}
	ask := func(q string, scope ...string) string {
		w, r := httptest.NewRecorder(), adminReq("GET", "/api/v1/site-cache/history?"+q)
		if len(scope) > 0 {
			r = scopedReq("GET", "/api/v1/site-cache/history?"+q, scope...)
		}
		e.handleSiteCacheHistory(w, r)
		var p struct {
			Sites []SiteCacheAdvice `json:"sites"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &p); err != nil || p.Sites == nil {
			t.Fatalf("%v %s", err, w.Body)
		}
		out := ""
		for _, a := range p.Sites {
			out += a.Host + ":" + a.State + " "
		}
		return out
	}
	publishedSiteCacheSwitches.Store(nil) // not known: as if on
	if got := ask(""); got != "a.test:few b.test:few " {
		t.Error(got)
	}
	if got := ask("host=www.b.test"); got != "b.test:few " {
		t.Error(got)
	}
	if got := ask("", "a.test"); got != "a.test:few " {
		t.Errorf("another's site: %s", got)
	}
	for _, sw := range []SiteCacheSwitches{{SiteCache: true}, {MicroCacheEnforce: true}} {
		PublishSiteCacheSwitches(sw)
		if got := ask("", "a.test"); got != "a.test:off " {
			t.Errorf("%+v: %s", sw, got)
		}
	}
}

func TestSiteCacheStatesAreThePage(t *testing.T) {
	js, err := os.ReadFile("../webui/static/assets/webdet/site-cache-model.js")
	if err != nil {
		t.Fatal(err)
	}
	_, js2, _ := strings.Cut(string(js), "SITE_STATES = ")
	js2, _, _ = strings.Cut(js2, "});")
	got := map[string]string{}
	for _, m := range regexp.MustCompile(`(\w+): \["([^"]*)"`).FindAllStringSubmatch(js2, -1) {
		got[m[1]] = m[2]
	}
	if !maps.Equal(got, siteCacheStateText) {
		t.Errorf("%v, not %v", got, siteCacheStateText)
	}
}
