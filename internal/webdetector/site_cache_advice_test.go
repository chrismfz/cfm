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
	type m = map[string]int
	read := func(copies, anew int, cookies, why m) siteCacheOpenedRead {
		return siteCacheOpenedRead{siteCacheOpened: siteCacheOpened{Copies: copies, Anew: anew, Cookies: cookies, Why: why}, hours: 48}
	}
	soon := read(100, 900, nil, nil)
	purged, some := soon, soon
	purged.purges, some.purges = 600, 40
	stale := func(v string) func(*SiteCacheEntry) { return func(e *SiteCacheEntry) { e.Micro.Stale = v } }
	const viewed, session, cart = "set:woocommerce_recently_viewed", "auth:PHPSESSID", "auth:woocommerce_items_in_cart"
	for name, c := range map[string]struct {
		e         SiteCacheEntry
		r         siteCacheOpenedRead
		off       bool
		want, set string // state step pct cookie; the patch
		say       string
	}{
		"off":                       {e: entry("safe"), r: siteCacheOpenedRead{quiet: true}, off: true, want: "off  0 "},
		"nobody":                    {e: entry("safe"), r: siteCacheOpenedRead{quiet: true}, want: "quiet delete 0 "},
		"few":                       {e: entry("safe"), r: read(199, 0, nil, nil), want: "few  0 ", say: "199 pages in 48 hours"},
		"few, changed":              {e: entry("safe", func(e *SiteCacheEntry) { e.UpdatedAt = now.Add(-time.Hour) }), r: read(9, 0, nil, nil), want: "few wait 0 "},
		"good":                      {e: entry("safe"), r: read(400, 600, nil, nil), want: "good  0 "},
		"good, changed":             {e: entry("safe", func(e *SiteCacheEntry) { e.UpdatedAt = now.Add(-time.Hour) }), r: read(400, 600, nil, nil), want: "good  0 "},
		"nearly good":               {e: entry("long"), r: read(390, 610, nil, nil), want: "some  0 "},
		"some":                      {e: entry("long"), r: read(150, 850, nil, nil), want: "some  0 "},
		"nearly some":               {e: entry("long"), r: read(140, 860, nil, nil), want: "little  0 "},
		"changed yesterday":         {e: entry("safe", func(e *SiteCacheEntry) { e.UpdatedAt = now.Add(-23 * time.Hour) }), r: soon, want: "little wait 0 "},
		"changed before":            {e: entry("shop", func(e *SiteCacheEntry) { e.UpdatedAt = now.Add(-25 * time.Hour) }), r: soon, want: "little longer 90 ", set: `{"host":"a.test","micro":{"ttl":"1h"}}`},
		"too soon":                  {e: entry("safe"), r: soon, want: "little longer 90 ", set: `{"host":"a.test","micro":{"ttl":"5m","stale":"1h"},"auto_purge":"saves"}`, say: "Copies end after 1m, and 90 %"},
		"a short old copy":          {e: entry("normal", stale("30m")), r: soon, want: "little longer 90 ", set: `{"host":"a.test","micro":{"ttl":"1h","stale":"1h"}}`},
		"a long old copy":           {e: entry("normal", stale("3h")), r: soon, want: "little longer 90 ", set: `{"host":"a.test","micro":{"ttl":"1h"}}`},
		"an old copy of a day":      {e: entry("normal", stale("1430m")), r: soon, want: "little longer 90 ", say: "at most 24h"},
		"an hour is the most":       {e: entry("long"), r: soon, want: "little  0 ", say: "too rarely"},
		"a wildcard":                {e: entry("safe", func(e *SiteCacheEntry) { e.Host, e.AutoPurge = "*.a.test", "" }), r: soon, want: "little longer 90 ", say: "no auto-purge"},
		"emptied by the owner":      {e: entry("shop"), r: purged, want: "little purges 90 ", say: "600 times in 48 hours"},
		"emptied now and then":      {e: entry("shop"), r: some, want: "little longer 90 ", set: `{"host":"a.test","micro":{"ttl":"1h"}}`},
		"a session, sent and set":   {e: entry("safe"), r: read(100, 450, m{session: 225, "set:PHPSESSID": 226}, nil), want: "little session 45 PHPSESSID", say: "PixelYourSite"},
		"another app's":             {e: entry("safe"), r: read(10, 0, m{"set:laravel_session": 990}, nil), want: "little session 99 laravel_session", say: "the app itself"},
		"Joomla's":                  {e: entry("safe"), r: read(10, 0, m{"auth:*": 990}, nil), want: "little session 99 *"},
		"a cookie for everyone":     {e: entry("safe"), r: read(100, 0, m{"set:my_lang": 900}, nil), want: "little cookie 90 my_lang"},
		"its own, sent":             {e: entry("long"), r: read(100, 0, m{"auth:my_lang": 900}, nil), want: "little  0 ", say: "my_lang keeps out 90 %"},
		"strict":                    {e: entry("long", func(e *SiteCacheEntry) { e.StrictCookies = true }), r: read(100, 0, m{"strict:my_lang": 900}, nil), want: "little  0 ", say: "Strict cookies are on"},
		"logins and carts":          {e: entry("safe"), r: read(100, 60, m{"auth:wordpress_logged_in_*": 500, cart: 340}, nil), want: "little  0 ", say: "wordpress_logged_in_* keeps out 50 %"},
		"a cart the page gives":     {e: entry("safe"), r: read(100, 0, m{"set:wp_woocommerce_session_*": 900}, nil), want: "little  0 "},
		"an answer to a banner":     {e: entry("safe"), r: read(100, 0, m{"set:cmplz_*": 900}, nil), want: "little  0 "},
		"recently viewed":           {e: entry("safe"), r: read(100, 50, m{viewed: 850}, nil), want: "little viewed 85 woocommerce_recently_viewed"},
		"recently viewed, ignored":  {e: entry("long", func(e *SiteCacheEntry) { e.IgnoreViewed = true }), r: read(100, 50, m{viewed: 850}, nil), want: "little  0 "},
		"statistics":                {e: entry("safe"), r: read(100, 50, m{"set:_clck": 850}, nil), want: "little ignore 85 _clck"},
		"statistics, listed":        {e: entry("long", func(e *SiteCacheEntry) { e.TrackingCookies = []string{"_clck"} }), r: read(100, 50, m{"set:_clck": 850}, nil), want: "little  0 "},
		"private":                   {e: entry("safe"), r: read(0, 100, nil, m{"uncacheable/cache-control": 900}), want: "little header 90 ", say: "(cache-control)"},
		"a cookie without its name": {e: entry("long"), r: read(100, 0, nil, m{"uncacheable/setcookie": 900}), want: "little  0 ", say: "a cookie the pages set"},
		"differs by cookie":         {e: entry("safe"), r: read(10, 90, nil, m{"vary-cookie": 900}), want: "little header 90 ", say: "differ by cookie"},
		"OpenCart, PrestaShop":      {e: entry("safe"), r: read(10, 0, m{"set:PrestaShop-*": 900, "set:shop_sid": 90}, nil), want: "little session 90 PrestaShop-*"},
		"Drupal's":                  {e: entry("safe"), r: read(10, 0, m{"auth:SESS*": 990}, nil), want: "little session 99 SESS*"},
		"the site's own word":       {e: entry("long", func(e *SiteCacheEntry) { e.AuthCookies = []string{"member_id"} }), r: read(100, 0, m{"set:member_id": 500, "auth:member_id": 400}, nil), want: "little  0 ", say: "the cookie member_id keeps out 90 %"},
		"held by the WAF":           {e: entry("safe"), r: read(100, 0, nil, m{"waf": 900}), want: "little  0 ", say: "\"waf\" keeps out 90 %"},
		"names without room":        {e: entry("safe"), r: read(100, 0, m{siteCacheCookieOther: 900}, nil), want: "little  0 ", say: "several cookies"},
		"many small causes":         {e: entry("long"), r: read(200, 710, m{session: 90}, nil), want: "some  0 "},
		"the first one that can be": {e: entry("safe"), r: read(100, 150, m{"auth:wordpress_logged_in_*": 650, session: 100}, nil), want: "little longer 15 ", set: `{"host":"a.test","micro":{"ttl":"5m","stale":"1h"},"auto_purge":"saves"}`},
	} {
		a := siteCacheAdvise(c.e, c.r, c.off, now)
		if got := fmt.Sprintf("%s %s %d %s", a.State, a.Step, a.Pct, a.Cookie); got != c.want || a.Host != c.e.Host || a.Copies != c.r.Copies || !a.Updated.Equal(c.e.UpdatedAt) {
			t.Errorf("%s: %q (%s), want %q", name, got, a.Say, c.want)
		}
		if (a.Say == "") != (a.State == siteCacheStateGood) || strings.Contains(a.Say, "m0s") || !strings.Contains(a.Say, c.say) {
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
		if b, _ := json.Marshal(a.Set); string(b) != c.set {
			t.Errorf("%s: %s", name, b)
		}
		// the daemon takes what it proposes, and does not propose it again
		s := newTestSiteCacheStore(t)
		s.entries["a.test"] = c.e
		e, err := s.Apply(*a.Set, false)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		e.UpdatedAt = c.e.UpdatedAt
		if again := siteCacheAdvise(e, c.r, false, now); again.Set != nil && *again.Set.Micro.TTL == *a.Set.Micro.TTL {
			t.Errorf("%s: again", name)
		}
	}
	for d, want := range map[time.Duration]string{time.Minute: "1m", time.Hour: "1h", 5 * time.Second: "5s", 90 * time.Second: "1m30s", 90 * time.Minute: "1h30m", 10 * time.Minute: "10m", 20 * time.Hour: "20h"} {
		if got := siteCacheDur(d); got != want {
			t.Errorf("%v: %s", d, got)
		}
	}
}

// Where the pages went: every page in one cause, the most first, each with a word on it.
func TestSiteCacheCauses(t *testing.T) {
	e := SiteCacheEntry{Host: "a.test", TrackingCookies: []string{"_x"}, AuthCookies: []string{"member_id"}}
	if err := applySiteCachePreset(&e, "normal"); err != nil {
		t.Fatal(err)
	}
	r := siteCacheOpenedRead{hours: 48, purges: 3, siteCacheOpened: siteCacheOpened{Copies: 10, Anew: 60,
		Cookies: map[string]int{"set:woocommerce_cart_hash": 50, "auth:PHPSESSID": 20, "set:PHPSESSID": 25, "auth:wordpress_logged_in_*": 30, "set:_clck": 15,
			"set:_x": 9, "auth:member_id": 8, "set:cmplz_*": 7, siteCacheCookieOther: 6},
		Why: map[string]int{"vary-user-agent": 900, "waf": 5, "uncacheable/setcookie": 4, "uncacheable/cache-control": 3, "new-word": 2}}}
	want := []struct {
		id, step, say string
		pages         int
	}{
		{"vary-user-agent", "header", ".htaccess", 900},
		{"anew", "", "copies live 5m, and the old one 1h more. Every copy begins with one of these. In these 48 hours the owner's saves emptied the site's pages 3 times.", 60},
		{"woocommerce_cart_hash", "", "a plugin or the theme gives it to everyone", 50},
		{"PHPSESSID", "session", "PixelYourSite", 45},
		{"wordpress_logged_in_*", "", "as it should be", 30},
		{"_clck", "ignore", "can ignore it", 15},
		{"_x", "", "ignores this cookie now", 9},
		{"member_id", "", "list of auth cookies", 8},
		{"cmplz_*", "", "consent banner", 7},
		{"cookies", "", "no room to name", 6},
		{"waf", "", "The WAF", 5},
		{"uncacheable/setcookie", "", "one visitor's", 4},
		{"uncacheable/cache-control", "header", "(cache-control)", 3},
		{"new-word", "", "The edge's reason: new-word.", 2},
	}
	got, sum := siteCacheCauses(e, r), r.Copies
	if len(got) != len(want) {
		t.Fatalf("%d: %+v", len(got), got)
	}
	for i, c := range got {
		w, id := want[i], c.Why
		if c.Why == "cookie" {
			id = c.Cookie
		}
		if id != w.id || c.Step != w.step || c.Pages != w.pages || !strings.Contains(c.Say, w.say) || (c.Ignore != "") != (c.Step == siteCacheStepIgnore) {
			t.Errorf("%+v, not %+v", c, w)
		}
		sum += c.Pages
	}
	if sum != r.all() {
		t.Errorf("%d pages of %d", sum, r.all())
	}
	// one cookie, sent and set, with a step for one of them alone: two causes, told apart
	e.StrictCookies = true
	got = siteCacheCauses(e, siteCacheOpenedRead{siteCacheOpened: siteCacheOpened{Cookies: map[string]int{"strict:foo_pref": 4, "set:foo_pref": 3, "auth:PHPSESSID": 1, "set:PHPSESSID": 1}}})
	if len(got) != 3 || got[0].How != siteCacheCookieStrict || got[1].How != siteCacheCookieSet || got[1].Cookie != got[0].Cookie || got[2].How != "" {
		t.Errorf("%+v", got)
	}
	// a cookie that CFM does not know: the entry a person may list, which a save takes; never a login's, a session's or a cart's
	if got[0].List != "" || got[1].List != "foo_pref" || got[2].List != "" {
		t.Errorf("%+v", got)
	}
	s := newTestSiteCacheStore(t)
	s.entries["a.test"] = e
	list := append([]string{got[1].List}, e.TrackingCookies...)
	if _, err := s.Apply(SiteCachePatch{Host: "a.test", TrackingCookies: &list}, false); err != nil {
		t.Error(err)
	}
	for _, name := range []string{"woocommerce_cart_hash", "PHPSESSID", "wordpress_logged_in_*", "my_session", "member_id", "cmplz_*", "_clck", "__Host-x", "shop_cart", "a b"} {
		for _, c := range siteCacheCauses(e, siteCacheOpenedRead{siteCacheOpened: siteCacheOpened{Cookies: map[string]int{"set:" + name: 9}}}) {
			if c.List != "" {
				t.Errorf("%s may be listed: %+v", name, c)
			}
		}
	}
	wild := SiteCacheEntry{Host: "*.a.test", Micro: e.Micro}
	for _, c := range siteCacheCauses(wild, siteCacheOpenedRead{siteCacheOpened: siteCacheOpened{Cookies: map[string]int{"set:woocommerce_recently_viewed": 1, "set:__Secure-pref": 1}, Why: map[string]int{"other": 1}}}) {
		if strings.Contains(c.Say, "by its name") || strings.Contains(c.Say, "The edge's reason") {
			t.Errorf("%+v", c)
		}
	}
	if got := siteCacheCauses(e, siteCacheOpenedRead{}); len(got) != 0 {
		t.Errorf("%+v", got)
	}
}

func adviceHist(t *testing.T) *siteCacheHistStore {
	s := &siteCacheHist
	reset := func() {
		s.mu.Lock()
		s.sites, s.days, s.since = map[string]*siteCacheSiteHist{}, nil, 0
		s.mu.Unlock()
	}
	reset()
	t.Cleanup(reset)
	return s
}

func adviceAsk(t *testing.T, e *Engine, q string, scope ...string) (out string, sites []SiteCacheAdvice) {
	t.Helper()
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
	for _, a := range p.Sites {
		out += a.Host + ":" + a.State + " "
	}
	return out, p.Sites
}

// What a log line counts for, from the line to the answer.
func TestSiteCacheOpened(t *testing.T) {
	h := adviceHist(t)
	s := newTestSiteCacheStore(t)
	siteCachePut(t, s, SiteCachePatch{Host: "a.test", Preset: "safe"})
	entry := s.entries["a.test"]
	entry.UpdatedAt = time.Now().AddDate(0, 0, -3)
	s.entries["a.test"] = entry
	e := &Engine{siteCache: s}
	line := func(ua, up, ext string) {
		t.Helper()
		rec, ok := parseSocketTSV(fmt.Sprintf("%d.000\t192.0.2.1\ta.test\tGET\t/x\tHTTP/2.0\t200\t9\t0.1\t0.1\t-\t%s\t%s\t0\t-\t-\t%s", time.Now().Unix(), ua, up, ext))
		if !ok {
			t.Fatal("not a line")
		}
		e.noteSiteCache(&rec)
	}
	const person, micro, site = "mozilla/5.0 (windows nt 10.0) chrome/130", "cfm_apache_micro", "cfm_apache"
	for _, ext := range []string{`{"cs":"h"}`, `{"cs":"u"}`, `{"cs":"m"}`, `{"cs":"m","cy":"uncacheable/cache-control"}`, `{"cs":"e","cn":"PHPSESSID"}`} {
		line(person, micro, ext)
		line("googlebot/2.1", micro, ext) // not a person
	}
	for _, ext := range []string{`{"cy":"auth","cn":"PHPSESSID"}`, `{"cy":"uncacheable/cache-control"}`, `{"cy":"fragment"}`, `{"cy":"path"}`} {
		line(person, site, ext)
	}
	line(person, "cfm_apache_static", `{"cs":"h"}`)
	if r := h.openedSince("a.test", entry.UpdatedAt, time.Now()); r.all() != 7 || r.hours != 1 {
		t.Errorf("an hour after the upgrade: %d in %d hours", r.all(), r.hours)
	}
	h.mu.Lock()
	h.since -= 100
	h.mu.Unlock()
	h.notePurge("a.test", time.Now())
	r := h.openedSince("a.test", entry.UpdatedAt, time.Now())
	if r.purges != 1 {
		t.Errorf("%d purges", r.purges)
	}
	if got := fmt.Sprint(r.Copies, r.Anew, r.Cookies, r.Why, r.all(), r.hours); got != "2 1 map[auth:PHPSESSID:1 set:PHPSESSID:1] map[uncacheable/cache-control:2] 7 48" {
		t.Error(got)
	}
	if _, a := adviceAsk(t, e, ""); a[0].Pages != 7 || a[0].Copies != 2 || a[0].State != siteCacheStateFew {
		t.Errorf("%+v", a)
	}
	if row := h.rows(24, false, func(string) bool { return true }, time.Now())[0]; row.Pages.People.Parts != 2 || row.Pages.People.Passed != 4 || row.Pages.People.Fetched != 3 {
		t.Errorf("%+v", row.Pages.People)
	}
	// only since the policy changed, and without the hour in which it did
	if r := h.openedSince("a.test", time.Now(), time.Now()); r.all() != 0 || r.hours != 0 {
		t.Errorf("%+v", r)
	}
}

// "No traffic" is no request at all, for a week in which the node counted.
func TestSiteCacheQuiet(t *testing.T) {
	h := adviceHist(t)
	s := newTestSiteCacheStore(t)
	for _, host := range []string{"moves.test", "gone.test", "new.test"} {
		siteCachePut(t, s, SiteCachePatch{Host: host, Preset: "safe"})
		if e := s.entries[host]; host != "new.test" {
			e.UpdatedAt = time.Now().AddDate(0, 0, -20)
			s.entries[host] = e
		}
	}
	e := &Engine{siteCache: s}
	e.noteSiteCache(&LogRec{Host: "www.moves.test", Method: "get", Status: 301, UpstreamName: "cfm_apache"}) // no page, no word of the cache
	e.noteSiteCache(&LogRec{Host: "none.test", Status: 503})
	if h.sites["none.test"] != nil || h.sites["moves.test"].Asked == 0 {
		t.Error("asked")
	}
	h.sites["moves.test"].Asked = 0
	s.asks = nil
	e.noteSiteCache(&LogRec{Host: "moves.test", Method: "post", Status: 503})
	if h.sites["moves.test"].Asked == 0 {
		t.Error("a site in maintenance is asked for")
	}
	if s.firstAsk("moves.test", s.asks["moves.test"]) || !s.firstAsk("moves.test", s.asks["moves.test"]+1) {
		t.Error("once in each hour")
	}
	for i := range 10050 {
		s.firstAsk(fmt.Sprint(i), 1)
	}
	if len(s.asks) > 10000 {
		t.Error("no limit")
	}
	if got, _ := adviceAsk(t, e, ""); got != "gone.test:few moves.test:few new.test:few " {
		t.Errorf("after one day: %s", got)
	}
	day := time.Now().Unix() / 86400
	h.mu.Lock()
	for d := day - 6; d <= day; d++ {
		h.dayLocked(d)
	}
	h.sites["gone.test"] = &siteCacheSiteHist{Asked: day - 8}
	h.mu.Unlock()
	want := "gone.test:quiet moves.test:few new.test:few "
	if got, _ := adviceAsk(t, e, ""); got != want {
		t.Error(got)
	}
	h.mu.Lock()
	for _, d := range []int64{day - 7, day - 1, day - 8} { // the last leaves it as it was
		h.sites["gone.test"].Asked = d
		h.mu.Unlock()
		if got, _ := adviceAsk(t, e, "host=gone.test"); (got == "gone.test:quiet ") != (d == day-8) {
			t.Errorf("asked %d days ago: %s", day-d, got)
		}
		h.mu.Lock()
	}
	h.mu.Unlock()
	// a restart keeps it; what is too old goes
	path := t.TempDir() + "/h.gz"
	if err := h.save(path); err != nil {
		t.Fatal(err)
	}
	h.mu.Lock()
	h.sites, h.days = map[string]*siteCacheSiteHist{}, nil
	h.mu.Unlock()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := h.load(f, time.Now()); err != nil {
		t.Fatal(err)
	}
	if got, _ := adviceAsk(t, e, ""); got != want {
		t.Errorf("after a restart: %s", got)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.sites["gone.test"].Asked = day - 7
	h.pruneLocked(day * 24)
	if len(h.sites) != 2 || len(h.days) != 7 {
		t.Errorf("%d %v", len(h.sites), h.days)
	}
	if h.pruneLocked((day + 40) * 24); len(h.sites) != 0 || len(h.days) != 0 {
		t.Errorf("%d %v", len(h.sites), h.days)
	}
}

func TestSiteCacheAdviceRows(t *testing.T) {
	adviceHist(t)
	old := publishedSiteCacheSwitches.Load()
	t.Cleanup(func() { publishedSiteCacheSwitches.Store(old) })
	s := newTestSiteCacheStore(t)
	siteCachePut(t, s, SiteCachePatch{Host: "a.test", Preset: "normal"})
	siteCachePut(t, s, SiteCachePatch{Host: "b.test", Preset: "normal"})
	siteCachePut(t, s, SiteCachePatch{Host: "static.test", Static: &SiteCacheTierPatch{Enabled: boolp(true), Recipe: strPtr("static_lean")}})
	siteCachePut(t, s, SiteCachePatch{Host: "try.test", Trial: boolp(true)})
	e := &Engine{siteCache: s}
	publishedSiteCacheSwitches.Store(nil) // not known: as if on
	for _, c := range [][]string{{"", "a.test:few b.test:few "}, {"host=www.b.test", "b.test:few "}, {"", "a.test:few ", "a.test"}} {
		if got, _ := adviceAsk(t, e, c[0], c[2:]...); got != c[1] {
			t.Errorf("%v: %s", c, got)
		}
	}
	for _, sw := range []SiteCacheSwitches{{SiteCache: true}, {MicroCacheEnforce: true}} {
		PublishSiteCacheSwitches(sw)
		if got, _ := adviceAsk(t, e, "", "a.test"); got != "a.test:off " {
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
