package webdetector

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"
)

func siteCachePut(t *testing.T, s *siteCacheStore, p SiteCachePatch) SiteCacheEntry {
	t.Helper()
	e, err := s.Apply(p, false)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func microPatch(ttl string) *SiteCacheTierPatch {
	on, recipe := true, "micro_custom"
	return &SiteCacheTierPatch{Enabled: &on, Recipe: &recipe, TTL: &ttl}
}

// www.x and x are one site, unless something stored says otherwise.
func TestSiteCacheTwin(t *testing.T) {
	hosts := func(s *siteCacheStore) string {
		var out []string
		for _, r := range s.PolicyFeed() {
			out = append(out, fmt.Sprintf("%s=%d", r.Host, r.Generation%1000000))
		}
		return strings.Join(out, " ")
	}
	s := newTestSiteCacheStore(t)
	a := siteCachePut(t, s, SiteCachePatch{Host: "a.test", Micro: microPatch("30s")}).Generation % 1000000
	b := siteCachePut(t, s, SiteCachePatch{Host: "www.b.test", Micro: microPatch("30s")}).Generation % 1000000
	if got, want := hosts(s), fmt.Sprintf("a.test=%d b.test=%d www.a.test=%d www.b.test=%d", a, b, a, b); got != want {
		t.Errorf("%s, not %s", got, want)
	}
	for in, want := range map[string]string{"www.a.test": "a.test", "a.test": "a.test", "b.test": "www.b.test", "c.test": "c.test"} {
		if got := s.Owner(in); got != want {
			t.Errorf("owner of %s: %s", in, got)
		}
	}
	if k, e, ok := s.PolicyFor("WWW.a.test:443"); !ok || k != "www.a.test" || e.Host != "a.test" {
		t.Errorf("%s %+v %v", k, e, ok)
	}
	// a row of its own: two that exist stay two
	own := siteCachePut(t, s, SiteCachePatch{Host: "www.a.test", Micro: microPatch("60s")}).Generation % 1000000
	if got := hosts(s); !strings.Contains(got, fmt.Sprintf("www.a.test=%d", own)) || strings.Count(got, "www.a.test") != 1 {
		t.Errorf("%s", got)
	}
	// an opt-out of the other name holds
	off := false
	siteCachePut(t, s, SiteCachePatch{Host: "b.test", Static: &SiteCacheTierPatch{Enabled: &off}, Micro: &SiteCacheTierPatch{Enabled: &off}})
	if got := hosts(s); strings.Contains(got, " b.test") {
		t.Errorf("%s", got)
	}
	// a wildcard, armed or not, says what www.c.test is
	siteCachePut(t, s, SiteCachePatch{Host: "*.c.test", Static: &SiteCacheTierPatch{Enabled: &off}, Micro: &SiteCacheTierPatch{Enabled: &off}})
	siteCachePut(t, s, SiteCachePatch{Host: "c.test", Micro: microPatch("30s")})
	if got := hosts(s); strings.Contains(got, "www.c.test") {
		t.Errorf("%s", got)
	}
	for in, want := range map[string]string{"*.a.test": "", "www.test": "", "test": "", "10.0.0.1": "", "x.a.test": "www.x.a.test", "www.x.a.test": "x.a.test"} {
		if got := siteCacheTwin(in); got != want {
			t.Errorf("twin of %s: %q", in, got)
		}
	}
	// a row this build cannot load is the other name's own
	path := s.path
	if err := os.WriteFile(path, []byte(`[{"host":"d.test","generation":1758585600001,"static":{"enabled":true,"recipe":"static_lean"},"micro":{"enabled":false}},{"host":"www.d.test","generation":1758585600002,"new":1}]`), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := hosts(newSiteCacheStore(path)); strings.Contains(got, "www.d.test") {
		t.Errorf("%s", got)
	}
}

func TestSiteCacheStaleAndAutoPurgeSettings(t *testing.T) {
	s := newTestSiteCacheStore(t)
	set := func(p SiteCachePatch) (string, error) {
		e, err := s.Apply(p, false)
		return e.Micro.TTL + "/" + e.Micro.Stale + "/" + e.AutoPurge, err
	}
	str := func(v string) *string { return &v }
	for _, x := range []struct {
		what string
		p    SiteCachePatch
		want string // "" = refused
	}{
		{"new, a minute", SiteCachePatch{Host: "a.test", Micro: microPatch("60s")}, "60s//"},
		{"new, more", SiteCachePatch{Host: "b.test", Micro: microPatch("61s")}, "61s//saves"},
		{"new, more, but off", SiteCachePatch{Host: "c.test", Micro: microPatch("1h"), AutoPurge: str("off")}, "1h//"},
		{"new, a wildcard", SiteCachePatch{Host: "*.w.test", Micro: microPatch("1h")}, "1h//"},
		{"an old one keeps none", SiteCachePatch{Host: "a.test", Micro: microPatch("1h")}, "1h//"},
		{"a window", SiteCachePatch{Host: "a.test", Micro: &SiteCacheTierPatch{Stale: str("6H")}}, "1h/6h/"},
		{"both a day at most", SiteCachePatch{Host: "a.test", Micro: &SiteCacheTierPatch{Stale: str("23h")}}, "1h/23h/"},
		{"more", SiteCachePatch{Host: "a.test", Micro: &SiteCacheTierPatch{Stale: str("24h")}}, ""},
		{"overflowing", SiteCachePatch{Host: "a.test", Micro: &SiteCacheTierPatch{Stale: str("200000d")}}, ""},
		{"less", SiteCachePatch{Host: "a.test", Micro: &SiteCacheTierPatch{Stale: str("4s")}}, ""},
		{"none", SiteCachePatch{Host: "a.test", Micro: &SiteCacheTierPatch{Stale: str("")}}, "1h//"},
		{"not a word", SiteCachePatch{Host: "a.test", AutoPurge: str("yes")}, ""},
		{"a wildcard's", SiteCachePatch{Host: "*.w.test", AutoPurge: str("saves")}, ""},
		{"static files'", SiteCachePatch{Host: "a.test", Static: &SiteCacheTierPatch{Stale: str("1h")}}, ""},
		{"a preset", SiteCachePatch{Host: "a.test", Preset: "Normal"}, "5m/1h/saves"},
		{"and more said", SiteCachePatch{Host: "a.test", Preset: "shop", Micro: &SiteCacheTierPatch{TTL: str("2m")}}, "2m/1h/orders"},
		{"safe is safe", SiteCachePatch{Host: "new.test", Preset: "safe"}, "60s//"},
		{"for a wildcard", SiteCachePatch{Host: "*.w.test", Preset: "long"}, "1h/6h/"},
		{"unknown", SiteCachePatch{Host: "a.test", Preset: "x"}, ""},
	} {
		got, err := set(x.p)
		if err != nil {
			got = ""
		}
		if got != x.want {
			t.Errorf("%s: %q, not %q (%v)", x.what, got, x.want, err)
		}
	}
	// another window is another version of the pages, and not of the files
	was, _ := s.Get("a.test")
	now := siteCachePut(t, s, SiteCachePatch{Host: "a.test", Micro: &SiteCacheTierPatch{Stale: str("30m")}})
	if now.Generation != was.Generation || now.PageGeneration <= was.PageGeneration {
		t.Errorf("%+v after %+v", now, was)
	}
}

// The admin page has the presets too.
func TestSiteCachePresetsAreThePage(t *testing.T) {
	js, err := os.ReadFile("../webui/static/assets/webdet/site-cache-model.js")
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]struct{ TTL, Stale, AutoPurge string }{}
	for _, m := range regexp.MustCompile(`(?m)^  (\w+): \{ ttl: "(\w*)", stale: "(\w*)", autoPurge: "(\w*)" \},$`).FindAllSubmatch(js, -1) {
		got[string(m[1])] = struct{ TTL, Stale, AutoPurge string }{string(m[2]), string(m[3]), string(m[4])}
	}
	if !maps.Equal(got, siteCachePresets) {
		t.Errorf("%v, not %v", got, siteCachePresets)
	}
}

func TestSiteCacheAutoPurge(t *testing.T) {
	s := newTestSiteCacheStore(t)
	siteCachePut(t, s, SiteCachePatch{Host: "saves.test", Preset: "normal"})
	siteCachePut(t, s, SiteCachePatch{Host: "shop.test", Preset: "shop"})
	siteCachePut(t, s, SiteCachePatch{Host: "off.test", Preset: "safe"})
	e := &Engine{siteCache: s}
	siteCacheAuto.mu.Lock()
	siteCacheAuto.sites = map[string]*siteCacheAutoSite{}
	siteCacheAuto.mu.Unlock()
	siteCacheAuto.use(s)
	pages := func(h string) int64 { x, _ := s.Get(h); return x.PageGeneration }
	settled := func(h string, was int64) bool {
		for range 100 {
			if pages(h) != was {
				return true
			}
			time.Sleep(5 * time.Millisecond)
		}
		return false
	}
	site, _ := s.Get("saves.test")
	e.noteWrote("www.saves.test", 1) // its other name
	if !settled("saves.test", 0) {
		t.Fatal("a save did not purge")
	}
	first := pages("saves.test")
	if now, _ := s.Get("saves.test"); now.Generation != site.Generation || !now.UpdatedAt.Equal(site.UpdatedAt) {
		t.Errorf("not the pages alone: %+v after %+v", now, site)
	}
	// more within ten seconds: one is due at their end, and only one
	e.noteWrote("saves.test", 1)
	e.noteWrote("saves.test", 1)
	siteCacheAuto.mu.Lock()
	st := siteCacheAuto.sites["saves.test"]
	waiting := st.waiting
	siteCacheAuto.mu.Unlock()
	if !waiting || pages("saves.test") != first {
		t.Errorf("waiting %v, %d after %d", waiting, pages("saves.test"), first)
	}
	// a config reload: another store over the same file, where more is changed
	s = newSiteCacheStore(s.path)
	siteCachePut(t, s, SiteCachePatch{Host: "later.test", Preset: "safe"})
	siteCacheAuto.use(s)
	e = &Engine{siteCache: s}
	FlushSiteCacheAutoPurges() // what the timer runs, or a stop of the daemon
	if pages("saves.test") <= first {
		t.Error("the last save does not count")
	}
	last := pages("saves.test")
	siteCacheAuto.purge("saves.test") // the timer after it: done already
	if again := newSiteCacheStore(s.path); pages("saves.test") != last || !again.policyOf("later.test", time.Now()).micro {
		t.Error("purged twice, or by an old store")
	}
	e.noteWrote("saves.test", 2) // an order: not this site's
	e.noteWrote("off.test", 1)
	e.noteWrote("none.test", 1)
	e.noteWrote("shop.test", 2)
	if !settled("shop.test", 0) {
		t.Error("an order did not purge")
	}
	if pages("off.test") != 0 {
		t.Error("a site that did not ask for it")
	}
}

func TestSiteCacheHistory(t *testing.T) {
	s := newTestSiteCacheStore(t)
	siteCachePut(t, s, SiteCachePatch{Host: "h.test", Preset: "normal"})
	e := &Engine{siteCache: s}
	siteCacheHist.mu.Lock()
	siteCacheHist.sites = map[string]*siteCacheSiteHist{}
	siteCacheHist.mu.Unlock()
	const person, robot = "mozilla/5.0 (windows nt 10.0) chrome/130", "googlebot/2.1"
	now := float64(time.Now().Unix())
	line := func(host, ua, up, ext string, status, bytes int, urt string, ts float64) {
		rec, ok := parseSocketTSV(fmt.Sprintf("%.3f\t192.0.2.1\t%s\tGET\t/x\tHTTP/2.0\t%d\t%d\t0.1\t%s\t-\t%s\t%s\t0\t-\t-\t%s", ts, host, status, bytes, urt, ua, up, ext))
		if !ok {
			t.Fatal("not a line")
		}
		e.noteSiteCache(&rec)
	}
	micro := "cfm_apache_micro"
	line("h.test", person, micro, `{"cr":2,"cs":"m"}`, 200, 1000, "0.5", now)
	line("www.h.test", person, micro, `{"cs":"h"}`, 200, 1000, "-", now)
	line("h.test", person, micro, `{"px":1,"cs":"s"}`, 200, 500, "-", now)
	line("h.test", robot, micro, `{"cs":"e"}`, 200, 1000, "1.5", now)
	line("h.test", robot, micro, `{"cs":"u"}`, 200, 1000, "-", now)
	line("h.test", person, "cfm_apache", `{"cy":"auth"}`, 200, 9, "0.2", now)
	line("h.test", person, "cfm_apache", `{"cy":"uncacheable/setcookie"}`, 200, 9, "0.2", now)
	line("h.test", person, "cfm_apache_static", `{"cs":"h"}`, 200, 9, "-", now) // its files are not cached
	line("h.test", person, micro, `{"cs":"m"}`, 404, 9, "0.2", now)
	line("other.test", person, micro, `{"cs":"m"}`, 200, 9, "0.2", now)
	line("h.test", person, micro, `{"cs":"h"}`, 200, 9, "-", now+7200) // beyond now
	line("h.test", person, micro, `{"cs":"h"}`, 200, 9, "-", now-60*86400)
	ask := func(q string) string {
		w := httptest.NewRecorder()
		e.handleSiteCacheHistory(w, adminReq("GET", "/api/v1/site-cache/history?"+q))
		return strings.TrimSpace(w.Body.String())
	}
	const want = `{"host":"h.test","pages":{"people":{"copy":1,"old":1,"fetched":1,"passed":2},"bots":{"copy":0,"old":1,"fetched":1},` +
		`"bytes":2500,"fetch_ms":2000,"fetch_n":2,"why":{"auth":1,"uncacheable/setcookie":1},"people_copy_pct":40,"saved_seconds":3},` +
		`"static":{"people":{"copy":0,"fetched":0},"bots":{"copy":0,"fetched":0},"people_copy_pct":null,"saved_seconds":null},"auto_purges":0`
	for _, q := range []string{"", "hours=720", "host=www.h.test"} {
		if got := ask(q); !strings.Contains(got, want) {
			t.Errorf("%q: %s", q, got)
		}
	}
	if got := ask("host=other.test"); !strings.Contains(got, `"rows":[]`) || !strings.Contains(got, `"policy":""`) {
		t.Errorf("%s", got)
	}
	// one site: whose policy it is, and its hours, the bots' apart
	if got := ask("host=www.h.test"); !strings.Contains(got, `"policy":"h.test"`) ||
		!strings.Contains(got, `"copies":3,"fetched":2,"passed":2,"bots_copies":1,"bots_fetched":1,"bytes":2500}`) {
		t.Errorf("%s", got)
	}
	if got := ask(""); strings.Contains(got, `"policy"`) || strings.Contains(got, `"causes"`) || strings.Contains(got, `"points"`) {
		t.Errorf("%s", got)
	}
	if got := ask("hours=721"); !strings.Contains(got, "1 to 720") {
		t.Errorf("%s", got)
	}
	// the file, and what is too old
	path := t.TempDir() + "/h.gz"
	if err := siteCacheHist.save(path); err != nil {
		t.Fatal(err)
	}
	file, _ := os.ReadFile(path)
	other := siteCacheHistStore{sites: map[string]*siteCacheSiteHist{}}
	if n, err := other.load(bytes.NewReader(file), time.Now()); n != 1 || err != nil {
		t.Errorf("%d %v", n, err)
	}
	all := func(string) bool { return true }
	if rows := other.rows(24, false, all, time.Now()); len(rows) != 1 || rows[0].Pages.People.Copy != 1 {
		t.Errorf("%+v", rows)
	}
	later := siteCacheHistStore{sites: map[string]*siteCacheSiteHist{}}
	if n, _ := later.load(bytes.NewReader(file), time.Now().Add(29*24*time.Hour)); n != 1 {
		t.Error("29 days later the day is still there")
	}
	if rows := later.rows(720, false, all, time.Now().Add(29*24*time.Hour)); len(rows) != 1 {
		t.Errorf("%+v", rows)
	}
	gone := siteCacheHistStore{sites: map[string]*siteCacheSiteHist{}}
	if n, _ := gone.load(bytes.NewReader(file), time.Now().Add(31*24*time.Hour)); n != 0 {
		t.Error("31 days later it is not")
	}
	if _, err := gone.load(strings.NewReader("x"), time.Now()); err == nil {
		t.Error("not a file of ours")
	}
	if got := parseIngestExt(`{"cs":"x","cy":"` + strings.Repeat("a", 41) + `","cw":3}`); got.CacheStatus != 0 || got.CacheWhy != "" || got.CacheWrote != 0 {
		t.Errorf("%+v", got)
	}
	if got := parseIngestExt(`{"px":1,"cw":2}`); got.CacheWrote != 2 {
		t.Errorf("%+v", got)
	}
}

// The other name of a site: read and purged by either, within the caller's scope.
func TestSiteCacheTwinAPI(t *testing.T) {
	s := newTestSiteCacheStore(t)
	siteCachePut(t, s, SiteCachePatch{Host: "x.test", Micro: microPatch("30s")})
	e := &Engine{siteCache: s, siteCacheStats: newSiteCacheStatsStore()}
	e.siteCacheStats.put("x.test", map[string]int{"HIT": 2})
	e.siteCacheStats.put("www.x.test", map[string]int{"HIT": 1})
	if rows := e.SiteCacheStatsAll(); len(rows) != 1 || rows[0].Host != "x.test" || rows[0].Hit != 3 {
		t.Errorf("%+v", rows)
	}
	if row, ok := e.SiteCacheStatsHost("www.x.test", nil); !ok || row.Hit != 3 {
		t.Errorf("%+v %v", row, ok)
	}
	if row, ok := e.SiteCacheStatsHost("www.x.test", map[string]struct{}{"www.x.test": {}}); ok {
		t.Errorf("a row outside the scope: %+v", row)
	}
	was, _ := s.Get("x.test")
	w := httptest.NewRecorder()
	e.handleSiteCachePurge(w, adminReq("POST", "/api/v1/site-cache/purge?host=www.x.test&path=https://www.x.test/a"))
	if now, _ := s.Get("x.test"); w.Code != 200 || len(now.Purged) != 1 {
		t.Errorf("%d %s", w.Code, w.Body)
	}
	w = httptest.NewRecorder()
	e.handleSiteCachePurge(w, adminReq("POST", "/api/v1/site-cache/purge?host=www.x.test"))
	if now, _ := s.Get("x.test"); w.Code != 200 || now.Generation <= was.Generation {
		t.Errorf("%d %s", w.Code, w.Body)
	}
	if got := e.siteCacheNoPolicyMsg("www.x.test"); !strings.Contains(got, "covered by the policy of x.test") {
		t.Error(got)
	}
	now := time.Now()
	if d := s.policyOf("www.x.test", now); d != (siteCacheDecided{host: "x.test", micro: true}) {
		t.Errorf("%+v", d)
	}
	s.Remove("x.test")
	if d := s.policyOf("www.x.test", now.Add(time.Second)); d.host != "" {
		t.Errorf("a second later: %+v", d)
	}
}

func TestSiteCacheCookieFold(t *testing.T) {
	for in, want := range map[string]string{
		"wordpress_logged_in_0123456789abcdef0123456789abcdef": "wordpress_logged_in_*",
		"wordpress_logged_in_":                                 "wordpress_logged_in_",
		"comment_author_email_0123":                            "comment_author_email_*",
		"wp_woocommerce_session_ab":                            "wp_woocommerce_session_*",
		"PrestaShop-0123456789abcdef":                          "PrestaShop-*",
		"WHMCSaBcDeFgHiJkL":                                    "WHMCS*",
		"SESS0123456789abcdef0123456789":                       "SESS*",
		"0123456789abcdef0123456789abcdef":                     "*",
		"visitor_id123456":                                     "visitor_id*",
		"app_x7Kq2LmZpQ":                                       "app_*",
		"cmplz_marketing":                                      "cmplz_*",
		"cmplz_session":                                        "cmplz_session", // the edge never lets it by
		"CMPLZ_marketing":                                      "CMPLZ_marketing",
		"PHPSESSID":                                            "PHPSESSID",
		"woocommerce_items_in_cart":                            "woocommerce_items_in_cart",
		"wp-settings-time-1":                                   "wp-settings-time-1",
		"cookielawinfo-checkbox-necessary":                     "cookielawinfo-checkbox-necessary",
		"connect.sid":                                          "connect.sid",
		"_clck":                                                "_clck",
	} {
		if got := siteCacheCookieFold(in); got != want {
			t.Errorf("%s: %s, not %s", in, got, want)
		}
	}
}

// The names from the edge's line to the API, and what may be ignored.
func TestSiteCacheHistoryCookies(t *testing.T) {
	s := newTestSiteCacheStore(t)
	siteCachePut(t, s, SiteCachePatch{Host: "h.test", Preset: "normal", TrackingCookies: &[]string{"_listed"}, AuthCookies: &[]string{"lang"}})
	siteCachePut(t, s, SiteCachePatch{Host: "o.test", Preset: "normal"})
	e := &Engine{siteCache: s}
	siteCacheHist.mu.Lock()
	siteCacheHist.sites = map[string]*siteCacheSiteHist{}
	siteCacheHist.mu.Unlock()
	line := func(host, up, ext string) {
		rec, ok := parseSocketTSV(fmt.Sprintf("%.3f\t192.0.2.1\t%s\tGET\t/x\tHTTP/2.0\t200\t9\t0.1\t0.1\t-\tmozilla/5.0 chrome/130\t%s\t0\t-\t-\t%s", float64(time.Now().Unix()), host, up, ext))
		if !ok {
			t.Fatal("not a line")
		}
		e.noteSiteCache(&rec)
	}
	page, micro := "cfm_apache", "cfm_apache_micro"
	for i := range 3 {
		line("h.test", page, fmt.Sprintf(`{"cy":"auth","cn":"wordpress_logged_in_%032d"}`, i))
	}
	line("h.test", page, `{"px":1,"cy":"auth","cn":"cmplz_marketing"}`)
	line("www.h.test", page, `{"cy":"auth","cn":"cmplz_policy_id"}`)
	line("h.test", page, `{"cy":"auth","cn":"lang"}`)
	line("h.test", page, `{"cy":"strict","cn":"abc"}`)
	const long = "a_name_of_more_than_27_letters"
	line("h.test", micro, `{"cs":"m","cn":"`+long+`"}`)
	line("h.test", page, `{"cy":"uncacheable/setcookie","cn":"`+long[:26]+`."}`)
	line("h.test", page, `{"cy":"uncacheable/setcookie","cn":"never_seen_whole_before_xx."}`)
	line("h.test", micro, `{"cs":"m","cn":"_listed"}`)
	line("h.test", micro, `{"cs":"m","cn":"cmplz_marketing"}`)
	line("h.test", micro, `{"cs":"m","cn":"__Secure-_clck"}`)
	line("h.test", page, `{"cy":"path","cn":"x"}`)               // no cookie's reason
	line("h.test", page, `{"cy":"auth","cn":"<b>"}`)             // not a name
	line("h.test", "cfm_apache_static", `{"cs":"m","cn":"x_y"}`) // not a page
	line("o.test", page, `{"cy":"auth","cn":"PHPSESSID"}`)
	type answer struct {
		Rows []SiteCacheHistoryRow `json:"rows"`
	}
	ask := func(r *http.Request) (a answer) {
		w := httptest.NewRecorder()
		e.handleSiteCacheHistory(w, r)
		if err := json.Unmarshal(w.Body.Bytes(), &a); err != nil {
			t.Fatal(err, w.Body)
		}
		return a
	}
	a := ask(adminReq("GET", "/api/v1/site-cache/history?host=h.test"))
	if len(a.Rows) != 1 {
		t.Fatalf("%+v", a)
	}
	got := map[string]string{}
	for _, c := range a.Rows[0].Cookies {
		got[c.How+":"+c.Cookie] = fmt.Sprintf("%d %s %t %t", c.Pages, c.Ignore, c.Listed, c.WhyNot != "")
	}
	want := map[string]string{
		"auth:wordpress_logged_in_*": "3  false true",
		"auth:cmplz_*":               "2  false true", // from before: it keeps none out now
		"auth:lang":                  "1  false true",
		"strict:abc":                 "1  false true", // strict is off
		"set:" + long:                "2  false true",
		"set:_listed":                "1  true false",
		"set:cmplz_*":                "1  false true",
		"set:__Secure-_clck":         "1 _clck false false",
	}
	if !maps.Equal(got, want) || a.Rows[0].CookiesOther != 1 {
		t.Errorf("%v, not %v; other %d", got, want, a.Rows[0].CookiesOther)
	}
	// what is offered is what a save takes, and it is then listed
	siteCachePut(t, s, SiteCachePatch{Host: "h.test", TrackingCookies: &[]string{"_listed", "_clck"}})
	for _, c := range ask(adminReq("GET", "/api/v1/site-cache/history?host=h.test")).Rows[0].Cookies {
		if k := c.How + ":" + c.Cookie; k == "set:__Secure-_clck" && (!c.Listed || c.Ignore != "") {
			t.Errorf("%+v", c)
		}
	}
	// a scoped token: its own sites' only
	for _, r := range []*http.Request{scopedReq("GET", "/api/v1/site-cache/history", "o.test")} {
		if a := ask(r); len(a.Rows) != 1 || a.Rows[0].Host != "o.test" || len(a.Rows[0].Cookies) != 1 {
			t.Errorf("%+v", a)
		}
	}
	// no policy any more: nothing to act on
	s.Remove("o.test")
	if c := ask(adminReq("GET", "/api/v1/site-cache/history")); len(c.Rows) == 2 && c.Rows[1].Cookies[0].WhyNot == "" {
		t.Errorf("%+v", c)
	}
}

func TestSiteCacheCookieIgnorable(t *testing.T) {
	on := SiteCacheEntry{Micro: SiteCacheTier{Enabled: true}, StrictCookies: true}
	full := on
	for i := range maxSiteCacheTrackingCookies {
		full.TrackingCookies = append(full.TrackingCookies, fmt.Sprintf("_t%c", 'A'+i))
	}
	prefix, auth := on, on
	prefix.TrackingCookies = []string{"_app*", "cmp*", "cmplz_mark*"}
	folded, secure, dotted := on, on, on
	dotted.AuthCookies = []string{"__Secure-..gads"}
	folded.TrackingCookies, secure.AuthCookies = []string{"visitor_id*"}, []string{"__Secure-_clck", "cmplz_marketing"}
	auth.TrackingCookies, auth.AuthCookies = []string{"my*"}, []string{"mychoice"}
	for _, x := range []struct {
		how, name string
		e         SiteCacheEntry
		ignore    string
		listed    bool
	}{
		{"strict", "_clck", on, "_clck", false},
		{"set", "_clck", on, "_clck", false},
		{"set", "_clck", full, "", false},
		{"set", "_clck", SiteCacheEntry{}, "", false},
		{"auth", "_clck", on, "", false}, // (not a name of the edge's: a site's own)
		{"strict", "visitor_id*", on, "", false},
		{"strict", "*", on, "", false},
		{"strict", "connect.sid", on, "", false},
		{"set", "PHPSESSID", on, "", false},
		{"set", "WHMCS*", on, "", false},
		{"set", "fe_typo_user", on, "", false}, // sessions no list of words knows
		{"set", "osCsid", on, "", false},
		{"set", "MoodleSessionmysite", on, "", false},
		{"strict", "lang", on, "", false},
		{"set", "_hjSessionUser_*", on, "_hjSessionUser_*", false},
		{"set", "li_fat_id", on, "li_fat_id", false},
		{"set", "_li_fat_id", on, "", false},
		{"set", "visitor_id*", folded, "", true},
		{"set", "__Secure-_clck", secure, "", false},
		{"set", "__gads", dotted, "", false},
		{"strict", "_clck", SiteCacheEntry{Micro: on.Micro}, "", false}, // strict is off
		{"set", "__Secure-cmplz_x", prefix, "", false},
		{"set", "hubspotutk", on, "", false}, // a site's server reads them
		{"set", "__utmz", on, "", false},
		{"auth", "cmplz_*", secure, "", false},
		{"set", "my_cart", on, "", false},
		{"set", "_app_id", prefix, "", true},
		{"set", "_app_login", prefix, "", false}, // the edge does not let the prefix cover it
		{"auth", "cmplz_*", prefix, "", false},
		{"auth", "CMPLZ_x", on, "", false},
		{"set", "mychoice", auth, "", false},
	} {
		c := SiteCacheCookieRow{Cookie: x.name, How: x.how}
		c.ignorable(x.e)
		if c.Ignore != x.ignore || c.Listed != x.listed || (c.WhyNot == "") != (x.ignore != "" || x.listed) {
			t.Errorf("%s %s: %+v", x.how, x.name, c)
		}
	}
}

// Names a client makes up: a bucket stays small, its sum right, and the cookie that is there often stays.
func TestSiteCacheCookiesBounded(t *testing.T) {
	b, all := &siteCacheBucket{}, 0
	for i := range 20000 {
		b.Cookies = bookSiteCacheCookie(b.Cookies, fmt.Sprintf("strict:junk%c%c%c", 'a'+i%26, 'a'+i/26%26, 'a'+i/676%26), false, siteCacheHistCookies)
		if i%20 == 0 {
			b.Cookies = bookSiteCacheCookie(b.Cookies, "auth:PHPSESSID", false, siteCacheHistCookies)
		}
	}
	for _, n := range b.Cookies {
		all += n
	}
	if len(b.Cookies) > siteCacheHistCookies+1 || all != 21000 || b.Cookies["auth:PHPSESSID"] < 500 {
		t.Errorf("%d names, %d pages, %v", len(b.Cookies), all, b.Cookies)
	}
	rows, other := siteCacheCookieRows(b.Cookies)
	for _, r := range rows {
		other += r.Pages
	}
	if len(rows) != siteCacheTopCookies || rows[0].Cookie != "PHPSESSID" || other != all {
		t.Errorf("%+v %d", rows, other)
	}
}

func TestSiteCacheCutCookie(t *testing.T) {
	b := &siteCacheBucket{Cookies: map[string]int{"set:abcdef_one": 1, "set:abcdef_two": 1, "set:long_name_*": 1, "set:*": 1}}
	for in, want := range map[string]string{"set:abcdef_o": "set:abcdef_one", "set:abcdef_": "other", "set:long_name_4f": "set:long_name_*", "set:zz": "other"} {
		if got := wholeSiteCacheCookie(b.Cookies, in); got != want {
			t.Errorf("%s: %s, not %s", in, got, want)
		}
	}
}

// Known names must be ones a save takes; the page's own menu offers no other.
func TestSiteCacheKnownTracking(t *testing.T) {
	if _, err := normalizeTrackingCookieNames(siteCacheKnownTracking, nil); err != nil {
		t.Error(err)
	}
}

// A policy that lists a WHMCS cookie, from before they were a session's, keeps caching, with none of the copies stored
// under it: they hold a visitor's Set-Cookie.
func TestSiteCacheLoadDropsWHMCS(t *testing.T) {
	const gen, row = 1798550266869, `{"host":"%s","static":{"enabled":false},"micro":{"enabled":true,"recipe":"%s"},"tracking_cookies":["%s","_clck"],"generation":1798550266869}`
	for _, name := range []string{"WHMCSAffiliateID", "whmcsx", "whm*", "WHMC*", "WHMCS*"} {
		path := t.TempDir() + "/s.json"
		rows := "[" + fmt.Sprintf(row, "a.test", "micro_custom", name) + "," + fmt.Sprintf(row, "b.test", "micro_custom", "_x") + "," + fmt.Sprintf(row, "c.test", "newer", "WHMCSc") + "]"
		if err := os.WriteFile(path, []byte(rows), 0o600); err != nil {
			t.Fatal(err)
		}
		s := newSiteCacheStore(path)
		e, ok := s.Get("a.test")
		if !ok || !e.Micro.Enabled || !sameStringSlice(e.TrackingCookies, []string{"_clck"}) || e.Generation <= gen {
			t.Errorf("%s: %+v", name, e)
		}
		if b, _ := s.Get("b.test"); b.Generation != gen || len(b.TrackingCookies) != 2 {
			t.Errorf("another site's: %+v", b)
		}
		again, _ := newSiteCacheStore(path).Get("a.test")
		if again.Generation != e.Generation || len(again.TrackingCookies) != 1 {
			t.Errorf("%s, loaded again: %+v, not %+v", name, again, e)
		}
		if file, _ := os.ReadFile(path); !strings.Contains(string(file), "WHMCSc") {
			t.Error("a row this build cannot read is kept as it is")
		}
	}
}
