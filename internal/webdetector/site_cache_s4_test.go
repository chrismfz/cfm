package webdetector

import (
	"bytes"
	"fmt"
	"maps"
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
	if !s.ArmedKey("www.a.test") || s.ArmedKey("www.www.a.test") {
		t.Error("armed keys")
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
	if again := newSiteCacheStore(s.path); pages("saves.test") != last || !again.ArmedKey("later.test") {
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
	if got := ask("host=other.test"); !strings.Contains(got, `"rows":[]`) {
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
	e.siteCacheStats.Upsert("x.test", map[string]int{"HIT": 2})
	e.siteCacheStats.Upsert("www.x.test", map[string]int{"HIT": 1})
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
	if d := s.policyOf("www.x.test", now); d != (siteCacheDecided{"x.test", false, true}) {
		t.Errorf("%+v", d)
	}
	s.Remove("x.test")
	if d := s.policyOf("www.x.test", now.Add(time.Second)); d.host != "" {
		t.Errorf("a second later: %+v", d)
	}
}
