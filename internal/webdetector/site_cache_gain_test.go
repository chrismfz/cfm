package webdetector

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"cfm/internal/edgealone"
	"cfm/internal/edgenative"
)

func newGainStore(t *testing.T) {
	t.Helper()
	reset := func() {
		siteCacheGains.mu.Lock()
		siteCacheGains.sites, siteCacheGains.pruned, siteCacheGains.made = map[string]*siteCacheGainSite{}, 0, 0
		siteCacheGains.trials = map[string]*siteCacheTrial{}
		siteCacheGains.any, siteCacheGains.judged, siteCacheGains.admin = siteCacheSeen{}, siteCacheSeen{}, siteCacheSeen{}
		siteCacheGains.mu.Unlock()
	}
	reset()
	t.Cleanup(reset)
	old := siteCacheAlone // (the machine may have an address the tests use)
	siteCacheAlone = func(string) bool { return false }
	t.Cleanup(func() { siteCacheAlone = old })
}

type gainReply struct {
	Rows  []SiteCacheCandidate `json:"rows"`
	Hours int                  `json:"hours"`
}

func gainAsk(t *testing.T, e *Engine, q string) gainReply {
	t.Helper()
	w := httptest.NewRecorder()
	e.handleSiteCacheCandidates(w, adminReq("GET", "/api/v1/site-cache/candidates"+q))
	var r gainReply
	if err := json.Unmarshal(w.Body.Bytes(), &r); err != nil || w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	return r
}

const gainPerson, gainRobot = "mozilla/5.0 (windows nt 10.0) chrome/130", "googlebot/2.1"

// gainLine books a request as the edge's log line has it, ago seconds ago.
func gainLine(t *testing.T, e *Engine, ip, host, uri, ua, ext string, status int, urt string, ago int) {
	t.Helper()
	ts := float64(time.Now().Unix() - int64(ago))
	rec, ok := parseSocketTSV(fmt.Sprintf("%.3f\t%s\t%s\tGET\t%s\tHTTP/2.0\t%d\t900\t0.1\t%s\t-\t%s\tcfm_apache\t0\t-\t-\t%s", ts, ip, host, uri, status, urt, ua, ext))
	if !ok {
		t.Fatal("not a line")
	}
	e.noteSiteCache(&rec)
}

func TestSiteCacheTrialPolicy(t *testing.T) {
	s := newTestSiteCacheStore(t)
	on, off := &SiteCacheTierPatch{Enabled: boolp(true)}, &SiteCacheTierPatch{Enabled: boolp(false)}
	micro := siteCachePut(t, s, SiteCachePatch{Host: "on.test", Preset: "normal"})
	siteCachePut(t, s, SiteCachePatch{Host: "*.wild.test", Preset: "safe"})
	for host, why := range map[string]string{"on.test": "is on", "*.any.test": "not of a wildcard", "a.wild.test": "*.wild.test covers"} {
		if _, err := s.Apply(SiteCachePatch{Host: host, Trial: boolp(true)}, false); err == nil || !strings.Contains(err.Error(), why) {
			t.Errorf("%s: %v", host, err)
		}
	}
	feed := func(host string) (row CachePolicyRow, ok bool) {
		for _, r := range s.PolicyFeed() {
			if r.Host == host {
				return r, true
			}
		}
		return row, false
	}
	// a trial of a site nothing is stored of: both its names, nothing cached; and nothing is left of it
	e := siteCachePut(t, s, SiteCachePatch{Host: "new.test", Trial: boolp(true)})
	if e.TrialSince == nil || !e.TrialSince.Equal(e.CreatedAt) || siteCacheArmed(e) {
		t.Fatalf("%+v", e)
	}
	for _, h := range []string{"new.test", "www.new.test"} {
		if r, ok := feed(h); !ok || !r.Trial || r.Micro != nil || r.Static != nil {
			t.Errorf("%s: %v %+v", h, ok, r)
		}
	}
	if again := siteCachePut(t, s, SiteCachePatch{Host: "new.test", Trial: boolp(true)}); !again.TrialSince.Equal(*e.TrialSince) {
		t.Error("asked twice, it started anew")
	}
	if s = newSiteCacheStore(s.path); !s.entries["new.test"].TrialSince.Equal(*e.TrialSince) {
		t.Error("a restart loses it")
	}
	if got := siteCachePut(t, s, SiteCachePatch{Host: "new.test", Trial: boolp(false)}); got.TrialSince != nil {
		t.Errorf("%+v", got)
	}
	if _, there := s.Get("new.test"); there {
		t.Error("an opt-out nobody asked for is left")
	}
	// one that had a policy keeps it
	siteCachePut(t, s, SiteCachePatch{Host: "static.test", Static: &SiteCacheTierPatch{Enabled: boolp(true), Recipe: strPtr("static_lean")}})
	siteCachePut(t, s, SiteCachePatch{Host: "static.test", Trial: boolp(true)})
	if r, _ := feed("static.test"); !r.Trial || r.Static == nil {
		t.Errorf("%+v", r)
	}
	siteCachePut(t, s, SiteCachePatch{Host: "static.test", Trial: boolp(false)})
	if r, ok := feed("static.test"); !ok || r.Trial || r.Static == nil {
		t.Errorf("%+v", r)
	}
	// the page cache itself ends it; so does an opt-out, which stays one
	siteCachePut(t, s, SiteCachePatch{Host: "go.test", Trial: boolp(true)})
	if e := siteCachePut(t, s, SiteCachePatch{Host: "go.test", Preset: "normal"}); e.TrialSince != nil || !e.Micro.Enabled {
		t.Errorf("%+v", e)
	}
	siteCachePut(t, s, SiteCachePatch{Host: "no.test", Trial: boolp(true)})
	siteCachePut(t, s, SiteCachePatch{Host: "no.test", Static: off, Micro: off})
	if e, ok := s.Get("no.test"); !ok || e.TrialSince != nil {
		t.Errorf("%v %+v", ok, e)
	}
	_ = on
	if now, _ := s.Get("on.test"); now.Generation != micro.Generation || now.TrialSince != nil {
		t.Errorf("a refused trial changed the policy: %+v", now)
	}
}

func TestSiteCacheGain(t *testing.T) {
	newGainStore(t)
	s := newTestSiteCacheStore(t)
	e := &Engine{siteCache: s}
	siteCachePut(t, s, SiteCachePatch{Host: "has.test", Preset: "normal"})
	siteCachePut(t, s, SiteCachePatch{Host: "out.test", Static: &SiteCacheTierPatch{Enabled: boolp(false)}, Micro: &SiteCacheTierPatch{Enabled: boolp(false)}})
	const a, b = "192.0.2.1", "192.0.2.2"
	// off: the first of a URL is the fetch, the next ones could be copies; its www. name is the same site, with copies of its own
	gainLine(t, e, a, "off.test", "/x", gainPerson, "", 200, "2.0", 100)
	gainLine(t, e, b, "off.test", "/x", gainPerson, "", 304, "1.0", 90)
	gainLine(t, e, b, "www.off.test", "/x", gainPerson, "", 200, "1.0", 80)
	gainLine(t, e, b, "off.test", "/x", gainRobot, "", 200, "1.0", 70)
	// no visitor's pages, and an owner's: seen in the admin before
	gainLine(t, e, a, "off.test", "/wp-login.php", gainPerson, "", 200, "1.0", 60)
	gainLine(t, e, a, "off.test", "/x", gainPerson, "", 404, "1.0", 60)
	gainLine(t, e, "192.0.2.9", "off.test", "/wp-admin/index.php", gainPerson, "", 200, "1.0", 50)
	gainLine(t, e, "192.0.2.9", "off.test", "/x", gainPerson, "", 200, "1.0", 40)
	// not candidates
	for _, h := range []string{"has.test", "out.test", "192.0.2.7", "nodots", "webmail.off.test", "bad host.test"} {
		gainLine(t, e, a, h, "/x", gainPerson, "", 200, "9.0", 30)
	}
	r := gainAsk(t, e, "")
	if len(r.Rows) != 1 || r.Rows[0].SavedBytes == nil || *r.Rows[0].SavedBytes != 1800 {
		t.Fatalf("%+v", r.Rows)
	}
	if r.Rows[0].SavedBytes = nil; r.Rows[0] != (SiteCacheCandidate{Host: "off.test", People: 4, PeopleCould: 1, Bots: 1, BotsCould: 1, LoggedIn: 1, AvgMS: 1200, SavedSeconds: 2}) {
		t.Errorf("%+v", r.Rows)
	}
	if got := gainAsk(t, e, "?host=has.test"); len(got.Rows) != 0 {
		t.Errorf("%+v", got)
	}
	// an hour later the copy would be too old; two hours later nothing is remembered
	newGainStore(t)
	for _, ago := range []int{9000, 5000, 4000, 100} {
		gainLine(t, e, a, "old.test", "/x", gainPerson, "", 200, "1.0", ago)
	}
	if got := gainAsk(t, e, "?host=www.old.test").Rows; len(got) != 1 || got[0].People != 4 || got[0].PeopleCould != 1 {
		t.Errorf("%+v", got)
	}
}

// The requests of an address the edge leaves alone (the server's own, a plugin that preloads its cache) are nobody's
// pages, on a trial or not, and leave no copy that a visitor's next request could have had.
func TestSiteCacheGainLeavesTheServerOut(t *testing.T) {
	real := siteCacheAlone
	newGainStore(t)
	siteCacheAlone = func(ip string) bool { return ip == "192.0.2.80" }
	s := newTestSiteCacheStore(t)
	e := &Engine{siteCache: s}
	siteCachePut(t, s, SiteCachePatch{Host: "try.test", Trial: boolp(true)})
	const preload = "wp rocket/preload mozilla/5.0 (iphone; cpu iphone os 9_1 like mac os x)"
	for _, h := range []string{"off.test", "try.test"} {
		gainLine(t, e, "192.0.2.80", h, "/a", preload, "", 200, "1.0", 60)
		gainLine(t, e, "192.0.2.80", h, "/a", preload, `{"cy":"self-ip"}`, 200, "1.0", 50)
		gainLine(t, e, "192.0.2.81", h, "/a", preload, `{"cy":"self-ip"}`, 200, "1.0", 50) // (the edge's word is enough)
	}
	if r := gainAsk(t, e, "").Rows; len(r) != 1 || r[0].People+r[0].Bots != 0 || r[0].Trial.Other+r[0].Trial.Bots != 0 || len(r[0].Trial.Why) != 0 {
		t.Errorf("%+v", r)
	}
	gainLine(t, e, "192.0.2.1", "off.test", "/a", gainPerson, "", 200, "1.0", 40)
	if r := gainAsk(t, e, "?host=off.test").Rows; len(r) != 1 || r[0].People != 1 || r[0].PeopleCould != 0 {
		t.Errorf("%+v", r)
	}
	// whose address: the edge's list, IGNORE_NETS too, as soon as there is one and with every change of it
	is := func(want string) {
		t.Helper()
		got := ""
		for _, ip := range []string{"127.0.0.1", "::1", "fe80::1%eth0", "203.0.113.77", "::ffff:203.0.113.77", "198.51.100.7", "2001:db8:1::5", "203.0.113.78", "-", ""} {
			got += map[bool]string{true: "y", false: "n"}[real(ip)]
		}
		if got != want {
			t.Errorf("%s, not %s", got, want)
		}
	}
	edgealone.Reset()
	t.Cleanup(edgealone.Reset)
	is("yyynnnnnnn")
	edgealone.SetOwn([]string{"203.0.113.77"})
	is("yyynnnnnnn") // (half a list)
	edgealone.SetIgnore([]netip.Prefix{netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("2001:db8:1::/48")})
	is("yyyyyyynnn")
	edgealone.SetIgnore(nil)
	is("yyyyynnnnn")
}

// A trial that had counted them is put right when its numbers are read back, and not twice.
func TestSiteCacheTrialDropsOldSelf(t *testing.T) {
	for name, c := range map[string]struct{ other, bots, hit, self, wantOther, wantBots int }{
		"people's": {5000, 1133, 152, 4923, 77, 1133}, "some of bots": {10, 30, 5, 15, 0, 25}, "more than there are": {1, 6, 5, 50, 0, 5}, "none": {7, 3, 1, 0, 7, 3},
	} {
		newGainStore(t)
		tr := &siteCacheTrial{Since: 1, Copies: 113, First: 306, Other: c.other, Bots: c.bots, BotsHit: c.hit}
		tr.Seen.Pages.Why = map[string]int{"waf": 77}
		if c.self > 0 {
			tr.Seen.Pages.Why[siteCacheSelfWhy] = c.self
		}
		siteCacheGains.trials["a.test"] = tr
		path := filepath.Join(t.TempDir(), "gain")
		for range 2 {
			if err := siteCacheGains.save(path); err != nil {
				t.Fatal(err)
			}
			newGainStore(t)
			if err := siteCacheGains.load(path, time.Now()); err != nil {
				t.Fatal(err)
			}
			got := siteCacheGains.trials["a.test"]
			if got.Other != c.wantOther || got.Bots != c.wantBots || got.Copies != 113 || fmt.Sprint(got.Seen.Pages.Why) != "map[waf:77]" {
				t.Errorf("%s: %+v", name, got)
			}
		}
	}
}

func TestSiteCacheTrialCounts(t *testing.T) {
	newGainStore(t)
	s := newTestSiteCacheStore(t)
	e := &Engine{siteCache: s}
	siteCachePut(t, s, SiteCachePatch{Host: "try.test", Trial: boolp(true)})
	line := func(uri, ua, ext string, urt string) {
		gainLine(t, e, "192.0.2.1", "try.test", uri, ua, ext, 200, urt, 5)
	}
	yes := `{"cy":"trial"}`
	line("/a", gainPerson, yes, "1.0")
	line("/a", gainPerson, yes, "1.0")
	line("/a", gainRobot, yes, "1.0")
	line("/a", gainPerson, `{"cy":"auth","cn":"PHPSESSID"}`, "3.0")
	line("/a", gainPerson, `{"cy":"auth","cn":"wordpress_logged_in_0123456789abcdef"}`, "3.0")
	line("/b", gainPerson, `{"cy":"uncacheable/setcookie","cn":"PHPSESSID"}`, "3.0") // the first of its URL
	line("/a", gainPerson, `{"cy":"uncacheable/cache-control"}`, "3.0")
	line("/b", gainRobot, `{"cy":"uncacheable/setcookie","cn":"PHPSESSID"}`, "3.0")
	line("/a", gainPerson, "", "1.0") // not judged (the edge had no word): not the trial's
	r := gainAsk(t, e, "")
	if len(r.Rows) != 1 || r.Rows[0].Trial == nil {
		t.Fatalf("%+v", r)
	}
	tr := *r.Rows[0].Trial
	if got := fmt.Sprint(tr.Copies, tr.First, tr.Cookie, tr.Other, tr.Freed, tr.Bots, tr.BotsCopies, tr.SavedSeconds, tr.FreedSeconds); got != "1 1 3 1 1 2 1 2 3" {
		t.Errorf("%s", got)
	}
	if tr.SavedBytes == nil || *tr.SavedBytes != 1800 {
		t.Errorf("bytes %v", tr.SavedBytes)
	}
	if fmt.Sprint(tr.Why) != "map[auth:2 uncacheable/cache-control:1 uncacheable/setcookie:2]" {
		t.Errorf("%v", tr.Why)
	}
	if len(tr.Cookies) != 3 || tr.Cookies[0].Cookie != "PHPSESSID" || tr.Cookies[0].How != siteCacheCookieSet || tr.Cookies[0].Pages != 2 ||
		tr.Cookies[0].Ignore != "" || !strings.Contains(tr.Cookies[0].WhyNot, "session") {
		t.Errorf("%+v", tr.Cookies)
	}
	// the 30-day numbers of what the cache gave have none of it
	w := httptest.NewRecorder()
	e.handleSiteCacheHistory(w, adminReq("GET", "/api/v1/site-cache/history?host=try.test"))
	if !strings.Contains(w.Body.String(), `"rows":[]`) {
		t.Errorf("%s", w.Body)
	}
	// saved and restored
	path := filepath.Join(t.TempDir(), "gain")
	if err := siteCacheGains.save(path); err != nil {
		t.Fatal(err)
	}
	newGainStore(t)
	if err := siteCacheGains.load(path, time.Now()); err != nil {
		t.Fatal(err)
	}
	if got := gainAsk(t, e, "").Rows[0]; got.People != 7 || got.Trial.Copies != 1 || len(got.Trial.Cookies) != 3 {
		t.Errorf("%+v", got)
	}
	// copies of before their bytes were counted: not known, never too few
	siteCacheGains.mu.Lock()
	siteCacheGains.trials["try.test"].Copies++
	for _, h := range siteCacheGains.sites["try.test"].Hours {
		h.PeopleCould++
	}
	siteCacheGains.mu.Unlock()
	if got := gainAsk(t, e, "").Rows[0]; got.SavedBytes != nil || got.Trial.SavedBytes != nil {
		t.Errorf("%v %v", got.SavedBytes, got.Trial.SavedBytes)
	}
	// another trial counts from nothing
	siteCachePut(t, s, SiteCachePatch{Host: "try.test", Trial: boolp(false)})
	time.Sleep(2 * time.Millisecond)
	siteCachePut(t, s, SiteCachePatch{Host: "try.test", Trial: boolp(true)})
	if got := gainAsk(t, e, "").Rows[0].Trial; got == nil || got.Copies+got.Cookie != 0 {
		t.Errorf("%+v", got)
	}
}

func TestSiteCacheCandidatesScope(t *testing.T) {
	newGainStore(t)
	s := newTestSiteCacheStore(t)
	e := &Engine{siteCache: s}
	for _, h := range []string{"mine.test", "theirs.test"} {
		gainLine(t, e, "192.0.2.1", h, "/x", gainPerson, "", 200, "1.0", 5)
	}
	siteCachePut(t, s, SiteCachePatch{Host: "trial-theirs.test", Trial: boolp(true)})
	ask := func(q string, scope ...string) (int, string) {
		w := httptest.NewRecorder()
		e.handleSiteCacheCandidates(w, scopedReq("GET", "/api/v1/site-cache/candidates"+q, scope...))
		return w.Code, w.Body.String()
	}
	if code, body := ask("", "www.mine.test"); code != 200 || strings.Contains(body, "theirs") || !strings.Contains(body, `"host":"www.mine.test"`) {
		t.Errorf("%d %s", code, body)
	}
	if code, body := ask("?host=theirs.test", "mine.test"); code != 403 {
		t.Errorf("%d %s", code, body)
	}
	if code, body := ask(""); code == 200 && strings.Contains(body, ".test") {
		t.Errorf("an empty scope: %d %s", code, body)
	}
}

func TestSiteCacheSeenIsBounded(t *testing.T) {
	var s siteCacheSeen
	s.last(0, 7200)
	for i := range uint64(siteCacheGainSeen + 10) {
		s.put(i, 7200)
	}
	if len(s.now) != siteCacheGainSeen {
		t.Errorf("%d", len(s.now))
	}
	if s.copy(uint64(siteCacheGainSeen+5), 7201) || !s.copy(5, 7201) {
		t.Error("one it had no room for counts, or one it has does not")
	}
}

// A trial must not take from a site what it has: another name's policy covers it, or one this build cannot read.
func TestSiteCacheTrialTakesNothing(t *testing.T) {
	newGainStore(t)
	s := newTestSiteCacheStore(t)
	e := &Engine{siteCache: s}
	siteCachePut(t, s, SiteCachePatch{Host: "www.x.test", Static: &SiteCacheTierPatch{Enabled: boolp(true), Recipe: strPtr("static_lean")}})
	siteCachePut(t, s, SiteCachePatch{Host: "full.test", Preset: "normal"})
	for host, owner := range map[string]string{"x.test": "try www.x.test", "www.full.test": "try full.test"} {
		if _, err := s.Apply(SiteCachePatch{Host: host, Trial: boolp(true)}, false); err == nil || !strings.Contains(err.Error(), owner) {
			t.Errorf("%s: %v", host, err)
		}
	}
	gainLine(t, e, "192.0.2.1", "x.test", "/x", gainPerson, "", 200, "1.0", 5)
	if r := gainAsk(t, e, "").Rows; len(r) != 1 || r[0].Host != "www.x.test" || !r[0].Static {
		t.Errorf("the name to start it by: %+v", r)
	}
	for scope, want := range map[string]int{"www.x.test": 1, "x.test": 0} { // x.test alone may not act on the policy
		w := httptest.NewRecorder()
		e.handleSiteCacheCandidates(w, scopedReq("GET", "/api/v1/site-cache/candidates", scope))
		if got := strings.Count(w.Body.String(), `"host"`); got != want {
			t.Errorf("%s: %s", scope, w.Body)
		}
	}
	const stored = `[{"host":"f.test","generation":1758585600001,"static":{"enabled":true,"recipe":"static_lean"},"micro":{"enabled":false},"a_future_field":1}]`
	path := filepath.Join(t.TempDir(), "s.json")
	if err := os.WriteFile(path, []byte(stored), 0o600); err != nil {
		t.Fatal(err)
	}
	f := newSiteCacheStore(path)
	if _, err := f.Apply(SiteCachePatch{Host: "f.test", Trial: boolp(true)}, false); err == nil {
		t.Error("a trial replaced a policy this build cannot load")
	}
	if b, _ := os.ReadFile(path); !strings.Contains(string(b), "a_future_field") {
		t.Errorf("%s", b)
	}
}

func TestSiteCacheTrialsApart(t *testing.T) {
	newGainStore(t)
	s := newTestSiteCacheStore(t)
	e := &Engine{siteCache: s}
	static := &SiteCacheTierPatch{Enabled: boolp(true), Recipe: strPtr("static_lean")}
	for _, h := range []string{"x.test", "www.x.test"} {
		siteCachePut(t, s, SiteCachePatch{Host: h, Static: static})
		siteCachePut(t, s, SiteCachePatch{Host: h, Trial: boolp(true)})
	}
	for range 5 {
		gainLine(t, e, "192.0.2.1", "x.test", "/x", gainPerson, `{"cy":"trial"}`, 200, "1.0", 5)
		gainLine(t, e, "192.0.2.1", "www.x.test", "/x", gainPerson, `{"cy":"auth","cn":"PHPSESSID"}`, 200, "1.0", 5)
	}
	// not changed, of a page nobody has judged; and of one that could be stored
	gainLine(t, e, "192.0.2.1", "x.test", "/private", gainPerson, `{"cy":"trial"}`, 304, "1.0", 5)
	gainLine(t, e, "192.0.2.1", "x.test", "/x", gainPerson, `{"cy":"trial"}`, 304, "1.0", 5)
	got := map[string]string{}
	for _, r := range gainAsk(t, e, "").Rows {
		got[r.Host] = fmt.Sprint(r.Trial.Copies, r.Trial.First, r.Trial.Cookie)
	}
	if fmt.Sprint(got) != "map[www.x.test:0 0 5 x.test:5 1 0]" {
		t.Errorf("%v", got)
	}
	// over: its numbers go
	siteCachePut(t, s, SiteCachePatch{Host: "x.test", Trial: boolp(false)})
	gainAsk(t, e, "")
	if len(siteCacheGains.trials) != 1 {
		t.Errorf("%d trials kept", len(siteCacheGains.trials))
	}
}

func TestSiteCacheGainMakesRoom(t *testing.T) {
	newGainStore(t)
	s := newTestSiteCacheStore(t)
	e := &Engine{siteCache: s}
	siteCachePut(t, s, SiteCachePatch{Host: "try.test", Trial: boolp(true)})
	hour := time.Now().Unix() / 3600
	for i := range siteCacheGainSites {
		siteCacheGains.sites[fmt.Sprintf("s%d.test", i)] = &siteCacheGainSite{Hours: map[int64]*siteCacheGainHour{hour: {People: 1 + i%7}}}
	}
	siteCacheGains.sites["s0.test"].Hours[hour].People = 1000
	siteCacheGains.pruned, siteCacheGains.made = hour, time.Now().Unix()
	gainLine(t, e, "192.0.2.1", "try.test", "/x", gainPerson, `{"cy":"trial"}`, 200, "1.0", 0) // no room now, and a trial counts all the same
	if tr := gainAsk(t, e, "?host=try.test").Rows; len(tr) != 1 || tr[0].Trial.First != 1 || tr[0].People != 0 {
		t.Errorf("%+v", tr)
	}
	siteCacheGains.made = 0
	gainLine(t, e, "192.0.2.1", "new.test", "/x", gainPerson, "", 200, "1.0", 0)
	if n := len(siteCacheGains.sites); n != siteCacheGainSites*9/10+1 || siteCacheGains.sites["s0.test"] == nil || siteCacheGains.sites["new.test"] == nil {
		t.Errorf("%d sites", n)
	}
}

func TestSiteCacheGainPage(t *testing.T) {
	for uri, want := range map[string]string{"/x": "true false", "/wp-admin/index.php": "false true", "/wp-admin/admin-ajax.php?a=1": "false false",
		"/wp-admin/load-styles.php": "false false", "/administrator/index.php": "false false", "/a.php": "false false", "/?doing_wp_cron=1": "false false"} {
		if p, a := siteCacheGainPage(&LogRec{URI: uri}); fmt.Sprint(p, a) != want {
			t.Errorf("%s: %v %v", uri, p, a)
		}
	}
}

func TestSiteCacheTrialNeedsTheEdge(t *testing.T) {
	e := &Engine{siteCache: newTestSiteCacheStore(t)}
	old := siteCacheEdgeStats
	t.Cleanup(func() { siteCacheEdgeStats = old })
	for stats, why := range map[string]string{
		"":                                    "cannot ask",
		`{}`:                                  "no Site Cache policies",
		`{"native":{"cache":{"state":"on"}}}`: "no Site Cache policies",
		`{"native":{"cache":{"state":"on","loaded":{"seq":1,"static":1}}}}`: "upgrade cfm-edge first",
		`{"native":{"cache":{"state":"on","loaded":{"seq":1,"trial":0}}}}`:  "",
	} {
		siteCacheEdgeStats = func() (st edgenative.Stats, err error) {
			if stats == "" {
				return st, errors.New("refused")
			}
			return st, json.Unmarshal([]byte(stats), &st)
		}
		_, err := e.SiteCacheApply(SiteCachePatch{Host: "a.test", Trial: boolp(true)}, false)
		if _, there := e.siteCache.Get("a.test"); why == "" && (err != nil || !there) || why != "" && (err == nil || there || !strings.Contains(err.Error(), why)) {
			t.Errorf("%s: %v %v", stats, err, there)
		}
		if _, err := e.SiteCacheApply(SiteCachePatch{Host: "a.test", Trial: boolp(false), Static: &SiteCacheTierPatch{Enabled: boolp(false)}, Micro: &SiteCacheTierPatch{Enabled: boolp(false)}}, false); err != nil {
			t.Errorf("%s: a trial must end whatever the edge is: %v", stats, err)
		}
		e.siteCache.Remove("a.test")
	}
}

func TestSiteCacheFreeable(t *testing.T) {
	for key, want := range map[string]bool{"auth:PHPSESSID": true, "set:woocommerce_recently_viewed": true, "strict:_clck": true,
		"auth:woocommerce_items_in_cart": false, "auth:wp_woocommerce_session_*": false, "set:wp_woocommerce_session_*": false,
		"auth:wordpress_logged_in_*": false, "auth:laravel_session": false, "set:foo": false} {
		if siteCacheFreeable(key) != want {
			t.Errorf("%s: %v", key, !want)
		}
	}
}

// cfm-edge says `panel` to these names whatever the policy: no candidates.
func TestSiteCacheGainPanelNames(t *testing.T) {
	b, err := os.ReadFile("../../scripts/tests/fixtures/site_cache_cases.txt")
	if err != nil {
		t.Fatal(err)
	}
	labels := map[string]bool{}
	for _, l := range strings.Split(string(b), "\n") {
		if f := strings.Split(l, "\t"); f[0] == "page" && len(f) == 12 {
			name := siteCacheGainName(f[5])
			if f[11] == "panel" {
				label, _, _ := strings.Cut(strings.ToLower(f[5]), ".")
				labels[label] = true
				if name != "" {
					t.Errorf("%s is a candidate", f[5])
				}
			} else if f[11] == "ok" && strings.Contains(f[5], ".") && name == "" {
				t.Errorf("%s is none", f[5])
			}
		}
	}
	for _, l := range siteCacheGainPanel {
		if !labels[l] {
			t.Errorf("no case says cfm-edge takes %s for the panel's", l)
		}
	}
}

func TestSiteCacheTrialNamesShareNoCopy(t *testing.T) {
	newGainStore(t)
	s := newTestSiteCacheStore(t)
	e := &Engine{siteCache: s}
	siteCachePut(t, s, SiteCachePatch{Host: "x.test", Trial: boolp(true)})
	for _, h := range []string{"x.test", "www.x.test"} {
		gainLine(t, e, "192.0.2.1", h, "/x", gainPerson, `{"cy":"trial"}`, 200, "1.0", 5)
	}
	if tr := gainAsk(t, e, "").Rows[0].Trial; tr.Copies != 0 || tr.First != 2 {
		t.Errorf("%+v", tr)
	}
	// a crawler of the bypass list has copies of its own, too
	rec := LogRec{Host: "x.test", URI: "/x", Method: "get", Status: 200, UpstreamName: "cfm_apache", CacheWhy: "trial", Bypass: true}
	e.noteSiteCache(&rec)
	if tr := gainAsk(t, e, "").Rows[0].Trial; tr.Bots != 1 || tr.BotsCopies != 0 {
		t.Errorf("%+v", tr)
	}
	rec.UpstreamName = "cfm_block"
	e.noteSiteCache(&rec)
	if tr := gainAsk(t, e, "").Rows[0].Trial; tr.Bots != 1 {
		t.Error("an answer that is not the site's counts")
	}
	if r := gainAsk(t, e, "?host=other.test").Rows; len(r) != 0 {
		t.Errorf("another's trial: %+v", r)
	}
	siteCachePut(t, s, SiteCachePatch{Host: "x.test", Static: &SiteCacheTierPatch{Enabled: boolp(true), Recipe: strPtr("static_lean")}})
	if r := gainAsk(t, e, "").Rows; len(r) != 1 {
		t.Errorf("one site, two rows: %+v", r)
	}
}

// Ending a trial leaves what was there before it, or came during it.
func TestSiteCacheTrialEnds(t *testing.T) {
	s := newTestSiteCacheStore(t)
	off, on := &SiteCacheTierPatch{Enabled: boolp(false)}, &SiteCacheTierPatch{Enabled: boolp(true), Recipe: strPtr("static_lean")}
	end := func(h string) (SiteCacheEntry, bool) {
		t.Helper()
		siteCachePut(t, s, SiteCachePatch{Host: h, Trial: boolp(false)})
		return s.Get(h)
	}
	siteCachePut(t, s, SiteCachePatch{Host: "out.test", Static: off, Micro: off})
	siteCachePut(t, s, SiteCachePatch{Host: "out.test", Trial: boolp(true)})
	if e, ok := end("out.test"); !ok || e.TrialSince != nil {
		t.Errorf("an opt-out went with its trial: %v %+v", ok, e)
	}
	siteCachePut(t, s, SiteCachePatch{Host: "during.test", Trial: boolp(true)})
	siteCachePut(t, s, SiteCachePatch{Host: "during.test", Static: on})
	if e, ok := end("during.test"); !ok || !e.Static.Enabled {
		t.Errorf("static files turned on during it: %v %+v", ok, e)
	}
	siteCachePut(t, s, SiteCachePatch{Host: "x.test", Trial: boolp(true)})
	for h, why := range map[string]string{"www.x.test": "that of x.test", "none.test": "no trial of this host"} {
		if _, err := s.Apply(SiteCachePatch{Host: h, Trial: boolp(false)}, false); err == nil || !strings.Contains(err.Error(), why) {
			t.Errorf("%s: %v", h, err)
		}
	}
	// the store cannot be written: it still runs
	if err := os.Mkdir(s.path+".tmp", 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Apply(SiteCachePatch{Host: "x.test", Trial: boolp(false)}, false); err == nil {
		t.Error("said done")
	}
	if e, ok := s.Get("x.test"); !ok || e.TrialSince == nil {
		t.Errorf("not rolled back: %v %+v", ok, e)
	}
}

// The daemon's own save and load carry them; old hours go.
func TestSiteCacheGainKept(t *testing.T) {
	newGainStore(t)
	dir := t.TempDir()
	hist, gain := SiteCacheHistoryPath, SiteCacheGainPath
	SiteCacheHistoryPath, SiteCacheGainPath = dir+"/h", dir+"/g"
	t.Cleanup(func() { SiteCacheHistoryPath, SiteCacheGainPath = hist, gain })
	if _, err := LoadSiteCacheHistory(); err != nil {
		t.Fatal(err)
	}
	now := time.Now().Unix() / 3600
	siteCacheGains.sites["a.test"] = &siteCacheGainSite{Hours: map[int64]*siteCacheGainHour{now: {People: 1}, now - siteCacheGainHours: {People: 10}, now + 2: {People: 100}}}
	if err := SaveSiteCacheHistory(); err != nil {
		t.Fatal(err)
	}
	newGainStore(t)
	if _, err := LoadSiteCacheHistory(); err != nil {
		t.Fatal(err)
	}
	st := siteCacheGains.sites["a.test"]
	if st == nil || len(st.Hours) != 1 || st.Hours[now].People != 1 {
		t.Errorf("%+v", st)
	}
}
