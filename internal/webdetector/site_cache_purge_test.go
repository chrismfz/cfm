package webdetector

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestSiteCachePurgePath(t *testing.T) {
	for in, want := range map[string]string{
		"/":                                 "/",
		"/a/page":                           "/a/page",
		" /a//b/./c/../d ":                  "/a/b/d",
		"/a/b/..":                           "/a/",
		"/shop/*":                           "/shop/*",
		"/sho*":                             "/sho*",
		"/a?x=1":                            "/a",
		"https://a.test/x/y?z#q":            "/x/y",
		"https://a.test":                    "/",
		"/%CE%B1 %2f":                       "/%CE%B1%20/",
		"/α":                                "/%CE%B1",
		"/100%25":                           "/100%25",
		"/a\nh evil.test 1 1 5 0":           "/a%0Ah%20evil.test%201%201%205%200",
		"/a%2A":                             "/a%2A",
		"/" + strings.Repeat("a", 1023):     "/" + strings.Repeat("a", 1023),
		"/go/https://b.test/x":              "/go/https%3A/b.test/x",
		"/a?u=https://b.test/x":             "/a",
		"/a#x://y/z":                        "/a",
		"HTTPS://A.test:443/x":              "/x",
		"https://b.test/x":                  "error",
		"ftp://a.test/x":                    "error",
		"/*":                                "all",
		"/x/../*":                           "all",
		"":                                  "error",
		"a":                                 "error",
		"/%zz":                              "error",
		"/a%00":                             "error",
		"/../a":                             "error",
		"/" + strings.Repeat("a", 1024):     "error",
		"/" + strings.Repeat("%CE%B1", 200): "error",
	} {
		got, all, err := siteCachePurgePath("a.test", in)
		if err != nil {
			got = "error"
		} else if all {
			got = "all"
		} else if again, _, err := siteCachePurgePath("a.test", got); err != nil || again != got {
			t.Errorf("%q: not the same again: %q, %v", got, again, err)
		}
		if got != want {
			t.Errorf("%q: %q, not %q (%v)", in, got, want, err)
		}
	}
}

func TestSiteCachePurgeOfPaths(t *testing.T) {
	s := newTestSiteCacheStore(t)
	on, recipe, ttl := true, "micro_safe", "1h"
	if _, err := s.Apply(SiteCachePatch{Host: "a.test", Micro: &SiteCacheTierPatch{Enabled: &on, Recipe: &recipe, TTL: &ttl}}, false); err != nil {
		t.Fatal(err)
	}
	site, _ := s.Get("a.test")
	paths := func() (out []string) {
		e, _ := s.Get("a.test")
		last := e.Generation
		for _, p := range e.Purged {
			if p.Generation <= last {
				t.Errorf("version %d after %d", p.Generation, last)
			}
			last = p.Generation
			out = append(out, p.Path)
		}
		return out
	}
	purge := func(path string) {
		t.Helper()
		if _, ok := s.PurgePath("A.test", path); !ok {
			t.Fatalf("%s: not purged", path)
		}
	}
	purge("/shop/x")
	purge("/b")
	purge("/shop/x") // again: one entry, a new version
	purge("/shop/y*")
	if got := paths(); !slices.Equal(got, []string{"/b", "/shop/x", "/shop/y*"}) {
		t.Errorf("%v", got)
	}
	purge("/shop/*") // takes the ones below it
	if got := paths(); !slices.Equal(got, []string{"/b", "/shop/*"}) {
		t.Errorf("%v", got)
	}
	if e, _ := s.Get("a.test"); e.Generation != site.Generation {
		t.Error("the site's own version changed")
	}
	// they outlive a restart and another setting, and no version is issued twice
	if _, err := s.Apply(SiteCachePatch{Host: "a.test", StrictCookies: &on}, false); err != nil {
		t.Fatal(err)
	}
	e, _ := s.Get("a.test")
	s = newSiteCacheStore(s.path)
	if got := paths(); !slices.Equal(got, []string{"/b", "/shop/*"}) {
		t.Errorf("after a restart: %v", got)
	}
	if again, _ := s.Purge("a.test"); again.Generation <= e.Purged[1].Generation || again.Purged != nil {
		t.Errorf("a purge of the site: %+v", again)
	}
	// past the limit the site goes
	for i := range maxSiteCachePaths {
		purge(fmt.Sprintf("/p%d", i))
	}
	before, _ := s.Get("a.test")
	purge("/one-more")
	if after, _ := s.Get("a.test"); len(after.Purged) != 0 || after.Generation <= before.Purged[maxSiteCachePaths-1].Generation {
		t.Errorf("past the limit: %d paths, %d", len(after.Purged), after.Generation)
	}
	if _, ok := s.PurgePath("none.test", "/a"); ok {
		t.Error("a host without a policy")
	}
	// a purge does not end by time: a copy from before may still be there
	purge("/a")
	s.mu.Lock()
	e = s.entries["a.test"]
	e.Purged = []SiteCachePath{{Path: "/old", Generation: time.Now().Add(-90 * 24 * time.Hour).UnixMilli()}, e.Purged[0]}
	s.entries["a.test"] = e
	s.mu.Unlock()
	purge("/c")
	if row := s.PolicyFeed()[0]; len(row.Purged) != 3 || row.Purged[0].Path != "/old" {
		t.Errorf("feed: %+v", row.Purged)
	}
	// another lifetime: what is stored has the old one, and none of the paths' versions is needed
	before, _ = s.Get("a.test")
	for _, x := range []struct {
		ttl string
		new bool
	}{{"3600s", false}, {"2h", true}, {"1h", true}} {
		if _, err := s.Apply(SiteCachePatch{Host: "a.test", Micro: &SiteCacheTierPatch{TTL: &x.ttl}}, false); err != nil {
			t.Fatal(err)
		}
		now, _ := s.Get("a.test")
		if (now.PageGeneration != before.PageGeneration) != x.new || now.Generation != before.Generation || len(now.Purged) != 3 {
			t.Errorf("%s: %+v after %+v", x.ttl, now, before)
		}
		before = now
	}
	if w, _, err := siteCachePurgePath("*.b.test", "https://x.b.test/y"); err != nil || w != "/y" {
		t.Errorf("a wildcard's: %q %v", w, err)
	}
}

// A stored purge that cannot be read purges the site.
func TestSiteCachePurgeUnreadable(t *testing.T) {
	path := filepath.Join(t.TempDir(), "s.json")
	if err := os.WriteFile(path, []byte(`[{"host":"a.test","generation":1758585600001,"static":{"enabled":true,"recipe":"static_lean"},"micro":{"enabled":false},"purged":[{"path":"/a b","gen":1758585600002}]}]`), 0o600); err != nil {
		t.Fatal(err)
	}
	e, ok := newSiteCacheStore(path).Get("a.test")
	if !ok || e.Purged != nil || e.Generation <= 1758585600002 {
		t.Errorf("%+v", e)
	}
}

func TestSiteCachePurgePathAPI(t *testing.T) {
	s := newTestSiteCacheStore(t)
	on, recipe := true, "static_lean"
	if _, err := s.Apply(SiteCachePatch{Host: "a.test", Static: &SiteCacheTierPatch{Enabled: &on, Recipe: &recipe}}, false); err != nil {
		t.Fatal(err)
	}
	e := &Engine{siteCache: s}
	ask := func(q string) (int, map[string]any) {
		r := adminReq("POST", "/api/v1/site-cache/purge?"+q)
		w := httptest.NewRecorder()
		e.handleSiteCachePurge(w, r)
		var out map[string]any
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		return w.Code, out
	}
	site, _ := s.Get("a.test")
	if code, out := ask("host=a.test&path=/x%2520y"); code != 200 || out["path"] != "/x%20y" || out["generation"].(float64) <= float64(site.Generation) {
		t.Errorf("%d %v", code, out)
	}
	for _, q := range []string{"host=a.test&path=", "host=a.test&path=x"} {
		if code, out := ask(q); code != 400 {
			t.Errorf("%s: %d %v", q, code, out)
		}
	}
	if code, _ := ask("host=b.test&path=/x"); code != 404 {
		t.Errorf("no policy: %d", code)
	}
	if now, _ := s.Get("a.test"); now.Generation != site.Generation || len(now.Purged) != 1 {
		t.Errorf("%+v", now)
	}
	if code, out := ask("host=a.test&path=/*"); code != 200 || out["path"] != nil {
		t.Errorf("the whole site: %d %v", code, out)
	}
	if now, _ := s.Get("a.test"); now.Generation <= site.Generation || now.Purged != nil {
		t.Errorf("%+v", now)
	}
}
