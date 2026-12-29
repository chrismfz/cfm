// internal/webdetector/site_cache_stats_test.go
package webdetector

import (
	"context"
	"encoding/json"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"
)

// ── store ────────────────────────────────────────────────────────────────────

// put is what the requests of a site would have counted.
func (s *siteCacheStatsStore) put(host string, counts map[string]int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.hosts[host] = counts
}

func TestSiteCacheStatsStore(t *testing.T) {
	s := newSiteCacheStatsStore()
	for _, c := range []byte("hhmbesurx") {
		s.count("a.test", c)
	}
	want := map[string]int{"HIT": 2, "MISS": 1, "BYPASS": 1, "EXPIRED": 1, "STALE": 1, "UPDATING": 1, "REVALIDATED": 1}
	got := s.Get("a.test")
	if !maps.Equal(got, want) {
		t.Fatalf("counted %v, want %v (an unknown letter is nothing)", got, want)
	}
	got["HIT"] = 99
	if s.Get("a.test")["HIT"] != 2 || s.Get("b.test") != nil {
		t.Fatal("Get is not a copy, or knows another host")
	}
	for i := len(s.hosts); i < maxSiteCacheStatsHosts; i++ {
		s.count(strconv.Itoa(i), 'h')
	}
	if s.count("one.more", 'h') || !s.count("a.test", 'h') {
		t.Fatal("a full store takes no new host, and goes on with those it has")
	}
}

// The log lines of armed sites are counted, by the policy that covers them: every
// answered request with a word of the cache's, whatever its method or tier.
func TestSiteCacheStatsFromTheLog(t *testing.T) {
	e, _ := newSiteCacheAPITestEngine(t)
	on := SiteCacheTier{Enabled: true, Recipe: "static_lean"}
	for _, h := range []string{"a.test", "*.wild.test"} {
		if _, err := e.siteCache.Set(SiteCacheEntry{Host: h, Static: on}); err != nil {
			t.Fatal(err)
		}
	}
	_, _ = e.siteCache.Set(SiteCacheEntry{Host: "off.test", Static: SiteCacheTier{Recipe: "static_lean"}})
	line := func(host string, status int, cs byte) {
		e.noteSiteCache(&LogRec{Host: host, Method: "get", Status: status, CacheStatus: cs, UpstreamName: "cfm_apache_static"})
	}
	line("a.test", 200, 'h')
	line("www.a.test", 304, 'h') // the site's other name
	line("a.test", 200, 'b')
	line("a.test", 404, 'm') // never stored
	line("a.test", 200, 0)
	line("x.wild.test", 200, 'm')
	line("off.test", 200, 'b')
	line("other.test", 200, 'b')
	want := map[string]map[string]int{"a.test": {"HIT": 2, "BYPASS": 1}, "*.wild.test": {"MISS": 1}}
	if got := e.siteCacheStats.Hosts(); !reflect.DeepEqual(got, want) {
		t.Fatalf("counted %v, want %v", got, want)
	}
	if r, ok := e.SiteCacheStatsHost("x.wild.test", nil); !ok || r.Host != "*.wild.test" || r.Miss != 1 {
		t.Fatalf("%+v %v", r, ok)
	}
}

// ── row derivation: hit ratio + total floor ──────────────────────────────────

func TestSiteCacheStatsRow(t *testing.T) {
	cases := []struct {
		name      string
		counts    map[string]int
		wantHit   int
		wantCache int
		wantRatio float64
		wantTotal int
	}{
		{"80pct", map[string]int{"HIT": 8, "MISS": 2, "total": 10}, 8, 10, 80.0, 10},
		{"half_no_total", map[string]int{"HIT": 1, "MISS": 1}, 1, 2, 50.0, 2},
		{"all_bypass", map[string]int{"BYPASS": 5}, 0, 0, 0.0, 5},
		{"expired_stale_count_cacheable", map[string]int{"HIT": 1, "EXPIRED": 1, "STALE": 2}, 1, 4, 25.0, 4},
		{"total_below_parts_is_floored", map[string]int{"HIT": 3, "MISS": 3, "total": 1}, 3, 6, 50.0, 6},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := siteCacheStatsRow("h.com", c.counts)
			if r.Hit != c.wantHit || r.CacheableTotal != c.wantCache || r.HitRatioPct != c.wantRatio || r.Total != c.wantTotal {
				t.Fatalf("row=%+v want hit=%d cacheable=%d ratio=%.1f total=%d",
					r, c.wantHit, c.wantCache, c.wantRatio, c.wantTotal)
			}
		})
	}
}

// ── API handler: scope filtering (mirrors the other site-cache endpoints) ─────

func seedStats(e *Engine) {
	// Stats are shown only for CURRENTLY-armed vhosts, so arm them too.
	_, _ = e.siteCache.Set(SiteCacheEntry{Host: "mysite.com", Static: SiteCacheTier{Enabled: true, Recipe: "static_lean"}})
	_, _ = e.siteCache.Set(SiteCacheEntry{Host: "other.com", Static: SiteCacheTier{Enabled: true, Recipe: "static_lean"}})
	e.siteCacheStats.put("mysite.com", map[string]int{"HIT": 9, "MISS": 1, "total": 10})
	e.siteCacheStats.put("other.com", map[string]int{"HIT": 1, "MISS": 9, "total": 10})
}

func TestSiteCacheStatsAPI_ScopedListFiltered(t *testing.T) {
	e, mux := newSiteCacheAPITestEngine(t)
	seedStats(e)

	// Scoped token sees only its own vhost.
	rr := doRequest(mux, scopedCtx("mysite.com"), http.MethodGet, "/api/v1/site-cache/stats", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("scoped stats: expected 200, got %d", rr.Code)
	}
	var out siteCacheStatsResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(out.Rows) != 1 || out.Rows[0].Host != "mysite.com" {
		t.Fatalf("scoped stats not filtered to own vhost: %+v", out.Rows)
	}
	if out.Rows[0].HitRatioPct != 90.0 {
		t.Fatalf("hit ratio wrong: %v", out.Rows[0].HitRatioPct)
	}

	// Admin sees both.
	rr = doRequest(mux, adminCtx(), http.MethodGet, "/api/v1/site-cache/stats", nil)
	var all siteCacheStatsResponse
	_ = json.Unmarshal(rr.Body.Bytes(), &all)
	if len(all.Rows) != 2 {
		t.Fatalf("admin should see 2 rows, got %d", len(all.Rows))
	}
}

func TestSiteCacheStatsAPI_ScopedHostOutOfScope(t *testing.T) {
	e, mux := newSiteCacheAPITestEngine(t)
	seedStats(e)

	// A scoped caller asking for another tenant's host → 403 (fail closed).
	rr := doRequest(mux, scopedCtx("mysite.com"), http.MethodGet, "/api/v1/site-cache/stats?host=other.com", nil)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("out-of-scope host: expected 403, got %d body=%s", rr.Code, rr.Body.String())
	}

	// Its own host is fine.
	rr = doRequest(mux, scopedCtx("mysite.com"), http.MethodGet, "/api/v1/site-cache/stats?host=mysite.com", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("own host: expected 200, got %d", rr.Code)
	}
	var out siteCacheStatsResponse
	_ = json.Unmarshal(rr.Body.Bytes(), &out)
	if len(out.Rows) != 1 || out.Rows[0].Host != "mysite.com" {
		t.Fatalf("own-host stats wrong: %+v", out.Rows)
	}
}

func TestSiteCacheStatsAPI_NoScopeFailsClosed(t *testing.T) {
	e, mux := newSiteCacheAPITestEngine(t)
	seedStats(e)
	// A scoped token with NO vhosts (empty allowlist) must see nothing, never all.
	rr := doRequest(mux, scopedCtxNoVhosts(), http.MethodGet, "/api/v1/site-cache/stats", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rr.Code)
	}
	var out siteCacheStatsResponse
	_ = json.Unmarshal(rr.Body.Bytes(), &out)
	if len(out.Rows) != 0 {
		t.Fatalf("empty-scope token must see 0 rows, got %d", len(out.Rows))
	}
}

// A vhost unarmed after it was counted drops out of the view at once.
func TestSiteCacheStats_UnarmedDropsOut(t *testing.T) {
	e, _ := newSiteCacheAPITestEngine(t)
	_, _ = e.siteCache.Set(SiteCacheEntry{Host: "gone.com", Static: SiteCacheTier{Enabled: true, Recipe: "static_lean"}})
	e.siteCacheStats.put("gone.com", map[string]int{"HIT": 5, "MISS": 5, "total": 10})

	if rows := e.SiteCacheStatsAll(); len(rows) != 1 {
		t.Fatalf("armed vhost should appear, got %d rows", len(rows))
	}
	// Unarm it (turn caching off) — the store still holds the stale counts.
	e.SiteCacheRemove("gone.com")
	if rows := e.SiteCacheStatsAll(); len(rows) != 0 {
		t.Fatalf("unarmed vhost must not appear in stats, got %+v", rows)
	}
	if _, ok := e.SiteCacheStatsHost("gone.com", nil); ok {
		t.Fatalf("unarmed vhost must not resolve by host")
	}
}

// A concrete sub-host of a wildcard-armed vhost must resolve to the pattern row.
func TestSiteCacheStats_WildcardDrilldown(t *testing.T) {
	e, _ := newSiteCacheAPITestEngine(t)
	_, _ = e.siteCache.Set(SiteCacheEntry{Host: "*.cdn.example.com", Static: SiteCacheTier{Enabled: true, Recipe: "static_lean"}})
	// The edge keys stats under the pattern (policy_key_for folds sub-hosts).
	e.siteCacheStats.put("*.cdn.example.com", map[string]int{"HIT": 3, "MISS": 1, "total": 4})

	// Drill down by a CONCRETE sub-host → resolves to the pattern row.
	row, ok := e.SiteCacheStatsHost("assets.cdn.example.com", nil)
	if !ok || row.Host != "*.cdn.example.com" || row.Hit != 3 {
		t.Fatalf("wildcard drill-down by sub-host failed: ok=%v row=%+v", ok, row)
	}
	// Querying the pattern itself also works.
	if _, ok := e.SiteCacheStatsHost("*.cdn.example.com", nil); !ok {
		t.Fatalf("pattern lookup should work")
	}
	// The bare suffix (not covered by *.cdn.example.com) does not resolve.
	if _, ok := e.SiteCacheStatsHost("cdn.example.com", nil); ok {
		t.Fatalf("bare suffix must not match the wildcard")
	}
}

// list names the hosts of stored policies this build cannot load (they are not
// rows, and the edge opts them out), scope-filtered; get and purge explain the
// 404; another tenant's is a plain 403.
func TestSiteCacheAPI_ListShowsUnloadableHosts(t *testing.T) {
	path := filepath.Join(t.TempDir(), "site_cache.json")
	raw := `[
	 {"host":"mysite.com","generation":1758585600001,"static":{"enabled":true,"recipe":"recipe_from_a_newer_build"},"micro":{"enabled":false}},
	 {"host":"other.com","generation":1758585600002,"static":{"enabled":true,"recipe":"recipe_from_a_newer_build"},"micro":{"enabled":false}}]`
	if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	e := NewEngine(Config{SiteCacheStorePath: path})
	mux := http.NewServeMux()
	e.RegisterHTTP(mux)
	list := func(ctx context.Context) siteCacheListResponse {
		t.Helper()
		rr := doRequest(mux, ctx, http.MethodGet, "/api/v1/site-cache/list", nil)
		var out siteCacheListResponse
		if rr.Code != http.StatusOK {
			t.Fatalf("list: %d %s", rr.Code, rr.Body.String())
		}
		if err := json.Unmarshal(rr.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	if out := list(scopedCtx("mysite.com")); len(out.Rows) != 0 || len(out.Unloadable) != 1 || out.Unloadable[0] != "mysite.com" {
		t.Fatalf("scoped list: %+v", out)
	}
	if out := list(adminCtx()); len(out.Unloadable) != 2 {
		t.Fatalf("admin list: %+v", out)
	}
	for _, ctx := range []context.Context{adminCtx(), scopedCtx("mysite.com")} {
		rr := doRequest(mux, ctx, http.MethodGet, "/api/v1/site-cache/get?host=mysite.com", nil)
		if rr.Code != http.StatusNotFound || !strings.Contains(rr.Body.String(), "cannot load") {
			t.Fatalf("get of an unloadable host: %d %s", rr.Code, rr.Body.String())
		}
		rr = doRequest(mux, ctx, http.MethodPost, "/api/v1/site-cache/purge?host=mysite.com", nil)
		if rr.Code != http.StatusNotFound || !strings.Contains(rr.Body.String(), "cannot load") {
			t.Fatalf("purge of an unloadable host: %d %s", rr.Code, rr.Body.String())
		}
	}
	// an out-of-scope unloadable host is a plain 403, no explanation
	rr := doRequest(mux, scopedCtx("mysite.com"), http.MethodGet, "/api/v1/site-cache/get?host=other.com", nil)
	if rr.Code != http.StatusForbidden || strings.Contains(rr.Body.String(), "cannot load") {
		t.Fatalf("scoped get of another tenant's unloadable host: %d %s", rr.Code, rr.Body.String())
	}
}

// A scoped tenant drilling into its own sub-host of an admin's wildcard must NOT
// get the wildcard's counts: that row aggregates every sub-host under the
// pattern, other tenants' included.
func TestSiteCacheStatsAPI_ScopedDrilldownNeverResolvesForeignWildcard(t *testing.T) {
	e, mux := newSiteCacheAPITestEngine(t)
	_, _ = e.siteCache.Set(SiteCacheEntry{Host: "*.example.com", Static: SiteCacheTier{Enabled: true, Recipe: "static_lean"}})
	e.siteCacheStats.put("*.example.com", map[string]int{"HIT": 70, "MISS": 30, "total": 100})

	rr := doRequest(mux, scopedCtx("a.example.com"), http.MethodGet, "/api/v1/site-cache/stats?host=a.example.com", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("own host: expected 200, got %d", rr.Code)
	}
	var out siteCacheStatsResponse
	_ = json.Unmarshal(rr.Body.Bytes(), &out)
	if len(out.Rows) != 0 {
		t.Fatalf("scoped drill-down resolved to the admin wildcard: %+v", out.Rows)
	}
	// An admin still drills down through the wildcard.
	rr = doRequest(mux, adminCtx(), http.MethodGet, "/api/v1/site-cache/stats?host=a.example.com", nil)
	_ = json.Unmarshal(rr.Body.Bytes(), &out)
	if len(out.Rows) != 1 || out.Rows[0].Host != "*.example.com" {
		t.Fatalf("admin drill-down: %+v", out.Rows)
	}
	// The 403 names why.
	rr = doRequest(mux, scopedCtx("a.example.com"), http.MethodGet, "/api/v1/site-cache/stats?host=b.example.com", nil)
	if rr.Code != http.StatusForbidden || !strings.Contains(rr.Body.String(), "not in scope") {
		t.Fatalf("out-of-scope: %d %s", rr.Code, rr.Body.String())
	}
}

// The drill-down resolves to the key the edge counts under: an exact policy
// wins (armed → its own counts, never the wildcard's while it has none yet;
// all-off → nothing, it is an opt-out), else the most specific armed wildcard
// (never a broader one's counts).
func TestSiteCacheStats_DrilldownMirrorsEdgeKey(t *testing.T) {
	e, _ := newSiteCacheAPITestEngine(t)
	on := SiteCacheTier{Enabled: true, Recipe: "static_lean"}
	_, _ = e.siteCache.Set(SiteCacheEntry{Host: "*.example.com", Static: on})
	_, _ = e.siteCache.Set(SiteCacheEntry{Host: "*.shop.example.com", Static: on})
	_, _ = e.siteCache.Set(SiteCacheEntry{Host: "new.example.com", Static: on})
	_, _ = e.siteCache.Set(SiteCacheEntry{Host: "optout.example.com", Static: SiteCacheTier{Recipe: "static_lean"}})
	e.siteCacheStats.put("*.example.com", map[string]int{"HIT": 1, "total": 1})
	e.siteCacheStats.put("optout.example.com", map[string]int{"HIT": 5, "total": 5}) // stale, from when it was armed

	for _, h := range []string{"new.example.com", "optout.example.com", "x.shop.example.com"} {
		if row, ok := e.SiteCacheStatsHost(h, nil); ok {
			t.Errorf("%s resolved to %+v; want no row", h, row)
		}
	}
	if row, ok := e.SiteCacheStatsHost("a.example.com", nil); !ok || row.Host != "*.example.com" {
		t.Fatalf("plain sub-host: ok=%v row=%+v", ok, row)
	}
	// An all-off policy is not armed: its lingering counts stay out of the list.
	for _, r := range e.SiteCacheStatsAll() {
		if r.Host == "optout.example.com" {
			t.Fatalf("all-off vhost listed as live: %+v", r)
		}
	}
}

// The rows of keys no longer armed go at the next due prune.
func TestSiteCacheStats_Prune(t *testing.T) {
	e, _ := newSiteCacheAPITestEngine(t)
	_, _ = e.siteCache.Set(SiteCacheEntry{Host: "a.com", Static: SiteCacheTier{Enabled: true, Recipe: "static_lean"}})
	e.siteCacheStats.put("a.com", map[string]int{"HIT": 1})
	e.siteCacheStats.put("gone.com", map[string]int{"HIT": 1})
	e.siteCacheStats.lastPrune = time.Now()
	_ = e.SiteCacheStatsAll()
	if n := len(e.siteCacheStats.Hosts()); n != 2 {
		t.Fatalf("%d rows before a prune is due", n)
	}
	e.siteCacheStats.lastPrune = time.Now().Add(-2 * siteCacheStatsPruneGap)
	_ = e.SiteCacheStatsAll()
	if h := e.siteCacheStats.Hosts(); len(h) != 1 || h["a.com"] == nil {
		t.Fatalf("after it: %v", h)
	}
}
