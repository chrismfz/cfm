// internal/webdetector/site_cache_test.go
package webdetector

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"cfm/internal/edgenative"
)

// ── store round-trip ─────────────────────────────────────────────────────────

func newSiteCacheTestStore(t *testing.T) *siteCacheStore {
	t.Helper()
	return newSiteCacheStore(filepath.Join(t.TempDir(), "site_cache.json"))
}

func TestSiteCacheStore_SetGetListRemove(t *testing.T) {
	s := newSiteCacheTestStore(t)

	got, err := s.Set(SiteCacheEntry{
		Host:   "MyIP.gr.",
		Static: SiteCacheTier{Enabled: true, Recipe: "static_aggressive", TTL: "7d"},
		Micro:  SiteCacheTier{Enabled: true, Recipe: "micro_safe", TTL: "1s"},
	})
	if err != nil {
		t.Fatalf("Set: %v", err)
	}
	if got.Host != "myip.gr" {
		t.Fatalf("host not normalized: %q", got.Host)
	}
	if got.Generation <= 0 {
		t.Fatalf("a new policy must get a (wall-clock) generation, got %d", got.Generation)
	}
	if got.CreatedAt.IsZero() || got.UpdatedAt.IsZero() {
		t.Fatal("timestamps not stamped")
	}

	e, ok := s.Get("myip.gr")
	if !ok || e.Static.Recipe != "static_aggressive" || e.Micro.TTL != "1s" {
		t.Fatalf("Get mismatch: ok=%v e=%+v", ok, e)
	}

	if got := s.List(); len(got) != 1 {
		t.Fatalf("List len=%d", len(got))
	}

	if !s.Remove("myip.gr") {
		t.Fatal("Remove should succeed")
	}
	if _, ok := s.Get("myip.gr"); ok {
		t.Fatal("entry should be gone after Remove")
	}
	if s.Remove("myip.gr") {
		t.Fatal("second Remove should fail")
	}
}

func TestSiteCacheStore_PersistAcrossReload(t *testing.T) {
	path := filepath.Join(t.TempDir(), "site_cache.json")
	s := newSiteCacheStore(path)
	if _, err := s.Set(SiteCacheEntry{
		Host:  "example.com",
		Micro: SiteCacheTier{Enabled: true, Recipe: "micro_safe"},
	}); err != nil {
		t.Fatalf("Set: %v", err)
	}
	// Fresh store from the same file must see the entry.
	s2 := newSiteCacheStore(path)
	e, ok := s2.Get("example.com")
	if !ok || !e.Micro.Enabled || e.Micro.Recipe != "micro_safe" {
		t.Fatalf("reload mismatch: ok=%v e=%+v", ok, e)
	}
}

func TestSiteCacheStore_SetPreservesGenerationAndCreatedAt(t *testing.T) {
	s := newSiteCacheTestStore(t)
	first, _ := s.Set(SiteCacheEntry{Host: "a.com", Micro: SiteCacheTier{Enabled: true, Recipe: "micro_safe"}})

	// Purge replaces the generation with a new, larger one…
	purged, ok := s.Purge("a.com")
	if !ok || purged.Generation <= first.Generation {
		t.Fatalf("purge: ok=%v gen=%d (was %d)", ok, purged.Generation, first.Generation)
	}
	// …and a later config change must NOT touch it.
	upd, err := s.Set(SiteCacheEntry{Host: "a.com", Micro: SiteCacheTier{Enabled: true, Recipe: "micro_aggressive"}})
	if err != nil {
		t.Fatalf("Set update: %v", err)
	}
	if upd.Generation != purged.Generation {
		t.Fatalf("config change changed generation to %d (want %d)", upd.Generation, purged.Generation)
	}
	if !upd.CreatedAt.Equal(first.CreatedAt) {
		t.Fatalf("config change changed CreatedAt")
	}
}

func TestSiteCacheStore_GenerationAndCreatedAtNotClientSettable(t *testing.T) {
	s := newSiteCacheTestStore(t)
	backdated := time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)
	before := time.Now().UTC().Add(-time.Second)
	const seeded = 9_000_000_000_000 // far past the wall clock in ms
	got, err := s.Set(SiteCacheEntry{
		Host:       "a.com",
		Generation: seeded,    // a caller must not be able to seed the cache-key generation
		CreatedAt:  backdated, // …nor forge the audit creation time
		Micro:      SiteCacheTier{Enabled: true, Recipe: "micro_safe"},
	})
	if err != nil {
		t.Fatalf("Set: %v", err)
	}
	if got.Generation == seeded || got.Generation < before.UnixMilli() || got.Generation > time.Now().UnixMilli() {
		t.Fatalf("generation %d is not the server's wall clock (client seeded %d)", got.Generation, seeded)
	}
	if got.CreatedAt.Before(before) {
		t.Fatalf("client-backdated CreatedAt honored: got %v", got.CreatedAt)
	}
}

func TestSiteCacheStore_ScopeHostsPreservedAcrossEdits(t *testing.T) {
	s := newSiteCacheTestStore(t)
	// A scoped tenant first enables caching (the API layer stamps scope_hosts).
	if _, err := s.Set(SiteCacheEntry{
		Host:       "alice.com",
		ScopeHosts: []string{"alice.com"},
		Micro:      SiteCacheTier{Enabled: true, Recipe: "micro_safe"},
	}); err != nil {
		t.Fatalf("Set create: %v", err)
	}
	// An admin later edits it (nil scope → empty scope_hosts). The original
	// opt-in attribution must survive.
	got, err := s.Set(SiteCacheEntry{
		Host:  "alice.com",
		Micro: SiteCacheTier{Enabled: true, Recipe: "micro_aggressive"},
	})
	if err != nil {
		t.Fatalf("Set update: %v", err)
	}
	if len(got.ScopeHosts) != 1 || got.ScopeHosts[0] != "alice.com" {
		t.Fatalf("scope_hosts attribution lost on admin edit: %+v", got.ScopeHosts)
	}
}

func TestSiteCacheStore_PurgeAll(t *testing.T) {
	s := newSiteCacheTestStore(t)
	_, _ = s.Set(SiteCacheEntry{Host: "a.com", Micro: SiteCacheTier{Enabled: true, Recipe: "micro_safe"}})
	_, _ = s.Set(SiteCacheEntry{Host: "b.com", Static: SiteCacheTier{Enabled: true, Recipe: "static_lean"}})

	before := map[string]int64{}
	for _, h := range []string{"a.com", "b.com"} {
		e, _ := s.Get(h)
		before[h] = e.Generation
	}
	if n := s.PurgeAll(); n != 2 {
		t.Fatalf("PurgeAll returned %d, want 2", n)
	}
	for _, h := range []string{"a.com", "b.com"} {
		e, _ := s.Get(h)
		if e.Generation <= before[h] {
			t.Fatalf("%s generation=%d, want > %d", h, e.Generation, before[h])
		}
	}
	// PurgeAll on an empty store is a no-op (0), never an error.
	empty := newSiteCacheTestStore(t)
	if n := empty.PurgeAll(); n != 0 {
		t.Fatalf("PurgeAll on empty returned %d", n)
	}
}

func TestSiteCacheStore_Validation(t *testing.T) {
	s := newSiteCacheTestStore(t)
	cases := []struct {
		name string
		in   SiteCacheEntry
	}{
		{"bad host wildcard mid", SiteCacheEntry{Host: "cdn.*.example.com", Micro: SiteCacheTier{Enabled: true, Recipe: "micro_safe"}}},
		{"empty host", SiteCacheEntry{Host: "   ", Micro: SiteCacheTier{Enabled: true, Recipe: "micro_safe"}}},
		{"unknown static recipe", SiteCacheEntry{Host: "a.com", Static: SiteCacheTier{Enabled: true, Recipe: "nope"}}},
		{"micro recipe in static tier", SiteCacheEntry{Host: "a.com", Static: SiteCacheTier{Enabled: true, Recipe: "micro_safe"}}},
		{"enabled tier without recipe", SiteCacheEntry{Host: "a.com", Micro: SiteCacheTier{Enabled: true}}},
		{"bad ttl", SiteCacheEntry{Host: "a.com", Micro: SiteCacheTier{Enabled: true, Recipe: "micro_safe", TTL: "5x"}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := s.Set(tc.in); err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
		})
	}
	// A "*.suffix" wildcard IS allowed.
	if _, err := s.Set(SiteCacheEntry{Host: "*.cdn.example.com", Static: SiteCacheTier{Enabled: true, Recipe: "static_lean"}}); err != nil {
		t.Fatalf("wildcard host should be allowed: %v", err)
	}
}

func TestSiteCacheStore_PolicyFeed(t *testing.T) {
	s := newSiteCacheTestStore(t)
	// Enabled static tier → appears in the feed.
	if _, err := s.Set(SiteCacheEntry{
		Host:   "on.com",
		Static: SiteCacheTier{Enabled: true, Recipe: "static_lean", TTL: "1h"},
	}); err != nil {
		t.Fatalf("Set on.com: %v", err)
	}
	// Configured but both tiers disabled (staged) → must NOT appear in the feed.
	if _, err := s.Set(SiteCacheEntry{
		Host:   "off.com",
		Static: SiteCacheTier{Enabled: false, Recipe: "static_lean"},
	}); err != nil {
		t.Fatalf("Set off.com: %v", err)
	}

	feed := s.PolicyFeed()
	if len(feed) != 2 || feed[1].Host != "www.on.com" { // (the other name of its site)
		t.Fatalf("feed should contain only vhosts with an enabled tier, got %d: %+v", len(feed), feed)
	}
	row := feed[0]
	if row.Host != "on.com" {
		t.Fatalf("wrong host in feed: %q", row.Host)
	}
	if row.Static == nil || !row.Static.On || row.Static.TTL != "1h" || row.Static.Recipe != "static_lean" {
		t.Fatalf("static tier not carried: %+v", row.Static)
	}
	if row.Micro != nil {
		t.Fatalf("disabled micro tier must be absent (nil), got: %+v", row.Micro)
	}
}

// A generation must never repeat for a host: a remove + re-add (or a purge)
// that reused an old value would turn that value's still-on-disk objects back
// into HITs, undoing the purge. Exercised inside one millisecond on purpose.
func TestSiteCacheStore_GenerationNeverReused(t *testing.T) {
	s := newSiteCacheTestStore(t)
	seen := map[int64]bool{}
	note := func(g int64, what string) {
		t.Helper()
		if seen[g] {
			t.Fatalf("%s reused generation %d", what, g)
		}
		seen[g] = true
	}
	micro := SiteCacheTier{Enabled: true, Recipe: "micro_safe"}
	for i := 0; i < 50; i++ {
		e, err := s.Set(SiteCacheEntry{Host: "a.com", Micro: micro})
		if err != nil {
			t.Fatalf("Set: %v", err)
		}
		note(e.Generation, "re-add")
		p, ok := s.Purge("a.com")
		if !ok {
			t.Fatal("Purge failed")
		}
		note(p.Generation, "purge")
		if !s.Remove("a.com") {
			t.Fatal("Remove failed")
		}
	}
}

// Across a restart the in-memory high-water mark is rebuilt from disk, and a
// stored generation AHEAD of the clock (a skewed clock, or a store written by a
// host whose clock ran fast) is still never re-issued.
func TestSiteCacheStore_GenerationPastStoredValueAfterReload(t *testing.T) {
	path := filepath.Join(t.TempDir(), "site_cache.json")
	future := time.Now().Add(24 * time.Hour).UnixMilli()
	raw := `[{"host":"a.com","generation":` + strconv.FormatInt(future, 10) + `,"static":{"enabled":true,"recipe":"static_lean"},"micro":{"enabled":false}}]`
	if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	s := newSiteCacheStore(path)
	p, ok := s.Purge("a.com")
	if !ok || p.Generation <= future {
		t.Fatalf("purge after reload: ok=%v gen=%d, want > %d", ok, p.Generation, future)
	}
	if !s.Remove("a.com") {
		t.Fatal("Remove failed")
	}
	e, err := s.Set(SiteCacheEntry{Host: "a.com", Static: SiteCacheTier{Enabled: true, Recipe: "static_lean"}})
	if err != nil {
		t.Fatal(err)
	}
	if e.Generation <= p.Generation {
		t.Fatalf("re-add after remove got gen %d, want > %d", e.Generation, p.Generation)
	}
}

// scope_hosts is exactly [Host] for a scoped creator — never the creating
// token's whole allowlist (which leaked a tenant's domain list) — including a
// legacy entry loaded from disk.
func TestSiteCacheStore_ScopeHostsTrimmedToHost(t *testing.T) {
	s := newSiteCacheTestStore(t)
	got, err := s.Set(SiteCacheEntry{
		Host:       "alice.com",
		ScopeHosts: []string{"bob.com", "alice.com", "carol.com"},
		Micro:      SiteCacheTier{Enabled: true, Recipe: "micro_safe"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(got.ScopeHosts) != 1 || got.ScopeHosts[0] != "alice.com" {
		t.Fatalf("scope_hosts = %v, want [alice.com]", got.ScopeHosts)
	}

	path := filepath.Join(t.TempDir(), "site_cache.json")
	raw := `[{"host":"alice.com","scope_hosts":["alice.com","bob.com","carol.com"],"generation":1758585600007,"static":{"enabled":false},"micro":{"enabled":true,"recipe":"micro_safe"}}]`
	if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	e, ok := newSiteCacheStore(path).Get("alice.com")
	if !ok || len(e.ScopeHosts) != 1 || e.ScopeHosts[0] != "alice.com" {
		t.Fatalf("legacy scope_hosts not trimmed on load: ok=%v %v", ok, e.ScopeHosts)
	}
	if e.Generation != 1758585600007 {
		t.Fatalf("load changed a current-format stored generation: %d", e.Generation)
	}
}

func strPtr(v string) *string { return &v }
func boolPtr(v bool) *bool    { return &v }

// set is a MERGE: a field the patch does not carry keeps its stored value, so
// retuning one knob cannot reset the cookie safety settings or the other tier.
func TestSiteCacheStore_ApplyMerges(t *testing.T) {
	s := newSiteCacheTestStore(t)
	cookies := []string{"my_session"}
	created, err := s.Apply(SiteCachePatch{
		Host:          "a.com",
		Static:        &SiteCacheTierPatch{Enabled: boolPtr(true), Recipe: strPtr("static_lean"), TTL: strPtr("7d")},
		Micro:         &SiteCacheTierPatch{Enabled: boolPtr(true), Recipe: strPtr("micro_safe"), TTL: strPtr("1s")},
		StrictCookies: boolPtr(true),
		AuthCookies:   &cookies,
	}, false)
	if err != nil {
		t.Fatalf("create: %v", err)
	}

	// Retune only the micro TTL.
	got, err := s.Apply(SiteCachePatch{Host: "a.com", Micro: &SiteCacheTierPatch{TTL: strPtr("30s")}}, false)
	if err != nil {
		t.Fatalf("retune: %v", err)
	}
	if got.Micro != (SiteCacheTier{Enabled: true, Recipe: "micro_safe", TTL: "30s"}) {
		t.Fatalf("micro tier = %+v, want micro_safe/30s still enabled", got.Micro)
	}
	if got.Static != (SiteCacheTier{Enabled: true, Recipe: "static_lean", TTL: "7d"}) {
		t.Fatalf("static tier was reset by a micro retune: %+v", got.Static)
	}
	if !got.StrictCookies || len(got.AuthCookies) != 1 || got.AuthCookies[0] != "my_session" {
		t.Fatalf("cookie settings were reset by a TTL retune: strict=%v auth=%v", got.StrictCookies, got.AuthCookies)
	}
	if got.Generation != created.Generation || got.PageGeneration <= created.Generation || !got.CreatedAt.Equal(created.CreatedAt) {
		t.Fatal("another TTL is a new generation of the pages (the stored pages have the old one), and changes no CreatedAt")
	}

	// Explicit values ARE applied: disable a tier (recipe kept), strict off,
	// an empty auth-cookie list clears it.
	empty := []string{}
	got, err = s.Apply(SiteCachePatch{
		Host:          "a.com",
		Static:        &SiteCacheTierPatch{Enabled: boolPtr(false)},
		StrictCookies: boolPtr(false),
		AuthCookies:   &empty,
	}, false)
	if err != nil {
		t.Fatalf("explicit values: %v", err)
	}
	if got.Static.Enabled || got.Static.Recipe != "static_lean" || !got.Micro.Enabled {
		t.Fatalf("tier toggle: static=%+v micro=%+v", got.Static, got.Micro)
	}
	if got.StrictCookies || got.AuthCookies != nil {
		t.Fatalf("explicit false / empty list not applied: strict=%v auth=%v", got.StrictCookies, got.AuthCookies)
	}

	// An invalid patch is rejected whole: nothing stored changes.
	if _, err := s.Apply(SiteCachePatch{Host: "a.com", Micro: &SiteCacheTierPatch{Recipe: strPtr("nope")}}, false); err == nil {
		t.Fatal("unknown recipe accepted")
	}
	if e, _ := s.Get("a.com"); e.Micro.Recipe != "micro_safe" || e.Micro.TTL != "30s" {
		t.Fatalf("a rejected patch changed the stored policy: %+v", e.Micro)
	}
	// A new host enabled without a recipe is rejected and NOT created.
	if _, err := s.Apply(SiteCachePatch{Host: "b.com", Micro: &SiteCacheTierPatch{Enabled: boolPtr(true)}}, false); err == nil {
		t.Fatal("enabled tier without a recipe accepted")
	}
	if _, ok := s.Get("b.com"); ok {
		t.Fatal("a rejected patch created an entry")
	}
}

func TestSiteCacheStore_ApplyScopeAttribution(t *testing.T) {
	s := newSiteCacheTestStore(t)
	on := &SiteCacheTierPatch{Enabled: boolPtr(true), Recipe: strPtr("micro_safe")}
	got, err := s.Apply(SiteCachePatch{Host: "Alice.com", Static: &SiteCacheTierPatch{Enabled: boolPtr(true), Recipe: strPtr("static_lean")}}, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.ScopeHosts) != 1 || got.ScopeHosts[0] != "alice.com" {
		t.Fatalf("scoped create: scope_hosts=%v, want [alice.com]", got.ScopeHosts)
	}
	// An admin edit keeps the tenant attribution…
	got, _ = s.Apply(SiteCachePatch{Host: "alice.com", Micro: &SiteCacheTierPatch{TTL: strPtr("5s")}}, false)
	if len(got.ScopeHosts) != 1 {
		t.Fatalf("admin edit erased the attribution: %v", got.ScopeHosts)
	}
	// …and an admin create records none.
	got, _ = s.Apply(SiteCachePatch{Host: "admin.com", Micro: on}, false)
	if got.ScopeHosts != nil {
		t.Fatalf("admin create: scope_hosts=%v, want none", got.ScopeHosts)
	}
}

// The feed: armed vhosts, plus an opt-out row (no tier) for an all-off EXACT
// host that an armed wildcard covers — the edge's exact match wins, so a tenant
// can opt its vhost out of an admin wildcard. Order: exact hosts, then
// wildcards most specific first (the edge takes the first matching wildcard).
func TestSiteCacheStore_PolicyFeedOptOutAndOrder(t *testing.T) {
	s := newSiteCacheTestStore(t)
	on := SiteCacheTier{Enabled: true, Recipe: "static_lean"}
	off := SiteCacheTier{Enabled: false, Recipe: "static_lean"}
	for _, e := range []SiteCacheEntry{
		{Host: "b.com", Static: on},
		{Host: "*.example.com", Static: on},
		{Host: "a.com", Static: on},
		{Host: "*.shop.example.com", Static: on},
		{Host: "tenant.example.com", Static: off}, // covered → opt-out row
		{Host: "example.com", Static: off},        // bare suffix, NOT covered → absent
		{Host: "off.com", Static: off},            // not covered → absent
		{Host: "*.staged.com", Static: off},       // all-off wildcard → absent
		{Host: "x.staged.com", Static: off},       // under an UNARMED wildcard → absent
	} {
		if _, err := s.Set(e); err != nil {
			t.Fatalf("Set %s: %v", e.Host, err)
		}
	}
	feed := s.PolicyFeed()
	var hosts []string
	for _, r := range feed {
		hosts = append(hosts, r.Host)
	}
	want := []string{"a.com", "b.com", "tenant.example.com", "www.a.com", "www.b.com", "*.shop.example.com", "*.example.com"}
	if strings.Join(hosts, " ") != strings.Join(want, " ") {
		t.Fatalf("feed order = %v, want %v", hosts, want)
	}
	opt := feed[2]
	if opt.Static != nil || opt.Micro != nil || opt.Generation <= 0 {
		t.Fatalf("opt-out row must carry no tier (and its generation): %+v", opt)
	}
	b, _ := json.Marshal(opt)
	if strings.Contains(string(b), `"static"`) || strings.Contains(string(b), `"micro"`) {
		t.Fatalf("opt-out row leaks a tier on the wire: %s", b)
	}
}

// StatsKeyFor must pick the key the edge counts under (policy_key_for).
func TestSiteCacheStore_StatsKeyFor(t *testing.T) {
	s := newSiteCacheTestStore(t)
	on := SiteCacheTier{Enabled: true, Recipe: "static_lean"}
	off := SiteCacheTier{Enabled: false, Recipe: "static_lean"}
	for _, e := range []SiteCacheEntry{
		{Host: "*.example.com", Static: on},
		{Host: "*.shop.example.com", Static: on},
		{Host: "*.staged.example.com", Static: off},
		{Host: "armed.example.com", Static: on},
		{Host: "tenant.example.com", Static: off},
	} {
		if _, err := s.Set(e); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		host, key string
		ok        bool
	}{
		{"x.shop.example.com", "*.shop.example.com", true}, // most specific wins
		{"a.example.com", "*.example.com", true},
		{"y.staged.example.com", "", false},              // an all-off wildcard under an armed one opts out
		{"armed.example.com", "armed.example.com", true}, // exact wins, never its wildcard
		{"tenant.example.com", "", false},                // opt-out: counted nowhere
		{"example.com", "", false},                       // bare suffix
		{"*.shop.example.com", "*.shop.example.com", true},
		{"other.com", "", false},
	} {
		key, ok := s.StatsKeyFor(tc.host)
		if key != tc.key || ok != tc.ok {
			t.Errorf("StatsKeyFor(%q) = %q,%v; want %q,%v", tc.host, key, ok, tc.key, tc.ok)
		}
	}
}

// A NEW entry that ends up all-off is an opt-out (it stops a covering armed
// wildcard from caching the host), so it is created only when the patch turns
// BOTH tiers off explicitly — never as a side effect of staging a TTL.
func TestSiteCacheStore_ApplyNewAllOffOnlyWhenExplicit(t *testing.T) {
	s := newSiteCacheTestStore(t)
	for _, tc := range []struct {
		name string
		p    SiteCachePatch
	}{
		{"ttl only", SiteCachePatch{Host: "a.com", Micro: &SiteCacheTierPatch{TTL: strPtr("30s")}}},
		{"cookie only", SiteCachePatch{Host: "a.com", StrictCookies: boolPtr(true)}},
		{"host only", SiteCachePatch{Host: "a.com"}},
		{"one tier off", SiteCachePatch{Host: "a.com", Static: &SiteCacheTierPatch{Enabled: boolPtr(false)}}},
	} {
		if _, err := s.Apply(tc.p, false); err == nil {
			t.Errorf("%s: a new all-off entry was created implicitly", tc.name)
		}
	}
	if _, ok := s.Get("a.com"); ok {
		t.Fatal("a rejected patch created an entry")
	}
	off := &SiteCacheTierPatch{Enabled: boolPtr(false)}
	e, err := s.Apply(SiteCachePatch{Host: "a.com", Static: off, Micro: off}, true)
	if err != nil {
		t.Fatalf("explicit opt-out rejected: %v", err)
	}
	if e.Static.Enabled || e.Micro.Enabled || e.Generation <= 0 {
		t.Fatalf("opt-out entry = %+v", e)
	}
	// An EXISTING armed entry may be turned all-off by any patch.
	on := &SiteCacheTierPatch{Enabled: boolPtr(true), Recipe: strPtr("static_lean")}
	if _, err := s.Apply(SiteCachePatch{Host: "b.com", Static: on}, false); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Apply(SiteCachePatch{Host: "b.com", Static: off}, false); err != nil {
		t.Fatalf("turning an existing tier off: %v", err)
	}
}

// The edge strips a :port from both the request Host and the feed's hosts, so
// the store keys on the bare host too; a NEW policy with a port is rejected.
func TestSiteCacheStore_PortHandling(t *testing.T) {
	s := newSiteCacheTestStore(t)
	on := &SiteCacheTierPatch{Enabled: boolPtr(true), Recipe: strPtr("static_lean")}
	if _, err := s.Apply(SiteCachePatch{Host: "a.com:443", Static: on}, false); err == nil {
		t.Fatal("a host with a port was accepted")
	}
	if _, err := s.Apply(SiteCachePatch{Host: "*.example.com:8080", Static: on}, false); err == nil {
		t.Fatal("a wildcard with a port was accepted")
	}

	// Loading: a stored port is stripped (it always acted as the bare host at
	// the edge), a duplicate keeps the higher generation, and the file is
	// rewritten normalized.
	path := filepath.Join(t.TempDir(), "site_cache.json")
	raw := `[
	 {"host":"a.com:443","generation":1758585609000,"static":{"enabled":true,"recipe":"static_lean"},"micro":{"enabled":false}},
	 {"host":"A.com","generation":1758585600005,"static":{"enabled":false},"micro":{"enabled":true,"recipe":"micro_safe"}},
	 {"host":"b.com","generation":1758585600007,"scope_hosts":["b.com","secret.com"],"static":{"enabled":true,"recipe":"static_lean"},"micro":{"enabled":false}}
	]`
	if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	s2 := newSiteCacheStore(path)
	e, ok := s2.Get("a.com")
	if !ok || e.Generation != 1758585609000 || !e.Static.Enabled {
		t.Fatalf("duplicate resolution: ok=%v %+v (want the higher-generation row)", ok, e)
	}
	if len(s2.List()) != 2 {
		t.Fatalf("want 2 entries, got %d", len(s2.List()))
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, leftover := range []string{"secret.com", "a.com:443", `"A.com"`} {
		if strings.Contains(string(b), leftover) {
			t.Fatalf("store not rewritten normalized on load; still holds %s:\n%s", leftover, b)
		}
	}
	if p, ok := s2.Purge("a.com"); !ok || p.Generation <= 1758585609000 {
		t.Fatalf("purge after load: %+v", p)
	}
}

// Generations are unique across the WHOLE store, so an exact host's fresh
// policy never shares a value — and so a key space — with its covering
// wildcard, even when both are created within one millisecond.
func TestSiteCacheStore_GenerationsUniqueStoreWide(t *testing.T) {
	s := newSiteCacheTestStore(t)
	seen := map[int64]string{}
	on := SiteCacheTier{Enabled: true, Recipe: "static_lean"}
	for i := 0; i < 200; i++ {
		h := "h" + strconv.Itoa(i) + ".example.com"
		if i == 0 {
			h = "*.example.com"
		}
		e, err := s.Set(SiteCacheEntry{Host: h, Static: on})
		if err != nil {
			t.Fatal(err)
		}
		if other, dup := seen[e.Generation]; dup {
			t.Fatalf("%s and %s share generation %d", h, other, e.Generation)
		}
		seen[e.Generation] = h
	}
	if n := s.PurgeAll(); n != 200 {
		t.Fatalf("purge-all: %d", n)
	}
	for _, e := range s.List() {
		if other, dup := seen[e.Generation]; dup {
			t.Fatalf("purge-all reissued %d (%s) for %s", e.Generation, other, e.Host)
		}
		seen[e.Generation] = e.Host
	}
}

// Re-arming (static off→on, or micro off→on with the recipe it kept while off)
// issues a fresh generation: a tier is often turned off BECAUSE something wrong
// got cached, so turning it back on must not serve the pre-off objects (the
// static zone keeps them for days; micro serves stale through use_stale). A
// first micro enable, a plain config change, or turning a tier off keeps it.
func TestSiteCacheStore_RearmIssuesFreshGeneration(t *testing.T) {
	s := newSiteCacheTestStore(t)
	on := func(r string) *SiteCacheTierPatch {
		return &SiteCacheTierPatch{Enabled: boolPtr(true), Recipe: strPtr(r)}
	}
	off := &SiteCacheTierPatch{Enabled: boolPtr(false)}
	gen := func() int64 { e, _ := s.Get("a.com"); return e.Generation }
	apply := func(p SiteCachePatch) {
		t.Helper()
		p.Host = "a.com"
		if _, err := s.Apply(p, false); err != nil {
			t.Fatal(err)
		}
	}

	apply(SiteCachePatch{Static: on("static_lean")})
	gs := gen()
	apply(SiteCachePatch{Micro: on("micro_safe")}) // FIRST micro enable
	if gen() != gs {
		t.Fatal("a first micro enable changed the generation (it would drop the static cache for nothing)")
	}
	g0 := gen()
	apply(SiteCachePatch{Micro: &SiteCacheTierPatch{TTL: strPtr("30s")}})
	if e, _ := s.Get("a.com"); e.PageGeneration <= g0 || gen() != g0 {
		t.Fatal("a TTL change left the pages stored with the old one")
	}
	g0 = gen()
	apply(SiteCachePatch{Micro: &SiteCacheTierPatch{TTL: strPtr("30s")}, Static: &SiteCacheTierPatch{TTL: strPtr("1h")}})
	if gen() != g0 {
		t.Fatal("the same TTL, or the static label, changed the generation")
	}
	apply(SiteCachePatch{Micro: off})
	if gen() != g0 {
		t.Fatal("turning a tier off changed the generation")
	}
	apply(SiteCachePatch{Micro: on("micro_safe")})
	gm := gen()
	if gm == g0 {
		t.Fatal("micro off→on kept the generation: use_stale could serve the pre-off pages again")
	}
	apply(SiteCachePatch{Static: off})
	apply(SiteCachePatch{Static: on("static_lean")})
	g1 := gen()
	if g1 == gm {
		t.Fatal("static off→on kept the generation: the pre-off static objects would be HITs again")
	}
	apply(SiteCachePatch{Static: off, Micro: off}) // `off`
	if gen() != g1 {
		t.Fatal("turning off changed the generation")
	}
	apply(SiteCachePatch{Micro: on("micro_safe")}) // re-armed, micro only
	if gen() == g1 {
		t.Fatal("all-off → armed kept the generation")
	}
}

// A narrower wildcard turned all-off under a broader armed one is an opt-out
// for everything it matches, like an exact host.
func TestSiteCacheStore_WildcardOptOut(t *testing.T) {
	s := newSiteCacheTestStore(t)
	on := SiteCacheTier{Enabled: true, Recipe: "static_lean"}
	_, _ = s.Set(SiteCacheEntry{Host: "*.example.com", Static: on})
	_, _ = s.Set(SiteCacheEntry{Host: "*.shop.example.com", Static: SiteCacheTier{Recipe: "static_lean"}})
	var row *CachePolicyRow
	for _, r := range s.PolicyFeed() {
		if r.Host == "*.shop.example.com" {
			r := r
			row = &r
		}
	}
	if row == nil || row.Static != nil || row.Micro != nil {
		t.Fatalf("want a tier-less opt-out row for *.shop.example.com, got %+v", row)
	}
	if key, ok := s.StatsKeyFor("x.shop.example.com"); ok {
		t.Fatalf("an opted-out sub-host resolved to %q", key)
	}
	if key, ok := s.StatsKeyFor("y.example.com"); !ok || key != "*.example.com" {
		t.Fatalf("the broader wildcard's other sub-hosts: %q %v", key, ok)
	}
}

func writeSiteCacheStoreFile(t *testing.T, raw string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "site_cache.json")
	if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// Load: duplicates keep the higher generation in either order; a legacy
// scope_hosts list alone triggers the rewrite (a longer list or a same-length
// different one); a normalized file is never rewritten; a row this build
// cannot load is kept verbatim through the rewrite and every later save.
func TestSiteCacheStore_LoadRewriteRules(t *testing.T) {
	// reversed order: the lower generation comes first
	path := writeSiteCacheStoreFile(t, `[
	 {"host":"A.com","generation":1758585600005,"static":{"enabled":false},"micro":{"enabled":true,"recipe":"micro_safe"}},
	 {"host":"a.com","generation":1758585609000,"static":{"enabled":true,"recipe":"static_lean"},"micro":{"enabled":false}}]`)
	if e, _ := newSiteCacheStore(path).Get("a.com"); e.Generation != 1758585609000 {
		t.Fatalf("dedupe kept gen %d, want the higher one", e.Generation)
	}

	// scope_hosts alone (current-format generations, so nothing else changes)
	for _, scope := range []string{`["b.com","secret.com"]`, `["secret.com"]`} {
		path = writeSiteCacheStoreFile(t, `[{"host":"b.com","generation":1758585600007,"scope_hosts":`+scope+`,"static":{"enabled":true,"recipe":"static_lean"},"micro":{"enabled":false}}]`)
		newSiteCacheStore(path)
		if b, _ := os.ReadFile(path); strings.Contains(string(b), "secret.com") {
			t.Fatalf("scope_hosts %s alone did not rewrite the file:\n%s", scope, b)
		}
	}

	// no churn: a store the daemon wrote is left byte-for-byte alone
	s := newSiteCacheTestStore(t)
	if _, err := s.Apply(SiteCachePatch{Host: "c.com", Static: &SiteCacheTierPatch{Enabled: boolPtr(true), Recipe: strPtr("static_lean")}}, true); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(s.path)
	fi0, _ := os.Stat(s.path)
	time.Sleep(10 * time.Millisecond)
	newSiteCacheStore(s.path)
	after, _ := os.ReadFile(s.path)
	fi1, _ := os.Stat(s.path)
	if string(before) != string(after) || !fi0.ModTime().Equal(fi1.ModTime()) {
		t.Fatal("loading a normalized store rewrote it")
	}

	// a row this build cannot load: the rewrite still happens (the legacy
	// scope list leaves the disk), and the row survives it and later saves
	path = writeSiteCacheStoreFile(t, `[
	 {"host":"d.com","generation":1758585600007,"scope_hosts":["d.com","secret.com"],"static":{"enabled":true,"recipe":"static_lean"},"micro":{"enabled":false}},
	 {"host":"e.com","generation":1758585600008,"static":{"enabled":true,"recipe":"recipe_from_a_newer_build"},"micro":{"enabled":false}}]`)
	s2 := newSiteCacheStore(path)
	check := func(when string) {
		t.Helper()
		b, _ := os.ReadFile(path)
		if !strings.Contains(string(b), "recipe_from_a_newer_build") {
			t.Fatalf("%s: a row this build could not load was deleted:\n%s", when, b)
		}
		if strings.Contains(string(b), "secret.com") {
			t.Fatalf("%s: the legacy scope list is still on disk", when)
		}
	}
	check("load")
	if _, ok := s2.Get("e.com"); ok {
		t.Fatal("an unloadable row is served")
	}
	if _, err := s2.Apply(SiteCachePatch{Host: "f.com", Static: &SiteCacheTierPatch{Enabled: boolPtr(true), Recipe: strPtr("static_lean")}}, false); err != nil {
		t.Fatal(err)
	}
	check("a later save")
	if got := len(newSiteCacheStore(path).List()); got != 2 {
		t.Fatalf("reload after the saves: %d entries, want 2 (d.com, f.com)", got)
	}
}

// A row this build cannot load (a newer build's recipe or field, a malformed
// element) is kept as stored through every save — exactly once, not duplicated
// — and FAILS CLOSED: its host is an opt-out in the feed (a covering armed
// wildcard must not start caching it), counted nowhere, and `remove` deletes it.
func TestSiteCacheStore_FrozenRows(t *testing.T) {
	path := writeSiteCacheStoreFile(t, `[
	 {"host":"*.example.com","generation":1758585600001,"static":{"enabled":true,"recipe":"static_lean"},"micro":{"enabled":false}},
	 {"host":"a.example.com","generation":1758585600002,"static":{"enabled":true,"recipe":"recipe_from_a_newer_build"},"micro":{"enabled":false}},
	 {"host":"b.example.com","generation":1758585600003,"static":{"enabled":true,"recipe":"static_lean"},"micro":{"enabled":false},"bypass_paths":["/cart"]},
	 31337.25,
	 "not a row"]`)
	s := newSiteCacheStore(path)
	if len(s.List()) != 1 {
		t.Fatalf("want only *.example.com loaded, got %+v", s.List())
	}
	feed := map[string]CachePolicyRow{}
	for _, r := range s.PolicyFeed() {
		feed[r.Host] = r
	}
	for _, h := range []string{"a.example.com", "b.example.com"} {
		r, ok := feed[h]
		if !ok || r.Static != nil || r.Micro != nil {
			t.Fatalf("frozen %s must be an opt-out row under the armed wildcard, got ok=%v %+v", h, ok, r)
		}
		if key, ok := s.StatsKeyFor(h); ok {
			t.Fatalf("frozen %s resolved to stats key %q", h, key)
		}
	}
	count := func() map[string]int {
		b, _ := os.ReadFile(path)
		c := map[string]int{}
		for _, needle := range []string{"recipe_from_a_newer_build", "bypass_paths", "31337.25", "not a row"} {
			c[needle] = strings.Count(string(b), needle)
		}
		return c
	}
	for i := 0; i < 3; i++ { // saves and reloads never lose or duplicate a frozen row
		if _, err := s.Apply(SiteCachePatch{Host: "c" + strconv.Itoa(i) + ".com", Static: &SiteCacheTierPatch{Enabled: boolPtr(true), Recipe: strPtr("static_lean")}}, false); err != nil {
			t.Fatal(err)
		}
		s = newSiteCacheStore(path)
		for k, n := range count() {
			if n != 1 {
				t.Fatalf("cycle %d: %q appears %d times in the file, want 1", i, k, n)
			}
		}
	}
	if !s.Remove("a.example.com") {
		t.Fatal("remove of a frozen-only host reported nothing removed")
	}
	if c := count(); c["recipe_from_a_newer_build"] != 0 || c["bypass_paths"] != 1 {
		t.Fatalf("remove deleted the wrong frozen rows: %v", c)
	}
	if key, ok := s.StatsKeyFor("a.example.com"); !ok || key != "*.example.com" {
		t.Fatalf("after remove the host follows the wildcard: %q %v", key, ok)
	}
}

// A set on a host whose only stored row this build cannot load must not merge
// onto an empty policy (it would silently drop that row's cookie settings):
// arming is refused, an explicit off is allowed. The frozen row's generation
// also bounds new ones, even when it is ahead of the clock.
func TestSiteCacheStore_FrozenHostGuards(t *testing.T) {
	future := time.Now().Add(24 * time.Hour).UnixMilli()
	path := writeSiteCacheStoreFile(t, `[
	 {"host":"a.com","generation":`+strconv.FormatInt(future, 10)+`,"static":{"enabled":true,"recipe":"recipe_from_a_newer_build"},"micro":{"enabled":false},"strict_cookies":true,"auth_cookies":["myapp_sess"]}]`)
	s := newSiteCacheStore(path)
	if got := s.FrozenHosts(); len(got) != 1 || got[0] != "a.com" {
		t.Fatalf("FrozenHosts = %v", got)
	}
	on := &SiteCacheTierPatch{Enabled: boolPtr(true), Recipe: strPtr("micro_safe")}
	if _, err := s.Apply(SiteCachePatch{Host: "a.com", Micro: on}, false); err == nil {
		t.Fatal("arming a host whose stored row cannot be loaded was accepted")
	}
	off := &SiteCacheTierPatch{Enabled: boolPtr(false)}
	e, err := s.Apply(SiteCachePatch{Host: "a.com", Static: off, Micro: off}, false)
	if err != nil {
		t.Fatalf("an explicit off on a frozen host: %v", err)
	}
	if e.Generation <= future {
		t.Fatalf("new generation %d is not past the frozen row's %d", e.Generation, future)
	}
	// The off REPLACED the unloadable row (a host never has both): it is gone
	// from the file and from FrozenHosts, and arming now merges onto the
	// stored opt-out — the guard is not bypassed, there is nothing left to lose.
	if b, _ := os.ReadFile(path); strings.Contains(string(b), "recipe_from_a_newer_build") {
		t.Fatalf("off did not replace the unloadable row:\n%s", b)
	}
	if got := s.FrozenHosts(); len(got) != 0 {
		t.Fatalf("FrozenHosts after off = %v", got)
	}
	if _, err := s.Apply(SiteCachePatch{Host: "a.com", Micro: on}, false); err != nil {
		t.Fatalf("arming after off: %v", err)
	}
}

// A failed save rolls the frozen rows back too: the off that would have
// replaced a host's unloadable row leaves it in place when nothing was saved.
func TestSiteCacheStore_FrozenRollbackOnSaveFailure(t *testing.T) {
	path := writeSiteCacheStoreFile(t, `[
	 {"host":"a.com","generation":1758585600001,"static":{"enabled":true,"recipe":"recipe_from_a_newer_build"},"micro":{"enabled":false}}]`)
	s := newSiteCacheStore(path)
	if err := os.Mkdir(path+".tmp", 0o700); err != nil { // the atomic write's temp file cannot be created
		t.Fatal(err)
	}
	off := &SiteCacheTierPatch{Enabled: boolPtr(false)}
	if _, err := s.Apply(SiteCachePatch{Host: "a.com", Static: off, Micro: off}, false); err == nil {
		t.Fatal("the save was expected to fail")
	}
	if got := s.FrozenHosts(); len(got) != 1 || got[0] != "a.com" {
		t.Fatalf("frozen rows not rolled back: %v", got)
	}
	if _, ok := s.Get("a.com"); ok {
		t.Fatal("the failed write left a loaded entry")
	}
}

// Hand-edited duplicates — a loadable and an unloadable row for one host: the
// loaded one is served and listed, the host is NOT reported unloadable (it is
// not opted out), and the next write for it drops the unloadable row.
func TestSiteCacheStore_FrozenAndLoadedSameHost(t *testing.T) {
	path := writeSiteCacheStoreFile(t, `[
	 {"host":"a.com","generation":1758585600001,"static":{"enabled":true,"recipe":"static_lean"},"micro":{"enabled":false}},
	 {"host":"a.com","generation":1758585600002,"static":{"enabled":true,"recipe":"recipe_from_a_newer_build"},"micro":{"enabled":false}}]`)
	s := newSiteCacheStore(path)
	if got := s.FrozenHosts(); len(got) != 0 {
		t.Fatalf("a host with a loaded row reported unloadable: %v", got)
	}
	if key, ok := s.StatsKeyFor("a.com"); !ok || key != "a.com" {
		t.Fatalf("the loaded row is not what the edge uses: %q %v", key, ok)
	}
	if _, err := s.Apply(SiteCachePatch{Host: "a.com", Static: &SiteCacheTierPatch{TTL: strPtr("7d")}}, false); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(path); strings.Contains(string(b), "recipe_from_a_newer_build") {
		t.Fatal("a write for the host kept its unloadable duplicate")
	}
}

// A tier's recipe cannot be cleared (a disabled tier keeps it, which is how a
// later re-enable knows the tier may have cached something).
func TestSiteCacheStore_RecipeCannotBeCleared(t *testing.T) {
	s := newSiteCacheTestStore(t)
	on := &SiteCacheTierPatch{Enabled: boolPtr(true), Recipe: strPtr("micro_safe")}
	if _, err := s.Apply(SiteCachePatch{Host: "a.com", Micro: on}, false); err != nil {
		t.Fatal(err)
	}
	for _, r := range []string{"", "  "} {
		if _, err := s.Apply(SiteCachePatch{Host: "a.com", Micro: &SiteCacheTierPatch{Enabled: boolPtr(false), Recipe: strPtr(r)}}, false); err == nil {
			t.Fatalf("recipe %q cleared", r)
		}
	}
	if e, _ := s.Get("a.com"); e.Micro.Recipe != "micro_safe" || !e.Micro.Enabled {
		t.Fatalf("a rejected patch changed the entry: %+v", e.Micro)
	}
}

// Legacy stores counted generations per policy from 0: an exact host and its
// covering wildcard could share one (one key space for that host, whose
// objects may belong to EITHER policy), and an earlier value may be one a
// purge retired. Load reissues every such value — both sides — and any value
// the edge cannot render exactly; a current-format value is kept.
func TestSiteCacheStore_LoadReissuesLegacyGenerations(t *testing.T) {
	path := writeSiteCacheStoreFile(t, `[
	 {"host":"*.example.com","generation":0,"static":{"enabled":true,"recipe":"static_lean"},"micro":{"enabled":false}},
	 {"host":"*.shop.example.com","generation":0,"static":{"enabled":true,"recipe":"static_lean"},"micro":{"enabled":false}},
	 {"host":"a.example.com","generation":1,"static":{"enabled":true,"recipe":"static_lean"},"micro":{"enabled":false}},
	 {"host":"current.com","generation":1758585600123,"static":{"enabled":true,"recipe":"static_lean"},"micro":{"enabled":false}},
	 {"host":"big.com","generation":123456789012345678,"static":{"enabled":true,"recipe":"static_lean"},"micro":{"enabled":false}}]`)
	s := newSiteCacheStore(path)
	seen := map[int64]string{}
	for _, e := range s.List() {
		if e.Host == "current.com" {
			if e.Generation != 1758585600123 {
				t.Fatalf("a current-format generation was reissued: %d", e.Generation)
			}
		} else if e.Generation < siteCacheMinGeneration || e.Generation >= siteCacheMaxGeneration {
			t.Fatalf("%s kept legacy/out-of-range generation %d", e.Host, e.Generation)
		}
		if other, dup := seen[e.Generation]; dup {
			t.Fatalf("%s and %s share generation %d after load", e.Host, other, e.Generation)
		}
		seen[e.Generation] = e.Host
	}
	if next, _ := s.Purge("current.com"); next.Generation >= siteCacheMaxGeneration {
		t.Fatalf("the high-water mark followed the out-of-range value: %d", next.Generation)
	}
	// persisted: a restart does not reissue again
	before := map[string]int64{}
	for _, e := range s.List() {
		before[e.Host] = e.Generation
	}
	for _, e := range newSiteCacheStore(path).List() {
		if before[e.Host] != e.Generation {
			t.Fatalf("%s reissued again on the next load: %d → %d", e.Host, before[e.Host], e.Generation)
		}
	}
}

// normalize is a fixed point, so Apply looks up the key setLocked stores under:
// "a.com.." must merge onto the stored a.com, not replace it.
func TestSiteCacheStore_NormalizeIsIdempotent(t *testing.T) {
	s := newSiteCacheTestStore(t)
	for _, in := range []string{"a.com.", "a.com..", " A.COM ", "a.com.:443"} {
		h, ok := s.normalize(in)
		if !ok || h != "a.com" {
			t.Fatalf("normalize(%q) = %q, %v", in, h, ok)
		}
		if h2, _ := s.normalize(h); h2 != h {
			t.Fatalf("normalize not a fixed point on %q: %q → %q", in, h, h2)
		}
	}
	// inner whitespace / control characters are never a host (trimming them
	// would make normalize non-idempotent)
	for _, in := range []string{"a .com", "a.com\x00", "a\tb.com", "a\u00a0b.com"} {
		if h, ok := s.normalize(in); ok {
			t.Fatalf("normalize(%q) accepted %q", in, h)
		}
	}
	// trailing whitespace/dots/port are stripped to a fixed point, so these
	// all name a.com — an Apply lookup and the stored key agree
	for _, in := range []string{"a.com .", "a.com :80", "a.com\t."} {
		if h, ok := s.normalize(in); !ok || h != "a.com" {
			t.Fatalf("normalize(%q) = %q, %v; want a.com", in, h, ok)
		}
	}
	if _, err := s.Apply(SiteCachePatch{Host: "a.com", StrictCookies: boolPtr(true),
		Static: &SiteCacheTierPatch{Enabled: boolPtr(true), Recipe: strPtr("static_lean")}}, false); err != nil {
		t.Fatal(err)
	}
	got, err := s.Apply(SiteCachePatch{Host: "a.com..", Micro: &SiteCacheTierPatch{TTL: strPtr("5s")}}, false)
	if err != nil {
		t.Fatal(err)
	}
	if !got.StrictCookies || !got.Static.Enabled {
		t.Fatalf("a patch on \"a.com..\" replaced the stored a.com: %+v", got)
	}
}

func TestParseCacheTTL(t *testing.T) {
	ok := []string{"1s", "30s", "5m", "1h", "7d", "30d"}
	for _, v := range ok {
		if _, err := parseCacheTTL(v); err != nil {
			t.Errorf("parseCacheTTL(%q) unexpected error: %v", v, err)
		}
	}
	bad := []string{"", "s", "0s", "-1s", "5x", "abc", "10"}
	for _, v := range bad {
		if _, err := parseCacheTTL(v); err == nil {
			t.Errorf("parseCacheTTL(%q) expected error", v)
		}
	}
}

// ── API scope enforcement ────────────────────────────────────────────────────

func newSiteCacheAPITestEngine(t *testing.T) (*Engine, *http.ServeMux) {
	t.Helper()
	e := NewEngine(Config{SiteCacheStorePath: filepath.Join(t.TempDir(), "site_cache.json")})
	e.siteCacheStats = newSiteCacheStatsStore() // not the process' own
	mux := http.NewServeMux()
	e.RegisterHTTP(mux)
	return e, mux
}

func siteCacheSetBody(t *testing.T, host string) []byte {
	t.Helper()
	b, err := json.Marshal(SiteCacheEntry{
		Host:  host,
		Micro: SiteCacheTier{Enabled: true, Recipe: "micro_safe", TTL: "1s"},
	})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return b
}

func TestSiteCacheAPI_ScopedCanMutateOwnHost(t *testing.T) {
	_, mux := newSiteCacheAPITestEngine(t)

	// Scoped token for mysite.com may set its own host.
	rr := doRequest(mux, scopedCtx("mysite.com"), http.MethodPost, "/api/v1/site-cache/set", []byte(`{"host":"mysite.com","static":{"enabled":true,"recipe":"static_lean"}}`))
	if rr.Code != http.StatusOK {
		t.Fatalf("scoped set own host: expected 200, got %d body=%s", rr.Code, rr.Body.String())
	}
	// The audit scope_hosts must be stamped from the token, not the client body.
	var res siteCacheResultResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &res); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(res.Entry.ScopeHosts) != 1 || res.Entry.ScopeHosts[0] != "mysite.com" {
		t.Fatalf("scope_hosts not stamped from token: %+v", res.Entry.ScopeHosts)
	}

	// …not its page cache before a trial of a day, whatever the body claims…
	rr = doRequest(mux, scopedCtx("mysite.com"), http.MethodPost, "/api/v1/site-cache/set",
		[]byte(`{"host":"mysite.com","pages_tried":true,"trial_since":"2020-01-01T00:00:00Z","micro":{"enabled":true,"recipe":"micro_safe"}}`))
	if rr.Code != http.StatusBadRequest || !strings.Contains(rr.Body.String(), "trial of one day") {
		t.Fatalf("scoped page cache without a trial: %d %s", rr.Code, rr.Body.String())
	}

	// …but NOT another tenant's host.
	rr = doRequest(mux, scopedCtx("mysite.com"), http.MethodPost, "/api/v1/site-cache/set", siteCacheSetBody(t, "other.com"))
	if rr.Code != http.StatusForbidden {
		t.Fatalf("scoped set other host: expected 403, got %d body=%s", rr.Code, rr.Body.String())
	}
}

// Through the API: a patch body changes only what it carries, a scoped
// creator is recorded as exactly the host (not its token's whole allowlist),
// and an error response carries no entry.
func TestSiteCacheAPI_SetMergesAndStampsHostOnly(t *testing.T) {
	e, mux := newSiteCacheAPITestEngine(t)
	ctx := scopedCtx("mysite.com", "tenant-other.com", "tenant-third.com")
	full := []byte(`{"host":"mysite.com","static":{"enabled":true,"recipe":"static_lean","ttl":"7d"},"micro":{"enabled":false,"recipe":"micro_safe","ttl":"1s"},"strict_cookies":true,"auth_cookies":["sess"]}`)
	if rr := doRequest(mux, ctx, http.MethodPost, "/api/v1/site-cache/set", full); rr.Code != http.StatusOK {
		t.Fatalf("create: %d %s", rr.Code, rr.Body.String())
	}
	rr := doRequest(mux, ctx, http.MethodPost, "/api/v1/site-cache/set", []byte(`{"host":"mysite.com","micro":{"ttl":"30s"}}`))
	if rr.Code != http.StatusOK {
		t.Fatalf("retune: %d %s", rr.Code, rr.Body.String())
	}
	got, _ := e.SiteCacheGet("mysite.com")
	if !got.Static.Enabled || got.Static.TTL != "7d" || got.Micro.TTL != "30s" || !got.StrictCookies || len(got.AuthCookies) != 1 {
		t.Fatalf("a TTL-only set reset other fields: %+v", got)
	}
	if len(got.ScopeHosts) != 1 || got.ScopeHosts[0] != "mysite.com" {
		t.Fatalf("scope_hosts = %v, want exactly [mysite.com] (never the token's allowlist)", got.ScopeHosts)
	}

	rr = doRequest(mux, ctx, http.MethodPost, "/api/v1/site-cache/set", []byte(`{"host":"mysite.com","micro":{"recipe":"nope"}}`))
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("bad recipe: %d", rr.Code)
	}
	if strings.Contains(rr.Body.String(), `"entry"`) {
		t.Fatalf("error response carries an entry: %s", rr.Body.String())
	}
}

func TestSiteCacheAPI_ScopedListFiltered(t *testing.T) {
	e, mux := newSiteCacheAPITestEngine(t)
	// Seed two tenants directly through the engine (admin path).
	_, _ = e.siteCache.Set(SiteCacheEntry{Host: "mysite.com", Micro: SiteCacheTier{Enabled: true, Recipe: "micro_safe"}})
	_, _ = e.siteCache.Set(SiteCacheEntry{Host: "other.com", Micro: SiteCacheTier{Enabled: true, Recipe: "micro_safe"}})

	rr := doRequest(mux, scopedCtx("mysite.com"), http.MethodGet, "/api/v1/site-cache/list", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("scoped list: expected 200, got %d", rr.Code)
	}
	var out siteCacheListResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(out.Rows) != 1 || out.Rows[0].Host != "mysite.com" {
		t.Fatalf("scoped list not filtered to own vhost: %+v", out.Rows)
	}

	// Admin sees both.
	rr = doRequest(mux, adminCtx(), http.MethodGet, "/api/v1/site-cache/list", nil)
	var all siteCacheListResponse
	_ = json.Unmarshal(rr.Body.Bytes(), &all)
	if len(all.Rows) != 2 {
		t.Fatalf("admin list should see 2, got %d", len(all.Rows))
	}
}

// The list reports the switches the edge was last handed to every caller (a
// scoped page cannot read detectors.conf), and leaves them out until they were
// published rather than reporting a zero value as "off". They are package
// state, not per Engine: an engine built after the publish reports them too.
func TestSiteCacheAPI_ListReportsNodeSwitches(t *testing.T) {
	publishedSiteCacheSwitches.Store(nil)
	t.Cleanup(func() { publishedSiteCacheSwitches.Store(nil) })
	_, mux := newSiteCacheAPITestEngine(t)
	rr := doRequest(mux, adminCtx(), http.MethodGet, "/api/v1/site-cache/list", nil)
	if strings.Contains(rr.Body.String(), `"switches"`) {
		t.Fatalf("switches reported before they were published: %s", rr.Body.String())
	}

	PublishSiteCacheSwitches(SiteCacheSwitches{SiteCache: true, MicroCacheEnforce: false})
	for _, tc := range []struct {
		name string
		ctx  context.Context
	}{
		{"admin", adminCtx()},
		{"scoped", scopedCtx("mysite.com")},
		{"scoped, empty scope", scopedCtx()},
	} {
		rr := doRequest(mux, tc.ctx, http.MethodGet, "/api/v1/site-cache/list", nil)
		if rr.Code != http.StatusOK {
			t.Fatalf("%s: list %d %s", tc.name, rr.Code, rr.Body.String())
		}
		if !strings.Contains(rr.Body.String(), `"switches":{"site_cache":true,"micro_cache_enforce":false}`) {
			t.Fatalf("%s: switches not reported as published: %s", tc.name, rr.Body.String())
		}
	}

	PublishSiteCacheSwitches(SiteCacheSwitches{SiteCache: false, MicroCacheEnforce: true})
	_, mux2 := newSiteCacheAPITestEngine(t)
	var out siteCacheListResponse
	rr = doRequest(mux2, scopedCtx("mysite.com"), http.MethodGet, "/api/v1/site-cache/list", nil)
	if err := json.Unmarshal(rr.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if out.Switches == nil || out.Switches.SiteCache || !out.Switches.MicroCacheEnforce {
		t.Fatalf("a later publish not reported by another engine: %+v", out.Switches)
	}
}

func TestSiteCacheAPI_ScopedGetRemovePurgeOutOfScope(t *testing.T) {
	e, mux := newSiteCacheAPITestEngine(t)
	_, _ = e.siteCache.Set(SiteCacheEntry{Host: "other.com", Micro: SiteCacheTier{Enabled: true, Recipe: "micro_safe"}})

	for _, tc := range []struct {
		name, method, path string
	}{
		{"get", http.MethodGet, "/api/v1/site-cache/get?host=other.com"},
		{"remove", http.MethodPost, "/api/v1/site-cache/remove?host=other.com"},
		{"purge", http.MethodPost, "/api/v1/site-cache/purge?host=other.com"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rr := doRequest(mux, scopedCtx("mysite.com"), tc.method, tc.path, nil)
			if rr.Code != http.StatusForbidden {
				t.Fatalf("scoped %s out-of-scope: expected 403, got %d body=%s", tc.name, rr.Code, rr.Body.String())
			}
		})
	}
}

func TestSiteCacheAPI_PurgeAllAdminOnly(t *testing.T) {
	e, mux := newSiteCacheAPITestEngine(t)
	_, _ = e.siteCache.Set(SiteCacheEntry{Host: "mysite.com", Micro: SiteCacheTier{Enabled: true, Recipe: "micro_safe"}})

	// Scoped may NOT purge-all, even with a vhost in scope.
	rr := doRequest(mux, scopedCtx("mysite.com"), http.MethodPost, "/api/v1/site-cache/purge?all=1", nil)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("scoped purge-all: expected 403, got %d body=%s", rr.Code, rr.Body.String())
	}
	// Admin may.
	rr = doRequest(mux, adminCtx(), http.MethodPost, "/api/v1/site-cache/purge?all=1", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("admin purge-all: expected 200, got %d body=%s", rr.Code, rr.Body.String())
	}
}

func TestSiteCacheAPI_NoScopeFailsClosed(t *testing.T) {
	_, mux := newSiteCacheAPITestEngine(t)
	// A scoped token with a NIL vhost map must not be mistaken for admin.
	rr := doRequest(mux, scopedCtxNoVhosts(), http.MethodPost, "/api/v1/site-cache/set", siteCacheSetBody(t, "mysite.com"))
	if rr.Code != http.StatusForbidden {
		t.Fatalf("no-scope set: expected 403, got %d body=%s", rr.Code, rr.Body.String())
	}
}

// ── PR-4b validation ─────────────────────────────────────────────────────────

func TestSiteCacheHostValidation(t *testing.T) {
	s := newSiteCacheTestStore(t)
	on := &SiteCacheTierPatch{Enabled: boolPtr(true), Recipe: strPtr("static_lean")}
	for _, h := range []string{
		"example.com", "WWW.Example.COM.", "a-b.example.com", "_acme.example.com",
		"xn--bcher-kva.example", "*.example.com", "*.shop.example.co.uk", "192.0.2.10", "localhost",
		strings.Repeat("a", 63) + ".com",
	} {
		if _, err := s.Apply(SiteCachePatch{Host: h, Static: on}, false); err != nil {
			t.Errorf("valid host %q rejected: %v", h, err)
		}
	}
	for h, why := range map[string]string{
		"*.com":                           "at least two labels",
		"*":                               "invalid character",
		"a..com":                          "empty label",
		".a.com":                          "empty label",
		"*..com":                          "empty label",
		"-a.com":                          "start or end",
		"a-.com":                          "start or end",
		"bücher.example":                  "punycode",
		"a.com/path":                      "invalid character",
		"a b.com":                         "invalid character",
		"a.*.com":                         "invalid character",
		"a?.com":                          "invalid character",
		strings.Repeat("a", 64) + ".com":  "63",
		strings.Repeat("a.", 127) + "com": "253",
	} {
		_, err := s.Apply(SiteCachePatch{Host: h, Static: on}, false)
		if err == nil || !strings.Contains(err.Error(), why) {
			t.Errorf("host %q: err = %v, want it to mention %q", h, err, why)
		}
	}
}

// A stored row whose host this build rejects (an older build accepted it) is
// kept, listed, and removable by that host — fail closed, never lost.
func TestSiteCacheStore_InvalidStoredHost(t *testing.T) {
	path := writeSiteCacheStoreFile(t, `[
	 {"host":"*.com","generation":1758585600001,"static":{"enabled":true,"recipe":"static_lean"},"micro":{"enabled":false}}]`)
	s := newSiteCacheStore(path)
	if len(s.List()) != 0 || len(s.PolicyFeed()) != 0 {
		t.Fatalf("an invalid stored host is served: list=%v feed=%v", s.List(), s.PolicyFeed())
	}
	if got := s.FrozenHosts(); len(got) != 1 || got[0] != "*.com" {
		t.Fatalf("FrozenHosts = %v", got)
	}
	if !s.Remove("*.com") {
		t.Fatal("remove of an invalid stored host found nothing")
	}
	if b, _ := os.ReadFile(path); strings.Contains(string(b), `"*.com"`) {
		t.Fatalf("still on disk:\n%s", b)
	}
}

func TestSiteCacheAuthCookieValidation(t *testing.T) {
	s := newSiteCacheTestStore(t)
	on := &SiteCacheTierPatch{Enabled: boolPtr(true), Recipe: strPtr("micro_safe")}
	// Anything the edge can match is accepted — the edge takes a cookie's name
	// up to "=" in a ";"-split pair — incl. names RFC 6265 would not call a
	// token (PHP array cookies, commas, quotes, UTF-8).
	ok := []string{"wp_session", "PHPSESSID", "my-app.sid", "a!#$%&'*+-.^_`|~b", "cart[id]", "a,b", `"quoted"`, "ünicode", strings.Repeat("c", 256)}
	e, err := s.Apply(SiteCachePatch{Host: "a.com", Micro: on, AuthCookies: &ok}, false)
	if err != nil || len(e.AuthCookies) != len(ok) {
		t.Fatalf("valid cookie names: %v %v", err, e.AuthCookies)
	}
	for _, bad := range [][]string{
		{"has space"}, {"a=b"}, {"a;b"}, {"tab\tname"}, {"ctl\x01"}, {"nbsp\u00a0x"},
		{strings.Repeat("c", 257)}, {"__Host-"}, {"__secure-"}, {"[x]"},
	} {
		if _, err := s.Apply(SiteCachePatch{Host: "a.com", AuthCookies: &bad}, false); err == nil {
			t.Errorf("cookie names %q accepted", bad)
		}
	}
	many := make([]string, maxSiteCacheAuthCookies+1)
	for i := range many {
		many[i] = "c" + strconv.Itoa(i)
	}
	if _, err := s.Apply(SiteCachePatch{Host: "a.com", AuthCookies: &many}, false); err == nil || !strings.Contains(err.Error(), "too many") {
		t.Fatalf("%d auth cookies: err = %v (they used to be truncated silently)", len(many), err)
	}
	if got, _ := s.Get("a.com"); len(got.AuthCookies) != len(ok) {
		t.Fatalf("a rejected patch changed the stored list: %v", got.AuthCookies)
	}
	dups := []string{"Sess", "sess", " SESS "}
	if e, err := s.Apply(SiteCachePatch{Host: "a.com", AuthCookies: &dups}, false); err != nil || len(e.AuthCookies) != 1 {
		t.Fatalf("case-insensitive dedup: %v %v", err, e.AuthCookies)
	}
}

func TestSiteCacheTrackingCookies(t *testing.T) {
	s := newSiteCacheTestStore(t)
	on := &SiteCacheTierPatch{Enabled: boolPtr(true), Recipe: strPtr("micro_safe")}
	ok := []string{" _clck ", "_clsk", "_hjSessionUser_*", "_hjSession_*", "_pk_id*", "_clck"}
	e, err := s.Apply(SiteCachePatch{Host: "a.com", Micro: on, TrackingCookies: &ok}, false)
	if err != nil || strings.Join(e.TrackingCookies, ",") != "_clck,_clsk,_hjSessionUser_*,_hjSession_*,_pk_id*" {
		t.Fatalf("valid tracking names (trimmed, deduped, sorted): %v %v", err, e.TrackingCookies)
	}
	gen := e.Generation
	for _, bad := range [][]string{
		{"PHPSESSID"}, {"wordpress_logged_in_*"}, {"wp_woocommerce_session_x"}, {"sess*"}, {"my_session"}, {"app_sid"},
		{"cfm_clearance"}, {"XSRF-TOKEN"}, {"_csrf"}, {"edd_items_in_cart"}, {"auth"}, {"wp-settings-1"},
		{"a b"}, {"a=b"}, {"a.b"}, {"cart[id]"}, {"ab*"}, {"*"}, {"__Host-x"}, {strings.Repeat("c", 129)},
	} {
		if _, err := s.Apply(SiteCachePatch{Host: "a.com", TrackingCookies: &bad}, false); err == nil {
			t.Errorf("tracking names %q accepted", bad)
		}
	}
	if got, _ := s.Get("a.com"); got.Generation != gen || len(got.TrackingCookies) != 5 {
		t.Fatalf("a rejected patch changed the stored policy: %+v", got)
	}
	// a name on the vhost's own auth cookies is never a tracking cookie
	auth := []string{"_clsk"}
	if _, err := s.Apply(SiteCachePatch{Host: "a.com", AuthCookies: &auth}, false); err == nil ||
		!strings.Contains(err.Error(), "auth cookies") {
		t.Fatalf("auth/tracking overlap: err = %v", err)
	}
	many := make([]string, maxSiteCacheTrackingCookies+1)
	for i := range many {
		many[i] = "_t" + strconv.Itoa(i)
	}
	if _, err := s.Apply(SiteCachePatch{Host: "a.com", TrackingCookies: &many}, false); err == nil || !strings.Contains(err.Error(), "too many") {
		t.Fatalf("%d tracking cookies: err = %v", len(many), err)
	}
	// unrelated changes keep the generation; a list change issues a new one
	strict := true
	e, err = s.Apply(SiteCachePatch{Host: "a.com", StrictCookies: &strict}, false)
	if err != nil || e.Generation != gen || len(e.TrackingCookies) != 5 {
		t.Fatalf("strict cookies: %v gen %d→%d list %v", err, gen, e.Generation, e.TrackingCookies)
	}
	same := []string{"_pk_id*", "_hjSession_*", "_hjSessionUser_*", "_clsk", "_clck"}
	if e, err = s.Apply(SiteCachePatch{Host: "a.com", TrackingCookies: &same}, false); err != nil || e.Generation != gen {
		t.Fatalf("the same list in another order must not purge: %v gen %d→%d", err, gen, e.Generation)
	}
	fewer := []string{"_clck"}
	if e, err = s.Apply(SiteCachePatch{Host: "a.com", TrackingCookies: &fewer}, false); err != nil || e.Generation == gen {
		t.Fatalf("a shorter list must issue a new generation (stored copies keep the dropped name's line): %v gen %d", err, e.Generation)
	}
	gen = e.Generation
	empty := []string{}
	if e, err = s.Apply(SiteCachePatch{Host: "a.com", TrackingCookies: &empty}, false); err != nil || e.TrackingCookies != nil || e.Generation == gen {
		t.Fatalf("an empty list clears it (new generation): %v %v gen %d", err, e.TrackingCookies, e.Generation)
	}
	// an auth-cookie change while a tracking list is set starts over too: a
	// name it adds may be one a tracking prefix let a stored copy keep
	pre := []string{"_myt*"}
	if e, err = s.Apply(SiteCachePatch{Host: "a.com", TrackingCookies: &pre}, false); err != nil {
		t.Fatal(err)
	}
	gen = e.Generation
	authAdd := []string{"_myt_x"}
	if e, err = s.Apply(SiteCachePatch{Host: "a.com", AuthCookies: &authAdd}, false); err != nil || e.Generation == gen {
		t.Fatalf("an auth-cookie change under a tracking list must issue a new generation: %v gen %d", err, e.Generation)
	}
	clear := []string{}
	if _, err = s.Apply(SiteCachePatch{Host: "a.com", TrackingCookies: &clear, AuthCookies: &clear}, false); err != nil {
		t.Fatal(err)
	}
	// micro off and staying off: a list change does nothing, no purge of the static tier
	stOnly := &SiteCacheTierPatch{Enabled: boolPtr(true), Recipe: strPtr("static_lean")}
	microOff := &SiteCacheTierPatch{Enabled: boolPtr(false)}
	if e, err = s.Apply(SiteCachePatch{Host: "b.com", Static: stOnly, Micro: microOff}, false); err != nil {
		t.Fatal(err)
	}
	gen = e.Generation
	if e, err = s.Apply(SiteCachePatch{Host: "b.com", TrackingCookies: &fewer}, false); err != nil || e.Generation != gen {
		t.Fatalf("micro off: a tracking-list change must keep the generation (static cache): %v gen %d→%d", err, gen, e.Generation)
	}
	// turning micro off and changing the list in one save keeps it too
	both := &SiteCacheTierPatch{Enabled: boolPtr(true), Recipe: strPtr("micro_safe")}
	if _, err = s.Apply(SiteCachePatch{Host: "c.com", Static: stOnly, Micro: both, TrackingCookies: &fewer}, false); err != nil {
		t.Fatal(err)
	}
	cg, _ := s.Get("c.com")
	if e, err = s.Apply(SiteCachePatch{Host: "c.com", Micro: microOff, TrackingCookies: &clear}, false); err != nil || e.Generation != cg.Generation {
		t.Fatalf("micro off + list cleared in one save must keep the generation: %v gen %d→%d", err, cg.Generation, e.Generation)
	}
	// the feed carries the list only with the micro tier on
	list := []string{"_clck"}
	if _, err := s.Apply(SiteCachePatch{Host: "a.com", TrackingCookies: &list}, false); err != nil {
		t.Fatal(err)
	}
	rowA := func() *CachePolicyRow {
		for _, r := range s.PolicyFeed() {
			if r.Host == "a.com" {
				return &r
			}
		}
		return nil
	}
	if r := rowA(); r == nil || strings.Join(r.TrackingCookies, ",") != "_clck" {
		t.Fatalf("feed: %+v", r)
	}
	st := &SiteCacheTierPatch{Enabled: boolPtr(true), Recipe: strPtr("static_lean")}
	off := &SiteCacheTierPatch{Enabled: boolPtr(false)}
	if _, err := s.Apply(SiteCachePatch{Host: "a.com", Static: st, Micro: off}, false); err != nil {
		t.Fatal(err)
	}
	if r := rowA(); r == nil || r.TrackingCookies != nil {
		t.Fatalf("micro off: the feed row must not carry the list: %+v", r)
	}
}

func TestSiteCacheAuditLine(t *testing.T) {
	r := httptest.NewRequest(http.MethodPost, "/api/v1/site-cache/set", nil)
	r.RemoteAddr = "192.0.2.7:1234"
	got := formatSiteCacheAudit(r.WithContext(adminCtx()), "set", "a.com", "ok", "static=static_lean micro=off")
	want := `[site_cache] action=set host="a.com" result=ok actor=admin remote=192.0.2.7:1234 detail="static=static_lean micro=off"`
	if got != want {
		t.Fatalf("admin line:\n got %s\nwant %s", got, want)
	}
	many := []string{"h1.com", "h2.com", "h3.com", "h4.com", "h5.com", "h6.com", "h7.com"}
	got = formatSiteCacheAudit(r.WithContext(scopedCtx(many...)), "remove", "h1.com\n[fake] x", "denied", "")
	if !strings.Contains(got, `actor=scoped:h1.com,h2.com,h3.com,h4.com,h5.com,…(+2)`) || strings.Contains(got, "\n") {
		t.Fatalf("scoped line (capped actor, no raw newline): %s", got)
	}
	// a caller-supplied field is bounded (a host can be ~1 MiB of header)
	got = formatSiteCacheAudit(r.WithContext(adminCtx()), "remove", strings.Repeat("h", 100000), "notfound", strings.Repeat("d", 100000))
	if len(got) > 2000 || !strings.Contains(got, "(+99744 bytes)") || !strings.Contains(got, "(+99488 bytes)") {
		t.Fatalf("audit fields not clipped: %d bytes: %.200s", len(got), got)
	}
}

// A stored opt-out whose host this build rejects but nginx can still serve (a
// label ending in "-") keeps opting that host out: the frozen row fails
// closed, it does not hand the host to a covering admin wildcard.
func TestSiteCacheStore_FrozenInvalidHostStillOptsOut(t *testing.T) {
	path := writeSiteCacheStoreFile(t, `[
	 {"host":"*.example.com","generation":1758585600001,"static":{"enabled":true,"recipe":"static_lean"},"micro":{"enabled":false}},
	 {"host":"foo-.example.com","generation":1758585600002,"static":{"enabled":false,"recipe":"static_lean"},"micro":{"enabled":false}},
	 {"host":"a b.example.com","generation":1758585600003,"static":{"enabled":false},"micro":{"enabled":false}}]`)
	s := newSiteCacheStore(path)
	var optOut bool
	for _, r := range s.PolicyFeed() {
		if r.Host == "foo-.example.com" && r.Static == nil && r.Micro == nil {
			optOut = true
		}
		if strings.Contains(r.Host, " ") {
			t.Fatalf("an edge-unmatchable host reached the feed: %q", r.Host)
		}
	}
	if !optOut {
		t.Fatalf("the frozen invalid-host opt-out is gone from the feed: %+v", s.PolicyFeed())
	}
	if key, ok := s.StatsKeyFor("foo-.example.com"); ok {
		t.Fatalf("an opted-out host resolved to %q", key)
	}
	// a request host the strict validator rejects but the edge counts under
	// the wildcard still drills down to it
	if key, ok := s.StatsKeyFor("b-.example.com"); !ok || key != "*.example.com" {
		t.Fatalf("StatsKeyFor(b-.example.com) = %q, %v; want *.example.com (the edge counts it there)", key, ok)
	}
}

// Cookie names are deduplicated the way the edge compares them (ASCII case
// fold only): a Unicode fold would merge "\u212aname" (Kelvin sign) with
// "kname", keep the first — which the edge never matches to a "kname" cookie.
func TestSiteCacheCookieDedupASCIIOnly(t *testing.T) {
	got, err := normalizeCookieNames([]string{"\u212aname", "kname", "KNAME"})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("deduped to %q, want the Kelvin-sign name and one of kname/KNAME", got)
	}
}

func TestSiteCacheCanonHostIsAFixedPoint(t *testing.T) {
	for _, in := range []string{"a.com .", " a.com. . ", "A.com.:80", "a.com..", ".", " "} {
		h := siteCacheCanonHost(in)
		if siteCacheCanonHost(h) != h {
			t.Fatalf("canon(%q) = %q is not a fixed point (→ %q)", in, h, siteCacheCanonHost(h))
		}
	}
	if got := siteCacheCanonHost("a.com ."); got != "a.com" {
		t.Fatalf("canon(\"a.com .\") = %q", got)
	}
}

// StatsKeyFor resolves a queried request host exactly as the edge's
// normalize_host would (ASCII fold, one trailing dot, port), so a host no
// policy could have — a mid-host "*", a Unicode space — still drills down to
// the wildcard the edge counts it under; a non-ASCII case variant is NOT
// folded onto an exact ASCII policy.
func TestSiteCacheStore_StatsKeyForMirrorsEdgeNormalize(t *testing.T) {
	s := newSiteCacheTestStore(t)
	on := SiteCacheTier{Enabled: true, Recipe: "static_lean"}
	_, _ = s.Set(SiteCacheEntry{Host: "*.example.com", Static: on})
	_, _ = s.Set(SiteCacheEntry{Host: "k.example.com", Static: on})
	for host, want := range map[string]string{
		"a*b.example.com":    "*.example.com",
		"a b.example.com":    "*.example.com",
		"K.example.com":      "*.example.com", // Kelvin sign: nginx/Lua do not fold it
		"K.EXAMPLE.COM.":     "k.example.com",
		"k.example.com:8443": "k.example.com",
		"x.example.com.":     "*.example.com",
	} {
		if key, ok := s.StatsKeyFor(host); !ok || key != want {
			t.Errorf("StatsKeyFor(%q) = %q, %v; want %q", host, key, ok, want)
		}
	}
	// ASCII-only fold in the canonical form too: a Kelvin-sign policy host
	// fails the validator instead of becoming k.example.com
	if _, err := s.Apply(SiteCachePatch{Host: "K2.example.com", Static: &SiteCacheTierPatch{Enabled: boolPtr(true), Recipe: strPtr("static_lean")}}, false); err == nil {
		t.Fatal("a non-ASCII policy host was folded and accepted")
	}
}

// The tracking names a vhost may list, against cfm-edge's own rules: the cases its
// cfm_cache crate is held to (scripts/tests/fixtures/site_cache_cases.txt; cfm-edge's CI compares
// the two copies). A cookie that keeps a request out of the page cache is refused, but
// for the consent family; one the edge would not take for a tracking cookie, though the vhost
// lists it, is too.
func TestSiteCacheTrackingNamesAreTheEdges(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "scripts", "tests", "fixtures", "site_cache_cases.txt"))
	if err != nil {
		t.Fatal(err)
	}
	kept, listed, ok := 0, 0, 0
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Split(line, "\t")
		switch {
		case f[0] == "page" && (f[1] == "" || f[1] == "s") && strings.HasPrefix(f[len(f)-1], "auth:"):
			name, value, _ := strings.Cut(f[6], "=")
			if value != "1" || strings.Contains(name, "%") || strings.Contains(f[10], "h") { // one plain name, no consent hidden
				continue
			}
			kept++
			if err := siteCacheTrackingNameError(name); (err == nil) != strings.HasPrefix(name, siteCacheConsentPrefix) {
				t.Errorf("%q keeps a request out of the page cache; listed as tracking: %v", name, err)
			}
		case f[0] == "set" && strings.HasPrefix(f[1], "t=") && !strings.Contains(f[1], ","):
			name, _, _ := strings.Cut(f[3], "=")
			if f[1] != "t="+name+"*" {
				continue
			}
			listed++
			err := siteCacheTrackingNameError(name)
			if f[len(f)-1] == "tracking" { // (its built-in names are refused here or not: they need no entry)
				ok++
			} else if err == nil && !strings.HasPrefix(name, siteCacheConsentPrefix) {
				t.Errorf("%q accepted, and the edge would not take it out", name)
			}
		}
	}
	if kept < 60 || listed < 60 || ok < 5 {
		t.Fatalf("read only %d, %d and %d cases: the file has another form", kept, listed, ok)
	}
}

// WooCommerce's "recently viewed" cookie: one site's own switch, off until it is said.
func TestSiteCacheIgnoreViewed(t *testing.T) {
	s := newTestSiteCacheStore(t)
	micro := &SiteCacheTierPatch{Enabled: boolp(true), Recipe: strPtr("micro_safe"), TTL: strPtr("5m")}
	line := func(h string) bool {
		t.Helper()
		rows, left := edgeCacheRows(s.PolicyFeed())
		if len(left) != 0 {
			t.Fatal(left)
		}
		_, after, ok := strings.Cut(string(rows), "h "+h+" ")
		after, _, _ = strings.Cut(after, "\nh ")
		return ok && strings.Contains(after+"\n", "\nr 1\n")
	}
	set := func(p SiteCachePatch) SiteCacheEntry {
		t.Helper()
		e, err := s.Apply(p, false)
		if err != nil {
			t.Fatalf("%+v: %v", p, err)
		}
		return e
	}
	a := set(SiteCachePatch{Host: "a.test", Micro: micro, Static: &SiteCacheTierPatch{Enabled: boolp(true), Recipe: strPtr("static_lean")}})
	if x := siteCacheAuditState(SiteCacheEntry{IgnoreViewed: true}); !strings.Contains(x, "ignore_recently_viewed=true") {
		t.Error(x)
	}
	if a.IgnoreViewed || line("a.test") {
		t.Error("on by itself")
	}
	on := set(SiteCachePatch{Host: "a.test", IgnoreViewed: boolp(true)})
	if !on.IgnoreViewed || !line("a.test") || !line("www.a.test") {
		t.Error("not on")
	}
	if on.Generation != a.Generation || on.PageGeneration <= a.Generation {
		t.Errorf("the pages start over, the static files stay: %d %d, %d %d", a.Generation, a.PageGeneration, on.Generation, on.PageGeneration)
	}
	if e := set(SiteCachePatch{Host: "a.test", Micro: &SiteCacheTierPatch{TTL: strPtr("5m")}}); !e.IgnoreViewed || e.PageGeneration != on.PageGeneration {
		t.Errorf("another edit: %+v", e)
	}
	// it is of the page cache: static files alone need no line, and no cfm-edge that knows it
	if set(SiteCachePatch{Host: "a.test", Micro: &SiteCacheTierPatch{Enabled: boolp(false)}}); line("a.test") {
		t.Error("a line without pages")
	}
	if set(SiteCachePatch{Host: "a.test", Trial: boolp(true)}); !line("a.test") {
		t.Error("a trial judges by it")
	}
	b, err := os.ReadFile(s.path)
	if again := newSiteCacheStore(s.path); err != nil || !strings.Contains(string(b), `"ignore_recently_viewed": true`) || !again.entries["a.test"].IgnoreViewed {
		t.Errorf("not kept: %v %s", err, b)
	}
	if e := set(SiteCachePatch{Host: "a.test", IgnoreViewed: boolp(false)}); e.IgnoreViewed || line("a.test") {
		t.Error("still on")
	}
	if b, _ = os.ReadFile(s.path); strings.Contains(string(b), "ignore_recently_viewed") {
		t.Error("off must leave nothing an older daemon does not know")
	}
	for _, p := range []SiteCachePatch{
		{Host: "*.a.test", Micro: micro, IgnoreViewed: boolp(true)},
		{Host: "c.test", Micro: micro, IgnoreViewed: boolp(true), AuthCookies: &[]string{"Woocommerce.Recently_Viewed"}},
	} {
		if _, err := s.Apply(p, false); err == nil {
			t.Errorf("taken: %+v", p)
		}
	}
}

func TestSiteCacheIgnoreViewedNeedsTheEdge(t *testing.T) {
	e := &Engine{siteCache: newTestSiteCacheStore(t)}
	old := siteCacheEdgeStats
	t.Cleanup(func() { siteCacheEdgeStats = old })
	for stats, why := range map[string]string{
		`{"native":{"cache":{"state":"on","hide_consent":true,"loaded":{"trial":0}}}}`:             "upgrade cfm-edge first",
		`{"native":{"cache":{"state":"on","hide_consent":false,"loaded":{"trial":0,"viewed":0}}}}`: "does not hide the cookie",
		`{"native":{"cache":{"state":"on","hide_consent":true,"loaded":{"trial":0,"viewed":0}}}}`:  "",
	} {
		ok := why == ""
		siteCacheEdgeStats = func() (st edgenative.Stats, err error) { return st, json.Unmarshal([]byte(stats), &st) }
		p := SiteCachePatch{Host: "a.test", Micro: &SiteCacheTierPatch{Enabled: boolp(true), Recipe: strPtr("micro_safe")}, IgnoreViewed: boolp(true)}
		if _, err := e.SiteCacheApply(p, false); (err == nil) != ok || err != nil && !strings.Contains(err.Error(), why) {
			t.Errorf("%s: %v", stats, err)
		}
		if p.IgnoreViewed = boolp(false); ok {
			siteCacheEdgeStats = func() (st edgenative.Stats, err error) { return st, errors.New("down") }
		}
		if _, err := e.SiteCacheApply(p, false); err != nil {
			t.Errorf("off must work whatever the edge is: %v", err)
		}
	}
}

func TestSiteCacheViewedRow(t *testing.T) {
	on := SiteCacheEntry{Host: "a.test", Micro: SiteCacheTier{Enabled: true}}
	ignored, wild, off, listed := on, on, on, on
	listed.AuthCookies = []string{"woocommerce_recently_viewed"}
	ignored.IgnoreViewed, wild.Host, off.Micro.Enabled = true, "*.a.test", false
	for _, how := range []string{siteCacheCookieAuth, siteCacheCookieSet} {
		for i, c := range []struct {
			e       SiteCacheEntry
			setting string
		}{{on, "ignore_recently_viewed"}, {ignored, ""}, {wild, ""}, {off, ""}, {listed, ""}} {
			r := SiteCacheCookieRow{Cookie: siteCacheViewedCookie, How: how}
			if r.ignorable(c.e); r.Setting != c.setting || r.Ignore != "" || r.WhyNot == "" {
				t.Errorf("%s %d: %+v", how, i, r)
			}
		}
	}
	r := SiteCacheCookieRow{Cookie: "woocommerce_items_in_cart", How: siteCacheCookieAuth}
	if r.ignorable(on); r.Setting != "" {
		t.Errorf("a cart: %+v", r)
	}
}
