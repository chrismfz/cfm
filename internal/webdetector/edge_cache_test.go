package webdetector

import (
	"bytes"
	"context"
	"flag"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// -update-edge-parity writes the fixtures of TestEdgeCacheFixture.
var updateEdgeParity = flag.Bool("update-edge-parity", false, "rewrite scripts/tests/fixtures/site_cache.policy and .hosts")

// edgeParityStore is stored as the daemon stores it (a JSON file, loaded), so
// the generations are fixed and the load path — which normalizes hosts and
// freezes a row it cannot read — is part of what the edge is fed.
const edgeParityStore = `[
 {"host":"myip.gr","generation":1758585600001,
  "static":{"enabled":true,"recipe":"static_aggressive","ttl":"7d"},
  "micro":{"enabled":true,"recipe":"micro_safe","ttl":"5s"},
  "strict_cookies":true,"auth_cookies":["my_sess","__Host-app"],"tracking_cookies":["_clck","_hjSessionUser_*"]},
 {"host":"www.myip.gr","generation":1758585600002,
  "static":{"enabled":false,"recipe":"static_lean"},
  "micro":{"enabled":true,"recipe":"micro_aggressive","ttl":"30s"},"ignore_recently_viewed":true},
 {"host":"*.example.com","generation":1758585600003,
  "static":{"enabled":true,"recipe":"static_lean","ttl":"1h"},"micro":{"enabled":false}},
 {"host":"*.shop.example.com","generation":1758585600004,
  "static":{"enabled":false},"micro":{"enabled":true,"recipe":"micro_safe","ttl":"2s"}},
 {"host":"tenant.example.com","generation":1758585600005,
  "static":{"enabled":false,"recipe":"static_lean"},"micro":{"enabled":false}},
 {"host":"*.off.example.com","generation":1758585600006,
  "static":{"enabled":false,"recipe":"static_lean"},"micro":{"enabled":false}},
 {"host":"frozen.example.com","generation":1758585600007,
  "static":{"enabled":true,"recipe":"static_lean"},"micro":{"enabled":false},"a_future_field":1},
 {"host":"lonely.org","generation":1758585600008,
  "static":{"enabled":false,"recipe":"static_lean"},"micro":{"enabled":false}},
 {"host":"*.quiet.net","generation":1758585600009,
  "static":{"enabled":false,"recipe":"static_lean"},"micro":{"enabled":false}},
 {"host":"xn--bcher-kva.example","generation":1758585600010,
  "static":{"enabled":true,"recipe":"static_lean","ttl":"1d"},"micro":{"enabled":false}},
 {"host":"trial.test","generation":1758585600012,"trial_since":"2026-12-30T08:00:00Z",
  "static":{"enabled":false},"micro":{"enabled":false},"auth_cookies":["my_sess"],"tracking_cookies":["_clck"],"ignore_recently_viewed":true},
 {"host":"Upper.Example.NET.","generation":1758585600011,
  "static":{"enabled":true,"recipe":"static_lean"},"micro":{"enabled":false}}
]`

// edgeParityHosts are request Host values as nginx hands them to the edge
// (plus the spellings the normalizers must agree on).
var edgeParityHosts = []string{
	"myip.gr", "MyIP.GR", "myip.gr.", "myip.gr:8443", "www.myip.gr", "sub.myip.gr",
	"a.example.com", "x.y.example.com", "example.com", "shop.example.com",
	"x.shop.example.com", "a.b.shop.example.com",
	"tenant.example.com", "TENANT.example.com.", "a.tenant.example.com",
	"off.example.com", "a.off.example.com",
	"frozen.example.com",
	"lonely.org", "a.quiet.net", "quiet.net",
	"trial.test", "www.trial.test",
	"xn--bcher-kva.example", "upper.example.net", "a.upper.example.net",
	"[::1]", "[::1]:443", "127.0.0.1", "",
}

// The file cfm-edge reads, and whose policy each host has: made here, run by its cfm_cache
// crate (modules/cfm_cache/tests, the same two files). -update-edge-parity writes them.
func TestEdgeCacheFixture(t *testing.T) {
	path := filepath.Join(t.TempDir(), "site_cache.json")
	if err := os.WriteFile(path, []byte(edgeParityStore), 0o600); err != nil {
		t.Fatal(err)
	}
	store := newSiteCacheStore(path)
	list := store.PolicyFeed()
	for i := range list { // (the store tells the edge only of the last days' purges)
		if list[i].Host == "myip.gr" {
			list[i].Micro.Stale, list[i].PageGeneration = "1h", 1758585700002
			list[i].Purged = []SiteCachePath{{"/shop/*", 1758585700001}, {"/shop/x%20y", 1758585700002}, {"/", 1758585700003}, {"/%CE%B1*", 1758585700004}}
		}
	}
	rows, left := edgeCacheRows(list)
	if len(left) != 0 {
		t.Errorf("left out: %v", left)
	}
	feed := map[string]CachePolicyRow{}
	for _, r := range list {
		feed[r.Host] = r
	}
	var hosts bytes.Buffer
	type ask struct{ host, path string }
	var asks []ask
	for _, h := range edgeParityHosts {
		asks = append(asks, ask{h, "/x"})
	}
	for _, p := range []string{"/", "/shop", "/shop/", "/shop/a/b", "/shop/x y", "/shop/x", "/Shop/", "/α", "/αβ/c", ""} {
		asks = append(asks, ask{"myip.gr", p}, ask{"www.myip.gr", p})
	}
	for _, a := range asks {
		h, want := a.host, "none"
		key, _, ok := store.PolicyFor(h)
		if r, in := feed[key]; ok && in {
			static, page := 0, "-"
			if r.Static != nil {
				static = 1
			}
			if r.Micro != nil {
				d, _ := parseCacheTTL(r.Micro.TTL)
				page = fmt.Sprint(int(d.Seconds()))
			} else if r.Trial {
				page = fmt.Sprint("trial:", siteCacheGainLife)
			}
			gen := r.Generation
			for _, p := range r.Purged {
				raw, starts := strings.CutSuffix(p.Path, "*")
				raw, _ = url.PathUnescape(raw)
				if a.path == raw || starts && strings.HasPrefix(a.path, raw) {
					gen = max(gen, p.Generation)
				}
			}
			old := time.Duration(0)
			if r.Micro != nil {
				old, _ = parseCacheTTL(r.Micro.Stale)
			}
			want = fmt.Sprintf("%d %d %s %d %d", gen, static, page, int64(old/time.Second), max(gen, r.PageGeneration))
			if r.IgnoreViewed {
				want += " viewed"
			}
		}
		fmt.Fprintf(&hosts, "%s\t%s\t%s\n", h, strings.ReplaceAll(url.PathEscape(a.path), "%2F", "/"), want)
	}
	for name, got := range map[string][]byte{
		"site_cache.policy": edgeCacheEncode(1, 1_798_000_000, rows),
		"site_cache.hosts":  hosts.Bytes(),
	} {
		f := filepath.Join("../../scripts/tests/fixtures", name)
		if *updateEdgeParity {
			if err := os.WriteFile(f, got, 0o644); err != nil {
				t.Fatal(err)
			}
		}
		if want, err := os.ReadFile(f); err != nil || !bytes.Equal(got, want) {
			t.Errorf("%s is not what the daemon writes now (%v): -update-edge-parity, and look at the difference", name, err)
		}
	}
}

func TestEdgeCacheRows(t *testing.T) {
	on := &CacheTierRow{On: true, TTL: "2m"}
	rows, left := edgeCacheRows([]CachePolicyRow{
		{Host: "a.test", Generation: 5, Static: on, Micro: on, StrictCookies: true, AuthCookies: []string{"cart[id]"}, TrackingCookies: []string{"foo*"}, Purged: []SiteCachePath{{"/x/*", 6}}},
		{Host: "b.test", Generation: 6, Micro: &CacheTierRow{On: true}},
		{Host: "c.test", Generation: 7, Micro: &CacheTierRow{On: true, TTL: "9999999999d"}},
		{Host: "try.test", Generation: 7, Static: on, Trial: true, AuthCookies: []string{"x"}},
		{Host: "nl.test", Generation: 8, Static: on, Micro: on, AuthCookies: []string{"a\nh evil.test 1 1 5 0"}},
		{Host: "Upper.test", Generation: 9, Static: on},
		{Host: "x.test:80", Static: on},
		{Host: "a.test", Generation: 10, Static: on},
	})
	want := "h a.test 5 1 120 1\na cart[id]\nt foo*\np 6 /x/*\nh b.test 6 0 0 0\nh c.test 7 0 9223372036 0\nh try.test 7 1 3600 0\na x\nm 1\nh nl.test 8 0 - 0\nend 5\n"
	if string(rows) != want {
		t.Errorf("rows:\n%s", rows)
	}
	if got := strings.Join(left, " "); got != `"nl.test" "Upper.test" "x.test:80" "a.test"` {
		t.Errorf("left out: %s", got)
	}
}

func TestEdgeCacheWrites(t *testing.T) {
	dir := t.TempDir()
	old := edgeCacheSpare
	edgeCache = edgeCacheState{}
	t.Cleanup(func() { edgeCacheSpare = old; edgeCache = edgeCacheState{} })
	sub := filepath.Join(dir, "lib")
	path := filepath.Join(sub, edgeCacheFile)
	edgeCacheSpare = filepath.Join(dir, "spare")
	if err := os.Mkdir(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	b := NewNginxBridge("/tmp/edge-cache-test.sock", "tok", time.Minute, time.Minute)
	gen := int64(1)
	b.ListCachePolicy = func() []CachePolicyRow {
		return []CachePolicyRow{{Host: "a.test", Generation: gen, Static: &CacheTierRow{On: true}}}
	}
	now := time.Unix(1_800_000_000, 0)
	read := func(p string) (uint64, int64, string) {
		t.Helper()
		f, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		seq, written, rows, err := edgeCacheDecode(f)
		if err != nil {
			t.Fatal(err)
		}
		return seq, written, string(rows)
	}
	expect := func(p string, seq uint64, written int64, gen int64) {
		t.Helper()
		s, w, r := read(p)
		if s != seq || w != 1_800_000_000+written || !strings.HasPrefix(r, fmt.Sprintf("h a.test %d ", gen)) {
			t.Errorf("content %d, written +%d, %q", s, w-1_800_000_000, r)
		}
	}
	write := func(want bool) {
		t.Helper()
		if b.writeEdgeCache(context.Background(), path, now) != want {
			t.Errorf("written: %v", !want)
		}
	}
	write(true)
	expect(path, 1, 0, 1)
	write(true) // nothing changed
	expect(path, 1, 0, 1)
	gen = 2 // a purge in the same second is still the newer file
	write(true)
	expect(path, 2, 1, 2)
	os.Remove(path)
	write(true) // it is back
	expect(path, 2, 2, 2)

	// an older one from a backup, whole as it is, does not stay
	if err := os.WriteFile(path+".old", edgeCacheEncode(1, 1_800_000_000, []byte("h a.test 1 1 - 0\nend 1\n")), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(path+".old", path); err != nil {
		t.Fatal(err)
	}
	write(true)
	expect(path, 2, 3, 2)

	// it cannot be written: the spare has the purge, once
	if err := os.RemoveAll(sub); err != nil {
		t.Fatal(err)
	}
	gen = 3
	write(false)
	expect(edgeCacheSpare, 3, 4, 3)
	if seq, written, err := EdgeCachePolicyFile(); err != nil || seq != 3 || written != 1_800_000_004 {
		t.Errorf("the newer file: %d, %d, %v", seq, written, err)
	}
	write(false)
	expect(edgeCacheSpare, 3, 4, 3)
	edgeCache = edgeCacheState{} // a restart meanwhile goes on from it
	write(false)
	expect(edgeCacheSpare, 3, 4, 3)
	if err := os.Mkdir(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	write(true)
	expect(path, 3, 5, 3)
	if _, err := os.Stat(edgeCacheSpare); !os.IsNotExist(err) {
		t.Errorf("the spare stays: %v", err)
	}
	// a damaged file is made anew
	if err := os.WriteFile(path, []byte("CFMCACHE1 9 9 x\nend 0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	edgeCache = edgeCacheState{}
	write(true)
	expect(path, 1, 0, 3)
	done, cancel := context.WithCancel(context.Background())
	cancel()
	if gen = 4; b.writeEdgeCache(done, path, now) {
		t.Error("a bridge that has a successor writes")
	}
}

// SITE_CACHE = 0: cfm-edge asks nobody else about a static file, so the file says no; the pages' policies stay (the Lua has the switch).
func TestEdgeCacheSwitchedOff(t *testing.T) {
	old, was := edgeCacheSpare, publishedSiteCacheSwitches.Load()
	edgeCache, edgeCacheSpare = edgeCacheState{}, ""
	t.Cleanup(func() {
		edgeCache, edgeCacheSpare = edgeCacheState{}, old
		publishedSiteCacheSwitches.Store(was)
	})
	path := filepath.Join(t.TempDir(), edgeCacheFile)
	b := NewNginxBridge("/tmp/edge-cache-off-test.sock", "tok", time.Minute, time.Minute)
	b.ListCachePolicy = func() []CachePolicyRow {
		return []CachePolicyRow{{Host: "a.test", Generation: 7, Static: &CacheTierRow{On: true}, Micro: &CacheTierRow{On: true, TTL: "60s"}}}
	}
	now := time.Unix(1_800_000_000, 0)
	for i, x := range []struct {
		sw   *SiteCacheSwitches
		want string
	}{
		{nil, "h a.test 7 1 60 0"}, // not said yet
		{&SiteCacheSwitches{SiteCache: false, MicroCacheEnforce: true}, "h a.test 7 0 60 0"},
		{&SiteCacheSwitches{SiteCache: true}, "h a.test 7 1 60 0"},
	} {
		publishedSiteCacheSwitches.Store(x.sw)
		if !b.writeEdgeCache(context.Background(), path, now) {
			t.Fatal("not written")
		}
		f, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		seq, _, rows, err := edgeCacheDecode(f)
		if err != nil || seq != uint64(i+1) || !strings.HasPrefix(string(rows), x.want+"\n") {
			t.Errorf("%d: content %d, %q, %v; want %q", i, seq, rows, err, x.want)
		}
	}
}
