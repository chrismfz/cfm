package webdetector

import (
	"fmt"
	"testing"
	"time"
)

// CFM's own answers (the challenge page, the verify) are not pages of the
// site: under an automatic challenge every challenged client sent both, and
// read as a visitor of two pages with no asset (www.ekalogeropoulos.gr,
// 2026-12-06). The crowd readings leave them out.
func TestVhostShort_OwnPathsAreNotSitePages(t *testing.T) {
	e := NewEngine(Config{Every: time.Second, Window: 2 * time.Minute, AbuseShadow: true, AbuseShadowRateOutlier: true})
	now := float64(time.Now().Unix())
	n := 0
	add := func(ip, method, uri string) {
		n++
		e.ingest(LogRec{TS: now + float64(n)*0.001, IP: ip, Host: "own.example.gr", Method: method, URI: uri,
			Proto: "http/2.0", UA: "mozilla/5.0 (windows nt 10.0) chrome/131.0", Status: 200}, "raw")
	}
	// 40 challenged clients: one page of the site, the challenge page (and a
	// HEAD of it), the verify.
	for i := 0; i < 40; i++ {
		ip := fmt.Sprintf("10.9.0.%d", i+1)
		add(ip, "get", "/product/1")
		add(ip, "get", "/__cfm_challenge?next=%2Fproduct%2F1")
		add(ip, "post", "/__cfm_verify")
		add(ip, "head", "/__cfm_challenge")
	}
	// 10 readers: three pages and their assets.
	for i := 0; i < 10; i++ {
		ip := fmt.Sprintf("10.8.0.%d", i+1)
		for _, u := range []string{"/", "/a", "/b", "/s.css", "/s.js", "/l.png"} {
			add(ip, "get", u)
		}
	}
	v := e.vhostProfileShort("own.example.gr")
	if v == nil {
		t.Fatal("no window")
	}
	if v.dyn != 40+30 {
		t.Fatalf("dynamic requests %d: the challenge page and the verify counted as pages", v.dyn)
	}
	pct, nOne := v.oneshotCounts()
	if nOne != 50 || pct != 80 {
		t.Fatalf("oneshot %d/%d: a challenged client is one page of the site", pct, nOne)
	}
	dyn, _ := v.perClient(false)
	for k, d := range dyn {
		if d > 3 {
			t.Fatalf("client %s read %d pages", k, d)
		}
	}
	// The static share's base leaves the own paths out: 30 assets of 100
	// requests of the site (40 + 60), not of 180.
	if got := vpPctInt(v.static, v.logged); got != 30 {
		t.Fatalf("static share %d", got)
	}
	// ua_top and head read the site's requests too: the challenged clients'
	// UA is counted once per page of the site, not three times.
	if v.logged != 100 || v.uaTop != 100 || v.head != 0 {
		t.Fatalf("logged %d, ua_top %d, head %d: the own endpoints counted", v.logged, v.uaTop, v.head)
	}
	// Signal C keeps reading every dynamic request, the challenge flow
	// included (its per-address maps are unchanged).
	raw := 0
	e.mu.RLock()
	for _, b := range e.hosts["own.example.gr"].buckets {
		for ip, n := range b.ipsDyn {
			if ip == "10.9.0.1" {
				raw += n
			}
		}
	}
	e.mu.RUnlock()
	if raw != 4 {
		t.Fatalf("Signal C read %d dynamic requests of a challenged client, want 4", raw)
	}
	browsing, assets := v.assetGate()
	if browsing != 10 || assets != 10 {
		t.Fatalf("gate %d/%d: challenged clients read as browsing", assets, browsing)
	}
}

// Only the edge's exact endpoints are its own: a prefix would let a farm hide
// page views behind a URI nginx normalises to the site's page.
func TestIsEdgeOwnEndpoint(t *testing.T) {
	for uri, want := range map[string]bool{
		"/__cfm_challenge":                     true,
		"/__cfm_challenge?next=%2Fproduct%2F1": true,
		"/__cfm_verify":                        true,
		"/__cfm_verify?m=1":                    true,
		"/__cfm_admin_auth_check":              true,
		"/__cfm/../product/1":                  false,
		"/__cfm_verify/../product/1":           false,
		"/__cfmx":                              false,
		"/__cfm_challengex":                    false,
		"//__cfm_verify":                       false,
		"/cfm-admin/":                          false,
		"/cpsess123/frontend":                  false,
		"/product/1":                           false,
	} {
		if got := isEdgeOwnEndpoint(uri); got != want {
			t.Errorf("%q: got %v want %v", uri, got, want)
		}
	}
}
