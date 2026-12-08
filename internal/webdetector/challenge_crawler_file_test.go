package webdetector

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The crawler-file lift (isCrawlerFileRequest): exact, case-sensitive
// site-root names and the sitemap names generators write; a decorated path, a
// query, another method or a sub-directory never matches. (Raw-target shapes
// such as `/%72obots.txt` never reach this test: the edge decodes them, and
// plain=0 keeps them out — TestHandleDecision_CrawlerFileLift.)
func TestIsCrawlerFileRequest(t *testing.T) {
	cases := []struct {
		method, path, qs string
		want             bool
	}{
		{"GET", "/robots.txt", "", true},
		{"HEAD", "/robots.txt", "", true},
		{"GET", "/llms.txt", "", true},
		{"GET", "/llms-full.txt", "", true},
		{"GET", "/ads.txt", "", true},
		{"GET", "/app-ads.txt", "", true},
		{"GET", "/humans.txt", "", true},
		{"GET", "/sitemap.xml", "", true},
		{"GET", "/sitemap_index.xml", "", true},
		{"GET", "/sitemap-index.xml", "", true},
		{"GET", "/sitemap1.xml", "", true},
		{"GET", "/sitemap.xml.gz", "", true},
		{"GET", "/post-sitemap.xml", "", true},
		{"GET", "/page-sitemap2.xml", "", true},
		{"GET", "/product_cat-sitemap.xml", "", true},
		{"GET", "/wp-sitemap.xml", "", true},
		{"GET", "/wp-sitemap-posts-post-1.xml", "", true},
		{"GET", "/wp-sitemap-taxonomies-category-1.xml", "", true},
		{"GET", "/wp-sitemap-users-1.xml", "", true},
		{"GET", "/sitemaps.xml", "", true},        // SEOPress
		{"GET", "/sitemap-1.xml", "", true},       // Jetpack
		{"GET", "/sitemap-misc.xml", "", true},    // Google XML Sitemaps
		{"GET", "/my-type-sitemap.xml", "", true}, // a hyphenated custom type

		{"get", "/robots.txt", "", false}, // the bridge upper-cases; the matcher does not
		{"GET", "/ROBOTS.TXT", "", false},
		{"GET", "/Sitemap.xml", "", false},
		{"POST", "/robots.txt", "", false},
		{"PUT", "/sitemap.xml", "", false},
		{"OPTIONS", "/robots.txt", "", false},
		{"GET", "/robots.txt", "x=1", false},
		{"GET", "/sitemap.xml", "rest_route=/wp/v2/users", false},
		{"GET", "/robots.txt/", "", false},
		{"GET", "/robots.txt/x", "", false},
		{"GET", "/robots.txt.php", "", false},
		{"GET", "/robots.php", "", false},
		{"GET", "/a/robots.txt", "", false},
		{"GET", "/en/sitemap.xml", "", false},
		{"GET", "//robots.txt", "", false},
		{"GET", "/robots.txt ", "", false},
		{"GET", "/robots.txt;x", "", false},
		{"GET", "/xsitemapy.xml", "", false},
		{"GET", "/sitemap.php.xml", "", false},
		{"GET", "/sitemap.xml.php", "", false},
		{"GET", "/-sitemap.xml", "", false},
		{"GET", "/" + strings.Repeat("a", 40) + "-sitemap.xml", "", false},
		{"GET", "/sitemap12345.xml", "", false},
		{"GET", "/wp-sitemap-a-b-c-1.xml", "", false},
		{"GET", "/sitemap", "", false},
		{"GET", "/feed.xml", "", false},
		{"GET", "/sitemaps.html", "", false},
		{"GET", "/", "", false},
		{"GET", "", "", false},
		{"GET", "robots.txt", "", false},
	}
	for _, c := range cases {
		if got := isCrawlerFileRequest(c.method, c.path, c.qs); got != c.want {
			t.Errorf("isCrawlerFileRequest(%q, %q, %q) = %v, want %v", c.method, c.path, c.qs, got, c.want)
		}
	}
}

// handleDecision: the lift runs only for a plain target, under an AUTOMATIC
// vhost arm and / or a population floor, for a client nothing else singles
// out, and only when CrawlerFileLift (the knob and the under-attack read)
// allows it; never in lockdown.
func TestHandleDecision_CrawlerFileLift(t *testing.T) {
	resetFPPolicies(t)
	b := NewNginxBridge("/tmp/cfm-test.sock", "tok", time.Minute, time.Minute)
	attacked := false
	b.CrawlerFileLift = func(string) bool { return !attacked }
	const host, ip = "shop.gr", "198.51.100.7"
	reason := "suspicious_vhost"
	type req struct{ method, uri, qs, plain, country string }
	decide := func(q req) map[string]any {
		b.mu.Lock()
		if reason == "-" {
			delete(b.vhState, host)
		} else {
			b.vhState[host] = bridgeVhostEntry{Action: "challenge", Expires: time.Now().Add(time.Minute), Reason: reason}
		}
		b.mu.Unlock()
		v := url.Values{"ip": {ip}, "host": {host}, "uri": {q.uri}, "qs": {q.qs}, "method": {q.method},
			"ua": {"Mozilla/5.0 (compatible; bingbot/2.0)"}, "country": {q.country}}
		if q.plain != "" {
			v.Set("plain", q.plain)
		}
		rr := httptest.NewRecorder()
		hr := httptest.NewRequest(http.MethodGet, "/nginx/decision?"+v.Encode(), nil)
		hr.Header.Set("X-CFM-Token", "tok")
		b.handleDecision(rr, hr)
		var m map[string]any
		_ = json.Unmarshal(rr.Body.Bytes(), &m)
		return m
	}
	want := func(name string, q req, ipA, vhA string) {
		t.Helper()
		got := decide(q)
		if got["ip_action"] != ipA || got["vhost_action"] != vhA {
			t.Fatalf("%s: ip=%v vh=%v, want ip=%s vh=%s (%+v)", name, got["ip_action"], got["vhost_action"], ipA, vhA, got)
		}
	}
	robots := req{"GET", "/robots.txt", "", "1", ""}

	want("automatic arm, plain robots.txt", robots, "allow", "allow")
	want("automatic arm, plain sitemap HEAD", req{"HEAD", "/sitemap_index.xml", "", "1", ""}, "allow", "allow")
	reason = "uniqpaths_short"
	want("uniqpaths_short arm", robots, "allow", "allow")
	reason = "suspicious_vhost"
	want("a page", req{"GET", "/", "", "1", ""}, "allow", "challenge")
	want("not plain (an older edge, or a crafted raw target)", req{"GET", "/robots.txt", "", "", ""}, "allow", "challenge")
	want("plain=0", req{"GET", "/robots.txt", "", "0", ""}, "allow", "challenge")
	want("a query", req{"GET", "/robots.txt", "a=1", "1", ""}, "allow", "challenge")
	want("a POST", req{"POST", "/robots.txt", "", "1", ""}, "allow", "challenge")

	for _, r := range []string{"manual", "vhost_config", ""} {
		reason = r
		want("a "+r+" arm keeps challenging", robots, "allow", "challenge")
	}
	reason = "suspicious_vhost"

	attacked = true
	want("under attack", robots, "allow", "challenge")
	attacked = false

	// A per-IP challenge or block is never lifted.
	for _, action := range []string{"challenge", "block"} {
		b.mu.Lock()
		b.ipState[ip] = bridgeIPEntry{Action: action, Expires: time.Now().Add(time.Minute)}
		b.mu.Unlock()
		if got := decide(robots); got["ip_action"] != action {
			t.Fatalf("per-IP %s on robots.txt: %+v, want ip_action=%s", action, got, action)
		}
		b.mu.Lock()
		delete(b.ipState, ip)
		b.mu.Unlock()
	}

	// A geo floor alone, and a geo floor on an automatic arm: both lifted.
	SetFingerprintPolicies([]FingerprintPolicy{{ID: "US", Kind: "country", Action: "challenge"}})
	geoRobots := req{"GET", "/robots.txt", "", "1", "US"}
	want("geo floor on an automatic arm", geoRobots, "allow", "allow")
	reason = "-"
	want("geo floor alone", geoRobots, "allow", "allow")
	want("geo floor alone, a page", req{"GET", "/", "", "1", "US"}, "challenge", "allow")
	want("geo floor alone, a counted sitemap name (no budget window opened)",
		req{"GET", "/post-sitemap.xml", "", "1", "US"}, "challenge", "allow")
	want("geo floor alone, not plain", req{"GET", "/robots.txt", "", "", "US"}, "challenge", "allow")
	reason = "manual"
	want("geo floor on a manual arm", geoRobots, "challenge", "challenge")
	reason = "suspicious_vhost"

	// The knob off (CrawlerFileLift nil) and a lockdown keep everything.
	b.CrawlerFileLift = nil
	want("knob off", robots, "allow", "challenge")
	b.CrawlerFileLift = func(string) bool { return true }
	b.setVhostLockdowns(map[string]time.Time{host: time.Now().Add(time.Minute)})
	want("lockdown", robots, "allow", "challenge")
	reason = "-"
	want("lockdown, geo floor alone", geoRobots, "challenge", "allow")
	SetFingerprintPolicies(nil)
}

// Moving the lockdown read earlier changed nothing for the machine-endpoint
// lift: it still lifts under a lockdown, as before.
func TestHandleDecision_MachineEndpointUnderLockdown(t *testing.T) {
	b := NewNginxBridge("/tmp/cfm-test.sock", "tok", time.Minute, time.Minute)
	b.mu.Lock()
	b.vhState["shop.gr"] = bridgeVhostEntry{Action: "challenge", Expires: time.Now().Add(time.Minute), Reason: "manual"}
	b.mu.Unlock()
	b.setVhostLockdowns(map[string]time.Time{"shop.gr": time.Now().Add(time.Minute)})
	q := url.Values{"ip": {"198.51.100.8"}, "host": {"shop.gr"}, "uri": {"/wp-json/wc/v3/orders"}, "method": {"GET"}}
	rr := httptest.NewRecorder()
	hr := httptest.NewRequest(http.MethodGet, "/nginx/decision?"+q.Encode(), nil)
	hr.Header.Set("X-CFM-Token", "tok")
	b.handleDecision(rr, hr)
	var m map[string]any
	_ = json.Unmarshal(rr.Body.Bytes(), &m)
	if m["vhost_action"] != "allow" {
		t.Fatalf("machine endpoint under a lockdown: %+v, want allow (unchanged)", m)
	}
}

// The engine's half (crawlerFileLiftOK / crawlerFileLiftHook): decided from
// the engine's own state, never the bridge entry's Reason. The two sequences
// that relabel a live manual arm (a longer automatic push over it; a shorter
// manual push under a longer automatic entry) must still withhold the lift.
func TestCrawlerFileLiftOK_EngineState(t *testing.T) {
	e := &Engine{attack: newUnderAttackTracker()}
	e.cfg.UnderAttack = true
	e.cfg.ChallengeCrawlerFiles = true
	e.manualChal.init("")
	e.cfg.ChallengeVHost = []string{"webmail.*", "whm.*", "cpanel.*"}
	now := time.Now()

	if !e.crawlerFileLiftOK("shop.gr") {
		t.Fatal("a plain host: want the lift allowed")
	}
	for _, h := range []string{"webmail.shop.gr", "cpanel.shop.gr", "whm.shop.gr"} {
		if e.crawlerFileLiftOK(h) {
			t.Fatalf("%s is on CHALLENGE_VHOST: want no lift", h)
		}
	}
	if e.crawlerFileLiftOK("") {
		t.Fatal("an empty host: want no lift")
	}

	// A manual arm on the apex covers the apex and www.
	e.manualChal.set("shop.gr", 10*time.Minute, "manual")
	for _, h := range []string{"shop.gr", "www.shop.gr"} {
		if e.crawlerFileLiftOK(h) {
			t.Fatalf("%s under a manual arm: want no lift", h)
		}
	}
	e.manualChal.clear("shop.gr")
	// A wildcard manual arm (the panic button).
	e.manualChal.set("*.shop.gr", 10*time.Minute, "panic-button")
	if e.crawlerFileLiftOK("blog.shop.gr") {
		t.Fatal("under a wildcard manual arm: want no lift")
	}
	e.manualChal.clear("*.shop.gr")

	// Under attack: `attack on`, the automatic state, and www. following its apex.
	e.SetVhostAttackOverride("shop.gr", true, now, 0)
	for _, h := range []string{"shop.gr", "www.shop.gr"} {
		if e.crawlerFileLiftOK(h) {
			t.Fatalf("%s under attack on: want no lift", h)
		}
	}
	e.SetVhostAttackOverride("shop.gr", false, now, 0)
	e.attack.hosts["auto.gr"] = &attackVhost{on: true}
	if e.crawlerFileLiftOK("auto.gr") {
		t.Fatal("automatic under-attack state: want no lift")
	}

	// The hook: nil with the knob off.
	if e.crawlerFileLiftHook() == nil {
		t.Fatal("knob on: want a hook")
	}
	e.cfg.ChallengeCrawlerFiles = false
	if e.crawlerFileLiftHook() != nil {
		t.Fatal("knob off: want a nil hook (the lift off)")
	}
}

// End to end through the bridge: a manual arm whose bridge entry an
// automatic push relabelled still withholds the lift.
func TestHandleDecision_CrawlerFileLift_RelabelledManualArm(t *testing.T) {
	resetFPPolicies(t)
	e := &Engine{attack: newUnderAttackTracker()}
	e.cfg.ChallengeCrawlerFiles = true
	e.manualChal.init("")
	b := NewNginxBridge("/tmp/cfm-test.sock", "tok", time.Minute, time.Minute)
	b.CrawlerFileLift = e.crawlerFileLiftHook()
	const host = "shop.gr"
	decide := func() map[string]any {
		q := url.Values{"ip": {"198.51.100.9"}, "host": {host}, "uri": {"/robots.txt"}, "qs": {""}, "method": {"GET"}, "plain": {"1"}}
		rr := httptest.NewRecorder()
		hr := httptest.NewRequest(http.MethodGet, "/nginx/decision?"+q.Encode(), nil)
		hr.Header.Set("X-CFM-Token", "tok")
		b.handleDecision(rr, hr)
		var m map[string]any
		_ = json.Unmarshal(rr.Body.Bytes(), &m)
		return m
	}
	// Sequence 1: a manual arm (10 min), then a longer uniqpaths_short push.
	e.manualChal.set(host, 10*time.Minute, "manual")
	b.ChallengeVhostWithReason(host, 10*time.Minute, "manual")
	b.ChallengeVhostWithReason(host, 20*time.Minute, "uniqpaths_short")
	if got := decide(); got["vhost_action"] != "challenge" {
		t.Fatalf("manual arm relabelled uniqpaths_short: %+v, want challenge", got)
	}
	// Sequence 2: a long automatic entry, then a shorter manual arm under it.
	e.manualChal.clear(host)
	b.ClearVhost(host, "test")
	b.ChallengeVhostWithReason(host, time.Hour, "suspicious_vhost")
	e.manualChal.set(host, 30*time.Minute, "manual")
	b.ChallengeVhostWithReason(host, 30*time.Minute, "manual")
	if got := decide(); got["vhost_action"] != "challenge" {
		t.Fatalf("manual arm under a longer automatic entry: %+v, want challenge", got)
	}
	// The manual arm gone: the automatic arm lifts again.
	e.manualChal.clear(host)
	if got := decide(); got["vhost_action"] != "allow" {
		t.Fatalf("automatic arm only: %+v, want allow", got)
	}
}

// The per-vhost budget of distinct lifted names, and the panel scope.
func TestHandleDecision_CrawlerFileBudgetAndScope(t *testing.T) {
	resetFPPolicies(t)
	b := NewNginxBridge("/tmp/cfm-test.sock", "tok", time.Minute, time.Minute)
	b.CrawlerFileLift = func(string) bool { return true }
	const host = "shop.gr"
	b.ChallengeVhostWithReason(host, time.Hour, "suspicious_vhost")
	decide := func(uri, scope string) string {
		q := url.Values{"ip": {"198.51.100.10"}, "host": {host}, "uri": {uri}, "qs": {""}, "method": {"GET"}, "plain": {"1"}}
		if scope != "" {
			q.Set("scope", scope)
		}
		rr := httptest.NewRecorder()
		hr := httptest.NewRequest(http.MethodGet, "/nginx/decision?"+q.Encode(), nil)
		hr.Header.Set("X-CFM-Token", "tok")
		b.handleDecision(rr, hr)
		var m map[string]any
		_ = json.Unmarshal(rr.Body.Bytes(), &m)
		v, _ := m["vhost_action"].(string)
		return v
	}
	if got := decide("/robots.txt", "panel:2083"); got != "challenge" {
		t.Fatalf("panel scope: %s, want challenge (web only)", got)
	}
	for i := 0; i < crawlerFileBudgetPaths; i++ {
		if got := decide("/t"+strconv.Itoa(i)+"-sitemap.xml", ""); got != "allow" {
			t.Fatalf("name %d within the budget: %s, want allow", i, got)
		}
	}
	if got := decide("/zz-sitemap.xml", ""); got != "challenge" {
		t.Fatalf("a new name past the budget: %s, want challenge", got)
	}
	if got := decide("/t0-sitemap.xml", ""); got != "allow" {
		t.Fatalf("a name already lifted in the window: %s, want allow", got)
	}
}

func TestCrawlerFileBudget_WindowAndHostCap(t *testing.T) {
	var c crawlerFileBudget
	now := time.Now()
	for i := 0; i < crawlerFileBudgetPaths; i++ {
		if !c.allow("a.gr", "/p"+strconv.Itoa(i), now) {
			t.Fatalf("path %d: want allowed", i)
		}
	}
	if c.allow("a.gr", "/new", now) {
		t.Fatal("past the budget: want refused")
	}
	if !c.allow("a.gr", "/new", now.Add(crawlerFileBudgetWindow)) {
		t.Fatal("a new window: want allowed")
	}
	// The fixed names never count and never stop, even with the budget spent.
	for _, p := range []string{"/robots.txt", "/ads.txt", "/sitemap_index.xml", "/wp-sitemap.xml"} {
		if !c.allow("a.gr", p, now) {
			t.Fatalf("%s with the budget spent: want allowed (free name)", p)
		}
	}
	// One host's budget does not touch another's.
	if !c.allow("b.gr", "/new", now) {
		t.Fatal("another host: want its own budget")
	}
	var d crawlerFileBudget
	for i := 0; i < crawlerFileBudgetHosts; i++ {
		d.allow("h"+strconv.Itoa(i)+".gr", "/x-sitemap.xml", now)
	}
	if d.allow("new.gr", "/x-sitemap.xml", now) {
		t.Fatal("a full host table: a new host lifts no counted name (fail closed)")
	}
	if !d.allow("new.gr", "/robots.txt", now) {
		t.Fatal("a full host table: a free name still passes")
	}
	if !d.allow("new.gr", "/x-sitemap.xml", now.Add(crawlerFileBudgetWindow)) {
		t.Fatal("expired windows are pruned for a new host")
	}
}

// The budget is charged only by a request about to be lifted: a challenged
// client and an invented host under a wildcard CHALLENGE_VHOST entry spend
// nothing and open no window.
func TestHandleDecision_CrawlerFileBudgetChargedOnlyWhenLifted(t *testing.T) {
	resetFPPolicies(t)
	e := &Engine{attack: newUnderAttackTracker()}
	e.cfg.ChallengeCrawlerFiles = true
	e.cfg.ChallengeVHost = []string{"webmail.*"}
	e.manualChal.init("")
	b := NewNginxBridge("/tmp/cfm-test.sock", "tok", time.Minute, time.Minute)
	b.CrawlerFileLift = e.crawlerFileLiftHook()
	decide := func(ip, host, uri string) string {
		q := url.Values{"ip": {ip}, "host": {host}, "uri": {uri}, "qs": {""}, "method": {"GET"}, "plain": {"1"}}
		rr := httptest.NewRecorder()
		hr := httptest.NewRequest(http.MethodGet, "/nginx/decision?"+q.Encode(), nil)
		hr.Header.Set("X-CFM-Token", "tok")
		b.handleDecision(rr, hr)
		var m map[string]any
		_ = json.Unmarshal(rr.Body.Bytes(), &m)
		v, _ := m["vhost_action"].(string)
		return v
	}
	// A challenged client on an armed vhost spends nothing.
	b.ChallengeVhostWithReason("shop.gr", time.Hour, "suspicious_vhost")
	b.mu.Lock()
	b.ipState["198.51.100.20"] = bridgeIPEntry{Action: "challenge", Expires: time.Now().Add(time.Minute)}
	b.mu.Unlock()
	for i := 0; i < crawlerFileBudgetPaths+5; i++ {
		decide("198.51.100.20", "shop.gr", "/t"+strconv.Itoa(i)+"-sitemap.xml")
	}
	b.crawlerBudget.mu.Lock()
	spent := b.crawlerBudget.hosts["shop.gr"]
	b.crawlerBudget.mu.Unlock()
	if spent != nil {
		t.Fatalf("a challenged client opened a budget window with %d names, want none", len(spent.paths))
	}
	if got := decide("198.51.100.21", "shop.gr", "/new-sitemap.xml"); got != "allow" {
		t.Fatalf("a clean client after a challenged one sprayed names: %s, want allow (budget unspent)", got)
	}
	// Invented hosts under the wildcard CHALLENGE_VHOST entry open no window.
	b.ChallengeVhostWithReason("webmail.*", time.Hour, "vhost_config")
	for i := 0; i < 50; i++ {
		decide("198.51.100.22", "webmail.r"+strconv.Itoa(i)+".gr", "/x-sitemap.xml")
	}
	b.crawlerBudget.mu.Lock()
	n := len(b.crawlerBudget.hosts)
	b.crawlerBudget.mu.Unlock()
	if n != 1 {
		t.Fatalf("budget windows = %d, want 1 (shop.gr only)", n)
	}
}
