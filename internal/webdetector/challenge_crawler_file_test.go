package webdetector

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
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
		{"GET", "/sitemaps.xml", "", false},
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
