package webdetector

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"
)

func ucWarmed() *urlCrawlT {
	d := newURLCrawl()
	d.warm = 0
	return d
}

// ucCrowd sends uri(i) from each of n addresses, one a second.
func ucCrowd(d *urlCrawlT, from, n int, at time.Time, uri func(int) string) (hits int) {
	for i := 0; i < n; i++ {
		if d.observe(dvRec(dvIP(from+i), uri(i), dvUA), "shop.gr", true, at.Add(time.Duration(i)*time.Second)) != "" {
			hits++
		}
	}
	return hits
}

func ucLines(t *testing.T, lines []string) map[string]string {
	t.Helper()
	m := map[string]string{}
	for _, l := range lines {
		m[dvField(t, l, "pattern")+" "+dvField(t, l, "state")] = l
	}
	return m
}

func TestURLCrawl_Patterns(t *testing.T) {
	for uri, want := range map[string]string{
		"/":                                         "",
		"/?utm_source=x&fbclid=1":                   "",
		"/about/":                                   "/*",
		"/product/tea-12/":                          "/product/* /*",
		"/product/tea/?gclid=1&srsltid=2":           "/product/* /*",
		"/ell/categories/shoes/all/a_b/1":           "/ell/categories/* /*",
		"/en-us/brand/x":                            "/en-us/brand/* /*",
		"/el/tea":                                   "/el/* /*",
		"/index.php/shop/x":                         "/index.php/shop/* /*",
		"/s35_s42/f44_f159/1":                       "/sN_sN/* /*",
		"/%ce%bc%ce%ac%cf%81%ce%ba%ce%b1/x":         "/μάρκα/* /*",
		"/shop/?filter_color=red&filter_size=m":     "?filter_*",
		"/shop/?filter%5fcolor=a&orderby=price":     "?filter_* ?orderby",
		"/c?q=brand-x&min_price=1&max_price=2":      "?q ?min_* ?max_*",
		"/c?a=1&b=1&c=1&d=1&e=1":                    "?a ?b ?c ?d",
		"/c?f%5b12%5d=1&attr12=3":                   "?f ?attrN",
		"/shop/?add-to-cart=12&filter_x=1":          "",
		"/p/?filter_x=1&add_to_wishlist=2":          "",
		"/shop/?" + strings.Repeat("&", 40) + "q=1": "/*",
	} {
		var got []string
		for _, p := range ucPatterns(uri) {
			got = append(got, p.key)
		}
		if g := strings.Join(got, " "); g != want {
			t.Errorf("%s: %q, want %q", uri, g, want)
		}
	}
	p := ucPatterns("/shop/?filter_color=red&filter_size=m&filter_color=blue")
	if !reflect.DeepEqual(p[0].names, []string{"filter_color", "filter_size"}) {
		t.Errorf("names %q", p[0].names)
	}
}

func TestURLCrawl_EpisodeAndCounts(t *testing.T) {
	d, t0 := ucWarmed(), dvBase()
	filter := func(i int) string { return fmt.Sprintf("/product-category/c%d/?filter_color=%d&orderby=price", i%7, i) }
	hits := ucCrowd(d, 0, 100, t0, filter)
	if hits < 100-ucMinIPs-int(ucEvalEvery/time.Second)-1 || hits > 100-ucMinIPs {
		t.Fatalf("hits %d of 100", hits)
	}
	now := t0.Add(101 * time.Second)
	obs := func(ip, uri string, mod func(*LogRec)) string {
		r := dvRec(ip, uri, dvUA)
		if mod != nil {
			mod(&r)
		}
		return d.observe(r, "shop.gr", true, now)
	}
	// Another part of the site is not hit; the pattern on it is.
	if p := obs("192.0.2.1", "/product/x/", nil); p != "" {
		t.Errorf("a product page was hit under %q", p)
	}
	// A person: a filter page, then the page's file. One who had loaded a
	// file before. One the challenge met, whose request the origin never saw.
	if p := obs("192.0.2.2", filter(500), nil); p != "?filter_*" {
		t.Errorf("hit under %q", p)
	}
	obs("192.0.2.2", "/a.css", nil)
	obs("192.0.2.3", "/a.css", nil)
	obs("192.0.2.3", filter(501), func(r *LogRec) { r.Status = 508 })
	obs("192.0.2.4", filter(502), func(r *LogRec) { r.UpstreamName, r.Status = "cfm_challenge", 302 })
	on := ucLines(t, d.flush(now))
	if len(on) != 2 {
		t.Fatalf("lines %q", on)
	}
	for k, want := range map[string]string{"signal": "url_crawl", "host": "shop.gr", "kind": "query", "for": "0",
		"uniq": "1.000", "people_req": "0.000", "capped": "0", "hit": "0", "shape": "-", "names": "-"} {
		if got := dvField(t, on["?filter_* on"], k); got != want {
			t.Errorf("on: %s=%s, want %s", k, got, want)
		}
	}
	// The first run line comes early, with what a recipe needs.
	run := ucLines(t, d.flush(t0.Add(ucFirst+time.Minute)))
	l := run["?filter_* run"]
	for k, want := range map[string]string{"hit": fmt.Sprint(hits + 3), "people": "2", "met": "1", "reached": fmt.Sprint(hits + 2),
		"hit_req": fmt.Sprint(hits + 3), "reached_req": fmt.Sprint(hits + 2), "s5xx": "1", "s404": "0",
		"shape": "/product-category/*", "names": fmt.Sprintf("filter_color:%d", hits+3)} {
		if got := dvField(t, l, k); got != want {
			t.Errorf("run: %s=%s, want %s (%s)", k, got, want, l)
		}
	}
	if len(d.flush(t0.Add(ucFirst+2*time.Minute))) != 0 {
		t.Error("a second run line before ucReport")
	}
	off := ucLines(t, d.flush(now.Add(ucHold+time.Minute)))
	if len(off) != 2 || dvField(t, off["?orderby off"], "hit") != "0" {
		t.Fatalf("off %q", off)
	}
	if h := d.hosts["shop.gr"]; len(h.open) != 0 || d.kept != 0 {
		t.Errorf("closed: open %d kept %d", len(h.open), d.kept)
	}
	d.flush(now.Add(3 * time.Hour))
	d.flush(now.Add(3 * time.Hour))
	if len(d.entries) != 0 || len(d.hosts) != 0 || d.people != 0 {
		t.Errorf("kept %d pairs, %d hosts, %d people", len(d.entries), len(d.hosts), d.people)
	}
}

// What must never open an episode.
func TestURLCrawl_NotACrawl(t *testing.T) {
	run := func(name string, n int, want bool, each func(d *urlCrawlT, i int, at time.Time)) {
		t.Helper()
		d, t0 := ucWarmed(), dvBase()
		for i := 0; i < n; i++ {
			each(d, i, t0.Add(time.Duration(i)*time.Second))
		}
		if got := len(d.flush(t0.Add(time.Duration(n)*time.Second))) > 0; got != want {
			t.Errorf("%s: an episode %v, want %v", name, got, want)
		}
	}
	page := func(mod func(*LogRec, int)) func(*urlCrawlT, int, time.Time) {
		return func(d *urlCrawlT, i int, at time.Time) {
			r := dvRec(dvIP(i), fmt.Sprintf("/brand/x%d/", i), dvUA)
			mod(&r, i)
			d.observe(r, "shop.gr", true, at)
		}
	}
	run("the control", 200, true, page(func(*LogRec, int) {}))
	run("under the bar", ucMinIPs-1, false, page(func(*LogRec, int) {}))
	run("one address", 200, false, page(func(r *LogRec, _ int) { r.IP = "192.0.2.1" }))
	run("one /64", 200, false, page(func(r *LogRec, i int) { r.IP = fmt.Sprintf("2001:db8:1:2::%x", i+1) }))
	run("a few shared pages", 200, false, page(func(r *LogRec, i int) { r.URI = fmt.Sprintf("/brand/x%d/", i%20) }))
	run("one shared page, a click id each", 200, false, page(func(r *LogRec, i int) { r.URI = fmt.Sprintf("/news/x/?fbclid=%d", i) }))
	run("behind a trusted proxy", 200, false, page(func(r *LogRec, _ int) { r.Proxied = true }))
	run("bypass-list clients", 200, false, page(func(r *LogRec, _ int) { r.Bypass = true }))
	run("a bot UA", 200, false, page(func(r *LogRec, _ int) { r.UA = "mozilla/5.0 (compatible; googlebot/2.1)" }))
	run("the challenge's own endpoints", 200, false, page(func(r *LogRec, i int) { r.URI = fmt.Sprintf("%s?next=/%d", challengePath, i) }))
	run("another method", 200, false, page(func(r *LogRec, _ int) { r.Method = "options" }))
	run("cart links", 200, false, page(func(r *LogRec, i int) { r.URI = fmt.Sprintf("/shop/?add-to-cart=%d", i) }))
	// People: every client loads a file of the page it opened. At one in
	// seven the share is over the bar, at one in twenty under it.
	people := func(every int) func(*urlCrawlT, int, time.Time) {
		return func(d *urlCrawlT, i int, at time.Time) {
			page(func(*LogRec, int) {})(d, i, at)
			if i%every == 0 {
				d.observe(dvRec(dvIP(i), "/a.css", dvUA), "shop.gr", true, at)
			}
		}
	}
	run("people", 200, false, people(1))
	run("one in seven a person", 200, false, people(7))
	run("one in twenty a person", 200, true, people(20))
}

// With no history nobody is known to be a person: no episode in the first
// window, and an unknown (more people than are kept) never reads as a crawl.
func TestURLCrawl_WarmUpAndUnknown(t *testing.T) {
	uri := func(i int) string { return fmt.Sprintf("/brand/x%d/", i) }
	d, t0 := newURLCrawl(), dvBase()
	if ucCrowd(d, 0, 200, t0, uri); len(d.flush(t0.Add(200*time.Second))) != 0 {
		t.Error("an episode in the first window")
	}
	at := t0.Add(ucWarm)
	d.observe(dvRec("192.0.2.1", "/x/", dvUA), "shop.gr", true, t0.Add(ucWarm/2))
	if ucCrowd(d, 1000, 200, at, uri); len(d.flush(at.Add(200*time.Second))) == 0 {
		t.Error("no episode after it")
	}

	d = ucWarmed()
	d.people = ucPeopleBudget
	d.observe(dvRec("192.0.2.1", "/a.css", dvUA), "shop.gr", true, t0)
	d.people = 0
	ucCrowd(d, 0, 200, t0, uri)
	l := d.flush(t0.Add(200 * time.Second))
	if len(l) != 1 || dvField(t, l[0], "signal") != "url_crawl_caps" || dvField(t, l[0], "unjudged") == "0" ||
		!strings.HasPrefix(dvField(t, l[0], "top"), "shop.gr:") {
		t.Errorf("a vhost whose people are not all kept: %q", l)
	}
}

func TestURLCrawl_ShapeAndEscape(t *testing.T) {
	set := func(p ...string) map[string]struct{} {
		m := map[string]struct{}{}
		for _, x := range p {
			m[x] = struct{}{}
		}
		return m
	}
	for want, m := range map[string]map[string]struct{}{
		"-":                         set(),
		"/ell/categories/*/all/*/1": set("/ell/categories/a/all/x_y/1", "/ell/categories/b/all/z/1", "/ell/categories/c/all/q/1", "/ell/"),
		"/brand/*":                  set("/brand/a/b", "/brand/c/d", "/brand/e/f"),
		"/shop":                     set("/shop/"),
	} {
		if got := ucShape(m); got != want {
			t.Errorf("shape %q, want %q", got, want)
		}
	}
	s := "/μ a\x00\",=:%\\\n/*"
	e := ucEscape(s)
	if strings.ContainsAny(e, " \",=:\\\n\x00") || ucUnescape(e) != s {
		t.Errorf("escape %q", e)
	}
}

// One client making up paths, keys and Hosts neither grows the store nor
// keeps a crowd out.
func TestURLCrawl_Bounds(t *testing.T) {
	d, t0 := ucWarmed(), dvBase()
	hits := 0
	for i := 0; i < 60000; i++ {
		at := t0.Add(time.Duration(i) * 5 * time.Millisecond)
		d.observe(dvRec("192.0.2.1", fmt.Sprintf("/x%c%c%c%c/y", 'a'+i%26, 'a'+i/26%26, 'a'+i/676%26, 'a'+i/17576%26), dvUA), "shop.gr", true, at)
		d.observe(dvRec("192.0.2.1", "/a/b", dvUA), fmt.Sprintf("h%d.gr", i), true, at)
		if i%200 == 0 {
			if d.observe(dvRec(dvIP(i), fmt.Sprintf("/brand/p%d/", i), dvUA), "shop.gr", true, at) != "" {
				hits++
			}
		}
	}
	if len(d.entries) > ucMaxPairs || len(d.hosts) > ucMaxHosts || d.hosts["shop.gr"].pairs > ucMaxPairsHost {
		t.Errorf("%d pairs, %d hosts, %d on shop.gr", len(d.entries), len(d.hosts), d.hosts["shop.gr"].pairs)
	}
	if hits < 200 {
		t.Errorf("the crowd was hit %d times of 300", hits)
	}
	pairs := map[string]int{}
	for k := range d.entries {
		pairs[k.host]++
	}
	for h, v := range d.hosts {
		if v.pairs != pairs[h] {
			t.Fatalf("%s: pairs %d, holds %d", h, v.pairs, pairs[h])
		}
	}
	d.reset()
	if len(d.entries)+len(d.hosts)+d.kept+d.people != 0 {
		t.Error("reset keeps state")
	}
}

// A clock that came back leaves nothing stuck.
func TestURLCrawl_Clock(t *testing.T) {
	d := ucWarmed()
	now := time.Now()
	ucCrowd(d, 0, 100, now.Add(-2*time.Minute), func(i int) string { return fmt.Sprintf("/brand/x%d/", i) })
	back := now.Add(-3 * time.Hour)
	d.flush(back)
	d.flush(back.Add(ucWarm + time.Minute))
	if len(d.entries) != 0 || len(d.hosts) != 0 || d.kept != 0 {
		t.Errorf("kept %d pairs, %d hosts, %d clients", len(d.entries), len(d.hosts), d.kept)
	}
}

// Through ingest: the ledger names the pattern, the switches hold.
func TestIngest_URLCrawlReachesTheLedger(t *testing.T) {
	oldD, oldL, oldLine := urlCrawl, clientLedger, clientLedgerLine
	t.Cleanup(func() {
		urlCrawl, clientLedger, clientLedgerLine = oldD, oldL, oldLine
		ConfigureURLCrawlShadow(true)
	})
	type row struct {
		IP  string `json:"ip"`
		UC  string `json:"uc"`
		UCN int32  `json:"uc_n"`
	}
	run := func(shadow, on bool) map[string]row {
		t.Helper()
		out := map[string]row{}
		clientLedgerLine = func(l string) {
			var r row
			if err := json.Unmarshal([]byte(l), &r); err != nil {
				t.Fatalf("%v: %s", err, l)
			}
			out[r.IP] = r
		}
		urlCrawl, clientLedger = ucWarmed(), newClientLedger()
		ConfigureURLCrawlShadow(on)
		e := NewEngine(Config{Every: time.Second, Window: 2 * time.Minute, AbuseShadow: shadow})
		t0 := time.Now().Add(-time.Minute)
		send := func(ip, uri string, at time.Time) {
			r := dvRec(ip, uri, dvUA)
			r.TS = float64(at.UnixMilli()) / 1000
			e.ingest(r, "raw")
		}
		send("192.0.2.7", "/", t0)
		for i := 0; i < 50; i++ {
			send(dvIP(i), fmt.Sprintf("/c/?filter_a=%d", i), t0.Add(time.Duration(i)*time.Second))
		}
		send("192.0.2.7", "/c/?filter_b=1", t0.Add(51*time.Second))
		clientLedger.flush(time.Now().Add(time.Hour), nil)
		return out
	}
	got := run(true, true)
	if r := got["192.0.2.7"]; r.UC != "?filter_*" || r.UCN != 2 {
		t.Errorf("returning client %+v", r)
	}
	if got[dvIP(0)].UC != "" || got[dvIP(49)].UC != "?filter_*" {
		t.Errorf("first %+v last %+v", got[dvIP(0)], got[dvIP(49)])
	}
	(&Engine{cfg: Config{AbuseShadow: false}}).flushURLCrawl(time.Now())
	if len(urlCrawl.entries) != 0 {
		t.Error("switched off, the state stays")
	}
	if got = run(true, false); len(got) == 0 || got[dvIP(49)].UC != "" {
		t.Error("URL_CRAWL_SHADOW off still marks")
	}
	if run(false, true); len(urlCrawl.entries) != 0 {
		t.Error("ABUSE_SHADOW off still counts")
	}
}

func BenchmarkURLCrawlObserve(b *testing.B) {
	d, t0 := ucWarmed(), dvBase()
	recs := make([]LogRec, 4096)
	for i := range recs {
		recs[i] = dvRec(dvIP(i), fmt.Sprintf("/c/x%d/?filter_a=%d&orderby=price", i%9, i), dvUA)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		d.observe(recs[i%len(recs)], "shop.gr", true, t0.Add(time.Duration(i)*time.Millisecond))
	}
}
