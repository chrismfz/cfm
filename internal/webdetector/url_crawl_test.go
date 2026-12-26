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
		pats, _ := ucPatterns(uri)
		for _, p := range pats {
			got = append(got, p.key)
		}
		if g := strings.Join(got, " "); g != want {
			t.Errorf("%s: %q, want %q", uri, g, want)
		}
	}
	p, _ := ucPatterns("/shop/?filter_color=red&filter_size=m&filter_color=blue")
	if !reflect.DeepEqual(p[0].names, []string{"filter_color", "filter_size"}) {
		t.Errorf("names %q", p[0].names)
	}
}

func TestURLCrawl_EpisodeAndCounts(t *testing.T) {
	d, t0 := ucWarmed(), dvBase()
	filter := func(i int) string { return fmt.Sprintf("/product-category/c%d/?filter_color=%d&orderby=price", i%7, i) }
	// Two visitors elsewhere on the vhost, in this bucket and the one before;
	// a third left before the window.
	for i := 0; i < 4; i++ {
		d.observe(dvRec(fmt.Sprintf("192.0.2.%d", 50+i%2), "/b.css", dvUA), "shop.gr", true, t0.Add(-time.Duration(i/2)*ucBucketSec*time.Second))
	}
	d.observe(dvRec("192.0.2.60", "/b.css", dvUA), "shop.gr", true, t0.Add(-ucBuckets*ucBucketSec*time.Second-time.Second))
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
		"uniq": "1.000", "people_req": "0.000", "host_people": "2", "capped": "0", "hit": "0", "shape": "-", "names": "-"} {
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
	run("a path that only looks like them", 200, true, page(func(r *LogRec, i int) { r.URI = fmt.Sprintf("/__cfm_x/../product/%d", i) }))
	run("HEAD", 200, true, page(func(r *LogRec, _ int) { r.Method = "head" }))
	run("a vhost that sends its visitors on", 200, false, page(func(r *LogRec, _ int) { r.Status = 301 }))
	run("a shared article with ?p=, a click id each", 200, false, page(func(r *LogRec, i int) { r.URI = fmt.Sprintf("/?p=123&fbclid=%d", i) }))
	run("crawlers that read robots.txt", 200, true, func(d *urlCrawlT, i int, at time.Time) {
		d.observe(dvRec(dvIP(i), "/robots.txt", dvUA), "shop.gr", true, at)
		page(func(*LogRec, int) {})(d, i, at)
	})
	run("clients that solve the challenge", 200, true, func(d *urlCrawlT, i int, at time.Time) {
		page(func(r *LogRec, _ int) { r.UpstreamName, r.Status = "cfm_challenge", 302 })(d, i, at)
		page(func(*LogRec, int) {})(d, i, at)
	})
	run("crawlers that read the sitemap", 200, true, func(d *urlCrawlT, i int, at time.Time) {
		d.observe(dvRec(dvIP(i), "/sitemap.xml", dvUA), "shop.gr", true, at)
		page(func(*LogRec, int) {})(d, i, at)
	})
	run("people who post", 200, false, func(d *urlCrawlT, i int, at time.Time) {
		page(func(*LogRec, int) {})(d, i, at)
		page(func(r *LogRec, _ int) { r.Method, r.URI = "post", "/api.xml" })(d, i, at)
	})
	run("304 is no redirect", 200, true, page(func(r *LogRec, _ int) { r.Status = 304 }))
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
		"/product/*/amp/":           set("/product/a/amp/", "/product/b/amp/"),
		"/product/*/amp*":           set("/product/a/amp/", "/product/b/amp"),
		"/*/x":                      set("/a/x", "/b/x", "/c/x", "/d/x", "/e/x", "/f/x", "/g/x", "/h/x", "/i/x", "/j/y"),
		"/*":                        set("/a/x", "/b/x", "/c/x", "/d/y"),
		"/*/p*":                     set("/why?/p", "/why?/p/"),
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

// shape= and names= are what a traffic rule takes: a rule made from them
// matches the requests they came from.
func TestURLCrawl_ShapeAndNamesMakeARule(t *testing.T) {
	for name, uri := range map[string]func(int) string{
		"amp":     func(i int) string { return fmt.Sprintf("/product/p%d/amp/", i) },
		"greek":   func(i int) string { return fmt.Sprintf("/%%ce%%bc%%ce%%ac%%cf%%81%%ce%%ba%%ce%%b1/p%d/", i) },
		"bracket": func(i int) string { return fmt.Sprintf("/shop/?filter%%5bcolor%%5d=%d&filter[size]=x", i) },
		"long greek": func(i int) string {
			return "/" + strings.Repeat("%ce%b1", 60) + fmt.Sprintf("/p%d/", i)
		},
		"deep": func(i int) string { return fmt.Sprintf("/ell/categories/c%d/all/a_%d/1", i%9, i) },
	} {
		d, t0 := ucWarmed(), dvBase()
		ucCrowd(d, 0, 100, t0, uri)
		got := 0
		for _, l := range d.flush(t0.Add(ucFirst + 2*time.Minute)) {
			if dvField(t, l, "state") != "run" {
				continue
			}
			got++
			shape := ucUnescape(dvField(t, l, "shape"))
			for i := 0; i < 100; i++ {
				path, q, _ := strings.Cut(uri(i), "?")
				if !pathPatternMatch(shape, ucUnescape(path)) {
					t.Fatalf("%s: %q does not match %q", name, shape, path)
				}
				if names := dvField(t, l, "names"); q != "" {
					k, _, _ := strings.Cut(strings.Split(names, ",")[0], ":")
					if !queryPatternMatch(ucUnescape(k), q) {
						t.Fatalf("%s: %q does not match %q", name, names, q)
					}
				}
			}
		}
		if got == 0 {
			t.Errorf("%s: no run line", name)
		}
	}
}

// Past ucMaxURLs the URLs are sampled; the share is still of every request,
// whatever the hash seed: one hot page neither hides nor makes a crawl.
func TestURLCrawl_SampledURLs(t *testing.T) {
	for seed := 0; seed < 8; seed++ {
		for _, c := range []struct {
			hotEvery int // every n-th request asks for the same page
			want     bool
		}{{2, false}, {3, false}, {0, true}} {
			d, t0 := ucWarmed(), dvBase()
			for i := 0; i < 12000; i++ {
				u := fmt.Sprintf("/brand/x%d/", i)
				if c.hotEvery > 0 && i%c.hotEvery == 0 {
					u = "/brand/hot/"
				}
				d.observe(dvRec(dvIP(i%3000), u, dvUA), "shop.gr", true, t0.Add(time.Duration(i)*20*time.Millisecond))
			}
			e := d.entries[ucKey{"shop.gr", "/brand/*"}]
			r, ok, _ := e.read(d.hosts["shop.gr"], t0.Unix()/ucBucketSec)
			if ok != c.want || !r.capped && ok {
				t.Errorf("hot 1/%d: ok=%v uniq=%.3f capped=%v, want %v", c.hotEvery, ok, r.uniq, r.capped, c.want)
			}
			if n := len(e.buckets[t0.Unix()/ucBucketSec%ucBuckets].urls.ips); n > ucMaxURLs {
				t.Fatalf("%d URLs kept", n)
			}
		}
	}
}

// The window is three buckets: a crowd and its people spread over them are
// one, and a bucket out of the window is not read.
func TestURLCrawl_Window(t *testing.T) {
	spread := func(gap time.Duration, people bool) int {
		d, t0 := ucWarmed(), dvBase()
		for i := 0; i < 33; i++ {
			at := t0.Add(time.Duration(i/11)*gap + time.Duration(i)*time.Second)
			if people && i < 11 {
				for j := 0; j < 33; j++ {
					d.observe(dvRec(dvIP(j), "/a.css", dvUA), "shop.gr", true, at)
				}
			}
			d.observe(dvRec(dvIP(i), fmt.Sprintf("/brand/x%d/", i), dvUA), "shop.gr", true, at)
		}
		for i := 0; i < 2; i++ { // past ucEvalEvery
			d.observe(dvRec(dvIP(i), fmt.Sprintf("/brand/y%d/", i), dvUA), "shop.gr", true, t0.Add(2*gap+time.Duration(45+15*i)*time.Second))
		}
		return len(d.entries[ucKey{"shop.gr", "/brand/*"}].clients)
	}
	if spread(ucBucketSec*time.Second, false) == 0 {
		t.Error("11 clients in each of three buckets: no episode")
	}
	if spread(2*ucBucketSec*time.Second, false) != 0 {
		t.Error("the same over 25 minutes: an episode")
	}
	if spread(ucBucketSec*time.Second, true) != 0 {
		t.Error("people known from the first bucket read as a crawl in the third")
	}
	// A silence as long as the window starts the history again.
	d, t0 := newURLCrawl(), dvBase()
	d.observe(dvRec("192.0.2.1", "/x/", dvUA), "shop.gr", true, t0)
	at := t0.Add(ucWarm + time.Minute)
	if ucCrowd(d, 0, 200, at, func(i int) string { return fmt.Sprintf("/brand/x%d/", i) }); len(d.flush(at.Add(200*time.Second))) != 0 {
		t.Error("an episode right after a silence")
	}
}

// Every cap of an open episode holds, and an unknown window keeps it open.
func TestURLCrawl_EpisodeCaps(t *testing.T) {
	d, t0 := ucWarmed(), dvBase()
	named := func(i int) string { return fmt.Sprintf("/c%d/?f_%c%c=%d", i, 'a'+i%26, 'a'+i/26%26, i) }
	for i := 0; i < ucMaxClients+2000; i++ {
		d.observe(dvRec(dvIP(i), named(i), dvUA), "shop.gr", true, t0.Add(time.Duration(i)*40*time.Millisecond))
	}
	k := ucKey{"shop.gr", "?f_*"}
	e := d.entries[k]
	if e == nil || len(e.clients) != ucMaxClients || !e.clientsCapped || len(e.paths) != ucMaxPaths || len(e.names) != ucMaxNames || d.kept != ucMaxClients {
		t.Fatalf("clients %d paths %d names %d kept %d", len(e.clients), len(e.paths), len(e.names), d.kept)
	}
	now := t0.Add(281 * time.Second)
	d.addPeople(d.hosts["shop.gr"], 1, now.Unix()/ucBucketSec)
	d.hosts["shop.gr"].people[now.Unix()/ucBucketSec%ucBuckets].full = true
	until := e.until
	for i := 0; i < 12; i++ {
		d.observe(dvRec(dvIP(i), named(90000+i), dvUA), "shop.gr", true, now.Add(time.Duration(i)*time.Second))
	}
	if !e.until.After(until) || d.unjudged == 0 {
		t.Error("an open episode in an unknown window is not held")
	}
	// The client budget is node-wide.
	d.kept = ucClientBudget
	d.pending = nil
	e.clients = map[uint64]ucClient{}
	d.observe(dvRec("198.51.100.1", named(1), dvUA), "shop.gr", true, now)
	if len(e.clients) != 0 {
		t.Error("a client kept over the budget")
	}
	// Lines past ucMaxLines are counted, not kept.
	d.pending = make([]string, ucMaxLines)
	d.kept = 0
	d.line("run", k, e, now)
	if len(d.pending) != ucMaxLines || d.dropped != 1 {
		t.Errorf("%d lines, %d dropped", len(d.pending), d.dropped)
	}
	// People are capped per vhost and bucket, and say so.
	h := d.hosts["shop.gr"]
	id := now.Unix()/ucBucketSec + 1
	for i := uint64(0); i < ucMaxPeopleIPs+10; i++ {
		d.addPeople(h, i, id)
	}
	if b := &h.people[id%ucBuckets]; len(b.ips) != ucMaxPeopleIPs || !b.full {
		t.Errorf("%d people, full %v", len(b.ips), b.full)
	}
	// A late record does not wipe a newer bucket.
	d.addPeople(h, 7, id-ucBuckets)
	if h.people[id%ucBuckets].id != id {
		t.Error("a late record replaced the bucket")
	}
}

// A run line an hour; statuses and seconds; evicting spares an open episode;
// the caps line at most hourly.
func TestURLCrawl_RunLinesAndEvict(t *testing.T) {
	d, t0 := ucWarmed(), dvBase()
	runs := 0
	for i := 0; i < 3*3600/20; i++ {
		at := t0.Add(time.Duration(i) * 20 * time.Second)
		r := dvRec(dvIP(i), fmt.Sprintf("/brand/x%d/", i), dvUA)
		r.Status = []int{404, 429}[min(1, i%10)]
		d.observe(r, "shop.gr", true, at)
		for _, l := range d.flush(at) {
			if dvField(t, l, "pattern") == "/brand/*" && dvField(t, l, "state") == "run" {
				if runs++; runs == 2 {
					var n404, n429, req int
					fmt.Sscan(dvField(t, l, "s404"), &n404)
					fmt.Sscan(dvField(t, l, "s429"), &n429)
					fmt.Sscan(dvField(t, l, "hit_req"), &req)
					if n404*5 > n429 || n404 == 0 || n404+n429 != req || dvField(t, l, "origin_s") != fmt.Sprint(req/2) {
						t.Errorf("%s", l)
					}
				}
			}
		}
	}
	if runs != 3 { // 10 min, then 70 and 130
		t.Errorf("%d run lines in three hours", runs)
	}
	k := ucKey{"shop.gr", "/brand/*"}
	at := t0.Add(3 * time.Hour)
	d.entries[k].buckets = [ucBuckets]ucBucket{}
	for i := 0; i < 6; i++ {
		d.evict("shop.gr", at.Add(time.Duration(i)*time.Minute))
	}
	if d.entries[k] == nil {
		t.Error("an open episode was evicted")
	}
	h := d.hosts["shop.gr"]
	d.drop(k)
	if h.open[k] != nil || d.kept < 0 {
		t.Error("a dropped pair stays open")
	}
	caps := 0
	for i := 0; i < 120; i++ {
		d.refuse("x.gr")
		for _, l := range d.flush(at.Add(time.Duration(i) * time.Minute)) {
			if strings.Contains(l, "url_crawl_caps") {
				caps++
			}
		}
	}
	if caps != 2 {
		t.Errorf("%d caps lines in two hours", caps)
	}
}

// host= is the client's too.
func TestURLCrawl_HostileHost(t *testing.T) {
	for host, want := range map[string]string{"a=b.gr": "-", "a\u00a0b.gr": "a%C2%A0b.gr"} {
		d, t0 := ucWarmed(), dvBase()
		for i := 0; i < 100; i++ {
			d.observe(dvRec(dvIP(i), fmt.Sprintf("/b/%d", i), dvUA), host, true, t0.Add(time.Duration(i)*time.Second))
		}
		l := d.flush(t0.Add(100 * time.Second))
		if len(l) == 0 || dvField(t, l[0], "host") != want {
			t.Errorf("%q: %q", host, l)
		}
	}
}

// A vhost put back after a node-wide eviction forgot its people: it waits
// for a new history.
func TestURLCrawl_EvictedVhostWarmsAgain(t *testing.T) {
	d, t0 := newURLCrawl(), dvBase()
	at := t0.Add(ucWarm + time.Second)
	d.observe(dvRec(dvIP(1), "/a.css", dvUA), "shop.gr", true, t0)
	d.observe(dvRec(dvIP(1), "/a.css", dvUA), "shop.gr", true, t0.Add(ucWarm-time.Second))
	for i := 0; i < ucMaxPairs; i++ {
		d.entries[ucKey{"h", fmt.Sprint(i)}] = &ucEntry{seen: at}
	}
	d.hosts["h"] = &ucHost{pairs: ucMaxPairs, open: map[ucKey]*ucEntry{}, seen: at}
	d.observe(dvRec(dvIP(1), "/brand/x/", dvUA), "shop.gr", true, at)
	if h := d.hosts["shop.gr"]; h == nil || !h.first.Equal(at) {
		t.Error("the vhost kept its old history without its people")
	}
}

// What shape= does not keep: a path too long or too deep once decoded.
func TestURLCrawl_PathCaps(t *testing.T) {
	d := ucWarmed()
	for path, want := range map[string]int{
		"/" + strings.Repeat("a", ucMaxPathLen-1):       1,
		"/" + strings.Repeat("a", ucMaxPathLen):         0,
		strings.Repeat("/a", ucMaxSegs):                 1,
		strings.Repeat("/a", ucMaxSegs+1):               0,
		"/" + strings.Repeat("a%2f", ucMaxSegs+1) + "b": 0,
	} {
		e := &ucEntry{}
		e.period()
		d.book(e, LogRec{}, 1, false, false, path, nil)
		if len(e.paths) != want {
			t.Errorf("%.40s: kept %d, want %d", path, len(e.paths), want)
		}
	}
	long := strings.Repeat("k", ucMaxNameLen+1)
	if p, _ := ucPatterns("/?" + long + "=1"); len(p) != 1 || len(p[0].names) != 0 {
		t.Errorf("%+v", p)
	}
	// Keys past ucMaxParams still tell two URLs apart.
	q := "/?" + strings.Repeat("a=1&", ucMaxParams)
	_, a := ucPatterns(q + "z=1")
	_, b := ucPatterns(q + "z=2")
	if a == b {
		t.Error("the rest of the query is lost")
	}
}
