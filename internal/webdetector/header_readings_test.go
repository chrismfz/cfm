package webdetector

import (
	"fmt"
	"testing"
	"time"
)

func TestUAMajor(t *testing.T) {
	for _, c := range []struct {
		ua, tok string
		want    int
	}{
		{"mozilla/5.0 (windows nt 10.0) chrome/131.0.0.0 safari/537.36", "chrome/", 131},
		{"mozilla/5.0 (x11; linux x86_64; rv:128.0) firefox/128.0", "firefox/", 128},
		{"mozilla/5.0 (iphone) crios/120.0 mobile safari", "chrome/", 0},
		{"chrome/", "chrome/", 0},
		{"chrome/99999999", "chrome/", 9999},
	} {
		if got := uaMajor(c.ua, c.tok); got != c.want {
			t.Errorf("%q %q: %d, want %d", c.ua, c.tok, got, c.want)
		}
	}
}

// End to end: a real Chrome sends Sec-CH-UA and Sec-Fetch-Mode over TLS; a
// library that copied a Chrome UA sends neither; plain HTTP, bot UAs and
// lines without the bits are not counted.
func TestHdrFields_EndToEnd(t *testing.T) {
	e := NewEngine(Config{Every: time.Second, Window: 2 * time.Minute, AbuseShadow: true, AbuseShadowRateOutlier: true})
	now := float64(time.Now().Unix())
	n := 0
	add := func(ip, ua, obj string) {
		n++
		r, ok := parseSocketTSV(fmt.Sprintf("%.3f\t%s\tshop.gr\tGET\t/p%d\tHTTP/2.0\t200\t10\t0.1\t0.1\t-\t%s\tcfm_apache\t0\t-\t-\t%s", now+float64(n)*0.001, ip, n, ua, obj))
		if !ok {
			t.Fatal("parse")
		}
		e.ingest(r, "raw")
	}
	chrome := "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36"
	firefox := "Mozilla/5.0 (Windows NT 10.0; rv:128.0) Gecko/20100101 Firefox/128.0"
	for i := 0; i < 6; i++ { // real Chromes: all four headers over TLS
		add(fmt.Sprintf("10.1.0.%d", i+1), chrome, `{"sf":31,"cr":1}`)
	}
	for i := 0; i < 2; i++ { // copied Chrome UA, no headers
		add(fmt.Sprintf("10.2.0.%d", i+1), chrome, `{"sf":16,"cr":1}`)
	}
	add("10.3.0.1", firefox, `{"sf":23,"cr":1}`)         // Firefox: Sec-Fetch, no Sec-CH-UA
	add("10.4.0.1", chrome, `{"sf":0,"cr":1}`)           // plain HTTP: not counted
	add("10.5.0.1", "python-requests/2.31", `{"sf":16}`) // a bot UA: not counted
	add("10.6.0.1", chrome, `{"cr":1}`)                  // no bits reported
	if got := e.vhostProfileShort("shop.gr").hdrFields(); got != " ch_miss=25/8 sf_miss=22/9" {
		t.Fatalf("%q", got)
	}
	// a client that sent the headers once in the window is not a miss
	add("10.2.0.1", chrome, `{"sf":31,"cr":2}`)
	if got := e.vhostProfileShort("shop.gr").hdrFields(); got != " ch_miss=13/8 sf_miss=11/9" {
		t.Fatalf("%q", got)
	}
	if got := (*vhostShort)(nil).hdrFields(); got != " ch_miss=- sf_miss=-" {
		t.Fatalf("nil: %q", got)
	}
}

// Android WebView and Samsung Internet are left out of ch_miss (unverified
// whether they send Sec-CH-UA) but count for sf_miss; a Pale Moon UA's
// Firefox token is not counted; two addresses of one /64 are one client.
func TestHdrFields_ExclusionsAndSlash64(t *testing.T) {
	e := NewEngine(Config{Every: time.Second, Window: 2 * time.Minute, AbuseShadow: true, AbuseShadowRateOutlier: true})
	now := float64(time.Now().Unix())
	n := 0
	add := func(ip, ua, obj string) {
		n++
		r, ok := parseSocketTSV(fmt.Sprintf("%.3f\t%s\tshop.gr\tGET\t/p%d\tHTTP/2.0\t200\t10\t0.1\t0.1\t-\t%s\tcfm_apache\t0\t-\t-\t%s", now+float64(n)*0.001, ip, n, ua, obj))
		if !ok {
			t.Fatal("parse")
		}
		e.ingest(r, "raw")
	}
	add("10.1.0.1", "Mozilla/5.0 (Linux; Android 14; SM-S918B; wv) AppleWebKit/537.36 Version/4.0 Chrome/131.0.0.0 Mobile Safari/537.36 [FB_IAB/FB4A]", `{"sf":23}`)
	add("10.1.0.2", "Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 SamsungBrowser/25.0 Chrome/121.0.0.0 Mobile Safari/537.36", `{"sf":23}`)
	add("10.1.0.3", "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:102.0) Gecko/20100101 Goanna/6.5 Firefox/102.0 PaleMoon/33.0", `{"sf":16}`)
	add("2001:db8:1:2::10", "Mozilla/5.0 (Windows NT 10.0) Chrome/131.0.0.0", `{"sf":16}`)
	add("2001:db8:1:2::20", "Mozilla/5.0 (Windows NT 10.0) Chrome/131.0.0.0", `{"sf":31}`)
	if got := e.vhostProfileShort("shop.gr").hdrFields(); got != " ch_miss=0/1 sf_miss=0/3" {
		t.Fatalf("%q", got)
	}
}

// Step 4: site cookies per client over its page requests: a returning
// visitor sends the site's cookies, a farm address none; one request is not
// enough to tell; assets, bot UAs and lines without "ck" are not counted.
func TestCookieFields_EndToEnd(t *testing.T) {
	e := NewEngine(Config{Every: time.Second, Window: 2 * time.Minute, AbuseShadow: true, AbuseShadowRateOutlier: true})
	now := float64(time.Now().Unix())
	n := 0
	addS := func(ip, ua, uri string, status int, obj string) {
		n++
		r, ok := parseSocketTSV(fmt.Sprintf("%.3f\t%s\tshop.gr\tGET\t%s\tHTTP/2.0\t%d\t10\t0.1\t0.1\t-\t%s\tcfm_apache\t0\t-\t-\t%s", now+float64(n)*0.001, ip, uri, status, ua, obj))
		if !ok {
			t.Fatal("parse")
		}
		e.ingest(r, "raw")
	}
	add := func(ip, ua, uri, obj string) {
		n++
		r, ok := parseSocketTSV(fmt.Sprintf("%.3f\t%s\tshop.gr\tGET\t%s\tHTTP/2.0\t200\t10\t0.1\t0.1\t-\t%s\tcfm_apache\t0\t-\t-\t%s", now+float64(n)*0.001, ip, uri, ua, obj))
		if !ok {
			t.Fatal("parse")
		}
		e.ingest(r, "raw")
	}
	br := "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0.0.0"
	for i := 0; i < 3; i++ { // returning visitors: cookies from the second page on
		ip := fmt.Sprintf("10.1.0.%d", i+1)
		add(ip, br, "/", `{"cr":1,"ck":0}`)
		add(ip, br, "/shop", `{"cr":2,"ck":4}`)
	}
	for i := 0; i < 2; i++ { // farm addresses: two pages, never a cookie
		ip := fmt.Sprintf("10.2.0.%d", i+1)
		add(ip, br, "/a", `{"cr":1,"ck":0}`)
		add(ip, br, "/b", `{"cr":1,"ck":0}`)
	}
	add("10.3.0.1", br, "/one", `{"cr":1,"ck":0}`)   // one request: not counted
	add("10.4.0.1", br, "/s.css", `{"cr":1,"ck":0}`) // assets: not counted
	add("10.4.0.1", br, "/l.png", `{"cr":2,"ck":0}`)
	add("10.5.0.1", "python-requests/2.31", "/x", `{"cr":1,"ck":0}`) // a bot UA
	add("10.5.0.1", "python-requests/2.31", "/y", `{"cr":1,"ck":0}`)
	add("10.6.0.1", br, "/p", `{"cr":1}`) // no "ck"
	add("10.6.0.1", br, "/q", `{"cr":1}`)
	addS("10.7.0.1", br, "/old", 301, `{"cr":1,"ck":0}`) // a redirect and the edge's own challenge page: not the site's pages
	addS("10.7.0.1", br, challengePath+"?next=/", 200, `{"cr":2,"ck":0}`)
	addS("10.7.0.1", br, "/x", 404, `{"cr":3,"ck":0}`)
	addS("10.8.0.1", br, "/", 200, `{"cr":1,"ck":3}`) // a 304 revalidation is the site's answer: counted
	addS("10.8.0.1", br, "/", 304, `{"cr":2,"ck":3}`)
	if got := e.vhostProfileShort("shop.gr").cookieFields(); got != " ck_none=33/6" {
		t.Fatalf("%q", got)
	}
	if got := (*vhostShort)(nil).cookieFields(); got != " ck_none=-" {
		t.Fatalf("nil: %q", got)
	}
	if x := parseIngestExt(`{"ck":120}`); x.Cookies != -1 {
		t.Fatalf("out of range ck read: %+v", x)
	}
}

// Proxied requests ("px":1, 2026-12-14): the visitor's headers and cookies
// are booked apart (px_ch_miss / px_sf_miss / px_ck_none) and never move
// the direct clients' readings; anything of the proxy's connection the line
// carries is dropped.
func TestPxFields_ApartFromDirect(t *testing.T) {
	e := NewEngine(Config{Every: time.Second, Window: 2 * time.Minute, AbuseShadow: true, AbuseShadowRateOutlier: true})
	now := float64(time.Now().Unix())
	n := 0
	add := func(ip, ua, obj string) {
		n++
		r, ok := parseSocketTSV(fmt.Sprintf("%.3f\t%s\tshop.gr\tGET\t/p%d\tHTTP/2.0\t200\t10\t0.1\t0.1\t-\t%s\tcfm_apache\t0\t-\t-\t%s", now+float64(n)*0.001, ip, n, ua, obj))
		if !ok {
			t.Fatal("parse")
		}
		e.ingest(r, "raw")
	}
	chrome := "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36"
	for i := 0; i < 4; i++ { // direct real Chromes, with cookies
		ip := fmt.Sprintf("10.1.0.%d", i+1)
		add(ip, chrome, `{"sf":31,"cr":1,"ck":2}`)
		add(ip, chrome, `{"sf":31,"cr":2,"ck":2}`)
	}
	for i := 0; i < 3; i++ { // proxied real Chromes over https, with cookies
		ip := fmt.Sprintf("10.2.0.%d", i+1)
		add(ip, chrome, `{"px":1,"sf":31,"ck":3}`)
		add(ip, chrome, `{"px":1,"sf":31,"ck":3}`)
	}
	// a proxied copied Chrome UA: no headers, no cookies; the stray cr / rs
	// are the proxy's and must not count
	add("10.3.0.1", chrome, `{"px":1,"sf":16,"ck":0,"cr":1,"rs":1}`)
	add("10.3.0.1", chrome, `{"px":1,"sf":16,"ck":0}`)
	add("10.4.0.1", chrome, `{"px":1,"ck":0}`) // visitor on http: no TLS bit, not in the header reading
	v := e.vhostProfileShort("shop.gr")
	if got := v.hdrFields() + v.cookieFields(); got != " ch_miss=0/4 sf_miss=0/4 ck_none=0/4" {
		t.Fatalf("direct: %q", got)
	}
	if got := v.pxFields(); got != " px_ch_miss=25/4 px_sf_miss=25/4 px_ck_none=25/4" {
		t.Fatalf("proxied: %q", got)
	}
	// the 8 direct lines only: the proxied line's cr = 1 is not the visitor's
	if got := v.connFields(); got != " conn_new=50/8 tls_rs=- noreuse=-" {
		t.Fatalf("the proxy's connection counted: %q", got)
	}
}
