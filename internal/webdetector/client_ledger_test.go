package webdetector

import (
	"encoding/json"
	"strconv"
	"strings"
	"testing"
	"time"
)

// withClientLedger swaps in a fresh ledger and captures its lines.
func withClientLedger(t *testing.T) (*clientLedgerT, *[]string) {
	t.Helper()
	prev, prevLine, prevRepeat := clientLedger, clientLedgerLine, clientRepeat
	clientLedger, clientRepeat = newClientLedger(), newClientRepeat()
	var lines []string
	clientLedgerLine = func(l string) { lines = append(lines, l) }
	ConfigureClientLedger(true)
	t.Cleanup(func() {
		clientLedger, clientLedgerLine, clientRepeat = prev, prevLine, prevRepeat
		ConfigureClientLedger(true)
	})
	return clientLedger, &lines
}

// A visit is written once, after clientLedgerIdle, with what it carried;
// an unknown reading is absent, never a zero.
func TestClientLedger_Visit(t *testing.T) {
	l, lines := withClientLedger(t)
	t0 := time.Date(2026, 12, 14, 20, 0, 0, 0, time.UTC)
	chrome := "mozilla/5.0 (windows nt 10.0; win64; x64) applewebkit/537.36 chrome/131.0.0.0 safari/537.36"
	page := LogRec{IP: "203.0.113.5", Method: "get", URI: "/shop?gclid=abc", Status: 200, UA: chrome,
		Ref: "https://www.google.com/", HdrKnown: true, Hdr: hdrTLS | hdrMode | hdrCHUA | hdrSite | hdrDest,
		CookiesKnown: true, Cookies: 0, TLSRTT: "900000/60000/9000/0", TCPFP: "64240_2-4-8-1-3_1460_7/64/d",
		JA4N: "t13d1516h2_8daaf6152771_cb7bf5808d99", QTP: "12_2334d4173f3b_0d9afe9b2f6b", TCPRTT: 61000, HdrOrder: 0x6cc0e47b, HdrOrderN: 9,
		Platform: 'l', AcceptLang: "el", Accept: 'h', H2: 0xabcdef01, H2Known: true}
	l.observe(page, "shop.gr", t0)
	asset := LogRec{IP: "203.0.113.5", Method: "get", URI: "/img/a.webp", Status: 200, UA: chrome}
	l.observe(asset, "shop.gr", t0.Add(time.Second))
	next := page
	next.URI, next.Ref, next.Cookies, next.TCPRTT = "/cart", "https://shop.gr/shop", 3, 40000
	next.TLSRTT, next.TCPFP = "", ""
	l.observe(next, "shop.gr", t0.Add(2*time.Second))
	// a bare client with nothing reported
	l.observe(LogRec{IP: "198.51.100.9", Method: "get", URI: "/", Status: 403, UA: chrome, UpstreamName: "cfm_challenge"}, "shop.gr", t0)
	l.observe(LogRec{IP: "198.51.100.9", Method: "get", URI: "/__cfm_challenge", Status: 200, UA: chrome}, "shop.gr", t0)

	l.flush(t0.Add(time.Minute), nil)
	if len(*lines) != 0 {
		t.Fatalf("written before idle: %q", *lines)
	}
	l.flush(t0.Add(2*time.Second+clientLedgerIdle), func(string) clientGeo { return clientGeo{cc: "GR", asn: 6799, asnName: "OTEnet S.A."} })
	if len(*lines) != 2 {
		t.Fatalf("lines: %q", *lines)
	}
	got := map[string]map[string]any{}
	for _, s := range *lines {
		var m map[string]any
		if err := json.Unmarshal([]byte(s), &m); err != nil {
			t.Fatalf("%q: %v", s, err)
		}
		got[m["ip"].(string)] = m
	}
	a := got["203.0.113.5"]
	want := map[string]any{"host": "shop.gr", "n": 3.0, "pages": 2.0, "assets": 1.0, "posts": 0.0, "st": "3/0/0/0",
		"chal": 0.0, "own": 0.0, "cc": "GR", "asn": 6799.0, "sf_n": 2.0, "sf_mode": 2.0, "sf_chua": 2.0,
		"ck_n": 2.0, "ck_any": true, "ck_max": 3.0, "relay_n": 1.0, "relay": 1.0, "syn_n": 1.0, "syn_mis": 1.0,
		"trt": 40000.0, "ho": "6cc0e47b", "hn": 9.0, "ref": "search", "click": true, "path": "/shop",
		"tcpfp": "64240_2-4-8-1-3_1460_7", "ja4n": "t13d1516h2_8daaf6152771_cb7bf5808d99",
		"qtp": "12_2334d4173f3b_0d9afe9b2f6b",
		// a Windows UA saying "Linux" on both pages; Accept text/html on both
		"pf": "l", "pf_n": 2.0, "pf_mis": 2.0, "al": "el", "ac_n": 2.0, "ac_html": 2.0, "h2": "abcdef01"}
	for k, v := range want {
		if a[k] != v {
			t.Errorf("%s = %v, want %v", k, a[k], v)
		}
	}
	b := got["198.51.100.9"]
	if b["chal"] != 1.0 || b["own"] != 1.0 || b["pages"] != 1.0 || b["st"] != "1/0/1/0" {
		t.Errorf("challenged client: %v", b)
	}
	for _, k := range []string{"sf_n", "ck_n", "relay_n", "syn_n", "ho", "trt", "ja4n", "qtp", "pf", "pf_n", "al", "ac_n", "h2"} {
		if _, ok := b[k]; ok {
			t.Errorf("not reported, yet %s=%v", k, b[k])
		}
	}
	if b["ref"] != "none" {
		t.Errorf("ref %v", b["ref"])
	}
	// written once
	l.flush(t0.Add(time.Hour), nil)
	if len(*lines) != 2 {
		t.Fatalf("written twice: %q", *lines)
	}
}

// The cap keeps no new visit and says so; the minute budget counts what it
// refused; the switch off books nothing; a visit older than
// clientLedgerMaxAge is written even while active.
func TestClientLedger_Bounds(t *testing.T) {
	l, lines := withClientLedger(t)
	t0 := time.Date(2026, 12, 14, 20, 0, 0, 0, time.UTC)
	l.open.Store(clientLedgerMax)
	l.observe(LogRec{IP: "203.0.113.7", Method: "get", URI: "/"}, "a.gr", t0)
	l.open.Store(0)
	l.flush(t0.Add(time.Second), nil)
	if len(*lines) != 1 || !strings.Contains((*lines)[0], `"capped_requests":1`) {
		t.Fatalf("cap: %q", *lines)
	}

	*lines = nil
	ConfigureClientLedger(false)
	l.observe(LogRec{IP: "203.0.113.8", Method: "get", URI: "/"}, "a.gr", t0)
	ConfigureClientLedger(true)
	if l.open.Load() != 0 {
		t.Fatal("switch off booked a visit")
	}

	for i := 0; i < int(clientLedgerMaxAge/time.Minute)+2; i++ { // active every minute
		l.observe(LogRec{IP: "203.0.113.9", Method: "get", URI: "/"}, "a.gr", t0.Add(time.Duration(i)*time.Minute))
	}
	l.flush(t0.Add(clientLedgerMaxAge+time.Minute), nil)
	if len(*lines) != 1 || !strings.Contains((*lines)[0], `"ip":"203.0.113.9"`) {
		t.Fatalf("max age: %q", *lines)
	}

	*lines = nil
	l2, _ := withClientLedger(t)
	clientLedgerLine = func(s string) { *lines = append(*lines, s) }
	for i := 0; i < clientLedgerPerMin+5; i++ { // spread over vhosts: under each vhost's cap
		l2.observe(LogRec{IP: "10.0." + strconv.Itoa(i/250) + "." + strconv.Itoa(i%250), Method: "get", URI: "/"}, "b"+strconv.Itoa(i%4)+".gr", t0)
	}
	now := t0.Add(clientLedgerIdle)
	l2.flush(now, nil)
	if len(*lines) != clientLedgerPerMin || l2.open.Load() != 0 {
		t.Fatalf("budget: %d lines, %d open", len(*lines), l2.open.Load())
	}
	// the refused minute is written at the next flush, with or without a
	// visit due
	l2.flush(now.Add(time.Minute), nil)
	if last := (*lines)[len(*lines)-1]; !strings.Contains(last, `"suppressed":5`) {
		t.Fatalf("suppressed: %q", last)
	}

	// one vhost over its cap: the others keep their visits, its overflow is
	// counted per vhost
	*lines = nil
	l3, _ := withClientLedger(t)
	clientLedgerLine = func(s string) { *lines = append(*lines, s) }
	for i := 0; i < clientLedgerPerHost+7; i++ {
		l3.observe(LogRec{IP: "10.1." + strconv.Itoa(i/250) + "." + strconv.Itoa(i%250), Method: "get", URI: "/"}, "flood.gr", t0)
	}
	l3.observe(LogRec{IP: "203.0.113.20", Method: "get", URI: "/"}, "quiet.gr", t0)
	if l3.open.Load() != clientLedgerPerHost+1 {
		t.Fatalf("open %d", l3.open.Load())
	}
	l3.flush(t0.Add(clientLedgerIdle), nil)
	var over, quiet bool
	for _, s := range *lines {
		over = over || (strings.Contains(s, `"host":"flood.gr"`) && strings.Contains(s, `"overflow_requests":7`))
		quiet = quiet || strings.Contains(s, `"ip":"203.0.113.20"`)
	}
	if !over || !quiet || len(l3.hostOpen) != 0 {
		t.Fatalf("per-vhost cap: over %v quiet %v open %v", over, quiet, l3.hostOpen)
	}
}

// One client rotating its Host header keeps clientLedgerPerClient visits
// and cannot fill the node: another client's visit is still kept.
func TestClientLedger_HostRotation(t *testing.T) {
	l, lines := withClientLedger(t)
	t0 := time.Date(2026, 12, 14, 20, 0, 0, 0, time.UTC)
	for i := 0; i < 500; i++ {
		l.observe(LogRec{IP: "2001:db8::" + strconv.Itoa(i%9+1), Method: "get", URI: "/"}, "h"+strconv.Itoa(i)+".gr", t0)
	}
	if l.open.Load() != clientLedgerPerClient {
		t.Fatalf("one /64 opened %d visits", l.open.Load())
	}
	l.observe(LogRec{IP: "203.0.113.40", Method: "get", URI: "/"}, "quiet.gr", t0)
	l.flush(t0.Add(clientLedgerIdle), nil)
	var quiet, capped bool
	for _, s := range *lines {
		quiet = quiet || strings.Contains(s, `"ip":"203.0.113.40"`)
		capped = capped || strings.Contains(s, `"client_capped_requests":484`)
	}
	if !quiet || !capped || len(l.clientOpen) != 0 || l.open.Load() != 0 {
		t.Fatalf("quiet %v capped %v open %v %d: %q", quiet, capped, l.clientOpen, l.open.Load(), *lines)
	}
	// a bypass-list crawler walking the node's vhosts is not held to it
	for i := 0; i < 20; i++ {
		l.observe(LogRec{IP: "66.249.66.1", Method: "get", URI: "/", Bypass: true}, "c"+strconv.Itoa(i)+".gr", t0)
	}
	if l.open.Load() != 20 {
		t.Fatalf("bypass client capped: %d open", l.open.Load())
	}
}

// ua_n counts the distinct UAs of a visit, to clientLedgerUAs.
func TestClientLedger_UAs(t *testing.T) {
	l, lines := withClientLedger(t)
	t0 := time.Date(2026, 12, 14, 20, 0, 0, 0, time.UTC)
	for i := 0; i < 12; i++ {
		l.observe(LogRec{IP: "203.0.113.30", Method: "get", URI: "/", UA: "ua" + strconv.Itoa(i%10)}, "a.gr", t0)
	}
	l.flush(t0.Add(clientLedgerIdle), nil)
	if len(*lines) != 1 || !strings.Contains((*lines)[0], `"ua_n":8`) || !strings.Contains((*lines)[0], `"ua":"ua0"`) {
		t.Fatalf("%q", *lines)
	}
}

func TestRefClassAndClickID(t *testing.T) {
	for ref, want := range map[string]string{"": "none", "-": "none", "https://shop.gr/x": "int",
		"https://www.google.gr/": "search", "https://l.facebook.com/l.php": "social", "https://other.gr/": "ext",
		"https://t.co/abc": "social", "https://x.com/u": "social", "https://www.dropbox.com/s": "ext",
		"https://market.co/x": "ext", "https://site.gr/google.html?q=google.": "ext", "https://google.com:443/": "search",
		"android-app://com.google.android.gm/": "mail", "https://mail.google.com/": "mail", "not a url": "ext"} {
		if got := refClass(ref, "shop.gr"); got != want {
			t.Errorf("%q: %s, want %s", ref, got, want)
		}
	}
	if !hasClickID("/p?fbclid=x") || hasClickID("/p?q=gclid") || hasClickID("/p") {
		t.Error("click id")
	}
}

func TestPfMismatch(t *testing.T) {
	for _, c := range []struct {
		os   string
		pf   byte
		want bool
	}{{"win", 'w', false}, {"win", 'l', true}, {"apple", 'i', false}, {"apple", 'm', false}, {"android", 'a', false},
		{"android", 'l', true}, {"linux", 'c', false}, {"linux", 'a', false}, {"", 'w', false}, {"win", 'o', false}, {"win", 0, false}} {
		if got := pfMismatch(c.os, c.pf); got != c.want {
			t.Errorf("%q %q: %v", c.os, c.pf, got)
		}
	}
}

// pf / al come from the first page that carried the hints (a HEAD or a
// fetch GET carries none), path and ref still from the visit's first page.
func TestClientLedger_HintsFromTheFirstPageCarryingThem(t *testing.T) {
	l, lines := withClientLedger(t)
	t0 := time.Date(2026, 12, 14, 20, 0, 0, 0, time.UTC)
	ua := "mozilla/5.0 (windows nt 10.0; win64; x64) applewebkit/537.36 chrome/131.0.0.0 safari/537.36"
	l.observe(LogRec{IP: "203.0.113.50", Method: "head", URI: "/first", Status: 200, UA: ua, Ref: "https://www.google.com/"}, "a.gr", t0)
	l.observe(LogRec{IP: "203.0.113.50", Method: "get", URI: "/second", Status: 200, UA: ua, Platform: 'w', AcceptLang: "el", Accept: 'h'}, "a.gr", t0)
	l.flush(t0.Add(clientLedgerIdle), nil)
	if len(*lines) != 1 {
		t.Fatalf("%q", *lines)
	}
	s := (*lines)[0]
	for _, want := range []string{`"pf":"w"`, `"pf_n":1`, `"pf_mis":0`, `"al":"el"`, `"path":"/first"`, `"ref":"search"`} {
		if !strings.Contains(s, want) {
			t.Errorf("no %s in %s", want, s)
		}
	}
}

// pre: the counts up to and including the first challenged request, never
// what came after the solve; absent on a visit never challenged.
func TestClientLedger_PreChallenge(t *testing.T) {
	l, lines := withClientLedger(t)
	t0 := time.Date(2026, 12, 14, 20, 0, 0, 0, time.UTC)
	ua := "mozilla/5.0 (windows nt 10.0; win64; x64) applewebkit/537.36 chrome/131.0.0.0 safari/537.36"
	ip := "203.0.113.60"
	l.observe(LogRec{IP: ip, Method: "get", URI: "/a", Status: 200, UA: ua, HdrKnown: true, Hdr: hdrTLS | hdrMode, CookiesKnown: true}, "a.gr", t0)
	// the challenge server answers the challenged request 302; its own
	// cookies count
	l.observe(LogRec{IP: ip, Method: "get", URI: "/b", Status: 302, UA: ua, UpstreamName: "cfm_challenge", HdrKnown: true, Hdr: hdrTLS | hdrMode, CookiesKnown: true, Cookies: 1}, "a.gr", t0.Add(time.Second))
	l.observe(LogRec{IP: ip, Method: "post", URI: "/__cfm_verify", Status: 303, UA: ua}, "a.gr", t0.Add(2*time.Second))
	for i := 0; i < 3; i++ { // after the solve: the site's cookies, assets
		l.observe(LogRec{IP: ip, Method: "get", URI: "/c", Status: 200, UA: ua, CookiesKnown: true, Cookies: 4, HdrKnown: true, Hdr: hdrTLS | hdrMode}, "a.gr", t0.Add(3*time.Second))
		l.observe(LogRec{IP: ip, Method: "get", URI: "/x.css", Status: 200, UA: ua}, "a.gr", t0.Add(3*time.Second))
	}
	l.observe(LogRec{IP: "203.0.113.61", Method: "get", URI: "/", Status: 200, UA: ua}, "a.gr", t0)
	l.flush(t0.Add(time.Minute+clientLedgerIdle), nil)
	if len(*lines) != 2 {
		t.Fatalf("%q", *lines)
	}
	var got map[string]any
	for _, s := range *lines {
		var m map[string]any
		_ = json.Unmarshal([]byte(s), &m)
		if m["ip"] == ip {
			got = m
		} else if _, ok := m["pre"]; ok {
			t.Errorf("an unchallenged visit has pre: %s", s)
		}
	}
	pre, ok := got["pre"].(map[string]any)
	if !ok {
		t.Fatalf("no pre: %v", got)
	}
	for k, want := range map[string]any{"n": 2.0, "pages": 2.0, "assets": 0.0, "sf_n": 2.0, "sf_mode": 2.0, "ck_n": 2.0, "ck_any": true, "ck_max": 1.0, "at": "2026-12-14T20:00:01Z"} {
		if pre[k] != want {
			t.Errorf("pre.%s = %v, want %v", k, pre[k], want)
		}
	}
	if got["ck_any"] != true || got["ck_max"] != 4.0 || got["assets"] != 3.0 || got["n"] != 9.0 {
		t.Errorf("the whole visit: %v", got)
	}
	for _, k := range []string{"relay_n", "syn_n", "pf_n", "ac_n", "pf", "al", "ja4n", "qtp"} {
		if _, ok := pre[k]; ok {
			t.Errorf("pre.%s written though not reported: %v", k, pre)
		}
	}

	// challenged at its first request, with no cookie and no header bits:
	// pre holds the counts, and no reading it never had
	*lines = nil
	l.observe(LogRec{IP: "203.0.113.62", Method: "get", URI: "/", Status: 302, UA: ua, UpstreamName: "cfm_challenge", CookiesKnown: true}, "a.gr", t0)
	// and one challenged at its first request WITH cookies and hints; what
	// it sends after the solve never reaches pre
	l.observe(LogRec{IP: "203.0.113.63", Method: "get", URI: "/", Status: 302, UA: ua, UpstreamName: "cfm_challenge",
		CookiesKnown: true, Cookies: 2, Platform: 'w', AcceptLang: "el", JA4N: "t13d1516h2_8daaf6152771_cb7bf5808d99",
		QTP: "12_2334d4173f3b_0d9afe9b2f6b"}, "a.gr", t0)
	l.observe(LogRec{IP: "203.0.113.63", Method: "get", URI: "/p", Status: 200, UA: ua,
		CookiesKnown: true, Cookies: 6, Platform: 'l', AcceptLang: "en", JA4N: "t13d1516h2_8daaf6152771_bc9a4605e104",
		QTP: "13_d8f8b118fe32_45d9b12ef9fb"}, "a.gr", t0.Add(time.Second))
	l.flush(t0.Add(time.Second+clientLedgerIdle), nil)
	byIP := map[string]map[string]any{}
	for _, s := range *lines {
		var m map[string]any
		if json.Unmarshal([]byte(s), &m) == nil {
			byIP[m["ip"].(string)] = m
		}
	}
	p2 := byIP["203.0.113.62"]["pre"].(map[string]any)
	if p2["n"] != 1.0 || p2["ck_n"] != 1.0 || p2["ck_any"] != false {
		t.Errorf("first-request challenge: %v", p2)
	}
	p3 := byIP["203.0.113.63"]["pre"].(map[string]any)
	for k, want := range map[string]any{"n": 1.0, "ck_any": true, "ck_max": 2.0, "pf": "w", "pf_n": 1.0, "al": "el",
		"ja4n": "t13d1516h2_8daaf6152771_cb7bf5808d99", "qtp": "12_2334d4173f3b_0d9afe9b2f6b"} {
		if p3[k] != want {
			t.Errorf("pre.%s = %v, want %v", k, p3[k], want)
		}
	}
	if byIP["203.0.113.63"]["ck_max"] != 6.0 || byIP["203.0.113.63"]["ja4n"] != "t13d1516h2_8daaf6152771_bc9a4605e104" ||
		byIP["203.0.113.63"]["qtp"] != "13_d8f8b118fe32_45d9b12ef9fb" {
		t.Errorf("the whole visit: %v", byIP["203.0.113.63"])
	}
	if _, ok := p2["sf_n"]; ok {
		t.Errorf("sf_n written though not reported: %v", p2)
	}
}
