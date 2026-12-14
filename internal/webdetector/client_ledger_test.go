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
	prev, prevLine := clientLedger, clientLedgerLine
	clientLedger = newClientLedger()
	var lines []string
	clientLedgerLine = func(l string) { lines = append(lines, l) }
	ConfigureClientLedger(true)
	t.Cleanup(func() {
		clientLedger, clientLedgerLine = prev, prevLine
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
		JA4N: "t13d1516h2_8daaf6152771_cb7bf5808d99", TCPRTT: 61000, HdrOrder: 0x6cc0e47b, HdrOrderN: 9}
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
		"tcpfp": "64240_2-4-8-1-3_1460_7", "ja4n": "t13d1516h2_8daaf6152771_cb7bf5808d99"}
	for k, v := range want {
		if a[k] != v {
			t.Errorf("%s = %v, want %v", k, a[k], v)
		}
	}
	b := got["198.51.100.9"]
	if b["chal"] != 1.0 || b["own"] != 1.0 || b["pages"] != 1.0 || b["st"] != "1/0/1/0" {
		t.Errorf("challenged client: %v", b)
	}
	for _, k := range []string{"sf_n", "ck_n", "relay_n", "syn_n", "ho", "trt", "ja4n"} {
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
	if len(*lines) != 1 || !strings.Contains((*lines)[0], `"capped":1`) {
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
	for i := 0; i < clientLedgerPerMin+5; i++ {
		l2.observe(LogRec{IP: "10.0." + strconv.Itoa(i/250) + "." + strconv.Itoa(i%250), Method: "get", URI: "/"}, "b.gr", t0)
	}
	now := t0.Add(clientLedgerIdle)
	l2.flush(now, nil)
	if len(*lines) != clientLedgerPerMin || l2.open.Load() != 0 {
		t.Fatalf("budget: %d lines, %d open", len(*lines), l2.open.Load())
	}
	l2.observe(LogRec{IP: "10.9.9.9", Method: "get", URI: "/"}, "b.gr", now)
	l2.flush(now.Add(clientLedgerIdle), nil)
	last := (*lines)[len(*lines)-2:]
	if !strings.Contains(last[0], `"suppressed":5`) || !strings.Contains(last[1], `"ip":"10.9.9.9"`) {
		t.Fatalf("suppressed: %q", last)
	}
}

func TestRefClassAndClickID(t *testing.T) {
	for ref, want := range map[string]string{"": "none", "-": "none", "https://shop.gr/x": "int",
		"https://www.google.gr/": "search", "https://l.facebook.com/l.php": "social", "https://other.gr/": "ext"} {
		if got := refClass(ref, "shop.gr"); got != want {
			t.Errorf("%q: %s, want %s", ref, got, want)
		}
	}
	if !hasClickID("/p?fbclid=x") || hasClickID("/p?q=gclid") || hasClickID("/p") {
		t.Error("click id")
	}
}
