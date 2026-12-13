package webdetector

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// ho / hn: 8 lower-case hex digits and a count 1..99, both or neither.
func TestParseIngestExt_HdrOrder(t *testing.T) {
	for _, c := range []struct {
		in string
		ho uint32
		n  uint8
	}{
		{`{"cr":3,"ho":"4e5d4a15","hn":5}`, 0x4e5d4a15, 5},
		{`{"hn":5,"ho":"0000000a"}`, 10, 5},
		{`{"ho":"4e5d4a15"}`, 0, 0},          // no count
		{`{"hn":5}`, 0, 0},                   // no hash
		{`{"ho":"4E5D4A15","hn":5}`, 0, 0},   // upper case: not the edge's
		{`{"ho":"4e5d4a1","hn":5}`, 0, 0},    // 7 digits
		{`{"ho":"4e5d4a15","hn":0}`, 0, 0},   // count out of range
		{`{"ho":"4e5d4a15","hn":100}`, 0, 0}, // count out of range
		{`{"ho":"zz5d4a15","hn":5}`, 0, 0},   // not hex
		{`{"ho":4,"hn":5}`, 0, 0},            // not a string
	} {
		x := parseIngestExt(c.in)
		if x.HdrOrder != c.ho || x.HdrOrderN != c.n {
			t.Errorf("%s: %x/%d, want %x/%d", c.in, x.HdrOrder, x.HdrOrderN, c.ho, c.n)
		}
	}
}

func TestHoFamily(t *testing.T) {
	for ua, want := range map[string]string{
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36":                         "chrome",
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131":                 "edge",
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 OPR/115":                 "opera",
		"Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 (KHTML, like Gecko) SamsungBrowser/26.0 Chrome/122.0 Mobile Safari":                   "samsung",
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0":                                                        "firefox",
		"Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1": "safari",
		"Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/131.0 Mobile/15E148 Safari/604.1":  "chrome",
		"curl/8.5.0": "other",
	} {
		if got := hoFamNames[hoFamily(ua)]; got != want {
			t.Errorf("%s: %s, want %s", ua, got, want)
		}
	}
}

// End to end: per client, its lowest address's order; a client whose
// order changed reads mixed; a single page request is not read for mix;
// bot UAs, bypass clients, assets and the challenge page are not booked.
func TestHdrOrderFields_EndToEnd(t *testing.T) {
	e := NewEngine(Config{Every: time.Second, Window: 2 * time.Minute, AbuseShadow: true, AbuseShadowRateOutlier: true})
	now := float64(time.Now().Unix())
	n := 0
	add := func(ip, ua, uri, bypass, obj string) {
		n++
		r, ok := parseSocketTSV(fmt.Sprintf("%.3f\t%s\tho.gr\tGET\t%s\tHTTP/2.0\t200\t10\t0.1\t0.1\t-\t%s\tcfm_apache\t%s\t-\t-\t%s", now+float64(n)*0.001, ip, uri, ua, bypass, obj))
		if !ok {
			t.Fatal("parse")
		}
		e.ingest(r, "raw")
	}
	chrome := "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
	ff := "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0"
	for i := 0; i < 4; i++ { // four Chrome visitors, one order, two pages each
		ip := fmt.Sprintf("10.1.0.%d", i+1)
		add(ip, chrome, "/", "0", `{"cr":1,"ho":"0000000a","hn":14}`)
		add(ip, chrome, "/shop", "0", `{"cr":2,"ho":"0000000a","hn":14}`)
	}
	add("10.2.0.1", ff, "/", "0", `{"cr":1,"ho":"0000000b","hn":12}`)     // one page only
	add("10.3.0.1", chrome, "/a", "0", `{"cr":1,"ho":"0000000c","hn":6}`) // a rotating tool
	add("10.3.0.1", chrome, "/b", "0", `{"cr":1,"ho":"0000000d","hn":7}`)
	add("10.4.0.1", "python-requests/2.31", "/", "0", `{"cr":1,"ho":"0000000e","hn":4}`) // a bot UA
	add("10.5.0.1", chrome, "/", "1", `{"cr":1,"ho":"0000000f","hn":9}`)                 // a bypass client
	add("10.6.0.1", chrome, "/s.css", "0", `{"cr":1,"ho":"00000010","hn":9}`)            // an asset
	add("10.7.0.1", chrome, challengePath+"?next=/", "0", `{"cr":1,"ho":"00000011","hn":9}`)
	addS := func(ip, uri string, status int, proto string) {
		n++
		r, ok := parseSocketTSV(fmt.Sprintf("%.3f\t%s\tho.gr\tGET\t%s\t%s\t%d\t10\t0.1\t0.1\t-\t%s\tcfm_apache\t0\t-\t-\t%s", now+float64(n)*0.001, ip, uri, proto, status, chrome, `{"cr":1,"ho":"0000000a","hn":14}`))
		if !ok {
			t.Fatal("parse")
		}
		e.ingest(r, "raw")
	}
	addS("10.8.0.1", "/missing", 404, "HTTP/2.0") // a 404: not booked
	addS("10.1.0.1", "/", 304, "HTTP/2.0")        // a revalidation: booked, same order
	addS("10.1.0.2", "/", 200, "HTTP/1.1")        // the same order over HTTP/1.1: a change of protocol
	v := e.vhostProfileShort("ho.gr")
	// clients: 4 Chrome (a), Firefox (b), the tool (c first) → 3 triples
	// over 6 clients; 5 with 2+ pages, 2 of them mixed (the tool, and the
	// Chrome whose order came over HTTP/1.1 once).
	if got, want := v.hoFields(), " ho_div=3/6 ho_mix=40/5"; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
	want := "[abuse-shadow] signal=hdr_order_sample host=ho.gr clients=6 top=chrome|h2|0000000a|14|4,chrome|h2|0000000c|6|1,firefox|h2|0000000b|12|1"
	if got := v.hoSampleLine("ho.gr"); got != want {
		t.Fatalf("got  %q\nwant %q", got, want)
	}
	if got := (*vhostShort)(nil).hoFields(); got != " ho_div=- ho_mix=-" {
		t.Fatalf("nil: %q", got)
	}
	small := &vhostShort{ipHO: map[string]hoTally{"10.0.0.1": {ho: 1, fam: hoFamChrome, proto: 2, n: 3, docs: 1}}}
	if l := small.hoSampleLine("x.gr"); l != "" {
		t.Fatalf("under hoSampleMinClients: %q", l)
	}
}

// One /64 client over two addresses that carry different orders reads as
// one mixed client.
func TestHoClients_IPv6Group(t *testing.T) {
	v := &vhostShort{ipHO: map[string]hoTally{
		"2001:db8:1:2::1": {ho: 1, fam: hoFamChrome, n: 3, docs: 1},
		"2001:db8:1:2::2": {ho: 2, fam: hoFamChrome, n: 3, docs: 1},
	}}
	if got := v.hoFields(); got != " ho_div=1/1 ho_mix=100/1" {
		t.Fatalf("%q", got)
	}
	if !strings.HasPrefix(hoFamNames[hoFamOther], "other") {
		t.Fatal("names")
	}
}
