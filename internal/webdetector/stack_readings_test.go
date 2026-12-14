package webdetector

import (
	"fmt"
	"testing"
	"time"
)

func TestRelayOf(t *testing.T) {
	cases := []struct {
		in           string
		relay, known bool
	}{
		{"4842/3953/1142/0", false, true},
		{"300434/250947/94254/0", false, true}, // a slow line: TLS ≈ TCP
		{"1303655/58289/9247/0", true, true},   // the farm through a relay
		{"180000/40000/2000/0", false, true},   // 2x and over but only 140 ms longer
		{"200000/40000/2000/0", true, true},    // 160 ms longer and 5x
		{"4842/-/-/-", false, false},
		{"garbage", false, false},
		{"5/0/0/0", false, false},
	}
	for _, c := range cases {
		r, k := relayOf(c.in)
		if r != c.relay || k != c.known {
			t.Errorf("%q: relay %v known %v", c.in, r, k)
		}
	}
}

func TestSynFamilyAndMismatch(t *testing.T) {
	cases := []struct{ tcp, want string }{
		{"64240_2-1-3-1-1-4_1452_8/123/d", "win"},
		{"65535_2-1-3-1-1-8-4-0-0_1460_6/54/d", "apple"},
		{"29200_2-4-8-1-3_1460_7/52/de", "linux"},
		{"1024_00_00_00/240/-", ""},
		{"65535_2-1-3-4-8_1460_6/250/-", ""}, // the mobile middlebox seen 12-13
	}
	for _, c := range cases {
		if got := synFamily(c.tcp); got != c.want {
			t.Errorf("%q: %q, want %q", c.tcp, got, c.want)
		}
	}
	for _, c := range []struct {
		ua, syn    string
		mis, known bool
	}{
		{"mozilla/5.0 (windows nt 10.0; win64; x64) chrome/131.0", "linux", true, true},
		{"mozilla/5.0 (windows nt 10.0; win64; x64) chrome/131.0", "win", false, true},
		{"mozilla/5.0 (iphone; cpu iphone os 17_0 like mac os x)", "linux", true, true}, // the 12-13 read: 1 125 farm passes, ~0 people with input
		{"mozilla/5.0 (iphone; cpu iphone os 17_0 like mac os x)", "apple", false, true},
		{"mozilla/5.0 (iphone; cpu iphone os 17_0 like mac os x)", "win", true, true},
		{"mozilla/5.0 (linux; android 14)", "linux", false, true},
		{"curl/8.0", "linux", false, false},
		{"microsoft office protocol discovery", "win", false, false}, // "cros" inside "microsoft"
		{"mozilla/5.0 (windows phone 10.0; android 6.0.1; microsoft; lumia 950)", "win", false, false},
		{"microsoft-webdav-miniredir/10.0.19045", "win", false, false},
		{"mozilla/5.0 (x11; cros x86_64 14541.0.0) chrome/120.0", "linux", false, true},
		{"mozilla/5.0 (x11; freebsd amd64) firefox/120.0", "apple", false, false},
		{"mozilla/5.0 (windows nt 10.0)", "", false, false},
	} {
		m, k := synMismatch(uaOSFamily(c.ua), c.syn)
		if m != c.mis || k != c.known {
			t.Errorf("%q over %q: mis %v known %v", c.ua, c.syn, m, k)
		}
	}
}

// End to end: the stack from the extension column to the vhost readings,
// booked once per connection.
func TestStackFields_EndToEnd(t *testing.T) {
	e := NewEngine(Config{Every: time.Second, Window: 2 * time.Minute, AbuseShadow: true, AbuseShadowRateOutlier: true})
	now := float64(time.Now().Unix())
	n := 0
	add := func(host, ip, ua, line string) {
		n++
		r, ok := parseSocketTSV(fmt.Sprintf("%.3f\t%s\t%s\tGET\t/p%d\tHTTP/2.0\t200\t10\t0.1\t0.1\t-\t%s\tcfm_apache\t0\t-\t-\t%s", now+float64(n)*0.001, ip, host, n, ua, line))
		if !ok {
			t.Fatalf("parse %q", line)
		}
		e.ingest(r, "raw")
	}
	win := "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0"
	j := "t13d1516h2_8daaf6152771_bc9a4605e104"
	// people.gr: 10 Windows browsers on Windows SYNs, direct, 3 requests on one connection.
	for i := 0; i < 10; i++ {
		ip := fmt.Sprintf("10.1.0.%d", i+1)
		add("people.gr", ip, win, `{"cr":1,"rs":0,"j":"`+j+`","rtt":"20000/15000/3000/0","tcp":"64240_2-1-3-1-1-4_1452_8/122/d"}`)
		add("people.gr", ip, win, `{"cr":2,"j":"`+j+`","rtt":"20000/15000/3000/0","tcp":"64240_2-1-3-1-1-4_1452_8/122/d"}`)
		add("people.gr", ip, win, `{"cr":3,"j":"`+j+`","rtt":"20000/15000/3000/0","tcp":"64240_2-1-3-1-1-4_1452_8/122/d"}`)
	}
	// farm.gr: 10 Windows UAs over Linux SYNs through a relay, a new connection each.
	for i := 0; i < 10; i++ {
		add("farm.gr", fmt.Sprintf("10.2.0.%d", i+1), win, `{"cr":1,"rs":0,"j":"`+j+`","rtt":"900000/60000/9000/0","tcp":"64240_2-4-8-1-3_1460_7/49/d"}`)
	}
	if got := e.vhostProfileShort("people.gr").stackFields(); got != " relay=0/10 syn_mis=0/10 ja4n_top=100/10" {
		t.Fatalf("people.gr: %q (once per connection: 10, not 30)", got)
	}
	if got := e.vhostProfileShort("farm.gr").stackFields(); got != " relay=100/10 syn_mis=100/10 ja4n_top=100/10" {
		t.Fatalf("farm.gr: %q", got)
	}
	// Without the stack: "-".
	add("old.gr", "10.3.0.1", win, `{"cr":1}`)
	if got := e.vhostProfileShort("old.gr").stackFields(); got != " relay=- syn_mis=- ja4n_top=-" {
		t.Fatalf("old.gr: %q", got)
	}
}

func TestParseIngestExt_Stack(t *testing.T) {
	x := parseIngestExt(`{"cr":1,"rs":1,"j":"t13d1516h2_8daaf6152771_bc9a4605e104","rtt":"4842/3953/1142/0","tcp":"64240_2-1-3-1-1-4_1452_8/123/d"}`)
	if x.ConnReq != 1 || x.TLSResumed != 1 || x.JA4N == "" || x.TLSRTT != "4842/3953/1142/0" || x.TCPFP != "64240_2-1-3-1-1-4_1452_8/123/d" {
		t.Fatalf("%+v", x)
	}
	// shapes are checked: a bad value reads as not reported
	x = parseIngestExt(`{"cr":1,"j":"x","rtt":"1/2/3","tcp":"64240_2_1452_8/123/q","rs":1}`)
	if x.ConnReq != 1 || x.TLSResumed != 1 || x.JA4N != "" || x.TLSRTT != "" || x.TCPFP != "" {
		t.Fatalf("bad shapes kept: %+v", x)
	}
	// qt: the QUIC transport parameters' fingerprint, shape-checked, on a
	// connection's first request only
	x = parseIngestExt(`{"cr":1,"j":"q13d0312h3_55b375c5d22e_32d9b2a5ac0e","qt":"12_2334d4173f3b_0d9afe9b2f6b"}`)
	if x.QTP != "12_2334d4173f3b_0d9afe9b2f6b" {
		t.Fatalf("qt not read: %+v", x)
	}
	// and through a whole socket line into the LogRec
	r, ok := parseSocketTSV("1765800000.000\t203.0.113.5\th3.gr\tGET\t/\tHTTP/3.0\t200\t10\t0.1\t0.1\t-\tMozilla/5.0 (Windows NT 10.0) Chrome/131.0\tcfm_apache\t0\t-\t-\t" +
		`{"cr":1,"j":"q13d0312h3_55b375c5d22e_32d9b2a5ac0e","qt":"12_2334d4173f3b_0d9afe9b2f6b"}`)
	if !ok || r.QTP != "12_2334d4173f3b_0d9afe9b2f6b" {
		t.Fatalf("socket line: ok=%v QTP=%q", ok, r.QTP)
	}
	x = parseIngestExt(`{"cr":2,"qt":"12_2334d4173f3b_0d9afe9b2f6b"}`)
	if x.QTP != "" {
		t.Fatalf("qt read on a reused connection: %+v", x)
	}
	for _, bad := range []string{"12_2334D4173F3B_0d9afe9b2f6b", "1_2334d4173f3b_0d9afe9b2f6b", "12_2334d4173f3b", "12_2334d4173f3b_0d9afe9b2f6b_"} {
		if x = parseIngestExt(`{"cr":1,"qt":"` + bad + `"}`); x.QTP != "" {
			t.Fatalf("%q accepted as qt", bad)
		}
	}
	x = parseIngestExt(`{"j":"t13d1516h2_8daaf6152771_bc9a4605e104}`)
	if x.JA4N != "" {
		t.Fatalf("an unterminated string read: %+v", x)
	}
}

// Per client, not per connection: one bot opening a new connection per
// request must not outweigh a site's people, who open one each (the first
// build read oikoshomeware.com at syn_mis 55 % with 5 % new connections).
func TestStackFields_PerClient(t *testing.T) {
	e := NewEngine(Config{Every: time.Second, Window: 2 * time.Minute, AbuseShadow: true, AbuseShadowRateOutlier: true})
	now := float64(time.Now().Unix())
	n := 0
	add := func(ip, ua, tcp string) {
		n++
		r, ok := parseSocketTSV(fmt.Sprintf("%.3f\t%s\tshop.gr\tGET\t/p%d\tHTTP/2.0\t200\t10\t0.1\t0.1\t-\t%s\tcfm_apache\t0\t-\t-\t%s", now+float64(n)*0.001, ip, n, ua,
			`{"cr":1,"rtt":"20000/15000/3000/0","tcp":"`+tcp+`"}`))
		if !ok {
			t.Fatal("parse")
		}
		e.ingest(r, "raw")
	}
	win := "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0"
	for i := 0; i < 10; i++ { // ten people, one connection each
		add(fmt.Sprintf("10.1.0.%d", i+1), win, "64240_2-1-3-1-1-4_1452_8/122/d")
	}
	for i := 0; i < 40; i++ { // one bot, forty connections
		add("10.9.9.9", win, "64240_2-4-8-1-3_1460_7/49/d")
	}
	if got := e.vhostProfileShort("shop.gr").stackFields(); got != " relay=0/11 syn_mis=9/11 ja4n_top=-" {
		t.Fatalf("%q: one bot is one client of eleven", got)
	}
}

// A client's connections over several buckets merge once (no double count
// on a second read), and a tie is not "more than half".
func TestStackFields_BucketsAndTie(t *testing.T) {
	e := NewEngine(Config{Every: time.Second, Window: 2 * time.Minute, AbuseShadow: true, AbuseShadowRateOutlier: true})
	base := float64(time.Now().Unix()) - 60
	add := func(at float64, rtt string) {
		r, ok := parseSocketTSV(fmt.Sprintf("%.3f\t10.7.0.1\ttie.gr\tGET\t/\tHTTP/2.0\t200\t10\t0.1\t0.1\t-\tMozilla/5.0 (Windows NT 10.0) Chrome/131.0\tcfm_apache\t0\t-\t-\t%s", at, `{"cr":1,"rtt":"`+rtt+`"}`))
		if !ok {
			t.Fatal("parse")
		}
		e.ingest(r, "raw")
	}
	add(base, "900000/60000/9000/0")    // relay
	add(base+20, "900000/60000/9000/0") // relay
	add(base+40, "20000/15000/3000/0")  // direct
	add(base+50, "20000/15000/3000/0")  // direct
	for i := 0; i < 2; i++ {
		if got := e.vhostProfileShort("tie.gr").stackFields(); got != " relay=0/1 syn_mis=- ja4n_top=-" {
			t.Fatalf("read %d: %q (2 of 4 is not more than half)", i, got)
		}
	}
	add(base+55, "900000/60000/9000/0")
	if got := e.vhostProfileShort("tie.gr").stackFields(); got != " relay=100/1 syn_mis=- ja4n_top=-" {
		t.Fatalf("3 of 5: %q", got)
	}
}

// The diagnostic sample names the mismatching addresses with their UA → SYN
// and TTL, whether they sent Sec-CH-UA and whether they read as a relay;
// nothing when no address mismatches.
func TestStackSampleLine(t *testing.T) {
	e := NewEngine(Config{Every: time.Second, Window: 2 * time.Minute, AbuseShadow: true, AbuseShadowRateOutlier: true})
	now := float64(time.Now().Unix())
	n := 0
	add := func(ip, ua, obj string) {
		n++
		r, ok := parseSocketTSV(fmt.Sprintf("%.3f\t%s\tsample.gr\tGET\t/p%d\tHTTP/2.0\t200\t10\t0.1\t0.1\t-\t%s\tcfm_apache\t0\t-\t-\t%s", now+float64(n)*0.001, ip, n, ua, obj))
		if !ok {
			t.Fatal("parse")
		}
		e.ingest(r, "raw")
	}
	win := "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0.0.0"
	add("10.1.0.1", win, `{"sf":31,"cr":1,"rtt":"20000/15000/3000/0","tcp":"64240_2-1-3-1-1-4_1452_8/122/d"}`) // matches
	add("10.2.0.1", win, `{"sf":31,"cr":1,"rtt":"900000/60000/9000/0","tcp":"64240_2-4-8-1-3_1460_7/49/d"}`)   // real Chrome on a Linux SYN, relay
	add("10.2.0.2", win, `{"sf":16,"cr":1,"tcp":"64240_2-4-8-1-3_1460_7/52/d"}`)                               // no CH, no rtt
	add("10.2.0.2", win, `{"sf":16,"cr":1,"tcp":"64240_2-4-8-1-3_1460_7/52/d"}`)                               // two mismatched connections: listed first
	got := e.stackSampleLine("sample.gr", e.vhostProfileShort("sample.gr"))
	want := "[abuse-shadow] signal=stack_sample host=sample.gr mis=2/3 sample=10.2.0.2|AS0|-|win>linux/52|ch0|relay-,10.2.0.1|AS0|-|win>linux/49|ch1|relay1"
	if got != want {
		t.Fatalf("got  %q\nwant %q", got, want)
	}
	if l := e.stackSampleLine("none.gr", nil); l != "" {
		t.Fatalf("nil window: %q", l)
	}
	if s := sampleToken("Hetzner Online GmbH, DE=x", 24); s != "Hetzner_Online_GmbH__DE_" {
		t.Fatalf("sampleToken: %q", s)
	}
}
