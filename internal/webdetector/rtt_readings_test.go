package webdetector

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"cfm/internal/enrich/mmdbtest"
)

// trt is read on a connection's first request only, in range.
func TestParseIngestExt_TCPRTT(t *testing.T) {
	for _, c := range []struct {
		in   string
		want uint32
	}{
		{`{"cr":1,"trt":15234}`, 15234},
		{`{"trt":15234,"cr":1}`, 15234}, // key order does not matter
		{`{"cr":2,"trt":15234}`, 0},     // a reused connection: not booked
		{`{"trt":15234}`, 0},            // no cr: not a first request
		{`{"cr":1,"trt":0}`, 0},
		{`{"cr":1,"trt":60000001}`, 0},
		{`{"cr":1,"trt":-5}`, 0},
		{`{"cr":1,"trt":"15234"}`, 0},
	} {
		if got := parseIngestExt(c.in).TCPRTT; got != c.want {
			t.Errorf("%s: %d, want %d", c.in, got, c.want)
		}
	}
}

// Each country's median from the window's own clients; a client far over
// its country's median reads odd; countries under rttOddMin are not read
// for odd, under rttCCMin not listed.
func TestRTTRead(t *testing.T) {
	v := &vhostShort{ipRTT: map[string]uint32{}}
	cc := map[string]string{}
	add := func(ip, c string, ms uint32) {
		v.ipRTT[ip] = ms * 1000
		cc[ip] = c
	}
	for i, ms := range []uint32{10, 12, 14, 16, 18, 20} {
		add(fmt.Sprintf("10.1.0.%d", i+1), "GR", ms)
	}
	add("10.1.1.1", "GR", 200) // "GR" in the database, 200 ms away
	add("10.1.1.2", "GR", 45)  // over 3× but within the 50 ms margin: not odd
	for i := 0; i < 3; i++ {
		add(fmt.Sprintf("10.2.0.%d", i+1), "DE", 40)
	}
	add("10.3.0.1", "US", 130)
	add("10.4.0.1", "", 5) // no country
	// One /64 client over two addresses: its lowest address gives the
	// country, its lowest RTT (9 ms) stands for it.
	add("2001:db8:1:2::1", "GR", 11)
	v.ipRTT["2001:db8:1:2::2"] = 9_000
	got := v.rttRead(func(ip string) string { return cc[ip] })
	// GR: 10 12 14 16 18 20 45 200 and the /64 at 9 → median 16; odd 200 only.
	if want := " rtt_cc=GR:16/9,DE:40/3 rtt_odd=11/9"; got != want {
		t.Fatalf("got  %q\nwant %q", got, want)
	}
	if got := (&vhostShort{}).rttRead(func(string) string { return "GR" }); got != " rtt_cc=- rtt_odd=-" {
		t.Fatalf("empty: %q", got)
	}
	var e Engine
	if got := e.rttFields(v); got != rttNone {
		t.Fatalf("no enricher: %q", got)
	}
}

// End to end through the socket line: the lowest RTT per client over its
// connections; reused connections, bot UAs and bypass clients are not
// booked.
func TestRTTFields_EndToEnd(t *testing.T) {
	dir := t.TempDir()
	mmdbtest.Write(t, dir, "GeoLite2-City.mmdb", mmdbtest.Build("GeoLite2-City", mmdbtest.CityRecord("GR", "Greece", "")), time.Now().Add(-time.Hour))
	e := NewEngine(Config{Every: time.Second, Window: 2 * time.Minute, AbuseShadow: true, AbuseShadowRateOutlier: true, UseEnrich: true, EnrichDirs: []string{dir}})
	if e.enr == nil {
		t.Fatal("no enricher")
	}
	t.Cleanup(e.enr.Close)
	now := float64(time.Now().Unix())
	n := 0
	add := func(ip, ua, bypass, obj string) {
		n++
		r, ok := parseSocketTSV(fmt.Sprintf("%.3f\t%s\trtt.gr\tGET\t/p%d\tHTTP/2.0\t200\t10\t0.1\t0.1\t-\t%s\tcfm_apache\t%s\t-\t-\t%s", now+float64(n)*0.001, ip, n, ua, bypass, obj))
		if !ok {
			t.Fatal("parse")
		}
		e.ingest(r, "raw")
	}
	br := "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0.0.0"
	for i := 0; i < 5; i++ {
		ip := fmt.Sprintf("10.1.0.%d", i+1)
		add(ip, br, "0", `{"cr":1,"trt":30000}`)
		add(ip, br, "0", `{"cr":1,"trt":12000}`) // its lowest
		add(ip, br, "0", `{"cr":2,"trt":1000}`)  // a reused connection: no trt booked
	}
	add("10.2.0.1", br, "0", `{"cr":1,"trt":250000}`) // the far one: lowest 240 ms
	add("10.2.0.1", br, "0", `{"cr":1,"trt":240000}`)
	add("10.5.0.1", "Googlebot/2.1", "0", `{"cr":1,"trt":900000}`) // a bot UA
	add("10.6.0.1", br, "1", `{"cr":1,"trt":900000}`)              // a bypass client
	got := e.rttFields(e.vhostProfileShort("rtt.gr"))
	if want := " rtt_cc=GR:12/6 rtt_odd=17/6"; got != want {
		t.Fatalf("got  %q\nwant %q", got, want)
	}
	if !strings.HasPrefix(rttNone, " rtt_cc=") {
		t.Fatal("rttNone")
	}
}

// Over rttClientsMax clients the sample is by hash, every client weighing
// the same: never by address order (here the far clients sort first: by
// address 250 of them and 150 near ones would fill the 400 and the median
// would read 200 ms).
func TestRTTRead_SampleByHash(t *testing.T) {
	prev := setSegSampleSeedForTest(7)
	t.Cleanup(func() { setSegSampleSeedForTest(prev) })
	v := &vhostShort{ipRTT: map[string]uint32{}}
	for i := 0; i < 250; i++ {
		v.ipRTT[fmt.Sprintf("1.0.%d.%d", i/200, i%200)] = 200_000
	}
	for i := 0; i < 350; i++ {
		v.ipRTT[fmt.Sprintf("9.0.%d.%d", i/200, i%200)] = 15_000
	}
	got := v.rttRead(func(string) string { return "GR" })
	if !strings.HasPrefix(got, " rtt_cc=GR:15/400 ") {
		t.Fatalf("%q: want a 400-client sample with the near median", got)
	}
}
