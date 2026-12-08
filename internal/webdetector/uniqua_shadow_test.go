package webdetector

import (
	"cfm/internal/proxyipfilter"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	core "cfm/internal/detectors/core"
)

// uniqUAEngine is an Engine with CHALLENGE_UNIQUA at bar 12 in the given
// mode, a challenge store and a history store (the seams a challenge
// writes through), and its would_challenge lines captured.
func uniqUAEngine(t *testing.T, mode string) (*Engine, *[]string) {
	t.Helper()
	hs, err := NewHistoryStore(filepath.Join(t.TempDir(), "history.sqlite"), 30, time.Hour, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(hs.Close)
	e := NewEngine(Config{Every: time.Second, Window: 2 * time.Minute, ChallengeLog: true, ChallengeNotify: true,
		ChallengeIPUniqUAMin: 12, ChallengeIPUniqUATTL: 20 * time.Minute, ChallengeIPUniqUACap: 64, ChallengeIPUniqUAMode: mode})
	e.history = hs
	e.chalAPI = NewChallengeAPIStore(100)
	var lines []string
	orig := uniqUAWouldLog
	uniqUAWouldLog = func(l string) { lines = append(lines, l) }
	t.Cleanup(func() { uniqUAWouldLog = orig })
	return e, &lines
}

// churn sends n distinct UAs from ip, alternating two hosts; every third
// one an impossible UA (an iPhone claiming desktop Chrome).
func churn(e *Engine, ip string, n int, uaOf func(i int) string) {
	t0 := float64(time.Now().Add(-30 * time.Second).Unix())
	for i := 0; i < n; i++ {
		host := "shop.example.gr"
		if i%2 == 1 {
			host = "news.example.gr"
		}
		e.ingest(LogRec{TS: t0 + float64(i)*0.1, IP: ip, Host: host, Method: "get", URI: "/p", Status: 200, UA: uaOf(i)}, "raw")
	}
}

func farmUA(i int) string {
	if i%3 == 0 {
		return fmt.Sprintf("mozilla/5.0 (iphone; cpu iphone os 17_%d like mac os x) applewebkit/605.1.15 (khtml, like gecko) chrome/131.0.%d.0 mobile safari/604.1", i, i)
	}
	return fmt.Sprintf("mozilla/5.0 (windows nt 10.0; win64; x64) applewebkit/537.36 (khtml, like gecko) chrome/131.0.%d.%d safari/537.36", i, 1000+i)
}

func drainUniqUA(e *Engine, at time.Time) []core.Alert {
	out := make(chan core.Alert, 256)
	e.emitIPChallenges(at, out)
	close(out)
	var got []core.Alert
	for a := range out {
		if a.Extra["rule"] == "CHALLENGE_UNIQUA" {
			got = append(got, a)
		}
	}
	return got
}

// Log mode (the default): one would_challenge line per client per TTL, and
// no challenge: no alert, no store entry, no history row, no shared emit
// cooldown. The bar is respected.
func TestUniqUA_LogOnly(t *testing.T) {
	for _, mode := range []string{"", "log", "LOG", "garbage"} { // everything but enforce is log
		e, lines := uniqUAEngine(t, mode)
		churn(e, "203.0.113.5", 15, farmUA)
		churn(e, "203.0.113.6", 11, farmUA) // under the bar
		now := time.Now()
		if a := drainUniqUA(e, now); len(a) != 0 {
			t.Fatalf("mode %q: %d alerts", mode, len(a))
		}
		drainUniqUA(e, now.Add(time.Minute)) // within the TTL: no second line
		if len(*lines) != 1 {
			t.Fatalf("mode %q: lines %v", mode, *lines)
		}
		l := (*lines)[0]
		// host=: the busiest host (8 of the 15 requests), though no 4xx /
		// POST / no-UA path wrote the client's last context.
		for _, want := range []string{"[challenge] would_challenge rule=CHALLENGE_UNIQUA ip=203.0.113.5 client=203.0.113.5 host=shop.example.gr ",
			" uniq=15 bar=12 hosts=2 resolved=15 mobile_only=0 impossible_ua=5 asn=- ignored=0 allowed=0 excluded=0 host_bypass=0 ttl=20m0s"} {
			if !strings.Contains(l, want) {
				t.Fatalf("mode %q: line %q lacks %q", mode, l, want)
			}
		}
		if _, ok := e.chalAPI.GetIP("203.0.113.5"); ok {
			t.Fatalf("mode %q: a store entry", mode)
		}
		if rows, _ := e.history.QueryEvents("", "203.0.113.5", "challenge_issued", 10); len(rows) != 0 {
			t.Fatalf("mode %q: history rows %+v", mode, rows)
		}
		e.emitMu.Lock()
		_, cooled := e.ipLastChalEmit["203.0.113.5"]
		e.emitMu.Unlock()
		if cooled {
			t.Fatalf("mode %q: the shared emit cooldown was written", mode)
		}
		// Past the TTL: the next line.
		drainUniqUA(e, now.Add(21*time.Minute))
		if len(*lines) != 2 {
			t.Fatalf("mode %q: after the TTL %d lines", mode, len(*lines))
		}
	}
}

// The first pass sums per client, not per address: an IPv6 client whose
// addresses each stay under the bar (4 addresses x 3 UAs) is over it as a
// client (12), in log mode and in enforce.
func TestUniqUA_FirstPassGroupsIPv6Clients(t *testing.T) {
	for _, mode := range []string{"log", "enforce"} {
		e, lines := uniqUAEngine(t, mode)
		t0 := float64(time.Now().Add(-30 * time.Second).Unix())
		for a := 0; a < 4; a++ {
			for u := 0; u < 3; u++ {
				e.ingest(LogRec{TS: t0 + float64(a*3+u)*0.1, IP: fmt.Sprintf("2001:db8:7:1::%x", a+1), Host: "shop.example.gr",
					Method: "get", URI: "/p", Status: 200, UA: farmUA(a*3 + u)}, "raw")
			}
		}
		// Another client with the same per-address counts but its own /64s:
		// never over the bar.
		for a := 0; a < 4; a++ {
			for u := 0; u < 3; u++ {
				e.ingest(LogRec{TS: t0 + float64(a*3+u)*0.1, IP: fmt.Sprintf("2001:db8:8:%x::1", a+1), Host: "shop.example.gr",
					Method: "get", URI: "/p", Status: 200, UA: farmUA(a*3 + u)}, "raw")
			}
		}
		alerts := drainUniqUA(e, time.Now())
		switch mode {
		case "log":
			if len(alerts) != 0 || len(*lines) != 1 || !strings.Contains((*lines)[0], " client=2001:db8:7:1::/64 ") ||
				!strings.Contains((*lines)[0], " uniq=12 ") {
				t.Fatalf("log: alerts %d, lines %v", len(alerts), *lines)
			}
		case "enforce":
			got := map[string]bool{}
			for _, a := range alerts {
				got[a.Key] = true
				if strings.HasPrefix(a.Key, "2001:db8:8:") {
					t.Fatalf("a client under the bar challenged: %s", a.Key)
				}
			}
			if len(got) != 4 || len(*lines) != 0 {
				t.Fatalf("enforce: challenged %v, lines %v", got, *lines)
			}
		}
	}
}

// CHALLENGE_LOG off: nothing written, nothing remembered.
func TestUniqUA_LogOffWritesNothing(t *testing.T) {
	e, lines := uniqUAEngine(t, "log")
	e.cfg.ChallengeLog = false
	churn(e, "203.0.113.5", 15, farmUA)
	drainUniqUA(e, time.Now())
	if len(*lines) != 0 || len(e.uniqUAWould) != 0 {
		t.Fatalf("lines %v, remembered %d", *lines, len(e.uniqUAWould))
	}
}

// enforce is the original challenge path (not used on the fleet yet).
func TestUniqUA_EnforceChallenges(t *testing.T) {
	e, lines := uniqUAEngine(t, "enforce")
	churn(e, "203.0.113.5", 15, farmUA)
	if a := drainUniqUA(e, time.Now()); len(a) != 1 || len(*lines) != 0 {
		t.Fatalf("alerts %d, lines %v", len(a), *lines)
	}
	if _, ok := e.chalAPI.GetIP("203.0.113.5"); !ok {
		t.Fatal("enforce recorded no challenge")
	}
}

// A carrier NAT's shape: every UA a mobile browser.
func TestUniqUA_MobileOnly(t *testing.T) {
	e, lines := uniqUAEngine(t, "log")
	churn(e, "203.0.113.9", 13, func(i int) string {
		if i%2 == 0 {
			return fmt.Sprintf("mozilla/5.0 (linux; android 14; sm-a%d5f) applewebkit/537.36 (khtml, like gecko) chrome/131.0.0.0 mobile safari/537.36", i)
		}
		return fmt.Sprintf("mozilla/5.0 (iphone; cpu iphone os 18_%d like mac os x) applewebkit/605.1.15 (khtml, like gecko) version/18.%d mobile/15e148 safari/604.1", i, i)
	})
	drainUniqUA(e, time.Now())
	if len(*lines) != 1 || !strings.Contains((*lines)[0], " mobile_only=1 impossible_ua=0 ") {
		t.Fatalf("lines %v", *lines)
	}
}

// The impossible-UA rules on fixtures (lowercased, as the windows hold
// them), and the mobile tell.
func TestUAImpossibleLower(t *testing.T) {
	for _, c := range []struct {
		ua         string
		impossible bool
		mobile     bool
	}{
		// Real shapes: possible.
		{"mozilla/5.0 (iphone; cpu iphone os 17_5 like mac os x) applewebkit/605.1.15 (khtml, like gecko) version/17.5 mobile/15e148 safari/604.1", false, true},
		{"mozilla/5.0 (iphone; cpu iphone os 17_5 like mac os x) applewebkit/605.1.15 (khtml, like gecko) crios/131.0.6778.73 mobile/15e148 safari/604.1", false, true},
		{"mozilla/5.0 (iphone; cpu iphone os 17_5 like mac os x) applewebkit/605.1.15 (khtml, like gecko) fxios/132.0 mobile/15e148 safari/605.1.15", false, true},
		{"mozilla/5.0 (iphone; cpu iphone os 17_5 like mac os x) applewebkit/605.1.15 (khtml, like gecko) version/17.0 edgios/131.2903.79 mobile/15e148 safari/605.1.15", false, true},
		{"mozilla/5.0 (linux; android 14; pixel 8) applewebkit/537.36 (khtml, like gecko) chrome/131.0.0.0 mobile safari/537.36 edga/131.0.2903.70", false, true},
		{"mozilla/5.0 (linux; android 14; rv:132.0) gecko/132.0 firefox/132.0", false, true},
		{"mozilla/5.0 (windows nt 10.0; win64; x64) applewebkit/537.36 (khtml, like gecko) chrome/131.0.0.0 safari/537.36 edg/131.0.0.0", false, false},
		{"mozilla/5.0 (windows nt 10.0; win64; x64; rv:133.0) gecko/20100101 firefox/133.0", false, false},
		{"mozilla/5.0 (macintosh; intel mac os x 10_15_7) applewebkit/605.1.15 (khtml, like gecko) version/18.1 safari/605.1.15", false, false},
		{"mozilla/5.0 (windows; u; windows nt 6.1; en-us) applewebkit/534.57.2 (khtml, like gecko) version/5.1.7 safari/534.57.2", false, false}, // the last Safari for Windows
		{"mozilla/5.0 (windows phone 10.0; android 6.0.1; microsoft; lumia 950) applewebkit/537.36 (khtml, like gecko) chrome/52.0.2743.116 mobile safari/537.36 edge/15.15063", false, true},
		{"mozilla/5.0 (compatible; googlebot/2.1; +http://www.google.com/bot.html)", false, false},
		// Impossible pairs.
		{"mozilla/5.0 (iphone; cpu iphone os 17_5 like mac os x) applewebkit/605.1.15 (khtml, like gecko) chrome/131.0.0.0 mobile safari/604.1", true, true},
		{"mozilla/5.0 (ipad; cpu os 17_5 like mac os x) gecko/20100101 firefox/133.0", true, true},
		{"mozilla/5.0 (iphone; cpu iphone os 17_5 like mac os x) applewebkit/605.1.15 (khtml, like gecko) mobile/15e148 edg/131.0.0.0", true, true},
		{"mozilla/5.0 (iphone; cpu iphone os 17_5 like mac os x) applewebkit/537.36 (khtml, like gecko) mobile/15e148", true, true},
		{"mozilla/5.0 (linux; android 14; pixel 8) applewebkit/537.36 (khtml, like gecko) chrome/131.0.0.0 mobile safari/537.36 edg/131.0.0.0", true, true},
		{"mozilla/5.0 (windows nt 10.0; android 13) applewebkit/537.36 (khtml, like gecko) chrome/131.0.0.0 safari/537.36", true, true},
		{"mozilla/5.0 (windows nt 10.0; win64; x64) applewebkit/605.1.15 (khtml, like gecko) version/17.4 safari/605.1.15", true, false},
	} {
		if got := uaImpossibleLower(c.ua); got != c.impossible {
			t.Errorf("impossible(%q) = %v", c.ua, got)
		}
		if got := uaMobileBrowserLower(c.ua); got != c.mobile {
			t.Errorf("mobile(%q) = %v", c.ua, got)
		}
	}
}

// The churn map's caps: CAP hashes an address, maxUAIPsPerBucket addresses
// a bucket, one entry per distinct UA.
func TestNoteUniqUA_Caps(t *testing.T) {
	var b bucketSW
	for i := 0; i < 100; i++ {
		noteUniqUA(&b, "203.0.113.1", uint64(i+1), 64)
		noteUniqUA(&b, "203.0.113.1", uint64(i+1), 64) // the same again
	}
	if len(b.ipsUniqUA["203.0.113.1"]) != 64 {
		t.Fatalf("%d hashes kept", len(b.ipsUniqUA["203.0.113.1"]))
	}
	for i := 0; i < maxUAIPsPerBucket+10; i++ {
		noteUniqUA(&b, fmt.Sprintf("10.%d.%d.%d", i>>16, (i>>8)&255, i&255), 7, 64)
	}
	if len(b.ipsUniqUA) != maxUAIPsPerBucket {
		t.Fatalf("%d addresses kept", len(b.ipsUniqUA))
	}
}

// #1973's shadow UA kind reads its own map: with the churn rule's map now
// filled (CHALLENGE_UNIQUA_MIN > 0) it reads exactly the same.
func TestShadowUAKind_UnchangedByUniqUA(t *testing.T) {
	read := func(min int) (map[string]uint64, bool) {
		e := NewEngine(Config{Every: time.Second, Window: 2 * time.Minute, AbuseShadow: true, ChallengeIPUniqUAMin: min})
		churn(e, "203.0.113.5", 3, farmUA)
		e.ingest(LogRec{TS: float64(time.Now().Unix()), IP: "203.0.113.7", Host: "shop.example.gr", Method: "get", URI: "/", Status: 200, UA: "mozilla/5.0 one"}, "raw")
		e.mu.RLock()
		churnKept := false
		for _, hs := range e.hosts {
			for _, b := range hs.buckets {
				churnKept = churnKept || b.ipsUniqUA != nil
			}
		}
		e.mu.RUnlock()
		v := e.vhostProfileShortTarget("shop.example.gr")
		return v.ipUA, churnKept
	}
	off, keptOff := read(0)
	on, keptOn := read(12)
	if keptOff || !keptOn {
		t.Fatalf("churn map kept: off=%v on=%v", keptOff, keptOn)
	}
	if fmt.Sprint(off) != fmt.Sprint(on) || on["203.0.113.7"] != hash64("mozilla/5.0 one") {
		t.Fatalf("the shadow UA kind changed: %v vs %v", off, on)
	}
}

// CHALLENGE_MALFORMED is gone: no code path left in the package.
func TestMalformedRuleRetired(t *testing.T) {
	files, _ := filepath.Glob("*.go")
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, gone := range []string{"ipsMalformed", "ChallengeIPMalformed", `"CHALLENGE_MALFORMED"`} {
			if strings.Contains(string(src), gone) {
				t.Errorf("%s still holds %s", f, gone)
			}
		}
	}
}

// The ingest cost of the churn map (CHALLENGE_UNIQUA_MIN > 0) against none.
func benchmarkIngestChurn(b *testing.B, min int) {
	e := NewEngine(Config{Every: 5 * time.Second, Window: 2 * time.Minute, AbuseShadow: true, ChallengeIPUniqUAMin: min})
	now := float64(time.Now().Unix())
	recs := make([]LogRec, 2000)
	for i := range recs {
		recs[i] = LogRec{TS: now, IP: fmt.Sprintf("10.1.%d.%d", i/250, i%250+1), Host: "bench.gr", Method: "get", URI: "/p",
			Proto: "http/2.0", UA: fmt.Sprintf("mozilla/5.0 chrome/%d", i%40), Status: 200}
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		e.ingest(recs[i%len(recs)], "raw")
	}
}

func BenchmarkIngestChurnOn(b *testing.B)  { benchmarkIngestChurn(b, 12) }
func BenchmarkIngestChurnOff(b *testing.B) { benchmarkIngestChurn(b, 0) }

func BenchmarkNoteUniqUA(b *testing.B) {
	var bk bucketSW
	ips := make([]string, 2000)
	for i := range ips {
		ips[i] = fmt.Sprintf("10.1.%d.%d", i/250, i%250+1)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		noteUniqUA(&bk, ips[i%len(ips)], uint64(i%3+1), 64)
	}
}

// The per-tick cost of the UA-churn section: 20 000 one-UA addresses over
// 50 hosts, none over the bar, each seen in `spread` buckets of the window
// (EVERY 2 s, WINDOW 2 m: 60 buckets), at the live bar of 8.
func benchmarkEmitUniqUA(b *testing.B, min, spread int, mode string) {
	e := NewEngine(Config{Every: 2 * time.Second, Window: 2 * time.Minute, AbuseShadow: true, ChallengeLog: true,
		ChallengeIPUniqUAMin: min, ChallengeIPUniqUACap: 64, ChallengeIPUniqUAMode: mode})
	orig := uniqUAWouldLog
	uniqUAWouldLog = func(string) {}
	b.Cleanup(func() { uniqUAWouldLog = orig })
	now := float64(time.Now().Unix())
	for s := 0; s < spread; s++ {
		for i := 0; i < 20000; i++ {
			e.ingest(LogRec{TS: now - 100 + float64(s)*100/float64(spread) + float64(i%7)*0.01,
				IP: fmt.Sprintf("198.%d.%d.%d", 18+(i>>16), (i>>8)&255, (i&255)+1), Host: fmt.Sprintf("h%d.gr", i%50),
				Method: "get", URI: "/p", Proto: "http/2.0", UA: fmt.Sprintf("mozilla/5.0 chrome/%d", i%40), Status: 200}, "raw")
		}
	}
	b.ReportAllocs()
	b.ResetTimer()
	// One tick per EVERY (2 s): log mode's 30 s cadence (uniqUALogEvery)
	// amortises its runs over the ticks in between.
	at := time.Now()
	for i := 0; i < b.N; i++ {
		out := make(chan core.Alert, 1024)
		e.emitIPChallenges(at, out)
		at = at.Add(2 * time.Second)
	}
}

func BenchmarkEmitUniqUALog1(b *testing.B)      { benchmarkEmitUniqUA(b, 8, 1, "log") }
func BenchmarkEmitUniqUALog12(b *testing.B)     { benchmarkEmitUniqUA(b, 8, 12, "log") }
func BenchmarkEmitUniqUALog60(b *testing.B)     { benchmarkEmitUniqUA(b, 8, 60, "log") }
func BenchmarkEmitUniqUAEnforce1(b *testing.B)  { benchmarkEmitUniqUA(b, 8, 1, "enforce") }
func BenchmarkEmitUniqUAEnforce12(b *testing.B) { benchmarkEmitUniqUA(b, 8, 12, "enforce") }
func BenchmarkEmitUniqUAEnforce60(b *testing.B) { benchmarkEmitUniqUA(b, 8, 60, "enforce") }
func BenchmarkEmitUniqUAOff12(b *testing.B)     { benchmarkEmitUniqUA(b, 0, 12, "log") }

// Log mode runs the section at most once per uniqUALogEvery: a client that
// crosses the bar between runs is written at the next run, not before;
// enforce runs every tick.
func TestUniqUA_LogCadence(t *testing.T) {
	keys := func(as []core.Alert) map[string]bool {
		m := map[string]bool{}
		for _, a := range as {
			m[a.Key] = true
		}
		return m
	}
	// Log: the second client waits for the next run.
	e, lines := uniqUAEngine(t, "log")
	now := time.Now()
	churn(e, "203.0.113.5", 15, farmUA)
	drainUniqUA(e, now)
	churn(e, "203.0.113.6", 15, farmUA)
	drainUniqUA(e, now.Add(10*time.Second))
	mid := len(*lines)
	drainUniqUA(e, now.Add(31*time.Second))
	if mid != 1 || len(*lines) != 2 || !strings.Contains((*lines)[1], " ip=203.0.113.6 ") {
		t.Fatalf("log: %d line(s) at +10 s (want 1: skipped), lines %v", mid, *lines)
	}
	// Enforce: every tick.
	e, _ = uniqUAEngine(t, "enforce")
	churn(e, "203.0.113.5", 15, farmUA)
	if !keys(drainUniqUA(e, now))["203.0.113.5"] {
		t.Fatal("enforce: first tick")
	}
	churn(e, "203.0.113.6", 15, farmUA)
	if !keys(drainUniqUA(e, now.Add(10*time.Second)))["203.0.113.6"] {
		t.Fatal("enforce: the second client not challenged at +10 s")
	}
}

// The first pass counts DISTINCT UAs per address, exactly up to the bar.
func TestUADistinctUpTo(t *testing.T) {
	var d uaDistinctUpTo
	for i := 0; i < 60; i++ {
		d.add(7, 8) // one UA in 60 buckets: one
	}
	if d.n != 1 || d.more != nil {
		t.Fatalf("one UA: %+v", d)
	}
	for h := uint64(1); h <= 20; h++ {
		d.add(h, 8)
		d.add(h, 8)
	}
	if d.n != 8 || len(d.more) != 7 {
		t.Fatalf("capped at the bar: n=%d more=%d", d.n, len(d.more))
	}
}

// The first pass never skips a client the full aggregation flags: the
// enforce alerts equal the expected set over shapes that stress the bound
// (an IPv6 /64 split over addresses and hosts, an address repeating one UA
// over many buckets, the CAP truncating an address's set, the same IPv4
// seen plain and IPv4-mapped).
func TestUniqUA_FirstPassNeverSkips(t *testing.T) {
	e, _ := uniqUAEngine(t, "enforce")
	e.cfg.ChallengeIPUniqUACap = 5 // truncation below the bar per bucket
	t0 := float64(time.Now().Add(-100 * time.Second).Unix())
	in := func(ts float64, ip, host, ua string) {
		e.ingest(LogRec{TS: ts, IP: ip, Host: host, Method: "get", URI: "/p", Status: 200, UA: ua}, "raw")
	}
	// A /64 over 4 addresses and 2 hosts, 3 UAs each: 12 as a client.
	for a := 0; a < 4; a++ {
		for u := 0; u < 3; u++ {
			in(t0+float64(a*3+u), fmt.Sprintf("2001:db8:9:1::%x", a+1), []string{"a.example.gr", "b.example.gr"}[u%2], farmUA(a*3+u))
		}
	}
	// (Timestamps only move forward: a record older than the newest bucket
	// lands in it.) One UA over 60 buckets: never over the bar.
	for s := 0; s < 60; s++ {
		in(t0+12+float64(s), "203.0.113.60", "a.example.gr", "mozilla/5.0 one ua")
	}
	// 15 UAs over 3 buckets with the CAP at 5 per bucket: 15 in all.
	for u := 0; u < 15; u++ {
		in(t0+72+float64(u/5)*3, "203.0.113.61", "a.example.gr", farmUA(100+u))
	}
	// The same IPv4 plain and mapped, 6 UAs each, one bucket per UA.
	for u := 0; u < 12; u++ {
		ip := "203.0.113.50"
		if u%2 == 1 {
			ip = "::ffff:203.0.113.50"
		}
		in(t0+82+float64(u), ip, "a.example.gr", farmUA(200+u))
	}
	got := map[string]bool{}
	for _, a := range drainUniqUA(e, time.Now()) {
		got[a.Key] = true
	}
	for _, want := range []string{"2001:db8:9:1::1", "2001:db8:9:1::2", "2001:db8:9:1::3", "2001:db8:9:1::4", "203.0.113.61"} {
		if !got[want] {
			t.Errorf("%s not challenged: %v", want, got)
		}
	}
	if got["203.0.113.60"] {
		t.Error("a one-UA address challenged")
	}
	mapped := 0
	for k := range got {
		if strings.Contains(k, "203.0.113.50") {
			mapped++
		}
	}
	if mapped != 1 {
		t.Errorf("the plain + mapped client: %d alerts, want 1 (%v)", mapped, got)
	}
}

// The log line reads the gates on the host enforce would (the last context's
// when written, else the busiest), prints that as chal_host=, and host= the
// busiest: sending more requests elsewhere does not move the gates.
func TestUniqUA_GatesOnTheEnforceHost(t *testing.T) {
	e, lines := uniqUAEngine(t, "log")
	e.cfg.ChallengeIP4xxRPSMin = 1000 // keeps the 4xx context (chalLast), never trips
	e.cfg.ChallengeHostBypass = []string{"bypassed.example.gr"}
	t0 := float64(time.Now().Add(-30 * time.Second).Unix())
	for u := 0; u < 13; u++ {
		e.ingest(LogRec{TS: t0 + float64(u)*0.1, IP: "203.0.113.70", Host: "busy.example.gr", Method: "get", URI: "/p", Status: 200, UA: farmUA(u)}, "raw")
	}
	e.ingest(LogRec{TS: t0 + 2, IP: "203.0.113.70", Host: "bypassed.example.gr", Method: "get", URI: "/x", Status: 404, UA: farmUA(0)}, "raw")
	drainUniqUA(e, time.Now())
	if len(*lines) != 1 || !strings.Contains((*lines)[0], " host=busy.example.gr chal_host=bypassed.example.gr ") ||
		!strings.Contains((*lines)[0], " host_bypass=1 ") {
		t.Fatalf("lines %v", *lines)
	}
}

// An address on an nft allow source (the fleet allow feed here) reads
// allowed=1: the enforce path's challengeSkip would skip it.
func TestUniqUA_LogReadsTheAllowList(t *testing.T) {
	proxyipfilter.ResetForTest()
	t.Cleanup(proxyipfilter.ResetForTest)
	proxyipfilter.SetFeed("MYALLOW", true, []string{"203.0.113.71"}, nil)
	e, lines := uniqUAEngine(t, "log")
	t0 := float64(time.Now().Add(-30 * time.Second).Unix())
	for _, ip := range []string{"203.0.113.71", "203.0.113.72"} {
		for u := 0; u < 13; u++ {
			e.ingest(LogRec{TS: t0 + float64(u)*0.1, IP: ip, Host: "busy.example.gr", Method: "get", URI: "/p", Status: 200, UA: farmUA(u)}, "raw")
		}
	}
	drainUniqUA(e, time.Now())
	var allowed, other string
	for _, l := range *lines {
		switch {
		case strings.Contains(l, " ip=203.0.113.71 "):
			allowed = l
		case strings.Contains(l, " ip=203.0.113.72 "):
			other = l
		}
	}
	if !strings.Contains(allowed, " allowed=1 ") || !strings.Contains(other, " allowed=0 ") {
		t.Fatalf("lines %v", *lines)
	}
}
