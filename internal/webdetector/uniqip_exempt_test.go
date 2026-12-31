package webdetector

import (
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"
)

// appleExcludeBridge carries the shipped Applebot exclude rule (asn=as714;
// ua=*applebot*; action=skip), shaped like the detectors matcher: AS714 for
// 17.x, a Greek ISP otherwise.
func appleExcludeBridge(t *testing.T) *NginxBridge {
	t.Helper()
	b := NewNginxBridge("/tmp/cfm-test.sock", "tok", time.Minute, time.Minute)
	b.chalExcludeASNFn = func(ip string) uint32 {
		if strings.HasPrefix(ip, "17.") {
			return 714
		}
		return 6799
	}
	b.ChalExcludeHot = func(ip, host, ua string, asn, ptr func() string, rule string) (string, string, bool) {
		if rule != "CHALLENGE_VHOST" {
			return "", "", false
		}
		return "skip", "asn=as714; ua=*applebot*; action=skip", asn() == "AS714" && strings.Contains(strings.ToLower(ua), "applebot")
	}
	return b
}

func TestParseSocketTSV_BypassColumn(t *testing.T) {
	base := "1791466170.6\t17.166.20.62\ta.gr\tGET\t/\tHTTP/2.0\t200\t7\t0.002\t0.001\t-\tMozilla/5.0"
	cases := []struct {
		tail     string
		upName   string
		bypass   bool
		ua       string
		describe string
	}{
		{"\tcfm_apache\t1", "cfm_apache", true, "mozilla/5.0", "14 columns, on the bypass list"},
		{"\tcfm_apache\t0", "cfm_apache", false, "mozilla/5.0", "14 columns, not on it"},
		{"\tcfm_apache\t-", "cfm_apache", false, "mozilla/5.0", "14 columns, a conf without the geo"},
		{"\tcfm_apache", "cfm_apache", false, "mozilla/5.0", "13 columns (older module)"},
		{"", "", false, "mozilla/5.0", "12 columns (older module)"},
	}
	for _, c := range cases {
		rec, ok := parseSocketTSV(base + c.tail)
		if !ok || rec.UpstreamName != c.upName || rec.Bypass != c.bypass || rec.UA != c.ua {
			t.Errorf("%s: ok=%v up=%q bypass=%v ua=%q", c.describe, ok, rec.UpstreamName, rec.Bypass, rec.UA)
		}
	}
	// A file TSV never carries the column: past 11 is the UA.
	if rec, ok := parseTSV(base + "\tcfm_apache\t1"); !ok || rec.Bypass || rec.UA != "mozilla/5.0\tcfm_apache\t1" {
		t.Errorf("file TSV: ok=%v bypass=%v ua=%q", ok, rec.Bypass, rec.UA)
	}
}

func TestCountedUniqueIPs(t *testing.T) {
	counts := map[string]int{"a": 3, "b": 2, "c": 1, "d": 4}
	if got := countedUniqueIPs(counts, nil); got != 4 {
		t.Errorf("no exempt: got %d, want 4", got)
	}
	// b fully exempt, d partly exempt (one request could be challenged).
	if got := countedUniqueIPs(counts, map[string]int{"b": 2, "d": 3}); got != 3 {
		t.Errorf("b exempt, d partly: got %d, want 3", got)
	}
	if got := countedUniqueIPs(counts, map[string]int{"a": 3, "b": 2, "c": 1, "d": 4}); got != 0 {
		t.Errorf("all exempt: got %d, want 0", got)
	}
}

func TestVhostChallengeExemptClient(t *testing.T) {
	now := time.Now()
	b := appleExcludeBridge(t)
	b.enr = stubPageEnricher{
		"66.249.66.1": {ASN: 15169, PTR: "crawl-66-249-66-1.googlebot.com"},
	}
	b.goodBotExempt = true
	b.goodBot.store("66.249.66.1", "googlebot", now)

	cases := []struct {
		ip, ua   string
		bypass   bool
		want     bool
		describe string
	}{
		{"84.54.49.1", "mozilla/5.0", true, true, "bypass list (edge flag)"},
		{"17.166.20.62", "mozilla/5.0 (applebot/0.1)", false, true, "exclude file asn=as714; ua=*applebot*"},
		{"17.166.20.62", "mozilla/5.0 (macintosh)", false, false, "Apple's network without Applebot's UA: the rule needs both"},
		{"66.249.66.1", "mozilla/5.0 (compatible; googlebot/2.1)", false, true, "verified good bot, crawler UA"},
		{"66.249.66.1", "mozilla/5.0 (linux; android)", false, true, "verified good bot, browser UA (the edge exempts the IP)"},
		{"79.129.88.110", "mozilla/5.0 (windows nt 10.0)", false, false, "a human"},
		{"79.129.88.111", "mozilla/5.0 (compatible; googlebot/2.1)", false, false, "a spoofed crawler UA, not verified"},
	}
	for _, c := range cases {
		if got := b.vhostChallengeExemptClient(c.ip, "shop.gr", c.ua, c.bypass, now); got != c.want {
			t.Errorf("%s: got %v, want %v", c.describe, got, c.want)
		}
	}

	// A stale positive (expired, inside the edge's grace) still exempts, as
	// the edge serves it: the edge refreshes verdicts only while it serves a
	// challenge, so a fresh-only count would re-arm the challenge ~30 min
	// after it went off. Past the grace it counts.
	b.goodBot.store("66.249.66.9", "googlebot", now.Add(-goodBotIPPosTTL-time.Minute))
	if !b.vhostChallengeExemptClient("66.249.66.9", "shop.gr", "mozilla/5.0 (compatible; googlebot/2.1)", false, now) {
		t.Error("a stale good-bot verdict inside the grace must exempt")
	}
	b.goodBot.store("66.249.66.10", "googlebot", now.Add(-goodBotIPPosTTL-goodBotIPStaleGrace-time.Minute))
	if b.vhostChallengeExemptClient("66.249.66.10", "shop.gr", "mozilla/5.0 (compatible; googlebot/2.1)", false, now) {
		t.Error("a verdict past the stale grace must not exempt")
	}
	// The count side never asks the enricher for a PTR (no reverse lookup):
	// a ptr= rule cannot match, so its client counts.
	b.ChalExcludeHot = func(ip, host, ua string, asn, ptr func() string, rule string) (string, string, bool) {
		return "skip", "asn=as15169; ptr=*.googlezip.net", ptr() != ""
	}
	if b.vhostChallengeExemptClient("66.249.80.1", "shop.gr", "mozilla/5.0", false, now) {
		t.Error("a ptr= rule must not exempt on the count side")
	}
	b.ChalExcludeHot = appleExcludeBridge(t).ChalExcludeHot

	// CHALLENGE_GOODBOT_EXEMPT=0: the edge challenges a verified crawler, so it counts.
	b.goodBotExempt = false
	if b.vhostChallengeExemptClient("66.249.66.1", "shop.gr", "mozilla/5.0 (compatible; googlebot/2.1)", false, now) {
		t.Error("good-bot exemption off: a verified crawler must count")
	}
	// No exclude file loaded: Apple counts again (the operator dropped the rule).
	b.ChalExcludeHot = nil
	if b.vhostChallengeExemptClient("17.166.20.62", "shop.gr", "mozilla/5.0 (applebot/0.1)", false, now) {
		t.Error("no exclude rule: Apple must count")
	}
	// The bypass flag needs no bridge state at all.
	var nb *NginxBridge
	if !nb.vhostChallengeExemptClient("1.2.3.4", "shop.gr", "", true, now) || nb.vhostChallengeExemptClient("1.2.3.4", "shop.gr", "", false, now) {
		t.Error("nil bridge: only the bypass flag may exempt")
	}
}

// TestUniqIPExemptCount reproduces qualityweb (2026-10-27): a crawl from
// hundreds of Apple IPs on a shop must not push the vhost uniqIP over the
// threshold, while the humans on it still count; with the kill switch off the
// old count comes back.
func TestUniqIPExemptCount(t *testing.T) {
	for _, on := range []bool{true, false} {
		e := NewEngine(Config{
			Every:                           time.Second,
			Window:                          2 * time.Minute,
			ChallengeSuspiciousUniqIPExempt: on,
		})
		ab := appleExcludeBridge(t)
		e.nginxBridge.chalExcludeASNFn = ab.chalExcludeASNFn
		e.nginxBridge.ChalExcludeHot = ab.ChalExcludeHot
		e.nginxBridge.enr = stubPageEnricher{}

		e.nginxBridge.goodBotExempt = true
		e.nginxBridge.goodBot.store("66.249.66.1", "googlebot", time.Now())

		// Spread over the window so the count spans several buckets.
		t0 := float64(time.Now().Add(-90 * time.Second).Unix())
		n := 0
		rec := func(ip, ua string, bypass bool) LogRec {
			n++
			return LogRec{TS: t0 + float64(n%90), IP: ip, Host: "www.trimel.gr", Method: "get", URI: "/", Status: 200, UA: ua, Bypass: bypass}
		}
		e.ingest(rec("66.249.66.1", "mozilla/5.0 (compatible; googlebot/2.1)", false), "raw") // verified good bot
		for i := 0; i < 300; i++ {                                                            // Applebot through the exclude file
			e.ingest(rec(fmt.Sprintf("17.166.%d.%d", i/250, i%250+1), "mozilla/5.0 (applebot/0.1)", false), "raw")
		}
		for i := 0; i < 50; i++ { // a bypass-listed crawler range
			e.ingest(rec(fmt.Sprintf("40.77.167.%d", i+1), "mozilla/5.0 (compatible; bingbot/2.0)", true), "raw")
		}
		for i := 0; i < 40; i++ { // humans
			e.ingest(rec(fmt.Sprintf("79.129.88.%d", i+1), "mozilla/5.0 (windows nt 10.0)", false), "raw")
		}
		// An Apple IP with a browser UA is outside the rule's reach (it needs
		// Applebot's UA): it counts.
		e.ingest(rec("17.166.0.1", "mozilla/5.0 (macintosh)", false), "raw")

		e.mu.Lock()
		m := e.snapshotMiniLocked(time.Now(), false, nil)["www.trimel.gr"]
		e.mu.Unlock()
		want := 391
		if on {
			want = 41
		}
		if m.UniqueIPs != want {
			t.Errorf("exempt=%v: UniqueIPs = %d, want %d", on, m.UniqueIPs, want)
		}
		// P3 shadow: the bot ratio without the exempt crawlers' requests.
		// 351 of the 392 requests carry a bot UA, all from exempt clients.
		if m.BotRatio < 0.85 {
			t.Errorf("exempt=%v: BotRatio = %.2f, want the crawlers' share", on, m.BotRatio)
		}
		if on && m.BotRatioNC != 0 {
			t.Errorf("exempt on: BotRatioNC = %.2f, want 0 (every bot request is exempt)", m.BotRatioNC)
		}
		if !on && m.BotRatioNC != m.BotRatio {
			t.Errorf("exempt off: BotRatioNC = %.2f, want BotRatio %.2f", m.BotRatioNC, m.BotRatio)
		}
		// 351 of 392 requests are exempt clients' (googlebot, Applebot x300, bingbot x50).
		if wantFrac := map[bool]float64{true: 351.0 / 392, false: 0}[on]; m.ExemptFrac != wantFrac {
			t.Errorf("exempt=%v: ExemptFrac = %.3f, want %.3f", on, m.ExemptFrac, wantFrac)
		}
	}
}

func TestBotRatioNoExempt(t *testing.T) {
	for _, c := range []struct {
		bot, tot, eb, er int
		want             float64
	}{
		{0, 0, 0, 0, 0},
		{50, 100, 0, 0, 0.5},
		{50, 100, 50, 50, 0},
		{60, 100, 40, 50, 0.4}, // 20 bot of the 50 left
		{10, 100, 0, 100, 0},   // nothing left
		{30, 40, 0, 20, 1},     // clamped to the requests left
	} {
		if got := botRatioNoExempt(c.bot, c.tot, c.eb, c.er); got != c.want {
			t.Errorf("%+v: %v, want %v", c, got, c.want)
		}
	}
}

// The long window pools the non-exempt requests over its horizon and scores
// with their bot share as the bot ratio (P3 shadow): a vhost whose bot share
// is all exempt crawlers scores lower; too few non-exempt requests read "-".
func TestLongWindowScoreNC(t *testing.T) {
	lw := NewLongWindow(10*time.Minute, time.Minute, NewScorer())
	now := time.Now()
	// 5 rps over a minute = 300 requests, 80 % exempt, the 60 left 5 % bot.
	m := MiniMetrics{RPSTotal: 5, UniqueIPs: 200, BotRatio: 0.95, BotRatioNC: 0.05, ExemptFrac: 0.8, UADiversity: 0.1, PathDiversity: 0.2}
	lw.Tick(now, map[string]MiniMetrics{"crawl.gr": m})
	// A vhost with almost nothing left once the exempt clients are out.
	cdn := m
	cdn.ExemptFrac = 0.99
	cdn.BotRatioNC = 1
	lw.Tick(now, map[string]MiniMetrics{"cdn.gr": cdn})
	sums := lw.SumAll()
	row, ok := lw.OneFromCache(sums, "crawl.gr")
	if !ok || !row.NCKnown {
		t.Fatalf("row %+v", row)
	}
	if row.BotRatioNC < 0.049 || row.BotRatioNC > 0.051 || row.BotRatio != 0.95 || row.ExemptFrac < 0.79 || row.ExemptFrac > 0.81 {
		t.Fatalf("bot %.2f nc %.3f exempt %.3f", row.BotRatio, row.BotRatioNC, row.ExemptFrac)
	}
	if !(row.ScoreNC < row.Score) {
		t.Fatalf("score_nc %.2f not below score %.2f", row.ScoreNC, row.Score)
	}
	one, _ := lw.One("crawl.gr")
	if one.ScoreNC != row.ScoreNC || one.BotRatioNC != row.BotRatioNC || !one.NCKnown {
		t.Fatalf("One %+v vs OneFromCache %+v", one, row)
	}
	var top SuspiciousRow
	for _, r := range lw.SuspiciousTop(0, 0) {
		if r.Host == "crawl.gr" {
			top = r
		}
	}
	if top.ScoreNC != row.ScoreNC || !top.NCKnown {
		t.Fatalf("SuspiciousTop %+v vs OneFromCache %+v", top, row)
	}
	c, _ := lw.OneFromCache(sums, "cdn.gr")
	if c.NCKnown || c.ScoreNC != 0 || !strings.Contains(vhostProfileNC(c), " exempt=99 bot_nc=- score_nc=-") {
		t.Fatalf("cdn: %+v %q", c, vhostProfileNC(c))
	}
	if got := vhostProfileNC(row); got != " exempt=80 bot_nc=0.05 score_nc="+strconv.FormatFloat(row.ScoreNC, 'f', 2, 64) {
		t.Fatalf("render %q", got)
	}
	if got := vhostProfileNC(SuspiciousRow{ExemptFrac: 0.296}); got != " exempt=30 bot_nc=- score_nc=-" {
		t.Fatalf("rounding %q", got)
	}
}

// Pooled over the horizon, not a max or a mean of the per-tick ratios.
func TestLongWindowNCPooledAcrossSlots(t *testing.T) {
	lw := NewLongWindow(10*time.Minute, time.Minute, NewScorer())
	now := time.Now()
	// Slot 1: 300 requests, 240 exempt, 60 left at 5 % bot (3).
	lw.Tick(now, map[string]MiniMetrics{"p.gr": {RPSTotal: 5, ExemptFrac: 0.8, BotRatioNC: 0.05}})
	// Slot 2: 120 requests, none exempt, all bot.
	lw.Tick(now.Add(time.Minute), map[string]MiniMetrics{"p.gr": {RPSTotal: 2, ExemptFrac: 0, BotRatioNC: 1}})
	row, ok := lw.OneFromCache(lw.SumAll(), "p.gr")
	if !ok || !row.NCKnown {
		t.Fatalf("row %+v", row)
	}
	if want := 123.0 / 180; row.BotRatioNC < want-0.001 || row.BotRatioNC > want+0.001 {
		t.Fatalf("bot_nc %.4f, want %.4f (pooled)", row.BotRatioNC, want)
	}
	if want := 240.0 / 420; row.ExemptFrac < want-0.001 || row.ExemptFrac > want+0.001 {
		t.Fatalf("exempt %.4f, want %.4f", row.ExemptFrac, want)
	}
}

// TestUniqIPExemptInjectObserved: a WAF hit re-fed through InjectObserved
// applies the same exemption, so an exempt crawler that trips the WAF stays
// out of the count while a human who does still counts.
func TestUniqIPExemptInjectObserved(t *testing.T) {
	e := NewEngine(Config{Every: time.Second, Window: 2 * time.Minute, ChallengeSuspiciousUniqIPExempt: true})
	ab := appleExcludeBridge(t)
	e.nginxBridge.chalExcludeASNFn = ab.chalExcludeASNFn
	e.nginxBridge.ChalExcludeHot = ab.ChalExcludeHot

	ts := float64(time.Now().Unix())
	e.ingest(LogRec{TS: ts, IP: "17.166.20.62", Host: "shop.gr", Method: "get", URI: "/", Status: 200, UA: "mozilla/5.0 (applebot/0.1)"}, "raw")
	e.InjectObserved("17.166.20.62", "shop.gr", "/?x=<script>", "GET", 403, "WAF_XSS", 302, "Mozilla/5.0 (Applebot/0.1)")
	e.ingest(LogRec{TS: ts, IP: "79.129.88.110", Host: "shop.gr", Method: "get", URI: "/", Status: 200, UA: "mozilla/5.0"}, "raw")
	e.InjectObserved("79.129.88.110", "shop.gr", "/?x=<script>", "GET", 403, "WAF_XSS", 302, "Mozilla/5.0")

	e.mu.Lock()
	m := e.snapshotMiniLocked(time.Now(), false, nil)["shop.gr"]
	e.mu.Unlock()
	if m.UniqueIPs != 1 {
		t.Errorf("UniqueIPs = %d, want 1 (the human; Apple stays exempt through its WAF hit)", m.UniqueIPs)
	} // P3 shadow: the injected exempt request counts as exempt too (2 of 4).
	if m.ExemptFrac != 0.5 {
		t.Errorf("ExemptFrac = %.2f, want 0.50", m.ExemptFrac)
	}
}

// A client an armed country / ASN / ip policy holds is not counted: the
// policy challenges or refuses it on every vhost, so it must not put the
// vhost's other visitors under the vhost's own challenge.
func TestUniqIPLeavesOutPolicyHeldClients(t *testing.T) {
	past := time.Now().Add(-time.Minute)
	cases := []struct {
		name     string
		policies []FingerprintPolicy
		fpPolicy bool // FP_POLICY
		exempt   bool // CHALLENGE_SUSPICIOUS_VHOST_UNIQIP_EXEMPT
		want     int
	}{
		{"nothing armed", nil, true, true, 60},
		{"asn challenge", []FingerprintPolicy{{ID: "212238", Kind: "asn", Action: "challenge_v2"}}, true, true, 20},
		{"asn deny", []FingerprintPolicy{{ID: "212238", Kind: "asn", Action: "deny"}}, true, true, 20},
		{"another asn", []FingerprintPolicy{{ID: "64500", Kind: "asn", Action: "deny"}}, true, true, 60},
		{"country", []FingerprintPolicy{{ID: "US", Kind: "country", Action: "challenge"}}, true, true, 20},
		{"cidr", []FingerprintPolicy{{ID: "198.51.100.0/24", Kind: "ip", Action: "challenge_v2"}}, true, true, 20},
		{"expired", []FingerprintPolicy{{ID: "212238", Kind: "asn", Action: "deny", ExpiresAt: past}}, true, true, 60},
		{"FP_POLICY = 0", []FingerprintPolicy{{ID: "212238", Kind: "asn", Action: "deny"}}, false, true, 60},
		{"UNIQIP_EXEMPT = 0", []FingerprintPolicy{{ID: "212238", Kind: "asn", Action: "deny"}}, true, false, 60},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			resetFPPolicies(t)
			t.Cleanup(func() { SetFingerprintPolicyGeoResolver(nil) })
			e := NewEngine(Config{
				Every:                           time.Second,
				Window:                          2 * time.Minute,
				ChallengeSuspiciousUniqIPExempt: c.exempt,
			})
			SetFingerprintPolicyGeoResolver(func(ip string) (string, uint64) {
				if strings.HasPrefix(ip, "198.51.100.") {
					return "US", 212238
				}
				return "GR", 6799
			})
			ConfigureFingerprintPolicyEnforcement(c.fpPolicy, nil)
			SetFingerprintPolicies(c.policies)

			t0 := float64(time.Now().Add(-90 * time.Second).Unix())
			for i := 0; i < 60; i++ {
				ip := fmt.Sprintf("198.51.100.%d", i+1)
				if i >= 40 {
					ip = fmt.Sprintf("79.129.88.%d", i+1)
				}
				uri := "/"
				if i%2 == 0 {
					uri = "/__cfm_challenge?next=%2F" // an own request: the two tallies must agree
				}
				e.ingest(LogRec{TS: t0 + float64(i), IP: ip, Host: "shop.gr", Method: "get", URI: uri, Status: 200, UA: "mozilla/5.0"}, "raw")
			}
			// A WAF hit re-fed to the engine must not count a held client again.
			e.InjectObserved("198.51.100.1", "shop.gr", "/x", "GET", 403, "WAF_TEST", 0, "ua")

			e.mu.Lock()
			m := e.snapshotMiniLocked(time.Now(), true, nil)["shop.gr"]
			e.mu.Unlock()
			if m.UniqueIPs != c.want {
				t.Errorf("UniqueIPs = %d, want %d", m.UniqueIPs, c.want)
			}
			// The count the arm and the lift read (no own requests): the 30
			// odd clients, 10 of them people, and the WAF-hit client if it counts.
			wantNoOwn := 31
			if c.want == 20 {
				wantNoOwn = 10
			}
			if m.NoOwn == nil || m.NoOwn.UniqueIPs != wantNoOwn {
				t.Errorf("no-own reading %+v, want UniqueIPs %d", m.NoOwn, wantNoOwn)
			}
		})
	}
}
