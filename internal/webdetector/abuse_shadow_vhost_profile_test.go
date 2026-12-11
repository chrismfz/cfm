package webdetector

import (
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestVhostProfileLine(t *testing.T) {
	reSolves.reset()
	askClicks.reset()
	t.Cleanup(func() { reSolves.reset(); askClicks.reset() })
	now := time.Now()
	for i := 0; i < 3; i++ {
		reSolves.record("shop.gr", "198.51.100.9", now.Add(time.Duration(i)*time.Second))
	}
	reSolves.record("shop.gr", "198.51.100.10", now)
	e := &Engine{}
	row := SuspiciousRow{Host: "shop.gr", UniqueIPs: 120, RPS: 1.5, Score: 0.52, Reasons: []string{"scanner_like_path_diversity"},
		BotRatio: 0.1, ExemptFrac: 0.3, OwnFrac: 0.426, OwnKnown: true, ScoreNoOwn: 0.31, UniqNoOwn: 88, NoOwnKnown: true, BotRatioNC: 0.04, ScoreNC: 0.48, NCKnown: true, UADiversity: 0.09, PathDiversity: 0.47, PostRatio: 0.02, ErrRatio: 0.18}
	l := e.vhostProfileLine("shop.gr", row, now.Add(time.Minute))
	for _, want := range []string{
		"signal=vhost_profile host=shop.gr uniq=120 rps=1.50 score=0.52 reasons=scanner_like_path_diversity chal=none trigger=-",
		" dc=- bot=0.10 exempt=30 bot_nc=0.04 score_nc=0.48 own=43 score_no_own=0.31 uniq_no_own=88 uad=0.09 pathd=0.47 post=0.02 err=0.18 farm=0 outl=- facet=- cost=- ",
		" clients=2 resolvers=1 ask_clk=-",
	} {
		if !strings.Contains(l, want) {
			t.Fatalf("missing %q in %q", want, l)
		}
	}
}

// The emit is gated on ABUSE_SHADOW and throttled to one pass per interval.
func TestVhostProfileEmitGateAndThrottle(t *testing.T) {
	resetVhostProfileForTest()
	t.Cleanup(resetVhostProfileForTest)
	var lines []string
	orig := vhostProfileLog
	vhostProfileLog = func(l string) { lines = append(lines, l) }
	t.Cleanup(func() { vhostProfileLog = orig })
	now := time.Now()
	(&Engine{}).emitAbuseShadowVhostProfile(now)
	vhostProfileMu.Lock()
	ran := !vhostProfileLastRun.IsZero()
	vhostProfileMu.Unlock()
	if ran || len(lines) != 0 {
		t.Fatal("ran with ABUSE_SHADOW off")
	}
	e := NewEngine(Config{Every: 5 * time.Second, Window: 2 * time.Minute, AbuseShadow: true})
	e.emitAbuseShadowVhostProfile(now)
	vhostProfileMu.Lock()
	first := vhostProfileLastRun
	vhostProfileMu.Unlock()
	if first.IsZero() {
		t.Fatal("did not run")
	}
	e.emitAbuseShadowVhostProfile(now.Add(time.Minute))
	vhostProfileMu.Lock()
	again := vhostProfileLastRun
	vhostProfileMu.Unlock()
	if !again.Equal(first) {
		t.Fatal("not throttled")
	}
	if len(lines) != 0 {
		t.Fatalf("lines with no traffic: %v", lines)
	}
}

// With traffic: only vhosts at 50+ addresses, busiest first, at most
// vhostProfileMaxLines, and a Host that would forge fields is skipped.
func TestVhostProfileEmitSelection(t *testing.T) {
	resetVhostProfileForTest()
	t.Cleanup(resetVhostProfileForTest)
	var lines []string
	orig := vhostProfileLog
	vhostProfileLog = func(l string) { lines = append(lines, l) }
	t.Cleanup(func() { vhostProfileLog = orig })
	e := NewEngine(Config{Every: 5 * time.Second, Window: 2 * time.Minute, AbuseShadow: true})
	now := time.Now()
	snap := map[string]MiniMetrics{
		"small.gr": {RPSTotal: 1, UniqueIPs: 49},
		"mid.gr":   {RPSTotal: 1, UniqueIPs: 60},
		"big.gr":   {RPSTotal: 1, UniqueIPs: 300},
		"bad host": {RPSTotal: 1, UniqueIPs: 500},
		"x=1.gr":   {RPSTotal: 1, UniqueIPs: 500},
	}
	for i := 0; i < vhostProfileMaxLines+5; i++ {
		snap[fmt.Sprintf("fill%02d.gr", i)] = MiniMetrics{RPSTotal: 1, UniqueIPs: 100}
	}
	e.longwin.Tick(now, snap)
	e.emitAbuseShadowVhostProfile(now)
	if len(lines) != vhostProfileMaxLines {
		t.Fatalf("%d lines", len(lines))
	}
	if !strings.Contains(lines[0], " host=big.gr ") {
		t.Fatalf("busiest first: %s", lines[0])
	}
	// The short-window fields follow ask_clk; these rows have no window.
	if !strings.HasSuffix(lines[0], " ask_clk=- ua_top=- net_top=- asn_top=- dc_all=- noasset=- direct=- head=- h1=- h10=- origin_s=- origin_nh=- ips_botua=- oneshot=- contra=-") {
		t.Fatalf("short fields: %s", lines[0])
	}
	for _, l := range lines {
		for _, bad := range []string{"host=small.gr", "host=mid.gr", "host=bad", "host=x=1"} {
			if strings.Contains(l, bad+" ") {
				t.Fatalf("unexpected %s in %s", bad, l)
			}
		}
	}
}

// The short-window readings from real ingests.
func TestVhostProfileShortFields(t *testing.T) {
	e := NewEngine(Config{Every: time.Second, Window: 2 * time.Minute,
		AbuseShadow: true, AbuseShadowRateOutlier: true})
	now := float64(time.Now().Unix())
	const host = "news.example.gr"
	in := func(ip, uri, ua, proto, ref, method string, i int) {
		e.ingest(LogRec{TS: now + float64(i)*0.01, IP: ip, Host: host, Method: method, URI: uri, Proto: proto,
			UA: ua, Ref: ref, Status: 200, Upstream: true, UpstreamName: "cfm_apache", URT: 0.5, RT: 0.5}, "raw")
	}
	const chrome = "mozilla/5.0 (windows nt 10.0) chrome/131.0" // the parsers lower-case it
	// A reader: 2 pages over h2 with a Referer, and their assets.
	for i := 0; i < 2; i++ {
		in("10.0.0.1", "/news/"+fmt.Sprint(i), chrome, "http/2.0", "https://news.example.gr/", "get", i)
		in("10.0.0.1", "/style.css", chrome, "http/2.0", "https://news.example.gr/", "get", i)
		in("10.0.0.1", "/app.js", chrome, "http/2.0", "https://news.example.gr/", "get", i)
	}
	in("10.0.0.1", "/news/2", chrome, "http/2.0", "", "get", 3)
	// Four farm addresses in one /24: 4 pages each, HTTP/1.1, no Referer, no assets.
	for k := 1; k <= 4; k++ {
		for i := 0; i < 4; i++ {
			in(fmt.Sprintf("192.0.2.%d", k), "/news/"+fmt.Sprint(i), chrome, "http/1.1", "-", "get", 10+i)
		}
	}
	in("198.51.100.7", "/", chrome, "http/1.0", "", "head", 20)

	v := e.vhostProfileShorts([]string{host})[host]
	got := e.vhostProfileShortFields(v, "-")
	// 24 requests: 4 assets, 20 dynamic (3 reader pages, 16 farm, 1 HEAD).
	for _, want := range []string{
		" ua_top=100 ", " net_top=67 ", " asn_top=- dc_all=- ",
		" noasset=80/5/17 ", // 5 clients with 3+ pages, the 4 farm addresses fetched nothing; 4 of 24 static
		" direct=90 ", " head=4 ", " h1=85 ", " h10=1/1/1 ",
		" origin_nh=- ",
		" ips_botua=0/6 ", " oneshot=17/6 ", " contra=-", // the HEAD address is the one one-shot client
	} {
		if !strings.Contains(got+" ", want) {
			t.Fatalf("missing %q in %q", want, got)
		}
	}
	if !strings.Contains(got, " origin_s=6.0 ") { // 24 × 0.5 s over 2 minutes
		t.Fatalf("origin_s: %q", got)
	}
	if none := e.vhostProfileShortFields(nil, "-"); !strings.Contains(none, " ua_top=- ") || !strings.Contains(none, " noasset=- ") {
		t.Fatalf("no window: %q", none)
	}
}

// The Referer map of a bucket stays bounded.
func TestRefsCapped(t *testing.T) {
	e := NewEngine(Config{Every: time.Minute, Window: 2 * time.Minute})
	now := float64(time.Now().Unix())
	for i := 0; i < maxRefsPerBucket+50; i++ {
		e.ingest(LogRec{TS: now, IP: "192.0.2.1", Host: "r.gr", Method: "get", URI: "/", Status: 200,
			Ref: fmt.Sprintf("https://spam%d.example/", i)}, "raw")
	}
	// A direct request past the cap keeps its own key (HostDetail's DirectPct).
	e.ingest(LogRec{TS: now, IP: "192.0.2.1", Host: "r.gr", Method: "get", URI: "/", Status: 200, Ref: "-"}, "raw")
	e.mu.RLock()
	defer e.mu.RUnlock()
	b := e.hosts["r.gr"].buckets[0]
	if b.refs["(direct)"] != 1 {
		t.Fatalf("direct: %d", b.refs["(direct)"])
	}
	if len(b.refs) != maxRefsPerBucket+2 || b.refs[refsOtherKey] != 50 {
		t.Fatalf("refs: %d keys, other %d", len(b.refs), b.refs[refsOtherKey])
	}
}

// origin_nh: the share of a vhost's origin time on clients not labelled human.
func TestVhostProfileOriginNH(t *testing.T) {
	prev := trafficMix
	trafficMix = newTrafficMixStore()
	t.Cleanup(func() { trafficMix = prev })
	now := time.Now()
	obs := func(ip, ua string, urt float64) {
		trafficMix.observe(LogRec{TS: float64(now.Unix()), IP: ip, Host: "mix.gr", Method: "get", URI: "/p", Status: 200,
			UA: ua, Upstream: true, UpstreamName: "cfm_apache", URT: urt, RT: urt}, "mix.gr", NormalizeUA(ua), now)
	}
	obs("66.249.66.1", "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)", 3)
	obs("10.0.0.1", "Mozilla/5.0 (Windows NT 10.0) Chrome/131.0", 1)
	if got := vhostProfileOriginNH(now, "mix.gr"); got != "75" {
		t.Fatalf("origin_nh %q", got)
	}
	if got := vhostProfileOriginNH(now, "absent.gr"); got != "-" {
		t.Fatalf("origin_nh with no traffic %q", got)
	}
}

// h10 through the real parser (which lower-cases the UA): a browser UA over
// HTTP/1.0 counts, a bot UA does not; a line with no protocol reads h1/h10 "-".
func TestVhostProfileH10ThroughParser(t *testing.T) {
	e := NewEngine(Config{Every: time.Second, Window: 2 * time.Minute})
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	for _, ua := range []string{"Mozilla/5.0 (Windows NT 10.0) Chrome/131.0",
		"Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"} {
		line := strings.Join([]string{ts, "192.0.2.5", "p.gr", "GET", "/", "HTTP/1.0", "200", "10", "0.1", "0.1", "-", ua}, "\t")
		rec, ok := parseTSV(line)
		if !ok {
			t.Fatal("parse")
		}
		e.ingest(rec, line)
	}
	e.ingest(LogRec{TS: float64(time.Now().Unix()), IP: "192.0.2.6", Host: "np.gr", Method: "get", URI: "/", Status: 200}, "raw")
	e.ingest(LogRec{TS: float64(time.Now().Unix()), IP: "192.0.2.7", Host: "np.gr", Method: "get", URI: "/", Proto: "-", Status: 400}, "raw")
	// The HTTP/1.0 addresses a bucket keeps are capped.
	capTS := float64(time.Now().Unix())
	for i := 0; i < maxH10IPsPerBucket+20; i++ {
		e.ingest(LogRec{TS: capTS, IP: fmt.Sprintf("10.1.%d.%d", i/256, i%256), Host: "cap.gr",
			Method: "get", URI: "/", Proto: "http/1.0", Status: 200}, "raw")
	}
	e.mu.RLock()
	capB := e.hosts["cap.gr"].buckets
	capN, capAll := len(capB[0].ipsH10), capB[0].cH10
	e.mu.RUnlock()
	if len(capB) != 1 || capN != maxH10IPsPerBucket || capAll != maxH10IPsPerBucket+20 {
		t.Fatalf("ipsH10 held %d", capN)
	}
	sh := e.vhostProfileShorts([]string{"p.gr", "np.gr"})
	if got := e.vhostProfileShortFields(sh["p.gr"], "-"); !strings.Contains(got, " h1=100 h10=1/2/1 ") {
		t.Fatalf("p.gr: %q", got)
	}
	if got := e.vhostProfileShortFields(sh["np.gr"], "-"); !strings.Contains(got, " h1=- h10=- ") {
		t.Fatalf("np.gr: %q", got)
	}
}

// asn_top / dc_all: the busiest ASN among the addresses given, over ALL
// requests; unknown ASNs count in neither; "-" with nothing known.
func TestVhostProfileASN(t *testing.T) {
	asn := map[string]uint{"192.0.2.1": 14061, "192.0.2.2": 14061, "198.51.100.1": 6799}
	name := map[uint]string{14061: "DIGITALOCEAN-ASN", 6799: "OTENET-GR"}
	lookup := func(ip string) (uint, string) { a := asn[ip]; return a, name[a] }
	list := []vpIPN{{"192.0.2.1", 30}, {"192.0.2.2", 20}, {"198.51.100.1", 40}, {"203.0.113.9", 10}}
	top, dc := vhostProfileASN(list, 200, lookup)
	if top != "AS14061:25" || dc != "25" { // 50 of 200; the unknown address counts in neither
		t.Fatalf("got %s %s", top, dc)
	}
	// A tie goes to the lower ASN.
	if top, _ := vhostProfileASN([]vpIPN{{"192.0.2.1", 40}, {"198.51.100.1", 40}}, 80, lookup); top != "AS6799:50" {
		t.Fatalf("tie: %s", top)
	}
	for _, c := range []struct {
		list   []vpIPN
		total  int
		lookup func(string) (uint, string)
	}{{list, 200, nil}, {nil, 200, lookup}, {[]vpIPN{{"203.0.113.9", 5}}, 5, lookup}} {
		if top, dc := vhostProfileASN(c.list, c.total, c.lookup); top != "-" || dc != "-" {
			t.Fatalf("want -: %s %s", top, dc)
		}
	}
}

// noasset: per client (an IPv6 /64 is one), with the vhost's static share of
// the logged requests and no gate on it; "-" with no client at 3+ dynamic
// requests or without Signal C's maps.
func TestVhostProfileNoasset(t *testing.T) {
	v := &vhostShort{shapeOn: true, req: 100, logged: 100, static: 20,
		ipsDyn:    map[string]int{"2001:db8:1:2::1": 2, "2001:db8:1:2::2": 2, "192.0.2.1": 5, "192.0.2.2": 1},
		ipsStatic: map[string]int{"2001:db8:1:2::3": 4}}
	// The /64 (4 dynamic, assets from another of its addresses) and 192.0.2.1
	// (5, none) qualify; 192.0.2.2 has 1.
	if got := v.noasset(); got != "50/2/20" {
		t.Fatalf("noasset %q", got)
	}
	// A farm's own page-only requests drive the static share down; the
	// reading stays, with the share next to it.
	v.static = 5
	if got := v.noasset(); got != "50/2/5" {
		t.Fatalf("low static share: %q", got)
	}
	v.static, v.ipsDyn = 20, map[string]int{"192.0.2.1": 2}
	if got := v.noasset(); got != "-" {
		t.Fatalf("no client: %q", got)
	}
	if got := (&vhostShort{req: 100, static: 50}).noasset(); got != "-" {
		t.Fatalf("no maps: %q", got)
	}
	// A share rounds to 100 only when it is all of them.
	if vpPct(199, 200) != "99" || vpPct(200, 200) != "100" || vpPct(0, 0) != "-" || vpPct(1, 200) != "1" {
		t.Fatal("vpPct")
	}
	if got := (&vhostShort{shapeOn: true, originSec: 6, spanSec: 120}).originS(); got != "-" {
		t.Fatalf("no upstream: %q", got)
	}
	if got := (&vhostShort{upstream: true, originSec: 6, spanSec: 120}).originS(); got != "-" {
		t.Fatalf("no Signal C maps: %q", got)
	}
	if got := (&vhostShort{shapeOn: true, upstream: true, originSec: 6, spanSec: 120}).originS(); got != "3.0" {
		t.Fatalf("origin_s: %q", got)
	}
	// Only static requests: no dynamic one, so direct and h1 are unmeasured.
	if got := (&Engine{}).vhostProfileShortFields(&vhostShort{req: 4, logged: 4, static: 4, proto: 4}, "-"); !strings.Contains(got, " direct=- head=0 h1=- h10=0/0/0 ") {
		t.Fatalf("no dynamic: %q", got)
	}
}

// Injected WAF 403s (no access-log line) count in the request total but not
// in the logged requests ua_top and head are taken over; with none logged,
// those read "-".
func TestVhostProfileLoggedDenominator(t *testing.T) {
	v := &vhostShort{req: 10, logged: 2, uaTop: 2, head: 1, ips: map[string]int{"192.0.2.1": 10}}
	got := (&Engine{}).vhostProfileShortFields(v, "-")
	if !strings.Contains(got, " ua_top=100 ") || !strings.Contains(got, " head=50 ") || !strings.Contains(got, " net_top=100 ") {
		t.Fatalf("logged: %q", got)
	}
	v = &vhostShort{req: 10, ips: map[string]int{"192.0.2.1": 10}}
	got = (&Engine{}).vhostProfileShortFields(v, "-")
	if !strings.Contains(got, " ua_top=- ") || !strings.Contains(got, " head=- ") {
		t.Fatalf("WAF-only: %q", got)
	}
}
