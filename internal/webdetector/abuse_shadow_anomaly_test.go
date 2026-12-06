package webdetector

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestAnomalyTells(t *testing.T) {
	// A people's crowd: assets served, readers navigate, one country. The
	// tells read the browser readings (b); the whole-crowd fields stay as
	// a decoy the badge must not read.
	base := vpReadings{ok: true, ips: 300, botIPs: 10, clients: 290, staticPct: 40,
		oneshotPct: 99, oneshotN: 300, uaTopPct: 99, netTopPct: 99, ccN: 40, ccTopN: 10, geoCCKnown: 200,
		refIntPct: 70, refIntN: 400,
		b: browserReadings{oneshotPct: 30, oneshotN: 250, noassetPct: 10, noassetN: 60,
			uaTopPct: 12, netTopPct: 4, asnTopPct: 30, dcAllPct: 2,
			ccN: 3, ccTop: "GR", ccTopN: 180, geoCCKnown: 200, gateOpen: true}}
	cases := []struct {
		name string
		mod  func(r *vpReadings)
		want []string
	}{
		{"people (the whole crowd's readings are not read)", func(r *vpReadings) {}, nil},
		{"deli-sweet shape: one page, spread", func(r *vpReadings) {
			r.b.oneshotPct, r.refIntPct, r.b.ccN, r.b.ccTopN = 92, 3, 14, 62
		}, []string{tellOneshot, tellRefNone, tellCCSpread}},
		{"one UA farm", func(r *vpReadings) { r.b.oneshotPct, r.b.uaTopPct = 85, 60 }, []string{tellOneshot, tellUATop}},
		{"cloud farm", func(r *vpReadings) { r.b.noassetPct, r.b.asnTopPct, r.b.dcAllPct = 90, 70, 80 }, []string{tellNoasset, tellDCASN}},
		{"one tell alone never", func(r *vpReadings) { r.b.oneshotPct = 95 }, nil},
		{"concentration alone never", func(r *vpReadings) { r.b.uaTopPct, r.b.netTopPct, r.b.asnTopPct, r.b.dcAllPct = 90, 60, 90, 90 }, nil},
		{"two behaviour tells alone never (polis-hammam.gr, people)", func(r *vpReadings) { r.b.oneshotPct, r.refIntPct = 95, 2 }, nil},
		{"oneshot+noasset alone never", func(r *vpReadings) { r.b.oneshotPct, r.b.noassetPct = 95, 90 }, nil},
		{"two behaviour tells with a concentration one", func(r *vpReadings) { r.b.oneshotPct, r.refIntPct, r.b.uaTopPct = 95, 2, 60 },
			[]string{tellOneshot, tellRefNone, tellUATop}},
		{"noasset needs oneshot or concentration: audience is not enough (anefani.gr)", func(r *vpReadings) {
			r.b.noassetPct, r.b.ccN, r.b.ccTopN = 90, 14, 62
		}, nil},
		{"noasset next to ref_none still needs oneshot or concentration", func(r *vpReadings) {
			r.b.noassetPct, r.refIntPct, r.b.ccN, r.b.ccTopN = 90, 2, 14, 62
		}, []string{tellRefNone, tellCCSpread}},
		{"noasset with a concentration tell", func(r *vpReadings) { r.b.noassetPct, r.b.netTopPct = 90, 40 }, []string{tellNoasset, tellNetTop}},
		{"noasset next to oneshot, with audience", func(r *vpReadings) {
			r.b.noassetPct, r.b.oneshotPct, r.b.ccN, r.b.ccTopN = 90, 95, 14, 62
		}, []string{tellOneshot, tellNoasset, tellCCSpread}},
		{"asset gate shut: no asset tells", func(r *vpReadings) { r.b.gateOpen, r.b.oneshotPct, r.b.uaTopPct = false, 95, 80 }, nil},
		{"gate shut, but ref_none still reads", func(r *vpReadings) { r.b.gateOpen, r.refIntPct, r.b.uaTopPct = false, 5, 80 }, []string{tellRefNone, tellUATop}},
		{"armafabrics: static share 2 %, the browsing visitors keep the gate open", func(r *vpReadings) {
			r.staticPct, r.b.oneshotPct, r.b.ccN, r.b.ccTopN = 2, 94, 48, 60
		}, []string{tellOneshot, tellCCSpread}},
		{"bots crowd", func(r *vpReadings) { r.botIPs, r.b.oneshotPct, r.b.uaTopPct = 200, 95, 80 }, []string{tellBots}},
		{"too few browser clients", func(r *vpReadings) { r.clients, r.b.oneshotPct, r.b.uaTopPct = anomalyMinClients-1, 95, 80 }, nil},
		{"capped bot-UA set: no browser reading", func(r *vpReadings) { r.botCapped, r.b.oneshotPct, r.b.uaTopPct = true, 95, 80 }, nil},
		{"too few referred for ref_none", func(r *vpReadings) { r.refIntPct, r.refIntN, r.b.uaTopPct = 0, 20, 80 }, nil},
		{"spread with too few known", func(r *vpReadings) { r.b.oneshotPct, r.b.ccN, r.b.ccTopN, r.b.geoCCKnown = 92, 10, 5, 20 }, nil},
		{"not measured", func(r *vpReadings) { *r = vpReadings{} }, nil},
	}
	for _, c := range cases {
		r := base
		c.mod(&r)
		if got := anomalyTells(r); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: got %v want %v", c.name, got, c.want)
		}
	}
}

// The browser readings leave the bot-UA addresses out, and the asset gate
// reads the visitors who browse: a one-shot farm cannot shut it, a CDN site
// (a favicon or two from the origin) does not open it.
func TestVhostBrowserReadings(t *testing.T) {
	e := &Engine{}
	ip := func(i int) string { return fmt.Sprintf("10.0.%d.%d", i/200, i%200+1) }
	build := func(people, farm, crawlers, peopleStatic int) *vhostShort {
		v := &vhostShort{shapeOn: true, ips: map[string]int{}, ipsDyn: map[string]int{}, ipsStatic: map[string]int{}, botIPs: map[string]struct{}{}}
		i := 0
		for ; i < people; i++ { // 3 pages each, peopleStatic assets
			v.ips[ip(i)], v.ipsDyn[ip(i)] = 3+peopleStatic, 3
			if peopleStatic > 0 {
				v.ipsStatic[ip(i)] = peopleStatic
			}
		}
		for ; i < people+farm; i++ { // one page, nothing else
			v.ips[ip(i)], v.ipsDyn[ip(i)] = 1, 1
		}
		for ; i < people+farm+crawlers; i++ { // a bot UA, one page each
			v.ips[ip(i)], v.ipsDyn[ip(i)] = 1, 1
			v.botIPs[ip(i)] = struct{}{}
		}
		v.static = people * peopleStatic
		v.logged = people*(3+peopleStatic) + farm + crawlers
		return v
	}
	list := func(v *vhostShort) []vpIPN {
		out := make([]vpIPN, 0, len(v.ips))
		for k, n := range v.ips {
			out = append(out, vpIPN{k, n})
		}
		return out
	}
	staticPct := func(v *vhostShort) int { return vpPctInt(v.static, v.logged) }

	// armafabrics: 30 people with their assets, 1000 one-shot addresses.
	v := build(30, 1000, 0, 3)
	if p := staticPct(v); p >= contraMinStaticPct {
		t.Fatalf("setup: static share %d", p)
	}
	b := e.vhostBrowserReadings(v, list(v), nil, staticPct(v))
	if !b.gateOpen || b.gateBrowsing != 30 || b.gateAssets != 30 {
		t.Fatalf("farm shut the gate: %+v", b)
	}
	if b.oneshotPct < 90 || b.oneshotN != 1030 {
		t.Fatalf("oneshot: %+v", b)
	}

	// A CDN site: people browse, the origin serves a favicon only.
	v = build(40, 0, 0, 1)
	if b = e.vhostBrowserReadings(v, list(v), nil, 0); b.gateOpen {
		t.Fatalf("a CDN site opened the gate: %+v", b)
	}

	// People plus one-page crawlers: the crawlers are not read.
	v = build(60, 0, 140, 20)
	b = e.vhostBrowserReadings(v, list(v), nil, staticPct(v))
	if b.oneshotPct != 0 || b.oneshotN != 60 {
		t.Fatalf("crawlers read as one-shot browsers: %+v", b)
	}
	if whole, _ := v.oneshotCounts(); whole < 60 {
		t.Fatalf("setup: the whole crowd reads %d %% one-shot", whole)
	}
	if b.netTopPct < 0 {
		t.Fatalf("net_top not measured: %+v", b)
	}
}

// ua_top's browser reading leaves the bot UA strings out.
func TestVhostShortUATopBrowser(t *testing.T) {
	e := NewEngine(Config{Every: time.Second, Window: 2 * time.Minute, AbuseShadow: true})
	now := float64(time.Now().Unix())
	add := func(i int, ip, ua string) {
		e.ingest(LogRec{TS: now + float64(i)*0.001, IP: ip, Host: "ua.example.gr", Method: "get", URI: "/p",
			Proto: "http/2.0", UA: ua, Status: 200}, "raw")
	}
	for i := 0; i < 30; i++ {
		add(i, fmt.Sprintf("10.1.0.%d", i+1), "mozilla/5.0 (compatible; googlebot/2.1; +http://www.google.com/bot.html)")
	}
	for i := 0; i < 10; i++ {
		add(100+i, fmt.Sprintf("10.2.0.%d", i+1), fmt.Sprintf("mozilla/5.0 (windows nt 10.0) chrome/%d.0", 100+i%5))
	}
	v := e.vhostProfileShort("ua.example.gr")
	if v == nil {
		t.Fatal("no window")
	}
	if got := vpPctInt(v.uaTop, v.logged); got != 75 {
		t.Fatalf("whole ua_top %d", got)
	}
	if got := vpPctInt(v.uaTopBrowser, v.uaBrowser); got != 20 {
		t.Fatalf("browser ua_top %d", got)
	}
}

func TestAnomalyMarks_TTLAndClear(t *testing.T) {
	s := &anomalyMarkStore{m: map[string]anomalyMark{}}
	now := time.Unix(1_800_000_000, 0)
	s.set("a.gr", []string{tellOneshot, tellUATop}, now)
	if got := s.get("a.gr", now.Add(time.Minute)); len(got) != 2 {
		t.Fatalf("get: %v", got)
	}
	if got := s.get("a.gr", now.Add(anomalyMarkTTL)); got != nil {
		t.Fatalf("expired mark read: %v", got)
	}
	s.set("a.gr", []string{tellOneshot}, now)
	s.set("a.gr", nil, now) // a later reading with no badge clears it
	if got := s.get("a.gr", now); got != nil {
		t.Fatalf("cleared mark read: %v", got)
	}
}

// The badge reaches an admin caller only: the tells are operator policy.
func TestAnomalyDecorate_AdminOnly(t *testing.T) {
	anomalyMarks.reset()
	t.Cleanup(anomalyMarks.reset)
	anomalyMarks.set("shop.example.com", []string{tellOneshot, tellCCSpread}, time.Now())
	req := func(admin bool) *http.Request {
		r := httptest.NewRequest(http.MethodGet, "/x", nil)
		if admin {
			return r.WithContext(adminCtx())
		}
		return r.WithContext(scopedCtx("shop.example.com"))
	}
	if rows := decorateAnomalyShort(req(false), []ShortRow{{Host: "shop.example.com"}}); rows[0].AnomalyTells != nil {
		t.Fatal("a scoped caller got the tells (short)")
	}
	if rows := decorateAnomalySuspicious(req(false), []SuspiciousRow{{Host: "shop.example.com"}}); rows[0].AnomalyTells != nil {
		t.Fatal("a scoped caller got the tells (suspicious)")
	}
	if rows := decorateAnomalyShort(req(true), []ShortRow{{Host: "shop.example.com"}}); len(rows[0].AnomalyTells) != 2 {
		t.Fatalf("admin short: %v", rows[0].AnomalyTells)
	}
	if rows := decorateAnomalySuspicious(req(true), []SuspiciousRow{{Host: "shop.example.com"}}); len(rows[0].AnomalyTells) != 2 {
		t.Fatalf("admin suspicious: %v", rows[0].AnomalyTells)
	}
}

// /api/v1/challenge/vhost is read by scoped callers too: the tells reach an
// admin only.
func TestHandleChallengeVhost_AnomalyAdminOnly(t *testing.T) {
	e, mux := newStep3Engine(t)
	if e.chalAPI == nil {
		t.Skip("engine has no challenge API store")
	}
	anomalyMarks.reset()
	t.Cleanup(anomalyMarks.reset)
	e.chalAPI.RecordVhostManual("shop.example.com", true, time.Hour, "manual")
	anomalyMarks.set("shop.example.com", []string{tellOneshot, tellUATop}, time.Now())
	read := func(ctxAdmin bool) ChallengeVhostState {
		t.Helper()
		ctx := scopedCtx("shop.example.com")
		if ctxAdmin {
			ctx = adminCtx()
		}
		rr := get(mux, ctx, "/api/v1/challenge/vhost?host=shop.example.com")
		if rr.Code != http.StatusOK {
			t.Fatalf("status %d: %s", rr.Code, rr.Body.String())
		}
		var v ChallengeVhostState
		if err := json.Unmarshal(rr.Body.Bytes(), &v); err != nil {
			t.Fatal(err)
		}
		return v
	}
	if v := read(false); v.AnomalyTells != nil {
		t.Fatalf("a scoped caller got the tells: %v", v.AnomalyTells)
	}
	if v := read(true); len(v.AnomalyTells) != 2 {
		t.Fatalf("admin: %v", v.AnomalyTells)
	}
}

// A vhost the run no longer renders loses its badge at that run.
func TestVhostFeatures_DropsMarksOfHostsNotRendered(t *testing.T) {
	resetVhostFeaturesForTest()
	anomalyMarks.reset()
	t.Cleanup(func() { resetVhostFeaturesForTest(); anomalyMarks.reset() })
	orig := vhostFeaturesLog
	vhostFeaturesLog = func(string) {}
	t.Cleanup(func() { vhostFeaturesLog = orig })
	now := time.Now()
	anomalyMarks.set("gone.gr", []string{tellOneshot, tellUATop}, now)
	e := NewEngine(Config{Every: 5 * time.Second, Window: 2 * time.Minute, AbuseShadow: true})
	e.longwin.Tick(now, map[string]MiniMetrics{"other.gr": {RPSTotal: 1, UniqueIPs: 30}})
	e.emitAbuseShadowVhostFeatures(now)
	if got := AnomalyTells("gone.gr"); got != nil {
		t.Fatalf("a host the run did not render kept its badge: %v", got)
	}
}

// vh_anom= on the challenge lines: the tells when the run read the vhost and
// a badge fired, "-" when it read it and none did, absent when it did not.
func TestVhAnomSuffix(t *testing.T) {
	anomalyMarks.reset()
	t.Cleanup(anomalyMarks.reset)
	now := time.Now()
	anomalyMarks.set("farm.gr", []string{tellOneshot, tellCCSpread}, now)
	anomalyMarks.set("people.gr", nil, now)
	if got := VhAnomSuffix("Farm.GR"); got != " vh_anom=oneshot+cc_spread" {
		t.Fatalf("farm: %q", got)
	}
	if got := VhAnomSuffix("people.gr"); got != " vh_anom=-" {
		t.Fatalf("read, no badge: %q", got)
	}
	if got := VhAnomSuffix("unread.gr"); got != "" {
		t.Fatalf("not read must be absent: %q", got)
	}
	// The table badge still reads a read-with-none host as no badge.
	if AnomalyTells("people.gr") != nil {
		t.Fatal("a read-with-none host must carry no badge")
	}
	// It rides on the solved, reject and confirm lines.
	s := ChallengeSolve{IP: "192.0.2.1", Host: "farm.gr", URI: "/", VhAnom: VhAnomSuffix("farm.gr")}
	for name, l := range map[string]string{"solved": s.SolvedLine(), "reject": s.RejectLine(), "confirm": s.ConfirmLine()} {
		if !strings.HasSuffix(l, " vh_anom=oneshot+cc_spread") {
			t.Errorf("%s line: %s", name, l)
		}
	}
}

func TestBrowserFields(t *testing.T) {
	r := vpReadings{ok: true, b: browserReadings{oneshotPct: 94, oneshotN: 299, noassetPct: -1, uaTopPct: 15, netTopPct: 12,
		asn: 6799, asnTopPct: 30, dcAllPct: 0, ccN: 48, ccTop: "US", ccTopN: 64, geoCCKnown: 200,
		gateBrowsing: 25, gateAssets: 18, gateOpen: true, shape: true}}
	want := " b_oneshot=94/299 b_noasset=- b_ua_top=15 b_net_top=12 b_asn_top=AS6799:30 b_dc_all=0 b_cc_top=US:32/200/48 b_gate=18/25/1"
	if got := browserFields(r); got != want {
		t.Fatalf("got  %q\nwant %q", got, want)
	}
	r.b = browserReadings{oneshotPct: -1, noassetPct: -1, uaTopPct: -1, netTopPct: -1}
	if got := browserFields(r); got != " b_oneshot=- b_noasset=- b_ua_top=- b_net_top=- b_asn_top=- b_dc_all=- b_cc_top=- b_gate=-/-/0" {
		t.Fatalf("unmeasured: %q", got)
	}
}
