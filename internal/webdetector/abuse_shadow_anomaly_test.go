package webdetector

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestAnomalyTells(t *testing.T) {
	// A people's crowd: assets served, readers navigate, one country.
	base := vpReadings{ok: true, ips: 300, botIPs: 10, staticPct: 40,
		oneshotPct: 30, oneshotN: 250, noassetPct: 10, noassetN: 60, refIntPct: 70, refIntN: 400,
		uaTopPct: 12, netTopPct: 4, asnTopPct: 30, dcAllPct: 2,
		ccN: 3, ccTop: "GR", ccTopN: 180, geoCCKnown: 200}
	cases := []struct {
		name string
		mod  func(r *vpReadings)
		want []string
	}{
		{"people", func(r *vpReadings) {}, nil},
		{"deli-sweet shape: one page, spread", func(r *vpReadings) {
			r.oneshotPct, r.refIntPct, r.ccN, r.ccTopN = 92, 3, 14, 62
		}, []string{tellOneshot, tellRefNone, tellCCSpread}},
		{"one UA farm", func(r *vpReadings) { r.oneshotPct, r.uaTopPct = 85, 60 }, []string{tellOneshot, tellUATop}},
		{"cloud farm", func(r *vpReadings) { r.noassetPct, r.asnTopPct, r.dcAllPct = 90, 70, 80 }, []string{tellNoasset, tellDCASN}},
		{"one tell alone never", func(r *vpReadings) { r.oneshotPct = 95 }, nil},
		{"concentration alone never", func(r *vpReadings) { r.uaTopPct, r.netTopPct, r.asnTopPct, r.dcAllPct = 90, 60, 90, 90 }, nil},
		{"two behaviour tells", func(r *vpReadings) { r.oneshotPct, r.refIntPct = 95, 2 }, []string{tellOneshot, tellRefNone}},
		{"behind a CDN: no asset tells", func(r *vpReadings) { r.staticPct, r.oneshotPct, r.uaTopPct = 0, 95, 80 }, nil},
		{"CDN, but ref_none still reads", func(r *vpReadings) { r.staticPct, r.refIntPct, r.uaTopPct = 0, 5, 80 }, []string{tellRefNone, tellUATop}},
		{"bots crowd", func(r *vpReadings) { r.botIPs, r.oneshotPct, r.uaTopPct = 200, 95, 80 }, []string{tellBots}},
		{"too few referred for ref_none", func(r *vpReadings) { r.refIntPct, r.refIntN, r.uaTopPct = 0, 20, 80 }, nil},
		{"spread with too few known", func(r *vpReadings) { r.oneshotPct, r.ccN, r.ccTopN, r.geoCCKnown = 92, 10, 5, 20 }, nil},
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
