package webdetector

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"cfm/internal/logging"
)

// motopegasus.com on 2026-12-24 19:12: 52 clients, all one page, 22
// countries, and the farm itself had closed the live asset gate.
func farmCrowd() vpReadings {
	return vpReadings{ok: true, ips: 70, clients: 52, staticPct: 2, b: browserReadings{
		oneshotPct: 100, oneshotN: 52, uaTopPct: 10, netTopPct: 5, asnTopPct: 10, dcAllPct: 5,
		ccN: 22, geoCCKnown: 52, ccTop: "BR", ccTopN: 9, shape: true}}
}

func TestOneshotCrowdGate(t *testing.T) {
	r := farmCrowd()
	if anomalyTells(r) != nil {
		t.Fatal("precondition: the badge misses the crowd, its gate is shut")
	}
	if _, ok := oneshotCrowd(r, false); ok {
		t.Fatal("no gate, live or remembered: nothing is known about the assets")
	}
	if g, ok := oneshotCrowd(r, true); !ok || g != "memory" {
		t.Fatalf("remembered gate: %q %v", g, ok)
	}
	if r.b.gateOpen {
		t.Fatal("the caller's readings changed")
	}
	live := r
	live.b.gateOpen = true
	if g, ok := oneshotCrowd(live, false); !ok || g != "live" {
		t.Fatalf("live gate: %q %v", g, ok)
	}
	for name, mut := range map[string]func(*vpReadings){
		"one country":       func(r *vpReadings) { r.b.ccTopN = 40 },
		"few countries":     func(r *vpReadings) { r.b.ccN = 7 },
		"people browse":     func(r *vpReadings) { r.b.oneshotPct = 55 },
		"small crowd":       func(r *vpReadings) { r.b.oneshotN = 49 },
		"mostly crawlers":   func(r *vpReadings) { r.botIPs = 40 },
		"capped bot-UA set": func(r *vpReadings) { r.botCapped = true },
		"no asset tell, from outside": func(r *vpReadings) {
			r.b.oneshotPct, r.refIntPct, r.refIntN = 10, 0, 90
		},
		"concentration only": func(r *vpReadings) { r.b.ccTopN, r.b.uaTopPct = 40, 90 },
	} {
		x := farmCrowd()
		mut(&x)
		if _, ok := oneshotCrowd(x, true); ok {
			t.Errorf("%s: should not read as the crowd", name)
		}
	}
}

func TestAssetGateMem(t *testing.T) {
	g := newAssetGateMem()
	t0 := time.Unix(1_800_000_000, 0).Truncate(time.Hour)
	for i := 0; i < 12; i++ { // many runs of one hour are one hour
		g.note("a.gr", t0.Add(time.Duration(i)*5*time.Minute))
	}
	g.note("a.gr", t0.Add(time.Hour))
	if g.open("a.gr", t0.Add(time.Hour)) {
		t.Fatal("two hours are not enough")
	}
	g.note("a.gr", t0.Add(2*time.Hour))
	if !g.open("a.gr", t0.Add(2*time.Hour)) || !g.open("a.gr", t0.Add(23*time.Hour)) {
		t.Fatal("three open hours of the last 24")
	}
	if g.open("a.gr", t0.Add(24*time.Hour)) {
		t.Fatal("the first hour is out of the window")
	}
	if g.open("b.gr", t0) {
		t.Fatal("an unseen host is unknown, not open")
	}
	g.prune(t0.Add(25 * time.Hour))
	if len(g.m) != 1 {
		t.Fatal("pruned with an hour left")
	}
	g.prune(t0.Add(26 * time.Hour))
	if len(g.m) != 0 {
		t.Fatal("not pruned")
	}
}

func TestOneshotCrowdShadow(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "cfm.challenges.json.log")
	logging.SetChallengeJSONPathForTest(p)
	logging.ConfigureChallengeLogs(true, true)
	t.Cleanup(func() {
		logging.ConfigureChallengeLogs(true, false)
		logging.SetChallengeJSONPathForTest("")
		resetVhostFeaturesForTest()
	})
	resetVhostFeaturesForTest()
	e := &Engine{}
	e.cfg.ChallengeLog = true
	e.cfg.ChallengeSuspiciousUniqIPOn = 150
	e.cfg.ChallengeSuspiciousHolddown = 25 * time.Minute
	e.challengeExcludes = newExcludeStore(filepath.Join(dir, "ch.json"))
	now := time.Now()
	v := &vhostShort{shapeOn: true, // one page, two assets (not enough), a person, a bot UA
		ipsDyn:    map[string]int{"192.0.2.1": 1, "192.0.2.2": 1, "192.0.2.3": 4, "192.0.2.4": 4},
		ipsStatic: map[string]int{"192.0.2.2": 2, "192.0.2.3": 3, "192.0.2.4": 9},
		botIPs:    map[string]struct{}{"192.0.2.4": {}}}
	row := func(h string, uniq int) SuspiciousRow { return SuspiciousRow{Host: h, UniqueIPs: uniq, Score: 0.5} }
	run := func(h string, uniq int, chal string, r vpReadings, at time.Time) {
		e.oneshotCrowdShadow(row(h, uniq), chal, v, r, " clients=52 contra=-", at)
	}
	quiet := vpReadings{ok: true, ips: 25, clients: 22, staticPct: 60, b: browserReadings{gateOpen: true}}

	run("cold.gr", 143, "none", farmCrowd(), now) // no memory of its assets
	for _, h := range []string{"moto.gr", "armed.gr", "bar.gr", "excl.gr", "byp.gr", "own.gr", "off.gr"} {
		for i := 3; i > 0; i-- {
			run(h, 25, "none", quiet, now.Add(-time.Duration(i)*time.Hour))
		}
	}
	if !e.challengeExcludes.Add("host", "excl.gr", nil) {
		t.Fatal("exclude")
	}
	run("moto.gr", 143, "none", farmCrowd(), now)
	run("moto.gr", 143, "none", farmCrowd(), now.Add(5*time.Minute)) // same episode
	run("moto.gr", 143, "none", farmCrowd(), now.Add(30*time.Minute))
	run("armed.gr", 143, "auto", farmCrowd(), now)
	run("bar.gr", 150, "none", farmCrowd(), now)
	run("excl.gr", 143, "none", farmCrowd(), now)
	e.cfg.ChallengeHostBypass = []string{"byp.gr"}
	run("byp.gr", 143, "none", farmCrowd(), now)
	e.cfg.ChallengeLog = false
	run("off.gr", 143, "none", farmCrowd(), now)
	e.cfg.ChallengeLog = true
	// own.gr: over the bar only by the challenge page's own addresses.
	own := row("own.gr", 170)
	own.OwnKnown, own.OwnFrac, own.NoOwnKnown, own.UniqNoOwn = true, 0.4, true, 120
	e.oneshotCrowdShadow(own, "none", v, farmCrowd(), "", now)

	// ad.gr: 12 of its 40 arrivals (30 %) came from a search: held, not
	// silent. few.gr: 4 of 40, under the bar.
	vhostVol = newVhostVolStore()
	at := volT0
	volUp(vhostVol, at.Add(-5*volBin), at)
	for h, ext := range map[string]int{"ad.gr": 12, "few.gr": 4} {
		for i := 0; i < 40; i++ {
			ref := ""
			if i < ext {
				ref = "https://www.google.com/"
			}
			r := volRec(fmt.Sprintf("10.9.0.%d", i+1), "/p", ref, volChrome)
			r.Host = h
			vhostVol.observe(r, h, at)
		}
	}
	volNow(vhostVol, at.Add(volBin+time.Second))
	for _, h := range []string{"ad.gr", "few.gr"} {
		for i := 3; i > 0; i-- {
			run(h, 25, "none", quiet, at.Add(-time.Duration(i)*time.Hour))
		}
		run(h, 143, "none", farmCrowd(), at.Add(volBin+time.Second))
	}
	// Two bins on nobody arrived: ad.gr writes its own would_arm line inside
	// the held line's holddown.
	volNow(vhostVol, at.Add(3*volBin+time.Second))
	run("ad.gr", 143, "none", farmCrowd(), at.Add(3*volBin+time.Second))

	b, _ := os.ReadFile(p)
	got := string(b)
	if strings.Count(got, `"action":"would_arm_held"`) != 1 {
		t.Fatalf("want one held line:\n%s", got)
	}
	ad, few := onlyHost(got, "ad.gr"), onlyHost(got, "few.gr")
	if len(ad) != 2 || !strings.Contains(ad[0], `"held_by":"ref_ext"`) || !strings.Contains(ad[1], `"action":"would_arm"`) {
		t.Fatalf("ad.gr: %v", ad)
	}
	if len(few) != 1 || !strings.Contains(few[0], `"action":"would_arm"`) || !strings.Contains(few[0], `"ref_ext":"10/40"`) {
		t.Fatalf("few.gr: %v", few)
	}
	if len(onlyHost(got, "own.gr")) != 1 {
		t.Fatalf("own.gr: the own endpoints' addresses counted:\n%s", got)
	}
	if n := strings.Count(got, `"reason":"oneshot_crowd"`); n != 6 || len(onlyHost(got, "moto.gr")) != 2 {
		t.Fatalf("lines = %d, want 6 (moto.gr and ad.gr twice, few.gr and own.gr once):\n%s", n, got)
	}
	for _, want := range []string{`"reason":"oneshot_crowd"`, `"gate":"memory"`, `"people":"1/3"`, `"held_by":"-"`, `"ref_ext":"-"`, `"b_cc_top":"BR:17/52/22"`} {
		if !strings.Contains(got, want) {
			t.Fatalf("want %s in\n%s", want, got)
		}
	}
	if strings.Contains(got, `"dup"`) {
		t.Fatalf("a field written twice:\n%s", got)
	}
}

func onlyHost(s, host string) []string {
	var out []string
	for _, l := range strings.Split(s, "\n") {
		if strings.Contains(l, `"host":"`+host+`"`) {
			out = append(out, l)
		}
	}
	return out
}

func TestRefExtHolds(t *testing.T) {
	vr := func(ext, entries, n int) volReading {
		return volReading{haveRef: true, ext: ext, entries: entries, n: n}
	}
	for _, c := range []struct {
		name string
		r    volReading
		want bool
	}{
		{"a campaign", vr(45, 100, 150), true},
		{"exactly 20 %", vr(20, 100, 100), true},
		{"19 %", vr(19, 100, 100), false},
		{"exactly 20 entries", vr(4, 20, 20), true},
		{"19 entries", vr(19, 19, 19), false},
		{"exactly 30 % of the bin", vr(30, 30, 100), true},
		{"a farm on the site's own Referer", vr(29, 29, 100), false},
		{"unread", volReading{ext: 90, entries: 100, n: 100}, false},
	} {
		if got := refExtHolds(c.r); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}

// The vhost_features run feeds the memory: a vhost serving its own assets is
// booked, one with pages only is not.
func TestVhostFeatures_FeedsAssetGate(t *testing.T) {
	resetVhostFeaturesForTest()
	orig := vhostFeaturesLog
	vhostFeaturesLog = func(string) {}
	t.Cleanup(func() { vhostFeaturesLog = orig; resetVhostFeaturesForTest() })
	now := time.Now()
	e := NewEngine(Config{Every: 5 * time.Second, Window: 2 * time.Minute, AbuseShadow: true, AbuseShadowRateOutlier: true})
	for i := 0; i < 30; i++ {
		for j, u := range []string{"/", "/a.css", "/b.js", "/c.png"} {
			for _, h := range []string{"own.gr", "bare.gr"} {
				if h == "bare.gr" && j > 0 {
					continue
				}
				e.ingest(LogRec{TS: float64(now.Unix()) + float64(i)*0.01, IP: ipN("10.7", i), Host: h, Method: "get", URI: u, Proto: "http/2.0", UA: volChrome, Status: 200}, "raw")
			}
		}
	}
	e.longwin.Tick(now, map[string]MiniMetrics{"own.gr": {RPSTotal: 1, UniqueIPs: 30}, "bare.gr": {RPSTotal: 1, UniqueIPs: 30}})
	assetGates.note("gone.gr", now.Add(-25*time.Hour))
	e.emitAbuseShadowVhostFeatures(now)
	if assetGates.m["gone.gr"] != nil {
		t.Fatal("the run did not prune")
	}
	if assetGates.m["own.gr"] == nil || assetGates.m["bare.gr"] != nil {
		t.Fatalf("booked: %v", assetGates.m)
	}
}
