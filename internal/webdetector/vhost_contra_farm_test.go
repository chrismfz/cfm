package webdetector

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"cfm/internal/logging"
)

// The contra_farm shadow: one would_arm line per episode on an unarmed vhost
// below the uniqIP bar whose crowd reads contra and whose last farm arm
// lifted within 24 h; nothing for a host with no farm arm in memory, an
// armed host, one at the bar, one without contra, an excluded host, or past
// the 24 h.
func TestContraFarmShadow(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "cfm.challenges.json.log")
	logging.SetChallengeJSONPathForTest(p)
	logging.ConfigureChallengeLogs(true, true)
	t.Cleanup(func() {
		logging.ConfigureChallengeLogs(true, false)
		logging.SetChallengeJSONPathForTest("")
		vhostArms.reset()
		resetVhostFeaturesForTest()
	})
	vhostArms.reset()
	resetVhostFeaturesForTest()
	e := &Engine{}
	e.cfg.ChallengeLog = true
	e.cfg.ChallengeSuspiciousUniqIPOn = 150
	e.cfg.ChallengeSuspiciousHolddown = 25 * time.Minute
	e.challengeExcludes = newExcludeStore(filepath.Join(dir, "ch.json"))
	now := time.Now()
	contra := vpReadings{ok: true, ips: 120, clients: 120, staticPct: 30, oneshotPct: 85, oneshotN: 100, uaTopPct: 60}
	if vhostContra(contra) == "-" {
		t.Fatal("precondition: the readings read contra")
	}
	// farm.gr: a farm arm lifted 2 h ago
	vhostArms.rememberLift("farm.gr", armLift{at: now.Add(-2 * time.Hour), farm: true, farmAt: now.Add(-2 * time.Hour)}, now)
	// later.gr: a farm arm 5 h ago, then a non-farm lift 1 h ago: the farm is still remembered
	vhostArms.rememberLift("later.gr", armLift{at: now.Add(-5 * time.Hour), farm: true, farmAt: now.Add(-5 * time.Hour)}, now.Add(-5*time.Hour))
	vhostArms.rememberLift("later.gr", armLift{at: now.Add(-time.Hour)}, now.Add(-time.Hour))
	// old.gr: a farm arm 25 h ago
	vhostArms.rememberLift("old.gr", armLift{at: now.Add(-25 * time.Hour), farm: true, farmAt: now.Add(-25 * time.Hour)}, now)
	row := func(h string, uniq int) SuspiciousRow { return SuspiciousRow{Host: h, UniqueIPs: uniq, Score: 0.5} }
	e.contraFarmShadow(row("farm.gr", 120), "none", contra, " ua_top=60 contra=oneshot+ua_top", now)
	e.contraFarmShadow(row("farm.gr", 120), "none", contra, "", now.Add(10*time.Minute)) // same episode
	e.contraFarmShadow(row("later.gr", 120), "none", contra, "", now)
	e.contraFarmShadow(row("old.gr", 120), "none", contra, "", now)                         // past 24 h
	e.contraFarmShadow(row("nofarm.gr", 120), "none", contra, "", now)                      // no farm arm
	e.contraFarmShadow(row("farm.gr", 120), "auto", contra, "", now.Add(time.Hour))         // armed
	e.contraFarmShadow(row("farm.gr", 150), "none", contra, "", now.Add(2*time.Hour))       // at the bar
	e.contraFarmShadow(row("farm.gr", 120), "none", vpReadings{}, "", now.Add(3*time.Hour)) // no contra
	// own.gr: over the bar only by the challenge page's own addresses: read
	vhostArms.rememberLift("own.gr", armLift{at: now, farm: true, farmAt: now}, now)
	own := row("own.gr", 170)
	own.OwnKnown, own.OwnFrac, own.NoOwnKnown, own.UniqNoOwn = true, 0.4, true, 120
	e.contraFarmShadow(own, "none", contra, "", now)
	if !e.challengeExcludes.Add("host", "later.gr", nil) {
		t.Fatal("exclude")
	}
	e.contraFarmShadow(row("later.gr", 120), "none", contra, "", now.Add(time.Hour)) // excluded
	// a new episode on farm.gr past the holddown
	e.contraFarmShadow(row("farm.gr", 120), "none", contra, "", now.Add(30*time.Minute))
	b, _ := os.ReadFile(p)
	got := string(b)
	if n := strings.Count(got, `"reason":"contra_farm"`); n != 4 {
		t.Fatalf("would_arm lines = %d, want 4 (farm.gr twice, later.gr and own.gr once):\n%s", n, got)
	}
	for _, want := range []string{`"host":"farm.gr"`, `"host":"later.gr"`, `"farm_ago":"120.0m"`, `"contra":"oneshot+ua_top"`, `"ua_top":60`} {
		if !strings.Contains(got, want) {
			t.Fatalf("want %s in\n%s", want, got)
		}
	}
	if strings.Contains(got, `"dup"`) {
		t.Fatalf("a field written twice:\n%s", got)
	}
	for _, not := range []string{"old.gr", "nofarm.gr"} {
		if strings.Contains(got, not) {
			t.Fatalf("%s should not read contra_farm:\n%s", not, got)
		}
	}
}

// A real farm arm's lift remembers the farm (armRecord.lift), across a later
// lift that is not one; a www. host reads its apex's farm arm; a bypassed
// host writes nothing.
func TestContraFarmShadow_LedgerAndTwins(t *testing.T) {
	l := newArmLedger()
	t0 := time.Unix(1_800_000_000, 0)
	l.openArm("shop.gr", "uniqip_on", SuspiciousRow{}, 25*time.Minute, 1, t0)
	armFarmCrowd(t, l, "shop.gr")
	l.closeArm("shop.gr", t0.Add(30*time.Minute))
	l.openArm("shop.gr", "uniqip_on", SuspiciousRow{}, 25*time.Minute, 1, t0.Add(5*time.Hour))
	l.closeArm("shop.gr", t0.Add(5*time.Hour+30*time.Minute)) // nobody challenged: not a farm
	if ago, ok := l.lastFarmLift("shop.gr", t0.Add(6*time.Hour)); !ok || ago != 5*time.Hour+30*time.Minute {
		t.Fatalf("shop.gr: %s %v", ago, ok)
	}
	if ago, ok := l.lastFarmLift("www.shop.gr", t0.Add(6*time.Hour)); !ok || ago != 5*time.Hour+30*time.Minute {
		t.Fatalf("www twin: %s %v", ago, ok)
	}
	if _, ok := l.lastFarmLift("shop.gr", t0.Add(30*time.Minute+armFarmMemory)); ok {
		t.Fatal("past armFarmMemory")
	}

	dir := t.TempDir()
	p := filepath.Join(dir, "cfm.challenges.json.log")
	logging.SetChallengeJSONPathForTest(p)
	logging.ConfigureChallengeLogs(true, true)
	t.Cleanup(func() {
		logging.ConfigureChallengeLogs(true, false)
		logging.SetChallengeJSONPathForTest("")
		vhostArms.reset()
		resetVhostFeaturesForTest()
	})
	vhostArms.reset()
	resetVhostFeaturesForTest()
	now := time.Now()
	vhostArms.rememberLift("byp.gr", armLift{at: now.Add(-time.Hour), farm: true, farmAt: now.Add(-time.Hour)}, now)
	e := &Engine{}
	e.cfg.ChallengeLog = true
	e.cfg.ChallengeSuspiciousUniqIPOn = 150
	e.cfg.ChallengeHostBypass = []string{"byp.gr"}
	contra := vpReadings{ok: true, ips: 120, clients: 120, staticPct: 30, oneshotPct: 85, oneshotN: 100, uaTopPct: 60}
	e.contraFarmShadow(SuspiciousRow{Host: "byp.gr", UniqueIPs: 120}, "none", contra, "", now)
	if b, _ := os.ReadFile(p); strings.Contains(string(b), "contra_farm") {
		t.Fatalf("a bypassed host wrote a line:\n%s", b)
	}
}
