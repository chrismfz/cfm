package webdetector

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	core "cfm/internal/detectors/core"
	"cfm/internal/logging"
)

// p4TickEngine is the real tick (emitIPChallenges) with the uniqIP arm on
// at 5 addresses, the hard cap at 1000, a 25 min holddown, and a score that
// never arms or holds by itself.
func p4TickEngine(t *testing.T) (*Engine, string) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "cfm.challenges.json.log")
	logging.SetChallengeJSONPathForTest(p)
	logging.ConfigureChallengeLogs(true, true)
	t.Cleanup(func() { logging.ConfigureChallengeLogs(true, false); logging.SetChallengeJSONPathForTest("") })
	vhostArms.reset()
	t.Cleanup(vhostArms.reset)
	e := newTickTestEngine(t)
	e.cfg.ChallengeLog = true
	e.cfg.ChallengeSuspiciousScoreOn = 0.9
	e.cfg.ChallengeSuspiciousScoreOff = 0.6
	e.cfg.ChallengeSuspiciousMinUniqIP = 1
	e.cfg.ChallengeSuspiciousUniqIP = true
	e.cfg.ChallengeSuspiciousUniqIPOn = 5
	e.cfg.ChallengeSuspiciousUniqIPOff = 2
	e.cfg.ChallengeSuspiciousUniqIPMax = 1000
	e.cfg.ChallengeSuspiciousHolddown = 25 * time.Minute
	e.longwin = NewLongWindow(10*time.Minute, time.Minute, fixedScorer{0.1})
	return e, p
}

// p4Tick feeds the long window ips addresses on host (0 = nothing) and runs
// one real tick at at; it reports whether host is armed after it.
func p4Tick(t *testing.T, e *Engine, host string, ips int, at time.Time) bool {
	t.Helper()
	m := map[string]MiniMetrics{"other.gr": {RPSTotal: 1, RPS2xx: 1, UniqueIPs: 1}}
	if ips > 0 {
		m[host] = MiniMetrics{RPSTotal: 10, RPS2xx: 10, UniqueIPs: ips}
	}
	e.longwin.Tick(at, m)
	done := make(chan struct{})
	go func() {
		defer close(done)
		e.emitIPChallenges(at, make(chan core.Alert, 256))
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the tick hung (a lock taken twice)")
	}
	e.vhostMu.Lock()
	defer e.vhostMu.Unlock()
	return e.vhostUnderAttack[host]
}

// markPeople gives host's open arm the humans reading with aud_ok, as
// checkHumans does once 30+ challenged browser clients solved at 30 %+
// from one country.
func markPeople(t *testing.T, host string, audOK bool) {
	t.Helper()
	vhostArms.mu.Lock()
	defer vhostArms.mu.Unlock()
	a := vhostArms.open[host]
	if a == nil {
		t.Fatalf("no open arm for %s", host)
	}
	a.liftHumans = time.Minute
	a.audOK = audOK
}

// The humans lift, end to end on the real tick: off, a people's arm stays
// for the holddown; on, it is lifted at once (auto_off reason=humans, the
// outcome off_reason=humans), the crowd still there does not arm it again
// for one holddown (arm_held_humans), and it arms again after the rest.
// Without aud_ok, nothing changes.
func TestP4_HumansLiftEndToEnd(t *testing.T) {
	t.Cleanup(func() { ConfigureChallengeVhostHumansLift(false) })
	host := "people.gr"
	now := time.Now()

	e, p := p4TickEngine(t)
	if !p4Tick(t, e, host, 10, now) {
		t.Fatal("precondition: the uniqIP crowd arms")
	}
	markPeople(t, host, true)
	ConfigureChallengeVhostHumansLift(false)
	if !p4Tick(t, e, host, 10, now.Add(time.Minute)) {
		t.Fatal("switch off: the holddown keeps a people's arm")
	}

	ConfigureChallengeVhostHumansLift(true)
	if p4Tick(t, e, host, 10, now.Add(2*time.Minute)) {
		t.Fatal("switch on: a people's arm with aud_ok is lifted inside the holddown")
	}
	if p4Tick(t, e, host, 10, now.Add(3*time.Minute)) {
		t.Fatal("the crowd still there must not arm it again during the rest")
	}
	if !p4Tick(t, e, host, 10, now.Add(28*time.Minute)) {
		t.Fatal("after one holddown of rest the crowd arms it again")
	}
	b, _ := os.ReadFile(p)
	lines := string(b)
	if !strings.Contains(lines, `"reason":"humans"`) || !strings.Contains(lines, `"arm_held_humans"`) {
		t.Fatalf("want auto_off reason=humans and arm_held_humans lines:\n%s", lines)
	}
	if n := strings.Count(lines, `"arm_held_humans"`); n != 1 {
		t.Fatalf("arm_held_humans is throttled: %d lines", n)
	}

	// Without aud_ok (a crowd from many countries): today's hold.
	host2 := "mixed.gr"
	if !p4Tick(t, e, host2, 10, now) {
		t.Fatal("precondition: arms")
	}
	markPeople(t, host2, false)
	if !p4Tick(t, e, host2, 10, now.Add(2*time.Minute)) {
		t.Fatal("no aud_ok: the holddown keeps the arm")
	}
}

// Over the uniqIP hard cap the humans lift is withheld: the cap breaks the
// rest, so a lift there would be undone on the next tick (an off / on pair
// with alerts every hour).
func TestP4_HumansLiftWithheldOverTheCap(t *testing.T) {
	t.Cleanup(func() { ConfigureChallengeVhostHumansLift(false) })
	ConfigureChallengeVhostHumansLift(true)
	host := "peak.gr"
	now := time.Now()
	e, p := p4TickEngine(t)
	e.cfg.ChallengeSuspiciousUniqIPMax = 8
	if !p4Tick(t, e, host, 50, now) {
		t.Fatal("precondition: uniqip_max arms")
	}
	markPeople(t, host, true)
	if !p4Tick(t, e, host, 50, now.Add(2*time.Minute)) || !p4Tick(t, e, host, 50, now.Add(3*time.Minute)) {
		t.Fatal("over the cap: no humans lift")
	}
	b, _ := os.ReadFile(p)
	if n := strings.Count(string(b), `"action":"auto_on"`); n != 1 {
		t.Fatalf("auto_on lines %d, want 1", n)
	}
	// Under the cap again, the lift applies.
	if p4Tick(t, e, host, 6, now.Add(14*time.Minute)) {
		t.Fatal("under the cap: the humans lift")
	}
}

// The OFF alert of a humans lift says why; a zero holddown still rests.
func TestP4_HumansLiftAlertReasonAndZeroHolddown(t *testing.T) {
	t.Cleanup(func() { ConfigureChallengeVhostHumansLift(false) })
	ConfigureChallengeVhostHumansLift(true)
	host := "alert.gr"
	now := time.Now()
	e, _ := p4TickEngine(t)
	e.cfg.ChallengeNotify = true
	e.cfg.ChallengeSuspiciousHolddown = 0
	if !p4Tick(t, e, host, 10, now) {
		t.Fatal("precondition: arms")
	}
	markPeople(t, host, true)
	out := make(chan core.Alert, 64)
	e.longwin.Tick(now.Add(time.Minute), map[string]MiniMetrics{host: {RPSTotal: 10, RPS2xx: 10, UniqueIPs: 10}})
	e.emitIPChallenges(now.Add(time.Minute), out)
	got := ""
	for len(out) > 0 {
		a := <-out
		if string(a.Kind) == "WEB/VHOST_CHALLENGE_OFF" && a.Key == host {
			got = a.Extra["reason"]
		}
	}
	if got != "humans" {
		t.Fatalf("OFF alert reason %q, want humans", got)
	}
	if p4Tick(t, e, host, 10, now.Add(2*time.Minute)) {
		t.Fatal("a zero holddown must still rest (armHumansRestMin)")
	}
}

// A farm reading at the moment withholds the lift: the crowd fails the
// challenge more than it solves it (armFarm), whatever the humans reading.
func TestP4_HumansLiftableWithheldByAFarmReading(t *testing.T) {
	vhostArms.reset()
	t.Cleanup(vhostArms.reset)
	now := time.Now()
	vhostArms.openArm("f.gr", "uniqip_on", SuspiciousRow{UniqueIPs: 200}, 25*time.Minute, 1, now)
	markPeople(t, "f.gr", true)
	if !vhostArms.humansLiftable("f.gr", now) {
		t.Fatal("people with aud_ok and no farm reading: liftable")
	}
	vhostArms.mu.Lock()
	a := vhostArms.open["f.gr"]
	for i := 0; i < 40; i++ {
		k := "198.51.100." + string(rune('a'+i%26)) + string(rune('a'+i/26))
		a.chal[k] = false
		a.rejected = addArmClient(a.rejected, k)
	}
	a.browser, a.browserSolved = 40, 12
	vhostArms.mu.Unlock()
	if vhostArms.humansLiftable("f.gr", now) {
		t.Fatal("a farm reading (rejected unsolved ≥ 2 × solved) must withhold the lift")
	}
	if vhostArms.humansLiftable("absent.gr", now) {
		t.Fatal("no open arm: not liftable")
	}
}

// The backoff, end to end: a re-arm within the hour of the last lift is held
// for would_hold (25 → 50 min) with the switch on, for the plain holddown
// with it off; after an arm people solved (skip_humans) the plain holddown.
func TestP4_BackoffEndToEnd(t *testing.T) {
	t.Cleanup(func() { ConfigureChallengeVhostBackoff(false) })
	for _, tc := range []struct {
		name      string
		on        bool
		humans    bool
		heldAt30m bool
	}{
		{"off", false, false, false},
		{"on", true, false, true},
		{"on_skip_humans", true, true, false},
	} {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			ConfigureChallengeVhostBackoff(tc.on)
			host := "rearm.gr"
			now := time.Now()
			e, p := p4TickEngine(t)
			vhostArms.rememberLift(host, armLift{at: now.Add(-10 * time.Minute), streak: 1, humans: tc.humans}, now)
			if !p4Tick(t, e, host, 10, now) {
				t.Fatal("precondition: the re-arm")
			}
			// The crowd is gone at +30 min: past the holddown, inside 50 min.
			held := p4Tick(t, e, host, 0, now.Add(30*time.Minute))
			if held != tc.heldAt30m {
				t.Fatalf("at +30 min armed=%v, want %v", held, tc.heldAt30m)
			}
			if p4Tick(t, e, host, 0, now.Add(51*time.Minute)) {
				t.Fatal("past would_hold the cool-down lifts it")
			}
			b, _ := os.ReadFile(p)
			want := `"hold_applied":"-"` // switch off: not reported
			if tc.on {
				want = `"hold_applied":"25.0m"`
			}
			if tc.heldAt30m {
				want = `"hold_applied":"50.0m"`
			}
			if !strings.Contains(string(b), want) {
				t.Fatalf("auto_on_ctx: want %s in\n%s", want, b)
			}
		})
	}
}

// A rebuilt Engine re-imposes the arm with the plain holddown: no backoff
// hold survives the rebuild.
func TestP4_RehydrateDropsTheBackoffHold(t *testing.T) {
	e := rehydrateEngine(t, nil)
	e.vhostHold = map[string]time.Duration{"x.gr": time.Hour}
	now := time.Now()
	e.rehydrateArm(vhostArmSnap{Host: "x.gr", Trigger: "uniqip_on", On: now}, "engine_rebuilt", now.Add(25*time.Minute))
	if _, ok := e.vhostHold["x.gr"]; ok {
		t.Fatal("the backoff hold survived the rebuild")
	}
	if got := e.armHoldFor("x.gr", 25*time.Minute); got != 25*time.Minute {
		t.Fatalf("hold %v", got)
	}
}

// Under a manual challenge the humans lift is withheld: it would free no
// one, and the crowd would arm the host again on the next tick (a lift /
// re-arm loop with an auto_on and an alert each time).
func TestP4_HumansLiftWithheldUnderAManualChallenge(t *testing.T) {
	t.Cleanup(func() { ConfigureChallengeVhostHumansLift(false) })
	ConfigureChallengeVhostHumansLift(true)
	host := "manual.gr"
	now := time.Now()
	e, p := p4TickEngine(t)
	if !p4Tick(t, e, host, 10, now) {
		t.Fatal("precondition: arms")
	}
	e.ManualChallengeVhost(host, time.Hour, "manual")
	markPeople(t, host, true)
	if !p4Tick(t, e, host, 10, now.Add(2*time.Minute)) {
		t.Fatal("a manual challenge covers the host: the auto arm keeps its hold")
	}
	p4Tick(t, e, host, 10, now.Add(3*time.Minute))
	b, _ := os.ReadFile(p)
	if n := strings.Count(string(b), `"action":"auto_on"`); n != 1 {
		t.Fatalf("auto_on lines %d, want 1 (no lift / re-arm loop)", n)
	}
}

// The uniqIP hard cap breaks the rest; a second humans reading within the
// hour of a humans lift keeps its hold (a farm that passes the reading buys
// one lift an hour).
func TestP4_HumansRestBrokenByTheCapAndOnceAnHour(t *testing.T) {
	t.Cleanup(func() { ConfigureChallengeVhostHumansLift(false) })
	ConfigureChallengeVhostHumansLift(true)
	host := "farm.gr"
	now := time.Now()
	e, _ := p4TickEngine(t)
	e.cfg.ChallengeSuspiciousUniqIPMax = 50
	if !p4Tick(t, e, host, 10, now) {
		t.Fatal("precondition: arms")
	}
	markPeople(t, host, true)
	if p4Tick(t, e, host, 10, now.Add(2*time.Minute)) {
		t.Fatal("precondition: the humans lift")
	}
	if p4Tick(t, e, host, 10, now.Add(3*time.Minute)) {
		t.Fatal("resting below the cap")
	}
	if !p4Tick(t, e, host, 5000, now.Add(4*time.Minute)) {
		t.Fatal("the uniqIP hard cap must break the rest")
	}
	markPeople(t, host, true)
	if !p4Tick(t, e, host, 10, now.Add(6*time.Minute)) {
		t.Fatal("a second humans lift within the hour must not happen")
	}
}

func TestArmHumansRest(t *testing.T) {
	if armHumansRest(0) != armHumansRestMin || armHumansRest(25*time.Minute) != 25*time.Minute {
		t.Fatal("rest")
	}
}

// A full lift table must not skip the rest: markHumansLifted writes the
// entry anyway.
func TestP4_MarkHumansLiftedWithoutALiftRecord(t *testing.T) {
	vhostArms.reset()
	t.Cleanup(vhostArms.reset)
	now := time.Now()
	vhostArms.markHumansLifted("x.gr", now)
	if vhostArms.humansResting("x.gr", now.Add(time.Minute), 25*time.Minute) <= 0 {
		t.Fatal("no lift record: the rest must still apply")
	}
}

// The once-an-hour guard survives a later plain lift: a farm that pulses
// (lift, rest, re-arm, cool, come back) gets no second lift within the hour.
func TestP4_HourGuardSurvivesALaterLift(t *testing.T) {
	vhostArms.reset()
	t.Cleanup(vhostArms.reset)
	now := time.Now()
	vhostArms.markHumansLifted("pulse.gr", now)
	vhostArms.rememberLift("pulse.gr", armLift{at: now.Add(50 * time.Minute), streak: 1}, now.Add(50*time.Minute))
	vhostArms.openArm("pulse.gr", "uniqip_on", SuspiciousRow{UniqueIPs: 200}, 25*time.Minute, 1, now.Add(52*time.Minute))
	markPeople(t, "pulse.gr", true)
	if vhostArms.humansLiftable("pulse.gr", now.Add(53*time.Minute)) {
		t.Fatal("a second humans lift within the hour")
	}
	if !vhostArms.humansLiftable("pulse.gr", now.Add(61*time.Minute)) {
		t.Fatal("after the hour the lift applies again")
	}
}

// The farm backoff shadow decides nothing: a re-arm 100 min after a farm
// arm's lift (outside the 60 min backoff) is lifted on the plain holddown,
// switch on or off, and its auto_on_ctx and arm_outcome lines carry the
// would-be farm hold.
func TestP4_FarmBackoffShadowIsLogOnly(t *testing.T) {
	t.Cleanup(func() { ConfigureChallengeVhostBackoff(false) })
	for _, on := range []bool{false, true} {
		on := on
		t.Run(strconv.FormatBool(on), func(t *testing.T) {
			ConfigureChallengeVhostBackoff(on)
			host := "farmwave.gr"
			now := time.Now()
			e, p := p4TickEngine(t)
			vhostArms.rememberLift(host, armLift{at: now.Add(-100 * time.Minute), farm: true,
				armOn: now.Add(-126 * time.Minute), farmHold: 25 * time.Minute, farmKnown: true}, now)
			if !p4Tick(t, e, host, 10, now) {
				t.Fatal("precondition: the re-arm")
			}
			if p4Tick(t, e, host, 0, now.Add(30*time.Minute)) {
				t.Fatal("the shadow held the arm past the holddown")
			}
			b, _ := os.ReadFile(p)
			for _, want := range []string{`"farm_gap":"100.0m"`, `"farm_streak":1`, `"would_hold_farm":"50.0m"`, `"farm_covered":0`, `"hold_applied":`} {
				if !strings.Contains(string(b), want) {
					t.Fatalf("want %s in\n%s", want, b)
				}
			}
			if !strings.Contains(string(b), `"action":"arm_outcome"`) || strings.Count(string(b), `"would_hold_farm":"50.0m"`) != 2 {
				t.Fatalf("arm_outcome should carry would_hold_farm=50.0m:\n%s", b)
			}
		})
	}
}
