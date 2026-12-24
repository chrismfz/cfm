package webdetector

import (
	"os"
	"strings"
	"testing"
	"time"

	core "cfm/internal/detectors/core"
)

func ownHoldEngine() *Engine {
	e := &Engine{}
	e.cfg.ChallengeSuspiciousUniqIP = true
	e.cfg.ChallengeSuspiciousUniqIPOn = 150
	e.cfg.ChallengeSuspiciousUniqIPOff = 120
	e.cfg.ChallengeSuspiciousUniqIPMax = 260
	e.cfg.ChallengeSuspiciousScoreOn = 0.72
	e.cfg.ChallengeSuspiciousScoreOff = 0.60
	e.cfg.ChallengeSuspiciousMinUniqIP = 60
	return e
}

// COUNT_OWN: the arm and the lift compare the count and the score without
// CFM's own endpoints; an unknown keeps the full readings, never a zero.
func TestArmReadings(t *testing.T) {
	row := SuspiciousRow{UniqueIPs: 270, Score: 0.7, OwnKnown: true, OwnFrac: 0.4, NoOwnKnown: true, UniqNoOwn: 100, ScoreNoOwn: 0.5}
	cases := []struct {
		name  string
		row   SuspiciousRow
		count bool
		uniq  int
		score float64
	}{
		{"own left out", row, false, 100, 0.5},
		{"COUNT_OWN=1", row, true, 270, 0.7},
		{"only own requests", SuspiciousRow{UniqueIPs: 200, Score: 0.7, OwnKnown: true, OwnFrac: 1}, false, 0, 0},
		{"cannot tell", SuspiciousRow{UniqueIPs: 200, Score: 0.7}, false, 200, 0.7},
		{"no own request, nothing summed apart", SuspiciousRow{UniqueIPs: 200, Score: 0.7, OwnKnown: true}, false, 200, 0.7},
	}
	for _, c := range cases {
		e := ownHoldEngine()
		e.cfg.ChallengeSuspiciousCountOwn = c.count
		if u, s := e.armReadings(c.row); u != c.uniq || s != c.score {
			t.Errorf("%s: %d %.2f, want %d %.2f", c.name, u, s, c.uniq, c.score)
		}
	}
	e := ownHoldEngine()
	if why := e.tripReason(row); why != "" || e.overUniqMax(row) || !e.vhostAutoCooled(row) {
		t.Errorf("own left out: trip %q over %v cooled %v", why, e.overUniqMax(row), e.vhostAutoCooled(row))
	}
	if got := e.oldRuleField(row, false); got != " old_rule=held" {
		t.Errorf("old rule: %q", got)
	}
	e.cfg.ChallengeSuspiciousCountOwn = true
	if why := e.tripReason(row); why != "uniqip_max" || !e.overUniqMax(row) || e.vhostAutoCooled(row) {
		t.Errorf("COUNT_OWN=1: trip %q over %v cooled %v", why, e.overUniqMax(row), e.vhostAutoCooled(row))
	}
}

// SCORE_HOLD: a high score holds no arm by default; it does with the switch,
// where the score can arm, and where it is the only lift test.
func TestVhostAutoCooled_ScoreHold(t *testing.T) {
	high := SuspiciousRow{UniqueIPs: 40, Score: 0.9}
	crowd := SuspiciousRow{UniqueIPs: 121, Score: 0.1}
	for _, c := range []struct {
		name string
		set  func(*Engine)
		want bool // high reads cooled
	}{
		{"default", func(*Engine) {}, true},
		{"SCORE_HOLD=1", func(e *Engine) { e.cfg.ChallengeSuspiciousScoreHold = true }, false},
		{"SCORE_ARM=1", func(e *Engine) { e.cfg.ChallengeSuspiciousScoreArm = true }, false},
		{"UNIQIP=0", func(e *Engine) { e.cfg.ChallengeSuspiciousUniqIP = false }, false},
		{"no UNIQIP_OFF", func(e *Engine) { e.cfg.ChallengeSuspiciousUniqIPOff = 0 }, false},
	} {
		e := ownHoldEngine()
		c.set(e)
		if got := e.vhostAutoCooled(high); got != c.want {
			t.Errorf("%s: cooled=%v, want %v", c.name, got, c.want)
		}
	}
	e := ownHoldEngine()
	if e.vhostAutoCooled(crowd) {
		t.Error("a crowd over UNIQIP_OFF holds whatever the score")
	}
	if got := e.oldRuleField(SuspiciousRow{UniqueIPs: 40, Score: 0.2}, false); got != " old_rule=lift" {
		t.Errorf("old rule on a cold row: %q", got)
	}
}

// The real tick, three hosts whose count is mostly the challenge page's own
// (full 300, over the hard cap; 50 without): an armed one past its holddown
// lifts (old_rule=held, and no own-only line right after), one a humans lift
// ends reads held for the cap alone, one never armed does not arm (one
// would_arm_own_only). With both switches back on all three are armed.
func TestEmitIPChallenges_OwnRequestsNeitherHoldNorArm(t *testing.T) {
	for _, old := range []bool{false, true} {
		t.Run(map[bool]string{false: "default", true: "old_rule"}[old], func(t *testing.T) {
			e, p := p4TickEngine(t)
			c := ownHoldEngine().cfg
			e.cfg.ChallengeSuspiciousUniqIPOn, e.cfg.ChallengeSuspiciousUniqIPOff, e.cfg.ChallengeSuspiciousUniqIPMax = c.ChallengeSuspiciousUniqIPOn, c.ChallengeSuspiciousUniqIPOff, c.ChallengeSuspiciousUniqIPMax
			e.cfg.ChallengeSuspiciousScoreOn, e.cfg.ChallengeSuspiciousScoreOff = c.ChallengeSuspiciousScoreOn, c.ChallengeSuspiciousScoreOff
			e.cfg.ChallengeSuspiciousMinUniqIP = c.ChallengeSuspiciousMinUniqIP
			e.cfg.ChallengeSuspiciousHolddown = 10 * time.Minute
			e.cfg.ChallengeSuspiciousCountOwn, e.cfg.ChallengeSuspiciousScoreHold = old, old

			now := time.Now()
			row := MiniMetrics{RPSTotal: 10, UniqueIPs: 300, OwnFrac: 0.5, NoOwn: &MiniMetrics{RPSTotal: 5, UniqueIPs: 50}}
			e.longwin = NewLongWindow(10*time.Minute, time.Minute, fixedScorer{0.9})
			e.longwin.Tick(now, map[string]MiniMetrics{"ownheld.gr": row, "owncold.gr": row})
			e.vhostUnderAttack["ownheld.gr"] = true
			e.vhostLastChange["ownheld.gr"] = now.Add(-11 * time.Minute)
			for i := 0; i < 3; i++ {
				e.emitIPChallenges(now.Add(time.Duration(i)*time.Second), make(chan core.Alert, 256))
			}
			if e.vhostUnderAttack["ownheld.gr"] != old || e.vhostUnderAttack["owncold.gr"] != old {
				t.Fatalf("armed held=%v cold=%v, want %v", e.vhostUnderAttack["ownheld.gr"], e.vhostUnderAttack["owncold.gr"], old)
			}
			b, _ := os.ReadFile(p)
			var off, own int
			for _, l := range strings.Split(string(b), "\n") {
				if strings.Contains(l, `"old_rule":"held"`) && strings.Contains(l, `"ownheld.gr"`) {
					off++
				}
				if strings.Contains(l, `"would_arm_own_only"`) {
					own++
					if !strings.Contains(l, `"owncold.gr"`) {
						t.Errorf("own-only line on a host the old rule would still hold: %s", l)
					}
				}
			}
			if want := map[bool]int{false: 1, true: 0}[old]; off != want || own != want {
				t.Fatalf("old_rule=held lines %d, would_arm_own_only %d, want %d each\n%s", off, own, want, b)
			}
		})
	}
}

// old_rule on a humans lift: the crowd is still there, so only the hard cap
// would have refused it; and the lift's own cap guard reads the count without
// the own requests.
func TestOwnRequests_HumansLift(t *testing.T) {
	e := ownHoldEngine()
	if got := e.oldRuleField(SuspiciousRow{UniqueIPs: 200, Score: 0.9}, true); got != " old_rule=lift" {
		t.Errorf("under the cap: %q", got)
	}
	if got := e.oldRuleField(SuspiciousRow{UniqueIPs: 300, Score: 0.9}, true); got != " old_rule=held" {
		t.Errorf("over the cap: %q", got)
	}

	e, p := p4TickEngine(t)
	ConfigureChallengeVhostHumansLift(true)
	t.Cleanup(func() { ConfigureChallengeVhostHumansLift(false) })
	e.cfg.ChallengeSuspiciousUniqIPOn, e.cfg.ChallengeSuspiciousUniqIPOff, e.cfg.ChallengeSuspiciousUniqIPMax = 150, 120, 260
	host, now := "ownpeople.gr", time.Now()
	tick := func(at time.Time, full, noOwn int) bool {
		e.longwin = NewLongWindow(10*time.Minute, time.Minute, fixedScorer{0.1})
		e.longwin.Tick(at, map[string]MiniMetrics{host: {RPSTotal: 10, UniqueIPs: full, OwnFrac: 0.3,
			NoOwn: &MiniMetrics{RPSTotal: 7, UniqueIPs: noOwn}}})
		e.emitIPChallenges(at, make(chan core.Alert, 256))
		return e.vhostUnderAttack[host]
	}
	if !tick(now, 300, 200) {
		t.Fatal("precondition: 200 site addresses arm")
	}
	markPeople(t, host, true)
	if tick(now.Add(time.Minute), 300, 200) {
		b, _ := os.ReadFile(p)
		t.Fatalf("the cap counted the own requests: no humans lift\n%s", b)
	}
}
