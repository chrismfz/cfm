package webdetector

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	core "cfm/internal/detectors/core"
	"cfm/internal/logging"
)

// P2 (2026-12-11): with CHALLENGE_SUSPICIOUS_VHOST_SCORE_ARM off (the
// default), the score alone arms nothing; the base decision still reads
// score_on (the would_arm_score_only line), and the uniqIP triggers arm as
// before.
func TestTripReason_P2ScoreAloneArmsNothing(t *testing.T) {
	e := &Engine{}
	e.cfg.ChallengeSuspiciousUniqIP = true
	e.cfg.ChallengeSuspiciousUniqIPOn = 150
	e.cfg.ChallengeSuspiciousUniqIPMax = 260
	e.cfg.ChallengeSuspiciousScoreOn = 0.72
	e.cfg.ChallengeSuspiciousMinUniqIP = 60

	scoreOnly := SuspiciousRow{UniqueIPs: 90, Score: 0.80}
	if why := e.tripReason(scoreOnly); why != "" {
		t.Fatalf("P2: the score alone must arm nothing, got %q", why)
	}
	if why := e.tripReasonBase(scoreOnly); why != "score_on" {
		t.Fatalf("the reading stays: base %q", why)
	}
	if why := e.tripReason(SuspiciousRow{UniqueIPs: 160, Score: 0.80}); why != "uniqip_on" {
		t.Fatalf("uniqip_on must still arm, got %q", why)
	}
	if why := e.tripReason(SuspiciousRow{UniqueIPs: 300, Score: 0.20}); why != "uniqip_max" {
		t.Fatalf("uniqip_max must still arm, got %q", why)
	}
	e.cfg.ChallengeSuspiciousScoreArm = true
	if why := e.tripReason(scoreOnly); why != "score_on" {
		t.Fatalf("switch on: score_on arms again, got %q", why)
	}
}

// The auto-arm closure holds e.vhostMu while it logs a would-be arm: its
// throttle must not take the mutex again (it is not reentrant). The RPS
// floor's line called the locking variant there and would have hung the
// scorer the first time a floor was set.
func TestShouldLogVhostSuppressLocked_UnderTheLock(t *testing.T) {
	e := &Engine{}
	e.cfg.ChallengeSuspiciousHolddown = 25 * time.Minute
	now := time.Unix(1797000000, 0)
	done := make(chan [2]bool, 1)
	go func() {
		e.vhostMu.Lock()
		defer e.vhostMu.Unlock()
		a := e.shouldLogVhostSuppressLocked("scoreonly:x.gr", now, 0)
		b := e.shouldLogVhostSuppressLocked("scoreonly:x.gr", now.Add(time.Minute), 0)
		done <- [2]bool{a, b}
	}()
	select {
	case r := <-done:
		if !r[0] || r[1] {
			t.Fatalf("throttle: first %v, second within the window %v", r[0], r[1])
		}
	case <-time.After(2 * time.Second):
		t.Fatal("shouldLogVhostSuppressLocked took e.vhostMu again (deadlock)")
	}
	// the window is the holddown: a line again once it has passed
	e.vhostMu.Lock()
	ok := e.shouldLogVhostSuppressLocked("scoreonly:x.gr", now.Add(26*time.Minute), 0)
	e.vhostMu.Unlock()
	if !ok {
		t.Fatal("a line once the holddown window has passed")
	}
}

type fixedScorer struct{ s float64 }

func (f fixedScorer) Score(sig Signals) Result {
	return Result{Score: f.s, Reasons: []string{"test"}, Signals: sig}
}

// The REAL tick, end to end: a score-only row under a log-only RPS floor.
// With P2's switch off it arms nothing and logs one would_arm_score_only
// (throttled; no floor line); with the switch on it arms and the floor's
// would_suppress line is back. Both runs hold vhostMu across the logging
// calls, so a call that took the lock again would hang here (the timeout).
func TestEmitIPChallenges_P2ScoreOnlyEndToEnd(t *testing.T) {
	for _, arm := range []bool{false, true} {
		arm := arm
		t.Run(map[bool]string{false: "switch_off", true: "switch_on"}[arm], func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "cfm.challenges.json.log")
			logging.SetChallengeJSONPathForTest(p)
			logging.ConfigureChallengeLogs(true, true)
			t.Cleanup(func() { logging.ConfigureChallengeLogs(true, false); logging.SetChallengeJSONPathForTest("") })

			e := newTickTestEngine(t)
			e.cfg.ChallengeLog = true
			e.cfg.ChallengeSuspiciousScoreOn = 0.5
			e.cfg.ChallengeSuspiciousScoreOff = 0.1
			e.cfg.ChallengeSuspiciousMinUniqIP = 1
			e.cfg.ChallengeSuspiciousUniqIP = true
			e.cfg.ChallengeSuspiciousUniqIPOn = 1000
			e.cfg.ChallengeSuspiciousUniqIPMax = 2000
			e.cfg.ChallengeSuspiciousMinRPS = 1e6 // every row is below it
			e.cfg.ChallengeSuspiciousMinRPSEnforce = false
			e.cfg.ChallengeSuspiciousHolddown = 10 * time.Minute
			e.cfg.ChallengeSuspiciousScoreArm = arm

			host := "p2.gr"
			now := time.Now()
			e.longwin = NewLongWindow(10*time.Minute, time.Minute, fixedScorer{0.9})
			e.longwin.Tick(now, map[string]MiniMetrics{host: {RPSTotal: 10, RPS2xx: 10, UniqueIPs: 5}})

			done := make(chan struct{})
			go func() {
				defer close(done)
				e.emitIPChallenges(now, make(chan core.Alert, 256))
				e.emitIPChallenges(now.Add(time.Second), make(chan core.Alert, 256))
			}()
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("the scorer hung (a log throttle re-took vhostMu)")
			}

			e.vhostMu.Lock()
			armed := e.vhostUnderAttack[host]
			e.vhostMu.Unlock()
			if armed != arm {
				t.Fatalf("armed=%v, want %v", armed, arm)
			}

			b, _ := os.ReadFile(p)
			lines := string(b)
			scoreOnly := strings.Count(lines, `"would_arm_score_only"`)
			floor := strings.Count(lines, `"would_suppress_below_rps_floor"`)
			if !arm && (scoreOnly != 1 || floor != 0) {
				t.Fatalf("switch off: would_arm_score_only=%d (want 1), floor lines=%d (want 0)\n%s", scoreOnly, floor, lines)
			}
			if arm && (scoreOnly != 0 || floor != 1) {
				t.Fatalf("switch on: would_arm_score_only=%d (want 0), floor lines=%d (want 1)\n%s", scoreOnly, floor, lines)
			}
		})
	}
}
