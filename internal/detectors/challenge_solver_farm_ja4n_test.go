package detectors

import (
	"os"
	"strings"
	"testing"

	core "cfm/internal/detectors/core"
	"cfm/internal/detectors/solverfarm"
)

// The twin reads only what the primary reads: a solve the primary's ALLOW_*
// filters drop, or whose tls_fp is in ALLOW_FPS, never reaches it, not even
// its coverage; a solve without a JA4N is counted and goes no further. The
// twin is log-only and has no ALLOW_FPS of its own.
func TestJA4NTwinFeedFollowsThePrimary(t *testing.T) {
	cfg := solverfarm.Config{FPTrack: true, AllowFPs: []string{"0ff1ce00"}, AllowHosts: []string{"own.example"}}
	d := solverfarm.New(cfg)
	var lines []string
	twin := newJA4NTwin(d, cfg, "challenge_solver_farm", func(l string) { lines = append(lines, l) })
	feed := ja4nTwinFeed(d, twin)
	ev := func(host, fp string) core.InputEvent {
		return core.InputEvent{Scope: host, SrcIP: "203.0.113.9", Fingerprint: fp, Source: "challenge"}
	}
	feed(ev("shop.example", "c28caa00"), " T13D1516H2_X ") // counted, fed
	feed(ev("shop.example", "c28caa00"), "")               // counted, no JA4N
	feed(ev("shop.example", " "), "")                      // counted, no JA4N and no tls_fp (proxied / plain HTTP)
	feed(ev("shop.example", "0FF1CE00"), "t13d_tool")      // the operator's exempt tls_fp
	feed(ev("own.example", "c28caa00"), "t13d_x")          // ALLOW_HOSTS
	feed(ev("", "c28caa00"), "t13d_x")                     // no vhost
	if total, with, noTLS := twin.Coverage(); total != 3 || with != 1 || noTLS != 1 {
		t.Fatalf("coverage = %d/%d no_tlsfp=%d, want 1 with a JA4N of 3, 1 without a tls_fp", with, total, noTLS)
	}
	if twin.FPAllowed("0ff1ce00") {
		t.Fatal("the twin kept the primary's ALLOW_FPS")
	}
	ja4nTwinFeed(d, nil)(ev("shop.example", "c28caa00"), "t13d_x") // no twin: a no-op
}

// Both streams feed the twin, and the withheld one still reaches the
// primary as CHALLENGE_WITHHELD (TestChallengeScoreAndSolverFarmWithheldWiring).
func TestJA4NTwinFedFromBothStreams(t *testing.T) {
	src, err := os.ReadFile("challenge_solver_farm_register.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"feedTwin(ev, s.JA4N)", "feedTwin(s.WithheldInputEvent(), s.JA4N)", `kvBool(kv, "JA4N_SHADOW", true)`} {
		if !strings.Contains(string(src), want) {
			t.Errorf("challenge_solver_farm_register.go lacks %q", want)
		}
	}
}
