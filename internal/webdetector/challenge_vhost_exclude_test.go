package webdetector

import (
	"path/filepath"
	"testing"
	"time"
)

// The dynamic Challenge-excludes must be honoured by the vhost-wide challenge
// decision (auto-suspicious + the CHALLENGE_VHOST list), not just per-IP. Before
// this, a host an operator explicitly excluded still got vhost-challenged when
// its suspicious score tripped (operator report: www.gokids.gr was excluded but
// still auto_on reason=uniqip_on). These cover the decision helpers the vhost
// gate uses.

func TestHostChallengeExcluded(t *testing.T) {
	e := &Engine{}
	// nil store must never match (and must not panic).
	if e.hostChallengeExcluded("gokids.gr") {
		t.Fatalf("nil challengeExcludes must not match")
	}
	e.challengeExcludes = newExcludeStore(filepath.Join(t.TempDir(), "ch.json"))
	scope := map[string]struct{}{"gokids.gr": {}}
	if !e.challengeExcludes.Add("host", "gokids.gr", scope) {
		t.Fatalf("add exclude failed")
	}
	if !e.hostChallengeExcluded("gokids.gr") {
		t.Fatalf("expected gokids.gr to be excluded")
	}
	if e.hostChallengeExcluded("other.gr") {
		t.Fatalf("did not expect other.gr to be excluded")
	}
	if e.hostChallengeExcluded("") {
		t.Fatalf("empty host must not match")
	}
}

// Manual wins over exclude/ignore: the vhost gate's clear paths keep (and
// refresh) an explicit operator manual challenge instead of clearing it when a
// host is challenge-excluded or in ChallengeVHostIgnore. The guards key that
// "keep" decision on manualChallengeCoversClear(host) — which, like the bridge
// and the auto cool-down, honours the apex→www expansion. This covers the
// decision the way TestHostChallengeExcluded covers the exclude decision:
// exclude/ignore still MATCH the host, but manual coverage overrides the clear.
func TestManualWinsOverExcludeDecision(t *testing.T) {
	e := &Engine{}
	e.manualChal.init("")
	e.challengeExcludes = newExcludeStore(filepath.Join(t.TempDir(), "ch.json"))

	// Operator: challenge-exclude the apex AND manual-challenge the apex.
	if !e.challengeExcludes.Add("host", "e-vafeiadis.gr", map[string]struct{}{"e-vafeiadis.gr": {}}) {
		t.Fatalf("add exclude failed")
	}
	e.manualChal.set("e-vafeiadis.gr", 24*time.Hour, "manual")

	// The apex is both excluded and manual-covered → the guard keeps manual.
	if !e.hostChallengeExcluded("e-vafeiadis.gr") {
		t.Fatalf("apex must be challenge-excluded")
	}
	if covered, _ := e.manualChallengeCoversClear("e-vafeiadis.gr"); !covered {
		t.Fatalf("apex manual must make the clear a keep")
	}

	// The www variant: the bridge would delete it on an apex clear, and the
	// apex manual covers it — so the guard must keep it too, even though the
	// exclude was added only for the apex host key.
	if covered, _ := e.manualChallengeCoversClear("www.e-vafeiadis.gr"); !covered {
		t.Fatalf("www variant must be kept (covered by apex manual)")
	}

	// A different host with an exclude but no manual challenge is NOT kept —
	// exclude still clears it (manual precedence is scoped to a live manual).
	if !e.challengeExcludes.Add("host", "other.gr", map[string]struct{}{"other.gr": {}}) {
		t.Fatalf("add exclude failed")
	}
	if covered, _ := e.manualChallengeCoversClear("other.gr"); covered {
		t.Fatalf("host without a manual challenge must not be kept")
	}
}

// The manual-keep guard distinguishes "clearing host would delete a manual
// entry" (manualChallengeCoversClear — the keep decision) from "host ITSELF is
// manually challenged" (manualChallengeCovering — the re-push decision). The
// gap matters for a www-only manual: an excluded apex whose www carries the
// manual must be KEPT (not cleared, since ClearVhost(apex) would delete the www
// entry) but must NOT be re-pushed as a manual challenge (the apex was never
// manually challenged and is excluded). This documents that split.
func TestManualKeepSelfVsSiblingCoverage(t *testing.T) {
	e := &Engine{}
	e.manualChal.init("")
	e.manualChal.set("www.only.gr", 24*time.Hour, "manual") // www-only manual

	// Apex: clearing it WOULD delete the www manual entry → keep (don't clear)…
	if covered, _ := e.manualChallengeCoversClear("only.gr"); !covered {
		t.Fatalf("apex clear must be blocked by the www-only manual (coversClear)")
	}
	// …but the apex itself is NOT manually challenged → must not be re-pushed.
	if selfOK, _, _ := e.manualChallengeCovering("only.gr"); selfOK {
		t.Fatalf("apex must not be self-covered by a www-only manual (covering)")
	}
	// The www host is both: kept AND re-pushed.
	if covered, _ := e.manualChallengeCoversClear("www.only.gr"); !covered {
		t.Fatalf("www clear must be blocked (coversClear)")
	}
	if selfOK, _, _ := e.manualChallengeCovering("www.only.gr"); !selfOK {
		t.Fatalf("www must be self-covered (covering)")
	}
}

// tripReason names the trigger for the suppressed_by_exclude audit
// line — it must mirror the auto-suspicious scorer's trip conditions.
func TestTripReason(t *testing.T) {
	e := &Engine{}
	e.cfg.ChallengeSuspiciousScoreArm = true // the score path as armed (P2 off)
	e.cfg.ChallengeSuspiciousUniqIP = true
	e.cfg.ChallengeSuspiciousUniqIPOn = 150
	e.cfg.ChallengeSuspiciousUniqIPMax = 260
	e.cfg.ChallengeSuspiciousScoreOn = 0.72
	e.cfg.ChallengeSuspiciousMinUniqIP = 20

	// Below every threshold → no would-challenge.
	if why := e.tripReason(SuspiciousRow{UniqueIPs: 10, Score: 0.3}); why != "" {
		t.Fatalf("expected no reason, got %q", why)
	}
	// The operator's real case: 160 unique IPs over the ON threshold.
	if why := e.tripReason(SuspiciousRow{UniqueIPs: 160, Score: 0.58}); why != "uniqip_on" {
		t.Fatalf("expected uniqip_on, got %q", why)
	}
	// Over the hard cap → uniqip_max (checked before uniqip_on).
	if why := e.tripReason(SuspiciousRow{UniqueIPs: 300}); why != "uniqip_max" {
		t.Fatalf("expected uniqip_max, got %q", why)
	}
	// Score path (uniqIP mode off).
	e.cfg.ChallengeSuspiciousUniqIP = false
	if why := e.tripReason(SuspiciousRow{UniqueIPs: 25, Score: 0.80}); why != "score_on" {
		t.Fatalf("expected score_on, got %q", why)
	}
	// High score but too few unique IPs → no (min-uniq gate).
	if why := e.tripReason(SuspiciousRow{UniqueIPs: 5, Score: 0.90}); why != "" {
		t.Fatalf("expected no reason under min-uniq, got %q", why)
	}
}

func TestTripReason_RPSFloor(t *testing.T) {
	e := &Engine{}
	e.cfg.ChallengeSuspiciousScoreArm = true // the score path as armed (P2 off)
	e.cfg.ChallengeSuspiciousUniqIP = false
	e.cfg.ChallengeSuspiciousScoreOn = 0.70
	e.cfg.ChallengeSuspiciousMinUniqIP = 20

	// A row that trips score_on on signals alone.
	tripping := SuspiciousRow{UniqueIPs: 25, Score: 0.80, RPS: 0.5}

	// No floor configured → base decision stands.
	if why := e.tripReason(tripping); why != "score_on" {
		t.Fatalf("no floor: expected score_on, got %q", why)
	}

	// Floor set but LOG-ONLY (enforce=false): base decision is unchanged — the
	// caller only logs the would-be suppression, arming still proceeds.
	e.cfg.ChallengeSuspiciousMinRPS = 2.0
	e.cfg.ChallengeSuspiciousMinRPSEnforce = false
	if !e.belowChallengeRPSFloor(tripping) {
		t.Fatalf("0.5 rps must be below a 2.0 floor")
	}
	if why := e.tripReason(tripping); why != "score_on" {
		t.Fatalf("log-only floor must NOT suppress; got %q", why)
	}

	// Floor ENFORCING: a sub-floor row no longer trips.
	e.cfg.ChallengeSuspiciousMinRPSEnforce = true
	if why := e.tripReason(tripping); why != "" {
		t.Fatalf("enforcing floor must suppress a sub-floor trip; got %q", why)
	}
	// A row above the floor still trips even when enforcing.
	if why := e.tripReason(SuspiciousRow{UniqueIPs: 25, Score: 0.80, RPS: 5.0}); why != "score_on" {
		t.Fatalf("above-floor row must still trip; got %q", why)
	}
	// Boundary: RPS exactly at the floor is NOT below it (strict <), so it trips.
	if e.belowChallengeRPSFloor(SuspiciousRow{RPS: 2.0}) {
		t.Fatalf("rps == floor must not count as below")
	}
	if why := e.tripReason(SuspiciousRow{UniqueIPs: 25, Score: 0.80, RPS: 2.0}); why != "score_on" {
		t.Fatalf("row exactly at the floor must still trip; got %q", why)
	}
	// The base decision is always visible regardless of the floor.
	if why := e.tripReasonBase(tripping); why != "score_on" {
		t.Fatalf("tripReasonBase must ignore the floor; got %q", why)
	}

	// The floor must NEVER gate the uniqIP modes — they exist for distributed
	// attacks (many IPs, low per-vhost rps), where a sub-floor rate is expected.
	e.cfg.ChallengeSuspiciousUniqIP = true
	e.cfg.ChallengeSuspiciousUniqIPOn = 150
	e.cfg.ChallengeSuspiciousUniqIPMax = 260
	e.cfg.ChallengeSuspiciousMinRPS = 2.0
	e.cfg.ChallengeSuspiciousMinRPSEnforce = true
	// 160 unique IPs at 0.3 rps (well below the floor) → uniqip_on must STILL fire.
	if why := e.tripReason(SuspiciousRow{UniqueIPs: 160, Score: 0.10, RPS: 0.3}); why != "uniqip_on" {
		t.Fatalf("floor must not gate uniqip_on; got %q", why)
	}
	// Hard cap likewise unaffected by the floor.
	if why := e.tripReason(SuspiciousRow{UniqueIPs: 300, Score: 0.10, RPS: 0.3}); why != "uniqip_max" {
		t.Fatalf("floor must not gate uniqip_max; got %q", why)
	}
}

// The audit line is throttled to once per holddown window per host so a
// sustained excluded-under-attack vhost doesn't spam the challenge log.
func TestShouldLogVhostSuppress_Throttle(t *testing.T) {
	e := &Engine{}
	e.cfg.ChallengeSuspiciousHolddown = 25 * time.Minute
	e.vhostSuppressLoggedAt = make(map[string]time.Time)
	base := time.Unix(1783335982, 0)

	if !e.shouldLogVhostSuppress("gokids.gr", base) {
		t.Fatalf("first call must log")
	}
	if e.shouldLogVhostSuppress("gokids.gr", base.Add(5*time.Minute)) {
		t.Fatalf("within holddown must NOT log again")
	}
	if !e.shouldLogVhostSuppress("gokids.gr", base.Add(26*time.Minute)) {
		t.Fatalf("after holddown must log again")
	}
	// A different host throttles independently.
	if !e.shouldLogVhostSuppress("other.gr", base.Add(1*time.Minute)) {
		t.Fatalf("distinct host must log")
	}
}
