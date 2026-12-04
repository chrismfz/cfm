package webdetector

import (
	"path/filepath"
	"testing"
	"time"

	core "cfm/internal/detectors/core"
)

// Through the real tick (emitIPChallenges): an automatic arm lifted by a
// suppression (here: the host is excluded) still lifts as before, and the
// ledger books it: a challenge_vhost_auto_off row and an arm_outcome row,
// both with off_reason=excluded.
func TestEmitIPChallenges_SuppressionLiftIsBooked(t *testing.T) {
	vhostArms.reset()
	t.Cleanup(vhostArms.reset)
	e := newTickTestEngine(t)
	hs, err := NewHistoryStore(filepath.Join(t.TempDir(), "history.sqlite"), 30, time.Hour, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(hs.Close)
	e.history = hs
	e.armReconciled = true // skip the once-per-process history read
	// A host no other test touches: the manual challenge store is shared by
	// the package, and a manual entry would send it down the keep path.
	host := "armledger-excluded.gr"

	now := time.Now()
	e.vhostUnderAttack[host] = true
	e.armOpened(host, "uniqip_on", SuspiciousRow{UniqueIPs: 160}, 25*time.Minute, now.Add(-10*time.Minute))
	if !e.challengeExcludes.Add("host", host, map[string]struct{}{host: {}}) {
		t.Fatal("add exclude failed")
	}

	e.emitIPChallenges(now, make(chan core.Alert, 16))

	e.vhostMu.Lock()
	still := e.vhostUnderAttack[host]
	e.vhostMu.Unlock()
	if still {
		t.Fatal("the excluded host must lift, as before the ledger")
	}
	if vhostArms.hasArmFor(host) {
		t.Fatal("the ledger must close the arm")
	}
	for _, typ := range []string{"challenge_vhost_auto_off", "challenge_vhost_arm_outcome"} {
		rows, _ := hs.QueryEvents(host, "", typ, 10)
		if len(rows) != 1 || rows[0].Payload["off_reason"] != "excluded" {
			t.Fatalf("%s rows: %+v", typ, rows)
		}
	}
}

// With the automatic vhost challenge switched off, the tick still
// reconciles: an arm another Engine booked is closed, not left open.
func TestEmitIPChallenges_ReconcilesWithAutoOff(t *testing.T) {
	vhostArms.reset()
	t.Cleanup(vhostArms.reset)
	e := newTickTestEngine(t)
	e.cfg.ChallengeSuspiciousVHost = false
	e.armReconciled = true
	vhostArms.openArm("old.gr", "uniqip_on", SuspiciousRow{}, 25*time.Minute, e.armEngineID()+1, time.Now().Add(-time.Hour))

	e.emitIPChallenges(time.Now(), make(chan core.Alert, 16))

	if vhostArms.hasArmFor("old.gr") {
		t.Fatal("an arm the live Engine does not hold must be closed with auto off too")
	}
}
