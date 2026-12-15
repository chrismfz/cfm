package webdetector

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"
)

// The view reads the host's own arm: what armed it, with what, its counts.
func TestOwnArmView_ReadsTheLedgerRecord(t *testing.T) {
	l := newArmLedger()
	now := time.Now()
	if l.ownArmView("shop.gr") != nil {
		t.Fatal("a view with no arm")
	}
	l.openArm("shop.gr", "uniqip_max", SuspiciousRow{Score: 0.66, UniqueIPs: 452}, 25*time.Minute, 1, now)
	l.noteChallenged("shop.gr", "1.2.3.4", "Mozilla/5.0")
	l.noteChallenged("shop.gr", "5.6.7.8", "python-requests/2")
	v := l.ownArmView("shop.gr")
	if v == nil || v.Trigger != "uniqip_max" || v.Score != 0.66 || v.UniqIP != 452 || !v.On.Equal(now) {
		t.Fatalf("view: %+v", v)
	}
	if v.Challenged != 2 || v.ChallengedBot != 1 || v.Rehydrated != 0 {
		t.Fatalf("counts: %+v", v)
	}
	if l.ownArmView("www.shop.gr") != nil {
		t.Fatal("a www. row read its apex's arm")
	}
}

// An arm restored from the snapshot after a restart keeps its trigger and
// its evidence (the vhost list's own score reads 0 then).
func TestOwnArmView_KeepsTheEvidenceAcrossARestore(t *testing.T) {
	l := newArmLedger()
	now := time.Now()
	on := now.Add(-10 * time.Minute)
	if _, ok := l.restore(vhostArmSnap{Host: "shop.gr", Trigger: "score_on", On: on, Score: 0.81, Uniq: 205}, 2, now, 25*time.Minute, 20*time.Minute); !ok {
		t.Fatal("restore refused")
	}
	v := l.ownArmView("shop.gr")
	if v == nil || v.Trigger != "score_on" || v.Score != 0.81 || v.UniqIP != 205 || !v.On.Equal(on) || v.Rehydrated != 1 {
		t.Fatalf("restored view: %+v", v)
	}
}

// /api/v1/challenge/vhost is read by scoped callers too: the arm reaches an
// admin only; the admin-only list carries it.
func TestHandleChallengeVhost_ArmAdminOnly(t *testing.T) {
	e, mux := newStep3Engine(t)
	if e.chalAPI == nil {
		t.Skip("engine has no challenge API store")
	}
	vhostArms.reset()
	t.Cleanup(vhostArms.reset)
	e.chalAPI.RecordVhostAuto("shop.example.com", true, SuspiciousRow{Score: 0.8}, 0.72, 0.6, time.Hour)
	vhostArms.openArm("shop.example.com", "score_on", SuspiciousRow{Score: 0.8, UniqueIPs: 90}, time.Hour, e.armEngineID(), time.Now())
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
	if v := read(false); v.Arm != nil {
		t.Fatalf("a scoped caller got the arm: %+v", v.Arm)
	}
	if v := read(true); v.Arm == nil || v.Arm.Trigger != "score_on" || v.Arm.UniqIP != 90 {
		t.Fatalf("admin: %+v", v.Arm)
	}
	rr := get(mux, adminCtx(), "/api/v1/challenge/vhosts?status=active")
	var rows []ChallengeVhostState
	if err := json.Unmarshal(rr.Body.Bytes(), &rows); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, r := range rows {
		switch {
		case r.Host == "shop.example.com":
			found = r.Arm != nil && r.Arm.Trigger == "score_on"
		case r.Arm != nil:
			t.Fatalf("%s carries an arm the ledger does not hold: %+v", r.Host, r.Arm)
		}
	}
	if !found {
		t.Fatalf("list: %s", rr.Body.String())
	}

	// The arm goes with its close: the row stays (the store's own state),
	// the ledger's evidence does not.
	if _, ok := vhostArms.closeArm("shop.example.com", time.Now()); !ok {
		t.Fatal("close: no arm")
	}
	if v := read(true); v.Arm != nil {
		t.Fatalf("closed arm still shown: %+v", v.Arm)
	}
}
