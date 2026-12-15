package webdetector

import (
	"path/filepath"
	"testing"
	"time"
)

func rehydrateEngine(t *testing.T, hs *HistoryStore) *Engine {
	t.Helper()
	e := &Engine{
		history:          hs,
		vhostUnderAttack: map[string]bool{},
		vhostLastChange:  map[string]time.Time{},
		chalAPI:          NewChallengeAPIStore(100),
		longwin:          NewLongWindow(10*time.Minute, time.Minute, NewScorer()),
	}
	e.cfg.ChallengeSuspiciousHolddown = 25 * time.Minute
	e.cfg.ChallengeSuspiciousScoreOn, e.cfg.ChallengeSuspiciousScoreOff = 0.7, 0.6
	e.cfg.ChallengeSuspiciousUniqIP = true
	return e
}

// A config save (a new Engine in the same process) adopts the open arm: no
// auto_lost and no outcome row, the counts and on time kept, the new Engine
// holds it until the later of its holddown and one long-window horizon, and
// the challenge list shows it active since its start. Switched off, the arm
// is lost as before.
func TestRehydrate_EngineRebuilt(t *testing.T) {
	vhostArms.reset()
	t.Cleanup(vhostArms.reset)
	hs, err := NewHistoryStore(filepath.Join(t.TempDir(), "history.sqlite"), 30, time.Hour, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(hs.Close)
	now := time.Now()
	vhostArms.mu.Lock()
	vhostArms.restoredHistory = true // same process
	vhostArms.mu.Unlock()

	e1 := rehydrateEngine(t, hs)
	e1.vhostUnderAttack["b.gr"] = true
	e1.armOpened("b.gr", "uniqip_on", SuspiciousRow{UniqueIPs: 160, Score: 0.81, RPS: 12.5, Reasons: []string{"UNIQHOSTS_IP"}}, 25*time.Minute, now)
	vhostArms.noteChallenged("b.gr", "192.0.2.1", "mozilla/5.0")

	// Rebuilt 40 minutes into the arm: its own holddown is over, so the
	// horizon (10 min from now) holds it.
	at := now.Add(40 * time.Minute)
	e2 := rehydrateEngine(t, hs)
	e2.armReconciled = true
	vhostArms.noteEval(at.Add(-time.Minute)) // the old Engine's last tick
	e2.armTick(at, true)
	if rows, _ := hs.QueryEvents("b.gr", "", "challenge_vhost_arm_outcome", 10); len(rows) != 0 {
		t.Fatalf("an adopted arm wrote an outcome: %+v", rows)
	}
	if !e2.vhostUnderAttack["b.gr"] {
		t.Fatal("not held by the new Engine")
	}
	if got, want := e2.vhostLastChange["b.gr"].Add(25*time.Minute), at.Add(10*time.Minute); !got.Equal(want) {
		t.Fatalf("held until %v, want %v (one horizon)", got, want)
	}
	vhostArms.mu.Lock()
	a := vhostArms.open["b.gr"]
	vhostArms.mu.Unlock()
	if a == nil || a.engine != e2.armEngineID() || len(a.chal) != 1 || !a.on.Equal(now) || a.rehydrated != 1 {
		t.Fatalf("ledger arm: %+v", a)
	}
	if st, ok := e2.chalAPI.GetVhost("b.gr"); !ok || st.Status != "active" || !st.Since.Equal(now) || st.LastAction != "auto_rehydrated" {
		t.Fatalf("challenge list: %+v", st)
	} else if st.Score != 0.81 || st.UniqIP != 160 || st.RPS != 12.5 || len(st.Reasons) != 1 || st.Reasons[0] != "UNIQHOSTS_IP" {
		t.Fatalf("an adopted arm lost its evidence: %+v", st)
	}
	// The outcome, when it comes, says it was handed on.
	e2.armClosed("b.gr", "cooled", at.Add(11*time.Minute))
	rows, _ := hs.QueryEvents("b.gr", "", "challenge_vhost_arm_outcome", 10)
	if len(rows) != 1 || rows[0].Payload["rehydrated"] != float64(1) || rows[0].Payload["challenged"] != float64(1) {
		t.Fatalf("outcome: %+v", rows)
	}

	// Rebuilt soon after the arm: its own holddown is the later.
	e3 := rehydrateEngine(t, hs)
	e3.vhostUnderAttack["c.gr"] = true
	e3.armOpened("c.gr", "uniqip_on", SuspiciousRow{UniqueIPs: 160}, 25*time.Minute, now)
	e4 := rehydrateEngine(t, hs)
	vhostArms.noteEval(now)
	e4.armTick(now.Add(time.Minute), true)
	if !e4.vhostLastChange["c.gr"].Equal(now) {
		t.Fatalf("early rebuild: held from %v, want the arm's start", e4.vhostLastChange["c.gr"])
	}

	// Off: lost, as before P5b.
	ConfigureChallengeVhostRehydrate(false)
	t.Cleanup(func() { ConfigureChallengeVhostRehydrate(true) })
	e5 := rehydrateEngine(t, hs)
	e5.armTick(now.Add(2*time.Minute), true)
	if e5.vhostUnderAttack["c.gr"] {
		t.Fatal("rehydrate off: adopted")
	}
	if rows, _ := hs.QueryEvents("c.gr", "", "challenge_vhost_arm_outcome", 10); len(rows) != 1 || rows[0].Reason != "engine_rebuilt" {
		t.Fatalf("rehydrate off: %+v", rows)
	}
	// The automatic challenge off: never adopted.
	ConfigureChallengeVhostRehydrate(true)
	e6 := rehydrateEngine(t, hs)
	e6.vhostUnderAttack["d.gr"] = true
	e6.armOpened("d.gr", "uniqip_on", SuspiciousRow{UniqueIPs: 160}, 25*time.Minute, now)
	e7 := rehydrateEngine(t, hs)
	e7.armTick(now.Add(time.Minute), false)
	if e7.vhostUnderAttack["d.gr"] {
		t.Fatal("auto off: adopted")
	}
}

// A restart adopts the snapshot's arms within the downtime bound (their
// last evaluation < HOLDDOWN + 2 min ago); the history store's open
// row then writes no daemon_restart. A stale snapshot, or an arm only the
// history store shows, is lost as before. The snapshot is read once.
func TestRehydrate_DaemonRestart(t *testing.T) {
	vhostArms.reset()
	t.Cleanup(vhostArms.reset)
	hs, err := NewHistoryStore(filepath.Join(t.TempDir(), "history.sqlite"), 30, time.Hour, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(hs.Close)
	now := time.Now().Truncate(time.Second)
	lp := map[string]interface{}{"trigger": "uniqip_max", "shadow": map[string]interface{}{"streak": 1}}

	run := func(saved time.Time) *Engine {
		t.Helper()
		vhostArms.reset()
		// The previous process: two open arms, one only in the history store.
		vhostArms.restore(vhostArmSnap{Host: "a.gr", Trigger: "uniqip_max", On: now.Add(-time.Hour), Streak: 1,
			Score: 0.77, Uniq: 420, RPS: 9.5, Reasons: []string{"UNIQHOSTS_IP", "NO_UA"}}, 1, saved, 25*time.Minute, 10*time.Minute)
		vhostArms.noteEval(saved) // the snapshot is stamped with the last evaluation
		if err := vhostArms.saveTo(VhostArmsPath, now); err != nil {
			t.Fatal(err)
		}
		vhostArms.reset()
		if n, err := LoadVhostArms(); err != nil || n != 1 {
			t.Fatalf("load: %d %v", n, err)
		}
		e := rehydrateEngine(t, hs)
		e.cfg.ChallengeSuspiciousUniqIPMax = 400
		e.armTick(now, true)
		return e
	}
	hs.Append(HistoryEvent{TsUnix: now.Add(-time.Hour).Unix(), Type: "challenge_vhost_auto_on", Host: "a.gr", Payload: lp})
	hs.Append(HistoryEvent{TsUnix: now.Add(-time.Hour).Unix(), Type: "challenge_vhost_auto_on", Host: "h.gr", Payload: lp})

	e := run(now.Add(-time.Minute))
	if !e.vhostUnderAttack["a.gr"] {
		t.Fatal("a fresh snapshot's arm was not adopted")
	}
	if rows, _ := hs.QueryEvents("a.gr", "", "challenge_vhost_arm_outcome", 10); len(rows) != 0 {
		t.Fatalf("adopted arm reported lost: %+v", rows)
	}
	if rows, _ := hs.QueryEvents("h.gr", "", "challenge_vhost_arm_outcome", 10); len(rows) != 1 || rows[0].Reason != "daemon_restart" {
		t.Fatalf("history-only arm: %+v", rows)
	}
	vhostArms.mu.Lock()
	a := vhostArms.open["a.gr"]
	vhostArms.mu.Unlock()
	if a == nil || !a.on.Equal(now.Add(-time.Hour)) || a.trigger != "uniqip_max" || a.streak != 1 || a.rehydrated != 2 { // the setup's restore counted one
		t.Fatalf("restored arm: %+v", a)
	}
	// The challenged-vhost list shows the arm's evidence, not a zero score
	// (it is rewritten only at the lift).
	if st, ok := e.chalAPI.GetVhost("a.gr"); !ok || st.LastAction != "auto_rehydrated" || st.Score != 0.77 || st.UniqIP != 420 || st.RPS != 9.5 || len(st.Reasons) != 2 {
		t.Fatalf("restored arm's list row: %+v", st)
	}
	// Read once: a second Engine in this process does not adopt again.
	if _, m := takeRestoredArms(); m != nil {
		t.Fatal("snapshot not taken")
	}

	// A stale snapshot (the edge's entry had run out): lost from history.
	hs2, err := NewHistoryStore(filepath.Join(t.TempDir(), "history.sqlite"), 30, time.Hour, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(hs2.Close)
	hs2.Append(HistoryEvent{TsUnix: now.Add(-time.Hour).Unix(), Type: "challenge_vhost_auto_on", Host: "a.gr", Payload: lp})
	hs = hs2
	e = run(now.Add(-30 * time.Minute))
	if e.vhostUnderAttack["a.gr"] {
		t.Fatal("a stale snapshot's arm was adopted")
	}
	if rows, _ := hs2.QueryEvents("a.gr", "", "challenge_vhost_arm_outcome", 10); len(rows) != 1 || rows[0].Reason != "daemon_restart" {
		t.Fatalf("stale: %+v", rows)
	}
}

// No snapshot (the first start with P5b): nothing read, no error; a save
// before the load writes nothing.
func TestRehydrate_NoSnapshot(t *testing.T) {
	restoredArms.loaded.Store(false)
	t.Cleanup(func() { restoredArms.loaded.Store(false) })
	prev := VhostArmsPath
	VhostArmsPath = filepath.Join(t.TempDir(), "vhost_arms.json")
	t.Cleanup(func() { VhostArmsPath = prev })
	if err := SaveVhostArms(); err != nil {
		t.Fatal(err)
	}
	if n, err := LoadVhostArms(); n != 0 || err != nil {
		t.Fatalf("missing file: %d %v", n, err)
	}
	if _, m := takeRestoredArms(); m != nil {
		t.Fatalf("missing file left arms: %v", m)
	}
}

// Not adopted: a host the new config ignores, and an arm whose trigger the
// new config no longer arms (score_on with P2's switch off). Both are lost
// as before (engine_rebuilt), so the challenge list holds no active row.
func TestRehydrate_NotAdoptedWhenTheConfigSaysNo(t *testing.T) {
	vhostArms.reset()
	t.Cleanup(vhostArms.reset)
	hs, err := NewHistoryStore(filepath.Join(t.TempDir(), "history.sqlite"), 30, time.Hour, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(hs.Close)
	now := time.Now()
	vhostArms.mu.Lock()
	vhostArms.restoredHistory = true
	vhostArms.mu.Unlock()
	e1 := rehydrateEngine(t, hs)
	e1.vhostUnderAttack["ign.gr"] = true
	e1.vhostUnderAttack["score.gr"] = true
	e1.vhostUnderAttack["ok.gr"] = true
	e1.armOpened("ign.gr", "uniqip_on", SuspiciousRow{}, 25*time.Minute, now)
	e1.armOpened("score.gr", "score_on", SuspiciousRow{}, 25*time.Minute, now)
	e1.armOpened("ok.gr", "uniqip_on", SuspiciousRow{}, 25*time.Minute, now)
	e2 := rehydrateEngine(t, hs)
	e2.cfg.ChallengeVHostIgnore = []string{"ign.gr"}
	vhostArms.noteEval(now)
	e2.armTick(now.Add(time.Minute), true)
	for host, want := range map[string]bool{"ign.gr": false, "score.gr": false, "ok.gr": true} {
		if e2.vhostUnderAttack[host] != want {
			t.Errorf("%s: adopted %v, want %v", host, e2.vhostUnderAttack[host], want)
		}
		if _, listed := e2.chalAPI.GetVhost(host); listed != want {
			t.Errorf("%s: listed %v", host, listed)
		}
		rows, _ := hs.QueryEvents(host, "", "challenge_vhost_arm_outcome", 10)
		if !want && (len(rows) != 1 || rows[0].Reason != "engine_rebuilt") {
			t.Errorf("%s: not lost: %+v", host, rows)
		}
	}
}

// A burst of config saves (each before the last adoption's hold ended)
// extends an arm by at most armRehydrateMaxExtend from the burst's start;
// past it a save is refused (auto_lost), never adopted with a hold shorter
// than a full horizon (an empty window read as cooled).
func TestRehydrate_SavesCannotHoldForever(t *testing.T) {
	vhostArms.reset()
	t.Cleanup(vhostArms.reset)
	now := time.Now()
	vhostArms.mu.Lock()
	vhostArms.restoredHistory = true
	vhostArms.mu.Unlock()
	e := rehydrateEngine(t, nil)
	e.vhostUnderAttack["a.gr"] = true
	e.armOpened("a.gr", "uniqip_on", SuspiciousRow{}, 25*time.Minute, now)
	vhostArms.noteEval(now)
	first := now.Add(9 * time.Minute)
	adopted, refused := 0, false
	for i := 1; i <= 12 && !refused; i++ {
		at := now.Add(time.Duration(i) * 9 * time.Minute)
		e = rehydrateEngine(t, nil)
		e.armTick(at, true)
		if !e.vhostUnderAttack["a.gr"] {
			refused = true
			break
		}
		adopted++
		until := e.vhostLastChange["a.gr"].Add(25 * time.Minute)
		if until.Before(at.Add(10 * time.Minute)) {
			t.Fatalf("save %d: held until %v, under a full horizon from %v", i, until, at)
		}
		if until.After(first.Add(armRehydrateMaxExtend)) {
			t.Fatalf("save %d: held until %v, past the cap", i, until)
		}
	}
	if !refused || adopted == 0 {
		t.Fatalf("adopted %d, refused %v", adopted, refused)
	}
}

// A new burst starts once the last adoption's hold has ended (that Engine
// read a full window): a save an hour after the first adoption, with the
// arm held by the Engine in between, is adopted with a full horizon.
func TestRehydratePlan(t *testing.T) {
	on := time.Now()
	h, hz := 25*time.Minute, 10*time.Minute
	// first adoption 10 min in
	f, u, ok := rehydratePlan(on, time.Time{}, time.Time{}, on.Add(10*time.Minute), h, hz)
	if !ok || !f.Equal(on.Add(10*time.Minute)) || !u.Equal(on.Add(25*time.Minute)) {
		t.Fatalf("first: %v %v %v", f, u, ok)
	}
	// 90 min in, the last hold long over: a new burst, a full horizon
	at := on.Add(90 * time.Minute)
	f2, u2, ok := rehydratePlan(on, f, u, at, h, hz)
	if !ok || !f2.Equal(at) || !u2.Equal(at.Add(hz)) {
		t.Fatalf("new burst: %v %v %v", f2, u2, ok)
	}
	// inside a burst past the cap: refused
	_, _, ok = rehydratePlan(on, on, on.Add(80*time.Minute), on.Add(70*time.Minute), h, hz)
	if ok {
		t.Fatal("past the cap: adopted with a partial window")
	}
}

// The previous Engine must have evaluated the arms within the downtime
// bound: arms no Engine held for longer are not adopted (lost).
func TestRehydrate_StaleLedgerNotAdopted(t *testing.T) {
	vhostArms.reset()
	t.Cleanup(vhostArms.reset)
	now := time.Now()
	vhostArms.mu.Lock()
	vhostArms.restoredHistory = true
	vhostArms.mu.Unlock()
	e := rehydrateEngine(t, nil)
	e.vhostUnderAttack["a.gr"] = true
	e.armOpened("a.gr", "uniqip_on", SuspiciousRow{}, 25*time.Minute, now)
	vhostArms.noteEval(now)
	e2 := rehydrateEngine(t, nil)
	e2.armTick(now.Add(3*time.Hour), true)
	if e2.vhostUnderAttack["a.gr"] {
		t.Fatal("adopted after 3 h with no Engine")
	}
}

// The snapshot is not overwritten while it waits for the first evaluation;
// one dated after now (a clock behind at boot) is not fresh.
func TestRehydrate_SnapshotGuards(t *testing.T) {
	vhostArms.reset()
	t.Cleanup(vhostArms.reset)
	now := time.Now()
	vhostArms.restore(vhostArmSnap{Host: "a.gr", Trigger: "uniqip_on", On: now.Add(-time.Minute)}, 1, now, 25*time.Minute, 10*time.Minute)
	vhostArms.noteEval(now)
	if err := vhostArms.saveTo(VhostArmsPath, now); err != nil {
		t.Fatal(err)
	}
	vhostArms.reset()
	if n, err := LoadVhostArms(); n != 1 || err != nil {
		t.Fatalf("load %d %v", n, err)
	}
	if err := SaveVhostArms(); err != nil {
		t.Fatal(err)
	}
	if n, err := LoadVhostArms(); n != 1 || err != nil {
		t.Fatalf("the empty ledger was saved over the pending snapshot: %d %v", n, err)
	}
	takeRestoredArms()
	e := rehydrateEngine(t, nil)
	if e.snapFresh(now.Add(time.Minute), now) {
		t.Fatal("a snapshot dated after now read fresh")
	}
	if !e.snapFresh(now.Add(-time.Minute), now) || e.snapFresh(now.Add(-28*time.Minute), now) {
		t.Fatal("freshness bound")
	}
}

// An adopted arm does not record P4's would_lift reason=cooled until its
// new window is full: the empty row reads cooled.
func TestRehydrate_NoCooledReadOnTheEmptyWindow(t *testing.T) {
	vhostArms.reset()
	t.Cleanup(vhostArms.reset)
	now := time.Now()
	vhostArms.mu.Lock()
	vhostArms.restoredHistory = true
	vhostArms.mu.Unlock()
	e := rehydrateEngine(t, nil)
	e.vhostUnderAttack["a.gr"] = true
	e.armOpened("a.gr", "uniqip_on", SuspiciousRow{}, 25*time.Minute, now)
	at := now.Add(40 * time.Minute)
	vhostArms.noteEval(at.Add(-time.Minute))
	e2 := rehydrateEngine(t, nil)
	e2.armTick(at, true)
	if !e2.vhostUnderAttack["a.gr"] {
		t.Fatal("setup: not adopted")
	}
	e2.armWouldLiftCooled("a.gr", SuspiciousRow{Host: "a.gr"}, at)
	vhostArms.mu.Lock()
	lc := vhostArms.open["a.gr"].liftCooled
	vhostArms.mu.Unlock()
	if lc != 0 {
		t.Fatalf("cooled read on the empty window: %v", lc)
	}
	e2.armWouldLiftCooled("a.gr", SuspiciousRow{Host: "a.gr"}, at.Add(11*time.Minute))
	vhostArms.mu.Lock()
	lc = vhostArms.open["a.gr"].liftCooled
	vhostArms.mu.Unlock()
	if lc == 0 {
		t.Fatal("no cooled read once the window is full")
	}
}

// A horizon over an hour still adopts: the cap is one full window.
func TestRehydratePlan_LongHorizon(t *testing.T) {
	now := time.Now()
	if _, u, ok := rehydratePlan(now.Add(-time.Minute), time.Time{}, time.Time{}, now, 25*time.Minute, 100*time.Minute); !ok || !u.Equal(now.Add(100*time.Minute)) {
		t.Fatalf("100 min horizon: %v %v", u, ok)
	}
}

// The restart path too: a restored arm takes no cooled read until its new
// window is full.
func TestRehydrate_RestoreNoCooledReadOnTheEmptyWindow(t *testing.T) {
	vhostArms.reset()
	t.Cleanup(vhostArms.reset)
	now := time.Now()
	until, ok := vhostArms.restore(vhostArmSnap{Host: "a.gr", Trigger: "uniqip_on", On: now.Add(-40 * time.Minute)}, 1, now, 25*time.Minute, 10*time.Minute)
	if !ok || !until.Equal(now.Add(10*time.Minute)) {
		t.Fatalf("restore: %v %v", until, ok)
	}
	if _, first := vhostArms.markCooled("a.gr", now); first {
		t.Fatal("cooled read on the empty window after a restart")
	}
	if _, first := vhostArms.markCooled("a.gr", now.Add(10*time.Minute)); !first {
		t.Fatal("no cooled read once the window is full")
	}
}
