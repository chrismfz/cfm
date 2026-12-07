package webdetector

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	core "cfm/internal/detectors/core"
)

// Auto-v2: an AUTOMATIC vhost challenge runs at the v2 tier when its source is
// in CHALLENGE_V2_AUTO_VHOST, and a manual arm is always v2 — all through the
// one resolver the verify gate reads.

func newAutoV2TestEngine(t *testing.T, armed ...string) *Engine {
	t.Helper()
	e := newTestEngineForChallengeHandlers()
	e.nginxBridge = NewNginxBridge("/tmp/cfm-test-autov2.sock", "tok", time.Minute, time.Minute)
	e.autoV2Armed = map[string]bool{}
	for _, a := range armed {
		e.autoV2Armed[a] = true
	}
	return e
}

// setVhostEntry installs a live vhost challenge entry. When reason names an
// automatic source it also notes that source on the entry, as the tick does
// every cycle the source is active (only noted sources can arm).
func setVhostEntry(e *Engine, host, reason string) {
	e.nginxBridge.mu.Lock()
	e.nginxBridge.vhState[host] = bridgeVhostEntry{Action: "challenge", Expires: time.Now().Add(time.Hour), Reason: reason}
	e.nginxBridge.mu.Unlock()
	switch reason {
	case autoV2SuspiciousVhost, autoV2UniqPathsShort, autoV2VhostConfig:
		noteSource(e, host, reason)
	}
}

// noteSource writes a live source note directly (independent of whether the
// bridge has a socket, unlike NoteVhostAutoSource).
func noteSource(e *Engine, host, src string) {
	b := e.nginxBridge
	b.mu.Lock()
	if b.vhAuto[host] == nil {
		b.vhAuto[host] = map[string]time.Time{}
	}
	b.vhAuto[host][src] = time.Now().Add(time.Hour)
	b.mu.Unlock()
}

func dropSource(e *Engine, host, src string) {
	b := e.nginxBridge
	b.mu.Lock()
	delete(b.vhAuto[host], src)
	b.mu.Unlock()
}

func TestParseChallengeV2AutoVhost(t *testing.T) {
	armed, unknown, off := ParseChallengeV2AutoVhost(DefaultChallengeV2AutoVhost)
	if strings.Join(armed, ",") != "suspicious_vhost,uniqpaths_short,under_attack,vhost_config" || len(unknown) != 0 || off {
		t.Fatalf("default: armed=%v unknown=%v off=%v", armed, unknown, off)
	}
	for _, v := range []string{"off", "none", "0", "-", "  OFF ", "no", `"off"`} {
		if armed, unknown, off := ParseChallengeV2AutoVhost(v); len(armed) != 0 || len(unknown) != 0 || !off {
			t.Fatalf("%q must be an explicit off: %v %v %v", v, armed, unknown, off)
		}
	}
	// A blank value arms nothing but is NOT an explicit off (the register
	// then keeps the default).
	if armed, _, off := ParseChallengeV2AutoVhost(""); len(armed) != 0 || off {
		t.Fatalf("blank: %v off=%v", armed, off)
	}
	// `off` anywhere is an explicit "no" — never a quiet partial arm.
	if armed, _, off := ParseChallengeV2AutoVhost("off,under_attack"); len(armed) != 0 || !off {
		t.Fatalf("off must win over other sources: %v", armed)
	}
	// on / 1 / default = the shipped set.
	for _, v := range []string{"on", "1", "default"} {
		if armed, _, _ := ParseChallengeV2AutoVhost(v); strings.Join(armed, ",") != DefaultChallengeV2AutoVhost {
			t.Fatalf("%q must mean the default: %v", v, armed)
		}
	}
	armed, unknown, _ = ParseChallengeV2AutoVhost("Vhost_Config, suspicious_vhost suspicious_vhost,manual,bogus")
	if strings.Join(armed, ",") != "vhost_config,suspicious_vhost" {
		t.Fatalf("case/dedupe: armed=%v", armed)
	}
	// "manual" is not an automatic source (a manual arm has its own tier).
	if strings.Join(unknown, ",") != "manual,bogus" {
		t.Fatalf("unknown tokens must be reported, never armed: %v", unknown)
	}
}

func TestChallengeV2VhostTier_KnobArmsAutomaticSources(t *testing.T) {
	e := newAutoV2TestEngine(t, autoV2SuspiciousVhost, autoV2UniqPathsShort)

	if tier := e.challengeV2VhostTier("idle.gr"); tier != (vhostV2Tier{}) {
		t.Fatalf("no challenge covers the host: %+v", tier)
	}
	setVhostEntry(e, "busy.gr", "suspicious_vhost")
	if tier := e.challengeV2VhostTier("busy.gr"); tier.Rung != "v2" || tier.Source != tierSourceAuto || tier.Trigger != "suspicious_vhost" {
		t.Fatalf("armed source: %+v", tier)
	}
	setVhostEntry(e, "paths.gr", "uniqpaths_short")
	if tier := e.challengeV2VhostTier("paths.gr"); tier.Rung != "v2" {
		t.Fatalf("uniqpaths_short armed: %+v", tier)
	}
	// The operator's config list is not in the set here: no tier, but reported.
	setVhostEntry(e, "listed.gr", "vhost_config")
	if tier := e.challengeV2VhostTier("listed.gr"); tier.Rung != "" || tier.Source != tierSourceAuto || tier.Trigger != "vhost_config" {
		t.Fatalf("unarmed source must not be v2: %+v", tier)
	}
	// An entry with no noted source — edge-pushed, or whose source the tick
	// stopped noting — is not automatic: its sticky Reason never arms.
	setVhostEntry(e, "edge.gr", "")
	if tier := e.challengeV2VhostTier("edge.gr"); tier != (vhostV2Tier{}) {
		t.Fatalf("reason-less entry: %+v", tier)
	}
	setVhostEntry(e, "stale.gr", "suspicious_vhost")
	dropSource(e, "stale.gr", autoV2SuspiciousVhost)
	if tier := e.challengeV2VhostTier("stale.gr"); tier != (vhostV2Tier{}) {
		t.Fatalf("sticky reason without a live note must not arm: %+v", tier)
	}
	// A bridge entry left by a manual arm is not an automatic source once
	// the manual arm itself is gone.
	setVhostEntry(e, "gone.gr", "manual")
	if tier := e.challengeV2VhostTier("gone.gr"); tier != (vhostV2Tier{}) {
		t.Fatalf("manual bridge entry without a manual arm: %+v", tier)
	}
	// A wildcard entry is matched through the one vhost matcher; the notes
	// are the concrete host's (the tick notes the hosts it evaluates, never a
	// pattern key).
	setVhostEntry(e, "*.wild.gr", "")
	if tier := e.challengeV2VhostTier("a.wild.gr"); tier != (vhostV2Tier{}) {
		t.Fatalf("wildcard entry with no note: %+v", tier)
	}
	noteSource(e, "a.wild.gr", autoV2SuspiciousVhost)
	if tier := e.challengeV2VhostTier("a.wild.gr"); tier.Rung != "v2" {
		t.Fatalf("wildcard entry, noted host: %+v", tier)
	}

	// Knob off: no automatic source is v2.
	off := newAutoV2TestEngine(t)
	setVhostEntry(off, "busy.gr", "suspicious_vhost")
	if tier := off.challengeV2VhostTier("busy.gr"); tier.Rung != "" || tier.Source != tierSourceAuto {
		t.Fatalf("knob off: %+v", tier)
	}
}

// A manual arm is v2 over any automatic source — an armed one, an unarmed
// one, or none — and the automatic trigger is still reported next to it.
func TestChallengeV2VhostTier_ManualArmIsV2OverAnySource(t *testing.T) {
	e := newAutoV2TestEngine(t, autoV2SuspiciousVhost)
	// Unarmed source (vhost_config is not in the set here): the manual arm
	// decides, and the trigger stays visible.
	setVhostEntry(e, "listed.gr", "vhost_config")
	e.ManualChallengeVhost("listed.gr", time.Hour, "manual")
	setVhostEntry(e, "listed.gr", "manual") // the arm relabels the entry
	noteSource(e, "listed.gr", autoV2VhostConfig)
	if tier := e.challengeV2VhostTier("listed.gr"); tier.Rung != "v2" || tier.Source != tierSourceManual || tier.Trigger != autoV2VhostConfig {
		t.Fatalf("manual over an unarmed source: %+v", tier)
	}
	// Armed source: still the manual arm's v2 (v2_via=manual).
	e.nginxBridge.NoteVhostAutoSource("busy.gr", autoV2SuspiciousVhost, time.Hour)
	e.ManualChallengeVhost("busy.gr", time.Hour, "cfm-admin-ui")
	setVhostEntry(e, "busy.gr", "manual")
	if tier := e.challengeV2VhostTier("busy.gr"); tier.Rung != "v2" || tier.Source != tierSourceManual || tier.Trigger != autoV2SuspiciousVhost || tier.via() != "manual" {
		t.Fatalf("manual over an armed source: %+v", tier)
	}
	// ...covering the www variant of the apex arm.
	setVhostEntry(e, "www.busy.gr", "manual")
	if tier := e.challengeV2VhostTier("www.busy.gr"); tier.Rung != "v2" || tier.Source != tierSourceManual {
		t.Fatalf("www of a manually armed apex: %+v", tier)
	}
	// No source at all: still v2.
	e.nginxBridge.DropVhostAutoSource("busy.gr", autoV2SuspiciousVhost)
	if tier := e.challengeV2VhostTier("busy.gr"); tier.Rung != "v2" || tier.Source != tierSourceManual || tier.Trigger != "" {
		t.Fatalf("manual arm alone: %+v", tier)
	}
	// The arm removed: the automatic side decides again.
	e.ClearManualChallengeVhost("listed.gr")
	setVhostEntry(e, "listed.gr", "vhost_config") // the manual clear dropped the bridge entry
	if tier := e.challengeV2VhostTier("listed.gr"); tier.Rung != "" || tier.Source != tierSourceAuto {
		t.Fatalf("after the arm: %+v", tier)
	}
}

// The tick's source notes, not the entry's single sticky Reason, name the
// automatic source: the first ARMED one wins, a dropped or expired note is
// gone, and a clear takes the notes with the entry.
func TestChallengeV2VhostTier_SourceNotes(t *testing.T) {
	e := newAutoV2TestEngine(t, autoV2UniqPathsShort)
	b := e.nginxBridge

	// A CHALLENGE_VHOST-listed host the scorer ALSO flags: labelled
	// vhost_config (unarmed); the armed uniqpaths note is found anyway,
	// ahead of the unarmed suspicious one.
	setVhostEntry(e, "both.gr", "vhost_config")
	b.NoteVhostAutoSource("both.gr", autoV2SuspiciousVhost, time.Hour)
	b.NoteVhostAutoSource("both.gr", autoV2UniqPathsShort, time.Hour)
	b.NoteVhostAutoSource("both.gr", autoV2VhostConfig, time.Hour)
	if tier := e.challengeV2VhostTier("both.gr"); tier.Rung != "v2" || tier.Trigger != autoV2UniqPathsShort {
		t.Fatalf("first armed noted source: %+v", tier)
	}
	// Source off → dropped: back to the first noted (unarmed) source.
	b.DropVhostAutoSource("both.gr", autoV2UniqPathsShort)
	if tier := e.challengeV2VhostTier("both.gr"); tier.Rung != "" || tier.Trigger != autoV2SuspiciousVhost {
		t.Fatalf("after drop: %+v", tier)
	}
	// An expired note is ignored even before the sweep removes it.
	b.mu.Lock()
	b.vhAuto["both.gr"][autoV2UniqPathsShort] = time.Now().Add(-time.Second)
	b.mu.Unlock()
	if tier := e.challengeV2VhostTier("both.gr"); tier.Trigger == autoV2UniqPathsShort {
		t.Fatalf("expired note used: %+v", tier)
	}
	// ClearVhost takes the notes with the entry.
	b.ClearVhost("both.gr", "test")
	b.mu.RLock()
	_, left := b.vhAuto["both.gr"]
	b.mu.RUnlock()
	if left {
		t.Fatalf("ClearVhost left the source notes behind")
	}
	if tier := e.challengeV2VhostTier("both.gr"); tier != (vhostV2Tier{}) {
		t.Fatalf("after clear: %+v", tier)
	}
	// Notes are keyed on the writer: a www. host's own cycle dropping its
	// (absent) note never erases what the apex noted — the reader resolves
	// www→apex.
	setVhostEntry(e, "apex.gr", "")
	setVhostEntry(e, "www.apex.gr", "")
	b.NoteVhostAutoSource("apex.gr", autoV2UniqPathsShort, time.Hour)
	b.DropVhostAutoSource("www.apex.gr", autoV2UniqPathsShort)
	if tier := e.challengeV2VhostTier("www.apex.gr"); tier.Rung != "v2" || tier.Trigger != autoV2UniqPathsShort {
		t.Fatalf("www cycle erased the apex note: %+v", tier)
	}
	// A host suppressed from automatic challenges — by the ignore list, a
	// host bypass or a Challenge exclude, asked at READ time — has no
	// automatic tier: neither its own notes nor (www.) its apex's, however
	// quiet it is.
	e.cfg.ChallengeVHostIgnore = []string{"www.apex.gr"}
	if tier := e.challengeV2VhostTier("www.apex.gr"); tier != (vhostV2Tier{}) {
		t.Fatalf("ignored www still inherits its apex: %+v", tier)
	}
	if tier := e.challengeV2VhostTier("apex.gr"); tier.Rung != "v2" {
		t.Fatalf("the apex's own sources must be untouched: %+v", tier)
	}
	e.cfg.ChallengeVHostIgnore = nil
	e.cfg.ChallengeHostBypass = []string{"apex.gr"}
	if tier := e.challengeV2VhostTier("apex.gr"); tier != (vhostV2Tier{}) {
		t.Fatalf("bypassed host: %+v", tier)
	}
	e.cfg.ChallengeHostBypass = nil
	e.challengeExcludes = newExcludeStore(filepath.Join(t.TempDir(), "ex.json"))
	if !e.challengeExcludes.Add("host", "apex.gr", nil) {
		t.Fatal("add exclude failed")
	}
	if tier := e.challengeV2VhostTier("apex.gr"); tier != (vhostV2Tier{}) {
		t.Fatalf("excluded host: %+v", tier)
	}
	e.challengeExcludes = nil

	// A note with no live entry arms nothing (the tier ends with the entry).
	b.NoteVhostAutoSource("ghost.gr", autoV2UniqPathsShort, time.Hour)
	if tier := e.challengeV2VhostTier("ghost.gr"); tier != (vhostV2Tier{}) {
		t.Fatalf("note without an entry: %+v", tier)
	}
}

func TestChallengeV2VhostTier_UnderAttackArms(t *testing.T) {
	e := newAutoV2TestEngine(t, autoV2UnderAttack)
	setVhostEntry(e, "hit.gr", "vhost_config") // not in the set on its own

	if tier := e.challengeV2VhostTier("hit.gr"); tier.Rung != "" {
		t.Fatalf("before under-attack: %+v", tier)
	}
	// The tick notes under_attack each cycle it evaluates the state ON.
	noteSource(e, "hit.gr", autoV2UnderAttack)
	if tier := e.challengeV2VhostTier("hit.gr"); tier.Rung != "v2" || tier.Trigger != autoV2UnderAttack {
		t.Fatalf("under-attack must arm v2: %+v", tier)
	}

	// A forced `attack on` with NO vhost challenge arms nothing: the tier
	// must end with the vhost challenge, never outlive it.
	noteSource(e, "forced.gr", autoV2UnderAttack)
	if tier := e.challengeV2VhostTier("forced.gr"); tier != (vhostV2Tier{}) {
		t.Fatalf("under-attack without a vhost challenge must not arm: %+v", tier)
	}

	// `attack off` drops the note at once, not on the next tick.
	e.attack = newUnderAttackTracker()
	e.cfg.UnderAttackHolddown = time.Minute
	e.SetVhostAttackOverride("hit.gr", false, time.Now(), 0)
	if tier := e.challengeV2VhostTier("hit.gr"); tier.Trigger == autoV2UnderAttack {
		t.Fatalf("attack off left the under_attack note: %+v", tier)
	}
	noteSource(e, "hit.gr", autoV2UnderAttack)

	// under_attack not in the set: the state alone does not arm, the other
	// noted source is reported instead (strongest-first order: UA listed
	// first, but only an ARMED source wins).
	e.autoV2Armed = map[string]bool{}
	if tier := e.challengeV2VhostTier("hit.gr"); tier.Rung != "" || tier.Trigger != autoV2UnderAttack {
		t.Fatalf("under_attack unarmed: %+v", tier)
	}
	e.autoV2Armed = map[string]bool{autoV2VhostConfig: true}
	if tier := e.challengeV2VhostTier("hit.gr"); tier.Rung != "v2" || tier.Trigger != autoV2VhostConfig {
		t.Fatalf("armed vhost_config beside unarmed under_attack: %+v", tier)
	}
	// The state leaves (the tick stops noting it): back to the other source.
	e.autoV2Armed = map[string]bool{autoV2UnderAttack: true}
	dropSource(e, "hit.gr", autoV2UnderAttack)
	if tier := e.challengeV2VhostTier("hit.gr"); tier.Rung != "" || tier.Trigger != "vhost_config" {
		t.Fatalf("attack off: %+v", tier)
	}
}

// tierArmedFor answers the gate question for e without touching the
// package-level hook other tests may have installed.
func tierArmedFor(e *Engine, host string) bool {
	return e.challengeV2VhostTier(host).Rung == "v2"
}

// The read surfaces carry the resolved tier, so "auto · v2" is visible.
func TestChallengeVhostStatus_ReportsAutoTier(t *testing.T) {
	e := newAutoV2TestEngine(t, autoV2SuspiciousVhost)
	e.chalAPI = NewChallengeAPIStore(100)
	setVhostEntry(e, "busy.gr", "suspicious_vhost")

	rr := httptest.NewRecorder()
	e.handleChallengeVhostStatus(rr, httptest.NewRequest(http.MethodGet, "/api/v1/challenge/vhost/status?host=busy.gr", nil))
	var st map[string]any
	_ = json.Unmarshal(rr.Body.Bytes(), &st)
	if st["rung"] != "v2" || st["rung_source"] != "auto" || st["rung_trigger"] != "suspicious_vhost" {
		t.Fatalf("status tier fields: %v", st)
	}
	// No store row (uniqpaths_short writes none) — still auto-active, or the
	// pages would drop the host while its solves are held to v2.
	if st["auto_active"] != true {
		t.Fatalf("an automatic challenge without a store row must read auto_active: %v", st)
	}

	var row ChallengeVhostState
	row.decorateTier(e.challengeV2VhostTier("busy.gr"))
	b, _ := json.Marshal(row)
	if !strings.Contains(string(b), `"rung":"v2"`) || !strings.Contains(string(b), `"rung_source":"auto"`) || strings.Contains(string(b), `"rung_pin"`) {
		t.Fatalf("list row tier fields: %s", b)
	}
	// An unarmed source: no rung key at all (never "v1").
	e.autoV2Armed = map[string]bool{}
	row = ChallengeVhostState{}
	row.decorateTier(e.challengeV2VhostTier("busy.gr"))
	b, _ = json.Marshal(row)
	if strings.Contains(string(b), `"rung":`) || !strings.Contains(string(b), `"rung_source":"auto"`) {
		t.Fatalf("unarmed list row tier fields: %s", b)
	}
}

// PRODUCTION wiring: NewEngine hooks the package-level verify gate to the
// resolver, with the knob it was built with.
func TestNewEngineWiresAutoV2(t *testing.T) {
	SetChallengeV2HostTier(nil) // no previous engine's hook to answer through
	t.Cleanup(func() { SetChallengeV2HostArmed(nil) })
	dir := t.TempDir()
	e := NewEngine(Config{
		Every:                    time.Second,
		Window:                   time.Minute,
		ChallengeManualStorePath: filepath.Join(dir, "manual.json"),
		ChallengeV2AutoVhost:     []string{autoV2SuspiciousVhost},
	})
	setVhostEntry(e, "auto.gr", "suspicious_vhost")
	if !challengeV2HostArmed("auto.gr") {
		t.Fatalf("NewEngine did not arm v2 for an armed automatic source")
	}
	if grain, via := challengeV2ArmGrainVia("", "203.0.113.9", "auto.gr", "web"); grain != v2GrainVhost || via != "auto:suspicious_vhost" {
		t.Fatalf("NewEngine did not wire the tier+via hook: %q %q", grain, via)
	}
	// A manual arm survives an engine rebuild (every config reload is one).
	e.ManualChallengeVhost("man.gr", time.Hour, "manual")
	e2 := NewEngine(Config{
		Every:                    time.Second,
		Window:                   time.Minute,
		ChallengeManualStorePath: filepath.Join(dir, "manual.json"),
		ChallengeV2AutoVhost:     []string{autoV2SuspiciousVhost},
	})
	setVhostEntry(e2, "auto.gr", "suspicious_vhost")
	if armed, via := challengeV2HostArmedVia("man.gr"); !armed || via != "manual" {
		t.Fatalf("the manual arm was lost across an engine rebuild: %v %q", armed, via)
	}

	// Reload window: until e2's first vhost tick, the gate answers through
	// e's hook — e2's bridge is still empty in production, and answering from
	// it would drop every auto-v2 host to v1 on each reload.
	e2.nginxBridge.mu.Lock()
	delete(e2.nginxBridge.vhState, "auto.gr")
	e2.nginxBridge.mu.Unlock()
	if !challengeV2HostArmed("auto.gr") {
		t.Fatalf("before its first tick the new engine must answer through the previous hook")
	}
	e2.gatePrev.Store(nil) // what e2's first emitIPChallenges does
	if challengeV2HostArmed("auto.gr") {
		t.Fatalf("after its first tick the new engine must answer from its own bridge")
	}
	if !challengeV2HostArmed("man.gr") {
		t.Fatalf("the new engine lost the manual arm it loaded from disk")
	}
}

// The REAL tick writes the source notes: an active scorer challenge is noted
// (auto-v2), survives a manual arm relabelling the entry, and is dropped on
// the cycle the scorer turns it off.
func TestEmitIPChallenges_NotesAutoSourcesForAutoV2(t *testing.T) {
	e := newTickTestEngine(t)
	e.autoV2Armed = map[string]bool{autoV2SuspiciousVhost: true}
	e.cfg.ChallengeSuspiciousHolddown = 10 * time.Minute
	host := "tick.gr"
	e.vhostUnderAttack[host] = true
	e.vhostLastChange[host] = time.Now() // inside the holddown → stays ON

	e.emitIPChallenges(time.Now(), make(chan core.Alert, 16))
	if tier := e.challengeV2VhostTier(host); tier.Rung != "v2" || tier.Trigger != autoV2SuspiciousVhost {
		t.Fatalf("tick did not note the scorer source: %+v", tier)
	}

	// A manual arm relabels the entry; the next tick keeps the note.
	e.ManualChallengeVhost(host, time.Hour, "manual")
	e.emitIPChallenges(time.Now(), make(chan core.Alert, 16))
	if tier := e.challengeV2VhostTier(host); tier.Rung != "v2" || tier.Source != tierSourceManual || tier.Trigger != autoV2SuspiciousVhost {
		t.Fatalf("manual arm hid the scorer source: %+v", tier)
	}

	// Under-Attack forced on: the tick evaluates it and notes under_attack,
	// the strongest source (armed here alongside suspicious_vhost).
	e.cfg.UnderAttack = true
	e.cfg.UnderAttackHolddown = 30 * time.Minute
	e.attack = newUnderAttackTracker()
	e.autoV2Armed[autoV2UnderAttack] = true
	e.SetVhostAttackOverride(host, true, time.Now(), 0)
	e.emitIPChallenges(time.Now(), make(chan core.Alert, 16))
	if tier := e.challengeV2VhostTier(host); tier.Rung != "v2" || tier.Trigger != autoV2UnderAttack {
		t.Fatalf("tick did not note under_attack: %+v", tier)
	}
	// Forced off: the next cycle drops it.
	e.SetVhostAttackOverride(host, false, time.Now(), 0)
	e.emitIPChallenges(time.Now(), make(chan core.Alert, 16))
	if tier := e.challengeV2VhostTier(host); tier.Trigger == autoV2UnderAttack {
		t.Fatalf("under_attack note survived attack off: %+v", tier)
	}

	// The scorer turns off (no holddown left, empty long window → score 0):
	// the note goes the same cycle; the manual arm is what remains.
	e.longwin = NewLongWindow(10*time.Minute, time.Minute, nil)
	e.vhostLastChange[host] = time.Now().Add(-time.Hour)
	e.emitIPChallenges(time.Now(), make(chan core.Alert, 16))
	if tier := e.challengeV2VhostTier(host); tier.Rung != "v2" || tier.Source != tierSourceManual || tier.Trigger != "" {
		t.Fatalf("scorer off must drop the note: %+v", tier)
	}
}

// The UNDER_ATTACK transition updates its source note before it logs tier=,
// so the line and the gate agree from that moment (not a tick later).
func TestEmitUnderAttack_NotesBeforeLogging(t *testing.T) {
	e := newAutoV2TestEngine(t, autoV2UnderAttack)
	setVhostEntry(e, "ua.gr", "")
	out := make(chan core.Alert, 4)
	e.emitUnderAttack(time.Now(), "ua.gr", true, SuspiciousRow{Host: "ua.gr"}, 20, "test", "auto", out)
	if tier := e.challengeV2VhostTier("ua.gr"); tier.Rung != "v2" || tier.Trigger != autoV2UnderAttack {
		t.Fatalf("entering UNDER_ATTACK: %+v", tier)
	}
	e.emitUnderAttack(time.Now(), "ua.gr", false, SuspiciousRow{Host: "ua.gr"}, 0, "test", "auto", out)
	if tier := e.challengeV2VhostTier("ua.gr"); tier.Rung != "" {
		t.Fatalf("leaving UNDER_ATTACK: %+v", tier)
	}
}

// Excluding a host from automatic challenges while a manual arm keeps it
// challenged drops its automatic notes the same cycle: the tier is the
// manual arm's own from then on, with no automatic trigger behind it.
func TestEmitIPChallenges_ExcludeDropsAutoNotes(t *testing.T) {
	e := newTickTestEngine(t)
	e.autoV2Armed = map[string]bool{autoV2SuspiciousVhost: true}
	host := "excl.gr"
	e.ManualChallengeVhost(host, time.Hour, "manual")
	noteSource(e, host, autoV2SuspiciousVhost)
	if tier := e.challengeV2VhostTier(host); tier.Trigger != autoV2SuspiciousVhost {
		t.Fatalf("precondition: the armed source is noted: %+v", tier)
	}
	if !e.challengeExcludes.Add("host", host, map[string]struct{}{host: {}}) {
		t.Fatal("add exclude failed")
	}
	e.vhostUnderAttack[host] = true // a live candidate
	e.emitIPChallenges(time.Now(), make(chan core.Alert, 16))
	if tier := e.challengeV2VhostTier(host); tier.Rung != "v2" || tier.Source != tierSourceManual || tier.Trigger != "" {
		t.Fatalf("exclude must drop the automatic notes: %+v", tier)
	}
}

// v2_via= names what put a v2=vhost solve at v2 — on the solve line, the
// reject line and the history row — because src= cannot (sticky reason).
func TestV2ViaRendering(t *testing.T) {
	s := ChallengeSolve{HumanityScored: true, HumanityScore: 130, HumanityTells: "sw_renderer,outer_zero,no_input", V2Grain: v2GrainVhost, V2Via: "auto:suspicious_vhost"}
	if got := s.HumanitySuffix(); !strings.Contains(got, " v2=vhost v2_via=auto:suspicious_vhost") {
		t.Fatalf("solve line: %q", got)
	}
	if got := s.RejectLine(); !strings.Contains(got, " v2=vhost tls_fp=") || !strings.HasSuffix(got, " v2_via=auto:suspicious_vhost") {
		t.Fatalf("reject line (v2= keeps its neighbour; v2_via rides at the end): %q", got)
	}
	s.V2Grain, s.V2Via = v2GrainGeo, ""
	if got := s.HumanitySuffix(); strings.Contains(got, "v2_via") {
		t.Fatalf("v2_via on a non-vhost grain: %q", got)
	}

	e := newAutoV2TestEngine(t, autoV2SuspiciousVhost)
	setVhostEntry(e, "via.gr", "suspicious_vhost")
	if via := e.challengeV2VhostTier("via.gr").via(); via != "auto:suspicious_vhost" {
		t.Fatalf("auto via: %q", via)
	}
	e.autoV2Armed = map[string]bool{}
	if via := e.challengeV2VhostTier("via.gr").via(); via != "" {
		t.Fatalf("an unarmed source has no via: %q", via)
	}
	e.ManualChallengeVhost("via.gr", time.Hour, "manual")
	if via := e.challengeV2VhostTier("via.gr").via(); via != "manual" {
		t.Fatalf("manual via: %q", via)
	}
}

// www. inherits its apex's sources only while the apex itself is challenged,
// and never while the www. host's own automatic challenge is suppressed.
func TestVhostAutoSources_WWWInheritanceNeedsALiveApexChallenge(t *testing.T) {
	e := newAutoV2TestEngine(t, autoV2UnderAttack, autoV2SuspiciousVhost)
	b := e.nginxBridge
	// A forced Under-Attack on an UNCHALLENGED apex; www has its own
	// (edge-pushed) challenge.
	noteSource(e, "ex.gr", autoV2UnderAttack)
	setVhostEntry(e, "www.ex.gr", "")
	if tier := e.challengeV2VhostTier("www.ex.gr"); tier.Trigger != "" {
		t.Fatalf("www inherited an unchallenged apex's under_attack: %+v", tier)
	}
	// Once the apex is challenged, the inheritance applies.
	setVhostEntry(e, "ex.gr", "")
	if tier := e.challengeV2VhostTier("www.ex.gr"); tier.Rung != "v2" || tier.Trigger != autoV2UnderAttack {
		t.Fatalf("www under a challenged, attacked apex: %+v", tier)
	}
	// An ignored www. inherits nothing, even with the apex's challenge
	// recreating its entry.
	e.cfg.ChallengeVHostIgnore = []string{"www.ex.gr"}
	if tier := e.challengeV2VhostTier("www.ex.gr"); tier.Trigger != "" {
		t.Fatalf("ignored www inherited the apex: %+v", tier)
	}
	_ = b
}

// The note TTL always outlives the tick interval.
func TestAutoNotes_TTLOutlivesTick(t *testing.T) {
	e := newAutoV2TestEngine(t, autoV2SuspiciousVhost)
	for _, every := range []time.Duration{time.Second, 5 * time.Second, time.Minute, 15 * time.Minute} {
		e.cfg.Every = every
		if ttl := e.autoSourceNoteTTL(); ttl <= every {
			t.Fatalf("EVERY=%v: note TTL %v does not outlive a tick", every, ttl)
		}
	}
}

// Review folds: a www. host never inherits a SUPPRESSED apex's lingering
// notes; a forced `attack on` arms at once; the gate answers a manual arm
// without the automatic side.
func TestAutoV2_ReviewFoldsFifteen(t *testing.T) {
	e := newAutoV2TestEngine(t, autoV2SuspiciousVhost, autoV2UnderAttack)
	setVhostEntry(e, "sup.gr", "suspicious_vhost")
	setVhostEntry(e, "www.sup.gr", "")
	if tier := e.challengeV2VhostTier("www.sup.gr"); tier.Rung != "v2" {
		t.Fatalf("precondition: www inherits the apex: %+v", tier)
	}
	e.cfg.ChallengeVHostIgnore = []string{"sup.gr"}
	if tier := e.challengeV2VhostTier("www.sup.gr"); tier.Rung != "" {
		t.Fatalf("www inherited a suppressed apex's lingering note: %+v", tier)
	}
	e.cfg.ChallengeVHostIgnore = nil

	e.attack = newUnderAttackTracker()
	setVhostEntry(e, "atk.gr", "")
	e.SetVhostAttackOverride("atk.gr", true, time.Now(), 0)
	if tier := e.challengeV2VhostTier("atk.gr"); tier.Rung != "v2" || tier.Trigger != autoV2UnderAttack {
		t.Fatalf("attack on must arm at once: %+v", tier)
	}

	if armed, via := e.challengeV2GateTier("atk.gr"); !armed || via != "auto:under_attack" {
		t.Fatalf("gate: %v %q", armed, via)
	}
	e.ManualChallengeVhost("man.gr", time.Hour, "manual")
	if armed, via := e.challengeV2GateTier("man.gr"); !armed || via != "manual" {
		t.Fatalf("gate fast path: %v %q", armed, via)
	}
}

// The SHIPPED default arms vhost_config (2026-10-22): a host on the always-on
// list verifies at v2 with v2_via=auto:vhost_config, and the old explicit
// three-source list (a node that keeps its own) leaves it off the vhost grain.
func TestShippedDefaultArmsVhostConfig(t *testing.T) {
	armed, unknown, off := ParseChallengeV2AutoVhost(DefaultChallengeV2AutoVhost)
	if off || len(unknown) > 0 {
		t.Fatalf("default parse: armed=%v unknown=%v off=%v", armed, unknown, off)
	}
	e := newAutoV2TestEngine(t, armed...)
	setVhostEntry(e, "webmail.example.gr", autoV2VhostConfig)
	if via := e.challengeV2VhostTier("webmail.example.gr").via(); via != "auto:vhost_config" {
		t.Fatalf("default: via=%q, want auto:vhost_config", via)
	}
	old, _, _ := ParseChallengeV2AutoVhost("suspicious_vhost,uniqpaths_short,under_attack")
	e = newAutoV2TestEngine(t, old...)
	setVhostEntry(e, "webmail.example.gr", autoV2VhostConfig)
	if via := e.challengeV2VhostTier("webmail.example.gr").via(); via != "" {
		t.Fatalf("old explicit list: via=%q, want none", via)
	}
}
