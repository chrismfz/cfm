package webdetector

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"cfm/internal/logging"
)

// P5b (2026-12-11, docs/challenge-arming.md §1.4 and §5.4): an automatic
// vhost arm survives a daemon restart and an Engine rebuild (a
// detectors.conf save) instead of being dropped as auto_lost. Until then
// every deploy, config save or power cut dropped every open arm (66 + 36 on
// 2026-12-08). The vhost challenge lives only in the Engine's bridge (the
// edge asks the daemon per request), so it stopped at once; the vhost
// armed again only once the new Engine's scorer had refilled its window and
// the vhost still tripped, and every reading of the arm (the ledger's
// counts, P4's lifts, own=) started over. Adoption re-imposes the
// challenge on the first evaluation, so the gap is the restart itself.
//
//   - Engine rebuild (same process): the arm ledger is package state, so the
//     previous Engine's open arms are still there; the new Engine adopts
//     them (rehydrateArm) in place of writing auto_lost.
//   - Daemon restart: the ledger's open arms are saved to VhostArmsPath every
//     VhostArmsSaveEvery and on a stop signal (cmd/cfm), stamped with the
//     last time an Engine evaluated them. At the first evaluation, the arms
//     of a snapshot whose Engine evaluated them less than HOLDDOWN + 2 min
//     ago are adopted (an Engine rebuild needs the same of the previous
//     Engine): a downtime bound (the arm would still have been held
//     had the daemon run on). After a longer downtime, or for an open arm the
//     history store shows but no snapshot has (the downtime is unknown), they
//     are auto_lost as before. An arm lifted in the <= 30 s between the last
//     periodic save and a crash (no shutdown save) is re-imposed: accepted.
//   - Not adopted (auto_lost as before): a host the operator bypassed,
//     excluded or put on CHALLENGE_VHOST_IGNORE meanwhile, and an arm whose
//     trigger the new config no longer arms (score_on with
//     CHALLENGE_SUSPICIOUS_VHOST_SCORE_ARM = 0, a uniqip trigger with
//     CHALLENGE_SUSPICIOUS_VHOST_UNIQIP = 0, uniqip_max with
//     CHALLENGE_SUSPICIOUS_VHOST_UNIQIP_MAX = 0).
//   - Until the adopting Engine's window is full (one horizon), the P4
//     reading would_lift reason=cooled is not taken (an empty window would
//     read cooled).
//
// An adopted arm keeps its on time (the outcome's duration and the arms
// page read it), and is held until the later of its own holddown and one
// long-window horizon from now: the new Engine's scorer starts empty, and an
// empty window must never read as cooled (CLAUDE.md §6: an unknown never
// reads as OK). After that the usual cool-down lifts it. A burst of
// adoptions (each before the last one's hold ended) extends an arm by at
// most armRehydrateMaxExtend from the burst's start, so a run of config
// saves cannot hold a vhost forever; an adoption whose hold could not cover
// a full horizon is refused (auto_lost), never lifted on an empty window
// (rehydratePlan). Kill switch:
// CHALLENGE_VHOST_REHYDRATE = 0 (the auto_lost behaviour). Each adoption
// writes one line:
//
//	[challenge][vhost] action=auto_rehydrated host= reason=<engine_rebuilt|daemon_restart> trigger= on_since= held_until=
//
// The outcome row of a restored arm counts only what followed the restart
// (its counters were not saved) and carries rehydrated=<n>.

// VhostArmsPath is the open-arm snapshot (a var so the tests point it at a
// temp dir; set by the webdetector TestMain).
var VhostArmsPath = "/var/lib/cfm/vhost_arms.json"

// VhostArmsSaveEvery is the periodic save (cmd/cfm).
const VhostArmsSaveEvery = 30 * time.Second

// rehydrateOn is CHALLENGE_VHOST_REHYDRATE (default on).
var rehydrateOn atomic.Bool

func init() { rehydrateOn.Store(true) }

// ConfigureChallengeVhostRehydrate applies CHALLENGE_VHOST_REHYDRATE (every
// reload).
func ConfigureChallengeVhostRehydrate(on bool) { rehydrateOn.Store(on) }

const vhostArmsSnapVersion = 1

type vhostArmsSnap struct {
	Version int            `json:"version"`
	Saved   time.Time      `json:"saved"`
	Arms    []vhostArmSnap `json:"arms"`
}

type vhostArmSnap struct {
	Host    string    `json:"host"`
	Trigger string    `json:"trigger"`
	On      time.Time `json:"on"`
	Score   float64   `json:"score"`
	Uniq    int       `json:"uniq"`
	// The arm's rps and reasons (2026-12-14; absent from older snapshots):
	// with Score and Uniq, the evidence the challenged-vhost list shows
	// for an adopted arm, which no new evaluation rewrites until the lift.
	RPS     float64  `json:"rps,omitempty"`
	Reasons []string `json:"reasons,omitempty"`
	Streak  int      `json:"streak"`
	Steps   int      `json:"steps"`
	Rehyd   int      `json:"rehydrated,omitempty"`
	// RehydFirst: the first adoption of the arm's current burst of
	// adoptions (the extension cap's start); RehydUntil: the hold the last
	// adoption gave it.
	RehydFirst time.Time `json:"rehydrated_first,omitempty"`
	RehydUntil time.Time `json:"rehydrated_until,omitempty"`
}

// armRehydrateMaxExtend caps how far past its own holddown a burst of
// adoptions (saves or restarts, each before the last one's hold ended) may
// hold an arm, from the burst's first adoption.
const armRehydrateMaxExtend = time.Hour

// rehydratePlan decides an adoption at now: the burst's first adoption
// (a new burst when there was none or the last adoption's hold has ended:
// that Engine read a full window) and the hold, the later of the arm's own
// holddown and one horizon from now, the horizon capped at
// armRehydrateMaxExtend from the burst's start. ok is false when that hold
// ends before one full horizon from now: the arm would be read cooled on a
// partly empty window, so it is not adopted (auto_lost, as before P5b).
func rehydratePlan(on, first, prevUntil, now time.Time, hold, horizon time.Duration) (time.Time, time.Time, bool) {
	if first.IsZero() || prevUntil.IsZero() || !now.Before(prevUntil) {
		first = now
	}
	w := now.Add(horizon)
	maxExt := armRehydrateMaxExtend
	if horizon > maxExt { // a horizon over an hour (LONG_FACTOR x WINDOW): one full window
		maxExt = horizon
	}
	if c := first.Add(maxExt); w.After(c) {
		w = c
	}
	until := on.Add(hold)
	if w.After(until) {
		until = w
	}
	return first, until, !until.Before(now.Add(horizon))
}

// rehydrateFreshFor is the downtime bound: the arms of a ledger whose
// Engine last evaluated less than HOLDDOWN + 2 min ago may be adopted.
func rehydrateFreshFor(hold time.Duration) time.Duration { return hold + 2*time.Minute }

// restoredArms holds the snapshot LoadVhostArms read until the first
// evaluation takes it (once per process).
var restoredArms struct {
	mu     sync.Mutex
	saved  time.Time
	arms   map[string]vhostArmSnap
	loaded atomic.Bool
}

// SaveVhostArms writes the ledger's open arms to VhostArmsPath, atomically
// (temp file, fsync, rename). Before LoadVhostArms has run it saves nothing:
// a stop signal caught while the daemon starts must not write an empty
// snapshot over the one the start has yet to read.
func SaveVhostArms() error {
	if !restoredArms.loaded.Load() {
		return nil
	}
	// Nor while the snapshot waits for the first evaluation: the ledger is
	// still empty, and a quick second restart would find nothing.
	restoredArms.mu.Lock()
	pending := restoredArms.arms != nil
	restoredArms.mu.Unlock()
	if pending {
		return nil
	}
	return vhostArms.saveTo(VhostArmsPath, time.Now())
}

// LoadVhostArms reads VhostArmsPath (start), first removing a killed save's
// temp files; a missing file is no arm. The arms wait for the first
// evaluation (armReconcile).
func LoadVhostArms() (int, error) {
	defer restoredArms.loaded.Store(true)
	removeStaleTemps(VhostArmsPath, ".vhost_arms-*.json")
	b, err := os.ReadFile(VhostArmsPath)
	if os.IsNotExist(err) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	var s vhostArmsSnap
	if err := json.Unmarshal(b, &s); err != nil {
		return 0, fmt.Errorf("vhost_arms snapshot: %w", err)
	}
	if s.Version != vhostArmsSnapVersion {
		return 0, fmt.Errorf("vhost_arms snapshot version %d, want %d", s.Version, vhostArmsSnapVersion)
	}
	m := make(map[string]vhostArmSnap, len(s.Arms))
	for _, a := range s.Arms {
		if a.Host != "" && !a.On.IsZero() {
			m[a.Host] = a
		}
	}
	restoredArms.mu.Lock()
	restoredArms.saved, restoredArms.arms = s.Saved, m
	restoredArms.mu.Unlock()
	return len(m), nil
}

// takeRestoredArms hands the snapshot over once (nil after).
func takeRestoredArms() (time.Time, map[string]vhostArmSnap) {
	restoredArms.mu.Lock()
	defer restoredArms.mu.Unlock()
	saved, m := restoredArms.saved, restoredArms.arms
	restoredArms.arms = nil
	return saved, m
}

func removeStaleTemps(path, pattern string) {
	matches, _ := filepath.Glob(filepath.Join(filepath.Dir(path), pattern))
	for _, m := range matches {
		_ = os.Remove(m)
	}
}

func (l *armLedger) saveTo(path string, now time.Time) error {
	l.mu.Lock()
	// Saved is when an Engine last evaluated the arms (lastEval), not now:
	// arms no Engine held for hours are not fresh however often they are
	// saved (the webdetector switched off, a slow first evaluation).
	snap := vhostArmsSnap{Version: vhostArmsSnapVersion, Saved: l.lastEval, Arms: make([]vhostArmSnap, 0, len(l.open))}
	for _, a := range l.open {
		snap.Arms = append(snap.Arms, vhostArmSnap{Host: a.host, Trigger: a.trigger, On: a.on, Score: a.score,
			Uniq: a.uniq, RPS: a.rps, Reasons: a.reasons, Streak: a.streak, Steps: a.steps, Rehyd: a.rehydrated, RehydFirst: a.rehydFirst, RehydUntil: a.rehydUntil})
	}
	l.mu.Unlock()
	sort.Slice(snap.Arms, func(i, j int) bool { return snap.Arms[i].Host < snap.Arms[j].Host })
	b, err := json.Marshal(snap)
	if err != nil {
		return err
	}
	return writeFileAtomic(path, ".vhost_arms-*.json", b)
}

// writeFileAtomic writes b to path through a 0600 temp file in its
// directory (fsync, rename).
func writeFileAtomic(path, pattern string, b []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), pattern)
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(b); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// adopt hands the open arms another Engine holds (not engine, not held) to
// engine when ok says so and rehydratePlan allows it: they keep their counts
// and on time (Engine rebuild, P5b). Nothing is adopted when the previous
// Engine last evaluated longer than the downtime bound ago. The rest are
// left for lostTo. ok runs with the ledger unlocked (it reads the operator's
// lists; no ledger work waits on it). Returned as copies.
func (l *armLedger) adopt(engine uint64, held map[string]bool, ok func(host, trigger string) bool, now time.Time, hold, horizon time.Duration) []vhostArmSnap {
	type cand struct{ host, trigger string }
	l.mu.Lock()
	if l.lastEval.IsZero() || now.Sub(l.lastEval) >= rehydrateFreshFor(hold) || now.Before(l.lastEval) {
		l.mu.Unlock()
		return nil
	}
	var cands []cand
	for host, a := range l.open {
		if a.engine != engine && !held[host] {
			cands = append(cands, cand{host, a.trigger})
		}
	}
	l.mu.Unlock()
	allowed := make(map[string]bool, len(cands))
	for _, c := range cands {
		if ok(c.host, c.trigger) {
			allowed[c.host] = true
		}
	}
	if len(allowed) == 0 {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []vhostArmSnap
	for host := range allowed {
		a := l.open[host]
		if a == nil || a.engine == engine { // lifted or taken meanwhile
			continue
		}
		first, until, fits := rehydratePlan(a.on, a.rehydFirst, a.rehydUntil, now, hold, horizon)
		if !fits {
			continue
		}
		a.engine = engine
		a.rehydrated++
		a.rehydFirst, a.rehydUntil = first, until
		a.rehydWarm = now.Add(horizon)
		out = append(out, vhostArmSnap{Host: host, Trigger: a.trigger, On: a.on, Score: a.score, Uniq: a.uniq,
			RPS: a.rps, Reasons: a.reasons, RehydFirst: first, RehydUntil: until})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Host < out[j].Host })
	return out
}

// restore books a snapshot's arm as open for engine (daemon restart, P5b),
// with its on time and streak (its counts start empty), when rehydratePlan
// allows it; it answers the hold. False when the plan refuses, the ledger
// is full or already holds the host.
func (l *armLedger) restore(a vhostArmSnap, engine uint64, now time.Time, hold, horizon time.Duration) (time.Time, bool) {
	first, until, fits := rehydratePlan(a.On, a.RehydFirst, a.RehydUntil, now, hold, horizon)
	if !fits {
		return time.Time{}, false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if _, ok := l.open[a.Host]; ok || len(l.open) >= armLedgerMaxOpen {
		return time.Time{}, false
	}
	l.open[a.Host] = &armRecord{
		host: a.Host, trigger: a.Trigger, on: a.On, score: a.Score, uniq: a.Uniq,
		rps: a.RPS, reasons: append([]string(nil), a.Reasons...),
		streak: a.Streak, steps: a.Steps, engine: engine, rehydrated: a.Rehyd + 1,
		rehydFirst: first, rehydUntil: until, rehydWarm: now.Add(horizon),
		chal: map[string]bool{}, solved: map[string]struct{}{},
	}
	return until, true
}

// noteEval stamps an Engine's evaluation of the arms (armTick).
func (l *armLedger) noteEval(now time.Time) {
	l.mu.Lock()
	l.lastEval = now
	l.mu.Unlock()
}

// rehydrateHorizon is the long window's horizon (0 without one).
func (e *Engine) rehydrateHorizon() time.Duration {
	if e.longwin == nil {
		return 0
	}
	return time.Duration(e.longwin.horizonSec() * float64(time.Second))
}

// rehydrateAllowed reports whether the new config still arms this host on
// this trigger: not bypassed, excluded or ignored, and the trigger's
// switch on (a manual challenge on the host does not matter here: the
// usual paths keep it).
func (e *Engine) rehydrateAllowed(host, trigger string) bool {
	if e.hostBypassed(host) || e.hostChallengeExcluded(host) ||
		(len(e.cfg.ChallengeVHostIgnore) > 0 && hostMatchAny(host, e.cfg.ChallengeVHostIgnore)) {
		return false
	}
	switch trigger {
	case "score_on":
		return e.cfg.ChallengeSuspiciousScoreArm
	case "uniqip_on":
		return e.cfg.ChallengeSuspiciousUniqIP
	case "uniqip_max":
		return e.cfg.ChallengeSuspiciousUniqIP && e.cfg.ChallengeSuspiciousUniqIPMax > 0
	}
	return true
}

// rehydrateArm makes this Engine hold host's arm again: armed, held until
// until (rehydratePlan; vhostLastChange is set so the holddown ends then),
// and listed active since on. The host loop of the same tick pushes the
// edge entry and the v2 source note.
func (e *Engine) rehydrateArm(a vhostArmSnap, why string, until time.Time) {
	host, trigger, on := a.Host, a.Trigger, a.On
	hold := e.cfg.ChallengeSuspiciousHolddown
	e.vhostMu.Lock()
	e.vhostUnderAttack[host] = true
	e.vhostLastChange[host] = until.Add(-hold)
	delete(e.vhostHold, host) // P4: no per-arm hold survives a rebuild
	e.vhostMu.Unlock()
	if e.chalAPI != nil {
		e.chalAPI.recordVhostRehydrated(a, e.cfg.ChallengeSuspiciousScoreOn, e.cfg.ChallengeSuspiciousScoreOff)
	}
	if e.cfg.ChallengeLog {
		if trigger == "" {
			trigger = "-"
		}
		logging.LogfCHALLENGES("[challenge][vhost] action=auto_rehydrated host=%s reason=%s trigger=%s on_since=%s held_until=%s",
			host, why, trigger, on.Format(time.RFC3339), until.Format(time.RFC3339))
	}
}

// canRehydrate: adoption is on, the automatic challenge is on and a
// holddown is set (without one the empty window would lift the arm at once).
func (e *Engine) canRehydrate(autoOn bool) bool {
	return autoOn && rehydrateOn.Load() && e.cfg.ChallengeSuspiciousHolddown > 0
}

// snapFresh reports a snapshot whose arms an Engine evaluated less than
// HOLDDOWN + 2 min ago (the downtime bound). One dated after now (a clock
// behind at boot, before NTP) is not fresh: an unknown downtime.
func (e *Engine) snapFresh(saved, now time.Time) bool {
	d := now.Sub(saved)
	return !saved.IsZero() && d >= 0 && d < rehydrateFreshFor(e.cfg.ChallengeSuspiciousHolddown)
}

// recordVhostRehydrated lists an adopted automatic arm as active since its
// on time (LastAction auto_rehydrated), with the evidence of the row that
// armed it (score, unique IPs, rps, reasons), as RecordVhostAuto listed it:
// nothing rewrites a held arm's evidence until the lift, so without it the
// list read score=0 for the whole hold after every restart (earth,
// deli-sweet.com, 2026-12-14). A manual challenge on the host keeps the
// row's manual top-line, as in RecordVhostAuto.
func (s *ChallengeAPIStore) recordVhostRehydrated(a vhostArmSnap, on, off float64) {
	host, since := a.Host, a.On
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	st, ok := s.vhosts[host]
	if !ok {
		st = &ChallengeVhostState{Host: host}
		s.vhosts[host] = st
	}
	st.Score, st.UniqIP, st.RPS = a.Score, a.Uniq, a.RPS
	if !st.manualUntil.IsZero() && st.manualUntil.After(now) {
		st.LastAction = "auto_rehydrated_under_manual"
		return
	}
	st.Reasons = append([]string(nil), a.Reasons...)
	st.Mode = "auto"
	st.Status = "active"
	st.TTLSec = 0
	st.Since = since
	st.LastAction = "auto_rehydrated"
	st.LastChanged = now
	st.OnThresh, st.OffThresh = on, off
	s.addEvent(ChallengeEvent{Ts: now, Type: st.LastAction, Host: host, Score: a.Score, UniqIP: a.Uniq, RPS: a.RPS})
}
