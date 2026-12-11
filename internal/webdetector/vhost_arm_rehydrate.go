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
//     VhostArmsSaveEvery and on a stop signal (cmd/cfm). At the first
//     evaluation, the arms of a snapshot saved less than HOLDDOWN + 2 min
//     ago are adopted: a downtime bound (the arm would still have been held
//     had the daemon run on). After a longer downtime, or for an open arm the
//     history store shows but no snapshot has (the downtime is unknown), they
//     are auto_lost as before. An arm lifted in the <= 30 s between the last
//     periodic save and a crash (no shutdown save) is re-imposed: accepted.
//   - Not adopted (auto_lost as before): a host the operator bypassed,
//     excluded or put on CHALLENGE_VHOST_IGNORE meanwhile, and an arm whose
//     trigger the new config no longer arms (score_on with
//     CHALLENGE_SUSPICIOUS_VHOST_SCORE_ARM = 0, a uniqip trigger with
//     CHALLENGE_SUSPICIOUS_VHOST_UNIQIP = 0).
//
// An adopted arm keeps its on time (the outcome's duration and the arms
// page read it), and is held until the later of its own holddown and one
// long-window horizon from now: the new Engine's scorer starts empty, and an
// empty window must never read as cooled (CLAUDE.md §6: an unknown never
// reads as OK). After that the usual cool-down lifts it. The horizon's
// extension is capped at armRehydrateMaxExtend from the arm's first
// adoption, so a run of config saves cannot hold a vhost forever (past the
// cap a later save's window may be partial when it is read). Kill switch:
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
	Streak  int       `json:"streak"`
	Steps   int       `json:"steps"`
	Rehyd   int       `json:"rehydrated,omitempty"`
	// RehydFirst: the arm's first adoption (the extension cap's start).
	RehydFirst time.Time `json:"rehydrated_first,omitempty"`
}

// armRehydrateMaxExtend caps how far past its own holddown adoptions may
// hold an arm, from its first adoption.
const armRehydrateMaxExtend = time.Hour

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
	snap := vhostArmsSnap{Version: vhostArmsSnapVersion, Saved: now, Arms: make([]vhostArmSnap, 0, len(l.open))}
	for _, a := range l.open {
		snap.Arms = append(snap.Arms, vhostArmSnap{Host: a.host, Trigger: a.trigger, On: a.on, Score: a.score,
			Uniq: a.uniq, Streak: a.streak, Steps: a.steps, Rehyd: a.rehydrated, RehydFirst: a.rehydFirst})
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
// engine when ok says so: they keep their counts and on time (Engine
// rebuild, P5b). The rest are left for lostTo. Returned as copies (the
// records stay the ledger's).
func (l *armLedger) adopt(engine uint64, held map[string]bool, ok func(host, trigger string) bool, now time.Time) []vhostArmSnap {
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []vhostArmSnap
	for host, a := range l.open {
		if a.engine == engine || held[host] || !ok(host, a.trigger) {
			continue
		}
		a.engine = engine
		a.rehydrated++
		if a.rehydFirst.IsZero() {
			a.rehydFirst = now
		}
		out = append(out, vhostArmSnap{Host: host, Trigger: a.trigger, On: a.on, RehydFirst: a.rehydFirst})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Host < out[j].Host })
	return out
}

// restore books a snapshot's arm as open for engine (daemon restart, P5b),
// with its on time and streak; its counts start empty. False when the
// ledger is full or already holds the host.
func (l *armLedger) restore(a vhostArmSnap, engine uint64, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if _, ok := l.open[a.Host]; ok || len(l.open) >= armLedgerMaxOpen {
		return false
	}
	l.open[a.Host] = &armRecord{
		host: a.Host, trigger: a.Trigger, on: a.On, score: a.Score, uniq: a.Uniq,
		streak: a.Streak, steps: a.Steps, engine: engine, rehydrated: a.Rehyd + 1, rehydFirst: a.RehydFirst,
		chal: map[string]bool{}, solved: map[string]struct{}{},
	}
	if l.open[a.Host].rehydFirst.IsZero() {
		l.open[a.Host].rehydFirst = now
	}
	return true
}

// rehydrateHeldUntil is when an adopted arm may first be read cooled: the
// later of its own holddown and one long-window horizon from now, the
// horizon capped at armRehydrateMaxExtend from its first adoption.
func (e *Engine) rehydrateHeldUntil(on, first, now time.Time) time.Time {
	until := on.Add(e.cfg.ChallengeSuspiciousHolddown)
	if e.longwin != nil {
		w := now.Add(time.Duration(e.longwin.horizonSec() * float64(time.Second)))
		if !first.IsZero() {
			if c := first.Add(armRehydrateMaxExtend); w.After(c) {
				w = c
			}
		}
		if w.After(until) {
			until = w
		}
	}
	return until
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
	case "uniqip_on", "uniqip_max":
		return e.cfg.ChallengeSuspiciousUniqIP
	}
	return true
}

// rehydrateArm makes this Engine hold host's arm again: armed, held until
// rehydrateHeldUntil (vhostLastChange is set so the holddown ends then), and
// listed active since on. The host loop of the same tick pushes the edge
// entry and the v2 source note.
func (e *Engine) rehydrateArm(host, trigger, why string, on, first, now time.Time) {
	hold := e.cfg.ChallengeSuspiciousHolddown
	until := e.rehydrateHeldUntil(on, first, now)
	e.vhostMu.Lock()
	e.vhostUnderAttack[host] = true
	e.vhostLastChange[host] = until.Add(-hold)
	e.vhostMu.Unlock()
	if e.chalAPI != nil {
		e.chalAPI.recordVhostRehydrated(host, on, e.cfg.ChallengeSuspiciousScoreOn, e.cfg.ChallengeSuspiciousScoreOff)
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

// snapFresh reports a snapshot saved less than HOLDDOWN + 2 min ago (the
// downtime bound). One dated after now (a clock behind at boot, before NTP)
// is not fresh: an unknown downtime.
func (e *Engine) snapFresh(saved, now time.Time) bool {
	d := now.Sub(saved)
	return !saved.IsZero() && d >= 0 && d < e.cfg.ChallengeSuspiciousHolddown+2*time.Minute
}

// recordVhostRehydrated lists an adopted automatic arm as active since on
// (LastAction auto_rehydrated). No score is recorded: the new Engine has not
// read one yet (the next RecordVhostAuto does). A manual challenge on the
// host keeps the row's manual top-line, as in RecordVhostAuto.
func (s *ChallengeAPIStore) recordVhostRehydrated(host string, since time.Time, on, off float64) {
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	st, ok := s.vhosts[host]
	if !ok {
		st = &ChallengeVhostState{Host: host}
		s.vhosts[host] = st
	}
	if !st.manualUntil.IsZero() && st.manualUntil.After(now) {
		st.LastAction = "auto_rehydrated_under_manual"
		return
	}
	st.Mode = "auto"
	st.Status = "active"
	st.TTLSec = 0
	st.Since = since
	st.LastAction = "auto_rehydrated"
	st.LastChanged = now
	st.OnThresh, st.OffThresh = on, off
	s.addEvent(ChallengeEvent{Ts: now, Type: st.LastAction, Host: host})
}
