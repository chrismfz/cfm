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
// 2026-12-08): the edge kept challenging until its entry ran out, the vhost
// re-armed if it still tripped, and every reading of the arm (the ledger's
// counts, P4's lifts, own=) started over.
//
//   - Engine rebuild (same process): the arm ledger is package state, so the
//     previous Engine's open arms are still there; the new Engine adopts
//     them (rehydrateArm) in place of writing auto_lost.
//   - Daemon restart: the ledger's open arms are saved to VhostArmsPath every
//     VhostArmsSaveEvery and on a stop signal (cmd/cfm). At the first
//     evaluation, an arm whose snapshot is younger than the edge entry's TTL
//     (HOLDDOWN + 2 min: the edge was still serving its challenge) is
//     adopted; an older one (the challenge had run out) is auto_lost as
//     before, and so is an open arm the history store shows but no snapshot
//     has (no way to tell how long the daemon was down).
//
// An adopted arm keeps its on time (the outcome's duration and the arms
// page read it), and is held until the later of its own holddown and one
// long-window horizon from now: the new Engine's scorer starts empty, and an
// empty window must never read as cooled (CLAUDE.md §6: an unknown never
// reads as OK). After that the usual cool-down lifts it. A host the
// operator excluded, bypassed or ignored meanwhile is lifted by the usual
// suppression paths on the same tick (auto_off reason=…). Kill switch:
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
}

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
			Uniq: a.uniq, Streak: a.streak, Steps: a.steps, Rehyd: a.rehydrated})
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
// engine: they keep their counts and on time (Engine rebuild, P5b).
func (l *armLedger) adopt(engine uint64, held map[string]bool) []*armRecord {
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []*armRecord
	for host, a := range l.open {
		if a.engine == engine || held[host] {
			continue
		}
		a.engine = engine
		a.rehydrated++
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].host < out[j].host })
	return out
}

// restore books a snapshot's arm as open for engine (daemon restart, P5b),
// with its on time and streak; its counts start empty. False when the
// ledger is full or already holds the host.
func (l *armLedger) restore(a vhostArmSnap, engine uint64) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if _, ok := l.open[a.Host]; ok || len(l.open) >= armLedgerMaxOpen {
		return false
	}
	l.open[a.Host] = &armRecord{
		host: a.Host, trigger: a.Trigger, on: a.On, score: a.Score, uniq: a.Uniq,
		streak: a.Streak, steps: a.Steps, engine: engine, rehydrated: a.Rehyd + 1,
		chal: map[string]bool{}, solved: map[string]struct{}{},
	}
	return true
}

// rehydrateHeldUntil is when an adopted arm may first be read cooled: the
// later of its own holddown and one long-window horizon from now.
func (e *Engine) rehydrateHeldUntil(on, now time.Time) time.Time {
	until := on.Add(e.cfg.ChallengeSuspiciousHolddown)
	if e.longwin != nil {
		if w := now.Add(time.Duration(e.longwin.horizonSec() * float64(time.Second))); w.After(until) {
			until = w
		}
	}
	return until
}

// rehydrateArm makes this Engine hold host's arm again: armed, held until
// rehydrateHeldUntil (vhostLastChange is set so the holddown ends then), and
// listed active since on. The host loop of the same tick pushes the edge
// entry and the v2 source note.
func (e *Engine) rehydrateArm(host, trigger, why string, on, now time.Time) {
	hold := e.cfg.ChallengeSuspiciousHolddown
	until := e.rehydrateHeldUntil(on, now)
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

// snapFresh reports a snapshot saved recently enough that the edge was still
// serving the arm's challenge (its entry's TTL: HOLDDOWN + 2 min).
func (e *Engine) snapFresh(saved, now time.Time) bool {
	return !saved.IsZero() && now.Sub(saved) < e.cfg.ChallengeSuspiciousHolddown+2*time.Minute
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
