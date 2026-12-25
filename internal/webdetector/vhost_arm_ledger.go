package webdetector

import (
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"cfm/internal/firewall"
	"cfm/internal/ipkey"
	"cfm/internal/logging"
)

// The automatic vhost challenge's arm ledger (2026-12-04; what reads it: below).
//
// Why: the 2026-12-03 measurement of the automatic vhost challenge
// (suspicious_vhost: 1 617 arms in 8 days, 150 read one by one) could not be
// done from the logs alone. An auto_on line named no trigger beside the
// thresholds that fired, an auto_off line no reason, a restart or a
// detectors.conf save dropped an arm without a line (the Engine and its
// bridge are rebuilt; the edge kept serving the challenge until its TTL), and
// nothing said what an arm cost: how many clients it challenged, how many of
// them solved (people) and how many were bots. This ledger writes that, and
// the shadow readings the next decisions need (V1; docs/challenge-arming.md
// §5):
//
//   - auto_on_ctx (one line after each auto_on, cfm.challenges.log): the
//     trigger, would_skip=score_only for an arm the score alone set (seen
//     only with CHALLENGE_SUSPICIOUS_VHOST_SCORE_ARM = 1 since P2), the
//     re-arm gap and streak with the hold a doubling backoff would give
//     (would_hold, P4), the same for a re-arm within 3 h of a farm arm's
//     lift (would_hold_farm, farm_covered: the farm backoff), and the
//     vhost's short-window readings (who the crowd
//     is: ips_botua for P3, oneshot / noasset / ua_top / net_top / asn_top and
//     contra=, the contradiction rule, for P1).
//   - would_lift (at most once per reason per arm): reason=cooled, the scorer
//     read the vhost cooled while the holddown kept it on; reason=humans, 30+
//     browser clients were challenged and 30 %+ of them solved.
//   - arm_outcome (one line and one history row, challenge_vhost_arm_outcome,
//     at every lift, whatever ended it): off_reason, duration, challenged
//     clients (bot UA or not), solved clients, rejects, confirm asks and
//     clicks, the would_lift times and the readings at the arm.
//   - auto_lost (at an Engine's first evaluation): an arm the previous Engine
//     held (same process) or the history store shows open (a new process),
//     which this Engine does not hold. Its arm_outcome reads
//     off_reason=engine_rebuilt / daemon_restart.
//   - would_target (P8 S0, 2026-12-07; abuse_shadow_vhost_target.go): one
//     line after each auto_on_ctx, the segments a targeted arm would have
//     challenged; the outcome row keeps it as shadow.would_target.
//
// It decides nothing by itself. P5b (vhost_arm_rehydrate.go) re-arms its open
// arms after an Engine rebuild or a restart, and the P4 switches
// (vhost_arm_p4.go, all default off) read it for a lift and for a re-arm's
// hold. The ledger is
// package state, like the traffic mix, so a detectors.conf save (a new
// Engine) does not lose the arms it is recording. Bounded: armLedgerMaxOpen
// open arms, armLedgerMaxClients clients per set per arm, armLedgerMaxLifts
// remembered lifts (each forgotten after armRearmWindow).
//
// A client is firewall.CountKey (an IPv6 client is its /64, as the counts
// key it). An apex arm covers its www. host (the bridge expands it), so a
// www. request or solve is booked to the www. arm when there is one, else to
// the apex's.
const (
	armLedgerMaxOpen    = 2000
	armLedgerMaxClients = 20000
	armLedgerMaxLifts   = 10000
	// armRearmWindow: a re-arm this soon after the host's last lift counts as
	// the same episode (streak+1). 37 % of the re-arms of 2026-11-26..12-03
	// came within it.
	armRearmWindow = 60 * time.Minute
	// armWouldHoldMax caps the doubled hold P4 proposes.
	armWouldHoldMax = 4 * time.Hour
	// armFarmRearmWindow: the farm backoff's window (P4, 2026-12-17; it acts
	// only with CHALLENGE_VHOST_FARM_BACKOFF on, vhost_arm_p4.go). A farm comes back in waves an hour or two apart (mydigit.gr:
	// a wave every 90-110 min, each armed 2-6 min in, 250-500 requests on the
	// origin before the arm): the 60 min window saw none of them. On the
	// 12-10..12-17 read (8 nodes, 828 farm arms) 352 re-armed within 60 min
	// and 285 more within 60-180; the next arm after a farm lift re-armed
	// within 60-360 min read farm 288 of 345 times, people 2.
	armFarmRearmWindow = 3 * time.Hour
	// armFarmMemory: how long a host's last farm arm is remembered for the
	// contra_farm shadow (vhost_contra_farm.go).
	armFarmMemory = 24 * time.Hour
	// would_lift reason=humans: at least this many browser clients challenged,
	// and at least this share of them solved (2026-12-03: the arms on people
	// solved 30-60 %, the farm arms 0-5 %).
	armHumansMinChallenged = 30
	armHumansMinSharePct   = 30
)

// Verify outcomes the challenge server books to an open arm.
const (
	armVerifySolved = iota
	armVerifyReject
	armVerifyAsk
	armVerifyClick
)

type armRecord struct {
	host, trigger string
	on            time.Time
	score         float64
	uniq          int
	rps           float64  // the arm's evidence (the row that armed it), kept
	reasons       []string // for the challenged-vhost list after a rehydrate
	hold          time.Duration
	streak        int
	steps         int    // backoff doublings (armOpenInfo.steps)
	engine        uint64 // the Engine that armed it (armEngineID)
	// farmSteps / farmHold: the farm backoff at the arm (armOpenInfo);
	// not known on a rehydrated arm (P5b keeps neither): a restart starts
	// the farm streak over, as it forgets the humans reading.
	farmSteps int
	farmHold  time.Duration
	farmKnown bool // false on a rehydrated arm
	// segSpared: the clients (ipkey.Client) the segment arm let through
	// (vhost_segment.go), at most armLedgerMaxClients; nil = none.
	segSpared map[string]struct{}
	// segFleet: the clients the fleet's clean list would have spared on top
	// (fleet_clean.go, shadow), with the same cap. fleetAtOn: a usable list
	// was there when the arm opened (false on a rehydrated arm).
	segFleet  map[string]struct{}
	fleetAtOn bool
	// recent: the browser clients whose first challenge in this arm came in
	// the last armPeopleWindow, for peopleReading (vhost_arm_p4.go). Kept only
	// on an arm the farm backoff doubles, with its switch on (keepsRecent).
	recent map[string]armRecent

	chal       map[string]bool // client -> sent a bot UA
	solved     map[string]struct{}
	chalCapped bool
	// Kept in step with chal and solved (noteChallenged, noteVerify) so the
	// per-tick humans check never walks the sets: the challenged clients
	// that never sent a bot UA, and how many of those solved.
	browser, browserSolved int
	rejects                int
	asks                   int
	clicks                 int
	// rejected / asked: the clients (firewall.CountKey) with a v2 reject /
	// a confirm ask, at most armLedgerMaxClients each: a farm retries, so
	// the events overstate it (the challenge session, 2026-12-06), and the
	// clients are what the open-arm reading reports (vhost_arm_sofar.go).
	rejected, asked map[string]struct{}

	liftCooled time.Duration // since on; 0 = never read cooled in the holddown
	liftHumans time.Duration // since on; 0 = never
	// solverCC counts the solved clients by country (CountryISO at verify;
	// unknown left out), for the aud reading: where the solvers come from.
	solverCC map[string]int
	// audAtHumans is the aud reading when would_lift humans fired ("" =
	// never fired), audOK whether it passed the bar.
	audAtHumans string
	audOK       bool
	// rehydrated: how many times a restart or a rebuild handed this arm on
	// (P5b, vhost_arm_rehydrate.go); a restored arm's counts start after
	// the last restart.
	rehydrated int
	// rehydFirst / rehydUntil: the first adoption of its current burst and
	// the hold the last adoption gave it (rehydratePlan).
	rehydFirst, rehydUntil time.Time
	// rehydWarm: until then the adopting Engine's window is not full, so
	// would_lift reason=cooled is not read (markCooled).
	rehydWarm time.Time
	onCtx     string // the auto_on_ctx readings
	// target: the would_target reading at the arm (P8 S0, log only:
	// abuse_shadow_vhost_target.go), "" when it was not taken.
	target string
}

type armLift struct {
	at     time.Time
	streak int
	steps  int // the arm's backoff steps (armOpenInfo.steps)
	// humans: the arm read would_lift reason=humans with its solvers in one
	// country (audOK). P4's backoff skips the next re-arm of such a host.
	humans bool
	// humansLifted: the humans lift (CHALLENGE_VHOST_HUMANS_LIFT) ended it;
	// the host then rests one holddown (vhost_arm_p4.go).
	humansLifted bool
	// humansAt: the host's last humans lift, carried over later lifts
	// within armRearmWindow (the once-an-hour guard reads it).
	humansAt time.Time
	// The farm backoff (armFarmRearmWindow): the arm read arm_farm at its
	// lift, whether it counts for the backoff (armFarmHolds), its farm
	// doublings, when it armed and the hold the farm
	// backoff would have given it, and whether that is known (not on a
	// rehydrated arm's lift, nor on one an Engine lost: auto_lost).
	farm      bool
	farmHolds bool
	farmSteps int
	armOn     time.Time
	farmHold  time.Duration
	farmKnown bool
	// farmAt: the host's last lift of an arm that read arm_farm, carried
	// over later lifts within armFarmMemory (the contra_farm shadow reads
	// it: vhost_contra_farm.go).
	farmAt time.Time
}

type armLedger struct {
	mu    sync.Mutex
	open  map[string]*armRecord
	lifts map[string]armLift
	// restoredHistory: the history store was read for open arms once in this
	// process (auto_lost reason=daemon_restart is a once-per-process check).
	restoredHistory bool
	// lastEval: when an Engine last evaluated the arms with the automatic
	// challenge on (armTick; P5b's downtime bound).
	lastEval time.Time
}

var vhostArms = newArmLedger()

func newArmLedger() *armLedger {
	return &armLedger{open: map[string]*armRecord{}, lifts: map[string]armLift{}}
}

func (l *armLedger) reset() {
	l.mu.Lock()
	l.open = map[string]*armRecord{}
	l.lifts = map[string]armLift{}
	l.restoredHistory = false
	l.lastEval = time.Time{}
	l.mu.Unlock()
}

// armOpenInfo is what an auto_on learns from the ledger.
type armOpenInfo struct {
	gap       time.Duration // since the host's last lift; 0 = none within armRearmWindow
	streak    int           // re-arms in a row, each within armRearmWindow of the last lift
	steps     int           // the backoff's doublings: the streak since the last arm people solved
	wouldHold time.Duration // hold doubled per step, capped at armWouldHoldMax
	// backoffSkipped: the last arm's crowd was people (armLift.humans), so
	// the hold is not doubled for this re-arm.
	backoffSkipped bool
	// holdApplied: the hold the arm got (the holddown, would_hold with
	// CHALLENGE_VHOST_BACKOFF on, would_hold_farm with
	// CHALLENGE_VHOST_FARM_BACKOFF on, the longest: vhost_arm_p4.go); 0 = not
	// set.
	holdApplied time.Duration
	// P3 shadow: the arming row's exempt= / bot_nc= / score_nc=
	// (vhostProfileNC), written on auto_on_ctx.
	nc string
	// The farm backoff (CHALLENGE_VHOST_FARM_BACKOFF applies it): farmGap since the
	// host's last lift when that arm read as a farm (armFarmHolds) and lifted less than
	// armFarmRearmWindow ago (0 = no such lift); farmSteps the farm re-arms
	// in a row; wouldHoldFarm the hold doubled per farm step (capped at
	// armWouldHoldMax); farmCovered whether that last arm, held for its own
	// would_hold_farm from its arm, would still have been on now (this wave
	// would have met an armed host): 1 / 0, -1 = not known (no farm lift
	// within the window, or the last arm's hold is not known).
	farmGap       time.Duration
	farmSteps     int
	wouldHoldFarm time.Duration
	farmCovered   int
}

// open books an arm. A host already open (an Engine that lost its state and
// re-armed before its reconcile, or a race with the previous Engine) keeps
// its record: the first arm is the one that started the episode.
func (l *armLedger) openArm(host, trigger string, row SuspiciousRow, hold time.Duration, engine uint64, now time.Time) armOpenInfo {
	l.mu.Lock()
	defer l.mu.Unlock()
	info := armOpenInfo{wouldHold: hold}
	if last, ok := l.lifts[host]; ok && now.Sub(last.at) < armRearmWindow && !now.Before(last.at) {
		info.gap = now.Sub(last.at)
		if info.gap <= 0 {
			info.gap = time.Second
		}
		info.streak = last.streak + 1
		info.steps = last.steps + 1
		if last.humans {
			// The arm before was people solving: holding the next one
			// longer would hold those readers longer (2026-12-04/05:
			// anastasiadi.gr, polis-hammam.gr flagged humans at streak
			// 2-4). The doubling starts over from here; the streak still
			// counts the re-arms.
			info.backoffSkipped = true
			info.steps = 0
		}
	}
	for i := 0; i < info.steps && info.wouldHold < armWouldHoldMax; i++ {
		info.wouldHold *= 2
	}
	if info.wouldHold > armWouldHoldMax {
		info.wouldHold = armWouldHoldMax
	}
	info.wouldHoldFarm, info.farmCovered = hold, -1
	if last, ok := l.lifts[host]; ok && last.farmHolds && !last.humans && !now.Before(last.at) && now.Sub(last.at) < armFarmRearmWindow {
		info.farmGap = now.Sub(last.at)
		if info.farmGap <= 0 {
			info.farmGap = time.Second
		}
		info.farmSteps = last.farmSteps + 1
		if last.farmKnown && !last.armOn.IsZero() {
			info.farmCovered = 0
			if now.Before(last.armOn.Add(last.farmHold)) {
				info.farmCovered = 1
			}
		}
	}
	for i := 0; i < info.farmSteps && info.wouldHoldFarm < armWouldHoldMax; i++ {
		info.wouldHoldFarm *= 2
	}
	if info.wouldHoldFarm > armWouldHoldMax {
		info.wouldHoldFarm = armWouldHoldMax
	}
	if cur, ok := l.open[host]; ok {
		cur.engine = engine // the live Engine holds it now
		return info
	}
	if len(l.open) >= armLedgerMaxOpen {
		// No record, so nothing would read people on this arm: no farm hold.
		info.wouldHoldFarm = hold
		return info
	}
	l.open[host] = &armRecord{
		host: host, trigger: trigger, on: now, score: row.Score, uniq: row.UniqueIPs,
		rps: row.RPS, reasons: append([]string(nil), row.Reasons...),
		hold: hold, streak: info.streak, steps: info.steps, engine: engine,
		farmSteps: info.farmSteps, farmHold: info.wouldHoldFarm, farmKnown: true,
		fleetAtOn: fleetListUsable(now),
		chal:      map[string]bool{}, solved: map[string]struct{}{},
	}
	return info
}

// setCtx stores the auto_on_ctx readings on the open arm.
func (l *armLedger) setCtx(host, ctx string) {
	l.mu.Lock()
	if a := l.open[host]; a != nil {
		a.onCtx = ctx
	}
	l.mu.Unlock()
}

// setTarget stores the would_target reading at the arm on the open arm (its
// arm_outcome row carries it under shadow).
func (l *armLedger) setTarget(host, target string) {
	l.mu.Lock()
	if a := l.open[host]; a != nil {
		a.target = target
	}
	l.mu.Unlock()
}

// ownArm reads the host's OWN open arm (never its apex's: a www. row does
// not inherit the apex's arm): its trigger and whole minutes since it
// opened; ok false with none.
func (l *armLedger) ownArm(host string, now time.Time) (trigger string, armMin int, ok bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	a := l.open[host]
	if a == nil {
		return "", 0, false
	}
	return a.trigger, int(armSince(a.on, now).Minutes()), true
}

// close ends the host's open arm and remembers the lift. ok is false when the
// ledger held no arm for it (the arm predates the ledger, or the cap).
func (l *armLedger) closeArm(host string, now time.Time) (a *armRecord, ok bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	a, ok = l.open[host]
	if !ok {
		return nil, false
	}
	delete(l.open, host)
	l.rememberLiftLocked(host, a.lift(now), now)
	return a, true
}

// lift is the arm's lift as the next re-arm reads it: its streak, its
// backoff steps, whether people solved it (would_lift humans with aud_ok)
// and the farm backoff's readings (arm_farm, armFarmHolds at the lift), whatever
// ended it (a lift, a rebuild).
func (a *armRecord) lift(now time.Time) armLift {
	x := armLift{at: now, streak: a.streak, steps: a.steps, humans: a.liftHumans > 0 && a.audOK,
		farm: armFarm(a, armRejectedUnsolved(a)), farmHolds: armFarmHolds(a), farmSteps: a.farmSteps, armOn: a.on, farmHold: a.farmHold, farmKnown: a.farmKnown}
	if x.farm {
		x.farmAt = now
	}
	return x
}

// rememberLift is rememberLiftLocked for a caller without the lock.
func (l *armLedger) rememberLift(host string, lift armLift, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.rememberLiftLocked(host, lift, now)
}

func (l *armLedger) rememberLiftLocked(host string, lift armLift, now time.Time) {
	if _, ok := l.lifts[host]; !ok && len(l.lifts) >= armLedgerMaxLifts {
		// past every window that reads it: 60 min, or 3 h for a farm arm's
		// lift (the farm backoff)
		for h, x := range l.lifts {
			age := now.Sub(x.at)
			past := age >= armFarmRearmWindow || (!x.farm && age >= armRearmWindow)
			if past && (x.farmAt.IsZero() || now.Sub(x.farmAt) >= armFarmMemory) {
				delete(l.lifts, h)
			}
		}
		if len(l.lifts) >= armLedgerMaxLifts {
			return
		}
	}
	if old, ok := l.lifts[host]; ok && !old.humansAt.IsZero() && now.Sub(old.humansAt) < armRearmWindow && lift.humansAt.IsZero() {
		lift.humansAt = old.humansAt
	}
	if old, ok := l.lifts[host]; ok && !old.farmAt.IsZero() && now.Sub(old.farmAt) < armFarmMemory && lift.farmAt.IsZero() {
		lift.farmAt = old.farmAt
	}
	l.lifts[host] = lift
}

// armForLocked is the open arm a request or solve on host belongs to: the
// host's own, else (a www. host) its apex's.
func (l *armLedger) armForLocked(host string) *armRecord {
	if a := l.open[host]; a != nil {
		return a
	}
	if strings.HasPrefix(host, "www.") {
		return l.open[host[4:]]
	}
	return nil
}

// noteSegSpared books a client the segment arm let through to the host's
// open arm (the decision path: ipkey.Client, never firewall.CountKey, which
// can read nft).
func (l *armLedger) noteSegSpared(host, ip string) {
	l.noteSegClient(host, ip, func(a *armRecord) *map[string]struct{} { return &a.segSpared })
}

// noteSegFleet books a challenged client the fleet's clean list would have
// spared (fleet_clean.go, shadow).
func (l *armLedger) noteSegFleet(host, ip string) {
	l.noteSegClient(host, ip, func(a *armRecord) *map[string]struct{} { return &a.segFleet })
}

func (l *armLedger) noteSegClient(host, ip string, set func(*armRecord) *map[string]struct{}) {
	if host == "" || ip == "" || !l.hasArmFor(host) {
		return
	}
	k := ipkey.Client(ip)
	l.mu.Lock()
	defer l.mu.Unlock()
	if a := l.armForLocked(host); a != nil {
		p := set(a)
		*p = addArmClient(*p, k)
	}
}

// noteChallenged books a request the edge answered with the challenge
// (an upstream cfm_challenge*: cfm_challenge_resume is a challenged POST
// stored for replay) to the host's open arm. The common case, no open
// arm, is one map read under the lock.
func (l *armLedger) noteChallenged(host, ip, ua string) {
	l.noteChallengedAt(host, ip, ua, time.Now())
}

func (l *armLedger) noteChallengedAt(host, ip, ua string, now time.Time) {
	if host == "" || ip == "" {
		return
	}
	if !l.hasArmFor(host) {
		return
	}
	// CountKey can read nft on a cold IPv6 guard cache (seconds on EL8) and
	// isBotUA scans the UA: both run outside the lock, which ingest, the
	// verify handler and the eval loop all wait on.
	k := firewall.CountKey(ip)
	bot := ua != "" && isBotUA(ua)
	l.mu.Lock()
	defer l.mu.Unlock()
	a := l.armForLocked(host)
	if a == nil {
		return
	}
	_, solved := a.solved[k]
	if was, ok := a.chal[k]; ok {
		if !was && bot {
			a.chal[k] = true
			delete(a.recent, k)
			a.browser--
			if solved {
				a.browserSolved--
			}
		}
		return
	}
	if !bot && a.keepsRecent() {
		// Before chal's cap: past it every newcomer is still read here.
		// A solve booked before the log line keeps its country.
		r := a.recent[k]
		if !r.challenged {
			r.at, r.challenged = now, true
			a.putRecent(k, r)
		}
	}
	if len(a.chal) >= armLedgerMaxClients {
		a.chalCapped = true
		return
	}
	a.chal[k] = bot
	if !bot {
		a.browser++
		if solved {
			a.browserSolved++
		}
	}
}

// hasArmFor is the cheap pre-check: one map read under the lock.
func (l *armLedger) hasArmFor(host string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.open) > 0 && l.armForLocked(host) != nil
}

// noteVerify books a challenge outcome on host (a web-scope verify) to the
// host's open arm.
func (l *armLedger) noteVerify(host, ip string, kind int) {
	l.noteVerifyCC(host, ip, kind, "")
}

// noteSolved books a web-scope solve with the solver's country (CountryISO,
// "" = unknown) for the aud reading.
func (l *armLedger) noteSolved(host, ip, cc string) {
	l.noteVerifyCC(host, ip, armVerifySolved, cc)
}

func (l *armLedger) noteVerifyCC(host, ip string, kind int, cc string) {
	l.noteVerifyAt(host, ip, kind, cc, time.Now())
}

func (l *armLedger) noteVerifyAt(host, ip string, kind int, cc string, now time.Time) {
	host = normalizeHost(host)
	if host == "" {
		return
	}
	if !l.hasArmFor(host) {
		return
	}
	k := ""
	if kind == armVerifySolved && ip == "" {
		return
	}
	if ip != "" && kind != armVerifyClick {
		// Outside the lock, as in noteChallenged. Per reject / ask too: once
		// its guard view is warm CountKey answers from memory (staleGuardView
		// never waits on nft), and ingest already calls it per request.
		k = firewall.CountKey(ip)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	a := l.armForLocked(host)
	if a == nil {
		return
	}
	switch kind {
	case armVerifySolved:
		if _, ok := a.solved[k]; !ok && len(a.solved) < armLedgerMaxClients {
			a.solved[k] = struct{}{}
			bot, challenged := a.chal[k]
			if challenged && !bot {
				a.browserSolved++
			}
			cc = strings.ToUpper(strings.TrimSpace(cc))
			if r, seen := a.recent[k]; seen || (a.keepsRecent() && !challenged) {
				if !seen {
					r.at = now
				}
				r.solved = true
				if armCCOK(cc) {
					r.cc = cc
				}
				a.putRecent(k, r)
			}
			if armCCOK(cc) {
				if a.solverCC == nil {
					a.solverCC = map[string]int{}
				}
				a.solverCC[cc]++
			}
		}
	case armVerifyReject:
		a.rejects++
		a.rejected = addArmClient(a.rejected, k)
	case armVerifyAsk:
		a.asks++
		a.asked = addArmClient(a.asked, k)
	case armVerifyClick:
		a.clicks++
	}
}

// armRejectedUnsolved counts the arm's rejected clients that never solved:
// the farm reading (a person rejected once who then solves is not one).
func armRejectedUnsolved(a *armRecord) int {
	n := 0
	for k := range a.rejected {
		if _, ok := a.solved[k]; !ok {
			n++
		}
	}
	return n
}

// The arm_farm reading (shadow, 2026-12-08): the arm's crowd fails the
// challenge more than it solves it. f = rejected_unsolved + asked_clients
// (clients, not events: a farm retries), against the browser solvers. On
// the 2026-12-08 read (8 nodes, 404 closed arms with 30+ challenged) "f >=
// 2 x solved and f >= 5" held on 0 of 34 people's arms (30 %+ solved) and
// 229 of 370 farm-like ones (5 % or less); it was measured on arms with
// armFarmMinChallenged+ challenged clients only, so a smaller arm never
// reads 1. asked_clients counts a client who clicked Continue and passed
// too (it is also a solver), as the read did; a would_ask member going live
// raises it with no change in the crowd. So the farm backoff's hold reads
// armFarmHolds, not this; the contra_farm shadow and the humans lift's guard
// read this one.
const (
	armFarmMinClients    = 5
	armFarmRatio         = 2
	armFarmMinChallenged = 30
)

// armFarm reports the arm_farm reading for an arm so far, from its
// rejected-and-never-solved count (armRejectedUnsolved, passed in so the
// set is walked once).
func armFarm(a *armRecord, rejUnsolved int) bool {
	if len(a.chal) < armFarmMinChallenged {
		return false
	}
	f := rejUnsolved + len(a.asked)
	_, solved := armBrowserSolved(a)
	return f >= armFarmMinClients && f >= armFarmRatio*solved
}

// armFarmHolds is the farm backoff's reading: arm_farm, with the clients
// rejected or asked and never solved counted once each (a person who clicked
// Continue and passed is not one), and not over a crowd that solves at the
// people's rate. Narrower than arm_farm, on which the shadow was read
// (2026-12-17 to 12-24): it holds a subset of those re-arms.
func armFarmHolds(a *armRecord) bool {
	if !armFarm(a, armRejectedUnsolved(a)) {
		return false
	}
	n := armRejectedUnsolved(a)
	for k := range a.asked {
		if _, rej := a.rejected[k]; rej {
			continue
		}
		if _, ok := a.solved[k]; !ok {
			n++
		}
	}
	browser, solved := armBrowserSolved(a)
	return n >= armFarmMinClients && n >= armFarmRatio*solved && (browser == 0 || solved*100 < armHumansMinSharePct*browser)
}

// addArmClient adds client k to set (made on first use), at most
// armLedgerMaxClients; "" (no address) is not a client.
func addArmClient(set map[string]struct{}, k string) map[string]struct{} {
	if k == "" {
		return set
	}
	if set == nil {
		set = map[string]struct{}{}
	}
	if _, ok := set[k]; !ok && len(set) < armLedgerMaxClients {
		set[k] = struct{}{}
	}
	return set
}

// markCooled records the first time the scorer read the host cooled while
// the holddown kept the arm on; true the first time (log would_lift then).
func (l *armLedger) markCooled(host string, now time.Time) (since time.Duration, first bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	a := l.open[host]
	if a == nil || a.liftCooled > 0 || now.Before(a.rehydWarm) {
		return 0, false
	}
	a.liftCooled = armSince(a.on, now)
	return a.liftCooled, true
}

// armHumansHit is one arm whose challenged browser clients solve like people.
type armHumansHit struct {
	host, trigger   string
	since           time.Duration
	browser, solved int
	aud             string // armAud: "<cc>:<pct>/<n>", "-" when unread
	audOK           bool
}

// The aud reading's bar (provisional, 2026-12-05 read): on the people's
// vhosts the solvers were 77-100 % one country (anastasiadi.gr, polis-hammam.gr,
// ioannidis-bros.gr, e-vafeiadis.gr), on deli-sweet.com's solving farm 31-44 %
// (US / BR / CO / VN residential proxies). It gates only a shadow early lift
// and the backoff skip, never an arm: a country convicts nothing (a farm on
// one country's proxies passes it, the accepted residual), and a site whose
// people come from many countries fails it, which leaves today's hold.
const (
	armAudMinSolvers = 8
	armAudMinPct     = 60
)

// armCCOK accepts an ISO 3166 alpha-2 code (two letters); anything else is
// unknown and left out of the aud reading.
func armCCOK(cc string) bool {
	return len(cc) == 2 && cc[0] >= 'A' && cc[0] <= 'Z' && cc[1] >= 'A' && cc[1] <= 'Z'
}

// armAud is the solvers' country concentration: the top country, its share
// of the solvers whose country is known, and how many those are. ok when
// there are armAudMinSolvers of them and the share is armAudMinPct or more.
func armAud(cc map[string]int) (field string, ok bool) {
	n, top, topN := 0, "", 0
	for c, x := range cc {
		n += x
		if x > topN || (x == topN && c < top) {
			top, topN = c, x
		}
	}
	if n == 0 {
		return "-", false
	}
	pct := vpPctInt(topN, n)
	return top + ":" + strconv.Itoa(pct) + "/" + strconv.Itoa(n), n >= armAudMinSolvers && pct >= armAudMinPct
}

// checkHumans marks (once per arm) the open arms whose challenged browser
// clients solve at the humans' rate, and returns them to log.
func (l *armLedger) checkHumans(now time.Time) []armHumansHit {
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []armHumansHit
	for host, a := range l.open {
		if a.liftHumans > 0 {
			continue
		}
		browser, solved := armBrowserSolved(a)
		if browser < armHumansMinChallenged || solved*100 < armHumansMinSharePct*browser {
			continue
		}
		a.liftHumans = armSince(a.on, now)
		a.audAtHumans, a.audOK = armAud(a.solverCC)
		out = append(out, armHumansHit{host: host, trigger: a.trigger, since: a.liftHumans, browser: browser, solved: solved,
			aud: a.audAtHumans, audOK: a.audOK})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].host < out[j].host })
	return out
}

// armBrowserSolved counts the arm's challenged clients that never sent a bot
// UA, and how many of those solved.
func armBrowserSolved(a *armRecord) (browser, solved int) {
	return a.browser, a.browserSolved
}

// lostTo returns (and removes) the open arms another Engine booked that the
// live Engine does not hold: their state went with the Engine that armed
// them.
// held is a copy taken under the Engine's vhostMu BEFORE this call: the
// ledger lock is never held while vhostMu is taken (the eval path takes them
// in the other order).
func (l *armLedger) lostTo(engine uint64, held map[string]bool, now time.Time) []*armRecord {
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []*armRecord
	for host, a := range l.open {
		if a.engine == engine || held[host] {
			continue
		}
		delete(l.open, host)
		l.rememberLiftLocked(host, a.lift(now), now)
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].host < out[j].host })
	return out
}

func armSince(on, now time.Time) time.Duration {
	d := now.Sub(on)
	if d < time.Second {
		d = time.Second
	}
	return d.Round(time.Second)
}

func armMinutes(d time.Duration) string {
	if d <= 0 {
		return "-"
	}
	return strconv.FormatFloat(d.Minutes(), 'f', 1, 64) + "m"
}

// vpReadings are the numbers behind the short-window fields of the
// vhost_profile line (vhostProfileShortRender), which vhostContra reads.
// Every percent is -1 when not measured.
type vpReadings struct {
	ok                  bool // the vhost had a request in the window
	uaTopPct, netTopPct int
	asn                 uint
	asnTopPct, dcAllPct int
	staticPct           int
	noassetPct          int
	noassetN            int
	oneshotPct          int
	oneshotN            int
	ips, botIPs         int
	botCapped           bool
	clients             int // browser clients: firewall.CountKey of the addresses with no bot UA
	// vhost_features (P6): the geo spread of the looked-up addresses
	// (countries, ASNs, the top country and how many had a country), and
	// the share of referred dynamic requests whose Referer is the site.
	ccN, asnN          int
	ccTop              string
	ccTopN, geoCCKnown int
	refIntPct, refIntN int
	// b: the anomaly badge's readings over the addresses with no bot UA
	// (abuse_shadow_anomaly_browser.go).
	b browserReadings
}

// The contradiction rule's bars (provisional: taken from the 2026-12-03 read
// of the 5-minute buckets, to be re-read against these short-window lines
// before anything arms on it).
const (
	contraMinIPs         = 60 // clients (an IPv6 client is its /64) without a bot UA in the window
	contraMinStaticPct   = 10 // the vhost serves its assets itself
	contraOneshotMinN    = 50
	contraOneshotMinPct  = 60
	contraNoassetMinN    = 20
	contraNoassetMinPct  = 70
	contraUATopMinPct    = 40
	contraNetTopMinPct   = 25
	contraDCASNTopMinPct = 50
	contraDCAllMinPct    = 50
)

// vhostContra is the P1 shadow rule (log only): a vhost's crowd contradicts
// itself when its browsers behave like a farm (a BEHAVIOUR tell: one page and
// no asset per address, or no asset at all over several pages) AND the crowd
// is concentrated where people are not (a CONCENTRATION tell: one UA string,
// one /24, or one ASN holding most of a datacenter-heavy crowd). It needs one of each, so no single
// reading arms (D5b), and the network readings never count without a
// behaviour one (origin is never innocence, a datacenter ASN alone never
// drives an adverse decision). The behaviour tells need the vhost to serve
// its own assets (static share >= contraMinStaticPct): behind a CDN or with
// the assets on another host everyone reads "no asset". Returns the tells
// joined by "+", "-" when the rule does not hold. No fingerprint is read
// (the fingerprint invariant: CLAUDE.md §6).
func vhostContra(r vpReadings) string {
	// A capped bot-UA set leaves clients an upper bound: no size, no rule.
	if !r.ok || r.botCapped || r.clients < contraMinIPs || r.staticPct < contraMinStaticPct {
		return "-"
	}
	var beh, conc []string
	if r.oneshotN >= contraOneshotMinN && r.oneshotPct >= contraOneshotMinPct {
		beh = append(beh, "oneshot")
	}
	if r.noassetN >= contraNoassetMinN && r.noassetPct >= contraNoassetMinPct {
		beh = append(beh, "noasset")
	}
	if r.uaTopPct >= contraUATopMinPct {
		conc = append(conc, "ua_top")
	}
	if r.netTopPct >= contraNetTopMinPct {
		conc = append(conc, "net_top")
	}
	if r.asnTopPct >= contraDCASNTopMinPct && r.dcAllPct >= contraDCAllMinPct {
		conc = append(conc, "dc_asn")
	}
	if len(beh) == 0 || len(conc) == 0 {
		return "-"
	}
	return strings.Join(append(beh, conc...), "+")
}

// ---- Engine side ----

var (
	armEngineSeqMu sync.Mutex
	armEngineSeq   uint64
)

// armEngineID is this Engine's ledger identity (assigned on first use).
func (e *Engine) armEngineID() uint64 {
	e.armIDOnce.Do(func() {
		armEngineSeqMu.Lock()
		armEngineSeq++
		e.armID = armEngineSeq
		armEngineSeqMu.Unlock()
	})
	return e.armID
}

// armOnPayload is the auto_on history row's payload (L1): the trigger, the
// thresholds it was decided against and the ledger's shadow readings. The
// thresholds and the shadow readings are operator policy, nested under
// "thresholds" and "shadow" so scoped callers lose them whole
// (scopedRedactedPayloadKeys); the trigger stays (the row's own reason).
func (e *Engine) armOnPayload(trigger string, info armOpenInfo, hold time.Duration) map[string]interface{} {
	shadow := map[string]interface{}{
		"streak":     info.streak,
		"would_hold": int(info.wouldHold.Seconds()),
	}
	if info.gap > 0 {
		shadow["rearm_gap_sec"] = int(info.gap.Seconds())
	}
	if info.backoffSkipped {
		shadow["backoff"] = "skip_humans"
	}
	if info.holdApplied > 0 {
		shadow["hold_applied"] = int(info.holdApplied.Seconds())
	}
	// The farm backoff (applied only with its switch on: hold_applied).
	shadow["farm_streak"] = info.farmSteps
	shadow["would_hold_farm"] = int(info.wouldHoldFarm.Seconds())
	if info.farmGap > 0 {
		shadow["farm_rearm_gap_sec"] = int(info.farmGap.Seconds())
	}
	if info.farmCovered >= 0 {
		shadow["farm_covered"] = info.farmCovered == 1
	}
	if trigger == "score_on" {
		shadow["would_skip"] = "score_only"
	}
	return map[string]interface{}{
		"trigger": trigger,
		"thresholds": map[string]interface{}{
			"score_on":  e.cfg.ChallengeSuspiciousScoreOn,
			"score_off": e.cfg.ChallengeSuspiciousScoreOff,
			"min_uniq":  e.cfg.ChallengeSuspiciousMinUniqIP,
			"uniq_on":   e.cfg.ChallengeSuspiciousUniqIPOn,
			"uniq_off":  e.cfg.ChallengeSuspiciousUniqIPOff,
			"uniq_max":  e.cfg.ChallengeSuspiciousUniqIPMax,
			"hold_sec":  int(hold.Seconds()),
			// what the count and the lift read (armReadings, scoreHolds)
			"count_own":   e.cfg.ChallengeSuspiciousCountOwn,
			"score_holds": e.scoreHolds(),
		},
		"shadow": shadow,
	}
}

// armHostOK keeps a Host header that could forge key=value fields out of
// the ledger and its lines (the vhost_profile guard): nginx's $host check
// lets a space and "=" through, so "x.gr off_reason=cooled" would read as a
// field. Such a host is never booked, so no ledger line names it.
func armHostOK(host string) bool {
	return host != "" && !strings.ContainsAny(host, " =\t\"")
}

// armOpened books an auto_on in the ledger (called under vhostMu: the
// ledger takes only its own lock) and returns the history payload.
func (e *Engine) armOpened(host, trigger string, row SuspiciousRow, hold time.Duration, now time.Time) (armOpenInfo, map[string]interface{}) {
	if !armHostOK(host) {
		info := armOpenInfo{wouldHold: hold, wouldHoldFarm: hold, farmCovered: -1, nc: vhostProfileNC(row)}
		info.holdApplied = e.armApplyBackoff(host, info, hold) // clears a stale one
		return info, e.armOnPayload(trigger, info, hold)
	}
	info := vhostArms.openArm(host, trigger, row, hold, e.armEngineID(), now)
	info.nc = vhostProfileNC(row)
	// P4 backoffs (CHALLENGE_VHOST_BACKOFF, _FARM_BACKOFF): the caller holds vhostMu.
	info.holdApplied = e.armApplyBackoff(host, info, hold)
	return info, e.armOnPayload(trigger, info, hold)
}

// logArmContext writes the auto_on_ctx line after an auto_on, outside
// vhostMu (it takes the engine's read lock for the host's short window).
func (e *Engine) logArmContext(host, trigger string, info armOpenInfo, now time.Time) {
	if !armHostOK(host) {
		return
	}
	// With the would_target shadow on, the short window is taken once with
	// its inputs (vhostProfileShortTarget) and read by both lines.
	target := e.wouldTargetOn()
	var v *vhostShort
	if target {
		v = e.vhostProfileShortTarget(host)
	} else {
		v = e.vhostProfileShort(host)
	}
	fields, rd := e.vhostProfileShortRender(v, "-")
	// The anomaly badge's tells at the arm ride in the context the outcome
	// row keeps (on_ctx, withheld from scoped callers): why the crowd looked
	// wrong, readable after the arm is gone.
	fields += " anomaly=" + anomalyField(anomalyTells(rd))
	// vol_z / ref_ext at the arm (vhost_volume.go, shadow).
	if e.cfg.AbuseShadow {
		fields += vhostVol.fields(host, now) + v.connFields() + v.stackFields() + v.hdrFields() + v.cookieFields() + v.pxFields() + e.rttFields(v) + v.hoFields()
	}
	skip := "-"
	if trigger == "score_on" {
		skip = "score_only"
	}
	gap := "-"
	if info.gap > 0 {
		gap = armMinutes(info.gap)
	}
	ctx := strings.TrimPrefix(fields, " ")
	vhostArms.setCtx(host, ctx)
	if e.cfg.ChallengeLog {
		backoff := "-"
		if info.backoffSkipped {
			backoff = "skip_humans"
		}
		applied := "-"
		if info.holdApplied > 0 {
			applied = armMinutes(info.holdApplied)
		}
		farmGap, covered := "-", "-"
		if info.farmGap > 0 {
			farmGap = armMinutes(info.farmGap)
		}
		if info.farmCovered >= 0 {
			covered = strconv.Itoa(info.farmCovered)
		}
		logging.LogfCHALLENGES("[challenge][vhost] action=auto_on_ctx host=%s trigger=%s would_skip=%s rearm_gap=%s streak=%d would_hold=%s backoff=%s hold_applied=%s farm_gap=%s farm_streak=%d would_hold_farm=%s farm_covered=%s%s %s",
			host, trigger, skip, gap, info.streak, armMinutes(info.wouldHold), backoff, applied,
			farmGap, info.farmSteps, armMinutes(info.wouldHoldFarm), covered, info.nc, ctx)
	}
	// P8 S0 (log only): which segments of this crowd a targeted arm would
	// have challenged; the outcome row keeps it (shadow.would_target).
	if target {
		if c := e.logWouldTarget(host, "arm", trigger, 0, v); c != "" {
			vhostArms.setTarget(host, c)
		}
	}
}

// armClosed ends the host's arm in the ledger: one arm_outcome line and one
// history row (L3), whatever ended it (offReason, L2). A host the ledger
// never booked writes nothing.
func (e *Engine) armClosed(host, offReason string, now time.Time) {
	a, ok := vhostArms.closeArm(host, now)
	if !ok {
		return
	}
	if offReason == "humans" {
		vhostArms.markHumansLifted(host, now)
	}
	e.writeArmOutcome(a, offReason, now)
}

func (e *Engine) writeArmOutcome(a *armRecord, offReason string, now time.Time) {
	browser, solved := armBrowserSolved(a)
	bots := len(a.chal) - browser
	share := "-"
	if browser > 0 {
		share = vpPct(solved, browser)
	}
	dur := armSince(a.on, now)
	aud, _ := armAud(a.solverCC) // over the whole arm
	rejUnsolved := armRejectedUnsolved(a)
	farm := 0
	if armFarm(a, rejUnsolved) {
		farm = 1
	}
	if e.cfg.ChallengeLog {
		capped := 0
		if a.chalCapped {
			capped = 1
		}
		humansAud := "-"
		if a.audAtHumans != "" {
			humansAud = a.audAtHumans
		}
		logging.LogfCHALLENGES("[challenge][vhost] action=arm_outcome host=%s trigger=%s off_reason=%s dur=%s streak=%d challenged=%d challenged_bot=%d solved=%d solve_share=%s rejects=%d asks=%d clicks=%d would_lift_cooled=%s would_lift_humans=%s humans_aud=%s aud=%s capped=%d rejected_clients=%d rejected_unsolved=%d asked_clients=%d arm_farm=%d rehydrated=%d farm_streak=%d would_hold_farm=%s seg_spared=%s seg_fleet=%s",
			a.host, a.trigger, offReason, armMinutes(dur), a.streak, len(a.chal), bots, solved, share,
			a.rejects, a.asks, a.clicks, armMinutes(a.liftCooled), armMinutes(a.liftHumans), humansAud, aud, capped,
			len(a.rejected), rejUnsolved, len(a.asked), farm, a.rehydrated, a.farmSteps, armFarmHoldField(a.farmHold, a.farmKnown), segSparedField(a), segFleetField(a, now))
	}
	p := map[string]interface{}{
		"trigger":        a.trigger,
		"off_reason":     offReason,
		"on_unix":        a.on.Unix(),
		"dur_sec":        int(dur.Seconds()),
		"streak":         a.streak,
		"challenged":     len(a.chal),
		"challenged_bot": bots,
		"solved":         solved,
		"rejects":        a.rejects,
		"asks":           a.asks,
		"clicks":         a.clicks,
		// Clients, not events (a farm retries): rejected, of them never
		// solved, and asked (2026-12-06; absent on older rows).
		"rejected_clients":  len(a.rejected),
		"rejected_unsolved": rejUnsolved,
		"asked_clients":     len(a.asked),
	}
	if a.chalCapped {
		p["capped"] = true
	}
	// P5b: handed on by a restart / rebuild; after a restart the counts
	// cover only what followed it.
	if a.rehydrated > 0 {
		p["rehydrated"] = a.rehydrated
	}
	// The shadow readings and the readings at the arm (contra= names the
	// detection's tells) are operator policy: withheld from scoped callers.
	shadow := map[string]interface{}{}
	if a.liftCooled > 0 {
		shadow["would_lift_cooled_sec"] = int(a.liftCooled.Seconds())
	}
	if a.liftHumans > 0 {
		shadow["would_lift_humans_sec"] = int(a.liftHumans.Seconds())
		shadow["humans_aud"] = a.audAtHumans
		shadow["humans_aud_ok"] = a.audOK
	}
	if aud != "-" {
		shadow["aud"] = aud
	}
	shadow["arm_farm"] = farm == 1 // the detection's own reading: operator policy
	// the segment arm's spared clients (only while CHALLENGE_VHOST_SEGMENT is on)
	if armSegmentOn.Load() || a.segSpared != nil {
		shadow["seg_spared"] = len(a.segSpared)
	}
	if v := segFleetField(a, now); v != "-" {
		shadow["seg_fleet"] = v
	}
	// the farm backoff shadow at the arm (not known after a rehydrate)
	if a.farmKnown {
		shadow["farm_streak"] = a.farmSteps
		shadow["would_hold_farm"] = int(a.farmHold.Seconds())
	}
	if a.target != "" {
		shadow["would_target"] = a.target
	}
	if len(shadow) > 0 {
		p["shadow"] = shadow
	}
	if a.onCtx != "" {
		p["on_ctx"] = a.onCtx
	}
	e.appendHistory(HistoryEvent{TsUnix: now.Unix(), Type: "challenge_vhost_arm_outcome", Host: a.host, Mode: "auto",
		Score: a.score, UniqIP: a.uniq, Reason: offReason, Payload: p})
}

// segSparedField is seg_spared= on the outcome line: "-" with the segment
// arm off and nothing spared (not reported, never a 0).
func segSparedField(a *armRecord) string {
	if !armSegmentOn.Load() && a.segSpared == nil {
		return "-"
	}
	return strconv.Itoa(len(a.segSpared))
}

// segFleetField is seg_fleet= on the outcome line: a plain count only when a
// usable list was there at the arm's start and end; "<n>+" when it was there for
// part of it; "-" otherwise (not reported, never a 0).
func segFleetField(a *armRecord, now time.Time) string {
	switch n := strconv.Itoa(len(a.segFleet)); {
	case a.fleetAtOn && fleetListUsable(now):
		return n
	case len(a.segFleet) > 0:
		return n + "+"
	}
	return "-"
}

// lastFarmLift reports how long ago host's last farm arm lifted, within
// armFarmMemory, the host's own or its www. / apex twin's (an apex arm covers
// its www. host); ok false: none remembered (a restart forgets it).
func (l *armLedger) lastFarmLift(host string, now time.Time) (time.Duration, bool) {
	twin := "www." + host
	if strings.HasPrefix(host, "www.") {
		twin = host[4:]
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	best, ok := time.Duration(0), false
	for _, h := range []string{host, twin} {
		x, found := l.lifts[h]
		if !found || x.farmAt.IsZero() || now.Before(x.farmAt) || now.Sub(x.farmAt) >= armFarmMemory {
			continue
		}
		if d := now.Sub(x.farmAt); !ok || d < best {
			best, ok = d, true
		}
	}
	return best, ok
}

// armFarmHoldField is would_hold_farm on the outcome line: "-" when not
// known (a rehydrated arm).
func armFarmHoldField(d time.Duration, known bool) string {
	if !known {
		return "-"
	}
	return armMinutes(d)
}

// armWouldLiftCooled logs would_lift reason=cooled the first time the scorer
// reads the host cooled inside the holddown (P4).
func (e *Engine) armWouldLiftCooled(host string, row SuspiciousRow, now time.Time) {
	since, first := vhostArms.markCooled(host, now)
	if !first || !e.cfg.ChallengeLog {
		return
	}
	logging.LogfCHALLENGES("[challenge][vhost] action=would_lift host=%s reason=cooled after=%s score=%.2f uniqIP=%d%s%s",
		host, armMinutes(since), row.Score, row.UniqueIPs, ownShareField(row), e.uniqNoGroupField(row))
}

// armTick runs once per vhost evaluation: the reconcile of arms this Engine
// does not hold (first evaluation only), then would_lift reason=humans.
func (e *Engine) armTick(now time.Time, autoOn bool) {
	// Every tick, auto on or off: an arm the previous Engine booked after
	// this Engine's first look, or every arm once the automatic challenge
	// is switched off, would otherwise stay open and keep booking.
	e.armReconcile(now, autoOn)
	if !autoOn {
		return
	}
	vhostArms.noteEval(now) // after the reconcile, which reads the previous one
	// The humans reading runs whatever the log switch: the outcome row and
	// the next re-arm's backoff read it. Only the line needs CHALLENGE_LOG.
	hits := vhostArms.checkHumans(now)
	if !e.cfg.ChallengeLog {
		return
	}
	for _, h := range hits {
		logging.LogfCHALLENGES("[challenge][vhost] action=would_lift host=%s reason=humans after=%s trigger=%s challenged_browser=%d solved=%d solve_share=%s aud=%s aud_ok=%d",
			h.host, armMinutes(h.since), h.trigger, h.browser, h.solved, vpPct(h.solved, h.browser), h.aud, b2i(h.audOK))
	}
}

// armHistoryLookback: how far back a new process looks for arms the history
// store shows open. A day covers a sustained arm (a uniqip_max storm held
// on for hours); an older open row is reported too, with its on_since, so
// the reader sees its age rather than losing it.
const armHistoryLookback = 24 * time.Hour

// armReconcile closes, with an auto_lost line, the arms this Engine does not
// hold: the previous Engine's (same process: engine_rebuilt) and, once per
// process, the history store's still-open ones (daemon_restart).
func (e *Engine) armReconcile(now time.Time, autoOn bool) {
	e.vhostMu.Lock()
	held := make(map[string]bool, len(e.vhostUnderAttack))
	for h, on := range e.vhostUnderAttack {
		if on {
			held[h] = true
		}
	}
	e.vhostMu.Unlock()
	// P5b: the previous Engine's arms are adopted, not lost.
	if e.canRehydrate(autoOn) {
		for _, a := range vhostArms.adopt(e.armEngineID(), held, e.rehydrateAllowed, now,
			e.cfg.ChallengeSuspiciousHolddown, e.rehydrateHorizon()) {
			e.rehydrateArm(a, "engine_rebuilt", a.RehydUntil)
			held[a.Host] = true
		}
	}
	for _, a := range vhostArms.lostTo(e.armEngineID(), held, now) {
		e.logArmLost(a.host, a.trigger, a.on, "engine_rebuilt")
		e.writeArmOutcome(a, "engine_rebuilt", now)
	}

	if e.armReconciled {
		return
	}
	e.armReconciled = true
	vhostArms.mu.Lock()
	first := !vhostArms.restoredHistory
	vhostArms.restoredHistory = true
	vhostArms.mu.Unlock()
	if !first {
		return
	}
	// P5b: the snapshot's arms, within the downtime bound.
	saved, snap := takeRestoredArms()
	if e.canRehydrate(autoOn) && e.snapFresh(saved, now) {
		hosts := make([]string, 0, len(snap))
		for h := range snap {
			hosts = append(hosts, h)
		}
		sort.Strings(hosts)
		for _, h := range hosts {
			a := snap[h]
			if held[h] || !armHostOK(h) || a.On.After(now) || !e.rehydrateAllowed(h, a.Trigger) {
				continue
			}
			if until, ok := vhostArms.restore(a, e.armEngineID(), now, e.cfg.ChallengeSuspiciousHolddown, e.rehydrateHorizon()); ok {
				e.rehydrateArm(a, "daemon_restart", until)
				held[h] = true
			}
		}
	}
	if e.history == nil {
		return
	}
	for host, o := range e.openArmsFromHistory(now) {
		if held[host] {
			continue
		}
		// A loss is a lift for the re-arm streak (P4), as on a rebuild.
		// The open arm's humans reading is not in the store (only an
		// arm_outcome carries it), so the backoff steps follow the streak.
		vhostArms.rememberLift(host, armLift{at: now, streak: o.streak, steps: o.streak}, now)
		e.logArmLost(host, o.trigger, o.on, "daemon_restart")
		p := map[string]interface{}{
			"off_reason": "daemon_restart",
			"on_unix":    o.on.Unix(),
			"dur_sec":    int(armSince(o.on, now).Seconds()),
			"lost":       true,
		}
		if o.trigger != "" {
			p["trigger"] = o.trigger
		}
		e.appendHistory(HistoryEvent{TsUnix: now.Unix(), Type: "challenge_vhost_arm_outcome", Host: host, Mode: "auto",
			Reason: "daemon_restart", Payload: p})
	}
}

func (e *Engine) logArmLost(host, trigger string, on time.Time, why string) {
	if !e.cfg.ChallengeLog {
		return
	}
	if trigger == "" {
		trigger = "-"
	}
	logging.LogfCHALLENGES("[challenge][vhost] action=auto_lost host=%s reason=%s trigger=%s on_since=%s note=no_auto_off_was_written",
		host, why, trigger, on.Format(time.RFC3339))
}

// armHistoryScan is one page of rows; armHistoryPages bounds the pages read
// per type (a type with more rows than that in the lookback is cut, and
// logged).
// (vars: a test reads several pages with a small page).
var (
	armHistoryScan  = 2000
	armHistoryPages = 10
)

// armHistoryRows reads typ's rows newest first, page by page, until a page
// reaches below from or runs short.
func (e *Engine) armHistoryRows(typ string, from int64) ([]HistoryEvent, error) {
	var out []HistoryEvent
	var beforeTS, beforeID int64
	for page := 0; page < armHistoryPages; page++ {
		rows, err := e.history.QueryEventsBefore("", "", typ, armHistoryScan, beforeTS, beforeID)
		if err != nil {
			return nil, err
		}
		out = append(out, rows...)
		if len(rows) < armHistoryScan || rows[len(rows)-1].TsUnix < from {
			return out, nil
		}
		beforeTS, beforeID = rows[len(rows)-1].TsUnix, rows[len(rows)-1].ID
	}
	logging.Logf("[webdetector] arm ledger: history read of %s cut at %d rows inside the lookback", typ, len(out))
	return out, nil
}

// armLedgerOnRow reports whether an auto_on row was written by the arm
// ledger (its payload carries the thresholds or the shadow readings).
func armLedgerOnRow(r HistoryEvent) bool {
	if r.Payload == nil {
		return false
	}
	_, th := r.Payload["thresholds"]
	_, sh := r.Payload["shadow"]
	return th || sh
}

// armOpenRow is an arm the history store shows open: its auto_on row's time,
// trigger and re-arm streak (both from the payload; empty / 0 on rows
// written before the ledger).
type armOpenRow struct {
	on      time.Time
	trigger string
	streak  int
}

// openArmsFromHistory reads the auto_on / auto_off / arm_outcome rows of the
// last armHistoryLookback and returns the hosts whose newest row is an
// auto_on the arm ledger wrote, with its time, trigger and streak. An auto_on
// written before the ledger (no thresholds / shadow payload) is never taken
// for an open arm: until then the suppression lifts and every arm lost to a
// reload or restart wrote no closing row, so the first restart after the
// upgrade would report a day of arms as lost. Each type is read page by page
// down to the lookback's floor (a row cap alone would cut a busy node's old
// closers and leave their auto_on open), at most armHistoryPages pages.
func (e *Engine) openArmsFromHistory(now time.Time) map[string]armOpenRow {
	from := now.Add(-armHistoryLookback).Unix()
	last := map[string]HistoryEvent{}
	for _, typ := range []string{"challenge_vhost_auto_on", "challenge_vhost_auto_off", "challenge_vhost_arm_outcome"} {
		rows, err := e.armHistoryRows(typ, from)
		if err != nil {
			logging.Logf("[webdetector] arm ledger: history read failed (%s): %v", typ, err)
			return nil
		}
		for _, r := range rows {
			if r.TsUnix < from || r.Host == "" {
				continue
			}
			// Newest wins; in the same second the later row (the higher
			// id: rows are appended in order) wins, whatever its type.
			if cur, ok := last[r.Host]; !ok || r.TsUnix > cur.TsUnix ||
				(r.TsUnix == cur.TsUnix && r.ID > cur.ID) {
				last[r.Host] = r
			}
		}
	}
	out := map[string]armOpenRow{}
	for host, r := range last {
		if r.Type != "challenge_vhost_auto_on" || !armLedgerOnRow(r) {
			continue
		}
		o := armOpenRow{on: time.Unix(r.TsUnix, 0)}
		if t, ok := r.Payload["trigger"].(string); ok {
			o.trigger = t
		}
		if sh, ok := r.Payload["shadow"].(map[string]interface{}); ok {
			if n, ok := sh["streak"].(float64); ok && n > 0 {
				o.streak = int(n)
			}
		}
		out[host] = o
	}
	return out
}

// armSuppressedOff records a lift by a suppression (host_bypass, excluded,
// ignored): until 2026-12-04 those wrote a log line and no history row (L2).
func (e *Engine) armSuppressedOff(host, reason string, now time.Time) {
	e.appendHistory(HistoryEvent{TsUnix: now.Unix(), Type: "challenge_vhost_auto_off", Host: host, Mode: "auto",
		Reason: reason, Payload: withArmTrigger(host, map[string]interface{}{"off_reason": reason})})
	e.armClosed(host, reason, now)
}
