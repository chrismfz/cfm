package webdetector

import (
	"sync/atomic"
	"time"
)

// P4 (2026-12-13, docs/challenge-arming.md §5.4): three switches over the arm
// ledger's shadow readings, all default OFF. The 12-12 read (12-05 →
// 12-12, 8 nodes, progress journal "2026-12-12 late") is what they rest on.
//
//   - CHALLENGE_VHOST_HUMANS_LIFT: an automatic arm whose challenged browser
//     clients solve like people (would_lift reason=humans: 30+ challenged,
//     30 %+ solved) from one audience (aud_ok: 8+ solvers with a country,
//     60 %+ one country) is lifted at once, inside the holddown, unless the
//     arm reads as a farm at that moment (armFarm: the crowd fails the
//     challenge more than it solves it) or the crowd is over the uniqIP hard
//     cap (the cap would arm it again on the next tick). A crowd sitting at
//     the cap can still get one lift on a tick just under it and a re-arm
//     on the next tick over it: one off / on pair, at most once an hour
//     (the hour guard), accepted.
//     The read: 82 of 95 people's arms, no farm-only arm, 7 arms with farm
//     evidence as well (the cost), a median ~17 min sooner. The crowd that
//     armed it is still there, so the host then RESTS for one holddown: no
//     automatic arm (action=arm_held_humans, throttled), or the next tick
//     would arm it again. The uniqIP hard cap breaks the rest; a host lifted
//     this way within the last hour is not lifted again (a farm that passes
//     the reading buys one lift an hour); a manual challenge covering the
//     host withholds the lift (it frees no one there). A manual arm, the
//     per-IP challenges and the WAF are untouched by the rest. The rest is
//     not part of tripReason: the suppressed_by_exclude audit line may name
//     a would_reason for a resting host (the exclude blocks it anyway). The
//     rest and the once-an-hour guard live in memory: a restart forgets
//     them, like the backoff hold below. Logged as auto_off reason=humans; the
//     outcome row's off_reason=humans.
//   - CHALLENGE_VHOST_BACKOFF: a re-arm within armRearmWindow of the host's
//     last lift is held for would_hold (the holddown doubled per step, 25 →
//     50 → 100 min, at most armWouldHoldMax) instead of one holddown; the
//     doubling starts over after an arm people solved (backoff=skip_humans).
//     The read: 381 farm re-arms held longer, 14 of 22 people's re-arms
//     spared by skip_humans, 8 held longer (the cost). auto_on_ctx carries
//     hold_applied=. A rebuilt Engine or a restart re-imposes the arm with
//     the plain holddown (P5b keeps no per-arm hold): accepted.
//   - CHALLENGE_VHOST_FARM_BACKOFF (2026-12-24): a re-arm within
//     armFarmRearmWindow (3 h) of the lift of an arm that read as a farm (armFarmHolds) is
//     held for would_hold_farm (the holddown doubled per farm arm in a row,
//     at most armWouldHoldMax). It is keyed on the farm reading, so it
//     reaches the waves an hour or two apart that the 60 min window never
//     sees. The read (12-17 → 12-24, 8 nodes): 857 such re-arms, 348 of them
//     inside the longer hold, none read people. Its guard: while the
//     clients new to the arm in the last half hour are people solving from
//     one audience (peopleReading), the longer hold does not apply and the
//     arm ends on the hold it would have had without this switch. The doubling starts
//     over after an arm that is not a farm. With both backoffs on, the longer
//     hold wins. A rebuild or restart drops it, as above.
//
// The early lift on cooled (would_lift reason=cooled) is NOT built: it fired
// on farm and people's arms alike and saved a median 5 minutes.

var (
	armHumansLiftOn atomic.Bool
	armBackoffOn    atomic.Bool
	armFarmHoldOn   atomic.Bool
)

// ConfigureChallengeVhostHumansLift applies CHALLENGE_VHOST_HUMANS_LIFT
// (every reload; default off).
func ConfigureChallengeVhostHumansLift(on bool) { armHumansLiftOn.Store(on) }

// ConfigureChallengeVhostBackoff applies CHALLENGE_VHOST_BACKOFF (every
// reload; default off).
func ConfigureChallengeVhostBackoff(on bool) { armBackoffOn.Store(on) }

// ConfigureChallengeVhostFarmBackoff applies CHALLENGE_VHOST_FARM_BACKOFF
// (every reload; default off).
func ConfigureChallengeVhostFarmBackoff(on bool) { armFarmHoldOn.Store(on) }

// armPeopleWindow / armPeopleMinChallenged: the farm backoff's people reading
// looks at the clients first challenged in the last half hour, and needs this
// many of them.
const (
	armPeopleWindow        = 30 * time.Minute
	armPeopleMinChallenged = 10
)

// armRecent is one client of armRecord.recent.
type armRecent struct {
	at         time.Time
	challenged bool
	solved     bool
	cc         string
}

// keepsRecent: a farm re-arm, with the switch on (off, nothing reads recent).
func (a *armRecord) keepsRecent() bool { return a.farmSteps > 0 && armFarmHoldOn.Load() }

// putRecent stores one client, at most armLedgerMaxClients of them.
func (a *armRecord) putRecent(k string, r armRecent) {
	if a.recent == nil {
		a.recent = map[string]armRecent{}
	}
	if _, ok := a.recent[k]; ok || len(a.recent) < armLedgerMaxClients {
		a.recent[k] = r
	}
}

// peopleReading reports an open farm-backoff arm whose newcomers are people:
// of the browser clients first challenged in the last armPeopleWindow,
// armPeopleMinChallenged or more, 30 %+ solved, from one audience (armAud: 8+
// solvers of a known country, 60 %+ from one).
// Read live and over the newcomers only: the wave that armed the host is in
// the arm's own totals to the end, so readers coming after it would never
// reach the share there (would_lift humans), and that reading's audience is
// fixed when it first fires.
func (l *armLedger) peopleReading(host string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	a := l.open[host]
	if a == nil {
		return false
	}
	n, solved, cc := 0, 0, map[string]int{}
	for k, r := range a.recent {
		if now.Sub(r.at) >= armPeopleWindow {
			delete(a.recent, k)
			continue
		}
		if !r.challenged {
			continue
		}
		n++
		if r.solved {
			solved++
			if r.cc != "" {
				cc[r.cc]++
			}
		}
	}
	if n < armPeopleMinChallenged || solved*100 < armHumansMinSharePct*n {
		return false
	}
	_, ok := armAud(cc)
	return ok
}

// humansLiftable reports an open arm the humans lift would end: would_lift
// reason=humans read with aud_ok, no farm reading now, and no humans lift of
// this host within armRearmWindow. The last guard bounds what a farm that
// passes the reading (real browsers on one country's residential proxies:
// the aud bar's accepted residual) can buy: one lift and one rest an hour,
// and the uniqIP hard cap breaks the rest; a second arm within the hour
// keeps its hold.
func (l *armLedger) humansLiftable(host string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	a := l.open[host]
	if a == nil || a.liftHumans <= 0 || !a.audOK {
		return false
	}
	if x, ok := l.lifts[host]; ok && !x.humansAt.IsZero() && !now.Before(x.humansAt) && now.Sub(x.humansAt) < armRearmWindow {
		return false
	}
	return !armFarm(a, armRejectedUnsolved(a))
}

// armHumansRest is the rest after a humans lift: one holddown, or
// armHumansRestMin without one (a zero holddown would rest nothing, and the
// crowd would arm the host again on the next tick).
func armHumansRest(hold time.Duration) time.Duration {
	if hold <= 0 {
		return armHumansRestMin
	}
	return hold
}

const armHumansRestMin = 15 * time.Minute

// markHumansLifted records that host's last lift was the humans lift (the
// rest and the once-an-hour guard read it). Called right after the arm is
// closed; when a full lift table dropped the lift, it is written anyway
// (the rest must not be skipped: one entry past armLedgerMaxLifts per
// humans lift, each forgotten after armRearmWindow).
func (l *armLedger) markHumansLifted(host string, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	x, ok := l.lifts[host]
	if !ok {
		x = armLift{at: now, humans: true}
	}
	x.humansLifted = true
	x.humansAt = now
	l.lifts[host] = x
}

// humansResting reports how long host still rests after a humans lift: its
// last lift was one, less than rest ago. 0 = not resting.
func (l *armLedger) humansResting(host string, now time.Time, rest time.Duration) time.Duration {
	if rest <= 0 {
		return 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	x, ok := l.lifts[host]
	if !ok || !x.humansLifted || now.Before(x.at) {
		return 0
	}
	if left := rest - now.Sub(x.at); left > 0 {
		return left
	}
	return 0
}

// armHold is a backoff hold applied at an arm. farm is the hold when the farm
// backoff's is the longer one, else 0; rearm the 60 min backoff's, 0 when its
// switch is off or it did not double.
type armHold struct {
	rearm time.Duration
	farm  time.Duration
}

// armHoldFor is the holddown in force for host: the longest hold a backoff
// applied at its arm, else hold. The farm backoff's gives way while the
// newcomers are people (peopleReading). The caller holds e.vhostMu.
func (e *Engine) armHoldFor(host string, hold time.Duration, now time.Time) time.Duration {
	h, ok := e.vhostHold[host]
	if !ok {
		return hold
	}
	if h.rearm > hold {
		hold = h.rearm
	}
	if h.farm > hold && !vhostArms.peopleReading(host, now) {
		return h.farm
	}
	return hold
}

// armApplyBackoff sets (or clears) host's backoff hold at an arm. The
// caller holds e.vhostMu. It returns the hold applied, 0 with both switches
// off (hold_applied=- on the line, absent from the payload).
func (e *Engine) armApplyBackoff(host string, info armOpenInfo, hold time.Duration) time.Duration {
	if e.vhostHold == nil {
		e.vhostHold = map[string]armHold{}
	}
	delete(e.vhostHold, host)
	rearmOn, farmOn := armBackoffOn.Load(), armFarmHoldOn.Load()
	if !rearmOn && !farmOn {
		return 0 // not reported: the switches are off
	}
	applied, h := hold, armHold{}
	if rearmOn && info.wouldHold > applied {
		h.rearm, applied = info.wouldHold, info.wouldHold
	}
	if farmOn && info.wouldHoldFarm > applied {
		h.farm, applied = info.wouldHoldFarm, info.wouldHoldFarm
	}
	if h != (armHold{}) {
		e.vhostHold[host] = h
	}
	return applied
}
