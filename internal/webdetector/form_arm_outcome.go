package webdetector

import (
	"strconv"
	"strings"
	"time"

	"cfm/internal/ipkey"
	"cfm/internal/logging"
)

// The automatic form arm's outcome (docs/form-abuse.md §5 F2, 2026-12-16):
// what an arm did, read from what the node already counts, LOG-ONLY. Before
// it, an arm wrote auto_on / expired / auto_off and nothing about its
// effect: the 12-16 read had to rebuild each arm from the edge's access logs.
//
// One `[challenge][form] action=arm_outcome` line and one challenge_form_arm
// history row (reason arm_outcome) per period of an arm: period=final when
// the arm ends (it lapsed, was taken down, or an operator removed it), and
// period=interim every 12 h while it stays live (an arm refreshed for days
// reports twice a day; a period stays inside the ledger's 24 h ring, which
// a 24 h one would not: an arm lapses 24 h after its last refresh). Its counts:
//   - from the form ledger (form_abuse.go), the endpoint's POSTs in the hours
//     of the period (whole hours: the arm's first hour counts its POSTs from
//     before the arm too; at most the ledger's 24 h ring: a final period
//     that ran longer, the daemon down or no tick, counts its last 24 h): posts, challenged (answered with the challenge),
//     origin (reached the site), ok (successes the site answered) and edge
//     (refused by the edge itself);
//   - from the verify, per client (ipkey.Client) and raw: solved with real
//     input, solved with none, rejected at the humanity gate, for the
//     clients this arm's rule challenged (ruleChallengeNote: the rule that
//     last challenged that client on that host; a client another rule
//     challenged after this one counts for that rule).
// An interim period counts the whole hours before the current one and the
// next starts at the current hour, so no hour counts in two periods.
// partial=1: the period began before this process saw the arm (a restart),
// so its verify counts are short. posts_reported=0, and no post counts, when
// the ledger cannot say (the form_abuse shadow off: it stops counting; the
// endpoint no longer held, at any tick of the period): never a 0. clients_capped=1 when a client set
// hit formArmOutClientCap (the distinct counts are then floors). Nothing reads these rows: they are what
// the lift and "ineffective" readings (F2's next steps) will be decided on.

// formArmOutcomeEvery is the interim period of a live arm: well inside the
// ledger's 24 h hourly ring, so a period's POSTs are all still counted.
const formArmOutcomeEvery = 12 * time.Hour

// formArmOutClientCap bounds an outcome's distinct-client sets.
const formArmOutClientCap = 4096

type formArmOut struct {
	ident string
	since time.Time
	// fromHour is the first unix hour whose POSTs this period counts.
	fromHour int64
	// postsUnknown: a tick of the period found the ledger unable to count
	// the endpoint (the shadow off, the endpoint not held), so the period's
	// POSTs are short: not reported
	postsUnknown                 bool
	partial                      bool
	solvedIn, solvedNo, rejected int
	cIn, cNo, cRej               map[string]struct{}
}

func newFormArmOut(ident string, since time.Time, fromHour int64, partial bool) *formArmOut {
	return &formArmOut{ident: ident, since: since, fromHour: fromHour, partial: partial,
		cIn: map[string]struct{}{}, cNo: map[string]struct{}{}, cRej: map[string]struct{}{}}
}

func formArmOutAdd(m map[string]struct{}, k string) {
	if len(m) < formArmOutClientCap {
		m[k] = struct{}{}
	}
}

// The verify outcomes counted.
const (
	formArmSolvedInput = iota
	formArmSolvedNoInput
	formArmRejected
)

// noteFormArmVerify counts one verify outcome for the automatic form arm
// whose rule last challenged (ip, host), if any. Cheap when none: one TTL
// store read. It takes outMu only, never fa.mu, which the tick holds across
// the rule store's disk writes.
func noteFormArmVerify(ip, host string, outcome int) {
	id := ruleChallengeNote(ip, host)
	if id == "" {
		return
	}
	fa := formArms
	fa.outMu.Lock()
	defer fa.outMu.Unlock()
	o := fa.out[id]
	if o == nil {
		return
	}
	c := ipkey.Client(ip)
	switch outcome {
	case formArmSolvedInput:
		o.solvedIn++
		formArmOutAdd(o.cIn, c)
	case formArmSolvedNoInput:
		o.solvedNo++
		formArmOutAdd(o.cNo, c)
	case formArmRejected:
		o.rejected++
		formArmOutAdd(o.cRej, c)
	}
}

// ensureOutLocked starts counting a live automatic rule this process has no
// count for (partial: this process first saw it already live, a restart).
// Called under fa.mu; takes outMu.
func (fa *formArmState) ensureOutLocked(id, ident string, now time.Time, partial bool) {
	if id == "" {
		return
	}
	fa.outMu.Lock()
	defer fa.outMu.Unlock()
	if o := fa.out[id]; o != nil && o.ident == ident {
		return
	}
	fa.out[id] = newFormArmOut(ident, now, fa.startHourOutLocked(ident, now), partial)
}

// startHourOutLocked is a new period's first hour: the current one, or the
// next when a final of the same endpoint already counted it (a re-arm or a
// re-enable in the hour its last period ended), so no hour counts in two
// rows. Under outMu.
func (fa *formArmState) startHourOutLocked(ident string, now time.Time) int64 {
	h := now.Unix() / 3600
	if last, ok := fa.outLastTo[ident]; ok {
		delete(fa.outLastTo, ident)
		if last >= h {
			return last + 1
		}
	}
	return h
}

// noteOutKnownLocked marks the live rule's period short of POSTs when the
// ledger cannot count its endpoint now (called each tick).
func (fa *formArmState) noteOutKnownLocked(id string) {
	fa.outMu.Lock()
	o := fa.out[id]
	fa.outMu.Unlock()
	if o == nil || formAbuse.holds(o.ident) {
		return
	}
	fa.outMu.Lock()
	o.postsUnknown = true
	fa.outMu.Unlock()
}

// startOutLocked starts a new arm's count (auto_on); its first hour counts
// the POSTs from before the arm too.
func (fa *formArmState) startOutLocked(id, ident string, now time.Time) {
	fa.outMu.Lock()
	fa.out[id] = newFormArmOut(ident, now, fa.startHourOutLocked(ident, now), false)
	fa.outMu.Unlock()
}

// outAgeLocked is how long the rule's current period has run (0: none).
func (fa *formArmState) outAgeLocked(id string, now time.Time) time.Duration {
	fa.outMu.Lock()
	defer fa.outMu.Unlock()
	if o := fa.out[id]; o != nil {
		return now.Sub(o.since)
	}
	return 0
}

// outcomeLocked writes the period's outcome and either ends the count
// (final: through the current hour) or starts the next period (interim:
// through the hour before; the next starts at the current one). Returns the
// history row.
func (fa *formArmState) outcomeLocked(id string, now time.Time, final bool, logOn bool) (HistoryEvent, bool) {
	fa.outMu.Lock()
	o := fa.out[id]
	if o == nil {
		fa.outMu.Unlock()
		return HistoryEvent{}, false
	}
	nowHour := now.Unix() / 3600
	toHour := nowHour
	period := "interim"
	if final {
		period = "final"
		delete(fa.out, id)
		// the next period of this endpoint starts after this hour
		for k, h := range fa.outLastTo {
			if h < nowHour {
				delete(fa.outLastTo, k)
			}
		}
		fa.outLastTo[o.ident] = nowHour
	} else {
		toHour = nowHour - 1
		fa.out[id] = newFormArmOut(o.ident, now, nowHour, false)
	}
	fa.outMu.Unlock()
	host, path, _ := strings.Cut(o.ident, "\x00")
	var p formArmPosts
	known := false
	// a clock stepped back (now before the period began) reads nothing
	if !now.Before(o.since) && !o.postsUnknown {
		p, known = formAbuse.armPosts(o.ident, o.fromHour, toHour)
	}
	capped := len(o.cIn) >= formArmOutClientCap || len(o.cNo) >= formArmOutClientCap || len(o.cRej) >= formArmOutClientCap
	dur := now.Sub(o.since).Truncate(time.Second)
	if dur < 0 {
		dur = 0
	}
	if logOn {
		posts := "posts= challenged= origin= ok= edge=" // empty: not reported
		if known {
			posts = "posts=" + strconv.Itoa(p.posts) + " challenged=" + strconv.Itoa(p.chal) +
				" origin=" + strconv.Itoa(p.origin) + " ok=" + strconv.Itoa(p.ok) + " edge=" + strconv.Itoa(p.edge)
		}
		logging.LogfCHALLENGES("[challenge][form] action=arm_outcome host=%s path=%s rule_id=%s period=%s since=%s dur=%s %s posts_reported=%d solved_input=%d solved_input_clients=%d solved_noinput=%d solved_noinput_clients=%d rejected=%d rejected_clients=%d clients_capped=%d partial=%d",
			host, formArmLogPath(path), id, period, o.since.UTC().Format(time.RFC3339), dur, posts, b01(known),
			o.solvedIn, len(o.cIn), o.solvedNo, len(o.cNo), o.rejected, len(o.cRej), b01(capped), b01(o.partial))
	}
	pl := map[string]interface{}{"action": "arm_outcome", "path": path, "rule_id": id, "period": period,
		"since": o.since.UTC().Format(time.RFC3339), "dur_sec": int64(dur.Seconds()),
		"posts_reported": b01(known),
		"solved_input":   o.solvedIn, "solved_input_clients": len(o.cIn),
		"solved_noinput": o.solvedNo, "solved_noinput_clients": len(o.cNo),
		"rejected": o.rejected, "rejected_clients": len(o.cRej),
		"clients_capped": b01(capped), "partial": b01(o.partial)}
	if known {
		pl["posts"], pl["challenged"], pl["origin"], pl["ok"], pl["edge"] = p.posts, p.chal, p.origin, p.ok, p.edge
	}
	return HistoryEvent{TsUnix: now.Unix(), Type: "challenge_form_arm", Host: host, Mode: "challenge_v2",
		Reason: "arm_outcome", Payload: pl}, true
}

// holds says whether the ledger counts the endpoint now.
func (l *formLedger) holds(ek string) bool {
	if !formAbuseOn.Load() {
		return false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.eps[ek] != nil
}

// formArmPosts is an endpoint's POSTs in a period, from the ledger.
type formArmPosts struct{ posts, chal, origin, ok, edge int }

// armPosts sums an endpoint's hourly counters over the unix hours [from,
// to], at most the ring's 24 hours. known=false, never a 0, when the ledger
// cannot say: the form_abuse shadow off (it stops counting), or an endpoint
// it no longer holds (dropped idle, evicted).
func (l *formLedger) armPosts(ek string, from, to int64) (p formArmPosts, known bool) {
	if !formAbuseOn.Load() {
		return p, false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	ep := l.eps[ek]
	if ep == nil {
		return p, false
	}
	r := &ep.hr // slot (r.at-i)%24 holds hour r.at-i: older hours are gone
	for i := int64(0); i < 24; i++ {
		h := r.at - i
		if h < from || h > to {
			continue
		}
		s := h % 24
		if s < 0 {
			continue
		}
		c := r.c[s]
		p.posts += int(c[fcPosts])
		p.chal += int(c[fcChal])
		p.edge += int(c[fcEdge])
		p.ok += int(c[fcOK])
		p.origin += int(c[fcSt200] + c[fcSt3xx] + c[fcSt4xx] + c[fcSt5xx] + c[fcStOther])
	}
	return p, true
}
