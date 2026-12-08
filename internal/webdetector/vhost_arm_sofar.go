package webdetector

import (
	"strconv"
	"time"
)

// The open arm so far on the vhost_features line (2026-12-06, log only).
// While a vhost is armed its own readings go thin: the challenge holds the
// crowd back, so few requests of the site are left to read and the asset
// gate and the badge flicker from one run to the next
// (www.ekalogeropoulos.gr, 2026-12-06). The challenge's outcome is then the
// strong reading (the same host that day: 273 solved, 42 554 v2 rejects, 39
// confirm asks), and the arm ledger already counts it, but writes it only
// when the arm closes (arm_outcome). These fields read the open arm at each
// run, so the replay can tell an armed farm from armed people while the arm
// is on. Nothing decides on them; the badge does not read them yet.
//
//	arm_on   the host whose open arm the vhost's requests book to (itself,
//	         or for a www. host with no arm of its own, its apex's: an apex
//	         arm can then show on both lines, a www. arm only on its own);
//	         "-" with no open arm in the ledger, and every other arm_*
//	         field "-" with it. The ledger holds automatic arms only, and
//	         only those this process opened: after a daemon restart an
//	         automatic arm the vhost still carries reads chal=auto with
//	         arm_on=- (the ledger booked it auto_lost), as does a manual or
//	         attack arm. Right after a config reload, an arm of the old
//	         Engine can show for one run before the tick books it lost.
//	arm_min  minutes since the arm opened
//	arm_ch   challenged clients (firewall.CountKey), bot UA or not
//	arm_bot  of them, clients that sent a bot UA
//	arm_sol  browser clients (no bot UA) that solved
//	arm_rej  v2 rejects (events: a farm retries), arm_rejc the clients
//	         rejected, and arm_rejn those of them that never solved (the
//	         farm reading: a person rejected once who then solves is in
//	         arm_rejc and arm_sol, not in arm_rejn)
//	arm_ask  confirm asks (the Continue step, events) and arm_askc the
//	         clients asked; arm_clk the clicks. An ask turns what would be a
//	         reject into the Continue step, so read rejects and asks side by
//	         side: a would_ask member going live lowers the rejects with no
//	         change in the crowd (the challenge session, 2026-12-06)
//	arm_aud  the solvers' top country, its share and how many solvers had a
//	         country (armAud; "-" with none)
//	arm_farm 1 when the crowd fails the challenge more than it solves it:
//	         arm_rejn + arm_askc >= 5 and >= 2 x arm_sol, with 30+
//	         challenged (armFarm; shadow, nothing reads it), else 0
//
// Same counters, same meaning as arm_outcome (rejects, asks and clicks are
// events, the others clients), plus arm_rejc / arm_rejn / arm_askc, which
// the outcome row carries too (rejected_clients, rejected_unsolved,
// asked_clients). Where the challenge
// decides a reject or an ask (the all grain, the rescues and fallback, the
// would_ask members) changes, so does what these read.
func (l *armLedger) soFarField(host string, now time.Time) string {
	l.mu.Lock()
	defer l.mu.Unlock()
	a := l.armForLocked(host)
	if a == nil {
		return " arm_on=- arm_min=- arm_ch=- arm_bot=- arm_sol=- arm_rej=- arm_rejc=- arm_rejn=- arm_ask=- arm_askc=- arm_clk=- arm_aud=- arm_farm=-"
	}
	browser, solved := armBrowserSolved(a)
	ch := strconv.Itoa(len(a.chal))
	if a.chalCapped {
		ch += "+"
	}
	aud, _ := armAud(a.solverCC)
	rejn := armRejectedUnsolved(a)
	farm := "0"
	if armFarm(a, rejn) {
		farm = "1"
	}
	return " arm_on=" + a.host +
		" arm_min=" + strconv.Itoa(int(armSince(a.on, now).Minutes())) +
		" arm_ch=" + ch +
		" arm_bot=" + strconv.Itoa(len(a.chal)-browser) +
		" arm_sol=" + strconv.Itoa(solved) +
		" arm_rej=" + strconv.Itoa(a.rejects) +
		" arm_rejc=" + strconv.Itoa(len(a.rejected)) +
		" arm_rejn=" + strconv.Itoa(rejn) +
		" arm_ask=" + strconv.Itoa(a.asks) +
		" arm_askc=" + strconv.Itoa(len(a.asked)) +
		" arm_clk=" + strconv.Itoa(a.clicks) +
		" arm_aud=" + aud +
		" arm_farm=" + farm
}
