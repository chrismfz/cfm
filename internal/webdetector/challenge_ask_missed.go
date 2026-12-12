package webdetector

import (
	"sync"
	"time"

	"cfm/internal/logging"
)

// ask_miss (2026-12-04, a measurement): one detection_history row of type
// challenge_ask_missed for a client's would_ask asks (challenge_confirm_ask.go)
// on a vhost still unclicked when the latest one's confirm token expired, read
// from the ask_clk ledger (challenge_confirm_ask_clk.go): at most one per
// client (firewall.CountKey) and vhost per askClkWindow (30 minutes from the
// first ask), written once the latest ask's token has expired (a re-ask issues
// a new token) plus askMissGrace (a click checked just before the expiry is
// noted a moment later). It records asks left unclicked, not a client that
// never clicks: a row written stands if the client clicks a later re-ask in
// the same window, and a re-ask after the row writes none. A client asked
// again after its window gets the row of the window that ended at that ask
// (askClkLedger.pending, written by the next passes, these first, its last
// token live or not: a click on that old token then marks the new window). A
// click on the latest ask's token counts until that token expires plus the
// grace, past the window too. It decides nothing on the node.
//
// Why: an ask is one click a person makes and a farm does not (2026-12-03:
// e-nautilia.gr's readers clicked 42 % of 3 612 asks, the farm's desktop
// solves elsewhere 3 of ~590). One unclicked ask says little (a reader who
// closed the tab); the same address leaving asks unclicked on many vhosts,
// across nodes, says more, and only the fleet sees that. The rows are for
// cfm-web's IP Reputation ledger (measure only), whose history ingest
// (SecurityActivityIngestor) is to page them next (docs/challenge.md, C5).
//
// The row: written at the time it is found (the history pages by time and
// id), host, ip (the first ask's address), Payload asked_at (the first ask,
// unix seconds), v2_ask_ctx (the would_ask context, ask_ctx=) and
// v2_would_ask (its members, would_ask=), both stripped for scoped callers by
// the v2_ prefix (an operator's arm, like the rest of the v2 family).
//
// Bounded, so a farm's flood of asks cannot evict the rest of the history
// (HISTORY_MAX_ROWS trims the oldest rows whatever their type): at most
// askMissMaxPerPass rows a pass, a pass every askMissEvery, and at most
// askMissHourBudget a clock (unix) hour; past the budget the misses are counted, not
// written, and one cfm.challenges.log line a pass says how many (with the
// misses dropped at a full pending list, pending_dropped=). It inherits
// the ask_clk ledger's caps (2 048 clients per vhost, 50 000 in all): an ask a
// full ledger did not keep writes no row, and askMissPendingMax bounds the
// misses of entries that left the ledger before their pass.
const (
	askMissMaxPerPass = 100
	askMissHourBudget = 3000
	askMissPendingMax = 5000
	askMissGrace      = time.Minute
	// askMissEvery spaces the passes: each walks the ask_clk ledger (up to
	// askClkMaxTotal entries) under its lock.
	askMissEvery = 30 * time.Second
)

var (
	askMissMu      sync.Mutex
	askMissLast    time.Time
	askMissHour    int64 // the unix hour askMissWritten counts
	askMissWritten int
)

// askMiss is one unclicked ask, ready to write.
type askMiss struct {
	host, ip, ctx, members string
	at                     time.Time // the first ask
}

// drainMissed returns, at most limit, the asks whose confirm token expired
// with no click and that were not returned before, and marks them: first the
// pending ones of entries that left the ledger, then the ledger's.
func (l *askClkLedger) drainMissed(now time.Time, limit int) []askMiss {
	out, _ := l.drainMissedCounted(now, limit)
	return out
}

// drainMissedCounted is drainMissed also returning (and resetting) the count
// of misses dropped at a full pending list since the last drain.
func (l *askClkLedger) drainMissedCounted(now time.Time, limit int) ([]askMiss, int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	dropped := l.pendingDropped
	l.pendingDropped = 0
	n := len(l.pending)
	if n > limit {
		n = limit
	}
	out := append([]askMiss(nil), l.pending[:n]...)
	l.pending = append(l.pending[:0], l.pending[n:]...)
	for host, m := range l.hosts {
		for key, e := range m {
			if len(out) >= limit {
				return out, dropped
			}
			if e.clicked || e.missed || e.ip == "" || now.Sub(e.lastAsk) < confirmTokenTTL+askMissGrace {
				continue
			}
			e.missed = true
			m[key] = e
			out = append(out, askMiss{host: host, ip: e.ip, ctx: e.ctx, members: e.members, at: e.at})
		}
	}
	return out, dropped
}

// emitAskMissed writes the challenge_ask_missed rows due now.
func (e *Engine) emitAskMissed(now time.Time) {
	if e == nil || e.history == nil {
		return
	}
	askMissMu.Lock()
	if !askMissLast.IsZero() && now.Sub(askMissLast) < askMissEvery {
		askMissMu.Unlock()
		return
	}
	askMissLast = now
	if h := now.Unix() / 3600; h != askMissHour {
		askMissHour, askMissWritten = h, 0
	}
	budget := askMissHourBudget - askMissWritten
	askMissMu.Unlock()

	written, overBudget, failed := 0, 0, 0
	missed, dropped := askClicks.drainMissedCounted(now, askMissMaxPerPass)
	for _, m := range missed {
		if written >= budget {
			overBudget++
			continue
		}
		p := map[string]interface{}{"asked_at": m.at.Unix()}
		if m.ctx != "" {
			p["v2_ask_ctx"] = m.ctx
		}
		if m.members != "" {
			p["v2_would_ask"] = m.members
		}
		if e.history.AppendChecked(HistoryEvent{TsUnix: now.Unix(), Type: "challenge_ask_missed", Host: m.host, IP: m.ip, Payload: p}) {
			written++
		} else {
			failed++
		}
	}
	askMissMu.Lock()
	askMissWritten += written
	askMissMu.Unlock()
	if overBudget > 0 || failed > 0 || dropped > 0 {
		logging.LogfCHALLENGES("[challenge] ask_miss written=%d not_written=%d failed=%d pending_dropped=%d hour_budget=%d",
			written, overBudget, failed, dropped, askMissHourBudget)
	}
}

func resetAskMissForTest() {
	askMissMu.Lock()
	askMissLast, askMissHour, askMissWritten = time.Time{}, 0, 0
	askMissMu.Unlock()
}
