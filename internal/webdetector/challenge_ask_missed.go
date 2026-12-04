package webdetector

import (
	"sync"
	"time"
)

// ask_miss (2026-12-04, a measurement): one detection_history row of type
// challenge_ask_missed for each would_ask ask (challenge_confirm_ask.go)
// whose confirm token expired with no click (the latest one: a re-ask issues
// a new token, so the row waits confirmTokenTTL after the last ask), once
// per client (firewall.CountKey) and vhost per askClkWindow: the same asks ask_clk
// counts, read from its ledger. It decides nothing on the node.
//
// Why: an ask is one click a person makes and a farm does not (2026-12-03:
// e-nautilia.gr's readers clicked 42 % of 3 612 asks, the farm's desktop
// solves elsewhere 3 of ~590). One unclicked ask says little (a reader who
// closed the tab); the same address leaving asks unclicked on many vhosts,
// across nodes, says more, and only the fleet sees that. cfm-web pages these
// rows with the rest of the history (SecurityActivityIngestor) for its IP
// Reputation ledger, which is measure-only.
//
// The row: written at the time it is found (the history pages by time and
// id), host, ip (the first ask's address), Payload asked_at (the first ask,
// unix seconds), v2_ask_ctx (the would_ask context, ask_ctx=) and
// v2_would_ask (its members, would_ask=),
// both stripped for scoped callers by the v2_ prefix (an operator's arm, like
// the rest of the v2 family). Bounded: at most askMissMaxPerPass rows a pass
// (the rest are written on the next, askMissEvery later), at most one per
// ledger entry.
const (
	askMissMaxPerPass = 500
	// askMissEvery spaces the passes: each walks the ask_clk ledger (up to
	// askClkMaxTotal entries) under its lock.
	askMissEvery = 30 * time.Second
)

var (
	askMissMu   sync.Mutex
	askMissLast time.Time
)

// askMiss is one unclicked ask, ready to write.
type askMiss struct {
	host, ip, ctx, members string
	at                     time.Time // the first ask
}

// drainMissed returns, at most max, the asks whose confirm token expired with
// no click and that were not returned before, and marks them.
func (l *askClkLedger) drainMissed(now time.Time, max int) []askMiss {
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []askMiss
	for host, m := range l.hosts {
		for key, e := range m {
			if len(out) >= max {
				return out
			}
			if e.clicked || e.missed || e.ip == "" || now.Sub(e.lastAsk) < confirmTokenTTL {
				continue
			}
			e.missed = true
			m[key] = e
			out = append(out, askMiss{host: host, ip: e.ip, ctx: e.ctx, members: e.members, at: e.at})
		}
	}
	return out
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
	askMissMu.Unlock()
	for _, m := range askClicks.drainMissed(now, askMissMaxPerPass) {
		p := map[string]interface{}{"asked_at": m.at.Unix()}
		if m.ctx != "" {
			p["v2_ask_ctx"] = m.ctx
		}
		if m.members != "" {
			p["v2_would_ask"] = m.members
		}
		e.appendHistory(HistoryEvent{TsUnix: now.Unix(), Type: "challenge_ask_missed", Host: m.host, IP: m.ip, Payload: p})
	}
}

func resetAskMissForTest() {
	askMissMu.Lock()
	askMissLast = time.Time{}
	askMissMu.Unlock()
}
