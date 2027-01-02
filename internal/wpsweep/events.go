package wpsweep

// events.go — a finding as a notifier alert and a detection_history event.
// A finding is told once. Whether it was is kept with it on disk, so a
// history store that is off or failing gets it later, across restarts too.
//
// The daemon registers the sinks (SetNotifySink in main, SetHistorySink next
// to the other node-fault sinks), so a test never writes a live store.

import (
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"cfm/internal/persistaudit"
)

const (
	// maxAlerts bounds one sweep's alerts (one per account, the worst
	// first); the rest are one alert.
	maxAlerts = 10
	// alertSamples: the findings an alert lists.
	alertSamples = 5
	// maxRows bounds the history rows written at a time; the rest follow a
	// minute later.
	maxRows = 50
)

// HistorySink writes one detection_history event; false when it was not
// written.
type HistorySink func(typ, severity, key, message string, when time.Time) bool

// Alert is one notifier alert: one account's new findings.
type Alert struct {
	Severity string
	Reason   string
	Samples  []string
	Extra    map[string]string
	When     time.Time
}

// NotifySink hands an alert to the notifier.
type NotifySink func(Alert)

var (
	sinkMu      sync.RWMutex
	historySink HistorySink
	notifySink  NotifySink
)

// SetHistorySink registers the detection_history writer; nil detaches it.
func SetHistorySink(fn HistorySink) {
	sinkMu.Lock()
	historySink = fn
	sinkMu.Unlock()
}

// SetNotifySink registers the notifier; nil detaches it.
func SetNotifySink(fn NotifySink) {
	sinkMu.Lock()
	notifySink = fn
	sinkMu.Unlock()
}

// publish tells what was not told yet. Only the sweeper's goroutine calls it.
func (w *sweeper) publish() {
	sinkMu.RLock()
	hist, note := historySink, notifySink
	sinkMu.RUnlock()
	w.mu.RLock()
	st := w.state
	w.mu.RUnlock()
	if st == nil {
		return
	}
	// The served state is never modified: the flags change on a copy.
	next := *st
	next.Findings = append([]Finding{}, st.Findings...)
	changed := false
	if note != nil {
		var fresh []Finding
		for i := range next.Findings {
			if !next.Findings[i].Alerted {
				fresh = append(fresh, next.Findings[i])
				next.Findings[i].Alerted, changed = true, true
			}
		}
		for _, a := range alerts(fresh) {
			sendAlert(note, a)
		}
	}
	if hist != nil {
		n := 0
		for i := range next.Findings {
			f := &next.Findings[i]
			if f.Written {
				continue
			}
			if n == maxRows || !writeHistory(hist, *f) {
				break
			}
			n++
			f.Written, changed = true, true
		}
	}
	if !changed {
		return
	}
	w.mu.Lock()
	w.state = &next
	w.mu.Unlock()
	if err := save(w.dir, &next); err != nil {
		w.logf("[wpsweep] state not saved: %v", err)
	}
}

func writeHistory(fn HistorySink, f Finding) (ok bool) {
	defer func() {
		if recover() != nil {
			ok = false
		}
	}()
	return fn(f.Type, f.Severity, f.Key, f.Text, f.LastSeen)
}

func sendAlert(fn NotifySink, a Alert) {
	defer func() { _ = recover() }()
	fn(a)
}

// alerts groups findings (the worst first) into one alert per account.
func alerts(fs []Finding) []Alert {
	var order []string
	by := map[string][]Finding{}
	for _, f := range fs {
		if by[f.Account] == nil {
			order = append(order, f.Account)
		}
		by[f.Account] = append(by[f.Account], f)
	}
	var out []Alert
	for i, acct := range order {
		if i == maxAlerts {
			rest := order[i:]
			n := 0
			for _, a := range rest {
				n += len(by[a])
			}
			names := rest
			if len(names) > 20 {
				names = names[:20]
			}
			first := by[rest[0]][0]
			out = append(out, Alert{Severity: first.Severity, When: first.LastSeen,
				Reason: fmt.Sprintf("WordPress sweep: %d finding(s) on %d more accounts: %s (cfm wp)", n, len(rest), persistaudit.NoMentions(strings.Join(names, ", "))),
				Extra:  map[string]string{"accounts": strconv.Itoa(len(rest)), "findings": strconv.Itoa(n)}})
			break
		}
		g := by[acct]
		a := Alert{Severity: g[0].Severity, When: g[0].LastSeen,
			Reason: fmt.Sprintf("account %s: %s", acct, persistaudit.NoMentions(g[0].Text)),
			Extra:  map[string]string{"account": acct, "findings": strconv.Itoa(len(g))}}
		if len(g) > 1 {
			a.Reason += fmt.Sprintf(" (+%d more)", len(g)-1)
		}
		for j, f := range g {
			if j == alertSamples {
				break
			}
			a.Samples = append(a.Samples, persistaudit.NoMentions(f.Text))
		}
		out = append(out, a)
	}
	return out
}
