package persistaudit

// events.go — a flagged change as a detection_history event and a notifier
// alert (docs/persistence-audit.md "Events and alerts").
//
// Only what is worth a look is published: an added or changed key, line or
// file carrying a warning or critical flag (flags.go), and a key added to a
// uid 0 account's file. Every other change stays in the change log, the API
// and the daemon log. The text published is describe's: a cron line by its
// hash only and a key's options never, as in the log (notifier channels and
// the fleet travel further than the admin API).
//
// The persistaudit package is a leaf: the daemon registers the sinks
// (SetHistorySink next to the other node-fault sinks in the webdetector
// factory, SetNotifySink in main), so a test never writes a live store.

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// detection_history event types (at most 32 characters: cfm-web ingests
// them).
const (
	// EventSSHKey: an SSH key, or an authorized_keys file, added or changed.
	EventSSHKey = "persist_ssh_key"
	// EventCron: a cron line, or a crontab, added or changed.
	EventCron = "persist_cron"
	// EventMore: one scan had more events than it publishes one by one.
	EventMore = "persist_more"
)

const (
	// maxEventsPerScan bounds the history rows one scan writes (the worst
	// first); the rest are one EventMore row. An account can plant hundreds
	// of flagged lines at once.
	maxEventsPerScan = 20
	// maxAlertsPerScan bounds the notifier alerts one scan sends (one per
	// account, the worst first); the rest are one alert.
	maxAlertsPerScan = 10
	// maxPending bounds the events kept for a history store that did not
	// take them (the webdetector off, or its store failing).
	maxPending = 200
	// alertSamples: the changes an alert lists.
	alertSamples = 5
)

// AlertKind is the notifier kind of a persistence alert: its category in the
// alert log is PERSIST, and a notify.conf override on section
// "persistaudit" or kind "persist" mutes or routes it.
const (
	AlertKind    = "PERSIST/CHANGE"
	AlertSection = "persistaudit"
)

// HistorySink writes one detection_history event; false when it was not
// written (it is retried at the next scan).
type HistorySink func(typ, severity, key, message string, when time.Time) bool

// Alert is one notifier alert: the published changes of one account in one
// scan.
type Alert struct {
	Severity string
	Account  string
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

// SetHistorySink registers (replacing any prior) the detection_history
// writer; nil detaches it.
func SetHistorySink(fn HistorySink) {
	sinkMu.Lock()
	historySink = fn
	sinkMu.Unlock()
}

// SetNotifySink registers (replacing any prior) the notifier; nil detaches
// it.
func SetNotifySink(fn NotifySink) {
	sinkMu.Lock()
	notifySink = fn
	sinkMu.Unlock()
}

func sinks() (HistorySink, NotifySink) {
	sinkMu.RLock()
	defer sinkMu.RUnlock()
	return historySink, notifySink
}

type event struct {
	typ      string
	severity string
	account  string
	key      string
	message  string
	when     time.Time
}

// changeSeverity is what a change is published as; "" for not published.
func changeSeverity(c Change, rootPaths map[string]bool) string {
	if c.Action == ActionRemoved {
		return ""
	}
	l := flagsLevel(c.Flags)
	// A key added for root is worth a look whatever it carries, unless it
	// is only the first read of a file that could not be read before.
	if c.Subject == SubjectSSHKey && c.Action == ActionAdded && rootPaths[c.Path] &&
		c.Detail != detailFirstRead && levelRank(l) < levelRank(levelWarning) {
		l = levelWarning
	}
	if levelRank(l) < levelRank(levelWarning) {
		return ""
	}
	return l
}

// changeKey is a change's identity within its event type: the path and the
// key's fingerprint or the line's hash.
func changeKey(c Change) string {
	switch {
	case c.Fingerprint != "":
		return c.Path + "|" + c.Fingerprint
	case lineRef(c) != "":
		return c.Path + "|" + lineRef(c)
	}
	return c.Path
}

// markSeverity sets each change's Severity: what it is published as ("" for
// not published). snap is the merged snapshot: it says which files a uid 0
// account logs in with.
func markSeverity(ch []Change, snap *Snapshot) {
	var root map[string]bool
	if snap != nil {
		for _, f := range snap.SSHFiles {
			if f.UID == 0 || f.RootAccess {
				if root == nil {
					root = map[string]bool{}
				}
				root[f.Path] = true
			}
		}
	}
	for i := range ch {
		ch[i].Severity = changeSeverity(ch[i], root)
	}
}

// selectEvents picks the changes one scan publishes, the worst first (it
// marks their severity first).
func selectEvents(ch []Change, snap *Snapshot) []event {
	markSeverity(ch, snap)
	var out []event
	for _, c := range ch {
		sev := c.Severity
		if sev == "" {
			continue
		}
		typ := EventCron
		if c.Subject == SubjectSSHKey || c.Subject == SubjectSSHFile {
			typ = EventSSHKey
		}
		out = append(out, event{typ: typ, severity: sev, account: c.Account, key: changeKey(c), message: describe(c), when: c.At})
	}
	sort.SliceStable(out, func(i, j int) bool { return levelRank(out[i].severity) > levelRank(out[j].severity) })
	return out
}

// historyRows bounds one scan's events to maxEventsPerScan rows.
func historyRows(evs []event) []event {
	if len(evs) <= maxEventsPerScan {
		return evs
	}
	rest := evs[maxEventsPerScan:]
	accts := map[string]bool{}
	worst := ""
	for _, e := range rest {
		accts[e.account] = true
		if levelRank(e.severity) > levelRank(worst) {
			worst = e.severity
		}
	}
	more := event{
		typ:      EventMore,
		severity: worst,
		key:      "scan@" + strconv.FormatInt(rest[0].when.Unix(), 10),
		message: fmt.Sprintf("%d more flagged persistence changes in this scan (%s), not written one by one: cfm audit changes",
			len(rest), joinCapped(sortedKeys(accts), 10)),
		when: rest[0].when,
	}
	return append(append([]event{}, evs[:maxEventsPerScan]...), more)
}

// alerts groups one scan's events into one alert per account, the worst
// accounts first, at most maxAlertsPerScan.
func alerts(evs []event) []Alert {
	type group struct {
		account string
		evs     []event
	}
	var order []*group
	by := map[string]*group{}
	for _, e := range evs {
		g := by[e.account]
		if g == nil {
			g = &group{account: e.account}
			by[e.account] = g
			order = append(order, g)
		}
		g.evs = append(g.evs, e)
	}
	// evs is worst first, so each group's first event is its worst, and
	// the stable sort keeps the first-seen order within a level.
	sort.SliceStable(order, func(i, j int) bool {
		return levelRank(order[i].evs[0].severity) > levelRank(order[j].evs[0].severity)
	})
	var out []Alert
	for i, g := range order {
		if i == maxAlertsPerScan {
			rest := order[i:]
			n := 0
			names := make([]string, 0, len(rest))
			for _, r := range rest {
				n += len(r.evs)
				names = append(names, r.account)
			}
			sort.Strings(names)
			out = append(out, Alert{
				Severity: rest[0].evs[0].severity,
				Reason:   fmt.Sprintf("flagged persistence changes on %d more accounts (%d changes): %s", len(rest), n, noMentions(joinCapped(names, 20))),
				Extra:    map[string]string{"accounts": strconv.Itoa(len(rest)), "changes": strconv.Itoa(n)},
				When:     rest[0].evs[0].when,
			})
			break
		}
		a := Alert{Severity: g.evs[0].severity, Account: g.account, When: g.evs[0].when}
		crit := 0
		for _, e := range g.evs {
			if e.severity == levelCritical {
				crit++
			}
		}
		noun := "change"
		if len(g.evs) > 1 {
			noun = "changes"
		}
		a.Reason = fmt.Sprintf("account %s: %d flagged persistence %s: %s", printable(g.account), len(g.evs), noun, noMentions(g.evs[0].message))
		if len(g.evs) > 1 {
			a.Reason += fmt.Sprintf(" (+%d more)", len(g.evs)-1)
		}
		for j, e := range g.evs {
			if j == alertSamples {
				break
			}
			a.Samples = append(a.Samples, noMentions(e.message))
		}
		a.Extra = map[string]string{
			"account":  g.account,
			"changes":  strconv.Itoa(len(g.evs)),
			"critical": strconv.Itoa(crit),
		}
		out = append(out, a)
	}
	return out
}

// publish hands one scan's events to the sinks: the notifier first (it
// queues), then the history store, after any events it did not take
// before. Called without the auditor's lock.
func (a *auditor) publish(evs []event) {
	hist, note := sinks()
	if note != nil {
		for _, al := range alerts(evs) {
			sendAlert(note, al)
		}
	}
	rows := historyRows(evs)
	a.pendMu.Lock()
	defer a.pendMu.Unlock()
	queue := append(a.pending, rows...)
	if hist != nil {
		for len(queue) > 0 {
			e := queue[0]
			if !writeHistory(hist, e) {
				break
			}
			queue = queue[1:]
		}
	}
	if drop := len(queue) - maxPending; drop > 0 {
		if !a.pendWarned {
			a.logf("[persistaudit] detection_history is not taking events (the webdetector off, or its store failing): the oldest are dropped past %d kept", maxPending)
			a.pendWarned = true
		}
		queue = queue[drop:]
	}
	if len(queue) == 0 {
		a.pendWarned = false
	}
	a.pending = append([]event(nil), queue...)
}

// writeHistory calls the sink; a panic in it is a failed write, never the
// end of the auditor.
func writeHistory(fn HistorySink, e event) (ok bool) {
	defer func() {
		if recover() != nil {
			ok = false
		}
	}()
	return fn(e.typ, e.severity, e.key, e.message, e.when)
}

// sendAlert calls the notifier; a panic in it never stops the history
// writes or the auditor.
func sendAlert(fn NotifySink, al Alert) {
	defer func() { _ = recover() }()
	fn(al)
}

// noMentions keeps account-written text (a key comment, a path) from
// mentioning a whole Slack or Mattermost channel through an alert:
// "@channel", "<!here>". A zero-width space breaks the token; the text
// still reads the same.
func noMentions(s string) string {
	return strings.NewReplacer("@", "@\u200b", "<!", "<\u200b!").Replace(s)
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func joinCapped(list []string, n int) string {
	for i := range list {
		list[i] = printable(list[i])
	}
	if len(list) <= n {
		return strings.Join(list, ", ")
	}
	return strings.Join(list[:n], ", ") + fmt.Sprintf(" and %d more", len(list)-n)
}
