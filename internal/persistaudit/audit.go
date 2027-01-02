package persistaudit

// audit.go — the daemon's one auditor: scan every interval, diff against
// the stored snapshot, keep the change log.

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"cfm/internal/logging"
)

// Interval is the scan cadence: how late a change can be seen. One scan is
// a few hundred openat calls on a large cPanel node.
const Interval = 3 * time.Minute

type auditor struct {
	mu         sync.RWMutex
	snap       *Snapshot
	baselineAt time.Time
	lastErr    string
	lastTry    time.Time
	changes    []Change

	scanner *scanner
	store   store
	logf    func(string, ...any)
	stop    chan struct{}
	done    chan struct{}

	// pending: events the history store did not take, retried at the next
	// scan (events.go).
	pendMu  sync.Mutex
	pending []event
	// pendWarned: the drop was logged for this outage.
	pendWarned bool
}

func newAuditor(sc *scanner, st store) *auditor {
	a := &auditor{scanner: sc, store: st, logf: logging.Logf, stop: make(chan struct{}), done: make(chan struct{})}
	doc, ch, err := st.load()
	a.changes = ch
	switch {
	case doc != nil:
		a.snap, a.baselineAt = doc.Snapshot, doc.BaselineAt
		if err != nil {
			a.logf("[persistaudit] %v", err)
		}
	case err != nil:
		a.logf("[persistaudit] state in %s unreadable, taking a new baseline: %v", st.dir, err)
	}
	if a.snap != nil && strings.HasPrefix(a.snap.AuthorizedKeysFrom, "sshd -T") && len(a.snap.AuthorizedKeysFiles) > 0 {
		sc.knownPats = append([]string{}, a.snap.AuthorizedKeysFiles...)
	}
	return a
}

func (a *auditor) run(interval time.Duration) {
	defer close(a.done)
	a.scanOnce()
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-a.stop:
			return
		case <-t.C:
			a.scanOnce()
		}
	}
}

func (a *auditor) scanOnce() {
	defer func() {
		if r := recover(); r != nil {
			a.logf("[persistaudit] scan panicked: %v\n%s", r, debug.Stack())
		}
	}()
	// Published after the lock is released: a slow history store must not
	// hold the readers of the inventory.
	a.publish(a.scanAndDiff())
}

// scanAndDiff runs one scan and records its changes; it returns the events
// they make (events.go).
func (a *auditor) scanAndDiff() []event {
	snap, err := a.scanner.scan()
	a.mu.Lock()
	defer a.mu.Unlock()
	a.lastTry = a.scanner.now().UTC()
	if err != nil {
		// The last snapshot stays: a failed scan is not an empty node.
		a.lastErr = err.Error()
		a.logf("[persistaudit] scan failed: %v", err)
		return nil
	}
	a.lastErr = ""
	if a.snap == nil {
		a.snap, a.baselineAt = snap, snap.ScannedAt
		nk := 0
		for _, f := range snap.SSHFiles {
			nk += len(f.Keys)
		}
		a.logf("[persistaudit] baseline: %d authorized_keys file(s), %d key(s), %d crontab(s); changes are recorded from the next scan",
			len(snap.SSHFiles), nk, len(snap.CronFiles))
		a.save(nil)
		return nil
	}
	ch, merged := Diff(a.snap, snap)
	a.snap = merged
	evs := selectEvents(ch, merged) // marks each change's Severity
	for _, c := range ch {
		a.logf("[persistaudit] %s", describe(c))
	}
	if len(ch) > 0 {
		a.changes = trimChanges(append(a.changes, ch...), maxChanges)
	}
	a.save(ch)
	return evs
}

func (a *auditor) save(ch []Change) {
	if err := a.store.saveState(&stateDoc{Version: 1, BaselineAt: a.baselineAt, Snapshot: a.snap}); err != nil {
		a.logf("[persistaudit] state not saved: %v", err)
	}
	if len(ch) > 0 {
		if err := a.store.saveChanges(a.changes); err != nil {
			a.logf("[persistaudit] change log not saved: %v", err)
		}
	}
}

// Describe is a change's one line as the daemon log, the history event and
// the alert write it: a cron line by its hash, a key's options never,
// control characters escaped. whats_wrong names a change with it.
func Describe(c Change) string { return describe(c) }

// Printable and NoMentions make account-written text safe for a log line, a
// terminal and an alert (the WordPress sweep's findings use them too).
func Printable(s string) string  { return printable(s) }
func NoMentions(s string) string { return noMentions(s) }

// describe is a change's one log line. A cron line is never logged (it can
// carry a password, and logs travel: cfm_log_tail); its hash names it, and
// the line itself is in the admin-only API.
func describe(c Change) string {
	what := lineRef(c)
	if c.Subject == SubjectSSHKey {
		what = c.KeyType + " " + c.Fingerprint
		// An unparsable line's "comment" is just its last word (a
		// hardlinked file can hold anything): never logged.
		if c.Comment != "" && !strings.HasPrefix(c.Fingerprint, "line:") {
			what += " " + fmt.Sprintf("%q", c.Comment)
		}
	}
	s := fmt.Sprintf("%s %s account=%s path=%s", c.Subject, c.Action, c.Account, c.Path)
	if what != "" {
		s += " " + what
	}
	switch {
	case c.Subject == SubjectSSHKey && c.Action == ActionModified:
		// Options can carry a credential (command="… --password …").
		s += " (options or comment changed)"
	case c.Detail != "":
		s += " (" + c.Detail + ")"
	}
	if len(c.Flags) > 0 {
		s += fmt.Sprintf(" flags=%v", c.Flags)
	}
	return printable(s) + " window=" + c.Since.Format(time.RFC3339) + ".." + c.At.Format(time.RFC3339)
}

// lineRef names a cron line by its hash ("" for no line): the whole line's
// (LineHash), or for a record that predates it the stored, possibly
// clipped, line's. The same 12 characters for a line under the clip.
func lineRef(c Change) string {
	h := c.LineHash
	if h == "" && c.Line != "" {
		sum := sha256.Sum256([]byte(c.Line))
		h = hex.EncodeToString(sum[:6])
	}
	if h == "" {
		return ""
	}
	return "line#" + h[:min(len(h), 12)]
}

// printable escapes control characters (an account writes its own key
// comments, file names and symlink targets): no ESC or CR reaches an
// operator's terminal or a log line to rewrite what it shows.
func printable(s string) string {
	if strings.IndexFunc(s, func(r rune) bool { return !unicode.IsPrint(r) && r != ' ' }) < 0 {
		return s
	}
	q := strconv.QuoteToGraphic(s)
	return q[1 : len(q)-1]
}

var (
	sharedMu sync.Mutex
	shared   *auditor
)

// Enable starts the daemon's auditor (idempotent).
func Enable() {
	sharedMu.Lock()
	defer sharedMu.Unlock()
	if shared != nil {
		return
	}
	shared = newAuditor(newScanner(), store{dir: DefaultDir})
	go shared.run(Interval)
}

// Shutdown stops the auditor and waits for a running scan to finish, up to
// shutdownWait (a home on a hung NFS mount can block a scan's stat: the
// config apply and the daemon's stop must not hang on it). Safe when never
// enabled.
func Shutdown() {
	sharedMu.Lock()
	a := shared
	shared = nil
	sharedMu.Unlock()
	if a != nil {
		close(a.stop)
		select {
		case <-a.done:
		case <-time.After(shutdownWait):
			a.logf("[persistaudit] stopped without waiting for a scan still running after %s", shutdownWait)
		}
	}
}

var shutdownWait = 20 * time.Second

// trimChanges keeps the log within max by dropping the oldest records of
// the account that holds the most, so one account churning its own files
// cannot push every other account's history out.
func trimChanges(ch []Change, max int) []Change {
	excess := len(ch) - max
	if excess <= 0 {
		return ch
	}
	count := map[string]int{}
	for _, c := range ch {
		count[c.Account]++
	}
	drop := map[string]int{}
	for ; excess > 0; excess-- {
		top, n := "", -1
		for acct, k := range count {
			if k > n || k == n && acct < top {
				top, n = acct, k
			}
		}
		count[top]--
		drop[top]++
	}
	out := make([]Change, 0, max)
	for _, c := range ch {
		if drop[c.Account] > 0 {
			drop[c.Account]--
			continue
		}
		out = append(out, c)
	}
	return out
}

// View is what the API serves: the latest inventory and the change log.
type View struct {
	Enabled    bool
	BaselineAt time.Time
	// LastAttempt is the last scan, failed or not; LastError its error.
	LastAttempt time.Time
	LastError   string
	Snapshot    *Snapshot
	// Changes, oldest first.
	Changes []Change
}

// Current returns the auditor's state; Enabled=false when it does not run.
// The snapshot and changes are shared read-only data: never modify them.
func Current() View {
	sharedMu.Lock()
	a := shared
	sharedMu.Unlock()
	if a == nil {
		return View{}
	}
	a.mu.RLock()
	defer a.mu.RUnlock()
	return View{
		Enabled:     true,
		BaselineAt:  a.baselineAt,
		LastAttempt: a.lastTry,
		LastError:   a.lastErr,
		Snapshot:    a.snap,
		Changes:     a.changes[:len(a.changes):len(a.changes)],
	}
}
