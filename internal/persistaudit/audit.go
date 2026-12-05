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
}

func newAuditor(sc *scanner, st store) *auditor {
	a := &auditor{scanner: sc, store: st, logf: logging.Logf, stop: make(chan struct{}), done: make(chan struct{})}
	doc, ch, err := st.load()
	switch {
	case err != nil && doc != nil:
		// The snapshot is fine; only the change log was lost.
		a.logf("[persistaudit] %v", err)
		a.snap, a.baselineAt = doc.Snapshot, doc.BaselineAt
	case err != nil:
		a.logf("[persistaudit] state in %s unreadable, taking a new baseline: %v", st.dir, err)
	case doc != nil:
		a.snap, a.baselineAt, a.changes = doc.Snapshot, doc.BaselineAt, ch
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
	snap, err := a.scanner.scan()
	a.mu.Lock()
	defer a.mu.Unlock()
	a.lastTry = a.scanner.now().UTC()
	if err != nil {
		// The last snapshot stays: a failed scan is not an empty node.
		a.lastErr = err.Error()
		a.logf("[persistaudit] scan failed: %v", err)
		return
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
		return
	}
	ch, merged := Diff(a.snap, snap)
	a.snap = merged
	for _, c := range ch {
		a.logf("[persistaudit] %s", describe(c))
	}
	if len(ch) > 0 {
		a.changes = append(a.changes, ch...)
		if n := len(a.changes) - maxChanges; n > 0 {
			a.changes = append([]Change{}, a.changes[n:]...)
		}
	}
	a.save(ch)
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

// describe is a change's one log line. A cron line is never logged (it can
// carry a password, and logs travel: cfm_log_tail); its hash names it, and
// the line itself is in the admin-only API.
func describe(c Change) string {
	what := ""
	if c.Line != "" {
		sum := sha256.Sum256([]byte(c.Line))
		what = "line#" + hex.EncodeToString(sum[:6])
	}
	if c.Subject == SubjectSSHKey {
		what = c.KeyType + " " + c.Fingerprint
		if c.Comment != "" {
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

// Shutdown stops the auditor and waits for a running scan to finish. Safe
// when never enabled.
func Shutdown() {
	sharedMu.Lock()
	a := shared
	shared = nil
	sharedMu.Unlock()
	if a != nil {
		close(a.stop)
		<-a.done
	}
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
