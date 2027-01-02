package wpsweep

// sweeper.go — the daemon's one sweeper: when it runs, and the read itself.

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"hash/fnv"
	"os"
	"runtime/debug"
	"slices"
	"sort"
	"sync"
	"time"

	"cfm/internal/acctforensics"
	mysqlpkg "cfm/internal/detectors/mysql"
	"cfm/internal/logging"
)

const (
	// DefaultHour: the local hour the nightly sweep starts in.
	DefaultHour = 5
	// nightWindow: how long after its start time a missed sweep (the daemon
	// was down, or restarted in the middle) still starts.
	nightWindow = 3 * time.Hour
	// maxTries bounds the starts of one night: a sweep that takes the
	// daemon down must not do it over and over.
	maxTries = 3
	// accountBudget / accountEntries bound one account's walk. At night it
	// may take longer than account_forensics, which someone waits for.
	accountBudget  = 45 * time.Second
	accountEntries = 1500000
	accountDB      = 30 * time.Second
	tick           = time.Minute
)

// ErrOff / ErrRunning are RunNow's refusals.
var (
	ErrOff     = errors.New("the WordPress sweep is off (WP_SWEEP = 0 in cfm.conf)")
	ErrRunning = errors.New("a WordPress sweep is running already")
)

type sweeper struct {
	dir  string
	logf func(string, ...any)
	now  func() time.Time
	// host spreads the fleet's start times over half an hour.
	host string
	// The reads; fields so tests stub them.
	accounts func() ([]string, error)
	account  func(ctx context.Context, user string) (*acctforensics.SweepReport, error)
	code     func(ctx context.Context) ([]acctforensics.DBCode, error)
	// rest is how long to pause after a read that took d.
	rest func(d time.Duration) time.Duration

	mu      sync.RWMutex
	hour    int
	state   *State
	running bool
	started time.Time
	done    int // accounts read by the running sweep
	total   int
	lastErr string
	// unread: the state file could not be read yet (loadState).
	unread bool

	kick   chan struct{}
	ctx    context.Context
	cancel context.CancelFunc
	ended  chan struct{}
}

func newSweeper(hour int) *sweeper {
	host, _ := os.Hostname()
	sc := &acctforensics.Scanner{
		OpenDB:      (&dbOpener{}).open,
		SessionInit: "SET SESSION TRANSACTION READ ONLY",
		// Under the scanner's 2 s client timeout, as in account_forensics.
		SessionLimits: []string{"SET SESSION max_statement_time = 1.5", "SET SESSION max_execution_time = 1500"},
		Budget:        accountBudget,
		MaxEntries:    accountEntries,
		DBBudget:      accountDB,
	}
	w := &sweeper{dir: DefaultDir, logf: logging.Logf, now: time.Now, host: host, hour: hour,
		accounts: hostingAccounts, account: sc.SweepAccount, code: sc.ScanDBCode,
		// At most half of one core and of the disk's time.
		rest: func(d time.Duration) time.Duration { return min(max(d, 20*time.Millisecond), 10*time.Second) },
		kick: make(chan struct{}, 1), ended: make(chan struct{})}
	w.ctx, w.cancel = context.WithCancel(context.Background())
	w.loadState()
	return w
}

// loadState reads the stored state. A file that is there and cannot be read
// (the disk, seconds after an unclean shutdown) is asked again later:
// sweeping without it would overwrite what it knows with a new baseline.
func (w *sweeper) loadState() bool {
	st, err := load(w.dir)
	if err != nil {
		w.logf("[wpsweep] %v", err)
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.unread = errors.Is(err, errUnread); w.unread {
		w.lastErr = err.Error()
		return false
	}
	w.state, w.lastErr = st, ""
	return true
}

// dbOpener opens the daemon's MySQL handle. The probe of a server that does
// not answer takes seconds, and a node has hundreds of accounts: after a few
// failures in a row it is not asked again for a while.
type dbOpener struct {
	fails int
	last  error
	until time.Time
}

func (o *dbOpener) open(context.Context) (*sql.DB, error) {
	if o.fails >= 3 && time.Now().Before(o.until) {
		return nil, o.last
	}
	db, err := mysqlpkg.OpenAutoDB()
	if err != nil {
		o.fails, o.last, o.until = o.fails+1, err, time.Now().Add(10*time.Minute)
		return nil, err
	}
	o.fails = 0
	db.SetMaxOpenConns(1)
	return db, nil
}

func (w *sweeper) run(every time.Duration) {
	defer close(w.ended)
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-w.ctx.Done():
			return
		case <-w.kick:
			if w.unread && !w.loadState() {
				continue
			}
			w.sweepOnce(false)
		case <-t.C:
			if w.unread && !w.loadState() {
				continue
			}
			if w.due() {
				w.sweepOnce(true)
			} else {
				w.publish() // what the history store did not take before
			}
		}
	}
}

// startAt is the night's start: the configured hour, and a minute of the
// first half hour that is the host's own.
func (w *sweeper) startAt(now time.Time, hour int) time.Time {
	h := fnv.New32a()
	_, _ = h.Write([]byte(w.host))
	return time.Date(now.Year(), now.Month(), now.Day(), hour, int(h.Sum32()%30), 0, 0, now.Location())
}

// due: inside the night's window, with no sweep finished since its start.
// The window may reach past midnight.
func (w *sweeper) due() bool {
	w.mu.RLock()
	defer w.mu.RUnlock()
	now := w.now()
	for _, day := range []time.Time{now, now.AddDate(0, 0, -1)} {
		at := w.startAt(day, w.hour)
		if now.Before(at) || now.Sub(at) >= nightWindow {
			continue
		}
		if w.state == nil {
			return true
		}
		return w.state.StartedAt.Before(at) && !(w.state.Night == night(at) && w.state.Tries >= maxTries)
	}
	return false
}

func night(at time.Time) string { return at.Format("2006-01-02") }

// countTry records the attempt before it starts, so a sweep that ends with
// the daemon counts.
func (w *sweeper) countTry() {
	now := w.now()
	at := w.startAt(now, w.hour)
	if now.Before(at) {
		at = at.AddDate(0, 0, -1)
	}
	w.mu.Lock()
	st := State{Version: 1}
	if w.state != nil {
		st = *w.state
	}
	if st.Night != night(at) {
		st.Night, st.Tries = night(at), 0
	}
	st.Tries++
	w.state = &st
	w.mu.Unlock()
	if err := save(w.dir, &st); err != nil {
		w.logf("[wpsweep] state not saved: %v", err)
	}
}

func (w *sweeper) sweepOnce(scheduled bool) {
	if scheduled {
		w.countTry()
	}
	w.mu.Lock()
	w.running, w.started, w.done, w.total = true, w.now().UTC(), 0, 0
	w.mu.Unlock()
	err := w.sweep()
	w.mu.Lock()
	w.running = false
	w.lastErr = ""
	if err != nil {
		w.lastErr = err.Error()
	}
	w.mu.Unlock()
	if err != nil {
		w.logf("[wpsweep] sweep not finished: %v", err)
		return
	}
	w.publish()
}

// sweep reads the node once and stores the result. A cancelled one leaves
// the state as it was.
func (w *sweeper) sweep() (err error) {
	defer func() {
		if r := recover(); r != nil {
			w.logf("[wpsweep] sweep panicked: %v\n%s", r, debug.Stack())
			err = fmt.Errorf("panic: %v", r)
		}
	}()
	users, err := w.accounts()
	if err != nil {
		return fmt.Errorf("account list: %w", err)
	}
	r := nodeRead{started: w.now().UTC()}
	w.mu.Lock()
	w.total = len(users)
	w.mu.Unlock()
	// The databases' code first: it is the shortest read and matters most.
	r.code, r.codeErr = w.code(w.ctx)
	slowest, slowUser := time.Duration(0), ""
	for _, u := range users {
		if w.ctx.Err() != nil {
			return errors.New("stopped")
		}
		t0 := time.Now()
		rep, aerr := w.account(w.ctx, u)
		d := time.Since(t0)
		if d > slowest {
			slowest, slowUser = d, u
		}
		r.accounts = append(r.accounts, accountRead{user: u, rep: rep, err: aerr})
		w.mu.Lock()
		w.done++
		w.mu.Unlock()
		select {
		case <-w.ctx.Done():
			return errors.New("stopped")
		case <-time.After(w.rest(d)):
		}
	}
	if w.ctx.Err() != nil {
		return errors.New("stopped") // the last reads may have been cut
	}
	r.finished = w.now().UTC()

	w.mu.Lock()
	prev := w.state
	base := prev
	if base != nil && base.BaselineAt.IsZero() {
		base = nil // only counted tries so far
	}
	next := merge(base, r)
	if prev != nil {
		next.Night, next.Tries = prev.Night, prev.Tries
	}
	w.state = next
	w.mu.Unlock()
	if serr := save(w.dir, next); serr != nil {
		w.logf("[wpsweep] state not saved: %v", serr)
	}
	sites, plugins := len(next.Installs), 0
	for _, in := range next.Installs {
		plugins += len(in.Plugins)
	}
	w.logf("[wpsweep] done in %s: %d account(s), %d site(s), %d plugin(s), %d finding(s) open, %d account(s) not read whole; slowest %s (%s)",
		r.finished.Sub(r.started).Round(time.Second), len(users), sites, plugins, len(next.Findings), len(next.Partial), slowUser, slowest.Round(time.Millisecond))
	if next.CodeError != "" {
		w.logf("[wpsweep] triggers, events and routines not all read: %s", next.CodeError)
	}
	for _, f := range next.Findings {
		if f.FirstSeen.Equal(r.finished) {
			w.logf("[wpsweep] found severity=%s account=%s %s", f.Severity, f.Account, f.Text)
		}
	}
	for _, f := range gone(base, next) {
		w.logf("[wpsweep] gone account=%s %s", f.Account, f.Text)
	}
	return nil
}

var (
	sharedMu sync.Mutex
	shared   *sweeper
)

// Enable starts the daemon's sweeper, or gives the running one a new hour.
func Enable(hour int) {
	if hour < 0 || hour > 23 {
		hour = DefaultHour
	}
	sharedMu.Lock()
	defer sharedMu.Unlock()
	if shared != nil {
		shared.mu.Lock()
		shared.hour = hour
		shared.mu.Unlock()
		return
	}
	shared = newSweeper(hour)
	go shared.run(tick)
}

// Shutdown stops the sweeper; a running sweep is dropped and starts again
// at the next chance. It waits up to shutdownWait: a home on a hung NFS
// mount can block a stat.
func Shutdown() {
	sharedMu.Lock()
	w := shared
	shared = nil
	sharedMu.Unlock()
	if w == nil {
		return
	}
	w.cancel()
	select {
	case <-w.ended:
	case <-time.After(shutdownWait):
		w.logf("[wpsweep] stopped without waiting for a read still running after %s", shutdownWait)
	}
}

var shutdownWait = 10 * time.Second

// RunNow starts a sweep now.
func RunNow() error {
	sharedMu.Lock()
	w := shared
	sharedMu.Unlock()
	if w == nil {
		return ErrOff
	}
	w.mu.RLock()
	running := w.running
	w.mu.RUnlock()
	if running {
		return ErrRunning
	}
	select {
	case w.kick <- struct{}{}:
		return nil
	default:
		return ErrRunning
	}
}

// View is what the API serves.
type View struct {
	Enabled bool
	Hour    int
	// Running, with how far it is.
	Running     bool
	StartedAt   time.Time
	Done, Total int
	// LastError is why the last sweep did not finish.
	LastError string
	// State is nil before the first sweep has finished.
	State *State
}

// Current returns the sweeper's state; Enabled=false when it does not run.
// The state is shared read-only data: never modify it.
func Current() View {
	sharedMu.Lock()
	w := shared
	sharedMu.Unlock()
	if w == nil {
		return View{}
	}
	w.mu.RLock()
	defer w.mu.RUnlock()
	v := View{Enabled: true, Hour: w.hour, Running: w.running, Done: w.done, Total: w.total, LastError: w.lastErr}
	if w.running {
		v.StartedAt = w.started
	}
	if w.state != nil && !w.state.FinishedAt.IsZero() {
		v.State = w.state
	}
	return v
}

// Summarize counts the state.
func (s *State) Summarize() Summary {
	out := Summary{Accounts: s.Accounts, Sites: len(s.Installs)}
	for _, in := range s.Installs {
		out.Admins += len(in.Admins)
		out.Plugins += len(in.Plugins)
		if in.AdminsAt.Before(s.FinishedAt) {
			out.SitesAdminsUnread++
		}
		if in.PluginsAt.Before(s.FinishedAt) {
			out.SitesPluginsUnread++
		}
	}
	for _, f := range s.Findings {
		if f.Severity == sevCritical {
			out.Critical++
		} else {
			out.Warning++
		}
	}
	return out
}

// CountPlugins lists every plugin of the node, the most used first.
func (s *State) CountPlugins() []PluginCount {
	by := map[string]*PluginCount{}
	for _, in := range s.Installs {
		for _, p := range in.Plugins {
			c := by[p.Slug]
			if c == nil {
				c = &PluginCount{Slug: p.Slug, Versions: map[string]int{}}
				by[p.Slug] = c
			}
			c.Sites++
			if p.Active != nil && *p.Active {
				c.Active++
			}
			c.Versions[orUnknown(p.Version)]++
		}
	}
	out := make([]PluginCount, 0, len(by))
	for _, c := range by {
		out = append(out, *c)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Sites != out[j].Sites {
			return out[i].Sites > out[j].Sites
		}
		return out[i].Slug < out[j].Slug
	})
	return out
}

// PluginRow is one site that holds a plugin.
type PluginRow struct {
	Account string `json:"account"`
	Path    string `json:"path"`
	SiteURL string `json:"siteurl,omitempty"`
	Plugin
}

// FindPlugin lists the sites that hold plugin slug, in a version below
// `below` when given. A plugin whose version could not be read is listed
// too: unknown is not "new enough".
func (s *State) FindPlugin(slug, below string) []PluginRow {
	var out []PluginRow
	for _, in := range s.Installs {
		i := slices.IndexFunc(in.Plugins, func(p Plugin) bool { return p.Slug == slug })
		if i < 0 {
			continue
		}
		p := in.Plugins[i]
		if below != "" && p.Version != "" && CompareVersions(p.Version, below) >= 0 {
			continue
		}
		out = append(out, PluginRow{Account: in.Account, Path: in.Path, SiteURL: in.SiteURL, Plugin: p})
	}
	return out
}
