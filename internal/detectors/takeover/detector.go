// Package takeover is the account_takeover detector: a login from a country
// that login was never used from, and what a thief does next
// (docs/account-takeover.md):
//
//   - cPanel: a session followed within a short window by a PHP upload, a
//     mailbox password change, a mailbox, FTP account, SSH key or cron job
//     added, or a terminal;
//   - ssh: a password, or a key never seen on that login;
//   - FTP: an executable file uploaded.
//
// ssh and FTP work on any host; cPanel's part runs where its access_log is.
// The logins come from internal/logins, reported by the readers that
// already parse those logs (ssh_auth, ftpd, mailtraffic).
//
// It is SHADOW only: a finding is a detection_history event and a notifier
// alert, never a block. The detector sends no core.Alert, so the section's
// BLOCK policy never applies to it.
//
// The sinks follow persistaudit's shape: the daemon registers them
// (SetHistorySink with the webdetector's history store, SetNotifySink in
// main), so a test never writes a live store or mails anyone.
package takeover

import (
	"context"
	"io"
	"os"
	"sync"
	"time"

	core "cfm/internal/detectors/core"
	"cfm/internal/logging"
	"cfm/internal/logins"
)

// AlertKind / AlertSection: the notifier kind (category ACCOUNT in the alert
// log) and the section a notify.conf override names to mute or route it.
const (
	AlertKind    = "ACCOUNT/TAKEOVER"
	AlertSection = "account_takeover"
)

// HistorySink writes one detection_history event; false when it was not
// written (retried at the next run).
type HistorySink func(typ, severity, key, message string, when time.Time) bool

// NotifySink hands a finding to the notifier.
type NotifySink func(Finding)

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

// deliver publishes one finding: the daemon log always, the notifier once,
// the history row until it is written. With no history sink (the
// webdetector off) the finding counts as delivered: there is nowhere to
// retry to.
func deliver(f Finding) bool {
	hs, ns := sinks()
	if !f.Retry {
		logging.Logf("[account_takeover] %s %s", f.Severity, f.Message)
		if ns != nil {
			ns(f)
		}
	}
	if hs == nil {
		return true
	}
	return hs(Type, f.Severity, f.Key, f.Message, f.When)
}

// DetectorConfig is the [account_takeover] section.
type DetectorConfig struct {
	Every        time.Duration
	AccessLog    string // cPanel's access_log ("" or absent = no cPanel here)
	SessionLog   string // cPanel's session_log ("" = not read)
	BodyFactsLog string // cfm-edge's body facts ("" = not read)
	// ArchiveDir holds cPanel's monthly access_log archives
	// (access_log-MM-YYYY.gz); the first run reads those within HISTORY_DAYS
	// to build the history ("" = not read).
	ArchiveDir string
	SaveEvery  time.Duration
	// MaxLinesPerRun bounds one run's reading (the first run reads the whole
	// access_log to build the history).
	MaxLinesPerRun int
	Engine         Config
}

// Detector is the core.PeriodicDetector.
type Detector struct {
	name string
	cfg  DetectorConfig

	mu       sync.Mutex
	eng      *Engine
	hist     *history
	access   *core.FileTailer
	sess     *core.FileTailer
	body     *core.FileTailer
	loaded   bool
	cpanel   bool // cPanel's access_log is here
	lastSave time.Time
	// seeding: the history is being built (archives, then the access_log
	// from its start); nothing is saved until it is, so a restart midway
	// starts over rather than keep half a history
	seeding  bool
	archives []string // still to read, oldest first
	arch     *archiveReader
}

// New builds the detector. It touches no file: the store is read at the
// first run.
func New(cfg DetectorConfig) *Detector {
	if cfg.Every <= 0 {
		cfg.Every = 10 * time.Second
	}
	if cfg.SaveEvery <= 0 {
		cfg.SaveEvery = 5 * time.Minute
	}
	if cfg.MaxLinesPerRun <= 0 {
		cfg.MaxLinesPerRun = 200000
	}
	return &Detector{cfg: cfg}
}

func (d *Detector) SetName(n string) { d.name = n }

func (d *Detector) Name() string {
	if d.name != "" {
		return d.name
	}
	return "account_takeover"
}

func (d *Detector) Every() time.Duration { return d.cfg.Every }

// load reads the store and opens the logs at their saved positions. With no
// store, the access_log is read from its start to build the history (learn
// only: nothing before now is judged), the other logs from their end.
func (d *Detector) load(now time.Time) {
	h, ok := loadHistory(HistoryPath, now)
	d.hist = h
	judgeFrom := now // building the history: what came before only teaches
	if ok {
		// the logs go on where the store left off, and so do its open
		// sessions: all of it is judged, however long the daemon was down
		judgeFrom = time.Time{}
	}
	// the logs' times are whole seconds
	d.eng = newEngine(d.cfg.Engine, h, judgeFrom.Truncate(time.Second))
	d.eng.geo, d.eng.gateway, d.eng.self, d.eng.ownersOf = defaultGeo, defaultGateway, core.IsSelfIP, defaultOwners
	d.eng.hijacked = defaultHijacked
	d.eng.publish = deliver
	d.eng.resume()
	d.cpanel = false
	if _, err := os.Stat(d.cfg.AccessLog); err == nil {
		d.cpanel = true
		d.access = d.tailer(d.cfg.AccessLog, !ok)
		d.sess = d.tailer(d.cfg.SessionLog, false)
		d.body = d.tailer(d.cfg.BodyFactsLog, false)
	}
	d.seeding = !ok && d.cpanel
	if d.seeding {
		d.archives = archivesWithin(d.cfg.ArchiveDir, now, d.eng.cfg.HistoryDays)
	}
	d.lastSave = now
	d.loaded = true
	switch {
	case ok:
		logging.Logf("[account_takeover] history of %d accounts since %s", len(h.Accounts), h.Since.UTC().Format(time.RFC3339))
	case !d.cpanel:
		logging.Logf("[account_takeover] no history yet and no cPanel here: learning from the ssh and FTP logins")
	default:
		logging.Logf("[account_takeover] no history yet: reading %d archive(s) of %s and %s from its start to build it (learn only)",
			len(d.archives), d.cfg.ArchiveDir, d.cfg.AccessLog)
	}
}

func (d *Detector) tailer(path string, fromStart bool) *core.FileTailer {
	if path == "" {
		return nil
	}
	t := core.NewFileTailer(path)
	if p, ok := d.hist.Pos[path]; ok {
		t.ApplyResume(p.Inode, p.Offset)
	} else if fromStart {
		t.StartAtEnd = false
	}
	return t
}

// RunOnce reads what the logs gained, judges, and saves the store when due.
// It never sends an alert on out.
func (d *Detector) RunOnce(ctx context.Context, _ chan<- core.Alert) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	now := time.Now()
	if !d.loaded {
		d.load(now)
	}
	saveNow := false
	// the reported logins wait until the history is built: judged against
	// half of it, a usual place would look new
	if !d.seeding {
		if evs, lost := logins.Take(); len(evs) > 0 {
			if lost > 0 {
				logging.Logf("[account_takeover] %d logins were lost before they were read (more than the feed holds)", lost)
			}
			d.eng.OnLogins(evs)
		}
	}
	budget := d.cfg.MaxLinesPerRun
	budget -= d.read(ctx, d.sess, budget, d.eng.OnSessionLine)
	budget -= d.read(ctx, d.body, budget, d.eng.OnBodyLine)
	if len(d.archives) > 0 {
		d.readArchive(ctx, budget)
	} else {
		n := d.read(ctx, d.access, budget, d.eng.OnAccessLine)
		if d.seeding && n < budget && ctx.Err() == nil {
			d.seeding = false
			d.eng.seedSkip = map[string]bool{}
			logging.Logf("[account_takeover] history built: %d accounts", len(d.hist.Accounts))
			saveNow = true
		}
	}
	d.eng.Tick(now)
	// the positions move on every run: save every SaveEvery, and at once
	// when a restart would lose or repeat something (a publish, a session
	// from a new place)
	if saveNow || (!d.seeding && (now.Sub(d.lastSave) >= d.cfg.SaveEvery || d.eng.unsaved)) {
		d.save(now)
	}
	return nil
}

// read feeds up to max lines of one log to fn and returns how many it read.
func (d *Detector) read(ctx context.Context, t *core.FileTailer, max int, fn func(string)) int {
	if t == nil || max <= 0 {
		return 0
	}
	if err := t.Open(); err != nil {
		return 0
	}
	n := 0
	for n < max && ctx.Err() == nil {
		line, err := t.ReadNext(ctx)
		if err == io.EOF || err != nil {
			break
		}
		n++
		if line != "" {
			fn(line)
		}
	}
	return n
}

func (d *Detector) save(now time.Time) {
	for _, t := range []*core.FileTailer{d.access, d.sess, d.body} {
		if t == nil {
			continue
		}
		off, ino, _ := t.Position()
		if ino != 0 {
			d.hist.Pos[t.Path] = filePos{Inode: ino, Offset: off}
		}
	}
	d.eng.snapshot()
	if err := d.hist.save(HistoryPath, now); err != nil {
		logging.Logf("[account_takeover] save %s: %v", HistoryPath, err)
		return
	}
	d.eng.unsaved = false
	d.lastSave = now
}

// Shutdown saves the store and closes the logs.
func (d *Detector) Shutdown() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.loaded {
		return nil
	}
	if !d.seeding {
		d.save(time.Now())
	}
	if d.arch != nil {
		d.arch.close()
		d.arch = nil
	}
	for _, t := range []*core.FileTailer{d.access, d.sess, d.body} {
		if t != nil {
			_ = t.Shutdown()
		}
	}
	return nil
}
