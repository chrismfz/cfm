// Package acctforensics is the read-only account triage behind the MCP
// `account_forensics` tool (docs/account-forensics.md): for one cPanel
// account it lists what a compromised WordPress leaves behind, so an operator
// (or an agent working for one) can answer "is this account owned, and
// where" in one call instead of a dozen hand-run finds and SQL queries.
//
// Rules this package keeps (they are why it exists in this shape):
//   - It never runs customer code. wp-config.php is read as text; nothing is
//     include()d, no wp-cli, no PHP binary.
//   - It never writes: no file, no row, no permission change. Cleanup is a
//     separate, operator-run step.
//   - It never follows a symlink. A symlink inside the account is reported
//     (one pointing out of the home is itself a finding), never walked; every
//     directory is opened relative to its parent without following one, so
//     a swap during the scan does not redirect it.
//   - A wp-config.php is used only when the account's uid owns it, and its
//     database only when the name carries the account's cPanel prefix, so a
//     planted config cannot point the scan at another tenant.
//   - Every walk and query is bounded (entries, time); a cut-short scan says
//     so in `truncated`, it never reads as clean.
package acctforensics

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os/user"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"cfm/internal/persistaudit"
)

// SchemaVersion is the report's wire version.
const SchemaVersion = "account.forensics.v1"

// Defaults and caps. The budget sits under cfm-web's 20 s node_call timeout
// (FleetMcpClient DEFAULT_TIMEOUT_MS), so a big account comes back partial
// and marked, not as a gateway timeout.
const (
	DefaultDays       = 14
	MaxDays           = 90
	DefaultBudget     = 12 * time.Second
	DefaultMaxEntries = 400000
	listCap           = 100 // per list in the report
)

// ErrInvalidUser / ErrUnknownUser / ErrNotAccount are the caller errors the
// endpoint maps to 400 / 404 / 400.
var (
	ErrInvalidUser = errors.New("invalid user name")
	ErrUnknownUser = errors.New("no such user")
	ErrNotAccount  = errors.New("not a hosting account")
)

var userRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]{0,31}$`)

// Scanner holds the host hooks; the zero value is usable on a real host
// except OpenDB (nil: the database part is skipped and says why).
type Scanner struct {
	// LookupUser resolves the account (default os/user.Lookup).
	LookupUser func(name string) (*user.User, error)
	// OpenDB opens a MySQL handle with read access to every account database
	// (the daemon's root credentials). The scanner closes it.
	OpenDB func(ctx context.Context) (*sql.DB, error)
	// SessionInit, when set, runs first on the one connection every query
	// uses (the endpoint makes it read-only). A dropped connection fails the
	// remaining queries; it is never silently replaced by a fresh session.
	SessionInit string
	// SessionLimits run next, best effort (errors ignored): the endpoint's
	// server-side statement timeouts, one per server dialect.
	SessionLimits []string
	// CPanelDBDir holds cPanel's per-account database maps (default
	// /var/cpanel/databases).
	CPanelDBDir string
	// CronDirs are searched for <user> (default RHEL then Debian spool).
	CronDirs []string
	// MinUID refuses system accounts (default 500; tests set 0).
	MinUID *int
	// Budget bounds the whole scan's file walking (default DefaultBudget).
	Budget time.Duration
	// MaxEntries bounds the directory entries visited (default DefaultMaxEntries).
	MaxEntries int
	// ChecksumSource gives wordpress.org's published checksums (wp_checksums);
	// nil leaves every set unverified, and says so.
	ChecksumSource ChecksumSource
	// ChecksumBudget bounds a wp_checksums call (default DefaultChecksumBudget).
	ChecksumBudget time.Duration
	// Now is the clock (default time.Now).
	Now func() time.Time
	// Persistence reads the daemon's persistence audit (the endpoint sets
	// persistaudit.Current); nil leaves the report's persistence out.
	Persistence func() persistaudit.View
	// DBBudget bounds one account's database reads (default dbBudget).
	DBBudget time.Duration
	// sweep: the caller is SweepAccount (sweep.go): no snippet reads, and
	// no per-account read of the code stored in the databases.
	sweep bool
}

// Options is one scan request.
type Options struct {
	User string
	Days int
}

// Report is the tool's answer.
type Report struct {
	SchemaVersion string    `json:"schema_version"`
	GeneratedAt   time.Time `json:"generated_at"`
	User          string    `json:"user"`
	UID           int       `json:"uid"`
	Home          string    `json:"home"`
	// HomeResolved: the directory walked when Home is a symlink (report
	// paths start with it).
	HomeResolved string    `json:"home_resolved,omitempty"`
	WindowDays   int       `json:"window_days"`
	Since        time.Time `json:"since"`
	// Findings is the triage list, worst first. Empty with Truncated=false
	// means nothing this scan looks for was found; it is not a clean bill.
	Findings []Finding  `json:"findings"`
	Installs []*Install `json:"installs"`
	// HtaccessChanged: .htaccess files changed (mtime or ctime) in the window.
	HtaccessChanged []FileInfo `json:"htaccess_changed"`
	// Symlinks that point outside the account's home.
	SymlinksOut []Symlink `json:"symlinks_out_of_home"`
	// IOCHits are incident file names found outside any WordPress install
	// (an install's own hits are on the install).
	IOCHits []IOCHit `json:"ioc_hits_outside_installs"`
	// DBCode: triggers, events and routines in the account's databases that
	// touch WordPress users, or sit on a WordPress table (dbcode.go).
	// DBCodeError: they could not be read; unknown, not clean.
	DBCode      []DBCode `json:"db_code"`
	DBCodeError string   `json:"db_code_error,omitempty"`
	Crontab     *Crontab `json:"crontab"`
	// Persistence is the account in the persistence audit: its SSH keys
	// and the key / cron changes of the window (null when not wired).
	Persistence *Persistence `json:"persistence"`
	Truncated   bool         `json:"truncated"`
	// TruncatedReason says which bound cut the walk short.
	TruncatedReason string   `json:"truncated_reason,omitempty"`
	EntriesVisited  int      `json:"entries_visited"`
	Errors          []string `json:"errors,omitempty"`
	Notes           []string `json:"notes,omitempty"`
}

// Finding is one triage line.
type Finding struct {
	Severity string `json:"severity"` // high | medium | info
	Kind     string `json:"kind"`
	Install  string `json:"install,omitempty"`
	Detail   string `json:"detail"`
}

// FileInfo is a file the report points at.
type FileInfo struct {
	Path  string    `json:"path"`
	Size  int64     `json:"size"`
	Mtime time.Time `json:"mtime"`
	Ctime time.Time `json:"ctime"`
	UID   int       `json:"uid"`
}

// Symlink is a link found in the account (never followed).
type Symlink struct {
	Path   string `json:"path"`
	Target string `json:"target"`
}

// Crontab is the account's crontab, comment lines dropped.
type Crontab struct {
	Path       string   `json:"path,omitempty"`
	Found      bool     `json:"found"`
	Error      string   `json:"error,omitempty"`
	Lines      []string `json:"lines,omitempty"`
	Suspicious []string `json:"suspicious,omitempty"`
}

func (s *Scanner) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *Scanner) minUID() int {
	if s.MinUID != nil {
		return *s.MinUID
	}
	return 500
}

// account is a resolved, opened hosting account.
type account struct {
	name     string
	uid      int
	home     string // as passwd names it
	walkHome string // the directory walked (resolved when home is a symlink)
	homefd   int
	inside   []string
}

func (a *account) close() { unix.Close(a.homefd) }

// openAccount validates the name, resolves the account and opens its home.
func (s *Scanner) openAccount(rawName string) (*account, error) {
	name := strings.TrimSpace(rawName)
	if !userRe.MatchString(name) {
		return nil, ErrInvalidUser
	}
	lookup := s.LookupUser
	if lookup == nil {
		lookup = user.Lookup
	}
	u, err := lookup(name)
	if err != nil {
		return nil, fmt.Errorf("%w: %s", ErrUnknownUser, name)
	}
	uid, err := strconv.Atoi(u.Uid)
	if err != nil || uid < s.minUID() {
		return nil, fmt.Errorf("%w: %s (uid %s)", ErrNotAccount, name, u.Uid)
	}
	home := filepath.Clean(u.HomeDir)
	if !filepath.IsAbs(home) || home == "/" || filepath.Base(home) != name {
		return nil, fmt.Errorf("%w: %s (home %q)", ErrNotAccount, name, u.HomeDir)
	}
	// A moved account's home can be a symlink (/home/x -> /home2/x): walk
	// what it points to, but only a directory the account owns, never read
	// an unwalked home as a clean one.
	walkHome := home
	var hst unix.Stat_t
	if err := unix.Lstat(home, &hst); err != nil {
		return nil, fmt.Errorf("%w: %s (home %s: %v)", ErrNotAccount, name, home, err)
	}
	if hst.Mode&unix.S_IFMT == unix.S_IFLNK {
		real, err := filepath.EvalSymlinks(home)
		if err != nil {
			return nil, fmt.Errorf("%w: %s (home %s: %v)", ErrNotAccount, name, home, err)
		}
		if err := unix.Stat(real, &hst); err != nil || int(hst.Uid) != uid {
			return nil, fmt.Errorf("%w: %s (home %s resolves to %s, which the account does not own)", ErrNotAccount, name, home, real)
		}
		walkHome = real
	}
	homefd, err := unix.Open(walkHome, dirFlags, 0)
	if err != nil {
		return nil, fmt.Errorf("%w: %s (home %s: %v)", ErrNotAccount, name, walkHome, err)
	}
	inside := []string{home}
	if walkHome != home {
		inside = append(inside, walkHome)
	}
	if real, err := filepath.EvalSymlinks(home); err == nil && real != home && real != walkHome {
		inside = append(inside, real)
	}
	return &account{name: name, uid: uid, home: home, walkHome: walkHome, homefd: homefd, inside: inside}, nil
}

// Scan runs the triage for one account.
func (s *Scanner) Scan(ctx context.Context, opt Options) (*Report, error) {
	acct, err := s.openAccount(opt.User)
	if err != nil {
		return nil, err
	}
	defer acct.close()
	name, uid, home, walkHome, homefd, inside := acct.name, acct.uid, acct.home, acct.walkHome, acct.homefd, acct.inside

	days := opt.Days
	if days <= 0 {
		days = DefaultDays
	}
	if days > MaxDays {
		days = MaxDays
	}
	now := s.now().UTC()
	rep := &Report{
		SchemaVersion:   SchemaVersion,
		GeneratedAt:     now,
		User:            name,
		UID:             uid,
		Home:            home,
		WindowDays:      days,
		Since:           now.Add(-time.Duration(days) * 24 * time.Hour),
		Findings:        []Finding{},
		Installs:        []*Install{},
		HtaccessChanged: []FileInfo{},
		SymlinksOut:     []Symlink{},
		IOCHits:         []IOCHit{},
		DBCode:          []DBCode{},
	}

	budget := s.Budget
	if budget <= 0 {
		budget = DefaultBudget
	}
	maxEntries := s.MaxEntries
	if maxEntries <= 0 {
		maxEntries = DefaultMaxEntries
	}
	if walkHome != home {
		rep.HomeResolved = walkHome
	}
	w := &walker{
		rep:      rep,
		uid:      uid,
		home:     walkHome,
		inside:   inside,
		homefd:   homefd,
		seenLink: map[string]bool{},
		since:    rep.Since,
		max:      maxEntries,
		ctx:      ctx,
		seenHt:   map[string]bool{},
	}

	// Discovery gets 40 % of the budget, so an account with a huge docroot
	// still gets its installs checked with the rest.
	start := time.Now()
	w.phase(start.Add(budget*4/10), "time budget spent (discovery)")
	w.discover()
	w.phase(start.Add(budget), "time budget spent")
	for _, in := range rep.Installs {
		w.scanInstall(in)
	}
	rep.Crontab = s.readCrontab(name, rep)
	rep.Persistence = s.readPersistence(name, home, rep)

	s.scanDatabases(ctx, rep)

	addFileFindings(rep)
	addPersistenceFindings(rep)
	sortFindings(rep.Findings)
	rep.EntriesVisited = w.n
	if rep.Truncated {
		rep.Findings = append([]Finding{{
			Severity: "info", Kind: "scan_truncated",
			Detail: "the scan stopped early (" + rep.TruncatedReason + "); missing results are not evidence of a clean account",
		}}, rep.Findings...)
	}
	return rep, nil
}

var sevRank = map[string]int{"high": 0, "medium": 1, "info": 2}

func sortFindings(f []Finding) {
	sort.SliceStable(f, func(i, j int) bool { return sevRank[f[i].Severity] < sevRank[f[j].Severity] })
}

func capList[T any](in []T) []T {
	if len(in) > listCap {
		return in[:listCap]
	}
	return in
}
