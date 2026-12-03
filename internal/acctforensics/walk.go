package acctforensics

// walk.go — the bounded, symlink-blind filesystem side: find the WordPress
// installs under the account's home, then look inside each one.
//
// Every directory is opened relative to its parent's descriptor with
// O_NOFOLLOW and must be the inode the parent's listing stat'ed, so a
// directory the account swaps for a symlink while the scan runs is never
// entered (a path-based walk would follow it, as root, anywhere). Files are
// read the same way. Directories are listed in batches, so one huge
// directory cannot run past the time budget before the first check.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"cfm/internal/safefs"
)

// discoverMaxDepth: home/public_html/<addon>/<subdir>/<install> is deep
// enough for every layout seen on the fleet (addon domains, staging copies,
// oldsite/ leftovers).
const discoverMaxDepth = 5

const (
	// treeMaxDepth bounds a wp-admin/wp-includes/wp-content walk (one open
	// descriptor per level).
	treeMaxDepth = 40
	// dirBatch is how many names are read from a directory at a time.
	dirBatch = 512
	// maxInstalls bounds the installs one report carries.
	maxInstalls = 200
)

// homeSkip are top-level home entries that never hold a docroot (mail, logs,
// panel state, caches): skipping them keeps a mail-heavy account cheap.
var homeSkip = map[string]bool{
	"mail": true, "etc": true, "logs": true, "tmp": true, "ssl": true,
	"access-logs": true, ".cpanel": true, ".trash": true, ".cagefs": true,
	".cl.selector": true, ".softaculous": true, ".spamassassin": true,
	".htpasswds": true, ".cache": true, ".npm": true, ".local": true,
	".composer": true, "perl5": true, ".razor": true, ".subaccounts": true,
	"lscache": true, ".imunify_patch_id": true,
	// CloudLinux selector environments: links into /opt/alt by design.
	"virtualenv": true, "nodevenv": true, "rubyvenv": true,
}

// treeSkip are directory names never descended during discovery: the WP
// trees are walked per install, the rest are big and never hold a docroot.
var treeSkip = map[string]bool{
	"wp-content": true, "wp-includes": true, "wp-admin": true,
	"node_modules": true, ".git": true, ".svn": true,
}

// phpExt are the extensions a PHP handler may execute.
var phpExt = map[string]bool{
	".php": true, ".phtml": true, ".php3": true, ".php4": true, ".php5": true,
	".php7": true, ".php8": true, ".pht": true, ".phar": true,
}

func isPHP(name string) bool { return phpExt[strings.ToLower(filepath.Ext(name))] }

// iocNameExempt: a library's locale or vendored file can carry an incident
// name (Carbon ships Lang/sh.php, the Serbo-Croatian locale).
var iocNameExemptDirs = map[string]bool{"vendor": true, "lang": true, "languages": true, "locale": true, "locales": true, "i18n": true}

func iocNameExempt(path string) bool {
	for _, seg := range strings.Split(filepath.Dir(path), "/") {
		if iocNameExemptDirs[strings.ToLower(seg)] {
			return true
		}
	}
	return false
}

// iocNames are file and directory names seen in real incidents on the fleet
// (see docs/account-forensics.md for each source). A hit is a reason to look,
// not a verdict.
var (
	iocPluginDirs = map[string]string{
		"wp-file-manager": "file manager plugin used to read wp-config and drop shells (2026-11-17 orion and rigel cleanups; 2026-12-01 credential replay)",
	}
	iocPluginPrefixes = map[string]string{
		"wp-helper-": "ShellBot implant plugin (2026-12-01 credential replay)",
	}
	iocMuPluginRe = []struct {
		re  *regexp.Regexp
		why string
	}{
		{regexp.MustCompile(`^ea_.*\.php$`), "ShellBot mu-plugin implant (2026-12-01 credential replay)"},
		{regexp.MustCompile(`^it\.php$`), "re-written mu-plugin dropper (2026-11-26, orion)"},
	}
	iocFileNames = map[string]string{
		"sag.php": "webshell name (2026-11-17, rigel)",
		"sh.php":  "webshell name (2026-11-17, rigel)",
	}
	// cacheIOCDirs: PHP here is the WP Rocket CVE-2026-125812 drop (rocket_beacon).
	cacheIOCDirs = []string{"cache/background-css", "cache/fonts"}
)

// Install is one WordPress install.
type Install struct {
	Path      string    `json:"path"`
	rel       string    // under the home ("." for the home itself)
	WPVersion string    `json:"wp_version,omitempty"`
	Config    *WPConfig `json:"config"`
	DB        *DBReport `json:"db"`

	MuPlugins         []FileInfo `json:"mu_plugins"`
	MuPluginsChanged  []FileInfo `json:"mu_plugins_changed"`
	PHPInUploads      []FileInfo `json:"php_in_uploads"`
	PHPInUploadsCount int        `json:"php_in_uploads_count"`
	PHPInCacheIOC     []FileInfo `json:"php_in_cache_ioc"`
	ZeroBytePHP       []FileInfo `json:"zero_byte_php"`
	ZeroBytePHPCount  int        `json:"zero_byte_php_count"`
	IOCHits           []IOCHit   `json:"ioc_hits"`
	// CoreChanged: PHP under wp-admin/, wp-includes/ or the install root
	// changed in the window (a core update also shows here; compare WPVersion).
	CoreChanged      []FileInfo `json:"core_changed"`
	CoreChangedCount int        `json:"core_changed_count"`
	// RecentPHP: PHP under wp-content changed in the window, newest first,
	// with the count per component (plugins/<x>, themes/<x>, mu-plugins, ...).
	RecentPHP            []FileInfo     `json:"recent_php"`
	RecentPHPCount       int            `json:"recent_php_count"`
	RecentPHPByComponent map[string]int `json:"recent_php_by_component"`
}

// WPConfig is what was read from wp-config.php (as text).
type WPConfig struct {
	Path        string `json:"path,omitempty"`
	DBName      string `json:"db_name,omitempty"`
	DBHost      string `json:"db_host,omitempty"`
	TablePrefix string `json:"table_prefix,omitempty"`
	// Ambiguous: a value matched more than once with different literals
	// (a decoy in a string, a dead branch); the one PHP would use is taken.
	Ambiguous []string `json:"ambiguous,omitempty"`
	Error     string   `json:"error,omitempty"`
}

// IOCHit is a name match from the incident list.
type IOCHit struct {
	Path string `json:"path"`
	Why  string `json:"why"`
}

type walker struct {
	rep  *Report
	uid  int
	home string // every report path starts with it
	// inside are the paths a symlink target may point into without being a
	// finding (the home as passwd names it, and as resolved).
	inside   []string
	homefd   int
	since    time.Time
	deadline time.Time
	// deadlineWhy names the phase whose deadline is set (discovery gets a
	// share of the budget, so the installs' own checks always get the rest).
	deadlineWhy string
	// stop ends the current phase; hardStop (entries, cancel) ends the scan.
	stop, hardStop bool
	capped         bool // install limit reached: discovery stops
	max            int
	n              int
	// cuts: every reason truncate was given, in order, each once (the
	// report's reason dedupes by substring, so a phase's own reason can
	// hide behind an earlier one).
	cuts []string
	// stops counts every truncate (cuts dedupes, a stop count does not).
	stops int
	// statErr, when set, is told of a listed entry that could not be
	// stat'ed (walkDir skips it): a compare must not take it for absent.
	statErr  func(path, name string, err error)
	ctx      context.Context
	seenHt   map[string]bool
	seenLink map[string]bool
}

// truncate marks the report cut short; the first reason leads, later
// different ones are appended.
func (w *walker) truncate(why string) {
	w.stops++
	if !slices.Contains(w.cuts, why) {
		w.cuts = append(w.cuts, why)
	}
	w.rep.Truncated = true
	switch {
	case w.rep.TruncatedReason == "":
		w.rep.TruncatedReason = why
	case !strings.Contains(w.rep.TruncatedReason, why):
		w.rep.TruncatedReason += "; " + why
	}
}

// phase starts a walk phase with its own deadline (a hard stop carries over).
func (w *walker) phase(deadline time.Time, why string) {
	w.deadline, w.deadlineWhy, w.stop = deadline, why, w.hardStop
}

// step counts one entry and reports whether the walk must stop.
func (w *walker) step() bool {
	if w.stop {
		return true
	}
	w.n++
	if w.n > w.max {
		w.truncate("entry limit reached")
		w.stop, w.hardStop = true, true
		return true
	}
	if w.n%64 == 0 {
		if w.ctx.Err() != nil {
			w.truncate("request cancelled")
			w.stop, w.hardStop = true, true
			return true
		}
		if time.Now().After(w.deadline) {
			w.truncate(w.deadlineWhy)
			w.stop = true
			return true
		}
	}
	return false
}

func (w *walker) errf(format string, a ...any) {
	if len(w.rep.Errors) < 50 {
		w.rep.Errors = append(w.rep.Errors, fmt.Sprintf(format, a...))
	}
}

// dirent is one directory entry, stat'ed without following a symlink.
type dirent struct {
	name string
	path string
	st   unix.Stat_t
}

func (e *dirent) typ() uint32  { return e.st.Mode & unix.S_IFMT }
func (e *dirent) isDir() bool  { return e.typ() == unix.S_IFDIR }
func (e *dirent) isReg() bool  { return e.typ() == unix.S_IFREG }
func (e *dirent) isLink() bool { return e.typ() == unix.S_IFLNK }

func (e *dirent) info() FileInfo {
	return FileInfo{
		Path:  e.path,
		Size:  e.st.Size,
		Mtime: time.Unix(e.st.Mtim.Unix()).UTC(),
		Ctime: time.Unix(e.st.Ctim.Unix()).UTC(),
		UID:   int(e.st.Uid),
	}
}

func (w *walker) changed(fi FileInfo) bool {
	return fi.Mtime.After(w.since) || fi.Ctime.After(w.since)
}

const dirFlags = unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC | unix.O_NONBLOCK

var errChanged = errors.New("changed while the scan ran (not entered)")

// openDirAt opens name in dirfd as a directory, never through a symlink;
// with want set, the opened inode must be the one the listing stat'ed.
func openDirAt(dirfd int, name string, want *unix.Stat_t) (int, error) {
	fd, err := unix.Openat(dirfd, name, dirFlags, 0)
	if err != nil {
		return -1, err
	}
	if want != nil {
		var st unix.Stat_t
		if err := unix.Fstat(fd, &st); err != nil {
			unix.Close(fd)
			return -1, err
		}
		if st.Dev != want.Dev || st.Ino != want.Ino {
			unix.Close(fd)
			return -1, errChanged
		}
	}
	return fd, nil
}

// dupFD opens the directory fd names again: a new open file description,
// so listing it never moves another descriptor's read offset (a dup()
// shares it, and a second listing through either would read nothing).
func dupFD(fd int) (int, error) {
	return unix.Openat(fd, ".", dirFlags, 0)
}

// openBeneath opens the relative directory rel under dirfd one component at
// a time, none through a symlink (openat2's RESOLVE_NO_SYMLINKS is newer than
// the fleet's 4.18 kernels).
func openBeneath(dirfd int, rel string) (int, error) {
	cur := -1
	for _, c := range strings.Split(filepath.Clean(rel), "/") {
		if c == "" || c == "." {
			continue
		}
		if c == ".." {
			if cur >= 0 {
				unix.Close(cur)
			}
			return -1, fmt.Errorf("%s: leaves the directory", rel)
		}
		from := dirfd
		if cur >= 0 {
			from = cur
		}
		fd, err := unix.Openat(from, c, dirFlags, 0)
		if cur >= 0 {
			unix.Close(cur)
		}
		if err != nil {
			return -1, fmt.Errorf("%s: %w", rel, err)
		}
		cur = fd
	}
	if cur < 0 {
		return dupFD(dirfd)
	}
	return cur, nil
}

// statAt stats rel under dirfd without following a symlink anywhere on the way.
func statAt(dirfd int, rel string) (*unix.Stat_t, error) {
	dfd, err := openBeneath(dirfd, filepath.Dir(rel))
	if err != nil {
		return nil, err
	}
	defer unix.Close(dfd)
	var st unix.Stat_t
	if err := unix.Fstatat(dfd, filepath.Base(rel), &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return nil, err
	}
	return &st, nil
}

func regularAt(dirfd int, rel string) bool {
	st, err := statAt(dirfd, rel)
	return err == nil && st.Mode&unix.S_IFMT == unix.S_IFREG
}

// readFileAt reads the regular file rel under dirfd (no symlink on the way
// or at the end, no FIFO), at most max bytes, and returns its owner uid.
func readFileAt(dirfd int, rel string, max int64) ([]byte, int, error) {
	dfd, err := openBeneath(dirfd, filepath.Dir(rel))
	if err != nil {
		return nil, -1, err
	}
	defer unix.Close(dfd)
	fd, err := unix.Openat(dfd, filepath.Base(rel), unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, -1, fmt.Errorf("%s: %w", rel, err)
	}
	f := os.NewFile(uintptr(fd), rel)
	defer f.Close()
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return nil, -1, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return nil, -1, fmt.Errorf("%s: not a regular file", rel)
	}
	b, err := io.ReadAll(io.LimitReader(f, max))
	return b, int(st.Uid), err
}

func readlinkAt(dirfd int, name string) (string, error) {
	buf := make([]byte, 4096)
	n, err := unix.Readlinkat(dirfd, name, buf)
	if err != nil {
		return "", err
	}
	return string(buf[:n]), nil
}

// walkDir lists the directory open at fd (path names it in the report) in
// batches and calls visit for each entry with the parent's descriptor; visit
// returns whether to enter a directory. enter, when set, sees the opened
// child first and returns whether to list it. walkDir closes fd.
func (w *walker) walkDir(fd int, path string, depth int,
	visit func(pfd int, e *dirent, depth int) bool,
	enter func(fd int, e *dirent, depth int) bool) {
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	for {
		names, err := f.Readdirnames(dirBatch)
		sort.Strings(names)
		for _, name := range names {
			if w.step() {
				return
			}
			e := &dirent{name: name, path: path + "/" + name}
			if serr := unix.Fstatat(fd, name, &e.st, unix.AT_SYMLINK_NOFOLLOW); serr != nil {
				if serr != unix.ENOENT {
					w.errf("stat %s: %v", e.path, serr)
				}
				if w.statErr != nil {
					w.statErr(path, name, serr)
				}
				continue
			}
			if !visit(fd, e, depth+1) || !e.isDir() {
				continue
			}
			if depth+1 > treeMaxDepth {
				w.errf("%s: deeper than %d levels, not walked", e.path, treeMaxDepth)
				continue
			}
			cfd, oerr := openDirAt(fd, name, &e.st)
			if oerr != nil {
				w.errf("open %s: %v", e.path, oerr)
				continue
			}
			if enter != nil && !enter(cfd, e, depth+1) {
				unix.Close(cfd)
				continue
			}
			w.walkDir(cfd, e.path, depth+1, visit, enter)
			if w.stop {
				return
			}
		}
		if err != nil {
			if err != io.EOF {
				w.errf("list %s: %v", path, err)
			}
			return
		}
	}
}

// panelLink: the access-logs link cPanel puts in every home (to the
// account's domlogs) is not a finding.
func (w *walker) panelLink(e *dirent, target string) bool {
	return filepath.Dir(e.path) == w.home && e.name == "access-logs" &&
		strings.HasSuffix(filepath.Clean(target), "/domlogs/"+w.rep.User)
}

func (w *walker) insideHome(path, target string) bool {
	if target == "/dev/null" { // .bash_history -> /dev/null hardening
		return true
	}
	abs := target
	if !filepath.IsAbs(abs) {
		abs = filepath.Join(filepath.Dir(path), target)
	}
	abs = filepath.Clean(abs)
	for _, p := range w.inside {
		if abs == p || strings.HasPrefix(abs, p+"/") {
			return true
		}
	}
	return false
}

// common handles what every walk records: symlinks (never followed) and
// changed .htaccess files. It returns true when the entry is a symlink.
func (w *walker) common(pfd int, e *dirent) bool {
	if e.isLink() {
		if w.seenLink[e.path] {
			return true
		}
		w.seenLink[e.path] = true
		t, err := readlinkAt(pfd, e.name)
		if err == nil && !w.insideHome(e.path, t) && !w.panelLink(e, t) && len(w.rep.SymlinksOut) < listCap {
			w.rep.SymlinksOut = append(w.rep.SymlinksOut, Symlink{Path: e.path, Target: t})
		}
		return true
	}
	if e.isReg() && e.name == ".htaccess" && !w.seenHt[e.path] {
		w.seenHt[e.path] = true
		if fi := e.info(); w.changed(fi) && len(w.rep.HtaccessChanged) < listCap {
			w.rep.HtaccessChanged = append(w.rep.HtaccessChanged, fi)
		}
	}
	return false
}

// checkInstall records the directory open at fd when it holds a WordPress core.
func (w *walker) checkInstall(fd int, path string) {
	if !isInstallDir(fd) {
		return
	}
	if len(w.rep.Installs) >= maxInstalls {
		// Stops discovery only: the installs found still get every check.
		w.truncate(fmt.Sprintf("install limit (%d) reached", maxInstalls))
		w.capped = true
		return
	}
	rel := "."
	if path != w.home {
		rel = strings.TrimPrefix(path, w.home+"/")
	}
	w.rep.Installs = append(w.rep.Installs, &Install{Path: path, rel: rel})
}

// isInstallDir: the directory open at fd holds a WordPress core, or what
// is left of one whose files were swapped for symlinks (never followed,
// but such an install must not vanish from the scan).
func isInstallDir(fd int) bool {
	if regularAt(fd, "wp-includes/version.php") {
		return true
	}
	// Otherwise: a wp-includes in any form (a symlink is not followed) and
	// any of WordPress's bootstrap files in any form, so swapping them for
	// symlinks does not take the install out of the scan.
	var st unix.Stat_t
	if unix.Fstatat(fd, "wp-includes", &st, unix.AT_SYMLINK_NOFOLLOW) != nil {
		return false
	}
	for _, f := range []string{"wp-load.php", "wp-settings.php"} {
		if unix.Fstatat(fd, f, &st, unix.AT_SYMLINK_NOFOLLOW) == nil {
			return true
		}
	}
	_, err := statAt(fd, "wp-includes/version.php")
	return err == nil
}

// discover walks the home for directories that hold a WordPress core.
func (w *walker) discover() {
	fd, err := dupFD(w.homefd)
	if err != nil {
		w.errf("walk home: %v", err)
		return
	}
	w.checkInstall(fd, w.home)
	w.walkDir(fd, w.home, 0, func(pfd int, e *dirent, depth int) bool {
		if w.common(pfd, e) {
			return false
		}
		if !e.isDir() {
			if why, ok := iocFileNames[strings.ToLower(e.name)]; ok && e.isReg() && !iocNameExempt(e.path) && len(w.rep.IOCHits) < listCap {
				w.rep.IOCHits = append(w.rep.IOCHits, IOCHit{Path: e.path, Why: why})
			}
			return false
		}
		if depth == 1 && homeSkip[e.name] {
			return false
		}
		return !treeSkip[e.name]
	}, func(cfd int, e *dirent, depth int) bool {
		w.checkInstall(cfd, e.path)
		return depth < discoverMaxDepth && !w.capped && !w.stop
	})
}

var (
	wpVersionRe = regexp.MustCompile(`\$wp_version\s*=\s*['"]([^'"]{1,32})['"]`)
	defineRe    = regexp.MustCompile(`define\s*\(\s*['"](DB_NAME|DB_HOST)['"]\s*,\s*['"]([^'"]{0,128})['"]\s*\)`)
	prefixRe    = regexp.MustCompile(`\$table_prefix\s*=\s*['"]([^'"]{0,64})['"]`)
)

// stripPHPComments drops /* */, // and # comments outside string literals,
// so a commented-out define() from an old migration is not read and a
// comment marker inside a string (a URL, a password) cuts nothing.
func stripPHPComments(b []byte) []byte {
	out := make([]byte, 0, len(b))
	for i := 0; i < len(b); i++ {
		c := b[i]
		next := byte(0)
		if i+1 < len(b) {
			next = b[i+1]
		}
		switch {
		case c == '\'' || c == '"':
			j := i + 1
			for j < len(b) && b[j] != c {
				if b[j] == '\\' {
					j++
				}
				j++
			}
			if j >= len(b) {
				j = len(b) - 1
			}
			out = append(out, b[i:j+1]...)
			i = j
		case c == '/' && next == '*':
			end := bytes.Index(b[i+2:], []byte("*/"))
			if end < 0 {
				return out
			}
			out = append(out, ' ')
			i += 2 + end + 1
		case c == '/' && next == '/', c == '#' && next != '[':
			for i < len(b) && b[i] != '\n' {
				i++
			}
			if i < len(b) {
				out = append(out, '\n')
			}
		default:
			out = append(out, c)
		}
	}
	return out
}

// readSmall reads a regular file without following a symlink at path, at
// most max bytes, and returns its owner uid (root-owned paths only: the
// crontab spool).
func readSmall(path string, max int64) ([]byte, int, error) {
	f, err := safefs.OpenRegular(path)
	if err != nil {
		return nil, -1, err
	}
	defer f.Close()
	uid := -1
	if st, err := f.Stat(); err == nil {
		if s, ok := st.Sys().(*syscall.Stat_t); ok {
			uid = int(s.Uid)
		}
	}
	b, err := io.ReadAll(io.LimitReader(f, max))
	return b, uid, err
}

func (w *walker) scanInstall(in *Install) {
	in.MuPlugins, in.MuPluginsChanged, in.PHPInUploads, in.ZeroBytePHP = []FileInfo{}, []FileInfo{}, []FileInfo{}, []FileInfo{}
	in.PHPInCacheIOC, in.IOCHits, in.CoreChanged, in.RecentPHP = []FileInfo{}, []IOCHit{}, []FileInfo{}, []FileInfo{}
	in.RecentPHPByComponent = map[string]int{}
	ifd, err := openBeneath(w.homefd, in.rel)
	if err != nil {
		w.errf("open install %s: %v", in.Path, err)
		in.Config = &WPConfig{Error: "install directory could not be opened"}
		return
	}
	defer unix.Close(ifd)
	if b, _, err := readFileAt(ifd, "wp-includes/version.php", 64<<10); err == nil {
		if m := wpVersionRe.FindSubmatch(b); m != nil {
			in.WPVersion = string(m[1])
		}
	}
	in.Config = w.readConfig(ifd, in)
	// Newest 50 on every return path, a truncated walk included.
	defer func() {
		sort.Slice(in.RecentPHP, func(i, j int) bool { return newest(in.RecentPHP[i]).After(newest(in.RecentPHP[j])) })
		in.RecentPHP = capN(in.RecentPHP, 50)
	}()

	// The install root's own files (not subdirectories: those are other
	// sites or discovered separately).
	rfd, err := dupFD(ifd)
	if err != nil {
		w.errf("install %s: %v", in.Path, err)
		return
	}
	w.walkDir(rfd, in.Path, 0, func(pfd int, e *dirent, _ int) bool {
		if !w.common(pfd, e) && e.isReg() {
			w.checkFile(in, e, "root")
		}
		return false
	}, nil)
	for _, sub := range []string{"wp-admin", "wp-includes", "wp-content"} {
		if w.stop {
			return
		}
		var st unix.Stat_t
		if err := unix.Fstatat(ifd, sub, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR {
			continue
		}
		tfd, err := openDirAt(ifd, sub, &st)
		if err != nil {
			w.errf("open %s/%s: %v", in.Path, sub, err)
			continue
		}
		w.walkTree(in, tfd, sub)
	}
}

func newest(f FileInfo) time.Time {
	if f.Ctime.After(f.Mtime) {
		return f.Ctime
	}
	return f.Mtime
}

func capN[T any](in []T, n int) []T {
	if len(in) > n {
		return in[:n]
	}
	return in
}

func (w *walker) readConfig(ifd int, in *Install) *WPConfig {
	cfgFD, cfgPath := ifd, in.Path+"/wp-config.php"
	if !regularAt(ifd, "wp-config.php") {
		// WordPress (wp-load.php) also loads ../wp-config.php when that
		// parent has no wp-settings.php; never above the home.
		if in.rel == "." {
			return &WPConfig{Error: "no wp-config.php"}
		}
		pfd, err := openBeneath(w.homefd, filepath.Dir(in.rel))
		if err != nil {
			return &WPConfig{Error: "no wp-config.php"}
		}
		defer unix.Close(pfd)
		if _, err := statAt(pfd, "wp-settings.php"); err == nil || !regularAt(pfd, "wp-config.php") {
			return &WPConfig{Error: "no wp-config.php"}
		}
		cfgFD, cfgPath = pfd, filepath.Dir(in.Path)+"/wp-config.php"
	}
	c := &WPConfig{Path: cfgPath}
	b, uid, err := readFileAt(cfgFD, "wp-config.php", 256<<10)
	if err != nil {
		c.Error = "unreadable: " + err.Error()
		return c
	}
	if uid != w.uid {
		c.Error = "not owned by the account; not used"
		return c
	}
	b = stripPHPComments(b)
	// PHP keeps the first define() of a constant and the last assignment of
	// a variable. A literal can also sit in a string or a dead branch, so
	// more than one different value is reported, not silently picked.
	var names, hosts, prefixes []string
	for _, m := range defineRe.FindAllSubmatch(b, -1) {
		if string(m[1]) == "DB_NAME" {
			names = append(names, string(m[2]))
		} else {
			hosts = append(hosts, string(m[2]))
		}
	}
	for _, m := range prefixRe.FindAllSubmatch(b, -1) {
		prefixes = append(prefixes, string(m[1]))
	}
	if len(names) > 0 {
		c.DBName = names[0]
	}
	if len(hosts) > 0 {
		c.DBHost = hosts[0]
	}
	if len(prefixes) > 0 {
		c.TablePrefix = prefixes[len(prefixes)-1]
	}
	for _, v := range []struct {
		what, rule string
		vals       []string
	}{{"DB_NAME", "the first", names}, {"DB_HOST", "the first", hosts}, {"$table_prefix", "the last", prefixes}} {
		if d := distinct(v.vals); len(d) > 1 {
			c.Ambiguous = append(c.Ambiguous, fmt.Sprintf("%s has %d different literals (%s); %s is used, as PHP does", v.what, len(d), strings.Join(d, ", "), v.rule))
		}
	}
	if c.DBName == "" || c.TablePrefix == "" {
		c.Error = "DB_NAME or $table_prefix not found as a literal"
	}
	return c
}

func distinct(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// component names the wp-content part a path belongs to.
func component(rel string) string {
	parts := strings.Split(rel, "/")
	if len(parts) >= 3 && (parts[1] == "plugins" || parts[1] == "themes") {
		return parts[1] + "/" + parts[2]
	}
	if len(parts) >= 2 {
		return parts[1]
	}
	return rel
}

// walkTree walks one of the install's WordPress trees, open at fd (closed here).
func (w *walker) walkTree(in *Install, fd int, top string) {
	w.walkDir(fd, in.Path+"/"+top, 0, func(pfd int, e *dirent, _ int) bool {
		if w.common(pfd, e) {
			return false
		}
		if e.isDir() {
			if top == "wp-content" {
				parts := strings.Split(strings.TrimPrefix(e.path, in.Path+"/"), "/")
				if len(parts) == 3 && parts[1] == "plugins" {
					w.checkPluginDir(in, e.path, parts[2])
				}
			}
			return true
		}
		if e.isReg() {
			w.checkFile(in, e, top)
		}
		return false
	}, nil)
}

func (w *walker) checkPluginDir(in *Install, path, name string) {
	if why, ok := iocPluginDirs[name]; ok {
		in.IOCHits = append(in.IOCHits, IOCHit{Path: path, Why: why})
		return
	}
	for p, why := range iocPluginPrefixes {
		if strings.HasPrefix(name, p) {
			in.IOCHits = append(in.IOCHits, IOCHit{Path: path, Why: why})
			return
		}
	}
}

func (w *walker) checkFile(in *Install, e *dirent, top string) {
	name, path := e.name, e.path
	rel := strings.TrimPrefix(path, in.Path+"/")
	inMu := strings.HasPrefix(rel, "wp-content/mu-plugins/")
	if !isPHP(name) && !inMu {
		return
	}
	fi := e.info()

	if inMu {
		if len(in.MuPlugins) < listCap {
			in.MuPlugins = append(in.MuPlugins, fi)
		}
		// Kept apart from the capped listing, so a big mu-plugins tree
		// cannot push a changed implant out of the findings.
		if w.changed(fi) && len(in.MuPluginsChanged) < listCap {
			in.MuPluginsChanged = append(in.MuPluginsChanged, fi)
		}
		if filepath.Dir(rel) == "wp-content/mu-plugins" {
			for _, m := range iocMuPluginRe {
				if m.re.MatchString(name) {
					in.IOCHits = append(in.IOCHits, IOCHit{Path: path, Why: m.why})
				}
			}
		}
		if !isPHP(name) {
			return
		}
	}
	if why, ok := iocFileNames[strings.ToLower(name)]; ok && !iocNameExempt(path) {
		in.IOCHits = append(in.IOCHits, IOCHit{Path: path, Why: why})
	}
	if fi.Size == 0 {
		in.ZeroBytePHPCount++
		if len(in.ZeroBytePHP) < listCap {
			in.ZeroBytePHP = append(in.ZeroBytePHP, fi)
		}
	}
	if strings.HasPrefix(rel, "wp-content/uploads/") {
		// A plugin's "Silence is golden" index.php is not a finding.
		if !(name == "index.php" && fi.Size < 64) {
			in.PHPInUploadsCount++
			if len(in.PHPInUploads) < listCap {
				in.PHPInUploads = append(in.PHPInUploads, fi)
			}
		}
	}
	for _, c := range cacheIOCDirs {
		if strings.HasPrefix(rel, "wp-content/"+c+"/") && len(in.PHPInCacheIOC) < listCap {
			in.PHPInCacheIOC = append(in.PHPInCacheIOC, fi)
		}
	}
	if !w.changed(fi) {
		return
	}
	if top == "wp-content" {
		in.RecentPHPCount++
		in.RecentPHPByComponent[component(rel)]++
		if len(in.RecentPHP) < 2000 { // sorted and cut to 50 after the walk
			in.RecentPHP = append(in.RecentPHP, fi)
		}
		return
	}
	in.CoreChangedCount++
	if len(in.CoreChanged) < listCap {
		in.CoreChanged = append(in.CoreChanged, fi)
	}
}
