package acctforensics

// walk.go — the bounded, symlink-blind filesystem side: find the WordPress
// installs under the account's home, then look inside each one.

import (
	"context"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"syscall"
	"time"

	"cfm/internal/safefs"
)

// discoverMaxDepth: home/public_html/<addon>/<subdir>/<install> is deep
// enough for every layout seen on the fleet (addon domains, staging copies,
// oldsite/ leftovers).
const discoverMaxDepth = 5

// homeSkip are top-level home entries that never hold a docroot (mail, logs,
// panel state, caches): skipping them keeps a mail-heavy account cheap.
var homeSkip = map[string]bool{
	"mail": true, "etc": true, "logs": true, "tmp": true, "ssl": true,
	"access-logs": true, ".cpanel": true, ".trash": true, ".cagefs": true,
	".cl.selector": true, ".softaculous": true, ".spamassassin": true,
	".htpasswds": true, ".cache": true, ".npm": true, ".local": true,
	".composer": true, "perl5": true, ".razor": true, ".subaccounts": true,
	"lscache": true, ".imunify_patch_id": true,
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
	WPVersion string    `json:"wp_version,omitempty"`
	Config    *WPConfig `json:"config"`
	DB        *DBReport `json:"db"`

	MuPlugins         []FileInfo `json:"mu_plugins"`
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
	Error       string `json:"error,omitempty"`
}

// IOCHit is a name match from the incident list.
type IOCHit struct {
	Path string `json:"path"`
	Why  string `json:"why"`
}

type walker struct {
	rep      *Report
	uid      int
	home     string
	since    time.Time
	deadline time.Time
	max      int
	n        int
	ctx      context.Context
	seenHt   map[string]bool
	symCount int
}

// step counts one entry and reports whether the walk must stop.
func (w *walker) step() bool {
	if w.rep.Truncated {
		return true
	}
	w.n++
	if w.n > w.max {
		w.rep.Truncated, w.rep.TruncatedReason = true, "entry limit reached"
		return true
	}
	if w.n%256 == 0 {
		if w.ctx.Err() != nil {
			w.rep.Truncated, w.rep.TruncatedReason = true, "request cancelled"
			return true
		}
		if time.Now().After(w.deadline) {
			w.rep.Truncated, w.rep.TruncatedReason = true, "time budget spent"
			return true
		}
	}
	return false
}

func (w *walker) errf(format string, err error) {
	if len(w.rep.Errors) < 50 {
		w.rep.Errors = append(w.rep.Errors, strings.Replace(format, "%v", err.Error(), 1))
	}
}

func fileInfo(path string, fi fs.FileInfo) FileInfo {
	out := FileInfo{Path: path, Size: fi.Size(), Mtime: fi.ModTime().UTC(), UID: -1}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		out.Ctime = time.Unix(int64(st.Ctim.Sec), int64(st.Ctim.Nsec)).UTC()
		out.UID = int(st.Uid)
	}
	return out
}

func (w *walker) changed(fi FileInfo) bool {
	return fi.Mtime.After(w.since) || fi.Ctime.After(w.since)
}

// common handles what every walk records: symlinks (never followed) and
// changed .htaccess files. It returns true when the entry is a symlink.
func (w *walker) common(path string, d fs.DirEntry) bool {
	if d.Type()&fs.ModeSymlink != 0 {
		t, err := os.Readlink(path)
		if err == nil {
			abs := t
			if !filepath.IsAbs(abs) {
				abs = filepath.Join(filepath.Dir(path), t)
			}
			abs = filepath.Clean(abs)
			if abs != w.home && !strings.HasPrefix(abs, w.home+"/") {
				w.symCount++
				if len(w.rep.SymlinksOut) < listCap {
					w.rep.SymlinksOut = append(w.rep.SymlinksOut, Symlink{Path: path, Target: t})
				}
			}
		}
		return true
	}
	if d.Type().IsRegular() && d.Name() == ".htaccess" && !w.seenHt[path] {
		w.seenHt[path] = true
		if info, err := d.Info(); err == nil {
			if fi := fileInfo(path, info); w.changed(fi) && len(w.rep.HtaccessChanged) < listCap {
				w.rep.HtaccessChanged = append(w.rep.HtaccessChanged, fi)
			}
		}
	}
	return false
}

// discover walks the home for directories that hold a WordPress core.
func (w *walker) discover() {
	err := filepath.WalkDir(w.home, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			if path != w.home {
				w.errf("walk: %v", err)
				return nil
			}
			return err
		}
		if w.step() {
			return fs.SkipAll
		}
		if w.common(path, d) {
			return nil
		}
		if !d.IsDir() {
			if why, ok := iocFileNames[strings.ToLower(d.Name())]; ok && d.Type().IsRegular() && len(w.rep.IOCHits) < listCap {
				w.rep.IOCHits = append(w.rep.IOCHits, IOCHit{Path: path, Why: why})
			}
			return nil
		}
		rel, _ := filepath.Rel(w.home, path)
		depth := 0
		if rel != "." {
			depth = strings.Count(rel, "/") + 1
		}
		if depth == 1 && homeSkip[d.Name()] {
			return fs.SkipDir
		}
		if depth > 0 && treeSkip[d.Name()] {
			return fs.SkipDir
		}
		if isRegular(filepath.Join(path, "wp-includes", "version.php")) {
			w.rep.Installs = append(w.rep.Installs, &Install{Path: path})
		}
		if depth >= discoverMaxDepth {
			return fs.SkipDir
		}
		return nil
	})
	if err != nil {
		w.errf("walk home: %v", err)
	}
}

func isRegular(path string) bool {
	fi, err := os.Lstat(path)
	return err == nil && fi.Mode().IsRegular()
}

var (
	wpVersionRe = regexp.MustCompile(`\$wp_version\s*=\s*['"]([^'"]{1,32})['"]`)
	defineRe    = regexp.MustCompile(`define\s*\(\s*['"](DB_NAME|DB_HOST)['"]\s*,\s*['"]([^'"]{0,128})['"]\s*\)`)
	prefixRe    = regexp.MustCompile(`\$table_prefix\s*=\s*['"]([^'"]{0,64})['"]`)
)

var blockCommentRe = regexp.MustCompile(`(?s)/\*.*?\*/`)

// stripPHPComments drops /* */ blocks and whole-line // and # comments, so a
// commented-out define() from an old migration is not read. A trailing
// comment after code stays (cutting at // would cut URLs in strings).
func stripPHPComments(b []byte) []byte {
	b = blockCommentRe.ReplaceAll(b, nil)
	lines := strings.Split(string(b), "\n")
	out := lines[:0]
	for _, ln := range lines {
		t := strings.TrimSpace(ln)
		if strings.HasPrefix(t, "//") || strings.HasPrefix(t, "#") {
			continue
		}
		out = append(out, ln)
	}
	return []byte(strings.Join(out, "\n"))
}

// readSmall reads a regular file without following a symlink, at most max
// bytes, and returns its owner uid.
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
	if b, _, err := readSmall(filepath.Join(in.Path, "wp-includes", "version.php"), 64<<10); err == nil {
		if m := wpVersionRe.FindSubmatch(b); m != nil {
			in.WPVersion = string(m[1])
		}
	}
	in.Config = w.readConfig(in.Path)
	in.MuPlugins, in.PHPInUploads, in.ZeroBytePHP = []FileInfo{}, []FileInfo{}, []FileInfo{}
	in.PHPInCacheIOC, in.IOCHits, in.CoreChanged, in.RecentPHP = []FileInfo{}, []IOCHit{}, []FileInfo{}, []FileInfo{}
	in.RecentPHPByComponent = map[string]int{}
	// Newest 50 on every return path, a truncated walk included.
	defer func() {
		sort.Slice(in.RecentPHP, func(i, j int) bool { return newest(in.RecentPHP[i]).After(newest(in.RecentPHP[j])) })
		in.RecentPHP = capN(in.RecentPHP, 50)
	}()

	// The install root's own files (not subdirectories: those are other
	// sites or discovered separately).
	if ents, err := os.ReadDir(in.Path); err == nil {
		for _, d := range ents {
			if w.step() {
				return
			}
			p := filepath.Join(in.Path, d.Name())
			if w.common(p, d) || !d.Type().IsRegular() {
				continue
			}
			w.checkFile(in, p, d, "root")
		}
	}
	for _, sub := range []string{"wp-admin", "wp-includes", "wp-content"} {
		w.walkTree(in, filepath.Join(in.Path, sub), sub)
		if w.rep.Truncated {
			return
		}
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

func (w *walker) readConfig(dir string) *WPConfig {
	cfgPath := filepath.Join(dir, "wp-config.php")
	if !isRegular(cfgPath) {
		// WordPress also loads wp-config.php from the parent directory when
		// that parent is not an install itself.
		parent := filepath.Join(filepath.Dir(dir), "wp-config.php")
		if filepath.Dir(dir) != filepath.Dir(w.home) && isRegular(parent) &&
			!isRegular(filepath.Join(filepath.Dir(dir), "wp-includes", "version.php")) {
			cfgPath = parent
		} else {
			return &WPConfig{Error: "no wp-config.php"}
		}
	}
	c := &WPConfig{Path: cfgPath}
	b, uid, err := readSmall(cfgPath, 256<<10)
	if err != nil {
		c.Error = "unreadable: " + err.Error()
		return c
	}
	if uid != w.uid {
		c.Error = "not owned by the account; not used"
		return c
	}
	b = stripPHPComments(b)
	// PHP keeps the first define() of a constant, so the first live one wins.
	for _, m := range defineRe.FindAllSubmatch(b, -1) {
		switch string(m[1]) {
		case "DB_NAME":
			if c.DBName == "" {
				c.DBName = string(m[2])
			}
		case "DB_HOST":
			if c.DBHost == "" {
				c.DBHost = string(m[2])
			}
		}
	}
	if m := prefixRe.FindSubmatch(b); m != nil {
		c.TablePrefix = string(m[1])
	}
	if c.DBName == "" || c.TablePrefix == "" {
		c.Error = "DB_NAME or $table_prefix not found as a literal"
	}
	return c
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

func (w *walker) walkTree(in *Install, root, top string) {
	if fi, err := os.Lstat(root); err != nil || !fi.IsDir() {
		return
	}
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			w.errf("walk: %v", err)
			return nil
		}
		if w.step() {
			return fs.SkipAll
		}
		if w.common(path, d) {
			return nil
		}
		rel, _ := filepath.Rel(in.Path, path)
		if d.IsDir() {
			if top == "wp-content" {
				parts := strings.Split(rel, "/")
				if len(parts) == 3 && parts[1] == "plugins" {
					w.checkPluginDir(in, path, parts[2])
				}
			}
			return nil
		}
		if d.Type().IsRegular() {
			w.checkFile(in, path, d, top)
		}
		return nil
	})
	if err != nil {
		w.errf("walk: %v", err)
	}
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

func (w *walker) checkFile(in *Install, path string, d fs.DirEntry, top string) {
	name := d.Name()
	rel, _ := filepath.Rel(in.Path, path)
	inMu := strings.HasPrefix(rel, "wp-content/mu-plugins/")
	if !isPHP(name) && !inMu {
		return
	}
	info, err := d.Info()
	if err != nil {
		return
	}
	fi := fileInfo(path, info)

	if inMu {
		if len(in.MuPlugins) < listCap {
			in.MuPlugins = append(in.MuPlugins, fi)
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
	if why, ok := iocFileNames[strings.ToLower(name)]; ok {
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
