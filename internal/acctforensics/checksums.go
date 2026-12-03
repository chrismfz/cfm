package acctforensics

// checksums.go — file integrity of WordPress core and wordpress.org plugins
// against the checksums wordpress.org publishes for each release (the MCP
// `wp_checksums` tool; docs/account-forensics.md). The strongest "was this
// file changed" signal for WordPress: an implant keeps a plugin's name and
// its mtime, not its md5.
//
// Same rules as the triage: the account's files are read through
// descriptors, never through a symlink, never executed; nothing in the
// account is written. The only write is the checksum cache (root-owned,
// outside every home).

import (
	"bytes"
	"context"
	"crypto/md5"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// ChecksumSchemaVersion is the wp_checksums report's wire version.
const ChecksumSchemaVersion = "account.wp_checksums.v1"

const (
	// DefaultChecksumBudget keeps the call under cfm-web's 20 s node_call,
	// fetches included.
	DefaultChecksumBudget = 15 * time.Second
	// maxHashSize: a bigger file is listed in not_hashed, never read whole.
	// maxHashSize: WordPress 7.1's vips worker.min.js is 13 MB.
	maxHashSize = 32 << 20
	// maxPluginsPerInstall bounds one install's plugin checks.
	maxPluginsPerInstall = 150
	// maxStubRead: an extra PHP file up to this size is read to tell a stub
	// (no PHP code: "Silence is golden", a plugin's directory guard) from code.
	maxStubRead = 64 << 10
	// maxStubText: a stub prints at most this much text (more could be a
	// phishing page).
	maxStubText = 256
	// updateCorePath lists the files past releases shipped and an update
	// deletes ($_old_files); a leftover one is not an implant by its name.
	updateCorePath = "wp-admin/includes/update-core.php"
)

// ErrNoInstall: the install the caller named is not one the scan found.
var ErrNoInstall = errors.New("no WordPress install at that path")

// ChecksumSource gives the checksums published for a release: file path
// (relative to the core root or the plugin directory) to the md5 values
// accepted for it. A nil map with a nil error means none is published (a
// premium plugin, a development build); an error means it is not known.
type ChecksumSource interface {
	Core(ctx context.Context, version, locale string) (map[string][]string, error)
	Plugin(ctx context.Context, slug, version string) (map[string][]string, error)
}

// PluginDirectory is an optional ChecksumSource capability: whether a slug
// is a wordpress.org plugin at all. A known slug whose installed version
// has no checksums is then a finding (a changed Version header dodges the
// check), not just "unverified".
type PluginDirectory interface {
	PluginKnown(ctx context.Context, slug string) (bool, error)
}

// ThemeSource is an optional ChecksumSource capability: the files of a
// wordpress.org theme release (nil when there is none), so a bundled
// theme updated since the core release is compared against its own.
type ThemeSource interface {
	Theme(ctx context.Context, slug, version string) (map[string][]string, error)
}

// ChecksumOptions is one wp_checksums request.
type ChecksumOptions struct {
	User string
	// Install limits the check to one install (its path, absolute or
	// relative to the home); empty checks every install found.
	Install string
	// NoPlugins skips the plugins (core only).
	NoPlugins bool
}

// ChecksumReport is the wp_checksums answer.
type ChecksumReport struct {
	SchemaVersion string    `json:"schema_version"`
	GeneratedAt   time.Time `json:"generated_at"`
	User          string    `json:"user"`
	Home          string    `json:"home"`
	HomeResolved  string    `json:"home_resolved,omitempty"`
	// Findings is the triage list, worst first. A file not compared (no
	// published checksums, a fetch failure, the budget) is not a clean one.
	Findings        []Finding           `json:"findings"`
	Installs        []*InstallChecksums `json:"installs"`
	Truncated       bool                `json:"truncated"`
	TruncatedReason string              `json:"truncated_reason,omitempty"`
	FilesHashed     int                 `json:"files_hashed"`
	Errors          []string            `json:"errors,omitempty"`
	Notes           []string            `json:"notes,omitempty"`
	// checkWhy: why the check phase (not discovery) stopped; checkCut: it
	// did stop.
	checkWhy string
	checkCut bool
}

// InstallChecksums is one install's integrity check.
type InstallChecksums struct {
	Path      string         `json:"path"`
	WPVersion string         `json:"wp_version,omitempty"`
	Locale    string         `json:"locale,omitempty"`
	Core      *SetCheck      `json:"core"`
	Plugins   []*PluginCheck `json:"plugins"`
	// PluginsUnverified are the plugins with no published checksums.
	PluginsUnverified []string `json:"plugins_unverified"`
	// overCap: plugins left over the per-install cap.
	overCap int
	// pluginsNotReached: the check stopped before the plugins.
	pluginsNotReached bool
	// PluginsDir: why the plugins directory was not walked (a symlink, not a
	// directory); empty when it was, or there is none.
	PluginsDir string `json:"plugins_dir_not_compared,omitempty"`
	// Themes: the themes the release bundles (wp-content/themes/<name>/),
	// compared against the core set when the copy is the bundled one.
	Themes []*ThemeCheck `json:"themes,omitempty"`
}

// ThemeCheck is one bundled theme directory.
type ThemeCheck struct {
	Name string `json:"name"`
	SetCheck
}

// SetCheck is one file set (core, or a plugin) against its checksums.
type SetCheck struct {
	// Unverified says why nothing was compared; the rest is then empty.
	Unverified string `json:"unverified,omitempty"`
	// Source names the checksum set used (e.g. "WordPress 6.5.2 el").
	Source  string `json:"source,omitempty"`
	Checked int    `json:"checked"`
	// Modified: files whose md5 is not the release's (code: php/js).
	Modified      []string `json:"modified"`
	ModifiedCount int      `json:"modified_count"`
	// ModifiedOther: other files that differ (css, txt, images, ...).
	ModifiedOther      []string `json:"modified_other"`
	ModifiedOtherCount int      `json:"modified_other_count"`
	// ExtraPHP: PHP files the release does not have (for core: in
	// wp-admin/ and wp-includes/; the install root's are ExtraPHPRoot).
	ExtraPHP      []string `json:"extra_php"`
	ExtraPHPCount int      `json:"extra_php_count"`
	// ExtraPHPRoot: core only, PHP files at the install root that are not
	// WordPress's (another app, or a dropper). Counted apart so a crowd of
	// them never pushes a core-tree file out of the list.
	ExtraPHPRoot      []string `json:"extra_php_root,omitempty"`
	ExtraPHPRootCount int      `json:"extra_php_root_count,omitempty"`
	// ExtraStub: extra PHP files with no PHP code in them (a directory
	// guard such as "Silence is golden"); ExtraKnown: extra files a known
	// plugin writes, matched by their whole content (wordfence-waf.php).
	ExtraStub      []string `json:"extra_stub,omitempty"`
	ExtraStubCount int      `json:"extra_stub_count,omitempty"`
	ExtraKnown     []string `json:"extra_known,omitempty"`
	// ExtraConfig: core only, a .htaccess / .user.ini / php.ini in
	// wp-admin/ or wp-includes/ (can make a file run as PHP, or prepend
	// one; also what cPanel's Directory Privacy writes).
	ExtraConfig []string `json:"extra_config,omitempty"`
	// ExtraJS: .js files the release does not have (core: in the two
	// trees only); they run in visitors' browsers.
	ExtraJS      []string `json:"extra_js,omitempty"`
	ExtraJSCount int      `json:"extra_js_count,omitempty"`
	// theme: a bundled theme's set, whose block templates (.html) are code.
	theme bool
	// notBundled: a theme whose style.css is not the release's (why); its
	// files are compared all the same.
	notBundled string
	// OldFiles: extra core PHP files a past release shipped (listed in the
	// verified update-core.php) and not changed since the install's
	// version.php, which an update failed to delete. A newer one is an
	// ExtraPHP like any other.
	OldFiles      []string `json:"old_files,omitempty"`
	OldFilesCount int      `json:"old_files_count,omitempty"`
	// Missing counts the release's files not found in a directory that was
	// listed (absent: they cannot run).
	Missing int `json:"missing"`
	// Hidden: release code files under a directory of the release that is
	// a symlink, not a directory, or was not entered: not compared, and
	// whatever stands there may run (an include follows a symlink).
	Hidden      []string `json:"hidden,omitempty"`
	HiddenCount int      `json:"hidden_count,omitempty"`
	// hiddenDirs: release directories not walked, and why.
	hiddenDirs map[string]string
	// NotHashed: release files that could not be compared (too big, not a
	// regular file, changed while read). Not counted in Checked.
	NotHashed      []string `json:"not_hashed,omitempty"`
	NotHashedCount int      `json:"not_hashed_count,omitempty"`
	notHashedCode  int
	complete       bool
	old            map[string]bool
	oldBefore      unix.Timespec
	// core: wp-admin/ and wp-includes/ never hold a stub, so an extra
	// file there is reported whatever it holds (an emptied webshell is
	// evidence too).
	core bool
	// fallbackLocale: the en_US set stands in for this locale's build,
	// whose version.php only adds its $wp_local_package line.
	fallbackLocale string
	// TreesNotCompared: core only, wp-admin/ or wp-includes/ when it is
	// not a directory (a symlink is not followed) or missing.
	TreesNotCompared []string `json:"trees_not_compared,omitempty"`
	// flag: the medium finding kind for a set not compared in a way the
	// account controls (a version string that dodges the check, a
	// symlinked tree); its detail is Unverified.
	flag string
	// cut: the check stopped (its budget, the entry limit) before this set
	// was compared to the end, or before it was fetched at all.
	cut bool
}

// incomplete: the set was not compared to the end because the check
// stopped. With flag, the one rule for medium: whatever the account can
// do to keep a set from the compare is never info.
func (sc *SetCheck) incomplete() bool {
	return sc.cut || (sc.Source != "" && !sc.complete)
}

// PluginCheck is one plugin directory.
type PluginCheck struct {
	Slug    string `json:"slug"`
	Version string `json:"version,omitempty"`
	SetCheck
}

var (
	versionRe    = regexp.MustCompile(`^[0-9][0-9A-Za-z._+-]{0,31}$`)
	localeRe     = regexp.MustCompile(`^[A-Za-z]{2,3}(_[A-Za-z0-9]{2,8}){0,2}$`)
	slugRe       = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]{0,99}$`)
	wpLocaleRe   = regexp.MustCompile(`\$wp_local_package\s*=\s*['"]([^'"]{1,32})['"]`)
	pluginNameRe = regexp.MustCompile(`(?mi)^[ \t/*#@]*Plugin Name\s*:`)
	pluginVerRe  = regexp.MustCompile(`(?mi)^[ \t/*#@]*Version\s*:\s*([^\s*]+)`)
)

// codeFile: a change here runs (or is served as script) on the site.
func codeFile(name string) bool {
	return isPHP(name) || strings.EqualFold(filepath.Ext(name), ".js")
}

// code: a file of this set that runs or makes code run: php/js, a
// block.json (its "render" is required, its scripts loaded), a theme's
// block template (.html, which can hold a script).
func (sc *SetCheck) code(rel string) bool {
	name := filepath.Base(rel)
	return codeFile(name) || strings.EqualFold(name, "block.json") ||
		(sc.theme && strings.EqualFold(filepath.Ext(name), ".html"))
}

// Checksums checks the account's WordPress installs against wordpress.org.
func (s *Scanner) Checksums(ctx context.Context, opt ChecksumOptions) (*ChecksumReport, error) {
	acct, err := s.openAccount(opt.User)
	if err != nil {
		return nil, err
	}
	defer acct.close()

	rep := &ChecksumReport{
		SchemaVersion: ChecksumSchemaVersion,
		GeneratedAt:   s.now().UTC(),
		User:          acct.name,
		Home:          acct.home,
		Findings:      []Finding{},
		Installs:      []*InstallChecksums{},
	}
	if acct.walkHome != acct.home {
		rep.HomeResolved = acct.walkHome
	}
	budget := s.ChecksumBudget
	if budget <= 0 {
		budget = DefaultChecksumBudget
	}
	maxEntries := s.MaxEntries
	if maxEntries <= 0 {
		maxEntries = DefaultMaxEntries
	}
	// The discovery walk is the triage's; its report only carries installs
	// and errors here.
	inner := &Report{User: acct.name, Installs: []*Install{}}
	w := &walker{
		rep: inner, uid: acct.uid, home: acct.walkHome, inside: acct.inside, homefd: acct.homefd,
		seenLink: map[string]bool{}, seenHt: map[string]bool{}, max: maxEntries, ctx: ctx,
	}
	start := time.Now()
	var installs []*Install
	discoveryCut := ""
	if opt.Install != "" {
		// The named directory itself, with no discovery walk: what the
		// rest of the home holds (a crowd of files) cannot stop its check.
		in, err := probeInstall(acct, filepath.Clean(opt.Install))
		if err != nil {
			return nil, fmt.Errorf("%w: %s (%v)", ErrNoInstall, opt.Install, err)
		}
		installs = []*Install{in}
	} else {
		w.phase(start.Add(budget*25/100), "time budget spent (discovery)")
		w.discover()
		installs = inner.Installs
		if inner.Truncated {
			discoveryCut = inner.TruncatedReason
		}
		if ctx.Err() == nil {
			// The check counts its own entries: a home that filled the
			// discovery's limit does not leave the installs found unchecked.
			w.n, w.hardStop = 0, false
		}
	}
	w.phase(start.Add(budget), "time budget spent")
	ck := &checker{w: w, src: s.ChecksumSource, ctx: ctx, rep: rep, mark: len(w.cuts), stopsMark: w.stops}
	for _, in := range installs {
		ic := &InstallChecksums{Path: in.Path, Plugins: []*PluginCheck{}, PluginsUnverified: []string{}}
		rep.Installs = append(rep.Installs, ic)
		if w.stop {
			ic.Core = &SetCheck{Unverified: "not reached (" + ck.why() + ")", cut: true}
			ic.pluginsNotReached = !opt.NoPlugins
			continue
		}
		ck.install(in, ic, !opt.NoPlugins)
	}
	rep.Truncated, rep.TruncatedReason = inner.Truncated, inner.TruncatedReason
	// What stopped the check itself (discovery's reason leads the report's).
	rep.checkCut = w.stops > ck.stopsMark
	rep.checkWhy = ck.why()
	rep.Errors = inner.Errors
	if s.ChecksumSource == nil {
		rep.Notes = append(rep.Notes, "no checksum source on this node")
	}
	addChecksumFindings(rep)
	if discoveryCut != "" {
		// A crowd of files can stop the search before an install.
		rep.Findings = append(rep.Findings, Finding{
			Severity: "medium", Kind: "discovery_incomplete",
			Detail: "the search for installs stopped early (" + discoveryCut + "): an install it did not reach is not in this report; name it with install=",
		})
	}
	sortFindings(rep.Findings)
	if rep.Truncated {
		rep.Findings = append([]Finding{{
			Severity: "info", Kind: "scan_truncated",
			Detail: "the check stopped early (" + rep.TruncatedReason + "); files not compared are not evidence of clean ones",
		}}, rep.Findings...)
	}
	return rep, nil
}

// probeInstall opens the install the caller named (absolute under the home,
// or relative to it) beneath the home, without following a symlink, and
// checks that it holds a WordPress core.
func probeInstall(acct *account, want string) (*Install, error) {
	rel := want
	if filepath.IsAbs(want) {
		rel = ""
		for _, h := range []string{acct.home, acct.walkHome} {
			if want == h {
				rel = "."
				break
			}
			if strings.HasPrefix(want, h+"/") {
				rel = strings.TrimPrefix(want, h+"/")
				break
			}
		}
		if rel == "" {
			return nil, errors.New("not under the account's home")
		}
	}
	fd, err := openBeneath(acct.homefd, rel)
	if err != nil {
		if errors.Is(err, unix.ELOOP) || errors.Is(err, unix.ENOTDIR) {
			return nil, fmt.Errorf("%s: a symlink or not a directory (not followed)", rel)
		}
		return nil, err
	}
	defer unix.Close(fd)
	if !isInstallDir(fd) {
		return nil, errors.New("no wp-includes/version.php")
	}
	return &Install{Path: filepath.Join(acct.walkHome, rel), rel: rel}, nil
}

type checker struct {
	w   *walker
	src ChecksumSource
	ctx context.Context
	rep *ChecksumReport
	// down, once set, says why the source is not asked again.
	down string
	// coreSums is the current install's core set (nil: not known).
	coreSums map[string][]string
	// instDirs: the current install's absolute paths (through each name of
	// the home), for a loader that names its own install.
	instDirs []string
	// mark, stopsMark: the walker's cuts and stops before the check phase.
	mark, stopsMark int
}

// why: what stopped the check phase (discovery's reasons left out).
func (c *checker) why() string {
	if len(c.w.cuts) > c.mark {
		return strings.Join(c.w.cuts[c.mark:], "; ")
	}
	return c.w.rep.TruncatedReason
}

func newSetCheck() *SetCheck {
	return &SetCheck{Modified: []string{}, ModifiedOther: []string{}, ExtraPHP: []string{}}
}

func (c *checker) install(in *Install, ic *InstallChecksums, plugins bool) {
	ifd, err := openBeneath(c.w.homefd, in.rel)
	if err != nil {
		ic.Core = &SetCheck{Unverified: "install directory could not be opened: " + err.Error()}
		return
	}
	defer unix.Close(ifd)
	if b, _, err := readFileAt(ifd, "wp-includes/version.php", 64<<10); err == nil {
		if m := wpVersionRe.FindSubmatch(b); m != nil {
			ic.WPVersion = string(m[1])
		}
		if m := wpLocaleRe.FindSubmatch(b); m != nil {
			ic.Locale = string(m[1])
		}
	}
	c.coreSums = nil
	c.instDirs = c.instDirs[:0]
	for _, h := range c.w.inside {
		c.instDirs = append(c.instDirs, filepath.Join(h, in.rel))
	}
	ic.Core = c.core(ifd, in.Path, ic)
	if c.coreSums != nil {
		c.themes(ifd, in.Path, ic)
	}
	if plugins {
		for _, d := range []string{"wp-content", "wp-content/plugins"} {
			if what := entryState(ifd, d); what != "" && what != "missing" {
				// Every plugin under it is hidden from the compare.
				ic.PluginsDir = d + " is " + what
				return
			}
		}
		if c.w.stop {
			ic.pluginsNotReached = true
		} else {
			c.plugins(ifd, in.Path, ic)
		}
	}
	switch sc := ic.Core; {
	case len(sc.ExtraKnown) == 0:
	case !plugins:
		// Plugins not asked for: the loader is known, what it includes
		// was not looked at (said, not a finding).
		sc.ExtraKnown = []string{"wordfence-waf.php (Wordfence's firewall loader; the wordfence plugin was not compared: plugins=false)"}
	case !pluginCompared(ic, "wordfence"):
		// The loader is known only when what it includes was compared.
		sc.ExtraKnown = nil
		sc.addExtra("wordfence-waf.php", "wordfence-waf.php (Wordfence's loader, but the wordfence plugin it includes was not compared)")
	}
}

// pluginCompared: the install's plugin slug was compared to the end.
func pluginCompared(ic *InstallChecksums, slug string) bool {
	for _, pc := range ic.Plugins {
		if pc.Slug == slug {
			return pc.Source != "" && pc.complete
		}
	}
	return false
}

func (c *checker) core(ifd int, path string, ic *InstallChecksums) *SetCheck {
	if what := treeState(ifd, "wp-includes"); what != "" {
		return &SetCheck{Unverified: "wp-includes is " + what, flag: "core_tree_not_compared"}
	}
	if what := treeState(ifd, "wp-includes/version.php"); what != "not a directory" {
		// version.php names the set: one that is not a regular file (a
		// symlink is not followed) leaves the core unread.
		if what == "" {
			what = "a directory"
		}
		return &SetCheck{Unverified: "wp-includes/version.php is " + what + ": the version is not read", flag: "core_unknown_release"}
	}
	if c.src == nil {
		return &SetCheck{Unverified: "no checksum source on this node"}
	}
	if !versionRe.MatchString(ic.WPVersion) {
		return &SetCheck{Unverified: "WordPress version not readable from wp-includes/version.php", flag: "core_unknown_release"}
	}
	locale := ic.Locale
	if !localeRe.MatchString(locale) {
		locale = "en_US"
	}
	sums, err := c.get(func(ctx context.Context) (map[string][]string, error) {
		return c.src.Core(ctx, ic.WPVersion, locale)
	})
	source := "WordPress " + ic.WPVersion + " " + locale
	fallback := ""
	if err == nil && sums == nil && locale != "en_US" {
		fallback = locale
		// A locale without its own build: the en_US files. Its translated
		// files then read as modified_other, not as code.
		sums, err = c.get(func(ctx context.Context) (map[string][]string, error) {
			return c.src.Core(ctx, ic.WPVersion, "en_US")
		})
		source = "WordPress " + ic.WPVersion + " en_US (no " + locale + " checksums published)"
	}
	if err != nil {
		if c.budgetCut(err) {
			return &SetCheck{Unverified: "not reached (" + c.why() + ")", cut: true}
		}
		return &SetCheck{Unverified: "checksums unavailable: " + err.Error()}
	}
	if sums == nil {
		// wordpress.org publishes every release: a version with no set is
		// a changed version string, a development build, or not WordPress's.
		return &SetCheck{Unverified: "no checksums published for WordPress " + ic.WPVersion, flag: "core_unknown_release"}
	}
	c.coreSums = sums
	sc := newSetCheck()
	sc.fallbackLocale = fallback
	sc.Source = source
	sc.old = c.oldFiles(ifd, sums)
	if st, err := statAt(ifd, "wp-includes/version.php"); err == nil {
		sc.oldBefore = st.Mtim
	}
	sc.core = true
	seen := map[string]bool{}
	// The install root's files, then the two core trees. wp-content is the
	// site's own (its bundled themes and plugins are checked as plugins),
	// but for the release's files at the plugins directory's root
	// (index.php, hello.php).
	if fd, err := dupFD(ifd); err == nil {
		c.compare(sc, fd, path, "", sums, seen, false, func(rel string) bool { return rel != "wp-config.php" })
	}
	for _, sub := range []string{"wp-admin", "wp-includes"} {
		if c.w.stop {
			break
		}
		if what := treeState(ifd, sub); what != "" {
			sc.TreesNotCompared = append(sc.TreesNotCompared, sub+": "+what)
			continue
		}
		var st unix.Stat_t
		if err := unix.Fstatat(ifd, sub, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			c.w.errf("stat %s/%s: %v", path, sub, err)
			continue
		}
		fd, err := openDirAt(ifd, sub, &st)
		if err != nil {
			c.w.errf("open %s/%s: %v", path, sub, err)
			continue
		}
		c.compare(sc, fd, path+"/"+sub, sub+"/", sums, seen, true, func(string) bool { return true })
	}
	if !c.w.stop {
		if fd, err := openBeneath(ifd, "wp-content/plugins"); err == nil {
			c.compare(sc, fd, path+"/wp-content/plugins", "wp-content/plugins/", sums, seen, false, func(string) bool { return false })
		}
	}
	sc.complete = !c.w.stop
	if sc.complete {
		// Not known otherwise: the walk did not finish.
		sc.countMissing(sums, seen, func(k string) bool { return strings.HasPrefix(k, "wp-content/") })
	}
	return sc
}

// themes compares the themes the release bundles. wordpress.org publishes
// no checksums for a theme's own releases, so only a copy that is still
// the bundled version (its style.css is the release's) has a set; an
// updated one is said, not compared.
func (c *checker) themes(ifd int, path string, ic *InstallChecksums) {
	sets := map[string]map[string][]string{}
	for k, v := range c.coreSums {
		rest, ok := strings.CutPrefix(k, "wp-content/themes/")
		if !ok {
			continue
		}
		name, file, ok := strings.Cut(rest, "/")
		if !ok || !slugRe.MatchString(name) {
			continue
		}
		if sets[name] == nil {
			sets[name] = map[string][]string{}
		}
		sets[name][file] = v
	}
	names := make([]string, 0, len(sets))
	for n := range sets {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, name := range names {
		rel := "wp-content/themes/" + name
		what := entryState(ifd, rel)
		if what == "missing" {
			continue // not installed, or removed: nothing serves it
		}
		tc := &ThemeCheck{Name: name}
		ic.Themes = append(ic.Themes, tc)
		sums := sets[name]
		switch {
		case c.w.stop:
			tc.Unverified, tc.cut = "not reached ("+c.why()+")", true
			continue
		case what != "":
			tc.Unverified, tc.flag = rel+" is "+what, "theme_not_compared"
			continue
		}
		// The bundled copy has a set; one updated since has none
		// (wordpress.org publishes no theme checksums), but a changed or
		// deleted style.css must not hide the rest: compared all the same.
		notBundled := ""
		b, _, err := readFileAt(ifd, rel+"/style.css", 1<<20)
		switch {
		case errors.Is(err, unix.ENOENT):
			notBundled = "no style.css"
		case err != nil:
			notBundled = "style.css not readable (" + err.Error() + ")"
		default:
			if sum := md5.Sum(b); !slices.Contains(sums["style.css"], hex.EncodeToString(sum[:])) {
				notBundled = "style.css is not the bundled one (updated since, or changed)"
			}
		}
		source := "WordPress " + ic.WPVersion + " (bundled " + name + ")"
		if ts, ok := c.src.(ThemeSource); ok && notBundled != "" && err == nil {
			// Updated since the core release: its own release, by the
			// Version its style.css names (a changed header finds no
			// release, or one whose files differ).
			if m := pluginVerRe.FindSubmatch(b); m != nil && versionRe.Match(m[1]) {
				v := string(m[1])
				rs, ferr := c.theme(ts, name, v)
				switch {
				case ferr != nil && c.budgetCut(ferr):
					tc.Unverified, tc.cut = "not reached ("+c.why()+")", true
					continue
				case ferr != nil:
					notBundled += "; its release " + v + " could not be fetched (" + ferr.Error() + ")"
				case rs == nil:
					notBundled += "; version " + v + " is not a wordpress.org release of it"
				default:
					sums, source, notBundled = rs, name+" "+v+" (wordpress.org)", ""
				}
			}
		}
		fd, err := openBeneath(ifd, rel)
		if err != nil {
			tc.Unverified, tc.flag = "directory could not be opened: "+err.Error(), "theme_not_compared"
			continue
		}
		sc := newSetCheck()
		sc.Source = source
		sc.theme, sc.notBundled = true, notBundled
		seen := map[string]bool{}
		c.compare(sc, fd, path+"/"+rel, "", sums, seen, true, func(string) bool { return true })
		sc.complete = !c.w.stop
		if sc.complete {
			sc.countMissing(sums, seen, func(string) bool { return false })
		}
		tc.SetCheck = *sc
	}
}

// entryState is treeState for a path under the install, with no symlink
// followed on the way.
func entryState(ifd int, rel string) string {
	st, err := statAt(ifd, rel)
	switch {
	case errors.Is(err, unix.ENOENT):
		return "missing"
	case errors.Is(err, unix.ELOOP), errors.Is(err, unix.ENOTDIR):
		return "under a symlink or a file (not followed)"
	case err != nil:
		return "not readable (" + err.Error() + ")"
	case st.Mode&unix.S_IFMT == unix.S_IFLNK:
		return "a symlink (not followed)"
	case st.Mode&unix.S_IFMT != unix.S_IFDIR:
		return "not a directory"
	}
	return ""
}

// treeState says why the install's core tree sub cannot be compared
// ("" when it is a directory).
func treeState(ifd int, sub string) string {
	var st unix.Stat_t
	switch err := unix.Fstatat(ifd, sub, &st, unix.AT_SYMLINK_NOFOLLOW); {
	case errors.Is(err, unix.ENOENT):
		return "missing"
	case err != nil:
		return "not readable (" + err.Error() + ")"
	case st.Mode&unix.S_IFMT == unix.S_IFLNK:
		return "a symlink (not followed)"
	case st.Mode&unix.S_IFMT != unix.S_IFDIR:
		return "not a directory"
	}
	return ""
}

func (c *checker) plugins(ifd int, path string, ic *InstallChecksums) {
	pfd, err := openBeneath(ifd, "wp-content/plugins")
	if err != nil {
		if !errors.Is(err, unix.ENOENT) {
			c.w.errf("%s/wp-content/plugins: %v (plugins not compared)", path, err)
		}
		return
	}
	var dirs, links []string
	unverified := func(slug, why string) {
		ic.Plugins = append(ic.Plugins, &PluginCheck{Slug: slug, SetCheck: SetCheck{Unverified: why}})
		ic.PluginsUnverified = append(ic.PluginsUnverified, slug)
	}
	c.w.walkDir(pfd, path+"/wp-content/plugins", 0, func(_ int, e *dirent, _ int) bool {
		switch {
		case e.isDir():
			dirs = append(dirs, e.name)
		case e.isLink():
			links = append(links, e.name)
		case e.isReg() && isPHP(e.name) && e.name != "index.php":
			// The release's own (index.php, hello.php) are compared with core.
			if _, core := c.coreSums["wp-content/plugins/"+e.name]; !core {
				unverified(e.name, "a single-file plugin (no checksums published for those)")
			}
		}
		return false
	}, nil)
	if c.w.stop {
		// The listing itself was cut: which plugins there are is not known.
		ic.pluginsNotReached = true
	}
	// The cap counts the plugins that cost a fetch, symlinked ones included.
	fetched := 0
	for _, name := range links {
		// A symlinked plugin is not followed; one that is a wordpress.org
		// plugin's slug hides that plugin's files from the compare.
		why := "a symlink (not followed)"
		pc := &PluginCheck{Slug: name, SetCheck: SetCheck{Unverified: why}}
		switch {
		case isPHP(name):
			pc.Unverified = "a symlinked single-file plugin (not followed)"
		case !slugRe.MatchString(name) || c.src == nil:
		case c.w.stop:
			pc.Unverified, pc.cut = why+", not looked up ("+c.why()+")", true
		case fetched >= maxPluginsPerInstall:
			pc.Unverified = why + ", not looked up (over the per-install cap)"
			ic.overCap++
		default:
			fetched++
			if known, err := c.known(name); err != nil {
				pc.Unverified += " (" + err.Error() + ")"
				pc.cut = c.budgetCut(err)
			} else if known {
				pc.Unverified, pc.flag = "a symlink (not followed) named after a wordpress.org plugin: its files not compared", "plugin_not_compared"
			}
		}
		ic.Plugins = append(ic.Plugins, pc)
		ic.PluginsUnverified = append(ic.PluginsUnverified, name)
	}
	sort.Strings(dirs)
	// A crowd of empty directories does not push a real plugin out.
	for i, slug := range dirs {
		if c.w.stop {
			for _, rest := range dirs[i:] {
				unverified(rest, "not reached ("+c.why()+")")
				ic.Plugins[len(ic.Plugins)-1].cut = true
			}
			return
		}
		if fetched >= maxPluginsPerInstall {
			for _, rest := range dirs[i:] {
				unverified(rest, fmt.Sprintf("over the per-install cap (%d plugins compared)", maxPluginsPerInstall))
			}
			ic.overCap += len(dirs) - i
			return
		}
		pc := &PluginCheck{Slug: slug}
		pc.SetCheck = *newSetCheck()
		ic.Plugins = append(ic.Plugins, pc)
		if c.plugin(ifd, path, pc) {
			fetched++
		}
		if pc.Unverified != "" {
			ic.PluginsUnverified = append(ic.PluginsUnverified, slug)
		}
	}
}

// plugin compares one plugin directory; it reports whether the check
// asked the source (what the per-install cap counts).
func (c *checker) plugin(ifd int, path string, pc *PluginCheck) bool {
	if c.src == nil {
		pc.Unverified = "no checksum source on this node"
		return false
	}
	if !slugRe.MatchString(pc.Slug) {
		pc.Unverified = "directory name is not a wordpress.org slug"
		return false
	}
	dfd, err := openBeneath(ifd, "wp-content/plugins/"+pc.Slug)
	if err != nil {
		pc.Unverified = "directory could not be opened: " + err.Error()
		return false
	}
	versions, hasPHP, linked, entries := c.pluginVersions(dfd, path+"/wp-content/plugins/"+pc.Slug, pc.Slug)
	if len(versions) == 0 {
		unix.Close(dfd)
		switch {
		case c.w.stop:
			pc.Unverified, pc.cut = "not reached ("+c.why()+")", true
			return false
		case !hasPHP && !entries:
			pc.Unverified = "empty directory"
			return false
		case !hasPHP:
			// Nothing WordPress would load as this plugin, but its files
			// are still served (a known plugin with its main file renamed
			// keeps every other file reachable by URL).
			pc.Unverified = "no PHP file at its root"
			c.knownSlug(pc, "no PHP file at its root (its other files are not compared)")
			return true
		case linked != "":
			pc.Unverified = "no plugin header with a version (" + linked + " is not a regular file, not followed)"
			c.knownSlug(pc, "no readable Version header ("+linked+" is a symlink or not a regular file)")
			return true
		}
		pc.Unverified = "no plugin header with a version"
		c.knownSlug(pc, "no readable Version header")
		return true
	}
	// The main file's version first; another header file's (a plugin may
	// carry two, and an added one must not choose the set) only after.
	var sums map[string][]string
	for _, v := range versions {
		var err error
		sums, err = c.get(func(ctx context.Context) (map[string][]string, error) {
			return c.src.Plugin(ctx, pc.Slug, v)
		})
		if err != nil {
			unix.Close(dfd)
			pc.Version = versions[0]
			pc.Unverified = "checksums unavailable: " + err.Error()
			if c.budgetCut(err) {
				pc.Unverified, pc.cut = "not reached ("+c.why()+")", true
			}
			return true
		}
		if sums != nil {
			pc.Version = v
			break
		}
	}
	if sums == nil {
		unix.Close(dfd)
		pc.Version = versions[0]
		pc.Unverified = "no checksums published (not a wordpress.org plugin, or this version is not)"
		c.knownSlug(pc, "version "+strings.Join(versions, " / ")+" has no published checksums")
		return true
	}
	pc.Source = pc.Slug + " " + pc.Version
	seen := map[string]bool{}
	c.compare(&pc.SetCheck, dfd, path+"/wp-content/plugins/"+pc.Slug, "", sums, seen, true, func(string) bool { return true })
	pc.complete = !c.w.stop
	if pc.complete {
		pc.countMissing(sums, seen, func(string) bool { return false })
	}
	return true
}

// knownSlug turns an unverified plugin whose slug is a wordpress.org
// plugin into a finding: why says what dodged the compare.
func (c *checker) knownSlug(pc *PluginCheck, why string) {
	known, err := c.known(pc.Slug)
	switch {
	case err != nil:
		pc.Unverified += " (whether it is a wordpress.org plugin is not known: " + err.Error() + ")"
		pc.cut = c.budgetCut(err)
	case known:
		pc.Unverified, pc.flag = "a wordpress.org plugin, but "+why, "plugin_unknown_version"
	}
}

// known asks the source whether slug is a wordpress.org plugin, inside the
// phase's deadline and the source's reachability like a checksum fetch.
func (c *checker) known(slug string) (bool, error) {
	dir, ok := c.src.(PluginDirectory)
	if !ok {
		return false, nil
	}
	if c.down != "" {
		return false, errors.New(c.down)
	}
	if c.overBudget() {
		return false, errBudget
	}
	ctx, cancel := context.WithDeadline(c.ctx, c.w.deadline)
	defer cancel()
	known, err := dir.PluginKnown(ctx, slug)
	if err != nil {
		c.failed(err)
	}
	return known, err
}

// maxPluginVersions bounds the header versions tried for one plugin.
const maxPluginVersions = 3

// pluginVersions reads the Version header of the plugin's root PHP files
// that carry "Plugin Name:": <slug>.php first (the main file of nearly every
// wordpress.org plugin), then the others in name order, distinct, at most
// maxPluginVersions. hasPHP: the root holds a PHP file at all; linked
// names a root PHP that is not a regular file (the main file first);
// entries: the root lists anything at all.
func (c *checker) pluginVersions(dfd int, path, slug string) ([]string, bool, string, bool) {
	var names []string
	linked := ""
	entries := false
	fd, err := dupFD(dfd)
	if err != nil {
		return nil, false, "", true // not known: not taken for empty
	}
	c.w.walkDir(fd, path, 0, func(_ int, e *dirent, _ int) bool {
		entries = true
		switch {
		case !strings.EqualFold(filepath.Ext(e.name), ".php"):
		case e.isReg():
			names = append(names, e.name)
		case linked == "" || e.name == slug+".php":
			// A root PHP that is not a regular file (a symlink WordPress
			// would load) still makes this a plugin to ask about.
			linked = e.name
		}
		return false
	}, nil)
	sort.SliceStable(names, func(i, j int) bool {
		mi, mj := names[i] == slug+".php", names[j] == slug+".php"
		if mi != mj {
			return mi
		}
		return names[i] < names[j]
	})
	var out []string
	for _, n := range names {
		if len(out) >= maxPluginVersions {
			break
		}
		b, _, err := readFileAt(dfd, n, 8<<10)
		if err != nil || !pluginNameRe.Match(b) {
			continue
		}
		m := pluginVerRe.FindSubmatch(b)
		if m == nil || !versionRe.Match(m[1]) || slices.Contains(out, string(m[1])) {
			continue
		}
		out = append(out, string(m[1]))
	}
	return out, len(names) > 0 || linked != "", linked, entries
}

// compare walks the directory open at fd (closed here) against sums. base
// is the prefix of its entries' keys in sums; extraOK says whether a PHP
// file the release lacks is reported.
func (c *checker) compare(sc *SetCheck, fd int, path, base string, sums map[string][]string, seen map[string]bool, recurse bool, extraOK func(rel string) bool) {
	dirs := releaseDirs(sums)
	pending := map[string]bool{} // release dirs to enter, until entered
	hide := func(rel, why string) {
		if sc.hiddenDirs == nil {
			sc.hiddenDirs = map[string]string{}
		}
		sc.hiddenDirs[rel] = why
	}
	defer func() {
		if c.w.stop {
			return // not known: the walk did not finish
		}
		for rel := range pending {
			hide(rel, "not entered (see errors)")
		}
	}()
	// A listed entry that could not be stat'ed (a mount the account made,
	// a race) is not absent: a release file there was not compared.
	prev := c.w.statErr
	c.w.statErr = func(dpath, name string, err error) {
		rel := base + strings.TrimPrefix(dpath+"/"+name, path+"/")
		if _, ok := sums[rel]; ok {
			seen[rel] = true
			c.notHashed(sc, rel, name, fmt.Errorf("listed, but could not be stat'ed: %v", err))
		}
		if dirs[rel] {
			hide(rel, "listed, but could not be stat'ed ("+err.Error()+")")
		}
	}
	defer func() { c.w.statErr = prev }()
	c.w.walkDir(fd, path, 0, func(pfd int, e *dirent, _ int) bool {
		rel := base + strings.TrimPrefix(e.path, path+"/")
		if e.isDir() {
			if _, known := sums[rel]; known {
				// A directory where the release has a file: a web server
				// serves its index under the release file's name.
				seen[rel] = true
				c.modified(sc, rel+" (a directory where the release has a file)", e.name)
			}
			if recurse && dirs[rel] {
				pending[rel] = true
			}
			return recurse
		}
		if recurse && dirs[rel] {
			// The release has a directory here: what stands in its place
			// is not walked (a symlink is never followed).
			what := "not a directory"
			if e.isLink() {
				what = "a symlink (not followed)"
			}
			hide(rel, what)
		}
		want, known := sums[rel]
		if known {
			seen[rel] = true
		}
		// wp-admin/ and wp-includes/ hold the release's files and nothing
		// else: what can make a file run there is reported whatever its
		// extension (the release ships none of these).
		// (A plugin's or a bundled theme's directory too: what is not the
		// release's there is the account's.)
		coreTree := !known && (!sc.core || strings.HasPrefix(rel, "wp-admin/") || strings.HasPrefix(rel, "wp-includes/"))
		switch {
		case coreTree && e.isReg() && strings.EqualFold(filepath.Ext(e.name), ".js"):
			sc.ExtraJSCount++
			if len(sc.ExtraJS) < listCap {
				sc.ExtraJS = append(sc.ExtraJS, rel)
			}
			return false
		case coreTree && execConfig(e.name):
			sc.ExtraConfig = append(sc.ExtraConfig, rel)
			return false
		case coreTree && (e.isLink() || (phpSegment(e.name) && !isPHP(e.name))):
			shown := rel
			if e.isLink() {
				target, err := readlinkAt(pfd, e.name)
				if err != nil {
					target = "unreadable: " + err.Error()
				}
				shown = rel + " (a symlink to " + strconv.Quote(target) + ")"
			}
			sc.addExtra(rel, shown)
			return false
		}
		switch {
		case e.isLink():
			switch {
			case known:
				c.modified(sc, rel+" (a symlink where the release has a file)", e.name)
			case isPHP(e.name) && extraOK(rel):
				// The web server may well run it (FollowSymLinks); its
				// target is named, never followed.
				target, err := readlinkAt(pfd, e.name)
				if err != nil {
					target = "unreadable: " + err.Error()
				}
				sc.addExtra(rel, rel+" (a symlink to "+strconv.Quote(target)+")")
			}
		case !e.isReg():
			if known {
				c.notHashed(sc, rel, e.name, errors.New("not a regular file"))
			}
		case known && len(want) == 0:
			c.notHashed(sc, rel, e.name, errors.New("no usable checksum published for this file"))
		case known:
			sum, err := c.hash(pfd, e)
			switch {
			case err != nil:
				c.notHashed(sc, rel, e.name, err)
			case !contains(want, sum) && !c.localeVersionFile(sc, pfd, e, rel, want):
				sc.Checked++
				c.modified(sc, rel, e.name)
			default:
				sc.Checked++
			}
		case isPHP(e.name) && extraOK(rel):
			c.extra(sc, pfd, e, rel)
		}
		return false
	}, func(_ int, e *dirent, _ int) bool {
		delete(pending, base+strings.TrimPrefix(e.path, path+"/"))
		return true
	})
}

// execConfig: a file that can make others run as PHP or prepend one
// (AddHandler, auto_prepend_file).
func execConfig(name string) bool {
	switch strings.ToLower(name) {
	case ".htaccess", ".user.ini", "php.ini":
		return true
	}
	return false
}

// phpSegment: a PHP extension anywhere in the name (a.php.png): Apache's
// AddHandler runs such a file as PHP.
func phpSegment(name string) bool {
	parts := strings.Split(strings.ToLower(name), ".")
	for _, p := range parts[1:] {
		if phpExt["."+p] {
			return true
		}
	}
	return false
}

// releaseDirs: every directory a release's files sit in.
func releaseDirs(sums map[string][]string) map[string]bool {
	out := map[string]bool{}
	for k := range sums {
		for d := filepath.Dir(k); d != "." && !out[d]; d = filepath.Dir(d) {
			out[d] = true
		}
	}
	return out
}

// countMissing sorts the release files the walk did not see: under a
// release directory that was not walked (Hidden: code there may run), or
// absent (Missing). skip drops keys the set does not cover.
func (sc *SetCheck) countMissing(sums map[string][]string, seen map[string]bool, skip func(string) bool) {
	var hidden []string
	for k := range sums {
		if seen[k] || skip(k) {
			continue
		}
		under := ""
		for d := filepath.Dir(k); d != "."; d = filepath.Dir(d) {
			if why, ok := sc.hiddenDirs[d]; ok {
				under = d + " (" + why + ")"
			}
		}
		switch {
		case under == "":
			sc.Missing++
		case sc.code(k):
			hidden = append(hidden, k+" under "+under)
		}
	}
	sort.Strings(hidden)
	sc.HiddenCount = len(hidden)
	sc.Hidden = capN(hidden, listCap)
}

func (c *checker) notHashed(sc *SetCheck, rel, name string, err error) {
	sc.NotHashedCount++
	if sc.code(rel) {
		sc.notHashedCode++
	}
	if len(sc.NotHashed) < listCap {
		sc.NotHashed = append(sc.NotHashed, rel+": "+err.Error())
	}
}

// extra sorts a PHP file the release does not have: a past release's file
// an update left, a stub, a known plugin's file, or an extra (code).
func (c *checker) extra(sc *SetCheck, pfd int, e *dirent, rel string) {
	add := func(list *[]string, n *int) {
		*n++
		if len(*list) < listCap {
			*list = append(*list, rel)
		}
	}
	if sc.old[rel] && !after(e.st.Mtim, sc.oldBefore) {
		add(&sc.OldFiles, &sc.OldFilesCount)
		return
	}
	if !(sc.core && strings.Contains(rel, "/")) && e.st.Size <= maxStubRead {
		// One byte more than the limit: a file grown since the listing is
		// code, never a stub.
		if b, err := c.readEntry(pfd, e, maxStubRead+1); err == nil && len(b) <= maxStubRead {
			code, text := phpCode(b)
			switch {
			case code == "" && isGuardText(text):
				add(&sc.ExtraStub, &sc.ExtraStubCount)
				return
			case sc.core && rel == "wordfence-waf.php" && c.wordfenceLoader(code):
				sc.ExtraKnown = append(sc.ExtraKnown, rel+" (Wordfence's firewall loader)")
				return
			}
		}
	}
	sc.addExtra(rel, rel)
}

// addExtra lists an extra PHP file (shown as shown): for core, apart at the
// install root.
func (sc *SetCheck) addExtra(rel, shown string) {
	list, n := &sc.ExtraPHP, &sc.ExtraPHPCount
	if sc.core && !strings.Contains(rel, "/") {
		list, n = &sc.ExtraPHPRoot, &sc.ExtraPHPRootCount
	}
	*n++
	if len(*list) < listCap {
		*list = append(*list, shown)
	}
}

// isGuardText: what a stub prints outside PHP tags is a short plain text
// ("Kangaroos cannot jump here"), never markup: a <script>, a meta refresh
// or PHP 5's <script language="php"> is not a guard.
func isGuardText(text string) bool {
	t := strings.TrimSpace(text)
	return len(t) <= maxStubText && !strings.Contains(t, "<")
}

// localeVersionFile: wp-includes/version.php of a locale build checked
// against the en_US set differs only by the $wp_local_package line the
// build appends; with it removed, the file must be en_US's.
func (c *checker) localeVersionFile(sc *SetCheck, pfd int, e *dirent, rel string, want []string) bool {
	if sc.fallbackLocale == "" || rel != "wp-includes/version.php" {
		return false
	}
	b, err := c.readEntry(pfd, e, 64<<10)
	if err != nil {
		return false
	}
	line := "$wp_local_package = '" + sc.fallbackLocale + "';"
	for _, suffix := range []string{"\n" + line + "\n", "\n" + line} {
		if bytes.HasSuffix(b, []byte(suffix)) {
			sum := md5.Sum(b[:len(b)-len(suffix)])
			return contains(want, hex.EncodeToString(sum[:]))
		}
	}
	return false
}

// after: a is later than b (a zero b is never earlier than anything).
func after(a, b unix.Timespec) bool {
	if b.Sec == 0 && b.Nsec == 0 {
		return true
	}
	return a.Sec > b.Sec || (a.Sec == b.Sec && a.Nsec > b.Nsec)
}

// wordfenceLoaderRe is the whole code of the wordfence-waf.php Wordfence
// writes at the install root (comments removed, whitespace collapsed):
// include its bootstrap if it exists. The template is
// wordfenceClass::getWAFBootstrapContent: paths are `__DIR__.'<relative>'`
// (older releases wrote the absolute path). Paths are plain characters only
// (a double-quoted string could interpolate). The variant that also
// includes the previous auto_prepend_file includes an arbitrary file, so it
// does not match and stays reported. Groups: the file_exists and the
// include_once path, each with its __DIR__ prefix (1-2, 3-4).
var wordfenceLoaderRe = func() *regexp.Regexp {
	path := `(__DIR__ ?\. ?)?['"]([A-Za-z0-9_./ -]*)['"]`
	lit := `(?:__DIR__ ?\. ?)?['"][A-Za-z0-9_./ -]*['"]`
	return regexp.MustCompile(`^if ?\( ?file_exists ?\( ?` + path + ` ?\) ?\) ?\{ ?` +
		`(?:define ?\( ?['"]WFWAF_LOG_PATH['"] ?, ?` + lit + ` ?\) ?; ?)?` +
		`include_once ?\(? ?` + path + ` ?\)? ?; ?\}$`)
}()

// wordfenceLoader: code is Wordfence's loader, and the file it includes is
// the install's own wordfence plugin bootstrap: the same path in both
// places, relative to the install (__DIR__) or absolute under it, and
// exactly wp-content/plugins/wordfence/waf/bootstrap.php. It stays known
// only when that plugin is then compared (install).
func (c *checker) wordfenceLoader(code string) bool {
	m := wordfenceLoaderRe.FindStringSubmatch(code)
	if m == nil || (m[1] == "") != (m[3] == "") || m[2] != m[4] {
		return false
	}
	p := m[2]
	if m[1] == "" {
		// The absolute form: under this install.
		under := false
		for _, d := range c.instDirs {
			if strings.HasPrefix(p, d+"/") {
				p, under = strings.TrimPrefix(p, d), true
				break
			}
		}
		if !under {
			return false
		}
	}
	// The plugins directory this check compares, nowhere else.
	return p == wordfenceBoot
}

const wordfenceBoot = "/wp-content/plugins/wordfence/waf/bootstrap.php"

// phpCode splits a PHP file into its code (comments removed, whitespace
// collapsed) and the text outside PHP tags. Strings are kept whole, so a
// "//" inside one is not a comment.
func phpCode(b []byte) (code, text string) {
	s := string(b)
	var cb, tb strings.Builder
	space := func() {
		if cb.Len() > 0 && !strings.HasSuffix(cb.String(), " ") {
			cb.WriteByte(' ')
		}
	}
	in := false
	for i := 0; i < len(s); {
		if !in {
			j := strings.Index(s[i:], "<?")
			if j < 0 {
				tb.WriteString(s[i:])
				break
			}
			tb.WriteString(s[i : i+j])
			i += j + 2
			switch {
			case len(s)-i >= 3 && strings.EqualFold(s[i:i+3], "php"):
				i += 3
			case strings.HasPrefix(s[i:], "="):
				space()
				cb.WriteString("echo ")
				i++
			}
			in = true
			space()
			continue
		}
		ch := s[i]
		switch {
		case strings.HasPrefix(s[i:], "?>"):
			in = false
			i += 2
			space()
		case strings.HasPrefix(s[i:], "//") || (ch == '#' && !strings.HasPrefix(s[i:], "#[")):
			// To the end of the line or the closing tag, as PHP reads it.
			for i < len(s) && s[i] != '\n' && s[i] != '\r' && !strings.HasPrefix(s[i:], "?>") {
				i++
			}
			space()
		case strings.HasPrefix(s[i:], "/*"):
			if j := strings.Index(s[i+2:], "*/"); j >= 0 {
				i += j + 4
			} else {
				i = len(s)
			}
			space()
		case ch == '\'' || ch == '"' || ch == '`':
			j := i + 1
			for j < len(s) && s[j] != ch {
				if s[j] == '\\' {
					j++
				}
				j++
			}
			end := min(j+1, len(s))
			cb.WriteString(s[i:end])
			i = end
		case ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r':
			space()
			i++
		default:
			cb.WriteByte(ch)
			i++
		}
	}
	return strings.TrimSpace(cb.String()), tb.String()
}

// oldFilesRe takes the paths out of update-core.php's $_old_files and
// $_old_requests_files.
var oldFilesRe = regexp.MustCompile(`'(wp-(?:admin|includes)/[A-Za-z0-9_./-]+\.php)'`)

// oldFiles reads the install's update-core.php, when it is the release's own
// (its bytes hashed against sums as read, so a swap after the compare is
// not trusted), and returns the PHP files past releases shipped.
func (c *checker) oldFiles(ifd int, sums map[string][]string) map[string]bool {
	want, ok := sums[updateCorePath]
	if !ok {
		return nil
	}
	b, _, err := readFileAt(ifd, updateCorePath, 1<<20)
	if err != nil {
		return nil
	}
	sum := md5.Sum(b)
	if !contains(want, hex.EncodeToString(sum[:])) {
		return nil
	}
	s := string(b)
	i := strings.Index(s, "$_old_files")
	if i < 0 {
		return nil
	}
	s = s[i:]
	if j := strings.Index(s, "$_new_bundled_files"); j >= 0 {
		s = s[:j]
	}
	out := map[string]bool{}
	for _, m := range oldFilesRe.FindAllStringSubmatch(s, -1) {
		if _, cur := sums[m[1]]; !cur {
			out[m[1]] = true
		}
	}
	return out
}

func (c *checker) modified(sc *SetCheck, rel, name string) {
	if sc.code(name) {
		sc.ModifiedCount++
		if len(sc.Modified) < listCap {
			sc.Modified = append(sc.Modified, rel)
		}
		return
	}
	sc.ModifiedOtherCount++
	if len(sc.ModifiedOther) < listCap {
		sc.ModifiedOther = append(sc.ModifiedOther, rel)
	}
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if strings.EqualFold(v, s) {
			return true
		}
	}
	return false
}

// hash is the md5 of the regular file e in pfd: opened without following a
// symlink, and only when it is still the inode the listing stat'ed.
func (c *checker) hash(pfd int, e *dirent) (string, error) {
	if e.st.Size > maxHashSize {
		return "", fmt.Errorf("larger than %d MB, not hashed", maxHashSize>>20)
	}
	f, err := openEntry(pfd, e)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := md5.New()
	if _, err := io.Copy(h, io.LimitReader(f, maxHashSize)); err != nil {
		return "", err
	}
	c.rep.FilesHashed++
	c.overBudget()
	return hex.EncodeToString(h.Sum(nil)), nil
}

// readEntry reads up to max bytes of the regular file e in pfd.
func (c *checker) readEntry(pfd int, e *dirent, max int64) ([]byte, error) {
	f, err := openEntry(pfd, e)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, max))
}

// openEntry opens the regular file e in pfd without following a symlink,
// and only when it is still the inode the listing stat'ed.
func openEntry(pfd int, e *dirent) (*os.File, error) {
	fd, err := unix.Openat(pfd, e.name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), e.path)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		f.Close()
		return nil, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Dev != e.st.Dev || st.Ino != e.st.Ino {
		f.Close()
		return nil, errChanged
	}
	return f, nil
}

// overBudget ends the phase once its deadline has passed.
func (c *checker) overBudget() bool {
	if c.w.stop {
		return true
	}
	if c.ctx.Err() != nil {
		// The caller is gone: a stop, not an unreachable source.
		c.w.truncate("request cancelled")
		c.w.stop, c.w.hardStop = true, true
	} else if time.Now().After(c.w.deadline) {
		c.w.truncate(c.w.deadlineWhy)
		c.w.stop = true
	}
	return c.w.stop
}

// errBudget: a fetch not started because the budget is spent.
var errBudget = errors.New("not fetched: time budget spent")

// get runs one checksum fetch inside the phase's deadline. After a failure
// to reach the source (not an HTTP answer), the rest of the check does not
// try again: without outbound access every fetch would wait its timeout.
func (c *checker) get(fetch func(context.Context) (map[string][]string, error)) (map[string][]string, error) {
	if c.down != "" {
		return nil, errors.New(c.down)
	}
	if c.overBudget() {
		return nil, errBudget
	}
	ctx, cancel := context.WithDeadline(c.ctx, c.w.deadline)
	defer cancel()
	m, err := fetch(ctx)
	if err != nil {
		c.failed(err)
	}
	return m, err
}

// theme fetches a theme release like get, but a failure is that theme's
// alone: a zip (megabytes) that times out must not read as the source
// unreachable for the plugins after it.
func (c *checker) theme(ts ThemeSource, slug, version string) (map[string][]string, error) {
	if c.down != "" {
		return nil, errors.New(c.down)
	}
	if c.overBudget() {
		return nil, errBudget
	}
	ctx, cancel := context.WithDeadline(c.ctx, c.w.deadline)
	defer cancel()
	return ts.Theme(ctx, slug, version)
}

// budgetCut: err came from the check stopping (its budget, a cancel), not
// from the source.
func (c *checker) budgetCut(err error) bool {
	return errors.Is(err, errBudget) || c.w.stop || c.ctx.Err() != nil
}

// failed notes a source error: only a failure to reach the source stops
// the rest; an HTTP answer or a set that did not parse is that set's alone.
func (c *checker) failed(err error) {
	var ue *url.Error
	switch {
	case c.overBudget():
	case errors.As(err, &ue), errors.Is(err, context.DeadlineExceeded):
		c.down = "checksum source unreachable earlier in this check (" + err.Error() + ")"
	}
}

// setFindings adds the findings core and plugins share: what could not be
// compared, and the extra files that are not code.
func setFindings(add func(sev, kind, install, format string, a ...any), p, kind, label string, sc *SetCheck) {
	if sc.NotHashedCount > 0 {
		sev := "info"
		if sc.notHashedCode > 0 {
			// A padded implant (over the hash limit) must not read clean.
			sev = "medium"
		}
		add(sev, kind+"_not_hashed", p, "%s%d release file(s) not compared, %d of them code (see not_hashed; first: %s)", label, sc.NotHashedCount, sc.notHashedCode, sc.NotHashed[0])
	}
	if len(sc.ExtraConfig) > 0 {
		add("medium", kind+"_extra_config", p, "%s%d .htaccess / .user.ini / php.ini the release does not have (it can make a file run as PHP or prepend one; cPanel's Directory Privacy writes a .htaccess too: look at it): %s", label, len(sc.ExtraConfig), strings.Join(capN(sc.ExtraConfig, 20), ", "))
	}
	if sc.ExtraJSCount > 0 {
		add("medium", kind+"_extra_js", p, "%s%d .js file(s) the release does not have (they run in visitors' browsers; a build step may write some: look at them; first: %s)", label, sc.ExtraJSCount, sc.ExtraJS[0])
	}
	if sc.HiddenCount > 0 {
		add("medium", kind+"_hidden", p, "%s%d release code file(s) not compared: a directory of the release is a symlink or was not walked, and what stands there may run (first: %s)", label, sc.HiddenCount, sc.Hidden[0])
	}
	if sc.Missing > 0 {
		add("info", kind+"_missing", p, "%s%d file(s) of %s not found (a partial update, or files removed)", label, sc.Missing, sc.Source)
	}
	if sc.OldFilesCount > 0 {
		// Medium, not info: an implant can take one of these public names
		// (and an old date).
		add("medium", kind+"_old_file", p, "%s%d PHP file(s) an older WordPress shipped and an update did not delete, none newer than version.php (an implant can take such a name and date: look at them; first: %s)", label, sc.OldFilesCount, sc.OldFiles[0])
	}
	if sc.ExtraStubCount > 0 {
		add("info", kind+"_extra_stub", p, "%s%d extra PHP file(s) with no PHP code (directory guards; first: %s)", label, sc.ExtraStubCount, sc.ExtraStub[0])
	}
	if len(sc.ExtraKnown) > 0 {
		add("info", kind+"_extra_known", p, "%s%s", label, strings.Join(sc.ExtraKnown, ", "))
	}
}

func addChecksumFindings(rep *ChecksumReport) {
	add := func(sev, kind, install, format string, a ...any) {
		rep.Findings = append(rep.Findings, Finding{Severity: sev, Kind: kind, Install: install, Detail: fmt.Sprintf(format, a...)})
	}
	first := func(l []string) string {
		if len(l) == 0 {
			return "-"
		}
		return l[0]
	}
	// cut: the sets the check's stop left uncompared, for check_incomplete.
	var cut []string
	for _, ic := range rep.Installs {
		p := ic.Path
		if c := ic.Core; c != nil {
			switch {
			case c.flag == "core_unknown_release":
				add("medium", c.flag, p, "core not compared: %s (a version string changed to dodge this check, a development build, or a core that is not WordPress's: look at wp-includes/version.php)", c.Unverified)
			case c.flag != "":
				add("medium", c.flag, p, "core not compared: %s (look at it)", c.Unverified)
			case c.Unverified != "" && !c.cut:
				add("info", "core_unverified", p, "core not compared: %s", c.Unverified)
			}
			if len(c.TreesNotCompared) > 0 {
				add("medium", "core_tree_not_compared", p, "core tree(s) not compared: %s (a symlinked tree hides its files from this check: look at it)", strings.Join(c.TreesNotCompared, ", "))
			}
			if c.incomplete() {
				cut = append(cut, p+": core")
			}
			if c.ModifiedCount > 0 {
				add("high", "core_modified", p, "%d core code file(s) differ from %s (first: %s)", c.ModifiedCount, c.Source, first(c.Modified))
			}
			if c.ExtraPHPCount > 0 {
				add("high", "core_extra_php", p, "%d PHP file(s) in wp-admin/ or wp-includes/ that %s does not have (first: %s)", c.ExtraPHPCount, c.Source, c.ExtraPHP[0])
			}
			if c.ExtraPHPRootCount > 0 {
				add("medium", "core_root_extra_php", p, "%d PHP file(s) at the install root that are not WordPress's (another app, or a dropper; first: %s)", c.ExtraPHPRootCount, c.ExtraPHPRoot[0])
			}
			if c.ExtraPHPCount > len(c.ExtraPHP) || c.ExtraPHPRootCount > len(c.ExtraPHPRoot) {
				add("info", "core_extra_php_capped", p, "%d extra PHP files in the core trees and %d at the root, only the first %d of each listed", c.ExtraPHPCount, c.ExtraPHPRootCount, listCap)
			}
			if c.ModifiedOtherCount > 0 {
				add("info", "core_modified_other", p, "%d other core file(s) differ (css, txt, translations; first: %s)", c.ModifiedOtherCount, first(c.ModifiedOther))
			}
			setFindings(add, p, "core", "", c)
		}
		for _, pc := range ic.Plugins {
			switch pc.flag {
			case "plugin_unknown_version":
				add("medium", pc.flag, p, "plugin %s: %s (a changed Version header dodges this check; a premium build sharing the slug reads the same: look at it)", pc.Slug, pc.Unverified)
			case "plugin_not_compared":
				add("medium", pc.flag, p, "plugin %s: %s (look at it)", pc.Slug, pc.Unverified)
			}
			if pc.Unverified != "" {
				continue
			}
			if pc.ModifiedCount > 0 {
				add("high", "plugin_modified", p, "plugin %s: %d code file(s) differ from %s on wordpress.org (first: %s)", pc.Slug, pc.ModifiedCount, pc.Source, first(pc.Modified))
			}
			if pc.ExtraPHPCount > 0 {
				add("high", "plugin_extra_php", p, "plugin %s: %d PHP file(s) that %s on wordpress.org does not have (an implant, or a file the plugin wrote itself; first: %s)", pc.Slug, pc.ExtraPHPCount, pc.Source, first(pc.ExtraPHP))
			}
			if pc.ModifiedOtherCount > 0 {
				add("info", "plugin_modified_other", p, "plugin %s: %d other file(s) differ (first: %s)", pc.Slug, pc.ModifiedOtherCount, first(pc.ModifiedOther))
			}
			setFindings(add, p, "plugin", "plugin "+pc.Slug+": ", &pc.SetCheck)
		}
		var themesUnverified []string
		for _, tc := range ic.Themes {
			if tc.incomplete() {
				cut = append(cut, p+": theme "+tc.Name)
			}
			switch {
			case tc.flag != "":
				add("medium", tc.flag, p, "bundled theme %s: %s (its files are hidden from this check: look at it)", tc.Name, tc.Unverified)
				continue
			case tc.Unverified != "":
				if !tc.cut {
					themesUnverified = append(themesUnverified, tc.Name+": "+tc.Unverified)
				}
				continue
			}
			if tc.notBundled != "" {
				// Not the bundled version: what differs may be an update.
				if n := tc.ModifiedCount + tc.ExtraPHPCount; n > 0 {
					add("medium", "theme_unknown_version", p, "bundled theme %s: %s, and %d code file(s) differ from %s or are not in it (first: %s): an update since the release reads the same, a changed style.css hides an implant the same way: look at it", tc.Name, tc.notBundled, n, tc.Source, first(append(append([]string{}, tc.Modified...), tc.ExtraPHP...)))
				} else {
					themesUnverified = append(themesUnverified, tc.Name+": "+tc.notBundled+", no code differs")
				}
				setFindings(add, p, "theme", "bundled theme "+tc.Name+": ", &tc.SetCheck)
				continue
			}
			if tc.ModifiedCount > 0 {
				add("high", "theme_modified", p, "bundled theme %s: %d code file(s) differ from %s (first: %s)", tc.Name, tc.ModifiedCount, tc.Source, first(tc.Modified))
			}
			if tc.ExtraPHPCount > 0 {
				add("high", "theme_extra_php", p, "bundled theme %s: %d PHP file(s) that %s does not have (first: %s)", tc.Name, tc.ExtraPHPCount, tc.Source, first(tc.ExtraPHP))
			}
			if tc.ModifiedOtherCount > 0 {
				add("info", "theme_modified_other", p, "bundled theme %s: %d other file(s) differ (first: %s)", tc.Name, tc.ModifiedOtherCount, first(tc.ModifiedOther))
			}
			setFindings(add, p, "theme", "bundled theme "+tc.Name+": ", &tc.SetCheck)
		}
		if len(themesUnverified) > 0 {
			add("info", "themes_unverified", p, "%d bundled theme(s) not compared: %s", len(themesUnverified), strings.Join(themesUnverified, "; "))
		}
		for _, pc := range ic.Plugins {
			if pc.incomplete() {
				cut = append(cut, p+": plugin "+pc.Slug)
			}
		}
		if ic.pluginsNotReached {
			cut = append(cut, p+": its plugins (not listed)")
		}
		if ic.PluginsDir != "" {
			add("medium", "plugins_dir_not_compared", p, "no plugin compared: %s (every plugin under it is hidden from this check: look at it)", ic.PluginsDir)
		}
		if ic.overCap > 0 {
			add("medium", "plugins_over_cap", p, "%d plugin(s) left over the per-install cap of %d looked up (listed in plugins_unverified): look at the directory", ic.overCap, maxPluginsPerInstall)
		}
		if n := len(ic.PluginsUnverified); n > 0 {
			add("info", "plugins_unverified", p, "%d plugin(s) not compared (each plugin's unverified says why: premium, custom, no checksums for that version, not reached): %s", n, strings.Join(capN(ic.PluginsUnverified, 20), ", "))
		}
	}
	if rep.checkCut || len(cut) > 0 {
		// One rule: a check that stopped is never clean, whatever it was
		// doing when it stopped (a time budget, a crowd of files: the
		// account's doing, possibly).
		detail := "the check stopped before its end (" + rep.checkWhy + "); what it did not compare is not clean"
		if len(cut) > 0 {
			detail += fmt.Sprintf(". Left uncompared (%d): %s", len(cut), strings.Join(capN(cut, 20), "; "))
		}
		add("medium", "check_incomplete", "", "%s", detail)
	}
	if len(rep.Errors) > 0 {
		add("info", "scan_incomplete", "", "%d read error(s) during the check (see errors); what they hid is unknown, not clean", len(rep.Errors))
	}
}
