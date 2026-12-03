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
	"context"
	"crypto/md5"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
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
	maxHashSize = 8 << 20
	// maxPluginsPerInstall bounds one install's plugin checks.
	maxPluginsPerInstall = 150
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
	// ExtraPHP: PHP files the release does not have.
	ExtraPHP      []string `json:"extra_php"`
	ExtraPHPCount int      `json:"extra_php_count"`
	// Missing counts the release's files not found.
	Missing   int      `json:"missing"`
	NotHashed []string `json:"not_hashed,omitempty"`
	complete  bool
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
	w.phase(start.Add(budget*25/100), "time budget spent (discovery)")
	w.discover()
	installs := inner.Installs
	if opt.Install != "" {
		want := filepath.Clean(opt.Install)
		var pick []*Install
		for _, in := range installs {
			if in.Path == want || in.rel == want || filepath.Join(acct.home, in.rel) == want {
				pick = append(pick, in)
			}
		}
		if len(pick) == 0 {
			return nil, fmt.Errorf("%w: %s", ErrNoInstall, opt.Install)
		}
		installs = pick
	}
	w.phase(start.Add(budget), "time budget spent")
	ck := &checker{w: w, src: s.ChecksumSource, ctx: ctx, rep: rep}
	for _, in := range installs {
		ic := &InstallChecksums{Path: in.Path, Plugins: []*PluginCheck{}, PluginsUnverified: []string{}}
		rep.Installs = append(rep.Installs, ic)
		if w.stop {
			ic.Core = &SetCheck{Unverified: "not reached (" + inner.TruncatedReason + ")"}
			continue
		}
		ck.install(in, ic, !opt.NoPlugins)
	}
	rep.Truncated, rep.TruncatedReason = inner.Truncated, inner.TruncatedReason
	rep.Errors = inner.Errors
	if s.ChecksumSource == nil {
		rep.Notes = append(rep.Notes, "no checksum source on this node")
	}
	addChecksumFindings(rep)
	sortFindings(rep.Findings)
	if rep.Truncated {
		rep.Findings = append([]Finding{{
			Severity: "info", Kind: "scan_truncated",
			Detail: "the check stopped early (" + rep.TruncatedReason + "); files not compared are not evidence of clean ones",
		}}, rep.Findings...)
	}
	return rep, nil
}

type checker struct {
	w   *walker
	src ChecksumSource
	ctx context.Context
	rep *ChecksumReport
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
	ic.Core = c.core(ifd, in.Path, ic)
	if plugins && !c.w.stop {
		c.plugins(ifd, in.Path, ic)
	}
}

func (c *checker) core(ifd int, path string, ic *InstallChecksums) *SetCheck {
	if c.src == nil {
		return &SetCheck{Unverified: "no checksum source on this node"}
	}
	if !versionRe.MatchString(ic.WPVersion) {
		return &SetCheck{Unverified: "WordPress version not readable from wp-includes/version.php"}
	}
	locale := ic.Locale
	if !localeRe.MatchString(locale) {
		locale = "en_US"
	}
	sums, err := c.src.Core(c.ctx, ic.WPVersion, locale)
	source := "WordPress " + ic.WPVersion + " " + locale
	if err == nil && sums == nil && locale != "en_US" {
		// A locale without its own build: the en_US files. Its translated
		// files then read as modified_other, not as code.
		sums, err = c.src.Core(c.ctx, ic.WPVersion, "en_US")
		source = "WordPress " + ic.WPVersion + " en_US (no " + locale + " checksums published)"
	}
	if err != nil {
		return &SetCheck{Unverified: "checksums unavailable: " + err.Error()}
	}
	if sums == nil {
		return &SetCheck{Unverified: "no checksums published for WordPress " + ic.WPVersion}
	}
	sc := newSetCheck()
	sc.Source = source
	seen := map[string]bool{}
	// The install root's files, then the two core trees. wp-content is the
	// site's own (its bundled themes and plugins are checked as plugins).
	if fd, err := dupFD(ifd); err == nil {
		c.compare(sc, fd, path, "", sums, seen, false, func(rel string) bool { return rel != "wp-config.php" })
	}
	for _, sub := range []string{"wp-admin", "wp-includes"} {
		if c.w.stop {
			break
		}
		var st unix.Stat_t
		if err := unix.Fstatat(ifd, sub, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR {
			continue
		}
		fd, err := openDirAt(ifd, sub, &st)
		if err != nil {
			c.w.errf("open %s/%s: %v", path, sub, err)
			continue
		}
		c.compare(sc, fd, path+"/"+sub, sub+"/", sums, seen, true, func(string) bool { return true })
	}
	sc.complete = !c.w.stop
	for k := range sums {
		if !seen[k] && !strings.HasPrefix(k, "wp-content/") {
			sc.Missing++
		}
	}
	if !sc.complete {
		sc.Missing = 0 // not known: the walk did not finish
	}
	return sc
}

func (c *checker) plugins(ifd int, path string, ic *InstallChecksums) {
	pfd, err := openBeneath(ifd, "wp-content/plugins")
	if err != nil {
		return
	}
	var dirs []string
	c.w.walkDir(pfd, path+"/wp-content/plugins", 0, func(_ int, e *dirent, _ int) bool {
		if e.isDir() {
			dirs = append(dirs, e.name)
		}
		return false
	}, nil)
	sort.Strings(dirs)
	if len(dirs) > maxPluginsPerInstall {
		c.w.errf("%s: %d plugin directories, only the first %d checked", path, len(dirs), maxPluginsPerInstall)
		dirs = dirs[:maxPluginsPerInstall]
	}
	for _, slug := range dirs {
		if c.w.stop {
			return
		}
		pc := &PluginCheck{Slug: slug}
		pc.SetCheck = *newSetCheck()
		ic.Plugins = append(ic.Plugins, pc)
		c.plugin(ifd, path, pc)
		if pc.Unverified != "" {
			ic.PluginsUnverified = append(ic.PluginsUnverified, slug)
		}
	}
}

func (c *checker) plugin(ifd int, path string, pc *PluginCheck) {
	if c.src == nil {
		pc.Unverified = "no checksum source on this node"
		return
	}
	if !slugRe.MatchString(pc.Slug) {
		pc.Unverified = "directory name is not a wordpress.org slug"
		return
	}
	dfd, err := openBeneath(ifd, "wp-content/plugins/"+pc.Slug)
	if err != nil {
		pc.Unverified = "directory could not be opened: " + err.Error()
		return
	}
	pc.Version = c.pluginVersion(dfd, path+"/wp-content/plugins/"+pc.Slug)
	if !versionRe.MatchString(pc.Version) {
		unix.Close(dfd)
		pc.Version = ""
		pc.Unverified = "no plugin header with a version"
		return
	}
	sums, err := c.src.Plugin(c.ctx, pc.Slug, pc.Version)
	if err != nil {
		unix.Close(dfd)
		pc.Unverified = "checksums unavailable: " + err.Error()
		return
	}
	if sums == nil {
		unix.Close(dfd)
		pc.Unverified = "no checksums published (not a wordpress.org plugin, or this version is not)"
		return
	}
	pc.Source = pc.Slug + " " + pc.Version
	seen := map[string]bool{}
	c.compare(&pc.SetCheck, dfd, path+"/wp-content/plugins/"+pc.Slug, "", sums, seen, true, func(string) bool { return true })
	pc.complete = !c.w.stop
	if pc.complete {
		for k := range sums {
			if !seen[k] {
				pc.Missing++
			}
		}
	}
}

// pluginVersion reads the Version header of the plugin's main file (the PHP
// file at its root that carries "Plugin Name:").
func (c *checker) pluginVersion(dfd int, path string) string {
	var names []string
	fd, err := dupFD(dfd)
	if err != nil {
		return ""
	}
	c.w.walkDir(fd, path, 0, func(_ int, e *dirent, _ int) bool {
		if e.isReg() && strings.EqualFold(filepath.Ext(e.name), ".php") {
			names = append(names, e.name)
		}
		return false
	}, nil)
	for _, n := range names {
		b, _, err := readFileAt(dfd, n, 8<<10)
		if err != nil || !pluginNameRe.Match(b) {
			continue
		}
		if m := pluginVerRe.FindSubmatch(b); m != nil {
			return string(m[1])
		}
		return ""
	}
	return ""
}

// compare walks the directory open at fd (closed here) against sums. base
// is the prefix of its entries' keys in sums; extraOK says whether a PHP
// file the release lacks is reported.
func (c *checker) compare(sc *SetCheck, fd int, path, base string, sums map[string][]string, seen map[string]bool, recurse bool, extraOK func(rel string) bool) {
	c.w.walkDir(fd, path, 0, func(pfd int, e *dirent, _ int) bool {
		rel := base + strings.TrimPrefix(e.path, path+"/")
		if e.isDir() {
			return recurse
		}
		want, known := sums[rel]
		if known {
			seen[rel] = true
		}
		switch {
		case e.isLink():
			if known {
				c.modified(sc, rel+" (a symlink where the release has a file)", e.name)
			}
		case !e.isReg():
		case known:
			sc.Checked++
			sum, err := c.hash(pfd, e)
			switch {
			case err != nil:
				if len(sc.NotHashed) < listCap {
					sc.NotHashed = append(sc.NotHashed, rel+": "+err.Error())
				}
			case !contains(want, sum):
				c.modified(sc, rel, e.name)
			}
		case isPHP(e.name) && extraOK(rel):
			sc.ExtraPHPCount++
			if len(sc.ExtraPHP) < listCap {
				sc.ExtraPHP = append(sc.ExtraPHP, rel)
			}
		}
		return false
	}, nil)
}

func (c *checker) modified(sc *SetCheck, rel, name string) {
	if codeFile(name) {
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
	fd, err := unix.Openat(pfd, e.name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return "", err
	}
	f := os.NewFile(uintptr(fd), e.path)
	defer f.Close()
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return "", err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Dev != e.st.Dev || st.Ino != e.st.Ino {
		return "", errChanged
	}
	h := md5.New()
	if _, err := io.Copy(h, io.LimitReader(f, maxHashSize)); err != nil {
		return "", err
	}
	c.rep.FilesHashed++
	if time.Now().After(c.w.deadline) {
		c.w.truncate(c.w.deadlineWhy)
		c.w.stop = true
	}
	return hex.EncodeToString(h.Sum(nil)), nil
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
	for _, ic := range rep.Installs {
		p := ic.Path
		if c := ic.Core; c != nil {
			if c.Unverified != "" {
				add("info", "core_unverified", p, "core not compared: %s", c.Unverified)
			}
			if c.ModifiedCount > 0 {
				add("high", "core_modified", p, "%d core code file(s) differ from %s (first: %s)", c.ModifiedCount, c.Source, first(c.Modified))
			}
			var inTree, atRoot []string
			for _, x := range c.ExtraPHP {
				if strings.Contains(x, "/") {
					inTree = append(inTree, x)
				} else {
					atRoot = append(atRoot, x)
				}
			}
			if len(inTree) > 0 {
				add("high", "core_extra_php", p, "%d PHP file(s) in wp-admin/ or wp-includes/ that %s does not have (first: %s)", len(inTree), c.Source, inTree[0])
			}
			if len(atRoot) > 0 {
				add("medium", "core_root_extra_php", p, "%d PHP file(s) at the install root that are not WordPress's (another app, or a dropper; first: %s)", len(atRoot), atRoot[0])
			}
			if c.ExtraPHPCount > len(c.ExtraPHP) {
				add("info", "core_extra_php_capped", p, "%d extra PHP files in all, only %d listed", c.ExtraPHPCount, len(c.ExtraPHP))
			}
			if c.ModifiedOtherCount > 0 {
				add("info", "core_modified_other", p, "%d other core file(s) differ (css, txt, translations; first: %s)", c.ModifiedOtherCount, first(c.ModifiedOther))
			}
		}
		for _, pc := range ic.Plugins {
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
		}
		if n := len(ic.PluginsUnverified); n > 0 {
			add("info", "plugins_unverified", p, "%d plugin(s) not compared (premium, custom, or no checksums for that version): %s", n, strings.Join(capN(ic.PluginsUnverified, 20), ", "))
		}
	}
	if len(rep.Errors) > 0 {
		add("info", "scan_incomplete", "", "%d read error(s) during the check (see errors); what they hid is unknown, not clean", len(rep.Errors))
	}
}
