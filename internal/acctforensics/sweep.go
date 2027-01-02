package acctforensics

// sweep.go — the light read the nightly WordPress sweep does of every
// account (internal/wpsweep, docs/wp-sweep.md): which installs there are,
// who administers them, and which plugins they hold. The triage's rules hold
// (no customer code run, no symlink followed, nothing written); its file
// walks (uploads, core, changed files) are left to account_forensics.

import (
	"context"
	"errors"
	"sort"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// maxSweepPlugins bounds the plugins listed per install.
const maxSweepPlugins = 500

// SweepInstall is one WordPress install as the sweep sees it.
type SweepInstall struct {
	Path      string
	WPVersion string
	// DB and Prefix name its tables ("" when wp-config.php gave none).
	DB, Prefix string
	SiteURL    string
	// AdminsRead: the administrators were read. False: unknown (DBError
	// says why), never "none".
	AdminsRead bool
	Admins     []Admin
	// DuplicatesRead: the duplicate_login flag could be set.
	DuplicatesRead bool
	// ActiveRead: the list of active plugins was read.
	ActiveRead bool
	DBError    string
	// PluginsRead: wp-content/plugins and mu-plugins were listed to their
	// end.
	PluginsRead bool
	Plugins     []SweepPlugin
	// Implants are mu-plugins and plugin directories with an incident's name
	// (walk.go). Tools a site may have on purpose (wp-file-manager) are not.
	Implants []IOCHit
}

// SweepPlugin is one plugin on disk.
type SweepPlugin struct {
	Slug string
	// Version is its header's; "" when it has none that could be read.
	Version string
	Active  bool
}

// SweepReport is one account's sweep.
type SweepReport struct {
	User     string
	Installs []*SweepInstall
	// Databases are the account's own in cPanel's map (nil: no map): whose
	// database a trigger sits in.
	Databases []string
	// Partial: why the home was not walked to its end; an install missing
	// from Installs is then unknown, not gone.
	Partial string
}

// SweepAccount reads one account.
func (s *Scanner) SweepAccount(ctx context.Context, name string) (*SweepReport, error) {
	acct, err := s.openAccount(name)
	if err != nil {
		return nil, err
	}
	defer acct.close()
	sc := *s
	sc.sweep = true
	budget := sc.Budget
	if budget <= 0 {
		budget = DefaultBudget
	}
	maxEntries := sc.MaxEntries
	if maxEntries <= 0 {
		maxEntries = DefaultMaxEntries
	}
	rep := &Report{User: acct.name, Since: sc.now().UTC()}
	w := &walker{
		rep: rep, uid: acct.uid, home: acct.walkHome, inside: acct.inside, homefd: acct.homefd, since: rep.Since,
		seenLink: map[string]bool{}, seenHt: map[string]bool{}, max: maxEntries, ctx: ctx,
	}
	start := time.Now()
	w.phase(start.Add(budget*7/10), "time budget spent (discovery)")
	w.discover()
	out := &SweepReport{User: acct.name}
	if dbs, ok, err := sc.cpanelDBs(acct.name); ok && err == nil {
		out.Databases = sortedSet(dbs)
	}
	// Partial is about discovery alone: a later cut or read error leaves an
	// install's own PluginsRead / AdminsRead false.
	switch {
	case rep.Truncated:
		out.Partial = rep.TruncatedReason
	case len(rep.Errors) > 0:
		out.Partial = rep.Errors[0] // a directory not listed can hide an install
	}
	w.phase(start.Add(budget), "time budget spent")
	byPath := map[*Install]*SweepInstall{}
	for _, in := range rep.Installs {
		si := &SweepInstall{Path: in.Path}
		out.Installs = append(out.Installs, si)
		byPath[in] = si
		w.sweepInstall(in, si)
	}
	if len(rep.Installs) > 0 {
		sc.scanDatabases(ctx, rep)
	}
	for _, in := range rep.Installs {
		byPath[in].takeDB(in)
	}
	return out, nil
}

// sweepInstall reads the install's version, config and plugin directories.
func (w *walker) sweepInstall(in *Install, si *SweepInstall) {
	ifd, err := openBeneath(w.homefd, in.rel)
	if err != nil {
		w.errf("open install %s: %v", in.Path, err)
		in.Config = &WPConfig{Error: "install directory could not be opened"}
		return
	}
	defer unix.Close(ifd)
	if b, _, err := readFileAt(ifd, "wp-includes/version.php", 64<<10); err == nil {
		if m := wpVersionRe.FindSubmatch(b); m != nil {
			si.WPVersion = string(m[1])
		}
	}
	in.Config = w.readConfig(ifd, in)
	if in.Config.Error == "" {
		si.DB, si.Prefix = in.Config.DBName, in.Config.TablePrefix
	}

	muRead := true
	if mfd, err := openBeneath(ifd, "wp-content/mu-plugins"); err != nil {
		if muRead = errors.Is(err, unix.ENOENT); !muRead {
			w.errf("%s/wp-content/mu-plugins: %v (not listed)", in.Path, err)
		}
	} else {
		w.walkDir(mfd, in.Path+"/wp-content/mu-plugins", 0, func(_ int, e *dirent, _ int) bool {
			for _, m := range iocMuPluginRe {
				if e.isReg() && m.re.MatchString(e.name) {
					si.Implants = append(si.Implants, IOCHit{Path: e.path, Why: m.why})
				}
			}
			return false
		}, nil)
	}

	base := in.Path + "/wp-content/plugins"
	pfd, err := openBeneath(ifd, "wp-content/plugins")
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			si.PluginsRead = muRead && !w.stop // no plugins directory: none
		} else {
			w.errf("%s: %v (plugins not listed)", base, err)
		}
		return
	}
	var dirs, files []string
	w.walkDir(pfd, base, 0, func(_ int, e *dirent, _ int) bool {
		switch {
		case e.isDir():
			dirs = append(dirs, e.name)
		case e.isLink():
			// Not followed: listed without a version.
			si.Plugins = append(si.Plugins, SweepPlugin{Slug: e.name})
		case e.isReg() && isPHP(e.name) && e.name != "index.php":
			files = append(files, e.name)
		}
		return false
	}, nil)
	for _, d := range dirs {
		for p, why := range iocPluginPrefixes {
			if strings.HasPrefix(d, p) {
				si.Implants = append(si.Implants, IOCHit{Path: base + "/" + d, Why: why})
			}
		}
	}
	c := &checker{w: w}
	for _, d := range dirs {
		if w.stop || len(si.Plugins) >= maxSweepPlugins {
			return // PluginsRead stays false
		}
		p := SweepPlugin{Slug: d}
		dfd, err := openBeneath(ifd, "wp-content/plugins/"+d)
		if err != nil {
			w.errf("%s/%s: %v", base, d, err)
			si.Plugins = append(si.Plugins, p)
			continue
		}
		versions, hasPHP, _, _ := c.pluginVersions(dfd, base+"/"+d, d)
		unix.Close(dfd)
		if len(versions) > 0 {
			p.Version = versions[0]
		} else if !hasPHP {
			continue // not a plugin: an empty or asset directory
		}
		si.Plugins = append(si.Plugins, p)
	}
	for _, f := range files {
		p := SweepPlugin{Slug: f}
		if b, _, err := readFileAt(ifd, "wp-content/plugins/"+f, 8<<10); err == nil && pluginNameRe.Match(b) {
			if m := pluginVerRe.FindSubmatch(b); m != nil && versionRe.Match(m[1]) {
				p.Version = string(m[1])
			}
			si.Plugins = append(si.Plugins, p)
		}
	}
	sort.Slice(si.Plugins, func(i, j int) bool { return si.Plugins[i].Slug < si.Plugins[j].Slug })
	si.PluginsRead = muRead && !w.stop
}

// takeDB copies what the database read gave.
func (si *SweepInstall) takeDB(in *Install) {
	d := in.DB
	switch {
	case d == nil:
		si.DBError = "database not read"
		return
	case d.Skipped != "":
		si.DBError = d.Skipped
		if in.Config != nil && in.Config.Error != "" {
			si.DBError += " (" + in.Config.Error + ")"
		}
		return
	}
	si.SiteURL = d.SiteURL
	si.DBError = strings.Join(d.Errors, "; ")
	si.AdminsRead, si.ActiveRead, si.DuplicatesRead = true, true, true
	for _, e := range d.Errors {
		if strings.HasPrefix(e, "administrators: ") {
			si.AdminsRead = false
		}
		if strings.HasPrefix(e, "options: ") {
			si.ActiveRead = false
		}
		if strings.HasPrefix(e, "duplicate logins: ") {
			si.DuplicatesRead = false
		}
	}
	if d.AdminCount > len(d.Admins) {
		// A cut list cannot say who is new.
		si.AdminsRead = false
		si.DBError = strings.TrimPrefix(si.DBError+"; more administrators than are listed", "; ")
	}
	if si.AdminsRead {
		si.Admins = d.Admins
	}
	if si.ActiveRead {
		active := map[string]bool{}
		for _, p := range d.ActivePlugins {
			dir, _, _ := strings.Cut(p, "/")
			active[dir] = true
		}
		for i := range si.Plugins {
			si.Plugins[i].Active = active[si.Plugins[i].Slug]
		}
	}
}
