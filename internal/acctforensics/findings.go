package acctforensics

// findings.go — the crontab read and the triage list built from everything
// the scan collected.

import (
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"regexp"
	"strings"
)

var defaultCronDirs = []string{"/var/spool/cron", "/var/spool/cron/crontabs"}

// cronSuspiciousRe: a cron line fetching and running code, or running from a
// world-writable place, is the usual persistence of a hacked account.
var cronSuspiciousRe = regexp.MustCompile(`(?i)((curl|wget|fetch)\b[^|;]*\|\s*(ba)?sh|base64\s+(-d|--decode)|/dev/shm/|/tmp/|/var/tmp/|perl\s+-e|python[0-9.]*\s+-c|php\s+-r|\beval\b|nohup\b)`)

func (s *Scanner) readCrontab(name string, rep *Report) *Crontab {
	dirs := s.CronDirs
	if dirs == nil {
		dirs = defaultCronDirs
	}
	for _, d := range dirs {
		p := filepath.Join(d, name)
		b, _, err := readSmall(p, 64<<10)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			// Not "no crontab": the persistence check did not run.
			return &Crontab{Path: p, Error: err.Error()}
		}
		c := &Crontab{Path: p, Found: true, Lines: []string{}, Suspicious: []string{}}
		for _, ln := range strings.Split(string(b), "\n") {
			ln = strings.TrimSpace(ln)
			if ln == "" || strings.HasPrefix(ln, "#") {
				continue
			}
			if len(c.Lines) < listCap {
				c.Lines = append(c.Lines, ln)
			}
			if cronSuspiciousRe.MatchString(ln) && len(c.Suspicious) < listCap {
				c.Suspicious = append(c.Suspicious, ln)
			}
		}
		return c
	}
	return &Crontab{Found: false}
}

func addFileFindings(rep *Report) {
	add := func(sev, kind, install, format string, a ...any) {
		rep.Findings = append(rep.Findings, Finding{Severity: sev, Kind: kind, Install: install, Detail: fmt.Sprintf(format, a...)})
	}

	// An incident name at an install's root is also met by the home walk:
	// keep it on the install only.
	onInstall := map[string]bool{}
	for _, in := range rep.Installs {
		for _, h := range in.IOCHits {
			onInstall[h.Path] = true
		}
	}
	outside := rep.IOCHits[:0]
	for _, h := range rep.IOCHits {
		if !onInstall[h.Path] {
			outside = append(outside, h)
		}
	}
	rep.IOCHits = outside

	for _, in := range rep.Installs {
		p := in.Path
		for _, h := range in.IOCHits {
			add("high", "ioc_name", p, "%s: %s", h.Path, h.Why)
		}
		if in.PHPInUploadsCount > 0 {
			add("high", "php_in_uploads", p, "%d PHP file(s) under wp-content/uploads (first: %s)", in.PHPInUploadsCount, in.PHPInUploads[0].Path)
		}
		if len(in.PHPInCacheIOC) > 0 {
			add("high", "php_in_cache", p, "%d PHP file(s) in wp-content/cache/background-css or fonts (the WP Rocket CVE-2026-125812 drop; first: %s)", len(in.PHPInCacheIOC), in.PHPInCacheIOC[0].Path)
		}
		for _, m := range in.MuPlugins {
			if m.Mtime.After(rep.Since) || m.Ctime.After(rep.Since) {
				add("medium", "mu_plugin_changed", p, "%s changed in the window (mu-plugins load on every request and do not show in the plugin list)", m.Path)
			}
		}
		if in.ZeroBytePHPCount > 0 {
			add("medium", "zero_byte_php", p, "%d empty PHP file(s), often a webshell a scanner emptied (first: %s)", in.ZeroBytePHPCount, in.ZeroBytePHP[0].Path)
		}
		if in.CoreChangedCount > 0 {
			add("medium", "core_changed", p, "%d PHP file(s) in wp-admin/, wp-includes/ or the install root changed in the window (a core update does this too; WordPress %s; first: %s)", in.CoreChangedCount, orDash(in.WPVersion), in.CoreChanged[0].Path)
		}
		if in.Config != nil && in.Config.Error != "" {
			add("info", "wp_config", p, "wp-config.php: %s", in.Config.Error)
		}
		if in.Config != nil {
			for _, a := range in.Config.Ambiguous {
				add("medium", "wp_config_ambiguous", p, "%s: %s (a decoy in a string or a dead branch can point the database check elsewhere: check which one runs)", in.Config.Path, a)
			}
		}
		addDBFindings(add, in)
	}
	for _, h := range rep.IOCHits {
		add("high", "ioc_name", "", "%s: %s", h.Path, h.Why)
	}
	for _, sl := range rep.SymlinksOut {
		add("high", "symlink_out_of_home", "", "%s -> %s", sl.Path, sl.Target)
	}
	for _, h := range rep.HtaccessChanged {
		add("medium", "htaccess_changed", "", "%s changed in the window", h.Path)
	}
	if rep.Crontab != nil && rep.Crontab.Error != "" {
		add("medium", "crontab_unreadable", "", "%s: %s (the cron check did not run)", rep.Crontab.Path, rep.Crontab.Error)
	}
	if len(rep.Errors) > 0 {
		add("info", "scan_incomplete", "", "%d read error(s) during the scan (see errors); what they hid is unknown, not clean", len(rep.Errors))
	}
	if rep.Crontab != nil {
		for _, l := range rep.Crontab.Suspicious {
			add("medium", "cron_suspicious", "", "%s", l)
		}
	}
	if len(rep.Installs) == 0 && !rep.Truncated {
		rep.Notes = append(rep.Notes, "no WordPress install found under the home; only names, symlinks, .htaccess and the crontab were checked")
	}
}

func addDBFindings(add func(sev, kind, install, format string, a ...any), in *Install) {
	d := in.DB
	if d == nil {
		return
	}
	p := in.Path
	if d.Skipped != "" {
		add("info", "db_not_read", p, "%s", d.Skipped)
		return
	}
	for _, e := range d.Errors {
		add("info", "db_query_failed", p, "%s", e)
	}
	if len(d.Errors) == 0 && d.SiteURL == "" {
		add("medium", "db_no_siteurl", p, "the database read has no siteurl: wp-config.php may name a database this site does not use (an empty decoy reads as clean)")
	}
	if d.AdminCountCapped {
		add("info", "admin_count_capped", p, "more than %d administrators; only the first were read", d.AdminCount)
	}
	for _, a := range d.Admins {
		for _, f := range a.Flags {
			sev := "medium"
			switch f {
			case "duplicate_login", "caps_not_written_by_wordpress", "registered_in_window":
				sev = "high"
			}
			add(sev, "admin_"+f, p, "administrator %q (id %d, %s, registered %s)", a.Login, a.ID, orDash(a.Email), a.Registered)
		}
	}
	for _, pl := range d.ActivePlugins {
		dir, _, _ := strings.Cut(pl, "/")
		if why, ok := iocPluginDirs[dir]; ok {
			add("high", "ioc_plugin_active", p, "active plugin %s: %s", pl, why)
		}
		for pre, why := range iocPluginPrefixes {
			if strings.HasPrefix(dir, pre) {
				add("high", "ioc_plugin_active", p, "active plugin %s: %s", pl, why)
			}
		}
	}
	for _, st := range []struct {
		name string
		r    *SnippetReport
	}{{"WPCode", d.WPCode}, {"Code Snippets", d.CodeSnippets}} {
		if st.r == nil {
			continue
		}
		if st.r.Error != "" {
			add("info", "snippets_unread", p, "%s snippets could not be read: %s", st.name, st.r.Error)
		}
		for _, sn := range st.r.Suspicious {
			sev := "medium"
			if sn.Strength == "strong" {
				sev = "high"
			}
			add(sev, "snippet_suspicious", p, "%s snippet %d %q (%s, modified %s) uses %s", st.name, sn.ID, sn.Title, sn.Status, sn.Modified, strings.Join(sn.Matches, ", "))
		}
	}
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
