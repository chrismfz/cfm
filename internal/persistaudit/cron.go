package persistaudit

// cron.go — the crontab side of the scan: every user's spool file (EL's
// /var/spool/cron/<user>, Debian's /var/spool/cron/crontabs/<user>),
// /etc/crontab and /etc/cron.d/*.

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"cfm/internal/cronrisk"
	"cfm/internal/safefs"
)

const (
	maxCronFileBytes = 64 << 10
	maxCronEntries   = 500
	maxCronLineLen   = 2000
)

// The crontab locations; vars so tests point them at a fixture.
var (
	cronSpoolDirs   = []string{"/var/spool/cron", "/var/spool/cron/crontabs"}
	cronSystemFiles = []string{"/etc/crontab"}
	cronSystemDirs  = []string{"/etc/cron.d"}
)

func (s *scanner) scanCron(snap *Snapshot) {
	for _, d := range s.cronSpoolDirs {
		s.scanCronDir(snap, d, "")
	}
	for _, p := range s.cronSystemFiles {
		if cf := readCronFile(p, "system"); cf != nil {
			snap.CronFiles = append(snap.CronFiles, *cf)
		}
	}
	for _, d := range s.cronSystemDirs {
		s.scanCronDir(snap, d, "system")
	}
}

// scanCronDir reads every crontab in dir. account "" means the spool: the
// file's name is its user.
func (s *scanner) scanCronDir(snap *Snapshot, dir, account string) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			snap.UnreadDirs = append(snap.UnreadDirs, dir)
			snap.Errors = append(snap.Errors, "list "+dir+": "+err.Error())
		}
		return
	}
	for _, e := range ents {
		name := e.Name()
		// cron skips dot files; crontab(1) stages its edit as tmp.* in the
		// spool and renames it in place.
		if e.IsDir() || notACrontab(name) || account == "" && strings.HasPrefix(name, "tmp.") {
			continue
		}
		acct := account
		if acct == "" {
			acct = name
		}
		if cf := readCronFile(filepath.Join(dir, name), acct); cf != nil {
			snap.CronFiles = append(snap.CronFiles, *cf)
		}
	}
}

// readCronFile reads one crontab without following a symlink at its path
// (the directories are root's own); nil when it does not exist.
func readCronFile(path, account string) *CronFile {
	cf := &CronFile{Path: path, Account: account, Owner: -1, Entries: []CronEntry{}}
	f, err := safefs.OpenRegular(path)
	if err != nil {
		if t, lerr := os.Readlink(path); lerr == nil {
			cf.Symlink = t
			cf.Unread = true
			cf.Flags = []string{"symlink"}
			return cf
		}
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		cf.Error = err.Error()
		return cf
	}
	defer f.Close()
	fillStat(f, &cf.Mode, &cf.Owner, &cf.Size, &cf.MTime)
	// A spool file is root's (cronie, 0600) or its user's with the crontab
	// group (Debian, 0600): any group or world write is wrong.
	if m, err := strconv.ParseUint(cf.Mode, 8, 32); err == nil && m&0o022 != 0 {
		cf.Flags = append(cf.Flags, "group_or_world_writable")
	}
	b, truncated, sum, err := readCapped(f, maxCronFileBytes)
	if err != nil {
		cf.Error = err.Error()
		return cf
	}
	cf.Truncated, cf.ContentHash = truncated, sum
	for _, ln := range strings.Split(string(b), "\n") {
		ln = strings.TrimSpace(ln)
		if ln == "" || strings.HasPrefix(ln, "#") {
			continue
		}
		if len(cf.Entries) >= maxCronEntries {
			cf.Truncated = true
			break
		}
		cf.Entries = append(cf.Entries, CronEntry{Line: clip(ln, maxCronLineLen), Hash: lineHash(ln), Flags: cronFlags(ln)})
	}
	if cf.Truncated {
		cf.Flags = append(cf.Flags, "truncated")
	}
	return cf
}

func lineHash(ln string) string {
	sum := sha256.Sum256([]byte(ln))
	return hex.EncodeToString(sum[:12])
}

// notACrontab: names cron itself skips (cronie: dot files, editor backups,
// rpm's leftovers; Debian's package-manager leftovers).
func notACrontab(name string) bool {
	if strings.HasPrefix(name, ".") || strings.HasSuffix(name, "~") || strings.Contains(name, ".dpkg-") {
		return true
	}
	for _, suf := range []string{".rpmnew", ".rpmsave", ".rpmorig", ".swp"} {
		if strings.HasSuffix(name, suf) {
			return true
		}
	}
	return false
}

func cronFlags(ln string) []string {
	var fl []string
	if cronrisk.Suspicious(ln) {
		fl = append(fl, "suspicious")
	}
	if strings.HasPrefix(strings.ToLower(ln), "@reboot") {
		fl = append(fl, "reboot")
	}
	return fl
}
