// Package cronrisk is the ONE list of cron-line shapes CFM calls suspicious:
// a line fetching and running code, or running from a world-writable place,
// the usual persistence of a hacked account. Account forensics
// (internal/acctforensics) and the persistence audit (internal/persistaudit)
// both read it; never keep a second copy.
//
// Measured on the fleet (2026-12-04) before it was tightened: a bare `/tmp/`
// matched CageFS's `.cagefs/tmp/` and an account's own `/home/x/tmp/`, and
// `\beval\b` matched `wp eval-file`. A world-writable directory now counts
// only as an absolute path (`/tmp/…` after a space, quote, backtick, `=`,
// `:`, `/`, `.` or a shell operator) or a `cd` into it, and `eval` only as a
// word (after a space, quote or shell operator) followed by a space, a quote
// or `$`. A `/tmp` path does not count where nothing runs from it: an output
// redirection's target (`> /tmp/cron.log`), the arguments of a cleanup
// command (`find`, `rm`, `tmpwatch`, `tmpreaper`), or an ordinary variable
// set before the command (`TMPDIR=/tmp/x`; a search-path variable such as
// PATH or LD_PRELOAD still counts).
//
// A flag is a reason to look, never a verdict: `nohup` stays, though a
// queue worker run that way is legitimate (a cron line starting one is
// still worth a look: it starts another worker every time it fires).
package cronrisk

import (
	"regexp"
	"strings"
)

var suspiciousRe = regexp.MustCompile(`(?i)(` +
	// fetch | a shell or an interpreter, by name, by path or through env
	`(curl|wget|fetch)\b[^|;]*\|\s*(\S*/)?(env\s+)?((ba|da|z|k)?sh|python[0-9.]*|perl|php|ruby|node)\b` +
	// a fetch's output run as code: $(curl …), `wget …`
	"|(\\$\\(|`)\\s*(\\S*/)?(curl|wget|fetch)\\b" +
	// a fetch to a file, then run: curl -o ~/.x …; sh ~/.x
	`|(curl|wget)\b[^#]*(;|&&)\s*((ba|da|z|k)?sh|chmod)\b` +
	`|base64\s+(-d|--decode)` +
	// a reverse shell
	`|/dev/(tcp|udp)/` +
	`|\b(nc|ncat|netcat)\b[^|;]*\s-[a-z]*[ec]\b` +
	`|perl\s+-e\b|python[0-9.]*\s+-c\b|php\s+-r\b` +
	"|(^|[\\s;|&(`'\"])eval[\\s'\"$]" +
	`|\bnohup\b` +
	`)`)

// The world-writable dirs: an absolute path (also //tmp, /usr/../tmp,
// ${HOME}/../../tmp), or a cd into one. Matched on the line with its
// non-running parts taken out (tmpContext).
var tmpRe = regexp.MustCompile("(?i)((^|[\\s'\"=;|&(<>`:/.])/(dev/shm|tmp|var/tmp)/" +
	`|\bcd\s+/(dev/shm|tmp|var/tmp)\b)`)

// Suspicious reports whether a crontab line has one of the shapes above.
func Suspicious(line string) bool {
	return suspiciousRe.MatchString(line) || tmpRe.MatchString(tmpContext(line))
}

var (
	redirectRe = regexp.MustCompile(`(\d*|&)>>?\s*[^\s;|&]+`)
	segmentRe  = regexp.MustCompile(`&&|\|\||[;|]`)
	assignRe   = regexp.MustCompile(`^([A-Za-z_][A-Za-z0-9_]*)=`)
)

// Variables that decide what runs: a /tmp entry in one counts.
var runVars = map[string]bool{
	"PATH": true, "LD_PRELOAD": true, "LD_LIBRARY_PATH": true, "SHELL": true,
	"BASH_ENV": true, "ENV": true, "PYTHONPATH": true, "PERL5LIB": true,
	"NODE_PATH": true, "RUBYLIB": true,
}

var cleanupCmds = map[string]bool{"find": true, "rm": true, "tmpwatch": true, "tmpreaper": true}

// tmpContext drops the parts of a line that name a path without running
// it: redirection targets, cleanup commands' arguments, ordinary variable
// assignments ahead of a command.
func tmpContext(line string) string {
	line = redirectRe.ReplaceAllString(line, " ")
	segs := segmentRe.Split(line, -1)
	for i, seg := range segs {
		toks := strings.Fields(seg)
		if i == 0 {
			toks = skipSchedule(toks)
		}
		keepFrom := 0
		for keepFrom < len(toks) {
			m := assignRe.FindStringSubmatch(toks[keepFrom])
			if m == nil || runVars[strings.ToUpper(m[1])] {
				break
			}
			keepFrom++
		}
		toks = toks[keepFrom:]
		if isCleanup(toks) {
			toks = nil
		}
		segs[i] = strings.Join(toks, " ")
	}
	return strings.Join(segs, " ; ")
}

// skipSchedule drops a cron schedule (@reboot, or five time fields).
func skipSchedule(toks []string) []string {
	if len(toks) > 0 && strings.HasPrefix(toks[0], "@") {
		return toks[1:]
	}
	if len(toks) > 5 && !strings.Contains(toks[0], "=") {
		for _, t := range toks[:5] {
			if strings.Trim(t, "0123456789*/,-") != "" && !isNameField(t) {
				return toks
			}
		}
		return toks[5:]
	}
	return toks
}

// isNameField: a month or weekday name (jan, mon-fri).
func isNameField(t string) bool {
	return strings.Trim(strings.ToLower(t), "abcdefghijklmnopqrstuvwxyz0123456789*/,-") == ""
}

// isCleanup: the command (or, in /etc/crontab and cron.d, the one after the
// user field) is a cleanup command, by name or path.
func isCleanup(toks []string) bool {
	for i := 0; i < len(toks) && i < 2; i++ {
		t := toks[i]
		if j := strings.LastIndex(t, "/"); j >= 0 {
			t = t[j+1:]
		}
		if cleanupCmds[t] {
			return true
		}
		if strings.Contains(toks[i], "/") {
			return false
		}
	}
	return false
}
