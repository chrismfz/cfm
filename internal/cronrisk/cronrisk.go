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
// or `$`.
package cronrisk

import "regexp"

var suspiciousRe = regexp.MustCompile(`(?i)(` +
	// fetch | a shell or an interpreter, by name or by path
	`(curl|wget|fetch)\b[^|;]*\|\s*(\S*/)?((ba|da|z|k)?sh|python[0-9.]*|perl|php|ruby|node)\b` +
	`|base64\s+(-d|--decode)` +
	// run from a world-writable dir: an absolute path (also //tmp,
	// /usr/../tmp, ${HOME}/../../tmp), or a cd into one
	"|(^|[\\s'\"=;|&(<>`:/.])/(dev/shm|tmp|var/tmp)/" +
	`|\bcd\s+/(dev/shm|tmp|var/tmp)\b` +
	`|perl\s+-e\b|python[0-9.]*\s+-c\b|php\s+-r\b` +
	"|(^|[\\s;|&(`'\"])eval[\\s'\"$]" +
	`|\bnohup\b` +
	`)`)

// Suspicious reports whether a crontab line has one of the shapes above.
func Suspicious(line string) bool { return suspiciousRe.MatchString(line) }
