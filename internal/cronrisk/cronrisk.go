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
// `:` or a shell operator), and `eval` only as a word followed by a space, a
// quote or `$`.
package cronrisk

import "regexp"

var suspiciousRe = regexp.MustCompile(`(?i)(` +
	`(curl|wget|fetch)\b[^|;]*\|\s*(ba)?sh\b` + // fetch | sh
	`|base64\s+(-d|--decode)` +
	"|(^|[\\s'\"=;|&(<>`:])/(dev/shm|tmp|var/tmp)/" + // run from a world-writable dir
	`|perl\s+-e\b|python[0-9.]*\s+-c\b|php\s+-r\b` +
	"|(^|[\\s;|&(`])eval[\\s'\"$]" +
	`|\bnohup\b` +
	`)`)

// Suspicious reports whether a crontab line has one of the shapes above.
func Suspicious(line string) bool { return suspiciousRe.MatchString(line) }
