package detconf

import "strings"

// CleanScalar prepares a raw config value for numeric / bool / duration
// parsing. It drops any inline "; comment" / "# comment" (a scalar value never
// contains ';' or '#' legitimately) and strips surrounding quotes/space.
//
// It deliberately does NOT use StripInlineComment's quote-aware scan.
// Before 2026-11-17 the section parser left an embedded quote when a *quoted*
// value carried an inline comment (`EVERY = "20s" ; note` was stored as
// `20s" ; note`), and a quote-aware scan treated that stray quote as opening a
// string and never found the ';' — which is exactly what broke the STRING
// readers (CleanValue: `BLOCK = "15m" ; note` read as no block at
// all). The parser now stores such a value as `20s` (unquoteValue);
// cutting at the first ';'/'#' here stays as the scalar readers' own guard.
//
// Without this, the detectors' kvInt/kvBool/kvDur parsed the raw string, failed, and silently
// fell back to the default — so `SQLI = 1 ; note` (and, historically, the
// suspicious-vhost challenge thresholds and the /tmp cleanup gate) never took
// the configured value. See CLAUDE.md §5.
func CleanScalar(v string) string {
	if i := strings.IndexAny(v, ";#"); i >= 0 {
		v = v[:i]
	}
	return strings.Trim(strings.TrimSpace(v), `"'`)
}
