// internal/webdetector/challenge_rules.go
package webdetector

import (
	"fmt"
	"net"
	"regexp"
	"sort"
	"strings"
	"time"
	"strconv"
        "cfm/internal/logging"
	core "cfm/internal/detectors/core"
	"cfm/internal/firewall"

)

// chalRule supports "N:substring" overrides like MALPATH: the same rule
// shape, so both lists share ruleSubs and one pathMatcher.
type chalRule = malRule

type chalCtx struct {
    Host   string
    URI    string
    Method string
    Status int
    UA     string
    Sub    string // matched substring (rule)
    TS     float64
}


// hostMatch returns true if host matches pattern using one of:
//   - exact host: "example.com"
//   - suffix-domain wildcard: "*.example.com"
//   - prefix-label wildcard: "cpanel.*"
func hostMatch(host, pattern string) bool {
    host = strings.ToLower(strings.TrimSpace(host))
    pattern = strings.ToLower(strings.TrimSpace(pattern))
    if host == "" || pattern == "" {
        return false
    }
    if strings.HasPrefix(pattern, "*.") {
        pattern = strings.TrimPrefix(pattern, "*.")
    }
    if strings.HasSuffix(pattern, ".*") {
        base := strings.TrimSuffix(pattern, ".*")
        if base == "" {
            return false
        }
        return strings.HasPrefix(host, base+".")
    }
    if host == pattern {
        return true
    }
    return strings.HasSuffix(host, "."+pattern)
}

func hostMatchAny(host string, patterns []string) bool {
    for _, p := range patterns {
        if hostMatch(host, p) {
            return true
        }
    }
    return false
}


func isMachineStyleEndpointGo(uri string) bool {
	u := strings.ToLower(strings.TrimSpace(uri))
	if u == "" {
		return false
	}

	// Magento token endpoints
	if strings.Contains(u, "/rest/v1/integration/admin/token") { return true}
	if strings.Contains(u, "/rest/v1/integration/customer/token") {return true}
	// WooCommerce / WP API
	if strings.Contains(u, "/wp-json/wc/") {return true}
	if strings.Contains(u, "/wp-json/wc-") {return true}
	if strings.Contains(u, "/wp-json/wc_") {return true}

	// Known app-to-app/payment style routes
	if strings.Contains(u, "/shop-api/") {return true}
	if strings.Contains(u, "/transaction-payment-created") {return true}
	if strings.Contains(u, "/payments_methods_endpoint") {return true}
	// Generic machine endpoints
	if strings.Contains(u, "/webhook") {return true}
	if strings.Contains(u, "/callback") {return true}
	if strings.Contains(u, "/oauth") {return true}
	if strings.Contains(u, "/auth/token") {return true}
	if strings.Contains(u, "/api") {return true}
	if strings.Contains(u, "/auth/realms/") { return true }       // Keycloak
	if strings.Contains(u, "/realms/") { return true }
	if strings.Contains(u, "/protocol/openid-connect/") { return true }
	if strings.Contains(u, "/.well-known/openid-configuration") { return true }
	if strings.Contains(u, "/.well-known/jwks.json") { return true }
	if strings.Contains(u, "/sso/") { return true }
	if strings.Contains(u, "/stripe/webhook") { return true }
	if strings.Contains(u, "/paypal/ipn") { return true }
	if strings.Contains(u, "/adyen/") { return true }
	if strings.Contains(u, "/checkout/webhook") { return true }
	if strings.Contains(u, "/payment/callback") { return true }
	if strings.Contains(u, "/github/webhook") { return true }
	if strings.Contains(u, "/gitlab/webhook") { return true }
	if strings.Contains(u, "/bitbucket-hook") { return true }
	if strings.Contains(u, "/slack/webhook") { return true }
	if strings.Contains(u, "/telegram/webhook") { return true }
	if strings.Contains(u, "/rest/") { return true }              // BUT consider scoping tighter
	if strings.Contains(u, "/graphql") { return true }
	if strings.Contains(u, "/wp-json/") { return true }           // broader but common
	if strings.Contains(u, "/wc-api/") { return true }            // legacy Woo
	if strings.Contains(u, "/?wc-api=") { return true }           // PayPal/Stripe callbacks
	if strings.Contains(u, "/mobile-api/") { return true }
	if strings.Contains(u, "/client-api/") { return true }
	if strings.Contains(u, "/public-api/") { return true }
	if strings.Contains(u, "/upload") { return true }
	if strings.Contains(u, "/queue") { return true }
	if strings.Contains(u, "/jobs") { return true }


	return false
}

// isChallengeExemptEndpoint reports whether uri is a machine-to-machine API
// endpoint that must NOT receive an interactive JS challenge even when its
// vhost is under a *vhost-wide* challenge (auto-suspicious score / CHALLENGE_VHOST).
//
// This is a DELIBERATELY NARROW, high-confidence subset of
// isMachineStyleEndpointGo — the two lists serve different purposes and must
// not be merged. isMachineStyleEndpointGo only stops these paths from
// *inflating* the suspicious-vhost score (broad is harmless there); this list
// *suppresses enforcement*, so a too-broad entry (/api, /rest/, /upload, …)
// would be a challenge-bypass hole during a real attack. Keep it tight: only
// endpoints consumed by non-browser server-to-server clients that cannot solve
// a challenge and that are low-value as browser-scanner crawl targets.
//
// Enforcement stays in force elsewhere: the caller applies this only to the
// vhost-wide challenge and only for IPs not individually challenged/blocked;
// the WAF rule engine and per-IP autoblock still inspect these paths.
//
// uri is the path only (the caller has already stripped the query string), so
// query-arg APIs (OpenCart index.php?route=api/…, ?wc-api=) are intentionally
// not matched — add them via their path form, not by widening this set.
//
// Matching is substring (Contains), not prefix — deliberately, so it tolerates
// WordPress/Woo installed under a path prefix (/shop/wp-json/wc/…) and the
// double-slash form the edge sometimes forwards. The residual is that a token
// can appear mid-path (/wp-login.php/stripe/webhook on PATH_INFO apps); that is
// an accepted, low-value tradeoff since this only relaxes the challenge (WAF and
// per-IP autoblock still apply). The high-value vector — decorating a token to
// reach a *different* origin target via dot-segments — is closed by the
// traversal guard below (uri is NOT dot-normalised here: Lua forwards
// request_uri verbatim, '//' is preserved in our logs).
func isChallengeExemptEndpoint(uri string) bool {
	u := strings.ToLower(strings.TrimSpace(uri))
	if u == "" {
		return false
	}
	// Fail closed on anything that smells of path traversal (raw or
	// percent-encoded): a magic token must not be usable to slip a request that
	// resolves elsewhere at the origin past the vhost-wide challenge.
	if strings.Contains(u, "..") || strings.Contains(u, "%2e") {
		return false
	}
	switch {
	// WooCommerce REST — server-to-server order/stock sync (e.g. v-track).
	case strings.Contains(u, "/wp-json/wc/"),
		strings.Contains(u, "/wp-json/wc-"),
		strings.Contains(u, "/wp-json/wc_"),
		strings.Contains(u, "/wc-api/"): // legacy WooCommerce API
		return true
	// Payment-gateway webhooks / IPN — non-browser callbacks.
	case strings.Contains(u, "/stripe/webhook"),
		strings.Contains(u, "/paypal/ipn"),
		strings.Contains(u, "/adyen/"),
		strings.Contains(u, "/checkout/webhook"),
		strings.Contains(u, "/payment/callback"):
		return true
	// Known non-browser plugin integrations (fixed vendor paths). Narrow and
	// explicit on purpose; add new entries only for verified machine clients.
	case strings.Contains(u, "/ws_vtrack/"): // v-track.gr courier/tracking plugin
		return true
	}
	return false
}

// crawlerFileSitemapRe is the sitemap names the generators in use write at
// the site root: sitemap.xml / sitemap_index.xml / sitemap-index.xml /
// sitemap<N>.xml / sitemap-<part>.xml (Jetpack sitemap-1, Google XML Sitemaps
// sitemap-misc), sitemaps.xml (SEOPress), Yoast and Rank Math's
// <type>-sitemap<N>.xml, and WordPress core's wp-sitemap.xml /
// wp-sitemap-<a>[-<b>]-<N>.xml. Lowercase only and bounded in length; the
// count of distinct names a vhost lifts is bounded by crawlerFileBudget.
var crawlerFileSitemapRe = regexp.MustCompile(
	`^/(?:sitemaps?(?:_index|-index|[0-9]{1,4}|-[a-z0-9_]{1,32})?|[a-z][a-z0-9_-]{0,31}-sitemap[0-9]{0,4}|wp-sitemap(?:-[a-z0-9_]{1,32}){0,2}(?:-[0-9]{1,4})?)\.xml(?:\.gz)?$`)

// isCrawlerFileRequest reports whether a request fetches one of the
// site-root files crawlers read before anything else: robots.txt, llms.txt /
// llms-full.txt, ads.txt / app-ads.txt, humans.txt, or a sitemap
// (crawlerFileSitemapRe). A crawler cannot solve a JS challenge; these files
// were 42 % of what the automatic arms challenged that was not a page (fleet
// read 2026-12-08: docs/challenge-arming.md §3, the journal entry of that
// evening).
//
// It decides on the decoded path the edge sends, so it is only half the test:
// the caller also requires the edge's plain=1 (the raw request target equals
// that path byte for byte and there is no query, cfm.lua), because the origin
// routes on the RAW target — `/%73earch/x/%2e%2e/%2e%2e/robots.txt` decodes to
// /robots.txt here and is a WordPress search there (the /.well-known/ lesson,
// well_known_plain). Exact names, case-sensitive, GET / HEAD, no query.
func isCrawlerFileRequest(method, path, qs string) bool {
	if qs != "" || (method != "GET" && method != "HEAD") {
		return false
	}
	switch path {
	case "/robots.txt", "/llms.txt", "/llms-full.txt", "/ads.txt", "/app-ads.txt", "/humans.txt":
		return true
	}
	return crawlerFileSitemapRe.MatchString(path)
}

// automaticVhostArmReason reports whether a bridge vhost entry's reason is an
// automatic arm (challenge_rules.go): the only arms the crawler-file lift
// relaxes. A manual arm (and `attack on`, which arms one), the CHALLENGE_VHOST
// list and an unlabelled push keep challenging everything
// (docs/challenge-arming.md §3).
func automaticVhostArmReason(reason string) bool {
	return reason == "suspicious_vhost" || reason == "uniqpaths_short"
}

// crawlerFileLiftHook is the bridge's CrawlerFileLift: nil (the lift off)
// with CHALLENGE_CRAWLER_FILES = 0, else crawlerFileLiftOK.
func (e *Engine) crawlerFileLiftHook() func(host string) bool {
	if !e.cfg.ChallengeCrawlerFiles {
		return nil
	}
	return e.crawlerFileLiftOK
}

// crawlerFileLiftOK reports whether the crawler-file lift may run on host,
// from the engine's own state (never the bridge entry's Reason, which the
// latest push that extends the expiry overwrites: a uniqpaths_short push
// relabels a live manual arm). No: a host on CHALLENGE_VHOST, a host any
// active manual arm covers (exact, www → apex, a wildcard; hostMatch also
// takes every subdomain of an armed apex, which only withholds), and a host
// under attack, manual or automatic, dry run included (confirmAttackState;
// withholding fails closed).
func (e *Engine) crawlerFileLiftOK(host string) bool {
	if host == "" || hostMatchAny(host, e.cfg.ChallengeVHost) {
		return false
	}
	for pat := range e.manualChal.snapshot() {
		if hostMatch(host, pat) {
			return false
		}
	}
	manual, auto := e.confirmAttackState(host)
	return !manual && !auto
}

func (e *Engine) hostBypassed(host string) bool {
    if host == "" {
        return false
    }
    if len(e.cfg.ChallengeHostBypass) == 0 {
        return false
    }
    return hostMatchAny(host, e.cfg.ChallengeHostBypass)
}

// hostChallengeExcluded reports whether host matches the dynamic "Challenge
// excludes" store (the runtime, UI/CLI/API-managed list — MatchChallenge, incl.
// its glob/subdomain patterns). Distinct from hostBypassed (static
// CHALLENGE_HOST_BYPASS config). Until this was wired, the vhost-wide challenge
// paths (auto-suspicious + the CHALLENGE_VHOST list) only consulted
// hostBypassed, never the dynamic excludes — so a host an operator explicitly
// excluded still got vhost-challenged when its suspicious score tripped. The
// dynamic excludes were honoured ONLY per-IP (isExcluded), not at the vhost
// decision. This closes that gap.
func (e *Engine) hostChallengeExcluded(host string) bool {
    // MatchChallenge already rejects the empty host (and short-circuits when no
    // challenge excludes are configured), so no host!="" guard is needed here.
    return e.challengeExcludes != nil && e.challengeExcludes.MatchChallenge(host)
}

// tripReason is the SINGLE source of the auto-suspicious-vhost trip decision:
// the reason the long-window scorer would flag this host now
// ("uniqip_max"/"uniqip_on"/"score_on"), or "" if it would not. It is used by
// BOTH the scorer's `if !cur` branch (which applies + logs the challenge) AND
// the suppressed_by_exclude audit path (which reports the protection an exclude
// declined). One copy — so the audit line can never disagree with the real
// decision (CLAUDE.md §5: never keep a second copy of a matcher that can drift).
// The conditions here MUST equal the scorer's; callers pass e.cfg fields, which
// FillDefaults has already normalised (ScoreOn=0.70/MinUniqIP=80 when enabled).
// tripReason is the single-sourced auto-arm decision (used by BOTH the real
// arming path and the suppressed_by_exclude audit path, so they can never
// disagree — CLAUDE.md §5). It layers the RPS volume floor on top of the base
// signal decision: when the floor ENFORCES and the row is below it, no base
// trip counts — a vhost below the request-rate floor is not under a volume
// attack however botty its ratios look. In log-only mode (the default while the
// floor is 0, or when MinRPSEnforce=false) the base decision stands unchanged;
// the caller emits the would_suppress telemetry so the floor can be tuned first.
// On top of both, P2: a score_on trip arms only with
// CHALLENGE_SUSPICIOUS_VHOST_SCORE_ARM on (default off), so by default only the
// uniqIP triggers arm and the score is logged as would_arm_score_only.
func (e *Engine) tripReason(row SuspiciousRow) string {
    reason := e.tripReasonBase(row)
    // The floor gates ONLY the score path. The uniqIP modes (uniqip_max /
    // uniqip_on) exist precisely to catch DISTRIBUTED attacks — many unique IPs
    // at low per-vhost RPS — so an RPS floor must never veto them, or it would
    // defeat the very mode built for that shape.
    if reason == "score_on" && e.cfg.ChallengeSuspiciousMinRPSEnforce && e.belowChallengeRPSFloor(row) {
        return ""
    }
    // P2 (2026-12-11): the score alone arms nothing unless
    // CHALLENGE_SUSPICIOUS_VHOST_SCORE_ARM is on; the scorer logs the would-be
    // arm (action=would_arm_score_only) so the score stays a reading.
    if reason == "score_on" && !e.cfg.ChallengeSuspiciousScoreArm {
        return ""
    }
    return reason
}

// vhostAutoCooled is the automatic vhost challenge's lift test: the address
// count (armReadings) at or under UNIQIP_OFF and, where the score has a say
// (scoreHolds), the score at or under SCORE_OFF. The lift and the would_lift
// shadow (vhost_arm_ledger.go) both read it.
func (e *Engine) vhostAutoCooled(row SuspiciousRow) bool {
    uniq, score := e.armReadings(row)
    return e.cooledOn(uniq, score, e.scoreHolds())
}

func (e *Engine) cooledOn(uniq int, score float64, scoreHolds bool) bool {
    if scoreHolds && score > e.cfg.ChallengeSuspiciousScoreOff {
        return false
    }
    if e.cfg.ChallengeSuspiciousUniqIP && e.cfg.ChallengeSuspiciousUniqIPOff > 0 {
        return uniq <= e.cfg.ChallengeSuspiciousUniqIPOff
    }
    return true
}

// scoreHolds reports whether a score over SCORE_OFF keeps an armed vhost
// armed. Not by default since 2026-12-24: the score arms nothing (P2), so it
// holds nothing either. It still does with CHALLENGE_SUSPICIOUS_VHOST_SCORE_HOLD
// on, where the score can arm (or a score arm would lift at once and arm
// again), and where no uniqIP lift bar is set (the score is then the only
// lift test).
func (e *Engine) scoreHolds() bool {
    return e.cfg.ChallengeSuspiciousScoreHold || e.cfg.ChallengeSuspiciousScoreArm ||
        !e.cfg.ChallengeSuspiciousUniqIP || e.cfg.ChallengeSuspiciousUniqIPOff <= 0
}

// armReadings is the address count and the score the arm and the lift decide
// on: the row's own ones without the edge's own endpoints (the challenge page
// and the verify, own_score_shadow.go), so a vhost is neither armed nor held
// by the challenge itself. CHALLENGE_SUSPICIOUS_VHOST_COUNT_OWN = 1 counts
// them again. A horizon that held only own requests reads 0; a row that
// cannot tell (nothing summed) keeps the full readings.
func (e *Engine) armReadings(row SuspiciousRow) (uniq int, score float64) {
    switch {
    case e.cfg.ChallengeSuspiciousCountOwn:
    case row.NoOwnKnown:
        return row.UniqNoOwn, row.ScoreNoOwn
    case row.OwnKnown && row.OwnFrac > 0:
        return 0, 0
    }
    return row.UniqueIPs, row.Score
}

// overUniqMax reports the hard cap (UNIQIP_MAX), which arms and holds.
func (e *Engine) overUniqMax(row SuspiciousRow) bool {
    uniq, _ := e.armReadings(row)
    return e.cfg.ChallengeSuspiciousUniqIP && e.cfg.ChallengeSuspiciousUniqIPMax > 0 && uniq >= e.cfg.ChallengeSuspiciousUniqIPMax
}

// oldRuleField renders old_rule= on a lift: "held" when the rule before
// 2026-12-24 (own requests counted, the score holding) would have kept the
// arm on this row, else "lift". What the two switches gave, read from the log.
// A humans lift asks no cool-down, only the hard cap, then as now.
func (e *Engine) oldRuleField(row SuspiciousRow, humans bool) string {
    over := e.cfg.ChallengeSuspiciousUniqIP && e.cfg.ChallengeSuspiciousUniqIPMax > 0 && row.UniqueIPs >= e.cfg.ChallengeSuspiciousUniqIPMax
    if over || (!humans && !e.cooledOn(row.UniqueIPs, row.Score, true)) {
        return " old_rule=held"
    }
    return " old_rule=lift"
}

// tripReasonBase is the signal-only trip decision (uniqIP caps/hysteresis, then
// score-with-min-uniqIP), before the RPS volume floor is applied.
func (e *Engine) tripReasonBase(row SuspiciousRow) string {
    return e.tripOn(e.armReadings(row))
}

func (e *Engine) tripOn(uniq int, score float64) string {
    if e.cfg.ChallengeSuspiciousUniqIP {
        if e.cfg.ChallengeSuspiciousUniqIPMax > 0 && uniq >= e.cfg.ChallengeSuspiciousUniqIPMax {
            return "uniqip_max"
        }
        if e.cfg.ChallengeSuspiciousUniqIPOn > 0 && uniq >= e.cfg.ChallengeSuspiciousUniqIPOn {
            return "uniqip_on"
        }
    }
    if score >= e.cfg.ChallengeSuspiciousScoreOn && uniq >= e.cfg.ChallengeSuspiciousMinUniqIP {
        return "score_on"
    }
    return ""
}

// belowChallengeRPSFloor reports whether the vhost's request-rate is under the
// configured volume floor. A floor of 0 is "no floor" → never below.
func (e *Engine) belowChallengeRPSFloor(row SuspiciousRow) bool {
    f := e.cfg.ChallengeSuspiciousMinRPS
    return f > 0 && row.RPS < f
}

// shouldLogVhostSuppress throttles the suppressed_by_exclude audit line to at
// most once per holddown window per host.
// stampVhostSuppress marks key as logged at now without asking, for a caller
// that logged under another key and must hold this one's line back too.
func (e *Engine) stampVhostSuppress(key string, now time.Time) {
    e.vhostMu.Lock()
    defer e.vhostMu.Unlock()
    if e.vhostSuppressLoggedAt == nil {
        e.vhostSuppressLoggedAt = make(map[string]time.Time)
    }
    e.vhostSuppressLoggedAt[key] = now
}

func (e *Engine) shouldLogVhostSuppress(host string, now time.Time) bool {
    win := e.cfg.ChallengeSuspiciousHolddown
    if win <= 0 {
        win = 15 * time.Minute
    }
    e.vhostMu.Lock()
    defer e.vhostMu.Unlock()
    return e.shouldLogVhostSuppressLocked(host, now, win)
}

// shouldLogVhostSuppressLocked is shouldLogVhostSuppress for a caller that
// already holds e.vhostMu (the auto-arm closure): taking it again there
// would deadlock, the mutex not being reentrant.
func (e *Engine) shouldLogVhostSuppressLocked(host string, now time.Time, win time.Duration) bool {
    if win <= 0 {
        win = e.cfg.ChallengeSuspiciousHolddown
    }
    if win <= 0 {
        win = 15 * time.Minute
    }
    if e.vhostSuppressLoggedAt == nil {
        e.vhostSuppressLoggedAt = make(map[string]time.Time)
    }
    if last, ok := e.vhostSuppressLoggedAt[host]; ok && now.Sub(last) < win {
        return false
    }
    // The abuse-shadow signals key this per (host, ip), so a rotating swarm
    // would grow it for the Engine's life. An expired entry throttles nothing,
    // so dropping it changes no answer.
    if len(e.vhostSuppressLoggedAt) > vhostSuppressSweepAt && now.Sub(e.vhostSuppressSwept) >= time.Minute {
        for k, t := range e.vhostSuppressLoggedAt {
            if now.Sub(t) >= win {
                delete(e.vhostSuppressLoggedAt, k)
            }
        }
        e.vhostSuppressSwept = now
    }
    e.vhostSuppressLoggedAt[host] = now
    return true
}

// vhostSuppressSweepAt is the map size past which shouldLogVhostSuppress
// sweeps expired entries.
const vhostSuppressSweepAt = 4096

// keepManualOverSuppression is the shared "manual wins" handling for the
// per-host exclude and ignore guards (kind is "exclude"/"ignore"). The caller
// has already decided NOT to ClearVhost (manualChallengeCoversClear was true);
// this does the rest:
//
//   - clears the auto flag under vhostMu, so the display doesn't claim the auto
//     scorer owns a row the manual challenge is really holding (both modes);
//   - in edge (bridge) mode, when the host ITSELF carries an active manual
//     challenge, refreshes it with the host's OWN remaining TTL (not the
//     cross-variant max, which would over-extend a shorter-lived variant);
//     IGNORE_IPS and the challenge-exclude file need nothing here: they are
//     applied per request in handleDecision, as for every other manual host;
//   - throttles its log line to once per holddown per host (matching
//     suppressed_by_exclude) so a candidate host doesn't spam the log every tick.
//
// When only a SIBLING variant is manual-covered (e.g. host is an excluded apex
// whose www carries the manual), it deliberately does NOT push a challenge on
// host — that would challenge an excluded host that was never manually
// challenged. The caller's skipped clear already preserves the sibling's entry.
// With no bridge wired (tests; edge mode always wires one) there is no bridge
// entry to keep or refresh, so it only clears the auto flag and stays silent
// rather than logging a keep it did not perform.
func (e *Engine) keepManualOverSuppression(host, kind string, now time.Time) {
    func() {
        e.vhostMu.Lock()
        defer e.vhostMu.Unlock()
        if e.vhostUnderAttack[host] {
            e.vhostUnderAttack[host] = false
            e.vhostLastChange[host] = now
        }
    }()
    // The auto flag went off without a line: the arm ledger closes it
    // (vhost_arm_ledger.go; a host it never booked writes nothing).
    e.armClosed(host, "kept_manual_"+kind, now)
    if e.nginxBridge == nil {
        return
    }
    selfOK, selfExp, _ := e.manualChallengeCovering(host)
    if !selfOK {
        return
    }
    rem := time.Until(selfExp)
    if rem <= 0 {
        return
    }
    if e.cfg.ChallengeLog && e.shouldLogVhostSuppress("keepmanual:"+host, now) {
        logging.LogfCHALLENGES(
            "[challenge][vhost] action=kept_manual_over_%s host=%s manual_expires_in=%s note=%s_suppresses_auto_only",
            kind, host, rem.Round(time.Second), kind,
        )
    }
    // IGNORE_IPS and the challenge-exclude file are applied per request in
    // handleDecision (bypassed, ChalExcludeHot): nothing per IP here.
    e.nginxBridge.ChallengeVhostWithReason(host, rem, "manual")
}


func compileChalRules(list []string, defCount int) []chalRule {
	if defCount <= 0 {
		defCount = 1
	}
	out := make([]chalRule, 0, len(list))
	for _, raw := range list {
		s := strings.ToLower(strings.TrimSpace(raw))
		if s == "" {
			continue
		}
		// optional "N:pattern"
		n := defCount
		if i := strings.IndexByte(s, ':'); i > 0 {
			// try parse prefix as count
			// (ignore errors; fall back to defCount)
			var parsed int
			_, _ = fmt.Sscanf(s[:i], "%d", &parsed)
			if parsed > 0 {
				n = parsed
				s = strings.TrimSpace(s[i+1:])
			}
		}
		if s == "" {
			continue
		}
		out = append(out, chalRule{sub: s, count: n})
	}
	return out
}

// boolFlag encodes a bool as "1" or "0" for transport via Alert.Extra.
// The sink reads this to decide whether to log/notify, since it has no direct
// access to webdetector.Config.
func boolFlag(b bool) string {
	if b {
		return "1"
	}
	return "0"
}

// trackChallengePaths increments per-IP counters if path matches any challenge rule.
// Called from ingest() while engine lock is already held.
func (e *Engine) trackChallengePaths(rec LogRec, pm *pathMatchOnce, b *bucketSW) {
	if !e.cfg.ChallengePathsEnabled {
		return
	}
	if rec.IP == "" || len(e.chalRules) == 0 {
		return
	}

	path := pm.p
	if isCpanelSessionPath(path) {
		return
	}

	// count only the first matching rule per request (avoid inflation)
	ridx := pm.first(e.chalMatch)
	if ridx < 0 || ridx >= len(e.chalRules) {
		return
	}
	r := e.chalRules[ridx]
	if e.malpathExcluded(rec, pm, "CHALLENGE_PATHS") {
		return
	}

	// total challenge-path hits
	if b.ipsChalPath == nil {
		b.ipsChalPath = make(map[string]int)
	}
	b.ipsChalPath[rec.IP]++

	// per-rule counters
	if b.ipsChalRule == nil {
		b.ipsChalRule = make(map[string]map[int]int)
	}
	m := b.ipsChalRule[rec.IP]
	if m == nil {
		m = make(map[int]int)
		b.ipsChalRule[rec.IP] = m
	}
	m[ridx]++

	// store last context so we can include host/uri in alert extra
	e.chalLast[rec.IP] = chalCtx{
            Host:   rec.Host,
            URI:    path,
            Method: rec.Method,
            Status: rec.Status,
            Sub:    r.sub,
            TS:     rec.TS,
            UA:     rec.UA,
	}
}

// malpathExcluded reports whether a request that matched a malpath rule is
// carved out of the malpath checks by a host-scoped path exclude
// (`cfm webtop challenge exclude add <path> --type path --scope <host>`). It
// is decided at COUNTING time: the per-IP counters aggregate across hosts, and
// by emission time the (host, path) that matched is gone (chalLast keeps only
// the IP's last request). The store is asked at most once per request, and a
// skip is logged at most once a minute per (check, exclude). Called from
// ingest with e.mu held.
func (e *Engine) malpathExcluded(rec LogRec, pm *pathMatchOnce, check string) bool {
	if e.challengeExcludes == nil {
		return false
	}
	if !pm.exclChecked {
		// Only a plain path can be carved out: the log carries the raw URI,
		// and `/images/.tmb/../../.env` or `/images/.tmb/%2e%2e/x` sit under
		// the prefix while the origin serves another file.
		if plainExcludablePath(pm.p) {
			pm.exclValue, pm.excluded = e.challengeExcludes.MatchChallengePath(rec.Host, pm.p)
		}
		pm.exclChecked = true
	}
	if !pm.excluded {
		return false
	}
	now := time.Now()
	// Keyed on the exclude, not the request host: a wildcard scope must not
	// turn rotating Host headers into one log line per request.
	k := check + "|" + pm.exclValue
	if last, seen := e.malpathExclLogAt[k]; !seen || now.Sub(last) >= time.Minute {
		if e.malpathExclLogAt == nil || len(e.malpathExclLogAt) >= 4096 {
			e.malpathExclLogAt = make(map[string]time.Time)
		}
		e.malpathExclLogAt[k] = now
		path := pm.p
		if len(path) > 200 {
			path = path[:200] + "..."
		}
		logging.LogfCHALLENGES("[challenge][malpath] action=path_exclude_skip check=%s host=%q path=%q ip=%s exclude=%q note=not_counted (per check+exclude, 1/min)",
			check, rec.Host, path, rec.IP, pm.exclValue)
	}
	return true
}

// plainExcludablePath reports a request path with no dot segment, empty
// segment, backslash or percent-encoded dot / slash / backslash: what the log
// shows is then the file the origin serves, so a path exclude may apply.
func plainExcludablePath(p string) bool {
	if strings.Contains(p, "\\") || strings.Contains(p, "//") {
		return false
	}
	pl := strings.ToLower(p)
	for _, enc := range []string{"%2e", "%2f", "%5c", "%00"} {
		if strings.Contains(pl, enc) {
			return false
		}
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == "." || seg == ".." {
			return false
		}
	}
	return true
}

func (e *Engine) emitIPChallenges(now time.Time, out chan<- core.Alert) {
	if out == nil {
		return
	}
	defer e.beginLockedClientsPass()()

	// A client's 5xx drawn while a vhost's origin failed for its other
	// clients do not count against it (challenge_origin5xx.go). Judged once
	// per pass, only when a 5xx trigger is on; every section's sample status
	// reads it.
	var o5j *origin5xxJudgement
	if e.cfg.ChallengeIP5xxRPSMin > 0 || e.cfg.ChallengeIPErrRatioMin > 0 {
		prev := e.origin5xxPrev()
		e.mu.RLock()
		o5j = e.judgeOrigin5xx(prev)
		e.mu.RUnlock()
		e.noteOrigin5xxFailing(o5j.uncounted, o5j.recent)
	}

        // NOTE: We may emit challenges from CHALLENGE_PATHS and/or from threshold rules.
        havePaths := e.cfg.ChallengePathsEnabled && len(e.chalRules) > 0
        haveThr := e.cfg.ChallengeIPRPSMin > 0 ||
        e.cfg.ChallengeIP4xxRPSMin > 0 || e.cfg.ChallengeIP5xxRPSMin > 0 ||
        e.cfg.ChallengeIPErrRatioMin > 0 || e.cfg.ChallengeIPPostRatioMin > 0 ||
        e.cfg.ChallengeIPNoUAMin > 0

        haveUniqUA    := e.cfg.ChallengeIPUniqUAMin > 0


        haveUniqPathsIP := e.cfg.ChallengeIPUniqPathsEnabled && e.cfg.ChallengeIPUniqPathsMin > 0
        haveUniqHostsIP := e.cfg.ChallengeIPUniqHostsEnabled && e.cfg.ChallengeIPUniqHostsMin > 0
        haveUniqPathsVhost := e.cfg.ChallengeVhostUniqPathsEnabled && e.cfg.ChallengeVhostUniqPathsMin > 0
        haveSubnet := e.cfg.ChallengeSubnetEnabled


        haveVhostManual := len(e.cfg.ChallengeVHost) > 0
        haveVhostAuto   := e.cfg.ChallengeSuspiciousVHost
        // The arm ledger (vhost_arm_ledger.go, log only): reconcile the arms
        // this Engine does not hold on every tick, before any early return,
        // so it runs with the vhost challenge switched off too; then (auto
        // on only) would_lift reason=humans.
        e.armTick(now, haveVhostAuto)
        // The client ledger (client_ledger.go): the visits idle 5 min. Every
        // tick, before any early return, ABUSE_SHADOW or not: switched off,
        // the open visits still go out (cheap when there are none).
        e.flushClientLedger(now)
        // distributed_vhost (distributed_vhost.go, shadow): its lines;
        // switched off, it forgets what it held.
        e.flushDistributedVhost(now)
        // url_crawl (url_crawl.go, shadow): the same.
        e.flushURLCrawl(now)
        if !havePaths && !haveThr && !haveUniqUA && !haveUniqPathsIP && !haveUniqHostsIP && !haveUniqPathsVhost && !haveSubnet && !haveVhostManual && !haveVhostAuto && !e.cfg.AbuseShadow { return }

	const (
		topN       = 50
		// Burst safety only. Real gating is "new hit since last emit".
		cooldown   = 5 * time.Second
		maxSamples = 8
	)

	var tk *clientTick // grouped IPv6 clients, per section: one notifier each, a budget for the rest

	tsToTime := func(ts float64) time.Time {
		return time.Unix(0, int64(ts*1e9))
	}


        var lastCtx map[string]chalCtx


    // ---- 0) Unique-based per-IP challenges (phase 1: challenge-only) ----
    if haveUniqPathsIP || haveUniqHostsIP {
        // aggregate sets across all hosts/buckets in short window
        // (cap union to "min" so we don't blow memory)
        type uAgg struct {
            paths map[uint64]struct{}
            hosts map[uint64]struct{}
        }
        agg := make(map[string]*uAgg)

        func() {
            e.mu.RLock()
            defer e.mu.RUnlock()

            for _, hs := range e.hosts {
                if hs == nil {
                    continue
                }
                for i := range hs.buckets {
                    b := &hs.buckets[i]
                    if haveUniqPathsIP && b.ipUniqPaths != nil {
                        for ip, set := range b.ipUniqPaths {
                            a := agg[ip]
                            if a == nil {
                                a = &uAgg{}
                                agg[ip] = a
                            }
                            if a.paths == nil {
                                a.paths = make(map[uint64]struct{}, 16)
                            }
                            // union with early stop at min
                            if len(a.paths) < e.cfg.ChallengeIPUniqPathsMin {
                                for h := range set {
                                    a.paths[h] = struct{}{}
                                    if len(a.paths) >= e.cfg.ChallengeIPUniqPathsMin {
                                        break
                                    }
                                }
                            }
                        }
                    }
                    if haveUniqHostsIP && b.ipUniqHosts != nil {
                        for ip, set := range b.ipUniqHosts {
                            a := agg[ip]
                            if a == nil {
                                a = &uAgg{}
                                agg[ip] = a
                            }
                            if a.hosts == nil {
                                a.hosts = make(map[uint64]struct{}, 8)
                            }
                            if len(a.hosts) < e.cfg.ChallengeIPUniqHostsMin {
                                for h := range set {
                                    a.hosts[h] = struct{}{}
                                    if len(a.hosts) >= e.cfg.ChallengeIPUniqHostsMin {
                                        break
                                    }
                                }
                            }
                        }
                    }
                }
            }

            // snapshot last ctx too (under same lock)
            lastCtx = make(map[string]chalCtx, len(e.chalLast))
            for ip, ctx := range e.chalLast {
                lastCtx[ip] = ctx
            }
        }()

        // An IPv6 client counts as its /64 (firewall.CountKey): its addresses'
        // sets add up.
        var groups map[string]clientGroup
        agg, groups = groupIPAggs(agg, func(dst, src *uAgg) {
            if src.paths != nil && dst.paths == nil {
                dst.paths = make(map[uint64]struct{}, len(src.paths))
            }
            for h := range src.paths {
                dst.paths[h] = struct{}{}
            }
            if src.hosts != nil && dst.hosts == nil {
                dst.hosts = make(map[uint64]struct{}, len(src.hosts))
            }
            for h := range src.hosts {
                dst.hosts[h] = struct{}{}
            }
        }, func(a *uAgg) int { return len(a.paths) + len(a.hosts) }, func() *uAgg { return &uAgg{} })
        // Every member is judged on the client's sets, through its own gates.
        var clientOf map[string]string
        agg, clientOf = expandClients(agg, groups, lastCtx)
        tk = newClientTick() // this section's own budget and notifier

        if len(agg) > 0 {
            for ipStr, a := range agg {
                if a == nil {
                    continue
                }

                // decide which unique rule triggers first (paths > hosts)
                rule := ""
                limit := ""
                ttl := time.Duration(0)

                if haveUniqPathsIP && a.paths != nil && len(a.paths) >= e.cfg.ChallengeIPUniqPathsMin {
                    rule = "CHALLENGE_UNIQPATHS_IP"
                    limit = fmt.Sprintf("uniq_paths(%d/%d)", len(a.paths), e.cfg.ChallengeIPUniqPathsMin)
                    ttl = e.cfg.ChallengeIPUniqPathsTTL
                } else if haveUniqHostsIP && a.hosts != nil && len(a.hosts) >= e.cfg.ChallengeIPUniqHostsMin {
                    rule = "CHALLENGE_UNIQHOSTS_IP"
                    limit = fmt.Sprintf("uniq_hosts(%d/%d)", len(a.hosts), e.cfg.ChallengeIPUniqHostsMin)
                    ttl = e.cfg.ChallengeIPUniqHostsTTL
                }

                if rule == "" {
                    continue
                }

                ip := net.ParseIP(ipStr)
                if ip == nil {
                    continue
                }
                if isLocalInterfaceIP(ip) || ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
                    continue
                }

                // burst cooldown (reuse the same map)
                if !tk.can(clientOf[ipStr]) {
                    continue // past this section's budget: its gate stays unwritten
                }
                skip := func() bool {
                    e.emitMu.Lock()
                    defer e.emitMu.Unlock()
                    last, ok := e.ipLastChalEmit[ipStr]
                    if ok && now.Sub(last) < 5*time.Second {
                        return true
                    }
                    e.ipLastChalEmit[ipStr] = now
                    return false
                }()
                if skip {
                    continue
                }

                ctx := lastCtx[ipStr]
                if e.hostBypassed(ctx.Host) {
                    if e.cfg.ChallengeLogSuppressed {
                        logging.Logf("[challenge_suppressed] ip=%s host=%s rule=%s reason=host_bypass", ipStr, ctx.Host, rule)
                    }
                    continue
                }

                if ttl <= 0 {
                    ttl = e.cfg.ChallengePathsTTL
                    if ttl <= 0 {
                        ttl = 30 * time.Minute
                    }
                }

                extra := map[string]string{
                    "detector":         "webdetector",
                    "ip":               ipStr,
                    "action":           "challenge",
                    "rule":             rule,
                    "limit":            limit,
                    "ttl":              ttl.String(),
                    "challenge_log":    boolFlag(e.cfg.ChallengeLog),
                    "challenge_notify": boolFlag(e.cfg.ChallengeNotify),
                    "challenge_log_suppressed": boolFlag(e.cfg.ChallengeLogSuppressed),
                    "challenge_log_expired":    boolFlag(e.cfg.ChallengeLogExpired),
                }
                if ctx.Host != "" { extra["host"] = ctx.Host }
                if ctx.URI != ""  { extra["uri"]  = ctx.URI }
                if ctx.Method != "" { extra["method"] = ctx.Method }
                sampleStatus := o5j.sampleStatus(ipStr, ctx.Host, ctx.Status, extra)

                alet := core.Alert{
                    When:    now,
                    Kind:    core.AlertKind("WEB/CHALLENGE"),
                    Key:     ipStr,
                    Count:   0,
                    Extra:   extra,
                }

                // Skip IPs in IGNORE_IPS/IGNORE_NETS, on an nft allow source or
            // matching a chalExclude rule (challengeSkip).
            if why := e.challengeSkip(ipStr, ctx.Host, ctx.UA, rule); why != "" {
                    if e.cfg.ChallengeLogSuppressed {
                        logging.Logf("[challenge_suppressed] ip=%s host=%s rule=%s reason=%s", ipStr, ctx.Host, rule, why)
                    }
                    continue
                }
                // Past the skip gate: only a client that will be challenged counts
                // against the section's budget.
                tk.take(clientOf[ipStr])
                e.RecordIPChallenge(ipStr, ctx.Host, rule, ctx.URI, ctx.Method, sampleStatus, ttl)
                alet.Samples = e.ipSamples(ipStr, 8)
                tk.notify(&alet, clientOf[ipStr])
                select { case out <- alet: default: }
            }
        }
    }




    // ---- 1) CHALLENGE_PATHS (existing behavior) ----
    // Aggregate counts over current short window
	type cand struct {
		ip    string
		count int
		ridx  int
		sub   string
		thr   int
		host  string
		uri   string
	}

        if havePaths {
                // Aggregate counts over current short window
                agg := make(map[string]map[int]int) // ip -> ridx -> count

                func() {
                e.mu.RLock()
                        defer e.mu.RUnlock()
                        for _, hs := range e.hosts {
                                if hs == nil {
                                        continue
                                }
                                for i := range hs.buckets {
                                        b := &hs.buckets[i]
                                        if b.ipsChalRule == nil {
                                                continue
                                        }
                                        for ip, mm := range b.ipsChalRule {
                                                a := agg[ip]
                                                if a == nil {
                                                        a = make(map[int]int)
                                                        agg[ip] = a
                                                }
                                                for ridx, n := range mm {
                                                        a[ridx] += n
                                                }
                                        }
                                }
                        }
                        // snapshot last ctx too (under same lock)
                        lastCtx = make(map[string]chalCtx, len(e.chalLast))
                        for ip, ctx := range e.chalLast {
                                lastCtx[ip] = ctx
                        }
                }()

                // An IPv6 client counts as its /64 (firewall.CountKey): its
                // addresses' rule counts add up.
                pm := make(map[string]*map[int]int, len(agg))
                for ip, mm := range agg {
                        m := mm
                        pm[ip] = &m
                }
                pm, groups := groupIPAggs(pm, func(dst, src *map[int]int) {
                        for r, n := range *src {
                                (*dst)[r] += n
                        }
                }, func(m *map[int]int) int {
                        t := 0
                        for _, n := range *m {
                                t += n
                        }
                        return t
                }, func() *map[int]int { m := map[int]int{}; return &m })
                // One candidate per client in the ranking (topN), keyed by its
                // busiest address; its members follow it below, each judged on the
                // client's counts through its own gates (its new matching hit, its
                // excludes, its context). Only addresses that hit a CHALLENGE_PATHS
                // rule themselves are members (pm holds no other).
                clientOf := map[string]string{}
                tk = newClientTick() // this section's own budget and notifier
                agg = make(map[string]map[int]int, len(pm))
                for ip, m := range pm {
                        agg[ip] = *m
                }

                if len(agg) > 0 {
                        // Build candidates (first rule that breaches threshold)
                        cands := make([]cand, 0, len(agg))
                        for ip, mm := range agg {
                                for ridx, n := range mm {
                                        if ridx < 0 || ridx >= len(e.chalRules) {
                                                continue
                                        }
                                        thr := e.chalRules[ridx].count
                                        if thr <= 0 {
                                                thr = 1
                                        }
                                        if n < thr {
                                                continue
                                        }
                                        ctx := lastCtx[ip]
                                        cands = append(cands, cand{
                                                ip:    ip,
                                                count: n,
                                                ridx:  ridx,
                                                sub:   e.chalRules[ridx].sub,
                                                thr:   thr,
                                                host:  ctx.Host,
                                                uri:   ctx.URI,
                                        })
                                        break
                                }
                        }

                        if len(cands) > 0 {
                                sort.Slice(cands, func(i, j int) bool { return cands[i].count > cands[j].count })
                                if len(cands) > topN {
                                        cands = cands[:topN]
                                }
                                // The ranked clients' members, after the ranking.
                                expanded := make([]cand, 0, len(cands))
                                for _, c := range cands {
                                        g, ok := groups[c.ip]
                                        if !ok {
                                                expanded = append(expanded, c)
                                                continue
                                        }
                                        for _, m := range challengeMembers(g, lastCtx) {
                                                mc := c
                                                mctx := lastCtx[m]
                                                mc.ip, mc.host, mc.uri = m, mctx.Host, mctx.URI
                                                expanded = append(expanded, mc)
                                                clientOf[m] = g.client
                                        }
                                }
                                cands = expanded

                                for _, c := range cands {
                                        ip := net.ParseIP(c.ip)
                                        if ip == nil {
                                                continue
                                        }




                                        // don't challenge ourselves / private / loopback
                                        if isLocalInterfaceIP(ip) || ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
                                                continue
                                        }

                                        // Emit only if there was a NEW matching request since last emit for this IP.
                                        ctx := lastCtx[c.ip]
                                        matchAt := tsToTime(ctx.TS)


                                        if !tk.can(clientOf[c.ip]) {
                                                continue // past this section's budget: its gate stays unwritten
                                        }
                                        skip := func() bool {
                                                e.emitMu.Lock()
                                                defer e.emitMu.Unlock()
                                                // The malpath rule's own last emit (ipLastPathsEmit), not
                                                // any rule's: another rule's emit after this hit must not
                                                // hide it.
                                                if e.ipLastPathsEmit == nil {
                                                        e.ipLastPathsEmit = make(map[string]time.Time)
                                                }
                                                last, ok := e.ipLastPathsEmit[c.ip]
                                                if ok && !matchAt.After(last) {
                                                        return true
                                                }
                                                if ok && now.Sub(last) < cooldown {
                                                        return true
                                                }
                                                e.ipLastPathsEmit[c.ip] = now
                                                e.ipLastChalEmit[c.ip] = now // the other rules' 5 s burst gate, as before
                                                return false
                                        }()
                                        if skip {
                                                continue
                                        }



        // Absolute host bypass wins over per-IP challenge.
        if e.hostBypassed(c.host) {
            if e.cfg.ChallengeLogSuppressed {
                logging.Logf("[challenge_suppressed] ip=%s host=%s rule=CHALLENGE_PATHS reason=host_bypass", c.ip, c.host)
            }
            continue
        }
 

                                        ttl := e.cfg.ChallengePathsTTL
                                        if ttl <= 0 {
                                                ttl = 30 * time.Minute
                                        }

                                        extra := map[string]string{
                                                "detector":         "webdetector",
                                                "ip":               c.ip,
                                                "action":           "challenge",
                                                "rule":             "CHALLENGE_PATHS",
                                                "match":            c.sub,
                                                "limit":            fmt.Sprintf("challenge_paths(%d/%d:%s)", c.count, c.thr, c.sub),
                                                "ttl":              ttl.String(),
                                                "challenge_log":    boolFlag(e.cfg.ChallengeLog),
                                                "challenge_notify": boolFlag(e.cfg.ChallengeNotify),
                                                "challenge_log_suppressed": boolFlag(e.cfg.ChallengeLogSuppressed),
                                                "challenge_log_expired":    boolFlag(e.cfg.ChallengeLogExpired),
                                        }
                                        if c.host != "" {
                                                extra["host"] = c.host
                                        }
                                        if c.uri != "" {
                                                extra["uri"] = c.uri
                                        }

                                        // NEW: sample method/status if known
                                        if ctx := lastCtx[c.ip]; ctx.Method != "" { extra["method"] = ctx.Method }
                                        sampleStatus := 0
                                        if ctx := lastCtx[c.ip]; ctx.Status != 0 { sampleStatus = o5j.sampleStatus(c.ip, ctx.Host, ctx.Status, extra) }

                                        a := core.Alert{
                                                When:    now,
                                                Kind:    core.AlertKind("WEB/CHALLENGE"),
                                                Key:     c.ip,
                                                Count:   c.count,
                                                Extra:   extra,
                                        }

                                        // Skip IPs in IGNORE_IPS/IGNORE_NETS, on an nft allow source or
                                        // matching a chalExclude rule (challengeSkip).
                                        if why := e.challengeSkip(c.ip, c.host, ctx.UA, "CHALLENGE_PATHS"); why != "" {
                                            if e.cfg.ChallengeLogSuppressed {
                                                logging.Logf("[challenge_suppressed] ip=%s host=%s rule=CHALLENGE_PATHS reason=%s", c.ip, c.host, why)
                                            }
                                            continue
                                        }
                                        // Past the skip gate: only a client that will be challenged counts
                                        // against the section's budget.
                                        tk.take(clientOf[c.ip])
                                        // Recorded only past the gate: an IGNORE'd, allow-listed or excluded
                                        // client is not challenged, so it gets no challenge_issued row either.
                                        e.RecordIPChallenge(c.ip, c.host, "CHALLENGE_PATHS", c.uri, ctx.Method, sampleStatus, ttl)

                                        a.Samples = e.ipSamples(c.ip, maxSamples)
                                        tk.notify(&a, clientOf[c.ip])
                                        select {
                                        case out <- a:
                                        default:
                                        }

                                }
                        }
                }
        }


    // ---- 2) Threshold-based per-IP challenge triggers ----
    if haveThr {
        type agg2 struct {
            total int
            c4xx  int
            c5xx  int
            cPOST int
            cNoUA int
            exempt int // isWooAdminAPIPath requests: out of total
        }
        st := make(map[string]*agg2)
        func() {
        e.mu.RLock()

            defer e.mu.RUnlock()
            for host, hs := range e.hosts {
                if hs == nil { continue }
                for i := range hs.buckets {
                    b := &hs.buckets[i]
                    for ip, n := range b.ips {
                        a := st[ip]
                        if a == nil { a = &agg2{}; st[ip] = a }
                        a.total += n
                    }
                    if b.ips4xx != nil {
                        for ip, n := range b.ips4xx {
                            a := st[ip]
                            if a == nil { a = &agg2{}; st[ip] = a }
                            a.c4xx += n
                        }
                    }
                    if b.ips5xx != nil {
                        for ip, n := range b.ips5xx {
                            if o5j.skips(host, b, ip) {
                                continue
                            }
                            a := st[ip]
                            if a == nil { a = &agg2{}; st[ip] = a }
                            a.c5xx += n
                        }
                    }
                    if b.ipsPOST != nil {
                        for ip, n := range b.ipsPOST {
                            a := st[ip]
                            if a == nil { a = &agg2{}; st[ip] = a }
                            a.cPOST += n
                        }
                    }
                    if b.ipsNoUA != nil {
                        for ip, n := range b.ipsNoUA {
                            a := st[ip]
                            if a == nil { a = &agg2{}; st[ip] = a }
                            a.cNoUA += n
                        }
                    }
                    for ip, n := range b.ipsChalExempt {
                        a := st[ip]
                        if a == nil { a = &agg2{}; st[ip] = a }
                        a.exempt += n
                    }
                }
            }
            // snapshot last ctx under same lock
            lastCtx = make(map[string]chalCtx, len(e.chalLast))
            for ip, ctx := range e.chalLast {
                lastCtx[ip] = ctx
            }
        }()

        // An IPv6 client counts as its /64 (firewall.CountKey): its addresses'
        // counts add up.
        st, groups := groupIPAggs(st, func(dst, src *agg2) {
            dst.total += src.total
            dst.c4xx += src.c4xx
            dst.c5xx += src.c5xx
            dst.cPOST += src.cPOST
            dst.cNoUA += src.cNoUA
            dst.exempt += src.exempt
        }, func(a *agg2) int { return a.total }, func() *agg2 { return &agg2{} })
        // The WooCommerce exempt requests come off once per client (the loop
        // below takes off a.exempt, now 0): the members share the aggregate.
        for _, a := range st {
            a.total -= a.exempt
            a.exempt = 0
        }
        // Every member is judged on the client's counts, through its own gates.
        st, clientOf := expandClients(st, groups, lastCtx)
        tk = newClientTick() // this section's own budget and notifier

        winSec := e.cfg.Window.Seconds()
        if winSec <= 0 { winSec = 60 }

        // floor to avoid silly ratios from tiny samples
        const minReqForRatio = 20

        for ipStr, a := range st {
            if a == nil { continue }
            // WooCommerce REST calls set no rate or ratio (isWooAdminAPIPath):
            // a sync at 13 req/s sat just under CHALLENGE_RPS_TOTAL_MIN 15.
            a.total -= a.exempt
            if a.total <= 0 { continue }

            rps := float64(a.total) / winSec
            rps4 := float64(a.c4xx) / winSec
            rps5 := float64(a.c5xx) / winSec
            errRatio := float64(a.c4xx+a.c5xx) / float64(a.total)
            postRatio := float64(a.cPOST) / float64(a.total)

            // Decide first matching threshold (ordered by "signal strength")
            rule := ""
            limit := ""
            // CHALLENGE_HTTP10 (one HTTP/1.0 request) was dropped on
            // 2026-12-07: its counter was never written, every node carried
            // CHALLENGE_HTTP10_MIN = 1, and the vhost_profile h10 reading
            // found its population near empty (progress journal).
            if e.cfg.ChallengeIPNoUAMin > 0 && a.cNoUA >= e.cfg.ChallengeIPNoUAMin {
                rule = "CHALLENGE_NO_UA"
                limit = fmt.Sprintf("no_ua(%d/%d)", a.cNoUA, e.cfg.ChallengeIPNoUAMin)
            } else if e.cfg.ChallengeIP5xxRPSMin > 0 && rps5 >= e.cfg.ChallengeIP5xxRPSMin {
                rule = "CHALLENGE_RPS_5XX"
                limit = fmt.Sprintf("rps_5xx(%.3f/%.3f)", rps5, e.cfg.ChallengeIP5xxRPSMin)
            } else if e.cfg.ChallengeIP4xxRPSMin > 0 && rps4 >= e.cfg.ChallengeIP4xxRPSMin {
                rule = "CHALLENGE_RPS_4XX"
                limit = fmt.Sprintf("rps_4xx(%.3f/%.3f)", rps4, e.cfg.ChallengeIP4xxRPSMin)
            } else if e.cfg.ChallengeIPErrRatioMin > 0 && a.total >= minReqForRatio && errRatio >= e.cfg.ChallengeIPErrRatioMin {
                rule = "CHALLENGE_ERR_RATIO"
                limit = fmt.Sprintf("err_ratio(%.3f/%.3f req=%d)", errRatio, e.cfg.ChallengeIPErrRatioMin, a.total)
            } else if e.cfg.ChallengeIPPostRatioMin > 0 && a.total >= minReqForRatio && postRatio >= e.cfg.ChallengeIPPostRatioMin {
                rule = "CHALLENGE_POST_RATIO"
                limit = fmt.Sprintf("post_ratio(%.3f/%.3f req=%d)", postRatio, e.cfg.ChallengeIPPostRatioMin, a.total)
            } else if e.cfg.ChallengeIPRPSMin > 0 && rps >= e.cfg.ChallengeIPRPSMin {
                rule = "CHALLENGE_RPS_TOTAL"
                limit = fmt.Sprintf("rps_total(%.3f/%.3f)", rps, e.cfg.ChallengeIPRPSMin)
            }

            if rule == "" { continue }

            ip := net.ParseIP(ipStr)
            if ip == nil { continue }
            if isLocalInterfaceIP(ip) || ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
                continue
            }

            // cooldown gating (reuses the same per-IP chal emit map)

            if !tk.can(clientOf[ipStr]) {
                continue // past this section's budget: its gate stays unwritten
            }
            skip := func() bool {
                e.emitMu.Lock()
                defer e.emitMu.Unlock()
                last, ok := e.ipLastChalEmit[ipStr]
                if ok && now.Sub(last) < cooldown {
                    return true
                }
                e.ipLastChalEmit[ipStr] = now
                return false
            }()
            if skip {
                continue
            }


            ctx := lastCtx[ipStr]

    // Absolute host bypass wins over per-IP challenge.
    if e.hostBypassed(ctx.Host) {
        if e.cfg.ChallengeLogSuppressed {
            logging.Logf("[challenge_suppressed] ip=%s host=%s rule=%s reason=host_bypass", ipStr, ctx.Host, rule)
        }
        continue
    }

            ttl := e.cfg.ChallengePathsTTL
            if ttl <= 0 { ttl = 30 * time.Minute }

            extra := map[string]string{
                "detector":         "webdetector",
                "ip":               ipStr,
                "action":           "challenge",
                "rule":             rule,
                "limit":            limit,
                "ttl":              ttl.String(),
                "challenge_log":    boolFlag(e.cfg.ChallengeLog),
                "challenge_notify": boolFlag(e.cfg.ChallengeNotify),
         "challenge_log_suppressed": boolFlag(e.cfg.ChallengeLogSuppressed),
         "challenge_log_expired":    boolFlag(e.cfg.ChallengeLogExpired),
            }
            if ctx.Host != "" { extra["host"] = ctx.Host }
            if ctx.URI != ""  { extra["uri"]  = ctx.URI }
            if ctx.Method != "" { extra["method"] = ctx.Method }
            // The sample is the client's last error or POST. A 5xx the origin
            // failing left out of its counts did not trigger this: shown as
            // such, never as the status the rule fired on.
            sampleStatus := o5j.sampleStatus(ipStr, ctx.Host, ctx.Status, extra)

            alet := core.Alert{
                When:    now,
                Kind:    core.AlertKind("WEB/CHALLENGE"),
                Key:     ipStr,
                Count:   a.total,
                Extra:   extra,
            }
            // Skip IPs in IGNORE_IPS/IGNORE_NETS, on an nft allow source or
                // matching a chalExclude rule (challengeSkip).
                if why := e.challengeSkip(ipStr, ctx.Host, ctx.UA, rule); why != "" {
                if e.cfg.ChallengeLogSuppressed {
                    logging.Logf("[challenge_suppressed] ip=%s host=%s rule=%s reason=%s", ipStr, ctx.Host, rule, why)
                }
                continue
            }
            // Past the skip gate: only a client that will be challenged counts
            // against the section's budget.
            tk.take(clientOf[ipStr])
            // Recorded only past the gate: an IGNORE'd, allow-listed or excluded
            // client is not challenged, so it gets no challenge_issued row either.
            e.RecordIPChallenge(ipStr, ctx.Host, rule, ctx.URI, ctx.Method, sampleStatus, ttl)
            alet.Samples = e.ipSamples(ipStr, maxSamples)
            tk.notify(&alet, clientOf[ipStr])
            select { case out <- alet: default: }
        }
    }





    // ---- 2b) (retired 2026-12-08) Malformed request burst ----
    // CHALLENGE_MALFORMED (400 / 414 / 431 in the window) never ran (its keys
    // were never read) and, replayed on the fleet's edge logs, challenged
    // real shoppers (an admin-ajax POST answered 400) while adding almost
    // nothing on scanners: removed. Its keys are logged as retired.

    // ---- 2c) UA churn (many distinct User-Agent strings from one client) ----
    // Real browsers don't rotate UAs; tooling does, and so can a carrier NAT.
    // LOG-ONLY by default (CHALLENGE_UNIQUA_MODE = log, operator 2026-12-08):
    // a would_challenge line per client per TTL, nothing else
    // (uniqua_shadow.go). enforce is the original challenge path, unchanged.
    // In log mode the section runs at most once per uniqUALogEvery
    // (uniqUALogDue): the ticks in between take no lock and scan nothing.
    if haveUniqUA && (e.uniqUAEnforce() || e.uniqUALogDue(now)) {
        logOnly := !e.uniqUAEnforce()
        // The count kept per address: the bar to enforce, the CAP to log
        // (the read wants the count past the bar).
        limitN := e.cfg.ChallengeIPUniqUAMin
        if logOnly && e.cfg.ChallengeIPUniqUACap > limitN {
            limitN = e.cfg.ChallengeIPUniqUACap
        }
        type uaAgg struct {
            uniq  map[uint64]struct{}
            hosts map[string]int // log mode only: requests per host
        }
        // A cheap first pass: each address's DISTINCT UAs over buckets and
        // hosts, counted exactly up to the bar (uaDistinctUpTo: the first
        // hash inline, a short slice past it, no map per address), then
        // summed per client (firewall.CountKey, outside the lock: it can
        // read nft). Counting set sizes per bucket instead read a one-UA
        // visitor seen in 8+ buckets as over the bar. The per-client sum
        // is an upper bound of the client's distinct UAs (an address's
        // count stops at the bar only once it alone reaches it), so a
        // client under the bar is never aggregated; the result is the same.
        bar := e.cfg.ChallengeIPUniqUAMin
        firstPass := make(map[string]uaDistinctUpTo)
        func() {
            e.mu.RLock()
            defer e.mu.RUnlock()
            for _, hs := range e.hosts {
                if hs == nil { continue }
                for i := range hs.buckets {
                    for ip, set := range hs.buckets[i].ipsUniqUA {
                        d := firstPass[ip]
                        if d.n >= bar { continue }
                        n0, l0 := d.n, len(d.more)
                        for _, h := range set {
                            d.add(h, bar)
                        }
                        // Written back only when it changed (the first time,
                        // or a new UA): a one-UA address's later buckets
                        // are a read each.
                        if d.n != n0 || len(d.more) != l0 {
                            firstPass[ip] = d
                        }
                    }
                }
            }
        }()
        // Per client: an IPv4 address keys itself (no CountKey call, which
        // allocates; most addresses are IPv4), an IPv6 one its CountKey,
        // which unmaps ::ffff:a.b.c.d onto the same a.b.c.d entry, so a
        // client seen in both forms is one sum here, as in the aggregation.
        // An address that crosses the bar between this pass and the next
        // (the lock is released between them) is judged on the next tick,
        // never lost.
        wanted := make(map[string]struct{})
        clientSum := make(map[string]int, len(firstPass))
        keyOf := make(map[string]string) // IPv6 addresses only
        for ip, d := range firstPass {
            k := ip
            if strings.IndexByte(ip, ':') >= 0 {
                k = firewall.CountKey(ip)
                keyOf[ip] = k
            }
            clientSum[k] += d.n
        }
        for ip := range firstPass {
            k, ok := keyOf[ip]
            if !ok {
                k = ip
            }
            if clientSum[k] >= e.cfg.ChallengeIPUniqUAMin {
                wanted[ip] = struct{}{}
            }
        }
        agg := make(map[string]*uaAgg, len(wanted))

        if len(wanted) > 0 {
        func() {
            e.mu.RLock()
            defer e.mu.RUnlock()
            for host, hs := range e.hosts {
                if hs == nil { continue }
                for i := range hs.buckets {
                    b := &hs.buckets[i]
                    for ip, set := range b.ipsUniqUA {
                        if _, ok := wanted[ip]; !ok { continue }
                        a := agg[ip]
                        if a == nil {
                            a = &uaAgg{uniq: make(map[uint64]struct{}, 8)}
                            agg[ip] = a
                        }
                        if logOnly {
                            if a.hosts == nil {
                                a.hosts = make(map[string]int, 2)
                            }
                            a.hosts[host] += b.ips[ip]
                        }
                        if len(a.uniq) < limitN {
                            for _, h := range set {
                                a.uniq[h] = struct{}{}
                                if len(a.uniq) >= limitN { break }
                            }
                        }
                    }
                }
            }
        }()
        }

        // An IPv6 client counts as its /64 (firewall.CountKey); every member
        // is judged on the client's UAs, through its own gates.
        agg, groups := groupIPAggs(agg, func(dst, src *uaAgg) {
            for h := range src.uniq {
                dst.uniq[h] = struct{}{}
            }
            for h, n := range src.hosts {
                if dst.hosts == nil {
                    dst.hosts = make(map[string]int, len(src.hosts))
                }
                dst.hosts[h] += n
            }
        }, func(a *uaAgg) int { return len(a.uniq) }, func() *uaAgg { return &uaAgg{uniq: make(map[uint64]struct{}, 8)} })
        if lastCtx == nil { // the sections above may not have run
            lastCtx = e.chalLastSnapshot()
        }
        agg, clientOf := expandClients(agg, groups, lastCtx)
        tk = newClientTick() // this section's own budget and notifier
        // Log mode: the due lines are queued and written after the loop,
        // their UAs resolved through one index of their own hosts.
        var pending []uniqUAPending

        for ipStr, a := range agg {
            if len(a.uniq) < e.cfg.ChallengeIPUniqUAMin { continue }
            ip := net.ParseIP(ipStr)
            if ip == nil { continue }
            if isLocalInterfaceIP(ip) || ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() { continue }

            if logOnly {
                // No RecordIPChallenge, no store entry, no history row, no
                // edge push, no alert, no ban, and no shared emit cooldown.
                if e.uniqUAWouldQueue(ipStr, clientOf[ipStr], now) {
                    pending = append(pending, uniqUAPending{ip: ipStr, client: clientOf[ipStr], uniq: a.uniq, hosts: a.hosts, ctx: lastCtx[ipStr]})
                }
                continue
            }

            if !tk.can(clientOf[ipStr]) {
                continue // past this section's budget: its gate stays unwritten
            }
            skip := func() bool {
                e.emitMu.Lock()
                defer e.emitMu.Unlock()
                last, ok := e.ipLastChalEmit[ipStr]
                if ok && now.Sub(last) < 5*time.Second { return true }
                e.ipLastChalEmit[ipStr] = now
                return false
            }()
            if skip { continue }

            ctx := lastCtx[ipStr]
            if e.hostBypassed(ctx.Host) { continue }

            ttl := e.cfg.ChallengeIPUniqUATTL
            if ttl <= 0 { ttl = 20 * time.Minute }

            limit := fmt.Sprintf("uniq_ua(%d/%d)", len(a.uniq), e.cfg.ChallengeIPUniqUAMin)
            extra := map[string]string{
                "detector":         "webdetector",
                "ip":               ipStr,
                "action":           "challenge",
                "rule":             "CHALLENGE_UNIQUA",
                "limit":            limit,
                "ttl":              ttl.String(),
                "challenge_log":    boolFlag(e.cfg.ChallengeLog),
                "challenge_notify": boolFlag(e.cfg.ChallengeNotify),
                "challenge_log_suppressed": boolFlag(e.cfg.ChallengeLogSuppressed),
                "challenge_log_expired":    boolFlag(e.cfg.ChallengeLogExpired),
            }
            if ctx.Host != "" { extra["host"] = ctx.Host }
            if ctx.URI != ""  { extra["uri"]  = ctx.URI }
            sampleStatus := o5j.sampleStatus(ipStr, ctx.Host, ctx.Status, extra)

            alet := core.Alert{
                When:    now,
                Kind:    core.AlertKind("WEB/CHALLENGE"),
                Key:     ipStr,
                Count:   len(a.uniq),
                Extra:   extra,
            }
            // Skip IPs in IGNORE_IPS/IGNORE_NETS, on an nft allow source or
            // matching a chalExclude rule (challengeSkip).
            if why := e.challengeSkip(ipStr, ctx.Host, ctx.UA, "CHALLENGE_UNIQUA"); why != "" {
                if e.cfg.ChallengeLogSuppressed {
                    logging.Logf("[challenge_suppressed] ip=%s host=%s rule=CHALLENGE_UNIQUA reason=%s", ipStr, ctx.Host, why)
                }
                continue
            }
            // Past the skip gate: only a client that will be challenged counts
            // against the section's budget.
            tk.take(clientOf[ipStr])
            // Recorded only past the gate: an IGNORE'd, allow-listed or excluded
            // client is not challenged, so it gets no challenge_issued row either.
            e.RecordIPChallenge(ipStr, ctx.Host, "CHALLENGE_UNIQUA", ctx.URI, ctx.Method, sampleStatus, ttl)
            alet.Samples = e.ipSamples(ipStr, maxSamples)
            tk.notify(&alet, clientOf[ipStr])
            select { case out <- alet: default: }
        }
        e.uniqUAWouldFlush(pending)
    }


     // ---- 3) VHOST-wide challenge (manual panic + auto suspicious) ----
    //
    // Manual panic:
    //   CHALLENGE_VHOST = victim.com, *.victim.com
    // Ignore (wins):
    //   CHALLENGE_VHOST_IGNORE = api.mybank.gr
    //
    // Auto suspicious:
    //   CHALLENGE_SUSPICIOUS_VHOST=1
    //   CHALLENGE_SUSPICIOUS_VHOST_SCORE_ON/OFF, MIN_UNIQIP, HOLDDOWN
    //
    // Emits:
    //   - Per-IP WEB/CHALLENGE (action=challenge) for affected IPs
    //   - WEB/VHOST_CHALLENGE_ON/OFF once per state change (auto only)
    if haveVhostManual || haveVhostAuto {

        // edge mode: push manual panic vhosts unconditionally
        // so they work even before the host appears in short/long windows.
        if e.nginxBridge != nil && haveVhostManual {
            vttl := 60 * time.Minute
            for _, pat := range e.cfg.ChallengeVHost {
                if pat == "" {
                    continue
                }

        // Absolute bypass wins over everything.
        if e.hostBypassed(pat) {
            e.nginxBridge.ClearVhost(pat, "cfg_host_bypass")
            continue
        }

                // ignore list wins (only meaningful for exact hosts)
                // If someone puts an exact host in IGNORE, don't push it — unless
                // an explicit manual challenge covers it (manual wins over ignore,
                // same as the per-host guard). Skipping the clear here also avoids
                // a per-tick clear→re-push churn when the candidate-loop guard
                // keeps the same manual.
                if len(e.cfg.ChallengeVHostIgnore) > 0 && hostMatchAny(pat, e.cfg.ChallengeVHostIgnore) {
                    if covered, _ := e.manualChallengeCoversClear(pat); !covered {
                        e.nginxBridge.ClearVhost(pat, "cfg_ignored")
                    }
                    continue
                }
                // Dynamic Challenge-exclude wins over the CHALLENGE_VHOST list too
                // (manual still wins over the exclude — don't tear it down here).
                if e.hostChallengeExcluded(pat) {
                    manualCovered, _ := e.manualChallengeCoversClear(pat)
                    // Throttle key is prefixed "cfg:" so this low-detail line does
                    // NOT share a slot with — and starve — the richer auto-suspicious
                    // suppressed_by_exclude line (keyed by bare host) for a host that
                    // is both in CHALLENGE_VHOST and an auto candidate.
                    if !manualCovered && e.cfg.ChallengeLog && e.shouldLogVhostSuppress("cfg:"+pat, now) {
                        logging.LogfCHALLENGES("[challenge][vhost] action=suppressed_by_exclude host=%s would_reason=vhost_config note=host_in_challenge_excludes", pat)
                    }
                    if !manualCovered {
                        e.nginxBridge.ClearVhost(pat, "cfg_excluded")
                    }
                    continue
                }
                // reason "vhost_config": pushed from the CHALLENGE_VHOST config
                // list every reconcile — NOT a human action. (Was mislabelled
                // "manual", which read as an operator having clicked it.)
                e.nginxBridge.ChallengeVhostWithReason(pat, vttl, "vhost_config")
                // The auto-v2 source for it too — the list is pushed for every
                // listed host, candidate or not (a quiet listed apex still has
                // its www. challenged through the expansion). Concrete hosts
                // only: the resolver reads notes by host (and www→apex), so a
                // pattern key would only make the pattern's own list row claim
                // a tier no matching host gets. A wildcard-matched host needs
                // no note: the resolver reads the list itself (autoV2Trigger),
                // or a quiet one's first solves ran at v1.
                if !strings.Contains(pat, "*") {
                    e.nginxBridge.NoteVhostAutoSource(pat, autoV2VhostConfig, e.autoSourceNoteTTL())
                }
            }
        }


        // 1) Build short-window host -> (ip -> count)
        type hostAgg struct {
            ips map[string]int
        }
        short := make(map[string]*hostAgg)

        func() {
        e.mu.RLock()
            defer e.mu.RUnlock()

            for host, hs := range e.hosts {
                if hs == nil {
                    continue
                }
                ha := short[host]
                if ha == nil {
                    ha = &hostAgg{ips: make(map[string]int)}
                    short[host] = ha
                }
                for i := range hs.buckets {
                    b := &hs.buckets[i]
                    for ip, n := range b.ips {
                        ha.ips[ip] += n
                    }
                }
            }
        }()

        // 2) Candidate hosts = union of:
        //    - hosts we saw recently (short window)
        //    - hosts currently in under-attack state
        //    - hosts present in long window (for auto off)
        candHosts := make(map[string]struct{}, len(short))
        for h := range short { candHosts[h] = struct{}{} }

        func() {
            e.vhostMu.Lock()
            defer e.vhostMu.Unlock()
            for h := range e.vhostUnderAttack { candHosts[h] = struct{}{} }
        }()

        // Keep UNDER_ATTACK vhosts (I1) in the candidate set so they keep being
        // evaluated and can de-escalate even after their traffic drops off.
        if e.attack != nil {
            for _, h := range e.attack.activeHosts() { candHosts[h] = struct{}{} }
        }

        if e.longwin != nil {
            for _, r := range e.longwin.All() {
                if r.Host != "" {
                    candHosts[r.Host] = struct{}{}
                }
            }
        }

        // 3) Evaluate each host.
        // Pre-compute the long-window sum ONCE here so the per-host
        // OneFromCache call below is O(1) instead of O(slots*hosts).
        var longSums map[string]bucket
        if (haveVhostAuto || e.cfg.UnderAttack) && e.longwin != nil {
            // Under-Attack (I1) needs the per-vhost pressure row even on a
            // manual-only deployment (haveVhostAuto=false), where the auto block
            // below never fills `row`. Computing the sum once here keeps the
            // per-host OneFromCache lookups O(1).
            longSums = e.longwin.SumAll()
        }

        for host := range candHosts {
            if host == "" {
                continue
            }


    // Absolute bypass wins over all vhost-wide challenge actions — INCLUDING an
    // operator manual challenge. bypass (cfm.allow) is the "never touch this
    // host" safety valve, so it is deliberately NOT overridden by manual (unlike
    // exclude/ignore below). But a manual challenge silently disappearing here
    // would be baffling, so log the conflict loudly when it happens.
    if e.hostBypassed(host) {
        if covered, mexp := e.manualChallengeCoversClear(host); covered && e.cfg.ChallengeLog && e.shouldLogVhostSuppress("bypassmanual:"+host, now) {
            logging.LogfCHALLENGES(
                "[challenge][vhost] action=manual_suppressed_by_bypass host=%s manual_expires_in=%s note=bypass_is_absolute",
                host, time.Until(mexp).Round(time.Second),
            )
        }
        if haveVhostAuto {
            wasOn := false
            func() {
                e.vhostMu.Lock()
                defer e.vhostMu.Unlock()
                if e.vhostUnderAttack[host] {
                    wasOn = true
                    e.vhostUnderAttack[host] = false
                    e.vhostLastChange[host] = now
                }
            }()
            if wasOn {
                e.armSuppressedOff(host, "host_bypass", now)
                if e.cfg.ChallengeLog {
                    logging.LogfCHALLENGES("[challenge][vhost] action=auto_off host=%s reason=host_bypass", host)
                }
                if e.nginxBridge != nil {
                    e.nginxBridge.ClearVhost(host, "host_bypass")
                }
                if e.cfg.ChallengeNotify {
                    a := core.Alert{
                        When:  now,
                        Kind:  core.AlertKind("WEB/VHOST_CHALLENGE_OFF"),
                        Key:   host,
                        Count: 0,
                        Extra: map[string]string{"host": host, "action": "auto_off", "reason": "host_bypass"},
                    }
                    select { case out <- a: default: }
                }
            }
        }
        if e.nginxBridge != nil {
            e.nginxBridge.ClearVhost(host, "host_bypass")
        }
        // Challenge fully cleared for this host → drop any UNDER_ATTACK state
        // (I1). This suppress path continues before the main under-attack hook.
        if e.cfg.UnderAttack {
            e.deescalateUnderAttack(now, host, "challenge suppressed (bypass)", out)
        }
        continue
    }

    // Dynamic Challenge-exclude wins over vhost-wide challenge (auto-suspicious
    // AND the CHALLENGE_VHOST list). Unlike host_bypass/ignore, it leaves a
    // paper trail: if the suspicious scorer WOULD flag this host now, log
    // suppressed_by_exclude with the trigger + scale, so an operator who chose
    // to exclude a host has proof of exactly what protection they opted out of
    // ("we would have challenged N unique IPs on this vhost — you excluded it").
    if e.hostChallengeExcluded(host) {
        // Manual wins over exclude: an explicit operator challenge is kept and
        // refreshed; a challenge-exclude only governs AUTO challenges. Handle it
        // up front so the auto-suppression path below (which clears the bridge
        // entry and emits a misleading "challenge lifted" alert) does not run.
        if manualCovered, _ := e.manualChallengeCoversClear(host); manualCovered {
            e.keepManualOverSuppression(host, "exclude", now)
            continue
        }
        if haveVhostAuto {
            if e.cfg.ChallengeLog && e.longwin != nil {
                row := SuspiciousRow{Host: host}
                if r, ok := e.longwin.OneFromCache(longSums, host); ok {
                    row = r
                }
                if why := e.tripReason(row); why != "" && e.shouldLogVhostSuppress(host, now) {
                    logging.LogfCHALLENGES(
                        "[challenge][vhost] action=suppressed_by_exclude host=%s would_reason=%s score=%.2f uniqIP=%d rps=%.2f reasons=%s note=host_in_challenge_excludes",
                        host, why, row.Score, row.UniqueIPs, row.RPS, strings.Join(row.Reasons, ","),
                    )
                }
            }
            // Turn off any active auto state so the display + bridge agree.
            wasOn := false
            func() {
                e.vhostMu.Lock()
                defer e.vhostMu.Unlock()
                if e.vhostUnderAttack[host] {
                    wasOn = true
                    e.vhostUnderAttack[host] = false
                    e.vhostLastChange[host] = now
                }
            }()
            if wasOn {
                e.armSuppressedOff(host, "excluded", now)
                if e.cfg.ChallengeLog {
                    logging.LogfCHALLENGES("[challenge][vhost] action=auto_off host=%s reason=excluded", host)
                }
                // Emit the OFF alert to the sink, same as the host_bypass/ignored
                // paths — otherwise excluding an active vhost silently drops the
                // notification that the challenge lifted.
                if e.cfg.ChallengeNotify {
                    a := core.Alert{
                        When:  now,
                        Kind:  core.AlertKind("WEB/VHOST_CHALLENGE_OFF"),
                        Key:   host,
                        Count: 0,
                        Extra: map[string]string{"host": host, "action": "auto_off", "reason": "excluded"},
                    }
                    select { case out <- a: default: }
                }
            }
        }
        if e.nginxBridge != nil {
            e.nginxBridge.ClearVhost(host, "excluded")
        }
        if e.cfg.UnderAttack {
            e.deescalateUnderAttack(now, host, "challenge suppressed (excluded)", out)
        }
        continue
    }


            // Ignore list wins for vhost-wide actions — EXCEPT over an explicit
            // manual challenge, which is kept and refreshed (same policy as
            // exclude; ignore governs AUTO only).
            if len(e.cfg.ChallengeVHostIgnore) > 0 && hostMatchAny(host, e.cfg.ChallengeVHostIgnore) {
                if manualCovered, _ := e.manualChallengeCoversClear(host); manualCovered {
                    e.keepManualOverSuppression(host, "ignore", now)
                    continue
                }
                // If auto-state is currently ON, turn it off and emit OFF (reason=ignored).
                if haveVhostAuto {
                    wasOn := false
                    func() {
                        e.vhostMu.Lock()
                        defer e.vhostMu.Unlock()
                        if e.vhostUnderAttack[host] {
                            wasOn = true
                            e.vhostUnderAttack[host] = false
                            e.vhostLastChange[host] = now
                        }
                    }()

                    if wasOn {
                        e.armSuppressedOff(host, "ignored", now)
                        if e.cfg.ChallengeLog {
                            logging.LogfCHALLENGES("[challenge][vhost] action=auto_off host=%s reason=ignored", host)
                        }
                        if e.nginxBridge != nil {
                            e.nginxBridge.ClearVhost(host, "ignored")
                        }
                        if e.cfg.UnderAttack {
                            e.deescalateUnderAttack(now, host, "challenge suppressed (ignored)", out)
                        }
                        if e.cfg.ChallengeNotify {
                            a := core.Alert{
                                When:  now,
                                Kind:  core.AlertKind("WEB/VHOST_CHALLENGE_OFF"),
                                Key:   host,
                                Count: 0,
                                Extra: map[string]string{
                                    "host":   host,
                                    "action": "auto_off",
                                    "reason": "ignored",
                                },
                            }
                            select { case out <- a: default: }
                        }
                    }
                }

                continue
            }




            // ---- NEW: VHOST unique-paths trigger (bridge mode) ----
            // If enabled and nginxBridge is active, challenge the whole vhost when
            // unique paths in short window explode (crawl storm).
            if haveUniqPathsVhost && e.nginxBridge != nil {
                // compute unique paths for this vhost over short window (union of b.paths)
                uniq := 0
                capN := e.cfg.ChallengeVhostUniqPathsCap
                if capN <= 0 {
                    capN = 5000
                }
                seen := make(map[string]struct{}, 256)
                e.mu.RLock()
                hs := e.hosts[host]
                if hs != nil {
                    for i := range hs.buckets {
                        b := &hs.buckets[i]
                        for pth := range b.paths {
                            seen[pth] = struct{}{}
                            if len(seen) >= capN {
                                break
                            }
                        }
                        if len(seen) >= capN {
                            break
                        }
                    }
                }
                e.mu.RUnlock()
                uniq = len(seen)

                // hysteresis ON/OFF state to avoid log spam
                on := e.cfg.ChallengeVhostUniqPathsMin
                off := e.cfg.ChallengeVhostUniqPathsOff
                ttl := e.cfg.ChallengeVhostUniqPathsTTL
                if ttl <= 0 {
                    ttl = 20 * time.Minute
                }

                shouldOn := uniq >= on
                shouldOff := uniq <= off

                var doChallenge bool
                var doLogOn bool
                e.vhostMu.Lock()
                cur := e.vhostUniqPathsActive[host]
                if !cur && shouldOn {
                    e.vhostUniqPathsActive[host] = true
                    e.vhostUniqPathsLastChange[host] = now
                    doChallenge = true
                    doLogOn = true
                } else if cur && shouldOff {
                    e.vhostUniqPathsActive[host] = false
                    e.vhostUniqPathsLastChange[host] = now
                    // The burst is over but its challenge is NOT cleared: it
                    // runs out its TTL. So the source note is not dropped
                    // either — it rides that entry (NoteVhostAutoSource) and
                    // ends with it. Dropping it here served the rest of the
                    // challenge at v1 (orion/titan, 2026-11-18).
                } else if cur {
                    doChallenge = true // keep refreshing TTL while active
                }
                e.vhostMu.Unlock()

if doChallenge {
    // IGNORE_IPS and the challenge-exclude file are applied per request in
    // handleDecision (bypassed, ChalExcludeHot): nothing per IP here.
                    e.nginxBridge.ChallengeVhostWithReason(host, ttl, "uniqpaths_short")
                    // The auto-v2 resolver's view of this source: re-noted every
                    // cycle it is active, riding the challenge entry just
                    // refreshed (NoteVhostAutoSource, challenge_v2_auto.go).
                    e.nginxBridge.NoteVhostAutoSource(host, autoV2UniqPathsShort, e.autoSourceNoteTTL())
                    if doLogOn && e.cfg.ChallengeLog {
                        logging.LogfCHALLENGES("[challenge][vhost] action=auto_on host=%s reason=uniqpaths_short uniqPaths=%d on=%d off=%d ttl=%s",
                            host, uniq, on, off, ttl.String())
                    }
                    // P8 S0 (log only): the segments a targeted arm would have
                    // challenged (abuse_shadow_vhost_target.go). This path is
                    // not booked by the arm ledger, so the line is all of it.
                    // No lock is held here (e.mu and vhostMu are released).
                    if doLogOn {
                        e.logWouldTargetUniqPaths(host)
                    }
                    // This cycle skips the rest of the host (the scorer, the
                    // config list, Under-Attack), so their notes are not
                    // re-noted: they keep the expiry their last note gave them
                    // (at most the challenge entry they rode). With the default
                    // knob uniqpaths_short is armed itself. An operator
                    // `attack off` drops the under_attack note at once
                    // regardless.
                    // vhost-wide challenge overrides need for per-IP enumeration
                    continue
                }
            }









            // Manual panic applies immediately.
manual := (haveVhostManual && hostMatchAny(host, e.cfg.ChallengeVHost)) ||
func() bool { ok, _, _ := e.manualChallengeCovering(host); return ok }()

            // Auto suspicious: long-window score with hysteresis + holddown.
            autoActive := false
            var row SuspiciousRow
            if haveVhostAuto && e.longwin != nil {
                autoWhy := ""
                r, ok := e.longwin.OneFromCache(longSums, host)
                if ok {
                    row = r
                } else {
                    row = SuspiciousRow{Host: host}
                }

                on  := e.cfg.ChallengeSuspiciousScoreOn
                off := e.cfg.ChallengeSuspiciousScoreOff
                minUniq := e.cfg.ChallengeSuspiciousMinUniqIP
                hold := e.cfg.ChallengeSuspiciousHolddown

				// uniqIP-based auto mode (optional)
				uniqOn := e.cfg.ChallengeSuspiciousUniqIPOn
				uniqOff := e.cfg.ChallengeSuspiciousUniqIPOff
				uniqMax := e.cfg.ChallengeSuspiciousUniqIPMax




                // IMPORTANT: don't defer-unlock in the outer loop, or you'll hold the lock
                // for all hosts and deadlock. Scope it to this iteration.
                armedWhy := ""
                var armedInfo armOpenInfo
                autoActive = func() bool {
                    e.vhostMu.Lock()
                    defer e.vhostMu.Unlock()

                    cur := e.vhostUnderAttack[host]
                    last := e.vhostLastChange[host]

                    // P4 humans lift (CHALLENGE_VHOST_HUMANS_LIFT, default
                    // off; vhost_arm_p4.go): people solving from one
                    // audience end the arm now, inside the holddown.
                    // Not under a manual challenge (the lift would free no
                    // one there) and not over the uniqIP hard cap (the cap
                    // breaks the rest and would arm it again next tick).
                    humansLift := cur && armHumansLiftOn.Load() &&
                        !e.overUniqMax(row) &&
                        vhostArms.humansLiftable(host, now)
                    if humansLift {
                        if covered, _ := e.manualChallengeCoversClear(host); covered {
                            humansLift = false
                        }
                    }

                    // holddown keeps it ON for a minimum duration (the P4
                    // backoff's longer hold when one was applied at the arm)
                    if hh := e.armHoldFor(host, hold, now); !humansLift && cur && hh > 0 && !last.IsZero() && now.Sub(last) < hh {
                        // Shadow (P4, vhost_arm_ledger.go): the first time the
                        // scorer reads it cooled inside the holddown.
                        if e.vhostAutoCooled(row) {
                            e.armWouldLiftCooled(host, row, now)
                        }
                        return true
                    }

                    if !cur {
			// Single-sourced trip decision: tripReason() is the SAME function the
			// suppressed_by_exclude audit path uses, so the audit log can never
			// disagree with the real decision (CLAUDE.md §5). The three branches
			// below just apply + log the outcome tripReason already chose.
			autoWhy = e.tripReason(row)

			// Volume-floor telemetry: when the SCORE path would trip but the vhost
			// is below the RPS floor, record it — as an actual suppression when
			// enforcing (autoWhy is already "" here), or as a would-be suppression
			// in log-only mode (autoWhy still holds, arming proceeds below).
			// Scoped to base_reason=="score_on" for the same reason tripReason is:
			// the floor never gates the uniqIP (distributed-attack) modes.
			// Throttled per host so a candidate can't spam the log. This is what
			// lets the floor be tuned from real numbers before it enforces (mirrors
			// the WAF logonly→enforce discipline).
			// With P2's switch off the score arms nothing whatever the floor
			// says, so the floor's line would only shadow would_arm_score_only.
			if e.cfg.ChallengeSuspiciousScoreArm &&
				e.cfg.ChallengeSuspiciousMinRPS > 0 && e.belowChallengeRPSFloor(row) &&
				e.tripReasonBase(row) == "score_on" && e.cfg.ChallengeLog &&
				e.shouldLogVhostSuppressLocked("rpsfloor:"+host, now, 0) {
				act := "would_suppress_below_rps_floor"
				if e.cfg.ChallengeSuspiciousMinRPSEnforce {
					act = "suppressed_below_rps_floor"
				}
				logging.LogfCHALLENGES(
					"[challenge][vhost] action=%s host=%s rps=%.2f floor=%.2f base_reason=score_on score=%.2f uniqIP=%d reasons=%s",
					act, host, row.RPS, e.cfg.ChallengeSuspiciousMinRPS, row.Score, row.UniqueIPs, strings.Join(row.Reasons, ","),
				)
			}

			// P2: a score-only trip the switch keeps from arming, logged so the
			// score stays a reading (throttled per host like the floor's line).
			if autoWhy == "" && !e.cfg.ChallengeSuspiciousScoreArm && e.tripReasonBase(row) == "score_on" &&
				e.cfg.ChallengeLog && e.shouldLogVhostSuppressLocked("scoreonly:"+host, now, 0) {
				logging.LogfCHALLENGES(
					"[challenge][vhost] action=would_arm_score_only host=%s score=%.2f on=%.2f uniqIP=%d rps=%.2f reasons=%s%s",
					host, row.Score, on, row.UniqueIPs, row.RPS, strings.Join(row.Reasons, ","), ownShareField(row),
				)
			}

			// The addresses that only fetched the challenge page or posted
			// its verify no longer arm (COUNT_OWN, armReadings): the arm they
			// would have made, logged so its cost can be read (throttled).
			if autoWhy == "" && e.cfg.ChallengeLog && !strings.HasPrefix(e.tripReasonBase(row), "uniqip_") {
				if old := e.tripOn(row.UniqueIPs, row.Score); strings.HasPrefix(old, "uniqip_") &&
					e.shouldLogVhostSuppressLocked("ownonly:"+host, now, 0) {
					logging.LogfCHALLENGES(
						"[challenge][vhost] action=would_arm_own_only host=%s trigger=%s score=%.2f uniqIP=%d uniq_on=%d uniq_max=%d rps=%.2f reasons=%s%s",
						host, old, row.Score, row.UniqueIPs, uniqOn, uniqMax, row.RPS, strings.Join(row.Reasons, ","), ownShareField(row),
					)
				}
			}

			// P4: a host whose last arm the humans lift ended rests one
			// holddown, or the crowd still there would arm it on the next
			// tick (vhost_arm_p4.go). The uniqIP hard cap breaks the rest:
			// a crowd that big is armed whoever solved before. Throttled
			// line; nothing arms.
			if autoWhy != "" && autoWhy != "uniqip_max" && armHumansLiftOn.Load() {
				if left := vhostArms.humansResting(host, now, armHumansRest(hold)); left > 0 {
					if e.cfg.ChallengeLog && e.shouldLogVhostSuppressLocked("humansrest:"+host, now, 0) {
						logging.LogfCHALLENGES(
							"[challenge][vhost] action=arm_held_humans host=%s trigger=%s uniqIP=%d score=%.2f rest_left=%s",
							host, autoWhy, row.UniqueIPs, row.Score, armMinutes(left),
						)
					}
					autoWhy = ""
				}
			}

			// 1) hard cap (if set): challenge immediately
			if autoWhy == "uniqip_max" {
                            e.vhostUnderAttack[host] = true
                            e.vhostLastChange[host] = now

                            if e.cfg.ChallengeLog {
                                logging.LogfCHALLENGES(
				"[challenge][vhost] action=auto_on host=%s reason=%s score=%.2f on=%.2f off=%.2f uniqIP=%d uniq_on=%d uniq_off=%d uniq_max=%d rps=%.2f reasons=%s hold=%s%s%s",
				host, autoWhy, row.Score, on, off, row.UniqueIPs, uniqOn, uniqOff, uniqMax, row.RPS, strings.Join(row.Reasons, ","), hold.String(), ownShareField(row), e.groupRuleField(row),
                                )
                            }

                            // record to challenge API store
                            var armPayload map[string]interface{}
                            armedInfo, armPayload = e.armOpened(host, autoWhy, row, hold, now)
                            armedWhy = autoWhy
                            e.RecordVhostAuto(host, true, row, on, off, hold, armPayload)

                            if e.cfg.ChallengeNotify {
                                a := core.Alert{
                                    When:  now,
                                    Kind:  core.AlertKind("WEB/VHOST_CHALLENGE_ON"),
                                    Key:   host,
                                    Count: row.UniqueIPs,
                                    Extra: map[string]string{
                                        "host":      host,
                                        "action":    "auto_on",
					"reason":    autoWhy,
                                        "score":     fmt.Sprintf("%.2f", row.Score),
                                        "score_on":  fmt.Sprintf("%.2f", on),
                                        "score_off": fmt.Sprintf("%.2f", off),
                                        "uniqIP":    fmt.Sprintf("%d", row.UniqueIPs),
					"uniq_on":   fmt.Sprintf("%d", uniqOn),
					"uniq_off":  fmt.Sprintf("%d", uniqOff),
					"uniq_max":  fmt.Sprintf("%d", uniqMax),
                                        "rps":       fmt.Sprintf("%.2f", row.RPS),
                                        "reasons":   strings.Join(row.Reasons, ","),
                                        "holddown":  hold.String(),
                                    },
                                }
                                select { case out <- a: default: }
                            }
                            return true
                        }





                        // 2) uniqIP hysteresis ON threshold
                        if autoWhy == "uniqip_on" {
                            e.vhostUnderAttack[host] = true
                            e.vhostLastChange[host] = now

                            if e.cfg.ChallengeLog {
                                logging.LogfCHALLENGES(
                                    "[challenge][vhost] action=auto_on host=%s reason=%s score=%.2f on=%.2f off=%.2f uniqIP=%d uniq_on=%d uniq_off=%d uniq_max=%d rps=%.2f reasons=%s hold=%s%s%s",
                                    host, autoWhy, row.Score, on, off, row.UniqueIPs, uniqOn, uniqOff, uniqMax, row.RPS, strings.Join(row.Reasons, ","), hold.String(), ownShareField(row), e.groupRuleField(row),
                                )
                            }

                            var armPayload map[string]interface{}
                            armedInfo, armPayload = e.armOpened(host, autoWhy, row, hold, now)
                            armedWhy = autoWhy
                            e.RecordVhostAuto(host, true, row, on, off, hold, armPayload)

                            if e.cfg.ChallengeNotify {
                                a := core.Alert{
                                    When:  now,
                                    Kind:  core.AlertKind("WEB/VHOST_CHALLENGE_ON"),
                                    Key:   host,
                                    Count: row.UniqueIPs,
                                    Extra: map[string]string{
                                        "host":      host,
                                        "action":    "auto_on",
                                        "reason":    autoWhy,
                                        "score":     fmt.Sprintf("%.2f", row.Score),
                                        "score_on":  fmt.Sprintf("%.2f", on),
                                        "score_off": fmt.Sprintf("%.2f", off),
                                        "uniqIP":    fmt.Sprintf("%d", row.UniqueIPs),
                                        "uniq_on":   fmt.Sprintf("%d", uniqOn),
                                        "uniq_off":  fmt.Sprintf("%d", uniqOff),
                                        "uniq_max":  fmt.Sprintf("%d", uniqMax),
                                        "rps":       fmt.Sprintf("%.2f", row.RPS),
                                        "reasons":   strings.Join(row.Reasons, ","),
                                        "holddown":  hold.String(),
                                    },
                                }
                                select { case out <- a: default: }
                            }
                            return true
                        }

                        // 3) legacy score ON threshold (+ min uniq gate)
                        if autoWhy == "score_on" {
                            e.vhostUnderAttack[host] = true
                            e.vhostLastChange[host] = now

                            if e.cfg.ChallengeLog {
                                logging.LogfCHALLENGES(
                                    "[challenge][vhost] action=auto_on host=%s reason=%s score=%.2f on=%.2f off=%.2f uniqIP=%d min_uniq=%d uniq_on=%d uniq_off=%d uniq_max=%d rps=%.2f reasons=%s hold=%s%s%s",
                                    host, autoWhy, row.Score, on, off, row.UniqueIPs, minUniq, uniqOn, uniqOff, uniqMax, row.RPS, strings.Join(row.Reasons, ","), hold.String(), ownShareField(row), e.groupRuleField(row),
                                )
                            }

                            var armPayload map[string]interface{}
                            armedInfo, armPayload = e.armOpened(host, autoWhy, row, hold, now)
                            armedWhy = autoWhy
                            e.RecordVhostAuto(host, true, row, on, off, hold, armPayload)

                            if e.cfg.ChallengeNotify {
                                a := core.Alert{
                                    When:  now,
                                    Kind:  core.AlertKind("WEB/VHOST_CHALLENGE_ON"),
                                    Key:   host,
                                    Count: row.UniqueIPs,
                                    Extra: map[string]string{
                                        "host":      host,
                                        "action":    "auto_on",
                                        "reason":    autoWhy,
                                        "score":     fmt.Sprintf("%.2f", row.Score),
                                        "score_on":  fmt.Sprintf("%.2f", on),
                                        "score_off": fmt.Sprintf("%.2f", off),
                                        "uniqIP":    fmt.Sprintf("%d", row.UniqueIPs),
                                        "min_uniq":  fmt.Sprintf("%d", minUniq),
                                        "uniq_on":   fmt.Sprintf("%d", uniqOn),
                                        "uniq_off":  fmt.Sprintf("%d", uniqOff),
                                        "uniq_max":  fmt.Sprintf("%d", uniqMax),
                                        "rps":       fmt.Sprintf("%.2f", row.RPS),
                                        "reasons":   strings.Join(row.Reasons, ","),
                                        "holddown":  hold.String(),
                                    },
                                }
                                select { case out <- a: default: }
                            }
                            return true
                        }

                        return false



                    }











                    // currently ON: keep ON while uniqIP hard cap exceeded
                    if e.overUniqMax(row) {
                        e.noteLiftGroup(host, row, now)
                        return true
                    }

                    // currently ON: turn OFF when cooled down
                    // (vhostAutoCooled: uniqIP <= uniqOff, and score <= off
                    // where the score has a say)
                    // or when the P4 humans lift ends it (offReason humans)
                    if humansLift || e.vhostAutoCooled(row) {
                        offReason := "cooled"
                        if humansLift {
                            offReason = "humans"
                        }
                        e.vhostUnderAttack[host] = false
                        e.vhostLastChange[host] = now
                        delete(e.vhostHold, host)

                        // Auto cool-down must not tear down an operator manual
                        // challenge: ClearVhost deletes the bridge entry no
                        // matter who installed it, and the manual re-push later
                        // this tick would recreate it with the tick TTL —
                        // silently shortening e.g. a 24h manual challenge to 1h
                        // (and losing it entirely once the vhost drops out of
                        // the candidate set). Keep the bridge entry while a
                        // manual challenge covers ANY variant this clear would
                        // delete (ClearVhost expands apex→www, so an apex clear
                        // also removes a www-only manual entry).
                        if covered, mexp := e.manualChallengeCoversClear(host); covered {
                            // The auto scorer cooled but the manual challenge is
                            // STILL in force: only the auto flag turns off. Do
                            // NOT clear, and do NOT emit a "challenge lifted"
                            // signal — neither the action=auto_off log line nor
                            // the WEB/VHOST_CHALLENGE_OFF alert — because the
                            // challenge did not lift (the manual holds it, and
                            // the bottom manual-push refreshes it this same
                            // tick). RecordVhostAuto still runs to record the
                            // cooled score as evidence; the store keeps the
                            // manual top-line (LastAction=auto_off_keep_manual).
                            if e.cfg.ChallengeLog {
                                logging.LogfCHALLENGES(
                                    "[challenge][vhost] action=auto_off_keep_manual host=%s manual_expires_in=%s",
                                    host, time.Until(mexp).Round(time.Second),
                                )
                            }
                            e.RecordVhostAuto(host, false, row, on, off, hold, map[string]interface{}{"off_reason": "auto_off_keep_manual"})
                            e.armClosed(host, "auto_off_keep_manual", now)
                            return false
                        }

                        if e.nginxBridge != nil {
                            e.nginxBridge.ClearVhost(host, "auto_off")
                        }

                        oldRule := e.oldRuleField(row, humansLift)
                        if strings.HasSuffix(oldRule, "held") {
                            // the old rule would not arm here, it would still
                            // hold: no would_arm_own_only for one holddown
                            e.shouldLogVhostSuppressLocked("ownonly:"+host, now, 0)
                        }
                        if e.cfg.ChallengeLog {
                            logging.LogfCHALLENGES(
                                "[challenge][vhost] action=auto_off host=%s score=%.2f off=%.2f uniqIP=%d rps=%.2f reasons=%s reason=%s%s%s%s",
                                host, row.Score, off, row.UniqueIPs, row.RPS, strings.Join(row.Reasons, ","), offReason, ownShareField(row), e.uniqNoGroupField(row), oldRule,
                            )
                        }

                        // record to challenge API store
                        e.RecordVhostAuto(host, false, row, on, off, hold, map[string]interface{}{"off_reason": offReason})
                        e.armClosed(host, offReason, now)

                        if e.cfg.ChallengeNotify {
                            counted, _ := e.armReadings(row)
                            a := core.Alert{
                                When:  now,
                                Kind:  core.AlertKind("WEB/VHOST_CHALLENGE_OFF"),
                                Key:   host,
                                Count: 0,
                                Extra: map[string]string{
                                    "host":      host,
                                    "action":    "auto_off",
                                    "reason":    offReason,
                                    "uniqIP_counted": fmt.Sprintf("%d", counted),
                                    "score":     fmt.Sprintf("%.2f", row.Score),
                                    "score_off": fmt.Sprintf("%.2f", off),
                                    "uniqIP":    fmt.Sprintf("%d", row.UniqueIPs),
                                    "rps":       fmt.Sprintf("%.2f", row.RPS),
                                    "reasons":   strings.Join(row.Reasons, ","),
                                },
                            }
                            select { case out <- a: default: }
                        }
                        return false
                    }
                    e.noteLiftGroup(host, row, now)
                    return true
                }()
                // After the arm, outside vhostMu: the readings of who armed it
                // (auto_on_ctx; vhost_arm_ledger.go, log only).
                if armedWhy != "" {
                    e.logArmContext(host, armedWhy, armedInfo, now)
                }



            }

            effective := manual || autoActive

            // The auto-v2 resolver's view of this host's AUTOMATIC sources
            // (challenge_v2_auto.go): RE-NOTED on every cycle a source is
            // active, independently of the bridge entry's single Reason
            // (which a manual arm or the config list relabels). A note rides
            // the host's challenge entry (NoteVhostAutoSource, capped at an
            // hour), so a cycle that does not reach this point — a stalled or
            // timed-out tick, a host that left the candidate set — leaves the
            // tier where the still-served challenge has it, and it ends with
            // that entry. "Off" is the drops below; an excluded host is
            // suppressed at read time (hostAutoSuppressed).
            if e.nginxBridge != nil {
                noteTTL := e.autoSourceNoteTTL()
                if autoActive {
                    e.nginxBridge.NoteVhostAutoSource(host, autoV2SuspiciousVhost, noteTTL)
                } else {
                    e.nginxBridge.DropVhostAutoSource(host, autoV2SuspiciousVhost)
                }
                if haveVhostManual && hostMatchAny(host, e.cfg.ChallengeVHost) {
                    e.nginxBridge.NoteVhostAutoSource(host, autoV2VhostConfig, noteTTL)
                } else {
                    e.nginxBridge.DropVhostAutoSource(host, autoV2VhostConfig)
                }
            }

            // Under-Attack Mode (I1): escalate a CHALLENGED vhost whose challenge
            // is being defeated (solver farm) to UNDER_ATTACK, detect-only. Runs
            // before the !effective early-out so a lingering state de-escalates
            // when the challenge clears.
            if e.cfg.UnderAttack {
                uaRow := row
                if uaRow.Host == "" && longSums != nil {
                    // Manual-only deployment: the auto block above never filled
                    // `row`. Fetch the pressure row so leg 3 can see real metrics.
                    if r, ok := e.longwin.OneFromCache(longSums, host); ok {
                        uaRow = r
                    }
                }
                e.evalUnderAttack(now, host, effective, uaRow, out)
                // Under-Attack as an auto-v2 source, re-noted each cycle the
                // state is evaluated ON (so a cycle that skips this host lets
                // it lapse, like every other source — see above).
                // Not gated on this host's own `effective`: a www. host under its
                // apex's challenge (or a wildcard arm) is challenged too, and
                // the resolver arms nothing without a live bridge entry anyway.
                if e.nginxBridge != nil {
                    if on, _, _ := e.VhostAttackState(host); on {
                        e.nginxBridge.NoteVhostAutoSource(host, autoV2UnderAttack, e.autoSourceNoteTTL())
                    } else {
                        e.nginxBridge.DropVhostAutoSource(host, autoV2UnderAttack)
                    }
                }
            }

            if !effective {
                continue
            }

            // edge mode: push vhost-wide challenge to the bridge.
            // No per-IP enumeration needed — the bridge challenges the whole vhost.
            // Exception: protect IPs that are in IGNORE_IPS/IGNORE_NETS or match a
            // chalExclude rule — extend their okState so handleDecision returns "allow"
            // for them even while the vhost is in challenge mode.
            if e.nginxBridge != nil {
                vttl := 60 * time.Minute
                if manualOn, mexp, _ := e.manualChallengeCovering(host); manualOn {
                    // An operator manual challenge carries its own expiry —
                    // push the REMAINING window, not the tick default. The
                    // tick default silently rewrote a 24h manual challenge to
                    // 1h whenever the bridge entry had to be recreated (e.g.
                    // after an auto cool-down cleared it), and the challenge
                    // then vanished ~1h later if the vhost fell out of the
                    // candidate set before the next refresh.
                    if rem := time.Until(mexp); rem > 0 {
                        vttl = rem
                    }
                } else if !manual && e.cfg.ChallengeSuspiciousHolddown > 0 {
                    // keep it at least holddown (+small cushion), refreshed each
                    // cycle (an armed host always is in candHosts). Never a P4
                    // backoff's longer hold: the bridge only extends an entry,
                    // and one that outlives its arm (auto_off_keep_manual)
                    // would keep the vhost challenged for hours.
                    vttl = e.cfg.ChallengeSuspiciousHolddown + (2 * time.Minute)
                }

                // No per-IP walk: IGNORE_IPS and the challenge-exclude file are
                // applied per request in handleDecision (bypassed,
                // ChalExcludeHot). The walk this replaced looked every IP of the
                // window up (an inline PTR, 1 s each) on every tick, for a
                // BypassIPTemp that had stopped writing anything (host ""): it
                // ran the webdetector tick past its 30 s watchdog (qualityweb,
                // ~360 timeouts a day, 2026-11-25).


                // `manual` (defined above) is TRUE for a CHALLENGE_VHOST config-list
                // match OR a genuine operator/API manual challenge (manualChal).
                // Label them distinctly: only the config list is "not a human
                // action" — a real manual challenge must stay reason=manual.
                vReason := "suspicious_vhost"
                if manual {
                    if ok, _, _ := e.manualChallengeCovering(host); ok {
                        vReason = "manual"
                    } else {
                        vReason = "vhost_config"
                    }
                }
                e.nginxBridge.ChallengeVhostWithReason(host, vttl, vReason)
                continue
            }


            // Challenge all IPs seen for this host in short window.
            ha := short[host]
            if ha == nil || len(ha.ips) == 0 {
                continue
            }

            rule := "CHALLENGE_VHOST"
            if manual {
                rule = "CHALLENGE_VHOST"
            } else {
                if strings.HasPrefix(e.tripReasonBase(row), "uniqip_") {
                    rule = "CHALLENGE_SUSPICIOUS_VHOST_UNIQIP"
                } else {
                    rule = "CHALLENGE_SUSPICIOUS_VHOST_SCORE"
                }
            }

            for ipStr, reqN := range ha.ips {
                ip := net.ParseIP(ipStr)
                if ip == nil {
                    continue
                }
                if isLocalInterfaceIP(ip) || ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
                    continue
                }

                // Burst safety (IP-level) — sink enforces real global cooldown
                e.emitMu.Lock()
                last, ok := e.ipLastChalEmit[ipStr]
                if ok && now.Sub(last) < cooldown {
                    e.emitMu.Unlock()
                    continue
                }
                e.ipLastChalEmit[ipStr] = now
                e.emitMu.Unlock()

                ttl := e.cfg.ChallengePathsTTL
                if ttl <= 0 {
                    ttl = 30 * time.Minute
                }

                extra := map[string]string{
                    "detector":         "webdetector",
                    "ip":               ipStr,
                    "action":           "challenge",
                    "rule":             rule,
                    "ttl":              ttl.String(),
                    "host":             host,
                    "challenge_log":    boolFlag(e.cfg.ChallengeLog),
                    "challenge_notify": boolFlag(e.cfg.ChallengeNotify),
	            "challenge_log_suppressed": boolFlag(e.cfg.ChallengeLogSuppressed),
                    "challenge_log_expired":    boolFlag(e.cfg.ChallengeLogExpired),
                }
                if !manual {
                    extra["score"]   = fmt.Sprintf("%.2f", row.Score)
                    extra["reasons"] = strings.Join(row.Reasons, ",")
                    extra["uniqIP"]  = fmt.Sprintf("%d", row.UniqueIPs)
                    extra["rps"]     = fmt.Sprintf("%.2f", row.RPS)
                }

                a := core.Alert{
                    When:    now,
                    Kind:    core.AlertKind("WEB/CHALLENGE"),
                    Key:     ipStr,
                    Count:   reqN,
                    Extra:   extra,
                }

               // Emit the per-IP WEB/CHALLENGE alert for the detector sinks
               // (notify/history). The retired per-IP challenge-DNAT redirect
               // was once keyed off these alerts; nothing redirects on them now.
               // Skip IPs in IGNORE_IPS/IGNORE_NETS or matching a chalExclude rule.
               // (Not challengeSkip: this is a vhost challenge's fan-out, whose
               // client exemptions a lockdown withdraws; vhost_lockdown.go.)
               if e.isBypassed(ipStr) || e.isExcluded(ipStr, host, "", rule) {
                   if e.cfg.ChallengeLogSuppressed {
                       logging.Logf("[challenge_suppressed] ip=%s host=%s rule=%s reason=bypass_or_exclude", ipStr, host, rule)
                   }
                   continue
               }
               a.Samples = e.ipSamples(ipStr, maxSamples)
               select { case out <- a: default: }
            }
        }



    }


 // ---- subnet-based behavioral challenges ----
    if e.cfg.ChallengeSubnetEnabled {
        e.emitSubnetChallenges(now, out)
    }

    // ---- entity-abuse shadow signals: log-only, but for form_abuse (the
    // automatic form arm below) and ref_join (the confirm ask) ----
    var formArmsNow []FormAbuseReading
    if e.cfg.AbuseShadow {
        e.emitAbuseShadowRateOutliers(now)
        e.emitAbuseShadowFacetOutliers(now)
        e.emitAbuseShadowCostPressure(now)
        e.emitAbuseShadowDatacenterFrac(now)
        // Signal P: one line per solve whose 5-minute window has passed.
        e.emitAbuseShadowPostSolve(now)
        // Signal L: device-shape clusters of no-input solves (reads Signal
        // P's finished visits, so it runs after it).
        e.emitAbuseShadowCluster(now)
        // Fuses the three vhost signals above (facet/cost/dc) + rate-outliers into
        // a parallel shadow score and logs where it WOULD arm; reads their marks,
        // so it runs last. Log-only, never touches the live arm.
        e.emitAbuseShadowFusedScore(now)
        // signal=vhost_profile: every 10 minutes, the readings of each vhost
        // with 50+ addresses side by side, challenged or not. Log-only.
        e.emitAbuseShadowVhostProfile(now)
        // signal=vhost_features (P6's collection step): every 5 minutes, the
        // numbers of each vhost with 20+ addresses for the offline replay.
        // Log-only.
        // vol_z (vhost_volume.go): which vhosts are under a challenge,
        // once a minute, so their bins stay out of the baseline. Before
        // the features line, which reads it.
        vhostVol.refresh(now, func(h string) bool { return e.vhostChalState(h, now) != "none" })
        e.emitAbuseShadowVhostFeatures(now)
        // signal=distributed: once an hour, the browser-UA populations the
        // traffic mix's distributed tell flags. Log-only.
        e.emitAbuseShadowDistributed(now)
        // signal=form_abuse (P9 F0): form endpoints' POSTs against their
        // baseline and readers; a line per endpoint above the floor every
        // 10 minutes, a daily row (form_abuse.go). Its would_arm readings
        // feed the automatic form arm below.
        formArmsNow = formAbuse.tick(now)
        // Track-2 per-IP challenge-abuse score (Stage 1a): logs where a solver's
        // decaying score would_harden/would_deny. Event-fed (solve stream); this is
        // just the throttled emit. Log-only.
        e.emitChallengeScoreShadow(now)
    }
    // The automatic form arm (P9, form_autoarm.go): the would_arm readings above
    // become 24 h POST challenges on their endpoint. Run every tick, readings
    // or not, so CHALLENGE_V2_AUTO_FORM = 0 and a new exclude take the live
    // rules down.
    e.applyFormArms(now, formArmsNow)

    // ---- Under-Attack Mode campaign fingerprinter (I2, shadow-only) ----
    // Maintains per-vhost baselines and logs candidate deny predicates for
    // vhosts under attack. Internally throttled to ~once per Window.
    e.runFingerprint(now)
}




func (e *Engine) emitSubnetChallenges(now time.Time, out chan<- core.Alert) {

	if out == nil || !e.cfg.ChallengeSubnetEnabled {
		return
	}
	defer e.beginLockedClientsPass()()

	type pairAgg struct {
		sub  string
		host string
		reqs int
	}
	type subnetAgg struct {
		ips   map[string]struct{}
		paths map[uint64]struct{}
	}

	pairs := make(map[string]*pairAgg)
	subnets := make(map[string]*subnetAgg)
	capN := e.cfg.ChallengeSubnetCap
	if capN <= 0 {
		capN = 1
	}

	e.mu.RLock()
	for _, hs := range e.hosts {
		if hs == nil {
			continue
		}
		for i := range hs.buckets {
			b := &hs.buckets[i]
			for sub, hm := range b.subnetHostReqs {
				if sub == "" || len(hm) == 0 {
					continue
				}

				ips := b.subnetIPs[sub]
				paths := b.subnetUniqPaths[sub]

				sa := subnets[sub]
				if sa == nil {
					sa = &subnetAgg{}
					if len(ips) > 0 {
						sa.ips = make(map[string]struct{}, minInt(capN, len(ips)))
					}
					if len(paths) > 0 {
						sa.paths = make(map[uint64]struct{}, minInt(capN, len(paths)))
					}
					subnets[sub] = sa
				}

				if len(sa.ips) < capN {
					if sa.ips == nil {
						sa.ips = make(map[string]struct{}, minInt(capN, len(ips)))
					}
					for ip := range ips {
						sa.ips[ip] = struct{}{}
						if len(sa.ips) >= capN {
							break
						}
					}
				}
				if len(sa.paths) < capN {
					if sa.paths == nil {
						sa.paths = make(map[uint64]struct{}, minInt(capN, len(paths)))
					}
					for h := range paths {
						sa.paths[h] = struct{}{}
						if len(sa.paths) >= capN {
							break
						}
					}
				}

				for host, n := range hm {
					if n <= 0 || host == "" {
						continue
					}
					key := sub + "|" + host
					a := pairs[key]
					if a == nil {
						a = &pairAgg{sub: sub, host: host}
						pairs[key] = a
					}
					a.reqs += n
				}
			}
		}
	}
	e.mu.RUnlock()

	const cooldown = 10 * time.Second
	// Per-tick budget for good-bot FCrDNS verification (bounds synchronous DNS
	// during a distributed attack; see challenge_subnet_goodbot.go).
	goodBotVerifyBudget := maxSubnetGoodBotVerifyPerTick

	for pairKey, a := range pairs {
		if a == nil || a.host == "" {
			continue
		}

		sa := subnets[a.sub]
		if sa == nil {
			continue
		}
		ipN := len(sa.ips)
		pathN := len(sa.paths)

		if ipN < e.cfg.ChallengeSubnetMinIPs {
			continue
		}
		if a.reqs < e.cfg.ChallengeSubnetMinReq {
			continue
		}
		if pathN < e.cfg.ChallengeSubnetMinUniqPath {
			continue
		}
		if e.hostBypassed(a.host) {
			continue
		}
		// Good-bot exemption BEFORE the challenge fires: a /24 whose sampled
		// members FCrDNS-verify as one crawler (Meta, Googlebot, ...) is a
		// legitimate crawler farm, not a botnet — the exact live FP this guards
		// against (Meta's 57.141.20.0/24, 2026-08-21). Fail-closed: spoofed or
		// missing PTRs earn no exemption. The exemption is logged once per posTTL
		// inside subnetVerifiedGoodBot (not per tick). See challenge_subnet_goodbot.go.
		if e.cfg.ChallengeSubnetGoodBotExempt {
			if _, ok := e.subnetVerifiedGoodBot(a.sub, sa.ips, &goodBotVerifyBudget, now); ok {
				continue
			}
		}

		e.emitMu.Lock()
		last, ok := e.subnetLastChalEmit[pairKey]
		if ok && now.Sub(last) < cooldown {
			e.emitMu.Unlock()
			continue
		}
		e.subnetLastChalEmit[pairKey] = now
		e.emitMu.Unlock()

		ttl := e.subnetChallengeTTL()

		rule := "CHALLENGE_SUBNET"

		for ip := range sa.ips {
			if why := e.challengeSkip(ip, a.host, "", rule); why != "" {
				if e.cfg.ChallengeLogSuppressed {
					logging.Logf("[challenge_suppressed] ip=%s host=%s rule=%s reason=%s", ip, a.host, rule, why)
				}
				continue
			}
			// The pair cooldown above re-evaluates the subnet every 10s so a NEW
			// member is challenged quickly; an IP already challenged is
			// re-emitted only once its challenge is half spent.
			emitKey := ip + "|" + a.host
			if !e.subnetIPEmitDue(emitKey, now, ttl) {
				continue
			}

			samples := e.ipSamples(ip, 8)

			extra := map[string]string{
				"detector":         "webdetector",
				"ip":               ip,
				"action":           "challenge",
				"rule":             rule,
				"ttl":              ttl.String(),
				"host":             a.host,
				"subnet":           a.sub,
				"subnet_ips":       strconv.Itoa(ipN),
				"subnet_reqs":      strconv.Itoa(a.reqs),
				"subnet_uniqpaths": strconv.Itoa(pathN),
				"subnet_uniqhosts": "1",
				"challenge_log":    boolFlag(e.cfg.ChallengeLog),
				"challenge_notify": boolFlag(e.cfg.ChallengeNotify),
				"challenge_log_suppressed": boolFlag(e.cfg.ChallengeLogSuppressed),
				"challenge_log_expired":    boolFlag(e.cfg.ChallengeLogExpired),
			}

			select {
			case out <- core.Alert{
				When:    now,
				Kind:    core.AlertKind("WEB/CHALLENGE"),
				Key:     ip,
				Count:   a.reqs,
				Samples: samples,
				Extra:   extra,
			}:
				// Recorded and stamped only once the alert is out: a drop on a
				// full channel (the default below) writes no history row for a
				// challenge never applied, and leaves the member due, so the
				// next pass retries it instead of waiting out ttl/2.
				e.RecordIPChallenge(ip, a.host, rule, "", "", 0, ttl)
				e.markSubnetIPEmit(emitKey, now)
			default:
			}
		}
	}
}

// subnetIPEmitDue reports whether the subnet challenge should (re-)emit for
// key (ip|host) now, and records the emit when it should: a key it has never
// emitted, or one whose last emit is at least half the challenge TTL ago (the
// refresh that keeps the challenge alive while the subnet stays hot).
//
// Without it, every member of a hot subnet was re-emitted on every 10s pair
// cooldown for as long as the subnet stayed over its thresholds, each emit a
// synchronous history INSERT, a store write and a WEB/CHALLENGE alert. On
// qualityweb (2026-11-18) two Baidu /24s on two vhosts made ~31 000
// challenge_issued rows an hour for the same 200 IPs (each held a 20m
// challenge), and the webdetector run timed out ~270 times a day: a run that
// never finishes re-notes no auto-v2 source, so the vhost tier lapsed to v1
// mid-challenge.
//
// It only reads; markSubnetIPEmit records an emit once its alert was sent.
func (e *Engine) subnetIPEmitDue(key string, now time.Time, ttl time.Duration) bool {
	e.emitMu.Lock()
	defer e.emitMu.Unlock()
	last, ok := e.subnetIPLastChalEmit[key]
	return !ok || now.Sub(last) >= ttl/2
}

// markSubnetIPEmit records that the subnet challenge for key (ip|host) went
// out at now (subnetIPEmitDue).
func (e *Engine) markSubnetIPEmit(key string, now time.Time) {
	e.emitMu.Lock()
	defer e.emitMu.Unlock()
	if e.subnetIPLastChalEmit == nil {
		e.subnetIPLastChalEmit = make(map[string]time.Time)
	}
	e.subnetIPLastChalEmit[key] = now
}

// subnetChallengeTTL is CHALLENGE_SUBNET_TTL, 30m when unset: the one place
// the emit loop and the gate's prune read it.
func (e *Engine) subnetChallengeTTL() time.Duration {
	if ttl := e.cfg.ChallengeSubnetTTL; ttl > 0 {
		return ttl
	}
	return 30 * time.Minute
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
