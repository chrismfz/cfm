package detectors

import (
	"strconv"
	"strings"
	"time"

	core "cfm/internal/detectors/core"
	"cfm/internal/detectors/meta"
	"cfm/internal/detectors/wafsec"
	"cfm/internal/webdetector"
)

// wafSecurityFamilies builds the per-family threshold map, covering EVERY WAF
// reason-family from the authoritative registry so none is silently
// unconfigurable and new families are picked up automatically
// (TestWAFSecurityFamilyCoverage guards this). The config key for a family is
// its name minus the "WAF_" prefix (WAF_SQLI → SQLI).
//
// Default: a family ships ON (threshold 1) iff it has an edge-`block` rule
// today — because Phase 1 only feeds edge-`block` hits, those are the only
// families that can actually autoblock. Everything else defaults to 0
// (edge-only). WAF_BACKDOOR was armed to 1 before it had a block rule, so its
// first one would autoblock with no config change; it has had one since
// 2026-11-04 (440, the fake-plugin dropper's command call), whose own ban is
// held per rule (HoldAutoblock) through a burn-in.
//
// WAF_CVE follows the normal block-rule rule: it has an edge-`block` rule
// (10001, the Simple File List upload RCE) so it arms to 1 by default — the
// operator explicitly wants CVE hits to nft-ban AND surface on Slack/mail (an
// un-armed family is dropped by the detector, so it would notify nothing). The
// family is HETEROGENEOUS (many CVE rules of varying FP confidence), so a
// lower-confidence CVE rule must ship with a per-rule `RULE_<id> = 0` override
// in the SAME change that adds it, holding just that rule while the family stays
// armed. DRY_RUN = 1 gives a watch-first burn-in without real bans.
//
// WAF_WEBSHELL follows the normal rule too: it has an edge-`block` rule (413,
// the proper-noun webshell drop-path subset) so it arms to 1. It was held at 0
// through its burn-in — arming it nft-bans a source that GETs `/c99.php`, which
// includes benign internet scanners (Shodan/Censys/uptime monitors) — but the
// operator runs it armed fleet-wide and confirms it reliably blocks malicious
// scanners/scrapers/bots with acceptable collateral, so it is now armed by
// default (2026-07-18). Narrow the scope per-rule with `RULE_413 = 0` or
// exempt sources with `ALLOW_UA_CONTAINS` / `ALLOW_NETS` if a scanner matters.
//
// WAF_TRAVERSAL is the deliberate exception the other way: rule 101 was
// promoted to edge-`block` on 2026-09-05 (clean 6-server FP review), which
// would auto-arm the family, but it is HELD at 0 for its own burn-in
// (CLAUDE.md §6: arming a newly block-promoted family is an opt-in decision).
// The volume is the reason: ~11 500 hits and ~2 300 distinct source IPs per
// week fleet-wide, almost all Google-Cloud `.env` / `/proc/self/environ`
// sweeps — armed at threshold 1 that is ~330 six-hour bans and alerts per day.
// The edge already returns 403 to every hit; the ban adds cross-request
// persistence and notification, which the operator arms with `TRAVERSAL = 1`
// once the alert volume is judged acceptable (or with DRY_RUN = 1 first).
// Rule 103 (2026-09-22, a `..` segment in the RAW request path, the
// pretty-permalink route of CVE-2026-87902) is in this family too: arming
// TRAVERSAL bans its sources as well. It is not in the volume estimate above
// (it was invisible before it existed) — check `waf_rule_detail rule=103`
// before arming. The CVE's `pagename` leg is rule 10017, under WAF_CVE, armed.
//
// heldAutoblockFamilies is the ONE source for that hold: the default loop,
// the DefaultsTemplate rendered into a fresh detectors.conf and
// TestWAFSecurityFamilyCoverage all read it, so arming a family later is a
// one-line deletion here (plus the reference detectors.conf comment). The
// rationale for each entry lives in the comment above, not in the map.
var heldAutoblockFamilies = map[string]struct{}{
	"WAF_TRAVERSAL": {}, // rules 101 (block since 2026-09-05) + 103 (2026-09-22); held for burn-in (~2 300 scanner IPs/week)
}

// wafSecurityRuleOverrides: RULE_<id> -> threshold. The default comes from
// the WAF registry (WAFRule.HoldAutoblock = 0), so a hold reaches hosts whose
// detectors.conf predates the rule; an operator's RULE_<id> still wins.
func wafSecurityRuleOverrides(kv KV) map[string]int {
	overrides := map[string]int{}
	for _, r := range webdetector.WAFRules() {
		if r.HoldAutoblock {
			overrides[strconv.Itoa(r.ID)] = 0
		}
	}
	// Any RULE_<id> = N key (the parser keeps arbitrary keys, uppercased) wins
	// over the family default and over the code hold for that rule id.
	for k, v := range kv {
		if !strings.HasPrefix(k, "RULE_") {
			continue
		}
		id := strings.TrimSpace(strings.TrimPrefix(k, "RULE_"))
		if id == "" {
			continue
		}
		// cleanScalar: an inline `; note` must not silently keep the code hold.
		if n, err := strconv.Atoi(cleanScalar(v)); err == nil {
			overrides[id] = n
		}
	}
	return overrides
}

// wafSecurityRuleBans: the rules whose ban is shorter or quieter than the
// section's, from the WAF registry (AutoblockMaxTTL / AutoblockQuiet).
func wafSecurityRuleBans() map[string]wafsec.RuleBan {
	bans := map[string]wafsec.RuleBan{}
	for _, r := range webdetector.WAFRules() {
		if r.AutoblockMaxTTL > 0 || r.AutoblockQuiet {
			bans[strconv.Itoa(r.ID)] = wafsec.RuleBan{MaxTTL: r.AutoblockMaxTTL, Quiet: r.AutoblockQuiet}
		}
	}
	return bans
}

func wafSecurityFamilies(kv KV) map[string]int {
	families := map[string]int{}
	for _, fam := range webdetector.WAFReasonFamilies() {
		def := 0
		if webdetector.WAFFamilyHasBlockRule(fam) {
			def = 1
		}
		if _, held := heldAutoblockFamilies[fam]; held {
			def = 0
		}
		key := strings.TrimPrefix(fam, "WAF_")
		families[fam] = kvInt(kv, key, def)
	}
	return families
}

// wafSecurityDefaultsTemplate is the [waf_security] block a fresh
// detectors.conf is rendered from. The family keys are DERIVED from
// wafSecurityFamilies (every armed family as 1, every held family as 0), so
// the rendered default can never drift from the code default — promoting a
// rule to block, or holding its family, shows up in a fresh config without a
// second hand-typed list. Families that default to 0 because they have no
// block rule are left out: they are inert in Phase 1 and the reference
// detectors.conf documents that an unlisted family takes its code default.
func wafSecurityDefaultsTemplate() map[string]string {
	t := map[string]string{
		"ENABLED": "1", "EVERY": "20s", "WINDOW": "30m", "DRY_RUN": "0", "BLOCK": "6h",
	}
	for fam, def := range wafSecurityFamilies(KV{}) {
		_, held := heldAutoblockFamilies[fam]
		if def == 1 || held {
			t[strings.TrimPrefix(fam, "WAF_")] = strconv.Itoa(def)
		}
	}
	return t
}

func init() {
	meta.Register(meta.DetectorMeta{
		TypeKey:             "waf_security",
		Title:               "WAF security",
		Description:         "Persistent cross-request nft block from in-path WAF hits, scored per reason-family.",
		DefaultsTemplate:    wafSecurityDefaultsTemplate(),
		LeniencySupported:   true,
		LeniencyRecommended: true,
	})

	Register("waf_security", func(section string, kv KV, global KV) (core.PeriodicDetector, error) {
		defEvery := kvDur(global, "DEFAULT_EVERY", 20*time.Second)

		families := wafSecurityFamilies(kv)

		overrides := wafSecurityRuleOverrides(kv)

		cfg := wafsec.Config{
			Every:           kvDur(kv, "EVERY", defEvery),
			Window:          kvDur(kv, "WINDOW", 30*time.Minute),
			SampleLimit:     kvInt(kv, "SAMPLE_LIMIT", 10),
			Families:        families,
			RuleOverrides:   overrides,
			RuleBans:        wafSecurityRuleBans(),
			DryRun:          kvBool(kv, "DRY_RUN", false), // observe-only override; the shipped config uses a soft TTL block instead
			AllowIPs:        csvKV(kv, "ALLOW_IPS"),
			AllowNets:       csvKV(kv, "ALLOW_NETS"),
			AllowUAContains: csvKV(kv, "ALLOW_UA_CONTAINS"),
			PathExceptions:  csvKV(kv, "PATH_EXCEPTIONS"),
		}
		d := wafsec.New(cfg)
		d.SetName(section)
		// Phase 1: only edge-BLOCK hits feed the counter ("block at WAF → nft
		// candidate"). This scopes autoblock to what the edge itself already
		// blocks — the high-confidence, rule-accurate set — rather than every
		// rule in a family: a family like WAF_RCE spans block rules 320/329/332
		// AND challenge_v2 322-327, and WAF_BACKDOOR block rules 438/440 with
		// the logonly / challenge_v2 430-439, so family-only keying would pull
		// in logonly / challenge recon. Phase 2 will
		// relax this to also feed challenge-tier families (bot-persistence).
		webdetector.SubscribeWAFHitEvents(func(ev webdetector.WAFHitEvent) {
			if ev.Action != "block" {
				return
			}
			d.Enqueue(ev.InputEvent())
		})
		return d, nil
	})
}
