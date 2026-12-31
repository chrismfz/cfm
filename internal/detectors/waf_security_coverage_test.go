package detectors

import (
	"strconv"
	"strings"
	"testing"

	"cfm/internal/webdetector"
)

// TestWAFSecurityFamilyCoverage asserts the waf_security detector maps EVERY
// WAF reason-family from the code registry — so adding a new WAF family can
// never leave it silently unconfigurable — and that the ON-by-default set is
// exactly the families that have an edge-`block` rule (the only ones that can
// autoblock in Phase 1; WAF_BACKDOOR among them since block rule 440), minus
// WAF_TRAVERSAL, whose block rule (101) landed 2026-09-05 and is held through
// its burn-in (see waf_security_register.go).
func TestWAFSecurityFamilyCoverage(t *testing.T) {
	fams := webdetector.WAFReasonFamilies()
	if len(fams) < 20 {
		t.Fatalf("registry returned only %d families — WAFReasonFamilies broken?", len(fams))
	}

	// Every registry family must be covered by the threshold map.
	cov := wafSecurityFamilies(KV{})
	for _, f := range fams {
		if _, ok := cov[f]; !ok {
			t.Errorf("family %s from the registry is not covered by wafSecurityFamilies", f)
		}
	}

	// Every family with an edge-block rule must default ON; a family without one
	// must default 0. WAF_WEBSHELL is armed by
	// default as of 2026-07-18 (edge-block rule 413) — it follows the normal rule
	// like WAF_CVE — after the operator confirmed it runs cleanly fleet-wide.
	for _, f := range fams {
		def := cov[f]
		block := webdetector.WAFFamilyHasBlockRule(f)
		_, held := heldAutoblockFamilies[f]
		switch {
		case held:
			// A held family has an edge-block rule (otherwise the hold is
			// meaningless) but is deliberately kept at 0 through its burn-in.
			if !block {
				t.Errorf("%s is in heldAutoblockFamilies but has no edge-block rule — drop the hold", f)
			}
			if def != 0 {
				t.Errorf("%s is held through burn-in but defaults to %d, want 0", f, def)
			}
		case block && def != 1:
			t.Errorf("%s has an edge-block rule but defaults to %d, want 1", f, def)
		case !block && def != 0:
			t.Errorf("%s has no edge-block rule but defaults to %d, want 0", f, def)
		}
	}
	// WAF_BACKDOOR was armed before it had a block rule; rule 440 keeps it armed.
	if !webdetector.WAFFamilyHasBlockRule("WAF_BACKDOOR") || cov["WAF_BACKDOOR"] != 1 {
		t.Errorf("WAF_BACKDOOR should have block rule 440 and be armed to 1, got %d", cov["WAF_BACKDOOR"])
	}
	// The rendered detectors.conf template is derived from the same defaults:
	// every armed family appears as "1", every held one as "0", and a family
	// that is 0 only because it has no block rule is not listed at all.
	tmpl := wafSecurityDefaultsTemplate()
	for _, f := range fams {
		key := strings.TrimPrefix(f, "WAF_")
		_, held := heldAutoblockFamilies[f]
		got, listed := tmpl[key]
		switch {
		case cov[f] == 1 && got != "1":
			t.Errorf("template: armed family %s should render as 1, got %q (listed=%v)", f, got, listed)
		case held && got != "0":
			t.Errorf("template: held family %s should render as 0, got %q", f, got)
		case cov[f] == 0 && !held && listed:
			t.Errorf("template: inert family %s should not be listed, got %q", f, got)
		}
	}
	for _, scalar := range []string{"ENABLED", "EVERY", "WINDOW", "DRY_RUN", "BLOCK"} {
		if _, ok := tmpl[scalar]; !ok {
			t.Errorf("template: scalar %s missing", scalar)
		}
	}

	// The hold is a conscious, dated decision: WAF_TRAVERSAL (rule 101, block
	// since 2026-09-05) is the one family held today. Arming it is a deletion
	// from heldAutoblockFamilies — and this assertion.
	if _, held := heldAutoblockFamilies["WAF_TRAVERSAL"]; !held {
		t.Errorf("WAF_TRAVERSAL is no longer held — if that is deliberate, update the reference detectors.conf, CLAUDE.md §6 and this test")
	}
	// WAF_WEBSHELL and WAF_CVE both have edge-block rules (413 / 10001) — assert it,
	// so if someone later removes them this test's premise is rechecked.
	if !webdetector.WAFFamilyHasBlockRule("WAF_WEBSHELL") {
		t.Errorf("expected WAF_WEBSHELL to have an edge-block rule (413)")
	}
	if !webdetector.WAFFamilyHasBlockRule("WAF_CVE") {
		t.Errorf("expected WAF_CVE to have an edge-block rule (10001)")
	}
	// WAF_CVE is armed by default (operator wants CVE hits to ban + notify); a
	// low-confidence CVE rule is held per-rule with RULE_<id>=0, not by un-arming
	// the family.
	if cov["WAF_CVE"] != 1 {
		t.Errorf("WAF_CVE has an edge-block rule (10001) but defaults to %d, want 1", cov["WAF_CVE"])
	}
	// WAF_WEBSHELL is armed by default as of 2026-07-18 (edge-block rule 413).
	if cov["WAF_WEBSHELL"] != 1 {
		t.Errorf("WAF_WEBSHELL has an edge-block rule (413) but defaults to %d, want 1", cov["WAF_WEBSHELL"])
	}

	// Sanity: the armed block-tier families are exactly what we expect today.
	for _, f := range []string{"WAF_SQLI", "WAF_RCE", "WAF_UPLOAD_FNAME", "WAF_UPLOAD_CONTENT", "WAF_WEBSHELL", "WAF_CVE"} {
		if !webdetector.WAFFamilyHasBlockRule(f) {
			t.Errorf("expected %s to have an edge-block rule", f)
		}
	}

	// Config overrides are honored, and the key is the family name minus WAF_.
	over := wafSecurityFamilies(KV{"SQLI": "0", "WEBSHELL": "3", "TRAVERSAL": "1"})
	if over["WAF_SQLI"] != 0 {
		t.Errorf("SQLI=0 override not applied: got %d", over["WAF_SQLI"])
	}
	if over["WAF_TRAVERSAL"] != 1 {
		t.Errorf("TRAVERSAL=1 must arm the held family: got %d", over["WAF_TRAVERSAL"])
	}
	if over["WAF_WEBSHELL"] != 3 {
		t.Errorf("WEBSHELL=3 override not applied: got %d", over["WAF_WEBSHELL"])
	}
}

// TestWAFSecurityRuleHolds pins the per-rule code holds: each names a rule that
// can send waf_security a block (a hold on anything else is meaningless), the
// hold is the default with no RULE_<id> key, and an operator's RULE_<id> still
// wins.
func TestWAFSecurityRuleHolds(t *testing.T) {
	// The challenge rules that can: the edge turns a cleared client's challenge
	// hit of a high-risk family into a block (cfm-edge's judge),
	// and WAF_BACKDOOR is armed. Such a client may be a logged-in user pasting
	// code (2026-12-27). 439 is logonly after clearance; held all the same, for a node
	// that sets CFM_WAF_AFTER_CLEARANCE_CHALLENGE = block.
	clearedBlock := map[int]bool{431: true, 434: true, 436: true, 439: true}
	for _, r := range webdetector.WAFRules() {
		if clearedBlock[r.ID] {
			if !r.HoldAutoblock || r.DefaultMode != "challenge_v2" || r.ReasonFamily != "WAF_BACKDOOR" {
				t.Errorf("rule %d: %+v, want a held challenge_v2 WAF_BACKDOOR rule", r.ID, r)
			}
			if got, ok := wafSecurityRuleOverrides(KV{})[strconv.Itoa(r.ID)]; !ok || got != 0 {
				t.Errorf("RULE_%d should default to the code hold 0, got %d (present=%v)", r.ID, got, ok)
			}
			continue
		}
		if r.HoldAutoblock && !r.Blocks() {
			t.Errorf("held rule %d defaults to %q at the edge, not block — drop the hold", r.ID, r.DefaultMode)
		}
	}
	// 10019 was held until 2026-11-17 and is armed since (87 hits a week,
	// all datacenter): it carries no code hold, so the family arms it.
	if _, ok := wafSecurityRuleOverrides(KV{})["10019"]; ok {
		t.Errorf("RULE_10019 is armed since 2026-11-17: it must carry no code hold")
	}
	// Promoted to block 2026-11-17 with its ban held per rule: 303 (the
	// React2Shell sweep, a one-request-per-IP Google Cloud spray: ~830 bans
	// a day armed, for IPs that do not come back). Its family is armed by its
	// block rule, so the hold is what keeps it from banning.
	if got, ok := wafSecurityRuleOverrides(KV{})["303"]; !ok || got != 0 {
		t.Errorf("RULE_303 should default to the code hold 0, got %d (present=%v)", got, ok)
	}
	// 319 (UNION variants) blocks since 2026-12-01 with its ban held: its
	// family has no other rule, so the hold is what keeps it from banning.
	if got, ok := wafSecurityRuleOverrides(KV{})["319"]; !ok || got != 0 {
		t.Errorf("RULE_319 should default to the code hold 0, got %d (present=%v)", got, ok)
	}
	// Blocks with the ban held since 2026-12-27, and more since 2026-12-29. 308, 310 and 321 are their
	// family's only block rule: the hold is all that keeps it from banning.
	for _, id := range []string{"308", "310", "321", "328", "10007", "10038",
		// 2026-12-29
		"202", "334", "335", "336", "403", "404", "410", "601", "702"} {
		if got, ok := wafSecurityRuleOverrides(KV{})[id]; !ok || got != 0 {
			t.Errorf("RULE_%s should default to the code hold 0, got %d (present=%v)", id, got, ok)
		}
	}
	// 332 (WAF_RCE) and 438 (WAF_BACKDOOR) are armed with their families;
	// 307 (XXE) and 416 (a PHP file as the body) since 2026-11-24, after
	// their burn-in (all datacenter, 0 GR/CY).
	for _, id := range []string{"332", "438", "307", "416"} {
		if _, ok := wafSecurityRuleOverrides(KV{})[id]; ok {
			t.Errorf("RULE_%s is armed: it must carry no code hold", id)
		}
	}
	if got := wafSecurityRuleOverrides(KV{})["10020"]; got != 0 {
		t.Errorf("RULE_10020 should default to the code hold 0, got %d", got)
	}
	if got, ok := wafSecurityRuleOverrides(KV{})["10022"]; !ok || got != 0 {
		t.Errorf("RULE_10022 should default to the code hold 0, got %d (present=%v)", got, ok)
	}
	if got, ok := wafSecurityRuleOverrides(KV{})["10026"]; !ok || got != 0 {
		t.Errorf("RULE_10026 should default to the code hold 0, got %d (present=%v)", got, ok)
	}
	if got, ok := wafSecurityRuleOverrides(KV{})["10028"]; !ok || got != 0 {
		t.Errorf("RULE_10028 should default to the code hold 0, got %d (present=%v)", got, ok)
	}
	// 10036 (Sneeit, CVE-2025-6389 / CVE-2026-106125) blocks since 2026-12-06,
	// edge 403 only, like 10037.
	if got, ok := wafSecurityRuleOverrides(KV{})["10036"]; !ok || got != 0 {
		t.Errorf("RULE_10036 should default to the code hold 0, got %d (present=%v)", got, ok)
	}
	// 10037 (Joomla CVE-2023-23752) blocks since 2026-12-04, edge 403 only:
	// the operator chose a deny without a ban.
	if got, ok := wafSecurityRuleOverrides(KV{})["10037"]; !ok || got != 0 {
		t.Errorf("RULE_10037 should default to the code hold 0, got %d (present=%v)", got, ok)
	}
	// 10040 (SessionReaper off the upload route) blocks since 2026-12-05,
	// edge 403 only: a host admin moving real session files would match.
	if got, ok := wafSecurityRuleOverrides(KV{})["10040"]; !ok || got != 0 {
		t.Errorf("RULE_10040 should default to the code hold 0, got %d (present=%v)", got, ok)
	}
	// 10041 (SessionReaper SESSION_OBJECT / SESSION_CONFIG) and 333 (rule
	// 329's object with a wordpress_logged_in_ cookie) block since
	// 2026-12-07, edge 403 only.
	// 10042 (wp2shell's OVERSIZE, a size on the core batch route) blocks
	// since it was split from 10011, edge 403 only.
	// 10043 (vBulletin runMaths, CVE-2026-61511) blocks since 2026-12-22,
	// edge 403 only.
	// 10044 (Tatsu font upload, CVE-2021-25094) blocks since 2026-12-23,
	// edge 403 only.
	// 419 (cfm-edge's body facts: a disguised or polyglot upload, whole)
	// blocks since 2026-12-18, edge 403 only.
	// 418 (cfm-edge's body facts: PHP context in an uploaded file, a marker
	// past the 32 KB the Lua reads) blocks since 2026-12-19, edge 403 only.
	// 420 (cfm-edge's body facts: the body's own delimiter inside a file)
	// blocks since 2026-12-23, edge 403 only.
	// 613 (a repeated Content-Type header) blocks since 2026-12-22, edge 403
	// only.
	for _, id := range []string{"10041", "10042", "10043", "10044", "10049", "10050", "333", "419", "418", "420", "613"} {
		if got, ok := wafSecurityRuleOverrides(KV{})[id]; !ok || got != 0 {
			t.Errorf("RULE_%s should default to the code hold 0, got %d (present=%v)", id, got, ok)
		}
	}
	// 440: task=run alone is the marker and a page can make a visitor's
	// browser send it; arming its ban is a decision after the burn-in.
	// 331 (shell command writing an executable file) blocks since 2026-12-06,
	// edge 403 only: a pasted tutorial could carry one.
	if got, ok := wafSecurityRuleOverrides(KV{})["331"]; !ok || got != 0 {
		t.Errorf("RULE_331 should default to the code hold 0, got %d (present=%v)", got, ok)
	}
	if got, ok := wafSecurityRuleOverrides(KV{})["440"]; !ok || got != 0 {
		t.Errorf("RULE_440 should default to the code hold 0, got %d (present=%v)", got, ok)
	}
	for _, id := range []string{"10021", "10023", "10024", "10025", "10027"} {
		if _, ok := wafSecurityRuleOverrides(KV{})[id]; ok {
			t.Errorf("RULE_%s is armed: it must carry no code hold", id)
		}
	}
	if got := wafSecurityRuleOverrides(KV{"RULE_10020": "1"})["10020"]; got != 1 {
		t.Errorf("operator RULE_10020 = 1 must win over the code hold, got %d", got)
	}
	if got := wafSecurityRuleOverrides(KV{"RULE_10020": "1 ; armed after review"})["10020"]; got != 1 {
		t.Errorf("an inline comment must not keep the code hold, got %d", got)
	}
	if _, ok := wafSecurityRuleOverrides(KV{})["10018"]; ok {
		t.Errorf("10018 (TranslatePress reset preview) must stay armed with the family, not held")
	}
	// 511 (xmlrpc pingback) is held: WordPress's own pingback client got its
	// host banned. 510 (multicall) and 512 (POST burst) stay armed, and so
	// does the family.
	if got, ok := wafSecurityRuleOverrides(KV{})["511"]; !ok || got != 0 {
		t.Errorf("RULE_511 should default to the code hold 0, got %d (present=%v)", got, ok)
	}
	for _, id := range []string{"510", "512"} {
		if _, ok := wafSecurityRuleOverrides(KV{})[id]; ok {
			t.Errorf("rule %s must stay armed with WAF_AUTH_BURST, not held", id)
		}
	}
	if got := wafSecurityFamilies(KV{})["WAF_AUTH_BURST"]; got != 1 {
		t.Errorf("WAF_AUTH_BURST must stay armed (510/512), got %d", got)
	}
}
