package webdetector

import (
	"net/url"
	"path/filepath"
	"testing"
	"time"
)

// The challenge page and a traffic rule: none of the page's client exemptions
// lifts a rule, so an excluded crawler a rule challenges at next is served the
// page at once. It used to be sent back to next and challenged there a second
// time, once per URL (polykarpos-bio.gr, 2026-12-26: 9 892 URLs of ClaudeBot).
func TestChallengePageHoldsAnExemptClientUnderATrafficRule(t *testing.T) {
	const (
		host    = "shop.example"
		crawler = "198.51.100.20"
		ua      = "ClaudeBot/1.0"
		target  = "/product/?add_to_wishlist=12"
	)
	add := func(t *testing.T, store *trafficRuleStore, id, path, action string, prio int, enabled bool) {
		t.Helper()
		if _, err := store.Add(TrafficRule{
			ID: id, Enabled: enabled, Priority: prio,
			Scope:  TrafficRuleScope{Vhosts: []string{host}},
			Match:  TrafficRuleMatch{Methods: []string{"GET"}, PathAny: []string{path}},
			Action: TrafficRuleAction{Type: action},
		}); err != nil {
			t.Fatalf("add rule %s: %v", id, err)
		}
	}
	for _, tc := range []struct {
		name    string
		action  string
		enabled bool
		allow   bool   // an allow rule ahead of it, for the same path
		seen    string // what the edge decided first ("" = nothing)
		method  string // of the page request ("" = GET); the rules match GET only
		next    string
		exempt  bool
	}{
		{name: "challenge_v2", action: TrafficActionChallengeV2, enabled: true, seen: target, next: target},
		{name: "challenge", action: TrafficActionChallenge, enabled: true, seen: target, next: target},
		{name: "another page", action: TrafficActionChallengeV2, enabled: true, seen: target, next: "/product/", exempt: true},
		{name: "another method", action: TrafficActionChallengeV2, enabled: true, seen: target, method: "HEAD", next: target, exempt: true},
		{name: "disabled rule", action: TrafficActionChallengeV2, seen: target, next: target, exempt: true},
		{name: "allow rule first", action: TrafficActionChallengeV2, enabled: true, allow: true, seen: target, next: target, exempt: true},
		{name: "block rule", action: TrafficActionBlock, enabled: true, seen: target, next: target, exempt: true},
		// A bypass-list crawler never reaches the rules at the edge (cfm.lua
		// Step 0): no decision, no note, so the page still sends it on.
		{name: "never decided", action: TrafficActionChallengeV2, enabled: true, next: target, exempt: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resetFPPolicies(t)
			resetChallengeRuleNotes(t)
			t.Cleanup(func() { clearChallengeV2Marks(crawler) })
			store := newTrafficRuleStore(filepath.Join(t.TempDir(), "rules.json"))
			if tc.allow {
				add(t, store, "r_allow", "/*?add_to_wishlist", TrafficActionAllow, 10, true)
			}
			add(t, store, "r_wish", "/*?add_to_wishlist", tc.action, 100, tc.enabled)

			b := NewNginxBridge("/tmp/cfm-test-page-rule.sock", "tok", time.Minute, time.Minute)
			b.chalExcludeASNFn = func(string) uint32 { return 0 }
			b.ChalExcludeHot = func(_, _, _ string, _, _ func() string, _ string) (string, string, bool) {
				return "skip_vhost_only", "ua=claudebot", true
			}
			b.RuleDecision = store.Simulate

			method := tc.method
			if method == "" {
				method = "GET"
			}
			decide := func(method, target string) map[string]any {
				u, err := url.ParseRequestURI(target)
				if err != nil {
					t.Fatal(err)
				}
				q := url.Values{"ip": {crawler}, "host": {host}, "uri": {u.Path}, "qs": {u.RawQuery}, "method": {method}, "ua": {ua}}
				return listChallengeDecision(t, b, q.Encode())
			}
			if tc.seen != "" {
				decide("GET", tc.seen)
				// A challenge by some other rule: the rows whose own rule does
				// not challenge must reach the rule check, not stop at the note.
				noteRuleChallenge(crawler, host, "r_other")
			}
			_, ok := b.challengePageExempt(crawler, host, ua, method, tc.next, time.Now())
			if ok != tc.exempt {
				t.Fatalf("page exempt = %v, want %v", ok, tc.exempt)
			}
			// Whoever the page keeps would be challenged at next, and whoever
			// it sends on after a decision is not.
			if tc.seen != "" {
				if held := decide(method, tc.next)["rule_action"] == TrafficActionChallenge; held == ok {
					t.Errorf("page exempt = %v but the rule challenges next = %v", ok, held)
				}
			}
		})
	}
}
