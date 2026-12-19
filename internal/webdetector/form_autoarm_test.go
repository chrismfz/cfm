package webdetector

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	core "cfm/internal/detectors/core"
	"cfm/internal/logging"
)

// formArmTestEngine is an Engine with only what applyFormArms reads: a
// traffic rule store in a temp dir, a temp exclude store, and fresh package
// state (switch on, no tombstones). The challenges log goes to a temp file.
func formArmTestEngine(t *testing.T) (*Engine, func() string) {
	t.Helper()
	dir := t.TempDir()
	e := &Engine{}
	e.cfg.ChallengeLog = true
	e.trafficRules = newTrafficRuleStore(filepath.Join(dir, "rules.json"))
	e.challengeExcludes = newExcludeStore(filepath.Join(dir, "ch.json"))
	oldState, oldOn := formArms, formArmOn.Load()
	formArms = newFormArmState()
	formArmOn.Store(true)
	p := filepath.Join(dir, "cfm.challenges.json.log")
	logging.SetChallengeJSONPathForTest(p)
	logging.ConfigureChallengeLogs(true, true)
	t.Cleanup(func() {
		formArms = oldState
		formArmOn.Store(oldOn)
		logging.ConfigureChallengeLogs(true, false)
		logging.SetChallengeJSONPathForTest("")
	})
	return e, func() string { b, _ := os.ReadFile(p); return string(b) }
}

func formArmReading(host, path string) FormAbuseReading {
	return FormAbuseReading{Host: host, Path: path, Kind: "register", Posts24h: 40, Clients: 12,
		WouldArm: true, Rule: "relative", Why: "lift_net,seq,x_base", factsPosts: 40}
}

func formAutoRules(e *Engine) []TrafficRule {
	var out []TrafficRule
	for _, r := range e.trafficRules.List() {
		if isFormArmRule(r) {
			out = append(out, r)
		}
	}
	return out
}

func simAction(e *Engine, host, method, path, qs string) string {
	res := e.trafficRules.Simulate(TrafficRuleEvalInput{Host: host, IP: "198.51.100.7", Method: method, Path: path, QueryString: qs})
	if !res.Matched {
		return ""
	}
	return res.Action
}

func TestFormAutoArm_WritesAPOSTOnlyRule(t *testing.T) {
	e, logs := formArmTestEngine(t)
	now := time.Now()
	e.applyFormArms(now, []FormAbuseReading{formArmReading("shop.gr", "/my-account")})
	rs := formAutoRules(e)
	if len(rs) != 1 {
		t.Fatalf("rules: %+v", rs)
	}
	r := rs[0]
	if !r.Enabled || r.Priority != formArmPriority || r.Action.Type != TrafficActionChallengeV2 ||
		len(r.Match.Methods) != 1 || r.Match.Methods[0] != "POST" || r.Scope.Vhosts[0] != "shop.gr" {
		t.Fatalf("rule: %+v", r)
	}
	if d := r.Match.untilAt.Sub(now); d < 23*time.Hour || d > 25*time.Hour {
		t.Fatalf("until in %s, want 24h", d)
	}
	if a := simAction(e, "shop.gr", "POST", "/my-account", ""); a != TrafficActionChallengeV2 {
		t.Fatalf("POST: %q", a)
	}
	if a := simAction(e, "shop.gr", "GET", "/my-account", ""); a != "" {
		t.Fatalf("a GET is never challenged: %q", a)
	}
	if a := simAction(e, "other.gr", "POST", "/my-account", ""); a != "" {
		t.Fatalf("another vhost: %q", a)
	}
	if !strings.Contains(logs(), `"auto_on"`) {
		t.Fatalf("no auto_on line: %s", logs())
	}

	// The next would_arm reading refreshes the same rule (no second one).
	e.applyFormArms(now.Add(10*time.Minute), []FormAbuseReading{formArmReading("shop.gr", "/my-account")})
	rs = formAutoRules(e)
	if len(rs) != 1 || rs[0].ID != r.ID || !rs[0].Match.untilAt.After(r.Match.untilAt) {
		t.Fatalf("refresh: %+v", rs)
	}
	if !strings.Contains(logs(), `"auto_refresh"`) {
		t.Fatalf("no auto_refresh line")
	}
}

// A query-routed endpoint is matched per routing parameter.
func TestFormAutoArm_QueryRoutedEndpoint(t *testing.T) {
	e, _ := formArmTestEngine(t)
	e.applyFormArms(time.Now(), []FormAbuseReading{formArmReading("wp.gr", "/wp-login.php?action=register")})
	if a := simAction(e, "wp.gr", "POST", "/wp-login.php", "action=register&redirect_to=x"); a != TrafficActionChallengeV2 {
		t.Fatalf("register POST: %q", a)
	}
	if a := simAction(e, "wp.gr", "POST", "/wp-login.php", ""); a != "" {
		t.Fatalf("a login POST must not match: %q", a)
	}
}

func TestFormAutoArm_Skips(t *testing.T) {
	e, logs := formArmTestEngine(t)
	ajax := formArmReading("a.gr", "/contact")
	ajax.AJAXPct = formArmAJAXMax
	root := formArmReading("b.gr", "/")
	if !e.challengeExcludes.Add("host", "c.gr", map[string]struct{}{"c.gr": {}}) {
		t.Fatal("exclude add")
	}
	e.applyFormArms(time.Now(), []FormAbuseReading{ajax, root, formArmReading("c.gr", "/register")})
	if rs := formAutoRules(e); len(rs) != 0 {
		t.Fatalf("armed: %+v", rs)
	}
	l := logs()
	if !strings.Contains(l, `"reason":"ajax"`) || !strings.Contains(l, `"reason":"excluded"`) {
		t.Fatalf("skip lines: %s", l)
	}
}

func TestFormAutoArm_Caps(t *testing.T) {
	e, _ := formArmTestEngine(t)
	now := time.Now()
	var in []FormAbuseReading
	for _, p := range []string{"/register", "/contact", "/signup"} {
		in = append(in, formArmReading("one.gr", p))
	}
	e.applyFormArms(now, in)
	if n := len(formAutoRules(e)); n != formArmMaxHost {
		t.Fatalf("per-host cap: %d rules", n)
	}
	in = nil
	for i := 0; i < formArmMaxNode+5; i++ {
		in = append(in, formArmReading("h"+strconv.Itoa(i)+".gr", "/register"))
	}
	e.applyFormArms(now, in)
	if n := len(formAutoRules(e)); n != formArmMaxNode {
		t.Fatalf("per-node cap: %d rules", n)
	}
}

// The switch off and a new exclude take the live rules down; a rule the
// operator disabled stays (it is how one is kept off) and is never re-armed.
func TestFormAutoArm_SwitchOffExcludeAndDisabled(t *testing.T) {
	e, logs := formArmTestEngine(t)
	now := time.Now()
	e.applyFormArms(now, []FormAbuseReading{formArmReading("a.gr", "/register"), formArmReading("b.gr", "/register"), formArmReading("c.gr", "/register")})
	if n := len(formAutoRules(e)); n != 3 {
		t.Fatalf("setup: %d", n)
	}
	// The operator disables b.gr's.
	var bID string
	for _, r := range formAutoRules(e) {
		if r.Scope.Vhosts[0] == "b.gr" {
			bID = r.ID
			r.Enabled = false
			if _, err := e.trafficRules.Update(r.ID, r); err != nil {
				t.Fatal(err)
			}
		}
	}
	e.applyFormArms(now.Add(time.Minute), []FormAbuseReading{formArmReading("b.gr", "/register")})
	if r, _ := e.trafficRules.Get(bID); r.Enabled {
		t.Fatal("a disabled automatic rule was re-enabled")
	}
	if !strings.Contains(logs(), `"disabled_by_operator"`) {
		t.Fatal("no disabled_by_operator line")
	}
	// c.gr gets excluded: its rule goes at the next tick.
	if !e.challengeExcludes.Add("host", "c.gr", map[string]struct{}{"c.gr": {}}) {
		t.Fatal("exclude add")
	}
	e.applyFormArms(now.Add(2*time.Minute), nil)
	for _, r := range formAutoRules(e) {
		if r.Scope.Vhosts[0] == "c.gr" {
			t.Fatal("an excluded host kept its rule")
		}
	}
	// Switch off: a.gr's live rule goes, b.gr's disabled one stays, nothing new.
	formArmOn.Store(false)
	e.applyFormArms(now.Add(3*time.Minute), []FormAbuseReading{formArmReading("d.gr", "/register")})
	rs := formAutoRules(e)
	if len(rs) != 1 || rs[0].ID != bID {
		t.Fatalf("switch off left: %+v", rs)
	}
	if !strings.Contains(logs(), `"switch_off"`) {
		t.Fatal("no switch_off line")
	}
}

// A rule the operator removes is not written again for formArmTombstone;
// one the switch removed is.
func TestFormAutoArm_OperatorRemovalTombstone(t *testing.T) {
	e, logs := formArmTestEngine(t)
	now := time.Now()
	in := []FormAbuseReading{formArmReading("a.gr", "/register")}
	e.applyFormArms(now, in)
	rs := formAutoRules(e)
	if len(rs) != 1 || !e.trafficRules.Remove(rs[0].ID) {
		t.Fatal("setup")
	}
	e.applyFormArms(now.Add(time.Minute), in)
	if n := len(formAutoRules(e)); n != 0 {
		t.Fatalf("re-armed after an operator removal: %d", n)
	}
	if !strings.Contains(logs(), `"removed_by_operator"`) {
		t.Fatal("no removed_by_operator line")
	}
	e.applyFormArms(now.Add(formArmTombstone+time.Minute), in)
	if n := len(formAutoRules(e)); n != 1 {
		t.Fatalf("after the tombstone: %d", n)
	}
}

// An operator rule on the same request wins (the automatic rule runs after
// every operator priority).
func TestFormAutoArm_OperatorRuleWins(t *testing.T) {
	e, _ := formArmTestEngine(t)
	if _, err := e.trafficRules.Add(TrafficRule{Enabled: true, Scope: TrafficRuleScope{Vhosts: []string{"a.gr"}},
		Match: TrafficRuleMatch{PathAny: []string{"/register"}}, Action: TrafficRuleAction{Type: TrafficActionAllow}}); err != nil {
		t.Fatal(err)
	}
	e.applyFormArms(time.Now(), []FormAbuseReading{formArmReading("a.gr", "/register")})
	if a := simAction(e, "a.gr", "POST", "/register", ""); a != TrafficActionAllow {
		t.Fatalf("the operator's allow must win: %q", a)
	}
}

// An expired automatic rule (listed for a day) is written live again by the
// next would_arm reading, not duplicated.
func TestFormAutoArm_ExpiredRuleRearms(t *testing.T) {
	e, logs := formArmTestEngine(t)
	now := time.Now()
	in := []FormAbuseReading{formArmReading("a.gr", "/register")}
	e.applyFormArms(now, in)
	later := now.Add(formArmTTL + time.Hour)
	if a := e.trafficRules.Simulate(TrafficRuleEvalInput{Host: "a.gr", Method: "POST", Path: "/register"}); !a.Matched {
		t.Fatal("setup: live")
	}
	e.applyFormArms(later, in)
	rs := formAutoRules(e)
	if len(rs) != 1 || !rs[0].Match.untilAt.After(later) {
		t.Fatalf("re-arm: %+v", rs)
	}
	if strings.Count(logs(), `"auto_on"`) != 2 {
		t.Fatalf("want two auto_on lines: %s", logs())
	}
}

// The real tick reconciles every pass, readings or not: with the switch off
// the live automatic rule goes even when the shadow signals are off.
func TestFormAutoArm_TickReconcilesWithoutReadings(t *testing.T) {
	_, _ = formArmTestEngine(t) // fresh package state + temp log
	e := newTickTestEngine(t)
	e.cfg.ChallengeLog = true
	e.cfg.AbuseShadow = false
	e.trafficRules = newTrafficRuleStore(filepath.Join(t.TempDir(), "rules.json"))
	e.applyFormArms(time.Now(), []FormAbuseReading{formArmReading("a.gr", "/register")})
	if n := len(formAutoRules(e)); n != 1 {
		t.Fatalf("setup: %d", n)
	}
	formArmOn.Store(false)
	e.emitIPChallenges(time.Now(), make(chan core.Alert, 16))
	if n := len(formAutoRules(e)); n != 0 {
		t.Fatalf("the tick left %d automatic rules with the switch off", n)
	}
}

// Each arm, take-down and operator removal writes a challenge_form_arm row
// (never a refresh); a scoped caller sees the endpoint and counts, never the
// posting networks or the rule terms.
func TestFormAutoArm_HistoryRows(t *testing.T) {
	e, _ := formArmTestEngine(t)
	hs, err := NewHistoryStore(filepath.Join(t.TempDir(), "history.sqlite"), 30, time.Hour, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(hs.Close)
	e.history = hs
	now := time.Now()
	a := formArmReading("shop.gr", "/register")
	a.TopNet, a.TopASN, a.LiftNet, a.LiftASN = "185.77.77.0/24", "AS1077", "185.77.77.0/24:40.0:90", "AS1077:30.0:90"
	e.applyFormArms(now, []FormAbuseReading{a})
	e.applyFormArms(now.Add(10*time.Minute), []FormAbuseReading{a}) // refresh: no row
	formArmOn.Store(false)
	e.applyFormArms(now.Add(20*time.Minute), nil)

	rows, err := hs.QueryEvents("shop.gr", "", "challenge_form_arm", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 3 {
		t.Fatalf("rows = %d, want 3 (auto_on, auto_off, its arm_outcome): %+v", len(rows), rows)
	}
	var on HistoryEvent
	for _, r := range rows {
		if r.Reason == "auto_on" {
			on = r
		}
	}
	if on.Payload["path"] != "/register" || on.Payload["top_net"] != "185.77.77.0/24" || on.Payload["arm_count"] != float64(1) ||
		on.Payload["rule_id"] == nil || on.TTLSec < 23*3600 {
		t.Fatalf("auto_on row: %+v", on)
	}
	scoped := []HistoryEvent{on}
	redactScopedHistoryRows(httptest.NewRequest(http.MethodGet, "/x", nil).WithContext(scopedCtx("shop.gr")), scoped)
	for _, k := range []string{"top_net", "top_asn", "lift_net", "lift_asn", "why"} {
		if _, ok := scoped[0].Payload[k]; ok {
			t.Errorf("scoped row keeps %s", k)
		}
	}
	for _, k := range []string{"path", "kind", "posts24h", "clients", "rule_id", "until"} {
		if _, ok := scoped[0].Payload[k]; !ok {
			t.Errorf("scoped row lost %s", k)
		}
	}
}

// The AJAX guards (review: the attack dilutes the share) and the form-facts
// coverage: no arm on an AJAX route, on any 2 AJAX POSTs whatever their
// share, or without the facts that tell.
func TestFormAutoArm_AJAXAndFactsGuards(t *testing.T) {
	e, logs := formArmTestEngine(t)
	route := formArmReading("a.gr", "/wp-json/contact-form-7/v1/contact-forms/5/feedback")
	diluted := formArmReading("b.gr", "/contact")
	diluted.Posts24h, diluted.factsPosts, diluted.ajaxPosts, diluted.AJAXPct = 500, 500, 10, 2
	nofacts := formArmReading("c.gr", "/register")
	nofacts.factsPosts = 20 // half the POSTs carried no facts (an older edge)
	ajaxsub := formArmReading("d.gr", "/?na=ajaxsub")
	e.applyFormArms(time.Now(), []FormAbuseReading{route, diluted, nofacts, ajaxsub})
	if rs := formAutoRules(e); len(rs) != 0 {
		t.Fatalf("armed: %+v", rs)
	}
	l := logs()
	if strings.Count(l, `"reason":"ajax"`) != 3 || !strings.Contains(l, `"reason":"no_form_facts"`) {
		t.Fatalf("skip lines: %s", l)
	}
}

// A key the rule would not reproduce is refused.
func TestFormAutoArm_RulePathRefusals(t *testing.T) {
	for _, k := range []string{"/", "", "contact", "/contact ", "/con\ttact", "/x.php?action=" + strings.Repeat("a", formKeyMaxValue)} {
		if _, ok := formArmRulePath(k); ok {
			t.Errorf("%q accepted", k)
		}
	}
	for _, k := range []string{"/register", "/?na=s", "/wp-login.php?action=register", "/επικοινωνία"} {
		if p, ok := formArmRulePath(k); !ok || p != k {
			t.Errorf("%q refused", k)
		}
	}
}

// No API writer can make a rule that reads as automatic: add refuses the
// note, an update may keep it only on a rule that already has it, an import
// rewrites it. The node's own shape check holds too.
func TestFormAutoArm_ReservedNote(t *testing.T) {
	e, _ := formArmTestEngine(t)
	fake := TrafficRule{Enabled: true, Priority: formArmPriority, Scope: TrafficRuleScope{Vhosts: []string{"t.gr"}},
		Match:  TrafficRuleMatch{PathAny: []string{"/x"}, Methods: []string{"POST"}},
		Action: TrafficRuleAction{Type: TrafficActionChallengeV2}, Note: formArmNotePrefix + " kind=register"}
	if _, err := e.TrafficRuleAdd(fake); err == nil {
		t.Fatal("an API add with the reserved note was accepted")
	}
	added, err := e.TrafficRuleAddMany([]TrafficRule{fake})
	if err != nil || len(added) != 1 || isFormArmRule(added[0]) || !strings.HasPrefix(added[0].Note, "imported ") {
		t.Fatalf("import: %+v %v", added, err)
	}
	// An operator's own rule cannot be renamed into one.
	own := fake
	own.Note = "mine"
	r, err := e.TrafficRuleAdd(own)
	if err != nil {
		t.Fatal(err)
	}
	r.Note = formArmNotePrefix
	if _, err := e.TrafficRuleUpdate(r.ID, r); err == nil {
		t.Fatal("an update into the reserved note was accepted")
	}
	// The node's rule can be disabled through the API with its note resent.
	e.applyFormArms(time.Now(), []FormAbuseReading{formArmReading("a.gr", "/register")})
	auto := formAutoRules(e)
	if len(auto) != 1 {
		t.Fatalf("setup: %+v", auto)
	}
	auto[0].Enabled = false
	if _, err := e.TrafficRuleUpdate(auto[0].ID, auto[0]); err != nil {
		t.Fatalf("toggle of an automatic rule: %v", err)
	}
	// A rule with the note but another action is not the node's.
	allow := auto[0]
	allow.Action.Type = TrafficActionAllow
	if isFormArmRule(allow) {
		t.Fatal("an allow read as an automatic rule")
	}
}

// A refresh never shortens the until an operator set, never puts one back
// on a rule an operator made permanent, and never re-enables a rule
// disabled since the tick's snapshot.
func TestFormAutoArm_RefreshKeepsOperatorChanges(t *testing.T) {
	e, _ := formArmTestEngine(t)
	now := time.Now()
	in := []FormAbuseReading{formArmReading("a.gr", "/register")}
	e.applyFormArms(now, in)
	r := formAutoRules(e)[0]
	week := now.Add(7 * 24 * time.Hour).UTC().Truncate(time.Second)
	r.Match.Until = week.Format(time.RFC3339)
	if _, err := e.TrafficRuleUpdate(r.ID, r); err != nil {
		t.Fatal(err)
	}
	e.applyFormArms(now.Add(10*time.Minute), in)
	if got, _ := e.trafficRules.Get(r.ID); !got.Match.untilAt.Equal(week) {
		t.Fatalf("the operator's until was shortened: %s", got.Match.Until)
	}
	r, _ = e.trafficRules.Get(r.ID)
	r.Match.Until = ""
	if _, err := e.TrafficRuleUpdate(r.ID, r); err != nil {
		t.Fatal(err)
	}
	e.applyFormArms(now.Add(20*time.Minute), in)
	if got, _ := e.trafficRules.Get(r.ID); got.Match.Until != "" {
		t.Fatalf("a permanent rule got an until back: %s", got.Match.Until)
	}
	// disabled between the snapshot and the write: extendFormArm reads it now
	r, _ = e.trafficRules.Get(r.ID)
	r.Enabled = false
	r.Match.Until = now.Add(time.Hour).UTC().Format(time.RFC3339)
	if _, err := e.TrafficRuleUpdate(r.ID, r); err != nil {
		t.Fatal(err)
	}
	got, err := e.trafficRules.extendFormArm(r.ID, now.Add(48*time.Hour))
	if err != nil || got.Enabled || got.Match.untilAt.After(now.Add(2*time.Hour)) {
		t.Fatalf("extend touched a disabled rule: %+v %v", got, err)
	}
}

// An expired rule is not re-armed past the cap.
func TestFormAutoArm_ExpiredRearmRespectsTheCap(t *testing.T) {
	e, _ := formArmTestEngine(t)
	now := time.Now()
	e.applyFormArms(now, []FormAbuseReading{formArmReading("a.gr", "/register")})
	later := now.Add(formArmTTL + time.Hour)
	// two fresh ones on a.gr fill its cap while the first is expired
	e.applyFormArms(later, []FormAbuseReading{formArmReading("a.gr", "/contact"), formArmReading("a.gr", "/signup")})
	e.applyFormArms(later, []FormAbuseReading{formArmReading("a.gr", "/register")})
	live := 0
	for _, r := range formAutoRules(e) {
		if !r.Match.Expired(later) {
			live++
		}
	}
	if live != formArmMaxHost {
		t.Fatalf("live = %d, want the cap %d", live, formArmMaxHost)
	}
}

func TestFormAutoArm_AJAXPaths(t *testing.T) {
	for k, want := range map[string]bool{
		"/wp-json/contact-form-7/v1/contact-forms/5/feedback": true,
		"/?na=ajaxsub":                             true,
		"/?wc-ajax=add_to_cart":                    true,
		"/wp-admin/admin-ajax.php?action=x":        true,
		"/wp-admin/admin-ajax.php?action=tnp&na=s": false, // Newsletter's native subscribe form
		"/?na=s":    false,
		"/register": false,
	} {
		if got := formArmAJAXPath(k); got != want {
			t.Errorf("formArmAJAXPath(%q) = %v, want %v", k, got, want)
		}
	}
}

// An operator who edits the node's rule out of its shape gets a
// changed_by_operator row, not a removal.
func TestFormAutoArm_EditIsNotARemoval(t *testing.T) {
	e, logs := formArmTestEngine(t)
	now := time.Now()
	in := []FormAbuseReading{formArmReading("a.gr", "/register")}
	e.applyFormArms(now, in)
	r := formAutoRules(e)[0]
	r.Action.Type = TrafficActionBlock
	if _, err := e.TrafficRuleUpdate(r.ID, r); err != nil {
		t.Fatal(err)
	}
	e.applyFormArms(now.Add(time.Minute), in)
	l := logs()
	if !strings.Contains(l, `"changed_by_operator"`) || strings.Contains(l, `"removed_by_operator"`) {
		t.Fatalf("lines: %s", l)
	}
	if got, _ := e.trafficRules.Get(r.ID); got.Action.Type != TrafficActionBlock {
		t.Fatalf("the operator's edit was touched: %+v", got)
	}
	if n := len(formAutoRules(e)); n != 0 {
		t.Fatalf("re-armed next to the operator's rule: %d", n)
	}
}

// A rule that lapses on its own writes one "expired" row (2026-12-15); a
// rule never seen live by this process (lapsed before it started) writes
// none, and a refresh is not a lapse.
func TestFormAutoArm_ExpiryWritesOneRow(t *testing.T) {
	e, _ := formArmTestEngine(t)
	hs, err := NewHistoryStore(filepath.Join(t.TempDir(), "history.sqlite"), 30, time.Hour, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(hs.Close)
	e.history = hs
	now := time.Now()
	a := formArmReading("shop.gr", "/register")
	e.applyFormArms(now, []FormAbuseReading{a})
	e.applyFormArms(now.Add(time.Hour), []FormAbuseReading{a}) // refresh
	until := formAutoRules(e)[0].Match.untilAt
	e.applyFormArms(until.Add(time.Minute), nil) // lapsed
	e.applyFormArms(until.Add(2*time.Minute), nil)
	rows, err := hs.QueryEvents("shop.gr", "", "challenge_form_arm", 10)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, r := range rows {
		if r.Reason == "expired" {
			n++
			if r.Payload["until"] != until.UTC().Format(time.RFC3339) || r.Payload["rule_id"] == nil {
				t.Fatalf("expired row: %+v", r)
			}
		}
	}
	if n != 1 {
		t.Fatalf("expired rows = %d, want 1: %+v", n, rows)
	}

	// a new process (fresh state) that finds the rule already lapsed: no row
	formArms = newFormArmState()
	e.applyFormArms(until.Add(3*time.Minute), nil)
	rows, _ = hs.QueryEvents("shop.gr", "", "challenge_form_arm", 10)
	m := 0
	for _, r := range rows {
		if r.Reason == "expired" {
			m++
		}
	}
	if m != 1 {
		t.Fatalf("a lapse never seen live wrote a row: %d", m)
	}
}

// An endpoint keyed on an admin-ajax form's BODY action is never armed: a
// rule matches the query only, so it would not be what the ledger counted.
func TestFormAutoArm_BodyRoutedStaysShadow(t *testing.T) {
	e, logs := formArmTestEngine(t)
	r := formArmReading("a.gr", "/wp-admin/admin-ajax.php?action=wpforms_submit")
	r.Kind = "contact"
	sub := formArmReading("b.gr", "/blog/wp-admin/admin-ajax.php?action=user_registration_user_form_submit")
	e.applyFormArms(time.Now(), []FormAbuseReading{r, sub})
	if rs := formAutoRules(e); len(rs) != 0 {
		t.Fatalf("armed: %+v", rs)
	}
	if l := logs(); strings.Count(l, `"reason":"body_action"`) != 2 {
		t.Fatalf("skip lines: %s", l)
	}
	for _, k := range []string{"/wp-admin/admin-ajax.php?action=tnp&na=s", "/wp-admin/admin-ajax.php?action=heartbeat",
		"/contact", "/wp-admin/admin-ajax.php.bak?action=wpforms_submit"} {
		if formArmBodyRouted(k) {
			t.Errorf("formArmBodyRouted(%q) = true", k)
		}
	}
}
