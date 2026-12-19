package webdetector

import (
	"fmt"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"

	"cfm/internal/logging"
)

// The automatic form arm (docs/form-abuse.md §5 F2, P9): when a form
// endpoint's form_abuse line reads would_arm=1, a traffic rule challenges
// that endpoint's POSTs for 24 hours. The rule is an ordinary traffic rule,
// so Simulate (the bridge's enforcement path) applies it and every rule
// surface lists it:
//   - action challenge_v2: the served challenge is the usual one, and the
//     decision records the per-(ip,host) v2 rung mark, so a solve must also
//     pass the humanity check (a farm that cannot solve is held at the form);
//   - match: methods POST and the endpoint's own path (and its routing query
//     keys), never a GET: only those who submit pay, and a challenged POST is
//     stored and replayed after the solve (store_post_resume);
//   - match.until = now + 24 h (an older cfm freezes the rule as inert);
//   - priority formArmPriority, after every operator rule (default 1000), so
//     an operator rule on the same request wins;
//   - note "auto:form_abuse …", which is how the rule is known as automatic.
//
// What never arms: a learned endpoint (tick returns none), an endpoint whose
// POSTs are AJAX (a fetch cannot show a challenge page: the form would break
// for people), a "/" path with no routing query, a host in the Challenge
// excludes or CHALLENGE_HOST_BYPASS, a rule an operator disabled or removed
// (the tombstone), and anything past the caps. A refresh while the endpoint
// still reads would_arm pushes the until out by another 24 hours.
//
// CHALLENGE_V2_AUTO_FORM = 0 arms nothing new and removes the live automatic
// rules at the next tick; a host that becomes excluded loses its rule the
// same way.
//
// Honest limits: a client holding a valid cfm_clearance skips traffic rules
// (cfm.lua Step 2b), so a farm that solves once posts freely for the
// clearance's life; the path match is a prefix and case-sensitive (the
// endpoint key is lowercased, a "/Register" form is not matched); an operator
// removal is remembered in memory only (a restart forgets the tombstone, a
// disabled rule is the durable way to keep one off).

const (
	formArmNotePrefix = "auto:form_abuse"
	formArmTTL        = 24 * time.Hour
	formArmPriority   = 9000
	formArmMaxNode    = 20 // live automatic form rules per node
	formArmMaxHost    = 2  // per vhost
	formArmAJAXMax    = 10 // AJAX share (pct) of the POSTs at which no arm is written
	// AJAX POSTs in 24 h at which no arm is written, whatever their share
	formArmAJAXMaxPosts = 2
	formArmFactsMinPct  = 90 // POSTs that carried the form facts (pct)
	formArmTombstone    = 7 * 24 * time.Hour
	formArmLogEvery     = time.Hour // a skip line per endpoint and reason
)

// formArmOn is [webdetector] CHALLENGE_V2_AUTO_FORM (default on; every
// reload).
var formArmOn atomic.Bool

func init() { formArmOn.Store(true) }

// ConfigureChallengeV2AutoForm applies [webdetector] CHALLENGE_V2_AUTO_FORM.
func ConfigureChallengeV2AutoForm(on bool) { formArmOn.Store(on) }

// formArmState is package state, not the Engine's: a detectors.conf reload
// builds a new Engine and must keep the tombstones.
type formArmState struct {
	mu sync.Mutex
	// mine: the automatic rules seen, ident → until (a rule gone before its
	// until was removed by an operator)
	mine   map[string]time.Time
	ids    map[string]string    // ident → the rule's id (a removal vs an edit)
	tomb   map[string]time.Time // ident → no re-arm before
	logged map[string]time.Time // ident+reason → last skip line
	// arms: how many times this daemon armed an endpoint (auto_on), the
	// history row's arm_count
	arms map[string]int
	// live: the until of each automatic rule this process saw enabled and
	// not yet expired (ident → until). A rule seen expired with the same
	// until lapsed on its own: one "expired" row (2026-12-15), so the
	// history says when a form arm ended without a take-down. A rule that
	// lapsed while the daemon was down, or was already lapsed when it
	// started, was never seen live and writes none.
	live map[string]time.Time
	// out: each live automatic rule's outcome count for the current period
	// (rule id → count; form_arm_outcome.go), under outMu: the verify takes
	// it alone, the tick inside mu (never mu inside outMu)
	outMu sync.Mutex
	out   map[string]*formArmOut
	// outLastTo: an endpoint's last final's hour (ident → unix hour), kept
	// within that hour only, so its next period starts after it
	outLastTo map[string]int64
}

var formArms = newFormArmState()

func newFormArmState() *formArmState {
	return &formArmState{mine: map[string]time.Time{}, ids: map[string]string{}, tomb: map[string]time.Time{}, logged: map[string]time.Time{}, arms: map[string]int{}, live: map[string]time.Time{}, out: map[string]*formArmOut{}, outLastTo: map[string]int64{}}
}

func formArmIdent(host, path string) string { return host + "\x00" + path }

// isFormArmRule reports whether r is an automatic form rule: the reserved
// note (no API writer can create one: formArmNoteReserved), one vhost, one
// path, POST only, challenge_v2 at formArmPriority. A rule an operator
// edited away from that shape is the operator's from then on.
func isFormArmRule(r TrafficRule) bool {
	return !r.Unsupported && formArmNoteReserved(r.Note) &&
		len(r.Scope.Vhosts) == 1 && len(r.Match.PathAny) == 1 &&
		len(r.Match.Methods) == 1 && r.Match.Methods[0] == "POST" &&
		r.Action.Type == TrafficActionChallengeV2 && r.Priority == formArmPriority
}

// formArmNoteReserved reports whether a note carries the automatic form
// arm's prefix, which only the node writes.
func formArmNoteReserved(note string) bool {
	return strings.HasPrefix(strings.TrimSpace(note), formArmNotePrefix)
}

// formArmCheckNote refuses an API writer's note that would make its rule
// read as an automatic one (a tenant filling the node cap with them, or the
// node refreshing and removing a rule it did not write). An update that
// keeps the note of a rule that already carries it is allowed (the cfm-admin
// toggle resends the whole row).
func formArmCheckNote(note, current string) error {
	if formArmNoteReserved(note) && !formArmNoteReserved(current) {
		return fmt.Errorf("the note prefix %q is reserved for the rules the node writes", formArmNotePrefix)
	}
	return nil
}

// formArmImportNote rewrites an imported rule's reserved note so it is the
// importer's rule (an export of another node's automatic rule).
func formArmImportNote(note string) string {
	if !formArmNoteReserved(note) {
		return note
	}
	n := "imported " + strings.TrimSpace(note)
	if len(n) > maxRuleNoteLen {
		n = n[:maxRuleNoteLen]
	}
	return n
}

// formArmRulePath is the rule's path pattern for an endpoint key: the key
// itself (its decoded, lowercased path plus its routing query keys, which
// the rule matcher reads per parameter). Refused: "/" alone (every POST on
// the vhost), a key with whitespace or a control character (the store trims
// and the matcher splits on what a decoded key may carry, so the rule would
// not be the endpoint), and a routing value cut at formKeyMaxValue (an exact
// per-parameter match could never match it).
func formArmRulePath(key string) (string, bool) {
	p, q, hasQ := strings.Cut(key, "?")
	if p == "" || !strings.HasPrefix(p, "/") || (p == "/" && !hasQ) {
		return "", false
	}
	for _, ch := range key {
		if unicode.IsSpace(ch) || unicode.IsControl(ch) {
			return "", false
		}
	}
	if hasQ {
		for _, kv := range strings.Split(q, "&") {
			if _, v, _ := strings.Cut(kv, "="); len(v) >= formKeyMaxValue {
				return "", false
			}
		}
	}
	return key, true
}

// formArmBodyRouted reports an admin-ajax endpoint keyed on a form submit's
// action (formAjaxActions: WPForms, Ninja Forms, …), which the plugin posts
// in the BODY. A traffic rule matches the path and the query only, so a rule
// on "admin-ajax.php?action=<x>" would not be the endpoint the ledger
// counted: these endpoints stay shadow (a would_arm reading, never an arm)
// until the measurement says how to arm them (form-abuse.md §3 "AJAX
// forms").
func formArmBodyRouted(key string) bool {
	p, q, ok := strings.Cut(strings.ToLower(key), "?")
	if !ok || !formAdminAjaxPath(p) {
		return false
	}
	for _, kv := range strings.Split(q, "&") {
		if k, v, _ := strings.Cut(kv, "="); k == "action" && formAjaxActions()[v] {
			return true
		}
	}
	return false
}

// formArmAJAXPath reports an endpoint whose POSTs are AJAX by nature (a REST
// route, admin-ajax, wc-ajax, a newsletter's ajaxsub): a fetch cannot show a
// challenge page, whatever share of its POSTs the attack makes.
func formArmAJAXPath(key string) bool {
	k := strings.ToLower(key)
	for _, m := range []string{"wp-json", "wc-ajax", "ajaxsub", "rest_route", "/api/", "graphql"} {
		if strings.Contains(k, m) {
			return true
		}
	}
	if strings.Contains(k, "admin-ajax") {
		// admin-ajax is a fetch endpoint, except the Newsletter plugin's
		// subscribe form (action=tnp&na=s), a native form submit (the
		// seretistravel incident); its facts still guard it
		_, q, _ := strings.Cut(k, "?")
		for _, kv := range strings.Split(q, "&") {
			if kv == "na=s" {
				return false
			}
		}
		return true
	}
	return false
}

// formArmLogPath keeps a decoded path one token on the log line.
func formArmLogPath(p string) string {
	return strings.Join(strings.Fields(p), "%20")
}

// formArmNote is the rule's note: the prefix, the kind and the rule. Never
// the terms (why=): a scoped caller reads the rule's note, and the history
// API withholds why from it as operator policy.
func formArmNote(a FormAbuseReading) string {
	n := formArmNotePrefix + " kind=" + a.Kind + " rule=" + a.Rule
	if len(n) > maxRuleNoteLen {
		n = n[:maxRuleNoteLen]
	}
	return n
}

// applyFormArms reconciles the automatic form rules with this tick's
// would_arm readings (arms) and the switch. Called once per tick from
// emitIPChallenges, with no Engine lock held.
func (e *Engine) applyFormArms(now time.Time, arms []FormAbuseReading) {
	if e == nil || e.trafficRules == nil {
		return
	}
	on := formArmOn.Load()
	st := e.trafficRules
	logOn := e.cfg.ChallengeLog

	auto := map[string]TrafficRule{}
	live, perHost := 0, map[string]int{}
	for _, r := range st.List() {
		if !isFormArmRule(r) {
			continue
		}
		host := r.Scope.Vhosts[0]
		auto[formArmIdent(host, r.Match.PathAny[0])] = r
		if r.Enabled && !r.Match.Expired(now) {
			live++
			perHost[host]++
		}
	}

	// The history rows are written after the lock is released.
	var rows []HistoryEvent
	defer func() {
		for _, ev := range rows {
			e.appendHistory(ev)
		}
	}()
	fa := formArms
	fa.mu.Lock()
	defer fa.mu.Unlock()
	for k, t := range fa.tomb {
		if !now.Before(t) {
			delete(fa.tomb, k)
		}
	}
	for k, t := range fa.logged {
		if now.Sub(t) >= formArmLogEvery {
			delete(fa.logged, k)
		}
	}
	skip := func(host, path, reason string, extra string) {
		k := formArmIdent(host, path) + "\x00" + reason
		if !logOn {
			return
		}
		if t, ok := fa.logged[k]; ok && now.Sub(t) < formArmLogEvery {
			return
		}
		fa.logged[k] = now
		logging.LogfCHALLENGES("[challenge][form] action=would_arm_skipped host=%s path=%s reason=%s%s",
			host, formArmLogPath(path), reason, extra)
	}

	// A rule this node wrote, gone before its until: an operator removed it,
	// or edited it out of the automatic shape (it is then the operator's).
	for ident, until := range fa.mine {
		if _, ok := auto[ident]; ok {
			continue
		}
		id := fa.ids[ident]
		delete(fa.mine, ident)
		delete(fa.ids, ident)
		delete(fa.live, ident)
		if now.Before(until) {
			fa.tomb[ident] = now.Add(formArmTombstone)
			host, path, _ := strings.Cut(ident, "\x00")
			act := "removed_by_operator"
			if _, still := st.Get(id); id != "" && still {
				act = "changed_by_operator"
			}
			rows = append(rows, formArmRow(now, act, host, path, id, time.Time{}, nil, 0))
			if logOn {
				logging.LogfCHALLENGES("[challenge][form] action=%s host=%s path=%s rule_id=%s no_rearm_for=%s",
					act, host, formArmLogPath(path), id, formArmTombstone)
			}
		}
		if ev, ok := fa.outcomeLocked(id, now, true, logOn); ok {
			rows = append(rows, ev)
		}
	}

	// The switch off, or the host now excluded: the live rules go.
	for ident, r := range auto {
		host := r.Scope.Vhosts[0]
		why := ""
		switch {
		case !on:
			why = "switch_off"
		case e.hostChallengeExcluded(host):
			why = "excluded"
		case e.hostBypassed(host):
			why = "host_bypass"
		}
		if why == "" || !r.Enabled {
			// a disabled one stays: it is the operator's "keep it off"
			_, seenBefore := fa.mine[ident]
			fa.mine[ident] = r.Match.untilAt
			fa.ids[ident] = r.ID
			if ev, ok := fa.noteLive(ident, r, now); ok {
				rows = append(rows, ev)
				if logOn {
					logging.LogfCHALLENGES("[challenge][form] action=expired host=%s path=%s rule_id=%s until=%s",
						host, formArmLogPath(r.Match.PathAny[0]), r.ID, r.Match.untilAt.Format(time.RFC3339))
				}
			}
			switch {
			case !r.Enabled || r.Match.Expired(now) || r.Match.untilAt.IsZero():
				// lapsed, disabled by an operator, or made permanent by one
				// (theirs from then on): the arm's last period
				if ev, ok := fa.outcomeLocked(r.ID, now, true, logOn); ok {
					rows = append(rows, ev)
				}
			default:
				// live: counted from now if this process has no count
				// (partial on its first sight of the rule only: a restart;
				// not a re-enable), and an interim period every 12 h
				fa.ensureOutLocked(r.ID, ident, now, !seenBefore)
				fa.noteOutKnownLocked(r.ID)
				if fa.outAgeLocked(r.ID, now) >= formArmOutcomeEvery {
					if ev, ok := fa.outcomeLocked(r.ID, now, false, logOn); ok {
						rows = append(rows, ev)
					}
				}
			}
			continue
		}
		if st.Remove(r.ID) {
			delete(fa.mine, ident)
			delete(fa.ids, ident)
			delete(fa.live, ident)
			delete(auto, ident)
			if !r.Match.Expired(now) {
				live--
				perHost[host]--
			}
			rows = append(rows, formArmRow(now, "auto_off:"+why, host, r.Match.PathAny[0], r.ID, r.Match.untilAt, nil, 0))
			if ev, ok := fa.outcomeLocked(r.ID, now, true, logOn); ok {
				rows = append(rows, ev)
			}
			if logOn {
				logging.LogfCHALLENGES("[challenge][form] action=auto_off host=%s path=%s rule_id=%s reason=%s",
					host, formArmLogPath(r.Match.PathAny[0]), r.ID, why)
			}
		}
	}
	if !on {
		return
	}

	for _, a := range arms {
		host := a.Host
		path, ok := formArmRulePath(a.Path)
		if host == "" || !ok {
			continue
		}
		ident := formArmIdent(host, path)
		if formArmBodyRouted(path) {
			skip(host, path, "body_action", "")
			continue
		}
		if t, ok := fa.tomb[ident]; ok && now.Before(t) {
			skip(host, path, "operator_tombstone", "")
			continue
		}
		// AJAX: by its path, by its share, or by any count at all (the
		// attack's own POSTs dilute the share: a farm posting 500 with
		// aj=0 would hide the people's 10 fetch submits).
		if formArmAJAXPath(path) || a.AJAXPct >= formArmAJAXMax || a.ajaxPosts >= formArmAJAXMaxPosts {
			skip(host, path, "ajax", " ajax_pct="+strconv.Itoa(a.AJAXPct)+" ajax_posts="+strconv.Itoa(a.ajaxPosts))
			continue
		}
		// Without the edge's form facts the AJAX share is unknown, never 0.
		if a.Posts24h <= 0 || a.factsPosts*100 < a.Posts24h*formArmFactsMinPct {
			skip(host, path, "no_form_facts", " facts="+strconv.Itoa(a.factsPosts)+" posts24h="+strconv.Itoa(a.Posts24h))
			continue
		}
		if e.hostChallengeExcluded(host) {
			skip(host, path, "excluded", "")
			continue
		}
		if e.hostBypassed(host) {
			skip(host, path, "host_bypass", "")
			continue
		}
		until := now.Add(formArmTTL).UTC().Truncate(time.Second)
		if r, ok := auto[ident]; ok {
			if !r.Enabled {
				skip(host, path, "disabled_by_operator", " rule_id="+r.ID)
				continue
			}
			wasLive := !r.Match.Expired(now)
			if !wasLive && (live >= formArmMaxNode || perHost[host] >= formArmMaxHost) {
				skip(host, path, "cap", "")
				continue
			}
			nr, err := st.extendFormArm(r.ID, until)
			if err != nil {
				skip(host, path, "store_error", " err="+formArmLogPath(err.Error()))
				continue
			}
			if !nr.Enabled || !isFormArmRule(nr) {
				// changed by an operator since the tick's snapshot
				skip(host, path, "changed_by_operator", " rule_id="+r.ID)
				continue
			}
			if nr.Match.untilAt.IsZero() {
				// an operator removed its until: theirs to keep, nothing to refresh
				fa.mine[ident] = time.Time{}
				fa.ids[ident] = nr.ID
				continue
			}
			until = nr.Match.untilAt
			fa.mine[ident] = until
			fa.live[ident] = until
			fa.ids[ident] = nr.ID
			auto[ident] = nr
			act := "auto_refresh"
			if !wasLive {
				act = "auto_on"
				live++
				perHost[host]++
				fa.arms[ident]++
				fa.startOutLocked(r.ID, ident, now)
				a := a
				rows = append(rows, formArmRow(now, act, host, path, r.ID, until, &a, fa.arms[ident]))
			}
			if logOn {
				logging.LogfCHALLENGES("[challenge][form] action=%s host=%s path=%s kind=%s rule_id=%s until=%s posts24h=%d clients=%d rule=%s why=%s",
					act, host, formArmLogPath(path), a.Kind, r.ID, until.Format(time.RFC3339), a.Posts24h, a.Clients, a.Rule, a.Why)
			}
			continue
		}
		if live >= formArmMaxNode {
			skip(host, path, "cap_node", "")
			continue
		}
		if perHost[host] >= formArmMaxHost {
			skip(host, path, "cap_host", "")
			continue
		}
		nr, err := st.Add(TrafficRule{
			Enabled:  true,
			Priority: formArmPriority,
			Scope:    TrafficRuleScope{Vhosts: []string{host}},
			Match: TrafficRuleMatch{
				PathAny: []string{path},
				Methods: []string{"POST"},
				Until:   until.Format(time.RFC3339),
			},
			Action: TrafficRuleAction{Type: TrafficActionChallengeV2},
			Note:   formArmNote(a),
		})
		if err != nil {
			skip(host, path, "store_error", " err="+formArmLogPath(err.Error()))
			continue
		}
		fa.mine[ident] = until
		fa.live[ident] = until
		fa.ids[ident] = nr.ID
		auto[ident] = nr
		live++
		perHost[host]++
		fa.arms[ident]++
		fa.startOutLocked(nr.ID, ident, now)
		a := a
		rows = append(rows, formArmRow(now, "auto_on", host, path, nr.ID, until, &a, fa.arms[ident]))
		if logOn {
			logging.LogfCHALLENGES("[challenge][form] action=auto_on host=%s path=%s kind=%s rule_id=%s until=%s posts24h=%d clients=%d rule=%s why=%s",
				host, formArmLogPath(path), a.Kind, nr.ID, until.Format(time.RFC3339), a.Posts24h, a.Clients, a.Rule, a.Why)
		}
	}
}

// noteLive tracks an automatic rule's life under fa.mu: an enabled rule not
// yet expired is remembered with its until; the same rule seen expired with
// that until returns its "expired" row (once). A disabled rule, or one whose
// until moved (a refresh), is not a lapse.
func (fa *formArmState) noteLive(ident string, r TrafficRule, now time.Time) (HistoryEvent, bool) {
	if !r.Enabled || r.Match.untilAt.IsZero() {
		delete(fa.live, ident)
		return HistoryEvent{}, false
	}
	if !r.Match.Expired(now) {
		fa.live[ident] = r.Match.untilAt
		return HistoryEvent{}, false
	}
	seen, ok := fa.live[ident]
	if !ok || !seen.Equal(r.Match.untilAt) {
		return HistoryEvent{}, false
	}
	delete(fa.live, ident)
	return formArmRow(now, "expired", r.Scope.Vhosts[0], r.Match.PathAny[0], r.ID, r.Match.untilAt, nil, 0), true
}

// formArmRow is the challenge_form_arm detection_history row: one per arm
// (auto_on), take-down (auto_off:<why>), operator removal and natural lapse
// (expired, seen live by this process: noteLive), never per refresh. With
// the reading (an arm) it carries who posted: the top network
// and ASN and their lift against the vhost's readers, the counts and the rule
// terms. top_net / top_asn / lift_net / lift_asn / why are withheld from
// scoped callers (scopedRedactedPayloadKeys, the form_abuse row's entry);
// the host, endpoint, counts and the rule's id and until stay: the tenant's
// own form. arm_count: how many times this daemon armed the endpoint.
func formArmRow(now time.Time, action, host, path, ruleID string, until time.Time, a *FormAbuseReading, armCount int) HistoryEvent {
	p := map[string]interface{}{"action": action, "path": path}
	if ruleID != "" {
		p["rule_id"] = ruleID
	}
	if !until.IsZero() {
		p["until"] = until.UTC().Format(time.RFC3339)
	}
	if armCount > 0 {
		p["arm_count"] = armCount
	}
	if a != nil {
		p["kind"] = a.Kind
		p["posts24h"], p["ok24h"], p["clients"], p["nets"], p["asns"] = a.Posts24h, a.OK24h, a.Clients, a.Nets, a.ASNs
		p["rule"], p["why"] = a.Rule, a.Why
		p["top_net"], p["top_asn"], p["lift_net"], p["lift_asn"] = a.TopNet, a.TopASN, a.LiftNet, a.LiftASN
		p["ajax_pct"] = a.AJAXPct
	}
	ev := HistoryEvent{TsUnix: now.Unix(), Type: "challenge_form_arm", Host: host, Mode: "challenge_v2",
		Reason: action, Payload: p}
	if !until.IsZero() && strings.HasPrefix(action, "auto_on") {
		ev.TTLSec = int(until.Sub(now).Seconds())
	}
	return ev
}

// extendFormArm pushes an automatic rule's until out to until, under the
// store's lock and on the rule as it is NOW (not the tick's snapshot): never
// shorter than the until it has, never on a rule with no until (an operator
// made it permanent), and it changes nothing else, so an operator's edit in
// between (disabled, retyped) is kept and returned for the caller to see.
func (s *trafficRuleStore) extendFormArm(id string, until time.Time) (TrafficRule, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.rules[id]
	if !ok {
		return TrafficRule{}, fmt.Errorf("rule not found")
	}
	if !r.Enabled || !isFormArmRule(r) || r.Match.untilAt.IsZero() || !until.After(r.Match.untilAt) {
		return r, nil
	}
	r.Match.Until = until.UTC().Format(time.RFC3339)
	r.Match.untilAt = until.UTC()
	r.UpdatedAt = time.Now().UTC()
	s.rules[id] = r
	if err := s.saveLocked(); err != nil {
		return TrafficRule{}, err
	}
	return r, nil
}
