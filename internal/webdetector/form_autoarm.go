package webdetector

import (
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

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
	formArmTombstone  = 7 * 24 * time.Hour
	formArmLogEvery   = time.Hour // a skip line per endpoint and reason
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
	tomb   map[string]time.Time // ident → no re-arm before
	logged map[string]time.Time // ident+reason → last skip line
	// arms: how many times this daemon armed an endpoint (auto_on), the
	// history row's arm_count
	arms map[string]int
}

var formArms = newFormArmState()

func newFormArmState() *formArmState {
	return &formArmState{mine: map[string]time.Time{}, tomb: map[string]time.Time{}, logged: map[string]time.Time{}, arms: map[string]int{}}
}

func formArmIdent(host, path string) string { return host + "\x00" + path }

// isFormArmRule reports whether r is an automatic form rule (its note, one
// vhost, one path).
func isFormArmRule(r TrafficRule) bool {
	return !r.Unsupported && strings.HasPrefix(r.Note, formArmNotePrefix) &&
		len(r.Scope.Vhosts) == 1 && len(r.Match.PathAny) == 1
}

// formArmRulePath is the rule's path pattern for an endpoint key: the key
// itself (its decoded, lowercased path plus its routing query keys, which
// the rule matcher reads per parameter). "/" alone would be every POST on
// the vhost.
func formArmRulePath(key string) (string, bool) {
	p, _, hasQ := strings.Cut(key, "?")
	if p == "" || !strings.HasPrefix(p, "/") || (p == "/" && !hasQ) {
		return "", false
	}
	return key, true
}

// formArmLogPath keeps a decoded path one token on the log line.
func formArmLogPath(p string) string {
	return strings.Join(strings.Fields(p), "%20")
}

func formArmNote(a FormAbuseReading) string {
	n := formArmNotePrefix + " kind=" + a.Kind + " rule=" + a.Rule + " why=" + a.Why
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

	// A rule this node wrote, gone before its until: an operator removed it.
	for ident, until := range fa.mine {
		if _, ok := auto[ident]; ok {
			continue
		}
		delete(fa.mine, ident)
		if now.Before(until) {
			fa.tomb[ident] = now.Add(formArmTombstone)
			host, path, _ := strings.Cut(ident, "\x00")
			rows = append(rows, formArmRow(now, "removed_by_operator", host, path, "", time.Time{}, nil, 0))
			if logOn {
				logging.LogfCHALLENGES("[challenge][form] action=removed_by_operator host=%s path=%s no_rearm_for=%s",
					host, formArmLogPath(path), formArmTombstone)
			}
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
			fa.mine[ident] = r.Match.untilAt
			continue
		}
		if st.Remove(r.ID) {
			delete(fa.mine, ident)
			delete(auto, ident)
			if !r.Match.Expired(now) {
				live--
				perHost[host]--
			}
			rows = append(rows, formArmRow(now, "auto_off:"+why, host, r.Match.PathAny[0], r.ID, r.Match.untilAt, nil, 0))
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
		if t, ok := fa.tomb[ident]; ok && now.Before(t) {
			skip(host, path, "removed_by_operator", "")
			continue
		}
		if a.AJAXPct >= formArmAJAXMax {
			skip(host, path, "ajax", " ajax_pct="+strconv.Itoa(a.AJAXPct))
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
			upd := r
			upd.Match.Until = until.Format(time.RFC3339)
			upd.Note = formArmNote(a)
			nr, err := st.Update(r.ID, upd)
			if err != nil {
				skip(host, path, "store_error", " err="+formArmLogPath(err.Error()))
				continue
			}
			fa.mine[ident] = until
			auto[ident] = nr
			act := "auto_refresh"
			if !wasLive {
				act = "auto_on"
				live++
				perHost[host]++
				fa.arms[ident]++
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
		auto[ident] = nr
		live++
		perHost[host]++
		fa.arms[ident]++
		a := a
		rows = append(rows, formArmRow(now, "auto_on", host, path, nr.ID, until, &a, fa.arms[ident]))
		if logOn {
			logging.LogfCHALLENGES("[challenge][form] action=auto_on host=%s path=%s kind=%s rule_id=%s until=%s posts24h=%d clients=%d rule=%s why=%s",
				host, formArmLogPath(path), a.Kind, nr.ID, until.Format(time.RFC3339), a.Posts24h, a.Clients, a.Rule, a.Why)
		}
	}
}

// formArmRow is the challenge_form_arm detection_history row: one per arm
// (auto_on), take-down (auto_off:<why>) and operator removal, never per
// refresh. With the reading (an arm) it carries who posted: the top network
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
