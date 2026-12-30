// internal/webdetector/challenge_manual_handlers.go

package webdetector

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"cfm/internal/logging"
)

type chalVhostAddRequest struct {
	Host   string `json:"host"`
	TTL    string `json:"ttl"`    // e.g. "30m", "1h" — optional, default 30m
	Reason string `json:"reason"` // optional, default "manual"
	// Rung is accepted for older callers and changes nothing: every vhost
	// challenge is ChallengeV2 since 2026-12-07 (challenge_v2_auto.go). "",
	// "v2" and "challenge_v2" arm it; "v1" and "challenge" arm it too, with
	// a rung_note saying v1 is retired; any other value is refused (400), as
	// it always was (normalizeRung).
	Rung string `json:"rung"`
	// Lockdown: true puts the arm in LOCKDOWN (no client exemption at all,
	// vhost_lockdown.go) for LockdownTTL (default 30m, at most 6h, never past
	// the arm); false lifts it; absent keeps whatever the arm has. Query
	// form: lockdown=1|0 (true/false/on/off). Scoped tokens may set it on
	// their own vhosts: it only adds challenges, on a vhost they own.
	Lockdown    *bool  `json:"lockdown"`
	LockdownTTL string `json:"lockdown_ttl"`
	// By names the operator for an admin caller whose credential has none
	// (an admin token: a script or a central console names its operator).
	// Ignored for a scoped caller and when the login itself names one
	// (actorName).
	By string `json:"by"`
}

type chalVhostAddResponse struct {
	Host      string    `json:"host"`
	Status    string    `json:"status"` // "active"
	ExpiresAt time.Time `json:"expires_at"`
	TTL       string    `json:"ttl"`
	Reason    string    `json:"reason"`
	Rung      string    `json:"rung"` // always "v2": the one vhost challenge (tier says what holds the host)
	// RungNote: the caller asked for the retired v1, or armed a wildcard
	// host, which the vhost grain does not match (challengeV2VhostTierWith).
	RungNote string `json:"rung_note,omitempty"`
	// TTLCapped is set when a scoped caller asked for more than the scoped
	// TTL ceiling and the arm was clamped (slice D). The TTL/ExpiresAt
	// fields always carry the EFFECTIVE values, so a capped arm is visible,
	// never silent.
	TTLCapped bool `json:"ttl_capped,omitempty"`
	// Tier is the host's EFFECTIVE tier after the arm (challengeV2VhostTier):
	// v2 from the manual arm, except on a wildcard host (v2/auto there only
	// when an armed automatic source covers the entry).
	Tier map[string]string `json:"tier"`
	// Lockdown / LockdownUntil: the arm's lockdown after the call (kept,
	// set or lifted). LockdownCapped: the requested lockdown TTL was cut to
	// the 6h maximum or to the arm's expiry.
	Lockdown       bool       `json:"lockdown"`
	LockdownUntil  *time.Time `json:"lockdown_until,omitempty"`
	LockdownCapped bool       `json:"lockdown_capped,omitempty"`
}

// parseLockdownParam reads a lockdown flag from a query value: "" = absent.
func parseLockdownParam(v string) (val, set bool, err error) {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "":
		return false, false, nil
	case "1", "true", "on", "yes":
		return true, true, nil
	case "0", "false", "off", "no":
		return false, true, nil
	}
	return false, false, errors.New("invalid lockdown: " + v + " (use 1/0, true/false, on/off)")
}

// parseLockdownTTL reads a lockdown TTL ("" = defaultLockdownTTL).
func parseLockdownTTL(v string) (time.Duration, error) {
	if strings.TrimSpace(v) == "" {
		return defaultLockdownTTL, nil
	}
	d, err := time.ParseDuration(strings.TrimSpace(v))
	if err != nil || d <= 0 {
		return 0, errors.New("invalid lockdown_ttl: " + v)
	}
	return d, nil
}

// sanitizeAuditReason bounds the free-text reason a caller may attach to a
// manual arm: control characters (incl. CR/LF) are stripped so the value can
// never forge lines or key=value pairs in the flat audit logs (the log sites
// also %q-quote it — defence in depth), and the length is capped so an
// unbounded query-param reason cannot bloat the logs or the persist file
// (slice-D security review I1/M3).
func sanitizeAuditReason(s string) string {
	const maxLen = 200
	var b strings.Builder
	for _, r := range strings.TrimSpace(s) {
		if r < 0x20 || r == 0x7f {
			continue
		}
		// Byte-count BEFORE writing so a multibyte rune at the boundary
		// can never push past the cap (never splits a rune either —
		// the whole rune is simply dropped).
		if b.Len()+utf8.RuneLen(r) > maxLen {
			break
		}
		b.WriteRune(r)
	}
	return b.String()
}

// actorFromScope maps a request's vhost scope to the audit actor recorded on
// manual arm/disarm history events: nil scope = admin/loopback, non-nil =
// scoped token (vhostScopeFromContext semantics).
func actorFromScope(scope map[string]struct{}) string {
	if scope == nil {
		return "admin"
	}
	return "scoped"
}

// CtxActorNameKey carries the authenticated principal's display name, set by
// the apiserver middleware where the login names one: a cfm-admin session's
// username, "local-cli" for the node's own CLI token, a scoped token's label.
// Never a credential. An admin token carries none.
type CtxActorNameKey struct{}

// maxActorNameLen caps the recorded name (history payload "by").
const maxActorNameLen = 64

// actorName is who armed, for the manual history rows' "by" (2026-12-15):
// the name the login carries (CtxActorNameKey), else, for an ADMIN caller
// only, the name the request gives (claimed: an admin token has no name of
// its own, so its caller names the operator). A scoped caller can
// never claim a name. "" = not known. Control characters are stripped and
// the length capped, as for the reason.
func actorName(r *http.Request, claimed string) string {
	if r != nil {
		if n, _ := r.Context().Value(CtxActorNameKey{}).(string); n != "" {
			return capAuditText(n, maxActorNameLen)
		}
	}
	if claimed == "" || !IsAdminRequest(r) {
		return ""
	}
	return capAuditText(claimed, maxActorNameLen)
}

// capAuditText is sanitizeAuditReason with another length cap.
func capAuditText(s string, maxLen int) string {
	s = sanitizeAuditReason(s)
	if len(s) <= maxLen {
		return s
	}
	cut := 0
	for i := range s {
		if i > maxLen {
			break
		}
		cut = i
	}
	return s[:cut]
}

// scopedMaxChallengeTTL caps how long a SCOPED (cPanel customer) token may arm
// a manual challenge on its own vhost (docs/challenge-arming.md §1.7, a
// tenant's own emergency arm: the panic button is a temporary shield, not a permanent config — a customer who wants a
// standing challenge asks the operator). Admin/loopback callers are uncapped.
// Clamp-and-report, not reject: the panic-button UX must never fail because
// the customer typed "7d" — the response carries ttl_capped + the effective
// expiry instead.
const scopedMaxChallengeTTL = 24 * time.Hour

// normalizeRung checks a caller's rung spelling. Every vhost challenge is
// ChallengeV2, so each accepted spelling arms the same challenge: "", "v2"
// and "challenge_v2"; "v1" and "challenge" too, reported as retired (the
// response says so). ok=false for anything else: fail-closed on typos, as
// when the rung still chose a tier.
func normalizeRung(s string) (retired, ok bool) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "v2", "challenge_v2":
		return false, true
	case "v1", "challenge":
		return true, true
	}
	return false, false
}

// rungRetiredNote is the add response's rung_note for a v1 spelling.
const rungRetiredNote = "v1 is retired: every vhost challenge is ChallengeV2"

// rungWildcardNote is the add response's rung_note for a wildcard host.
const rungWildcardNote = "wildcard host: the vhost grain matches exact hosts (and www.) only, so solves on the matching vhosts are not held to this arm's vhost grain (the automatic or the all grain still applies) — arm the concrete vhost(s) for it"

// POST /api/v1/challenge/vhost/add
// Body: { "host": "example.gr", "ttl": "30m", "reason": "manual", "lockdown": true, "lockdown_ttl": "30m" }
// Also accepts query params: ?host=example.gr&ttl=30m&reason=manual&lockdown=1&lockdown_ttl=30m
// An optional rung (older callers) changes nothing: see chalVhostAddRequest.Rung.
// lockdown absent keeps the arm's lockdown (a re-arm never lifts it); see
// vhost/lockdown for switching it on an armed vhost without re-arming.
// by (optional, query or body) names the operator on the manual_on row for
// an admin caller whose login names no one (actorName; a scoped caller's is
// ignored).
//
// Scoped tokens: own vhosts only (vhostAllowed, fail-closed), and the TTL is
// clamped to scopedMaxChallengeTTL (24h) with ttl_capped=true in the
// response. Admin/loopback callers are uncapped.
func (e *Engine) handleChallengeVhostAdd(w http.ResponseWriter, r *http.Request) {
	req := chalVhostAddRequest{
		Host:        r.URL.Query().Get("host"),
		TTL:         r.URL.Query().Get("ttl"),
		Reason:      r.URL.Query().Get("reason"),
		Rung:        r.URL.Query().Get("rung"),
		LockdownTTL: r.URL.Query().Get("lockdown_ttl"),
		By:          r.URL.Query().Get("by"),
	}
	if v, set, err := parseLockdownParam(r.URL.Query().Get("lockdown")); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	} else if set {
		req.Lockdown = &v
	}

	// Accept both JSON body and query params.
	ct := r.Header.Get("Content-Type")
	if strings.Contains(ct, "application/json") {
		var bodyReq chalVhostAddRequest
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&bodyReq); err != nil && !errors.Is(err, io.EOF) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON: " + err.Error()})
			return
		}
		if bodyReq.Host != "" {
			req.Host = bodyReq.Host
		}
		if bodyReq.TTL != "" {
			req.TTL = bodyReq.TTL
		}
		if bodyReq.Reason != "" {
			req.Reason = bodyReq.Reason
		}
		if bodyReq.Rung != "" {
			req.Rung = bodyReq.Rung
		}
		if bodyReq.Lockdown != nil {
			req.Lockdown = bodyReq.Lockdown
		}
		if bodyReq.LockdownTTL != "" {
			req.LockdownTTL = bodyReq.LockdownTTL
		}
		if bodyReq.By != "" {
			req.By = bodyReq.By
		}
	}

	req.Host = normalizeHost(req.Host)
	if req.Host == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "missing host"})
		return
	}

	// Scope check: scoped tokens may only challenge their own vhosts.
	// (vhostScopeFromContext: nil = admin/loopback, non-nil = scoped —
	// including the fail-closed empty set for a scoped token with no scope.)
	scope := vhostScopeFromContext(r.Context())
	if !vhostAllowed(req.Host, scope) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "host not in scope"})
		return
	}

	ttl := 30 * time.Minute
	if req.TTL != "" {
		if d, err := time.ParseDuration(req.TTL); err == nil && d > 0 {
			ttl = d
		} else {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid ttl: " + req.TTL})
			return
		}
	}
	// Scoped TTL ceiling (slice D): clamp, and say so in the response.
	ttlCapped := false
	if scope != nil && ttl > scopedMaxChallengeTTL {
		ttl = scopedMaxChallengeTTL
		ttlCapped = true
	}

	req.Reason = sanitizeAuditReason(req.Reason)
	if req.Reason == "" {
		req.Reason = "manual"
	}

	retired, ok := normalizeRung(req.Rung)
	if !ok {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid rung: " + req.Rung + " (every vhost challenge is ChallengeV2: omit it, or use v2)"})
		return
	}
	var notes []string
	if retired {
		notes = append(notes, rungRetiredNote)
	}
	if strings.Contains(req.Host, "*") {
		notes = append(notes, rungWildcardNote)
	}
	// lockdown_ttl matters only when a lockdown is being set: a stale or
	// malformed one must not block a plain arm (or a lift).
	lockTTL := defaultLockdownTTL
	if req.Lockdown != nil && *req.Lockdown {
		var err error
		if lockTTL, err = parseLockdownTTL(req.LockdownTTL); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
	}
	// The edge matches a lockdown on the exact host (cfm_tables.lua): a
	// wildcard lockdown would claim what it never enforces.
	if req.Lockdown != nil && *req.Lockdown && strings.Contains(req.Host, "*") {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "lockdown is not supported on wildcard hosts — arm the concrete vhost(s)"})
		return
	}

	actor := actorFromScope(scope)
	by := actorName(r, req.By)
	e.ManualChallengeVhostBy(req.Host, ttl, req.Reason, actor, by)
	lockCapped := false
	if req.Lockdown != nil {
		lt := time.Duration(0)
		if *req.Lockdown {
			lt = lockTTL
		}
		_, lockCapped, _, _ = e.SetManualChallengeLockdownBy(req.Host, lt, actor, by)
	}

	tier := e.challengeV2VhostTier(req.Host)
	resp := chalVhostAddResponse{
		Host:           req.Host,
		Status:         "active",
		ExpiresAt:      time.Now().Add(ttl),
		TTL:            ttl.String(),
		Reason:         req.Reason,
		Rung:           "v2",
		RungNote:       strings.Join(notes, "; "),
		TTLCapped:      ttlCapped,
		Tier:           tierJSON(tier),
		LockdownCapped: lockCapped,
	}
	if lu := e.vhostLockdownUntil(req.Host); !lu.IsZero() {
		resp.Lockdown, resp.LockdownUntil = true, lockdownPtr(lu)
	}
	writeJSON(w, http.StatusOK, resp)
}

// POST /api/v1/challenge/vhost/lockdown
// Body: { "host": "example.gr", "lockdown": true, "ttl": "30m" }
// (also ?host=&lockdown=1|0&ttl=)
//
// Switches the LOCKDOWN (vhost_lockdown.go) of the ACTIVE manual challenge
// covering host, keeping the arm's expiry and reason — unlike
// vhost/add, which re-arms. "Covering" is manualRungTarget (the host's own
// arm, else its apex's for a www. host), and the scope check covers that
// target too. ttl: default 30m, at most 6h, never past the arm (the response
// says lockdown_capped). lockdown is REQUIRED. 409 when no manual challenge is
// active: a lockdown is an attribute of a manual arm (arm with vhost/add
// lockdown=1 to do both at once). Lifting an absent lockdown is a no-op
// (changed=false, no audit row). Scope: as vhost/add — a scoped token may
// lock down its own vhost (it only adds challenges, on a vhost it owns).
// by: as vhost/add (actorName), recorded on the lockdown row.
func (e *Engine) handleChallengeVhostLockdown(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	type lockdownRequest struct {
		Host     string `json:"host"`
		Lockdown *bool  `json:"lockdown"`
		TTL      string `json:"ttl"`
		By       string `json:"by"` // see chalVhostAddRequest.By
	}
	req := lockdownRequest{Host: q.Get("host"), TTL: q.Get("ttl"), By: q.Get("by")}
	if v, set, err := parseLockdownParam(q.Get("lockdown")); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	} else if set {
		req.Lockdown = &v
	}
	if strings.Contains(r.Header.Get("Content-Type"), "application/json") {
		var body lockdownRequest
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&body); err != nil && !errors.Is(err, io.EOF) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON: " + err.Error()})
			return
		}
		if body.Host != "" {
			req.Host = body.Host
		}
		if body.Lockdown != nil {
			req.Lockdown = body.Lockdown
		}
		if body.TTL != "" {
			req.TTL = body.TTL
		}
		if body.By != "" {
			req.By = body.By
		}
	}
	host := normalizeHost(req.Host)
	if host == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "missing host"})
		return
	}
	scope := vhostScopeFromContext(r.Context())
	if !vhostAllowed(host, scope) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "host not in scope"})
		return
	}
	if req.Lockdown == nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "missing lockdown (use 1/0, true/false, on/off)"})
		return
	}
	ttl := time.Duration(0)
	if *req.Lockdown {
		var err error
		if ttl, err = parseLockdownTTL(req.TTL); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
	}
	if *req.Lockdown && strings.Contains(host, "*") {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "lockdown is not supported on wildcard hosts — arm the concrete vhost(s)"})
		return
	}
	target := e.manualRungTarget(host)
	if target == "" {
		writeJSON(w, http.StatusConflict, map[string]string{
			"error": "no active manual challenge on " + host + " — a lockdown is part of a manual challenge (challenge/vhost/add lockdown=1 arms both)",
		})
		return
	}
	// The arm that changes may be the APEX of the requested www host: a scoped
	// token must hold it too.
	if target != host && !vhostAllowed(target, scope) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "the arm covering " + host + " is on " + target + ", which is not in scope"})
		return
	}
	_, capped, changed, ok := e.SetManualChallengeLockdownBy(target, ttl, actorFromScope(scope), actorName(r, req.By))
	if !ok {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "the manual challenge on " + target + " expired"})
		return
	}
	// Report the EFFECTIVE lockdown of the host asked about: a www. host stays
	// locked while its apex's lockdown holds, whatever its own arm says.
	eff := e.vhostLockdownUntil(host)
	resp := map[string]interface{}{
		"host":     target,
		"lockdown": !eff.IsZero(),
		"changed":  changed,
	}
	if !eff.IsZero() {
		resp["lockdown_until"] = eff
		if !*req.Lockdown {
			apex := strings.TrimPrefix(host, "www.")
			resp["note"] = host + " stays locked down by the lockdown on " + apex + " (lift it there)"
		}
	}
	if capped {
		resp["lockdown_capped"] = true
	}
	writeJSON(w, http.StatusOK, resp)
}

// tierJSON is the effective-tier block the arming endpoints return: rung
// "v2" or "" (no vhost tier), never "v1".
func tierJSON(t vhostV2Tier) map[string]string {
	return map[string]string{"rung": t.Rung, "source": t.Source, "trigger": t.Trigger}
}

// POST /api/v1/challenge/vhost/remove
// Body: { "host": "example.gr", "by": "chris" }
// Also accepts: ?host=example.gr&by=chris
// by: as vhost/add (actorName), recorded on the manual_off row.
func (e *Engine) handleChallengeVhostRemove(w http.ResponseWriter, r *http.Request) {
	host := r.URL.Query().Get("host")
	by := r.URL.Query().Get("by")
	if host == "" {
		var body struct {
			Host string `json:"host"`
			By   string `json:"by"` // see chalVhostAddRequest.By
		}
		_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&body)
		host = body.Host
		if by == "" {
			by = body.By
		}
	}

	host = normalizeHost(host)
	if host == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "missing host"})
		return
	}

	// Scope check: scoped tokens may only remove challenge for their own vhosts.
	scope := vhostScopeFromContext(r.Context())
	if !vhostAllowed(host, scope) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "host not in scope"})
		return
	}

	e.ClearManualChallengeVhostBy(host, actorFromScope(scope), actorName(r, by))

	writeJSON(w, http.StatusOK, map[string]string{
		"host":   host,
		"status": "removed",
	})
}

type chalVhostAttackRequest struct {
	Host string `json:"host"`
	On   *bool  `json:"on"`
	TTL  string `json:"ttl"` // on=1 only, e.g. "6h"; "" = UNDER_ATTACK_OVERRIDE_TTL
}

// parseAttackOn resolves the desired override state from the query value (or a
// JSON body bool, which wins). Returns an error for a missing/unrecognised value
// so the operator can't accidentally no-op.
func parseAttackOn(q string, body *bool) (bool, error) {
	if body != nil {
		return *body, nil
	}
	switch strings.ToLower(strings.TrimSpace(q)) {
	case "1", "true", "on", "yes":
		return true, nil
	case "0", "false", "off", "no":
		return false, nil
	}
	return false, errors.New("missing or invalid 'on' (use on=1 to force under-attack, on=0 to clear)")
}

// POST /api/v1/challenge/vhost/attack?host=example.gr&on=1[&ttl=6h]
// Operator override for Under-Attack Mode: on=1|true|on forces the vhost INTO
// UNDER_ATTACK for ttl (default UNDER_ATTACK_OVERRIDE_TTL, 6h), arms a manual
// vhost challenge for the same window when no manual challenge covers the
// host (reason "under_attack"), and persists across a reload
// (ForceVhostAttackAs, under_attack_overrides.go); on=0|false|off leaves it,
// suppresses auto re-entry for the holddown and removes the challenge that
// `attack on` armed. Body { "host": "...", "on": true, "ttl": "6h" } is also
// accepted. Scoped tokens may only override their own vhosts (vhostAllowed),
// mirroring vhost/add|remove, and a scoped on=1 is capped at
// scopedMaxChallengeTTL (24h) like the panic-button arm (ttl_capped=true).
// The response carries ttl, expires_at, challenge_armed, challenge_expires_at
// and the effective tier for on=1, rung "v2" when it armed a challenge (every
// vhost challenge is ChallengeV2), and ttl_clipped when an operator's challenge that ends
// sooner cut the override. A wildcard host is refused (400), and so is an
// `on` for a cfm.allow-bypassed vhost (409).
func (e *Engine) handleChallengeVhostAttack(w http.ResponseWriter, r *http.Request) {
	host := normalizeHost(r.URL.Query().Get("host"))
	onStr := r.URL.Query().Get("on")

	var onBody *bool
	ttlStr := r.URL.Query().Get("ttl")
	if strings.Contains(r.Header.Get("Content-Type"), "application/json") {
		var body chalVhostAttackRequest
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&body); err != nil && !errors.Is(err, io.EOF) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON: " + err.Error()})
			return
		}
		if body.Host != "" {
			host = normalizeHost(body.Host)
		}
		onBody = body.On
		if body.TTL != "" {
			ttlStr = body.TTL
		}
	}

	// A fully-qualified name ("example.com.") is the same vhost; keyed with the
	// dot it would pass the bypass check and arm a key nothing matches.
	host = strings.TrimSuffix(host, ".")
	if host == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "missing host"})
		return
	}
	on, err := parseAttackOn(onStr, onBody)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	// Scope check: scoped tokens may only override their own vhosts.
	scope := vhostScopeFromContext(r.Context())
	if !vhostAllowed(host, scope) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "host not in scope"})
		return
	}
	// The override only means anything while the detector is running. Fail loudly
	// rather than silently no-op (SetVhostAttackOverride is nil-safe when off).
	if e == nil || !e.cfg.UnderAttack {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "under-attack mode is disabled (UNDER_ATTACK=0); a challenge an earlier `attack on` armed stays until it expires: `cfm webtop challenge remove <vhost>`"})
		return
	}
	// The override's arm and the confirm step match hosts exactly: a wildcard
	// would challenge every matching vhost and confirm on none.
	if strings.Contains(host, "*") {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "wildcard hosts are not supported: name the vhost"})
		return
	}
	// A cfm.allow bypass (CHALLENGE_HOST_BYPASS) drops the override and its
	// arm on the next tick: refuse rather than answer a success that won't hold.
	if on && e.hostBypassed(host) {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "the vhost is bypassed (cfm.allow / CHALLENGE_HOST_BYPASS): it cannot be challenged"})
		return
	}

	// Every forced-ON override holds for a TTL: the call's ttl, else
	// UNDER_ATTACK_OVERRIDE_TTL (6h). A SCOPED one is capped at the same 24h
	// ceiling as the panic-button arm (operator decision on the slice-D
	// residual): the customer shield is temporary. `attack off` needs no
	// bound (the holddown already limits the suppression). An `attack on`
	// also arms the vhost's challenge for the same window when no manual
	// challenge covers it, and survives a reload (under_attack_overrides.go).
	var overrideTTL time.Duration
	ttlCapped := false
	if on {
		if strings.TrimSpace(ttlStr) != "" {
			d, err := time.ParseDuration(strings.TrimSpace(ttlStr))
			if err != nil || d <= 0 {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid ttl: " + ttlStr})
				return
			}
			overrideTTL = d
		} else {
			overrideTTL = e.attackOverrideTTL()
		}
		if scope != nil && overrideTTL > scopedMaxChallengeTTL {
			overrideTTL = scopedMaxChallengeTTL
			ttlCapped = true
		}
	}
	requested := time.Now().Add(overrideTTL)
	armed, expires := e.ForceVhostAttackAs(host, on, overrideTTL, actorFromScope(scope))
	// Cut to an operator's challenge that ends sooner (ForceVhostAttackAs).
	clipped := on && !armed && !expires.IsZero() && expires.Before(requested.Add(-time.Second))
	if clipped {
		overrideTTL = time.Until(expires).Round(time.Second)
	}

	// Audit (slice-D security review I3): this override used to leave NO
	// trail beyond the generic api.log request line — a scoped customer
	// could force (or clear) UNDER_ATTACK on their vhost invisibly. Record
	// it like the manual arm/disarm: a CHALLENGES log line and a history
	// event, both carrying the actor (and ttl_sec when the override is
	// TTL-bound, see overrideTTL above).
	actor := actorFromScope(scope)
	reason := "attack_cleared"
	if on {
		reason = "attack_forced"
	}
	logging.LogfCHALLENGES(
		"[challenge][vhost] action=attack_override host=%s on=%v ttl=%s challenge_armed=%v actor=%s",
		host, on, ttlOrDash(on, overrideTTL), armed, actorOrDash(actor),
	)
	payload := map[string]interface{}{"actor": actor, "on": on}
	if on {
		payload["ttl_sec"] = int(overrideTTL / time.Second)
		payload["challenge_armed"] = armed
	}
	e.appendHistory(HistoryEvent{
		TsUnix:  time.Now().Unix(),
		Type:    "challenge_vhost_attack_override",
		Host:    host,
		Mode:    "manual",
		Reason:  reason,
		Payload: payload,
	})
	resp := map[string]interface{}{
		"host":   host,
		"attack": on,
	}
	if on {
		resp["ttl"] = overrideTTL.String()
		resp["expires_at"] = expires
		resp["challenge_armed"] = armed
		if armed {
			resp["rung"] = "v2" // kept for older readers: the one vhost challenge
		}
		if _, chExp, _ := e.manualChallengeCovering(host); !chExp.IsZero() {
			resp["challenge_expires_at"] = chExp
		}
		if clipped {
			resp["ttl_clipped"] = true
		}
		// The tier the verify gate applies: a covering manual arm's v2, else
		// the automatic side's (under_attack is a CHALLENGE_V2_AUTO_VHOST
		// source).
		resp["tier"] = tierJSON(e.challengeV2VhostTier(host))
		if ttlCapped {
			resp["ttl_capped"] = true
		}
	}
	writeJSON(w, http.StatusOK, resp)
}

// GET /api/v1/challenge/vhost/status?host=example.gr
// Returns whether host is manually challenged (and expiry if so).
func (e *Engine) handleChallengeVhostStatus(w http.ResponseWriter, r *http.Request) {
	// normalizeHost (trim+lower+strip :port), matching the store keying and the
	// sibling /challenge/vhost endpoint — a raw or port-bearing host must not
	// resolve differently across the two query endpoints.
	host := normalizeHost(r.URL.Query().Get("host"))
	if host == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "missing host"})
		return
	}
	if !vhostAllowed(host, vhostScopeFromContext(r.Context())) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "host not in scope"})
		return
	}
	writeJSON(w, http.StatusOK, e.vhostChallengeStatus(host))
}

// GET /api/v1/challenge/vhost/active
//
// The scoped twin of the admin-only /challenge/vhosts: the caller's own vhosts
// with a challenge on, or forced under attack, each as /challenge/vhost/status
// gives it. One request, whatever the token holds: the WebUI asked for the
// status of every host in turn, and a reseller's hundreds of names used up the
// token's rate limit on each refresh.
func (e *Engine) handleChallengeVhostActive(w http.ResponseWriter, r *http.Request) {
	if !RequireScopedOrAdmin(w, r) {
		return
	}
	scope := vhostScopeFromContext(r.Context())
	if scope == nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "for a scoped token; an admin reads /api/v1/challenge/vhosts"})
		return
	}
	rows := []map[string]interface{}{}
	for _, h := range scopeMapToHosts(scope) {
		host := normalizeHost(h)
		if host == "" || strings.ContainsAny(host, "*?[]") {
			continue // a glob names no one vhost
		}
		st := e.vhostChallengeStatus(host)
		if st["manual_active"] == true || st["auto_active"] == true || st["state"] == "under_attack" {
			rows = append(rows, st)
		}
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"rows": rows})
}

// vhostAutoChallengeActive reports whether an AUTOMATIC vhost challenge
// covers host, and since when (zero when the store keeps no row): the one
// reading the status API and signal=vhost_profile share.
func (e *Engine) vhostAutoChallengeActive(host string, tier vhostV2Tier, now time.Time) (bool, time.Time) {
	if e.chalAPI != nil {
		// Gate on Mode=="auto": while a manual challenge owns the row the store
		// keeps Mode=="manual" (manual outranks the scorer), so an effectively-
		// active manual row must not be reported as an active AUTO challenge.
		if v, ok := e.chalAPI.GetVhost(host); ok && v.Mode == "auto" && vhostEffectivelyActive(&v, now) {
			return true, v.Since
		}
	}
	// An automatic vhost challenge the store never records (uniqpaths_short
	// writes no row) is still live and still carries a tier: report it as
	// auto-active, or the pages drop the host while its solves are held to
	// v2.
	if tier.Trigger != "" && tier.Trigger != autoV2UnderAttack {
		return true, time.Time{} // a real automatic challenge (not a bare under_attack note)
	}
	return false, time.Time{}
}

// vhostChallengeStatus is the body of /api/v1/challenge/vhost/status for a
// normalized host (the vhost profile carries it verbatim).
func (e *Engine) vhostChallengeStatus(host string) map[string]interface{} {
	// Use covering (not exact-key) so the www variant of an apex manual
	// challenge reports manual_active=true — matching what the bridge enforces
	// and what the vhost status list now shows (apex→www expansion).
	active, expiresAt, reason := e.manualChallengeCovering(host)

	lockUntil := e.vhostLockdownUntil(host)
	lockUntilJSON := lockdownPtr(lockUntil)

	tier := e.challengeV2VhostTier(host)
	autoActive, autoSince := e.vhostAutoChallengeActive(host, tier, time.Now())
	return map[string]interface{}{
		"host":          host,
		"manual_active": active,
		"expires_at":    expiresAt,
		"reason":        reason,
		// The host's effective vhost tier ("v2" or "" for none) and where
		// it comes from (manual | auto) — challengeV2VhostTier, the verify
		// gate's own resolver. Scoped tokens read it here (and on
		// /api/v1/challenge/vhost, which carries the same fields), so a
		// customer can see the tier on their own vhost (review finding).
		"rung":         tier.Rung,
		"rung_source":  tier.Source,
		"rung_trigger": tier.Trigger,
		// The covering manual arm's LOCKDOWN (vhost_lockdown.go): no client
		// exemption on this vhost until lockdown_until (null when none).
		"lockdown":       !lockUntil.IsZero(),
		"lockdown_until": lockUntilJSON,
		"auto_active":    autoActive,
		"auto_since":     autoSince,
		// Scoped tokens reach the vhost list only through this endpoint, so the
		// farm mark, the shadow outlier count, the facet cardinality, the cost
		// pressure, the datacenter fraction and the escalation state have to ride
		// along here too, or the badges would be admin-only. Single-sourced via
		// deriveVhostState / the mark stores.
		"solver_farm":       IsSolverFarm(host),
		"shadow_outliers":   AbuseShadowOutliers(host),
		"query_cardinality": FacetShadowCardinality(host),
		"cost_pressure":     CostShadowPressure(host),
		"dc_fraction":       DCFracShadowPercent(host),
		"state":             e.deriveVhostStateForHost(host, time.Now()),
	}
}

// ttlOrDash renders an override's TTL for the audit line ("-" for off).
func ttlOrDash(on bool, d time.Duration) string {
	if !on {
		return "-"
	}
	return d.String()
}
