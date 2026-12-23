package webdetector

import (
	"sort"
	"strings"
	"sync"
	"time"
)

type ChallengeVhostState struct {
	Host      string    `json:"host"`
	Status    string    `json:"status"` // active|inactive
	Mode      string    `json:"mode"`   // auto|manual
	Since     time.Time `json:"since"`
	ExpiresAt time.Time `json:"expires_at,omitempty"`

	// TTLSec is the window an operator granted for a MANUAL challenge, in
	// seconds — the "total" next to the remaining time (ExpiresAt - now).
	// It cannot be derived from the row: Since is the start of the challenge,
	// not of the current window, so a refreshed manual challenge would report
	// a total longer than the one granted.
	//
	// Zero (and omitted from the JSON) for an auto challenge — those have no
	// stored expiry, they live and die by the scorer — including when a lapsed
	// manual row is flipped to Mode=="auto", which clears TTLSec. ExpiresAt is
	// NOT cleared on that flip (vhostEffectivelyActive depends on it), so a
	// reader still has to gate the remaining time on Mode=="manual".
	TTLSec int `json:"ttl_sec,omitempty"`

	// Rung is the host's EFFECTIVE vhost tier: "v2" (ChallengeV2 —
	// humanity-gated verify) or omitted when no vhost tier applies.
	// RungSource says what put it there (manual = a manual arm; auto =
	// CHALLENGE_V2_AUTO_VHOST), and RungTrigger names the automatic source
	// covering the host (suspicious_vhost, uniqpaths_short, vhost_config,
	// under_attack). All three are decorated at render time from
	// challengeV2VhostTier — the resolver the verify gate itself consults —
	// never stored here: a stored copy could drift from what the gate
	// enforces.
	Rung        string `json:"rung,omitempty"`
	RungSource  string `json:"rung_source,omitempty"`
	RungTrigger string `json:"rung_trigger,omitempty"`
	// Lockdown / LockdownUntil: the covering manual arm is in LOCKDOWN (no
	// client exemption, vhost_lockdown.go) until LockdownUntil. Decorated at
	// render time (decorateLockdown), never stored.
	Lockdown      bool       `json:"lockdown,omitempty"`
	LockdownUntil *time.Time `json:"lockdown_until,omitempty"`
	// Arm: the host's own open automatic arm from the arm ledger (what armed
	// it and with what, its counts so far; vhost_arm_view.go). Decorated at
	// render time for an admin caller only, never stored; absent = the
	// ledger holds no arm for the host.
	Arm *ChallengeVhostArm `json:"arm,omitempty"`

	Score     float64  `json:"score"`
	OnThresh  float64  `json:"on_threshold"`
	OffThresh float64  `json:"off_threshold"`
	UniqIP    int      `json:"uniq_ip"`
	RPS       float64  `json:"rps"`
	Reasons   []string `json:"reasons,omitempty"`

	LastAction  string    `json:"last_action"`
	LastChanged time.Time `json:"last_changed"`

	// SolverFarm is true while challenge_solver_farm currently sees a
	// distributed solver farm on this vhost. Stamped by the handler, not stored:
	// the mark lives in solverfarm_marks.go with its own TTL, and copying it
	// into this store would leave two things to expire instead of one.
	SolverFarm bool `json:"solver_farm"`

	// ShadowOutliers is the live abuse_shadow rate-outlier count for this vhost.
	// Stamped by the handler, not stored (the mark lives in abuse_shadow_marks.go
	// with its own TTL). 0 when none/expired.
	ShadowOutliers int `json:"shadow_outliers"`

	// QueryCardinality is the live abuse_shadow facet distinct-full-URL count for
	// this vhost (Signal F). Stamped by the handler, not stored (the mark lives in
	// abuse_shadow_facet_marks.go with its own TTL). 0 when not flagged/expired.
	QueryCardinality int `json:"query_cardinality"`

	// CostPressure is the live abuse_shadow 5xx percent for this vhost (Signal G).
	// Stamped by the handler, not stored (the mark lives in abuse_shadow_cost_marks.go
	// with its own TTL). 0 when not flagged/expired.
	CostPressure int `json:"cost_pressure"`

	// DCFraction is the live abuse_shadow unverified-datacenter percent for this
	// vhost (Signal H). Stamped by the handler, not stored (the mark lives in
	// abuse_shadow_dcfrac_marks.go with its own TTL). 0 when not flagged/expired.
	DCFraction int `json:"dc_fraction"`

	// AnomalyTells is the live anomaly badge (abuse_shadow_anomaly.go):
	// stamped by the handler for ADMIN callers only, never stored.
	AnomalyTells []string `json:"anomaly_tells,omitempty"`

	// State is the vhost's position on the escalation ladder
	// (normal|suspicious|challenged|under_attack). Stamped by the handler via the
	// single deriveVhostState() helper (like SolverFarm, not stored): the
	// under_attack rung lives in the under-attack tracker with its own lifecycle.
	// Omitted from JSON when empty so older readers are unaffected.
	State string `json:"state,omitempty"`

	// manualUntil tracks an active operator manual challenge on this host,
	// independent of the auto scorer. Unexported on purpose: it is NOT part of
	// the API JSON (the status list keeps its single Status/Mode shape) — it
	// exists so RecordVhostAuto can tell that a manual challenge still covers
	// the host and must not be masked by an auto_off. Zero = no manual coverage.
	//
	// Without it the list lied: a manual challenge is recorded on the apex key
	// only, but the bridge enforces it on apex AND www (vhostVariantsForBridge);
	// the www row therefore carried only auto records, so when the auto scorer
	// cooled, RecordVhostAuto(false) flipped www to Status=inactive/Mode=auto
	// while the challenge was still being served — the vhost "dropped from the
	// list" though enforcement was intact.
	manualUntil time.Time
}

type ChallengeIPState struct {
	IP        string    `json:"ip"`
	State     string    `json:"state"` // challenge|block|ok
	Host      string    `json:"host,omitempty"`
	Rule      string    `json:"rule,omitempty"`
	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen"`
	ExpiresAt time.Time `json:"expires_at,omitempty"`
	// IssuedAt is when the current per-IP challenge started: RecordIPChallenge
	// on a row with no live challenge, or RestartSolvedChallenge when the
	// bridge newly revokes the clearance of an IP that had solved. A refresh
	// of a live row keeps it, solved or not.
	// LastSolvedAt is the IP's latest WEB-scope solve (RecordSolved, any
	// host): the one that releases the per-IP decision at the edge. A solve
	// from IssuedAt to ExpiresAt answered the current challenge
	// (challengeSolved): its expiry is not "unsolved".
	//
	// Why a refresh after a solve keeps IssuedAt: the detector re-records a
	// flagged IP on its own emit gate (5 s), but what reaches the edge is the
	// sink's, once per CHALLENGE_COOLDOWN (30m) from the last enforced issue,
	// and cfm.lua Step 2b passes a valid cfm_clearance before any bridge
	// decision. A cleared client faces the challenge again only when its
	// clearance is revoked, which the bridge records: the malpath challenge
	// (past the sink's cooldown) or an operator's manual per-IP challenge
	// (no sink). Hence the restart there, never here.
	//
	// Known limits (telemetry only):
	//   - the clearance is per host while the per-IP challenge covers every
	//     host. A sink re-arm after its cooldown by a non-revoking rule
	//     challenges the client on a host where it holds no cookie; if it
	//     never solves there, nothing is reported while detector refreshes
	//     keep the row live.
	//   - a solve races a new revocation: the solved hook (RecordSolved) runs
	//     before the release (releaseSolvedIP → ClearIP), so a malpath
	//     revocation landing in between restarts IssuedAt and ClearIP then
	//     lifts it. The client never faces that challenge, yet its expiry
	//     reads unanswered. The window is microseconds.
	IssuedAt     time.Time `json:"issued_at,omitzero"`
	LastSolvedAt time.Time `json:"last_solved_at,omitzero"`
	Fails        int       `json:"fails"`
	Solves       int       `json:"solves"`
	LastURI      string    `json:"last_uri,omitempty"`
	LastMethod   string    `json:"last_method,omitempty"`
	LastStatus   int       `json:"last_status,omitempty"`
}

type ChallengeEvent struct {
	Ts     time.Time `json:"ts"`
	Type   string    `json:"type"`
	Host   string    `json:"host,omitempty"`
	IP     string    `json:"ip,omitempty"`
	Rule   string    `json:"rule,omitempty"`
	Score  float64   `json:"score,omitempty"`
	UniqIP int       `json:"uniq_ip,omitempty"`
	RPS    float64   `json:"rps,omitempty"`
}

type ChallengeSummary struct {
	Now          time.Time `json:"now"`
	ActiveVhosts int       `json:"active_vhosts"`
	ActiveIPs    int       `json:"active_ips"`

	// Under-Attack Mode status (stamped by the handler, not stored): whether the
	// detector is enabled and how many vhosts are currently in UNDER_ATTACK.
	UnderAttackEnabled bool `json:"under_attack_enabled"`
	UnderAttackVhosts  int  `json:"under_attack_vhosts"`
}

type ChallengeAPIStore struct {
	mu     sync.RWMutex
	vhosts map[string]*ChallengeVhostState
	ips    map[string]*ChallengeIPState

	events []ChallengeEvent
	head   int
	size   int

	// nowFn is the clock of RecordIPChallenge / RecordSolved (nil =
	// time.Now); tests set it to order an issue and a solve exactly.
	nowFn func() time.Time
}

// clock reads the store's clock. Callers hold s.mu, so the time they stamp
// is ordered with the expiry sweep's read of the same row.
func (s *ChallengeAPIStore) clock() time.Time {
	if s.nowFn != nil {
		return s.nowFn()
	}
	return time.Now()
}

func NewChallengeAPIStore(maxEvents int) *ChallengeAPIStore {
	if maxEvents <= 0 {
		maxEvents = 50000
	}
	return &ChallengeAPIStore{
		vhosts: make(map[string]*ChallengeVhostState),
		ips:    make(map[string]*ChallengeIPState),
		events: make([]ChallengeEvent, maxEvents),
	}
}

func (s *ChallengeAPIStore) addEvent(e ChallengeEvent) {
	if len(s.events) == 0 {
		return
	}
	// Store the host canonically (trim+lower+strip :port) so a normalized
	// ?host= event filter matches regardless of the writer's casing. Idempotent
	// for the manual path, which already passes normalized variants.
	//
	// Cloned: the ring keeps an event until 50,000 later ones pushed it out,
	// and both strings are usually pieces of an ingest log line it would pin.
	e.Host, e.IP = strings.Clone(normalizeHost(e.Host)), strings.Clone(e.IP)
	s.events[s.head] = e
	s.head = (s.head + 1) % len(s.events)
	if s.size < len(s.events) {
		s.size++
	}
}

func (s *ChallengeAPIStore) RecordVhostAuto(host string, active bool, row SuspiciousRow, on, off float64, hold time.Duration) {
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()

	st, ok := s.vhosts[host]
	if !ok {
		st = &ChallengeVhostState{Host: host}
		s.vhosts[host] = st
	}

	// An operator manual challenge outranks the auto scorer in the list: while
	// one is active on this host, neither an auto_on nor (critically) an
	// auto_off may overwrite Status/Mode/ExpiresAt — the auto cool-down must not
	// make a manually-challenged, still-enforced vhost read as inactive. Record
	// the auto score/metrics as evidence, but keep the manual top-line. The auto
	// action is surfaced through LastAction so the reason is still visible.
	manualActive := !st.manualUntil.IsZero() && st.manualUntil.After(now)
	if manualActive {
		st.Mode = "manual"
		st.Status = "active"
		st.ExpiresAt = st.manualUntil
		if active {
			st.LastAction = "auto_on_under_manual"
		} else {
			st.LastAction = "auto_off_keep_manual"
		}
	} else {
		st.Mode = "auto"
		// No manual challenge covers this row any more, so the granted TTL it
		// may still carry from a lapsed one is meaningless — drop it rather
		// than serve a stale window to API consumers that read the JSON raw
		// (WebUI, MCP). ExpiresAt is deliberately NOT cleared here: see
		// vhostEffectivelyActive, whose Mode check depends on it surviving.
		st.TTLSec = 0
		if active {
			st.Status = "active"
			if st.Since.IsZero() {
				st.Since = now
			}
			st.LastAction = "auto_on"
		} else {
			st.Status = "inactive"
			st.LastAction = "auto_off"
			st.Since = now
		}
	}
	st.LastChanged = now
	st.Score = row.Score
	st.OnThresh = on
	st.OffThresh = off
	st.UniqIP = row.UniqueIPs
	st.RPS = row.RPS
	// Don't overwrite the manual reason with auto scanner reasons while manual
	// owns the row; the auto score/uniqIP/rps above are still recorded as evidence.
	if !manualActive {
		st.Reasons = append([]string(nil), row.Reasons...)
	}

	s.addEvent(ChallengeEvent{
		Ts:     now,
		Type:   st.LastAction,
		Host:   host,
		Score:  row.Score,
		UniqIP: row.UniqueIPs,
		RPS:    row.RPS,
	})
}

// RecordVhostManual records an operator manual challenge whose TTL starts now:
// ttl is both the remaining window and the granted total.
func (s *ChallengeAPIStore) RecordVhostManual(host string, active bool, ttl time.Duration, reason string) {
	s.recordVhostManual(host, active, ttl, ttl, reason)
}

// RecordVhostManualRestored re-records a manual challenge that outlived a
// daemon restart. remaining is what is left of the window (it drives
// ExpiresAt); total is the TTL the operator originally granted (it drives
// TTLSec). Passing remaining for both would shrink the reported "total" on
// every restart, so a 24h challenge would read as e.g. "18h" after one.
// total <= 0 (an entry restored from a snapshot written before TTLs were
// persisted) falls back to remaining.
func (s *ChallengeAPIStore) RecordVhostManualRestored(host string, remaining, total time.Duration, reason string) {
	if total <= 0 {
		total = remaining
	}
	s.recordVhostManual(host, true, remaining, total, reason)
}

// recordVhostManual is the shared body: window drives ExpiresAt, total drives
// the reported TTL.
func (s *ChallengeAPIStore) recordVhostManual(host string, active bool, window, total time.Duration, reason string) {
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()

	// Mirror the bridge's apex→www expansion (vhostVariantsForBridge): a manual
	// challenge on the apex is enforced on apex AND www, so the status list must
	// carry a manual record for BOTH — otherwise the www row shows only auto
	// state and an auto_off masks the still-active manual challenge.
	for _, h := range vhostVariantsForBridge(host) {
		st, ok := s.vhosts[h]
		if !ok {
			st = &ChallengeVhostState{Host: h}
			s.vhosts[h] = st
		}
		st.Mode = "manual"
		if active {
			st.Status = "active"
			st.LastAction = "manual_on"
			if st.Since.IsZero() {
				st.Since = now
			}
			if window > 0 {
				st.ExpiresAt = now.Add(window)
				st.manualUntil = st.ExpiresAt
				st.TTLSec = int(total.Round(time.Second) / time.Second)
			}
		} else {
			st.Status = "inactive"
			st.LastAction = "manual_off"
			st.Since = now
			st.ExpiresAt = time.Time{}
			st.manualUntil = time.Time{}
			st.TTLSec = 0
		}
		st.LastChanged = now
		if len(st.Reasons) == 0 || st.Reasons[0] != reason {
			st.Reasons = []string{reason}
		}

		s.addEvent(ChallengeEvent{
			Ts:   now,
			Type: st.LastAction,
			Host: h,
			Rule: reason,
		})
	}
}

// RecordIPChallenge records/refreshes an active challenge for ip and reports
// whether this is a NEW issuance (isNew). "New" = the IP was not already sitting
// in an active (unexpired) challenge for the same rule. The subnet/path emitters
// re-fire every detector cycle while a host stays flagged, so refreshes of a
// live challenge return false — letting callers log the issuance once per window
// instead of once per tick.
func (s *ChallengeAPIStore) RecordIPChallenge(ip, host, rule, uri, method string, status int, ttl time.Duration) bool {
	// The row outlives the log line these are cut from.
	ip, host, uri = strings.Clone(ip), strings.Clone(host), strings.Clone(uri)
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.clock()

	st, ok := s.ips[ip]
	// Capture prior liveness BEFORE we overwrite st below. A zero ExpiresAt with
	// State=="challenge" means "no expiry set" → still active.
	wasActive := ok && st.State == "challenge" && st.Rule == rule &&
		(st.ExpiresAt.IsZero() || st.ExpiresAt.After(now))
	// A new challenge starts (IssuedAt) when the row holds no live one,
	// whatever the rule. A live row keeps it, even after a solve: whether the
	// cleared client faces the challenge again is the bridge's call
	// (RestartSolvedChallenge, see IssuedAt). wasActive (the issuance-log
	// dedup) is unchanged.
	live := ok && st.State == "challenge" &&
		(st.ExpiresAt.IsZero() || st.ExpiresAt.After(now))
	if !ok {
		st = &ChallengeIPState{IP: ip, FirstSeen: now}
		s.ips[ip] = st
	}
	if !live || st.IssuedAt.IsZero() {
		st.IssuedAt = now
	}
	st.State = "challenge"
	st.Host = host
	st.Rule = rule
	st.LastSeen = now
	if ttl > 0 {
		st.ExpiresAt = now.Add(ttl)
	}
	if uri != "" {
		st.LastURI = uri
	}
	if method != "" {
		st.LastMethod = method
	}
	if status != 0 {
		st.LastStatus = status
	}

	s.addEvent(ChallengeEvent{
		Ts:   now,
		Type: "ip_challenge",
		Host: host,
		IP:   ip,
		Rule: rule,
	})
	return !wasActive
}

// RestartSolvedChallenge starts a new per-IP challenge on ip's row when the
// IP had solved the live one: the bridge newly revoked its clearance
// (revokeClearanceLocked) until `until`, so the edge challenges the client
// again for that long. The row's expiry is raised to `until` (never
// shortened): a manual challenge of an hour on a solved detector row with
// minutes left must not lapse, and be reported unanswered, while the client
// may still solve it. A row with no live challenge, or one not answered, is
// left as it is (its challenge already faces the client). Called with the
// bridge's lock held.
func (s *ChallengeAPIStore) RestartSolvedChallenge(ip string, until time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st, ok := s.ips[ip]
	if !ok || st == nil || st.State != "challenge" || !st.challengeSolved() {
		return
	}
	now := s.clock()
	if !st.ExpiresAt.IsZero() && !st.ExpiresAt.After(now) {
		return
	}
	st.IssuedAt = now
	if !st.ExpiresAt.IsZero() && until.After(st.ExpiresAt) {
		st.ExpiresAt = until
	}
}

// challengeSolved reports whether the IP solved (web scope) while its current
// per-IP challenge was live: at or after IssuedAt, and no later than ExpiresAt
// (a solve after the lapse does not answer it). A row with no IssuedAt (a
// solve-only row) has no challenge.
func (st *ChallengeIPState) challengeSolved() bool {
	if st.IssuedAt.IsZero() || st.LastSolvedAt.IsZero() || st.LastSolvedAt.Before(st.IssuedAt) {
		return false
	}
	return st.ExpiresAt.IsZero() || !st.LastSolvedAt.After(st.ExpiresAt)
}

// RecordSolved records a solve. scope is the verify surface (ChallengeSolve.
// Scope): only a "web" solve releases the per-IP decision at the edge, so only
// it sets LastSolvedAt; a panel-port solve must not read as an answer to a web
// per-IP challenge.
func (s *ChallengeAPIStore) RecordSolved(ip, host, uri, scope string, diff int, ms int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.clock()

	st, ok := s.ips[ip]
	if !ok {
		st = &ChallengeIPState{IP: ip, FirstSeen: now}
		s.ips[ip] = st
	}
	st.Solves++
	st.LastSeen = now
	if scope == "web" {
		st.LastSolvedAt = now
	}
	st.Host = host
	if uri != "" {
		st.LastURI = uri
	}
	// State stays as-is (nothing else in this store moves it): the row keeps
	// its challenge until the expiry sweep drops it, and LastSolvedAt is what
	// tells the sweep that this challenge was answered (challengeSolved).

	s.addEvent(ChallengeEvent{
		Ts:   now,
		Type: "solved",
		Host: host,
		IP:   ip,
	})
}

// vhostEffectivelyActive reports whether a vhost row counts as active right
// now. A MANUAL row can carry Status=="active" with an ExpiresAt already in the
// past — a manual (or manual-kept) challenge whose TTL lapsed without any later
// event rewriting the row, since the store has no TTL sweeper. Such a stale
// manual row must not be counted or listed as active.
//
// AUTO rows are governed by the tick loop, not a stored expiry, so they are
// active whenever Status=="active" regardless of ExpiresAt. This Mode check is
// load-bearing, not cosmetic: when a manual challenge lapses (leaving a past
// ExpiresAt on the row) and the host is still hot, the next auto_on flips the
// row to Mode=="auto" via RecordVhostAuto but does NOT clear that stale
// ExpiresAt — so keying purely on ExpiresAt would hide a genuinely-active auto
// challenge for its whole lifetime.
func vhostEffectivelyActive(v *ChallengeVhostState, now time.Time) bool {
	if v == nil || v.Status != "active" {
		return false
	}
	if v.Mode == "auto" {
		return true
	}
	return v.ExpiresAt.IsZero() || v.ExpiresAt.After(now)
}

func (s *ChallengeAPIStore) Summary() ChallengeSummary {
	now := time.Now()
	s.mu.RLock()
	defer s.mu.RUnlock()
	av := 0
	for _, v := range s.vhosts {
		if vhostEffectivelyActive(v, now) {
			av++
		}
	}
	ai := 0
	for _, ip := range s.ips {
		if ip != nil && ip.State == "challenge" {
			ai++
		}
	}
	return ChallengeSummary{Now: now, ActiveVhosts: av, ActiveIPs: ai}
}

func (s *ChallengeAPIStore) ListVhosts(status, mode string, limit int) []ChallengeVhostState {
	if limit <= 0 {
		limit = 200
	}
	now := time.Now()
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]ChallengeVhostState, 0, len(s.vhosts))
	for _, v := range s.vhosts {
		if v == nil {
			continue
		}
		// Filter on the EFFECTIVE status so a stale active row (Status=="active"
		// but ExpiresAt already past — a lapsed manual challenge) is treated as
		// inactive, matching Summary(). Otherwise a status=active view would list
		// challenges that are no longer in force.
		eff := "inactive"
		if vhostEffectivelyActive(v, now) {
			eff = "active"
		}
		if status != "" && status != "all" && eff != status {
			continue
		}
		if mode != "" && mode != "all" && v.Mode != mode {
			continue
		}
		// Return the EFFECTIVE status, not the raw stored one: a lapsed manual
		// row keeps Status=="active" with a past ExpiresAt, and status=all would
		// otherwise report it active (and sort it among the live rows), while
		// the single-vhost endpoint folds it to inactive. Copy first so the
		// stored row is untouched.
		row := *v
		row.Status = eff
		out = append(out, row)
	}
	sort.Slice(out, func(i, j int) bool {
		// active first, then score desc, then uniq desc
		if out[i].Status != out[j].Status {
			return out[i].Status == "active"
		}
		if out[i].Score != out[j].Score {
			return out[i].Score > out[j].Score
		}
		return out[i].UniqIP > out[j].UniqIP
	})
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}

func (s *ChallengeAPIStore) GetVhost(host string) (ChallengeVhostState, bool) {
	host = strings.TrimSpace(host)
	s.mu.RLock()
	defer s.mu.RUnlock()
	v, ok := s.vhosts[host]
	if !ok || v == nil {
		return ChallengeVhostState{}, false
	}
	return *v, true
}

func (s *ChallengeAPIStore) ListIPs(host, state string, limit int) []ChallengeIPState {
	if limit <= 0 {
		limit = 500
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]ChallengeIPState, 0, len(s.ips))
	for _, v := range s.ips {
		if v == nil {
			continue
		}
		if host != "" && v.Host != host {
			continue
		}
		if state != "" && state != "all" && v.State != state {
			continue
		}
		out = append(out, *v)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].LastSeen.After(out[j].LastSeen) })
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}

// ExpiredIPChallenges returns every per-IP challenge row whose expiry has
// passed (State=="challenge", non-zero ExpiresAt <= now), uncapped: the expiry
// sweep must see each one, and ListIPs' cap (newest LastSeen first) would hide
// the oldest. The rows stay in the store until ForgetExpiredIP drops them.
func (s *ChallengeAPIStore) ExpiredIPChallenges(now time.Time) []ChallengeIPState {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []ChallengeIPState
	for _, v := range s.ips {
		if v == nil || v.State != "challenge" || v.ExpiresAt.IsZero() || v.ExpiresAt.After(now) {
			continue
		}
		out = append(out, *v)
	}
	return out
}

// ForgetExpiredIP deletes ip's row if it is still the expired challenge the
// caller read: State=="challenge" with this exact ExpiresAt. A row re-armed in
// between (RecordIPChallenge moved ExpiresAt) is kept. It reports whether the
// row is gone.
func (s *ChallengeAPIStore) ForgetExpiredIP(ip string, expiresAt time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.ips[ip]
	if !ok || v == nil {
		return true
	}
	if v.State != "challenge" || !v.ExpiresAt.Equal(expiresAt) {
		return false
	}
	delete(s.ips, ip)
	return true
}

// PruneIdleIPs deletes the rows that are not a challenge (a solve recorded for
// an IP the store never challenged: State "") last seen before cutoff. Nothing
// else removes them, so without this every solver since the daemon started
// stays in memory. It returns how many it dropped.
func (s *ChallengeAPIStore) PruneIdleIPs(cutoff time.Time) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for ip, v := range s.ips {
		if v == nil || (v.State != "challenge" && v.LastSeen.Before(cutoff)) {
			delete(s.ips, ip)
			n++
		}
	}
	return n
}

func (s *ChallengeAPIStore) GetIP(ip string) (ChallengeIPState, bool) {
	ip = strings.TrimSpace(ip)
	s.mu.RLock()
	defer s.mu.RUnlock()
	v, ok := s.ips[ip]
	if !ok || v == nil {
		return ChallengeIPState{}, false
	}
	return *v, true
}

func (s *ChallengeAPIStore) Events(host, ip, rule, typ string, limit int) []ChallengeEvent {
	limit = clampChallengeEventsLimit(limit)
	s.mu.RLock()
	defer s.mu.RUnlock()

	out := make([]ChallengeEvent, 0, limit)
	// read ring newest->oldest
	for i := 0; i < s.size && len(out) < limit; i++ {
		idx := s.head - 1 - i
		if idx < 0 {
			idx += len(s.events)
		}
		e := s.events[idx]
		if e.Ts.IsZero() {
			continue
		}
		if host != "" && e.Host != host {
			continue
		}
		if ip != "" && e.IP != ip {
			continue
		}
		if rule != "" && e.Rule != rule {
			continue
		}
		if typ != "" && e.Type != typ {
			continue
		}
		out = append(out, e)
	}
	return out
}
