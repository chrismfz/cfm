package webdetector

// Fingerprint-policy enforcement (docs/challenge.md, E3, node slice — Phase C).
//
// cfm-web is the fleet's fingerprint-reputation store; an operator arms a
// per-fingerprint action there (challenge / challenge_v2 / deny) and the node
// pulls the ACTIVE, serve-time-gated list from
// GET /api/fingerprint-policies/fetch (internal/agent, the same Token-authed
// channel as the heartbeat). This file is the node-side half:
//
//   - a package-level replace-all store of the pulled policies (package-level
//     like the solverfarm marks, so it survives an engine reload), keyed by the
//     8-hex fingerprint id cfm-web uses (internal/tlsfp.Print.ID);
//   - the bridge lookup the edge calls per request (GET /nginx/fppolicy —
//     handleFpPolicy in this file): the edge sends the RAW handshake tuple it
//     stamped (cfm_tlsfp.value()), the daemon parses it with internal/tlsfp —
//     the ONLY place the id hash lives, so edge and store can never disagree —
//     and answers with the armed action. The edge caches the answer in a
//     shared dict (configs/lua/cfm_fppolicy.lua), so a lookup RPC happens once
//     per distinct fingerprint per cache TTL, not per request.
//
// Enforcement semantics (edge side, cfm.lua):
//   - deny         → 403 BEFORE the clearance fast-path (a solved farm client
//                    is still denied; the fp rides every request's handshake).
//   - challenge /
//     challenge_v2 → a challenge FLOOR: an uncleared client is challenged as if
//                    the vhost were challenge-armed; valid clearance still
//                    passes (the floor is satisfied by solving). challenge_v2
//                    behaves as challenge until the Rung-1 engine ships — the
//                    stored intent is preserved, only the rung is capped.
//
// The client kinds (country, asn, and since 2026-12-15 ip: an address or a
// CIDR) are matched daemon-side on the per-IP decision path (handleDecision,
// ClientPolicy: the strongest covering policy wins): a challenge tier is a
// floor for uncleared clients, a deny (allowed on these kinds since
// 2026-12-15, the operator's emergency lever) a block, which also reaches a
// cleared client at cfm.lua Step 2b (GET /nginx/ippolicy, handleIPPolicy).
// The edge matches a deny itself first and asks here in doubt
// (client_deny_feed.go, EDGE_CLIENT_DENY).
// Confirm ("Challenge + click") on a challenge_v2 policy of any kind asks the
// covered solve for the confirm button's click (policyConfirmArm).
//
// Guardrails: FP_POLICY=0 ([webdetector]) disarms lookups node-wide (the
// store keeps pulling, answers go empty); FP_POLICY_ALLOW_FPS exempts ids
// (operator escape hatch, like the solver-farm ALLOW_FPS); expires_at is
// honoured HERE at lookup time, so an expired policy stops biting between
// pulls; unknown actions from a newer cfm-web are dropped at set time
// (fail-safe on mixed versions).

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"cfm/internal/ipkey"
	"cfm/internal/logging"
	"cfm/internal/tlsfp"
)

// FingerprintPolicy is one armed enforcement policy as pulled from cfm-web.
// A zero ExpiresAt means "until disarmed" (permanent). Kind discriminates the
// target in ID (policy-kinds slice): "tls" (8-hex fingerprint id — the
// original grain, matched at the edge via /nginx/fppolicy), "country" (ISO-2,
// matched daemon-side on the per-IP decision path) or "asn" (AS number
// digits, likewise). An empty Kind reads as "tls" (older feed).
type FingerprintPolicy struct {
	ID     string
	Kind   string // "tls" (default) | "country" | "asn" | "ip"
	Action string // "deny" | "challenge" | "challenge_v2"
	// Confirm (cfm-web's "Challenge + click"): a solve covered by this
	// policy must also click the confirm step's button (challenge_confirm.go,
	// policyConfirmArm), whatever input it reports. Meaningful on
	// challenge_v2 only; SetFingerprintPolicies clears it on any other
	// action. An older node ignores the feed field and serves the plain
	// challenge_v2: a missed upgrade loses the click, never the challenge.
	Confirm   bool
	ExpiresAt time.Time
}

// ipPolicy is one armed "ip" kind policy: an address or a CIDR. Every live
// prefix holding an address is considered (ClientPolicy), the strongest wins.
type ipPolicy struct {
	prefix netip.Prefix
	p      FingerprintPolicy
}

// ipPolicyMax bounds the ip kind: an emergency lever, scanned linearly per
// lookup. A larger set is truncated (the strongest kept) with a log line.
const ipPolicyMax = 5000

// ipPolicyMinBits4 / ipPolicyMinBits6: the widest prefix an ip policy may
// cover (a /0 deny would refuse every visitor; a country or an ASN is the
// lever for that much). A wider one is dropped.
const (
	ipPolicyMinBits4 = 8
	ipPolicyMinBits6 = 16
)

// fpPolicyEdgeCacheTTL is what the lookup response tells the edge to cache
// the answer for (seconds). Policy changes (arm/disarm centrally) propagate in
// at most pull-interval + this TTL — keep it small; the lookup is a local
// unix-socket call amortised per distinct fingerprint.
const fpPolicyEdgeCacheTTL = 30

var fpPolicyActions = map[string]bool{
	"deny":         true,
	"challenge":    true,
	"challenge_v2": true,
}

type fpPolicyState struct {
	mu        sync.RWMutex
	byID      map[string]FingerprintPolicy
	byCountry map[string]FingerprintPolicy // ISO-2 → challenge-tier policy
	byASN     map[uint64]FingerprintPolicy // AS number → policy
	byIP      []ipPolicy                   // address / CIDR → policy, most specific first
	enabled   bool
	allow     map[string]bool // ids never enforced (operator escape hatch)
	denies    clientDenies    // the denies among them, for the edge (client_deny_feed.go)
	gen       uint64          // goes up with every change of the set or the switches (edge_tables.go)
	lastSet   time.Time
	lastSize  int
	// geoResolver maps an IP to (countryISO, asn) for the VERIFY-side v2
	// check (GeoPolicyActionForIP). Wired from the engine's enricher; nil
	// means geo policies simply can't influence verify (fail-open).
	geoResolver func(ip string) (string, uint64)
	// geoSources reports which geo lookups the wired resolver can answer
	// right now (ASN database loaded, City database loaded); nil with a
	// non-nil resolver means "assume both". See SetFingerprintPolicyGeo.
	geoSources func() (asn, country bool)
	// resolverKnown: an engine has declared this process's enrichment state
	// (SetFingerprintPolicyGeoResolver has run, nil or not). Until then a nil
	// resolver means "not built yet", not "enrichment off" — the first pull
	// can land before the first engine build — so nothing is warned.
	resolverKnown bool
	// geoWarn is the geo-degradation warning last logged ("" = none), so the
	// every-60s pull logs it only when it CHANGES, not every minute.
	geoWarn string
}

// fpPolicyLogf is logging.Logf, swappable so tests can read the warnings.
var fpPolicyLogf = logging.Logf

var fpPolicies = fpPolicyState{enabled: true}

// geoPolicyActions: the actions a country / asn / ip policy may carry. Until
// 2026-12-15 a country or ASN deny was refused here (and at arm and serve in
// cfm-web): a whole country in 403 leaves its people no way through. The
// operator decided on 2026-12-15 to allow it as an EMERGENCY lever, armed
// from cfm-web with an expiry, for what the web detector does not see; the
// challenge tiers (with or without the click) stay the lever that leaves
// people a way through.
var geoPolicyActions = fpPolicyActions

// SetFingerprintPolicies replaces the whole policy set (the pull is a full
// snapshot, mirroring the blocklist feeds — a disarmed policy disappears from
// the feed and therefore from here on the next pull). Unknown actions are
// dropped with a log line rather than stored: a newer cfm-web must not make an
// older node enforce something it does not understand.
func SetFingerprintPolicies(ps []FingerprintPolicy) {
	byID := make(map[string]FingerprintPolicy, len(ps))
	byCountry := map[string]FingerprintPolicy{}
	byASN := map[uint64]FingerprintPolicy{}
	var byIP []ipPolicy
	dropped := 0
	for _, p := range ps {
		id := strings.ToLower(strings.TrimSpace(p.ID))
		if id == "" {
			continue
		}
		p.Confirm = p.Confirm && p.Action == "challenge_v2"
		switch strings.ToLower(strings.TrimSpace(p.Kind)) {
		case "", "tls":
			if !fpPolicyActions[p.Action] {
				dropped++
				continue
			}
			byID[id] = FingerprintPolicy{ID: id, Kind: "tls", Action: p.Action, Confirm: p.Confirm, ExpiresAt: p.ExpiresAt}
		case "country":
			cc := strings.ToUpper(id)
			if len(cc) != 2 || !geoPolicyActions[p.Action] {
				dropped++
				continue
			}
			byCountry[cc] = FingerprintPolicy{ID: cc, Kind: "country", Action: p.Action, Confirm: p.Confirm, ExpiresAt: p.ExpiresAt}
		case "asn":
			n, err := strconv.ParseUint(id, 10, 32)
			if err != nil || n == 0 || !geoPolicyActions[p.Action] {
				dropped++
				continue
			}
			byASN[n] = FingerprintPolicy{ID: id, Kind: "asn", Action: p.Action, Confirm: p.Confirm, ExpiresAt: p.ExpiresAt}
		case "ip":
			// An address or a CIDR, matched exactly as written (an IPv6
			// client's /64 is armed as that /64 by cfm-web, never widened
			// here).
			pfx, ok := parseIPPolicyTarget(id)
			if !ok || !geoPolicyActions[p.Action] {
				dropped++
				continue
			}
			byIP = append(byIP, ipPolicy{prefix: pfx, p: FingerprintPolicy{ID: pfx.String(), Kind: "ip", Action: p.Action, Confirm: p.Confirm, ExpiresAt: p.ExpiresAt}})
		default:
			// Unknown kind from a newer cfm-web: never enforce what this node
			// does not understand.
			dropped++
		}
	}

	// Over the cap, the strongest are kept (an emergency deny before a
	// challenge), the most specific first among equals.
	sort.SliceStable(byIP, func(i, j int) bool {
		if ri, rj := policyRank(byIP[i].p), policyRank(byIP[j].p); ri != rj {
			return ri > rj
		}
		return byIP[i].prefix.Bits() > byIP[j].prefix.Bits()
	})
	truncated := 0
	if len(byIP) > ipPolicyMax {
		truncated = len(byIP) - ipPolicyMax
		byIP = byIP[:ipPolicyMax]
	}

	total := len(byID) + len(byCountry) + len(byASN) + len(byIP)
	fpPolicies.mu.Lock()
	changed := total != fpPolicies.lastSize
	fpPolicies.byID = byID
	fpPolicies.byCountry = byCountry
	fpPolicies.byASN = byASN
	fpPolicies.byIP = byIP
	fpPolicies.lastSet = time.Now()
	fpPolicies.lastSize = total
	noteClientDeniesLocked()
	geoLine := noteGeoDegradationLocked()
	fpPolicies.mu.Unlock()

	if dropped > 0 {
		logging.Logf("[fppolicy] dropped %d policies with unknown/ineligible kind, target or action (newer cfm-web?)", dropped)
	}
	if truncated > 0 {
		logging.Logf("[fppolicy] WARNING: %d ip policies over the %d cap were not loaded (the weakest)", truncated, ipPolicyMax)
	}
	if changed {
		logging.Logf("[fppolicy] policy set updated: %d armed (%d tls, %d country, %d asn, %d ip)",
			total, len(byID), len(byCountry), len(byASN), len(byIP))
	}
	if geoLine != "" {
		fpPolicyLogf("%s", geoLine)
	}
}

// ConfigureFingerprintPolicyEnforcement applies the [webdetector] knobs
// (FP_POLICY master, FP_POLICY_ALLOW_FPS exemptions). Called on every
// detectors reload; ids are matched case-insensitively.
func ConfigureFingerprintPolicyEnforcement(enabled bool, allowIDs []string) {
	allow := make(map[string]bool, len(allowIDs))
	for _, id := range allowIDs {
		id = strings.ToLower(strings.TrimSpace(id))
		if id != "" {
			allow[id] = true
		}
	}
	fpPolicies.mu.Lock()
	fpPolicies.enabled = enabled
	fpPolicies.allow = allow
	noteClientDeniesLocked()
	geoLine := noteGeoDegradationLocked()
	fpPolicies.mu.Unlock()
	if geoLine != "" {
		fpPolicyLogf("%s", geoLine)
	}
}

// FingerprintPolicyForID returns the armed action for a fingerprint id, or ""
// when nothing is armed, the policy expired, the id is operator-exempt, or
// enforcement is disabled. Cheap (one RLock + map read) — hot-path safe.
func FingerprintPolicyForID(id string) string {
	p, _ := fingerprintPolicy(id)
	return p.Action
}

// fingerprintPolicy is FingerprintPolicyForID's whole live policy (ok false,
// zero policy when none applies).
func fingerprintPolicy(id string) (FingerprintPolicy, bool) {
	if id == "" {
		return FingerprintPolicy{}, false
	}
	id = strings.ToLower(id)

	fpPolicies.mu.RLock()
	defer fpPolicies.mu.RUnlock()
	if !fpPolicies.enabled || fpPolicies.allow[id] {
		return FingerprintPolicy{}, false
	}
	p, ok := fpPolicies.byID[id]
	if !ok {
		return FingerprintPolicy{}, false
	}
	if !p.ExpiresAt.IsZero() && !p.ExpiresAt.After(time.Now()) {
		return FingerprintPolicy{}, false
	}
	return p, true
}

// SetFingerprintPolicyGeoResolver wires the IP→(countryISO, asn) resolver the
// VERIFY-side geo check uses (GeoPolicyActionForIP), with its databases
// assumed complete. Production wires through SetFingerprintPolicyGeo, which
// also says which databases are loaded; this form is for tests and callers
// with no enricher to ask.
func SetFingerprintPolicyGeoResolver(fn func(ip string) (string, uint64)) {
	SetFingerprintPolicyGeo(fn, nil)
}

// SetFingerprintPolicyGeo wires the verify-side geo resolver together with
// sources, which reports which lookups it can answer right now (ASN database
// loaded, City database loaded). NewEngine calls it on every engine build
// (i.e. on every reload): with the enricher's lookup and database state when
// that engine has one, with (nil, nil) when it doesn't — so the gate always
// follows the CURRENT config. A nil resolver disables the verify-side check
// (fail-open — the decision-path floor still works from its own inputs); a
// nil sources with a resolver means "assume both databases". sources is
// called under the store's lock: it must be cheap and must not call back into
// this package.
func SetFingerprintPolicyGeo(resolver func(ip string) (string, uint64), sources func() (asn, country bool)) {
	fpPolicies.mu.Lock()
	fpPolicies.geoResolver = resolver
	fpPolicies.geoSources = sources
	fpPolicies.resolverKnown = true
	geoLine := noteGeoDegradationLocked()
	fpPolicies.mu.Unlock()
	if geoLine != "" {
		fpPolicyLogf("%s", geoLine)
	}
}

// geoPolicyCountsLocked counts the live armed policies a missing geo lookup
// degrades: ASN policies (any tier) and country challenge_v2 policies. Caller
// holds mu.
func geoPolicyCountsLocked() (asn, countryV2 int) {
	for _, p := range fpPolicies.byASN {
		if geoPolicyLive(p, true) != "" {
			asn++
		}
	}
	for _, p := range fpPolicies.byCountry {
		if geoPolicyLive(p, true) == "challenge_v2" {
			countryV2++
		}
	}
	return asn, countryV2
}

// geoDegradationLocked says what armed geo policies CANNOT do on this node, or
// "" when nothing armed is degraded. Two causes are detected, both leaving a
// geo lookup the policies need unanswerable:
//   - web-detector enrichment off ([webdetector] ENRICH = 0): NewEngine wires
//     no resolver and the decision bridge has no enricher;
//   - enrichment on but a GeoLite2 database not loaded (the default ENRICH
//     with no MaxMind download yet): enrich.New never fails, it just answers
//     no ASN / no country — so this is the likelier of the two in practice.
//
// Then:
//   - with no ASN, an ASN policy — any tier — never matches: the ASN comes
//     only from the local GeoLite2 lookup, on the decision path and at verify
//     alike;
//   - with no country, a country challenge_v2 policy still challenges (from
//     the country the edge sends) but gets no Rung-1 check at verify: it acts
//     as plain challenge, and its solves carry no v2= grain.
//
// Both are the designed fail-open, but silent: nothing else says an armed
// policy is not doing what cfm-web shows. A country challenge policy is not
// counted — it works whenever the edge sends the client's country, which this
// node cannot see from here (without edge geo it never matches either; the
// v2 line says so). Caller holds mu.
func geoDegradationLocked() string {
	if !fpPolicies.enabled || !fpPolicies.resolverKnown {
		return ""
	}
	var cause, remedy string
	hasASN, hasCountry := false, false
	switch {
	case fpPolicies.geoResolver == nil:
		cause = "web-detector enrichment is off ([webdetector] ENRICH = 0)"
		remedy = "Set ENRICH = 1 in [webdetector]"
	case fpPolicies.geoSources == nil:
		return "" // databases not reported: assumed complete
	default:
		hasASN, hasCountry = fpPolicies.geoSources()
		switch {
		case !hasASN && !hasCountry:
			cause = "no GeoLite2 database is loaded (GeoLite2-ASN.mmdb, GeoLite2-City.mmdb)"
		case !hasASN:
			cause = "the GeoLite2-ASN database is not loaded"
		case !hasCountry:
			cause = "the GeoLite2-City database is not loaded"
		default:
			return ""
		}
		remedy = "Install the missing database (the MaxMind updater writes /var/lib/cfm/maxmind)"
	}
	asn, v2 := geoPolicyCountsLocked()
	var parts []string
	if asn > 0 && !hasASN {
		parts = append(parts, fmt.Sprintf("%d armed ASN %s cannot match (the ASN comes only from the local GeoLite2 lookup)", asn, policies(asn)))
	}
	if v2 > 0 && !hasCountry {
		verb := "act"
		if v2 == 1 {
			verb = "acts"
		}
		parts = append(parts, fmt.Sprintf("%d armed country challenge_v2 %s %s as plain challenge (no Rung-1 check at verify; the challenge itself also needs the edge to send the client's country)", v2, policies(v2), verb))
	}
	if len(parts) == 0 {
		return ""
	}
	return cause + ": " + strings.Join(parts, "; ") + ". " + remedy + ", or disarm them in cfm-web."
}

func policies(n int) string {
	if n == 1 {
		return "policy"
	}
	return "policies"
}

// noteGeoDegradationLocked recomputes the degradation and returns the line to
// log when it CHANGED since the last one logged ("" = nothing new). Caller
// holds mu for writing and logs the line after unlocking. Two setters racing
// (the policy pull and a reload) can print their lines out of order; the
// stored state is still right and the next change re-logs it.
func noteGeoDegradationLocked() string {
	msg := geoDegradationLocked()
	if msg == fpPolicies.geoWarn {
		return ""
	}
	fpPolicies.geoWarn = msg
	if msg != "" {
		return "[fppolicy] WARNING: " + msg
	}
	// Cleared: say why, so the line is never a false "all good".
	var why string
	switch asn, v2 := geoPolicyCountsLocked(); {
	case !fpPolicies.enabled:
		why = "FP_POLICY = 0: no policy is enforced"
	case asn == 0 && v2 == 0:
		why = "the degraded policies were disarmed or expired"
	default:
		why = "the geo lookups they need are available again"
	}
	return "[fppolicy] armed geo policies are no longer degraded (" + why + ")"
}

// geoPolicyLive re-checks expiry at lookup time (same contract as
// FingerprintPolicyForID: an expired policy stops biting between pulls).
// Caller holds at least RLock.
func geoPolicyLive(p FingerprintPolicy, ok bool) string {
	if !ok {
		return ""
	}
	if !p.ExpiresAt.IsZero() && !p.ExpiresAt.After(time.Now()) {
		return ""
	}
	return p.Action
}

// PolicyHit is the armed policy that covers a client: its action, whether it
// asks for the click (Confirm), and which kind and target armed it. The zero
// value means nothing is armed.
type PolicyHit struct {
	Action  string
	Confirm bool
	Kind    string // "tls" | "country" | "asn" | "ip"
	ID      string
}

// policyRank orders policies by strength: deny > challenge_v2 with the click
// > challenge_v2 > challenge. When several policies cover one client (an ip,
// its country and its ASN), the strongest decides.
func policyRank(p FingerprintPolicy) int {
	switch p.Action {
	case "deny":
		return 4
	case "challenge_v2":
		if p.Confirm {
			return 3
		}
		return 2
	case "challenge":
		return 1
	}
	return 0
}

// livePolicy is geoPolicyLive for a whole policy: ok and not expired.
func livePolicy(p FingerprintPolicy, ok bool) bool {
	return geoPolicyLive(p, ok) != ""
}

// parseIPPolicyTarget reads an ip policy target: an address or a CIDR,
// masked to its network. A bare address is its client key (ipkey.Prefix): a
// /32 for IPv4, the /64 for IPv6 (CLAUDE.md §5: a per-client control groups
// IPv6 by /64, or a denied client rotates past it inside its /64), a /128
// only for the addresses ipkey leaves ungrouped. An explicit CIDR, /128
// included, is taken as written.
func parseIPPolicyTarget(s string) (netip.Prefix, bool) {
	if strings.Contains(s, "/") {
		pfx, err := netip.ParsePrefix(s)
		if err != nil {
			return netip.Prefix{}, false
		}
		pfx = pfx.Masked()
		if pfx.Addr().Is4In6() {
			return netip.Prefix{}, false
		}
		if (pfx.Addr().Is4() && pfx.Bits() < ipPolicyMinBits4) || (pfx.Addr().Is6() && pfx.Bits() < ipPolicyMinBits6) {
			return netip.Prefix{}, false
		}
		return pfx, true
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, false
	}
	if a.Zone() != "" {
		return netip.Prefix{}, false
	}
	pfx, _ := ipkey.Prefix(a)
	return pfx, pfx.IsValid()
}

// ClientPolicy returns the strongest armed policy covering a client: its
// address (the ip kind), its country, or its ASN. asnFn is consulted ONLY
// when ASN policies exist, so a fleet with none pays nothing for the
// (potentially mmdb-backed) ASN resolution. Honours the FP_POLICY master
// knob like the fingerprint grain. Before 2026-12-15 a country hit won over
// an ASN hit whatever their tiers; the strongest now wins (policyRank), so an
// emergency ASN deny is not softened by a country challenge.
func ClientPolicy(ip, country string, asnFn func() uint64) PolicyHit {
	fpPolicies.mu.RLock()
	defer fpPolicies.mu.RUnlock()
	if !fpPolicies.enabled || (len(fpPolicies.byCountry) == 0 && len(fpPolicies.byASN) == 0 && len(fpPolicies.byIP) == 0) {
		return PolicyHit{}
	}
	var best FingerprintPolicy
	consider := func(p FingerprintPolicy, ok bool) {
		if livePolicy(p, ok) && policyRank(p) > policyRank(best) {
			best = p
		}
	}
	if len(fpPolicies.byIP) > 0 && ip != "" {
		if a, err := netip.ParseAddr(ip); err == nil {
			a = a.Unmap()
			// Every live prefix holding the address counts: a narrower
			// challenge must not hide a broader emergency deny.
			for _, e := range fpPolicies.byIP {
				if e.prefix.Contains(a) {
					consider(e.p, true)
				}
			}
		}
	}
	if country != "" {
		p, ok := fpPolicies.byCountry[strings.ToUpper(country)]
		consider(p, ok)
	}
	if len(fpPolicies.byASN) > 0 && asnFn != nil && policyRank(best) < 4 {
		if n := asnFn(); n != 0 {
			p, ok := fpPolicies.byASN[n]
			consider(p, ok)
		}
	}
	if best.Action == "" {
		return PolicyHit{}
	}
	return PolicyHit{Action: best.Action, Confirm: best.Confirm, Kind: best.Kind, ID: best.ID}
}

// GeoPolicyAction returns the armed action for a request's country/ASN, or
// "" (ClientPolicy without an address).
func GeoPolicyAction(country string, asnFn func() uint64) string {
	return ClientPolicy("", country, asnFn).Action
}

// ClientPolicyForIP resolves an IP's country/ASN via the wired resolver and
// returns the strongest armed policy covering it (the ip kind needs no
// resolver). Verify-side use (the Rung-1 v2 gate and the click on solves).
// NewEngine wires a live mmdb read (microseconds, no DNS), the same source as
// the solve line's cc=/asn=.
func ClientPolicyForIP(ip string) PolicyHit {
	fpPolicies.mu.RLock()
	resolver := fpPolicies.geoResolver
	noGeo := len(fpPolicies.byCountry) == 0 && len(fpPolicies.byASN) == 0
	noIP := len(fpPolicies.byIP) == 0
	fpPolicies.mu.RUnlock()
	if ip == "" || (noGeo && noIP) {
		return PolicyHit{}
	}
	var country string
	var asn uint64
	if resolver != nil && !noGeo {
		country, asn = resolver(ip)
	}
	return ClientPolicy(ip, country, func() uint64 { return asn })
}

// GeoPolicyActionForIP is ClientPolicyForIP's action ("" when none).
func GeoPolicyActionForIP(ip string) string {
	return ClientPolicyForIP(ip).Action
}

// policyConfirmArm names the armed policy that asks this solve for the click
// (cfm-web's "Challenge + click"): "tls" for the solve's fingerprint, else
// the kind ("ip", "country", "asn") of the strongest policy covering its
// address when that policy carries the click. "" when none does. Read by the
// verify's confirm step (challenge_server.go).
func policyConfirmArm(fpID, ip string) string {
	if fpID != "" {
		if p, ok := fingerprintPolicy(fpID); ok && p.Confirm {
			return "tls"
		}
	}
	if h := ClientPolicyForIP(ip); h.Confirm {
		return h.Kind
	}
	return ""
}

// handleFpPolicy answers the edge's per-fingerprint lookup:
//
//	GET /nginx/fppolicy?fp=<escaped raw cfm_tlsfp tuple>
//	→ {"action":"deny"|"challenge"|"challenge_v2"|"", "id":"<8hex>", "ttl":30}
//
// The tuple→id parse is internal/tlsfp — the single source of the hash. An
// absent/unparseable fp answers action:"" (fail-open: no fingerprint, no
// policy), never an error the edge would have to special-case.
func (b *NginxBridge) handleFpPolicy(w http.ResponseWriter, r *http.Request) {
	if !b.checkToken(r) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	action, id := "", ""
	if fp, ok := tlsfp.Parse(r.URL.Query().Get("fp")); ok && fp.ID != "" {
		id = fp.ID
		action = FingerprintPolicyForID(fp.ID)
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"action": action,
		"id":     id,
		"ttl":    fpPolicyEdgeCacheTTL,
	})
}

// clientDenyArmedLocked reports whether any live ip / country / asn policy is
// a deny. Caller holds at least RLock.
func clientDenyArmedLocked() bool {
	if !fpPolicies.enabled {
		return false
	}
	for _, e := range fpPolicies.byIP {
		if e.p.Action == "deny" && livePolicy(e.p, true) {
			return true
		}
	}
	for _, p := range fpPolicies.byCountry {
		if p.Action == "deny" && livePolicy(p, true) {
			return true
		}
	}
	for _, p := range fpPolicies.byASN {
		if p.Action == "deny" && livePolicy(p, true) {
			return true
		}
	}
	return false
}

// handleIPPolicy answers the edge's clearance-path lookup (cfm.lua Step 2b,
// cfm_fppolicy.lua lookup_ip):
//
//	GET /nginx/ippolicy?ip=<client address>&host=<host>&country=<edge ISO-2>[&asn=<edge ASN>&asnb=<its database's build>&asnd=1]
//	→ {"action":"deny"|"", "armed":true|false, "ttl":30}
//
// A client holding a clearance cookie never reaches the decision path, where
// an ip / country / asn deny is enforced (handleDecision, policyDeny), so the
// edge asks here before it honours the cookie. armed says whether ANY client
// deny is live: when none is, the edge caches that for ttl and asks nothing
// per client, so a node with no deny armed pays one lookup per ttl. Only a
// deny is answered; the challenge tiers stay a floor for uncleared clients.
// Fail-open like the fingerprint lookup: a missing ip answers "".
func (b *NginxBridge) handleIPPolicy(w http.ResponseWriter, r *http.Request) {
	if !b.checkToken(r) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	fpPolicies.mu.RLock()
	armed := clientDenyArmedLocked()
	fpPolicies.mu.RUnlock()
	action := ""
	if armed {
		q := r.URL.Query()
		ip := strings.TrimSpace(q.Get("ip"))
		host := normalizeHost(q.Get("host"))
		// The decision path's bypasses win here too, so a client is never
		// refused with a cookie where it is allowed without one: IGNORE_IPS
		// / IGNORE_NETS and the host bypass (CHALLENGE_HOST_BYPASS).
		if ip != "" && !b.bypassed(ip) && (host == "" || b.hostBypassFunc == nil || !b.hostBypassFunc(host)) {
			b.seeNativeASN(ip, q.Get("asn"), q.Get("asnb"))
			edgeASN, edgeASNOK := decidingEdgeASN(q)
			if clientPolicyDeny(ip, strings.TrimSpace(q.Get("country")), edgeASN, edgeASNOK) {
				action = "deny"
			}
		}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"action": action,
		"armed":  armed,
		"ttl":    fpPolicyEdgeCacheTTL,
	})
}

// clientPolicyDeny reports whether a live deny covers ip: the country the
// edge resolved (the decision path's source) when it sent one, else the
// daemon's own resolver's, and the edge's ASN where that decides
// (decidingEdgeASN), else the daemon's resolver's.
func clientPolicyDeny(ip, edgeCountry string, edgeASN uint32, edgeASNOK bool) bool {
	fpPolicies.mu.RLock()
	resolver := fpPolicies.geoResolver
	fpPolicies.mu.RUnlock()
	country, asn := "", uint64(0)
	if resolver != nil {
		country, asn = resolver(ip)
	}
	if edgeCountry != "" {
		country = edgeCountry
	}
	if edgeASNOK {
		asn = uint64(edgeASN)
	}
	return ClientPolicy(ip, country, func() uint64 { return asn }).Action == "deny"
}

// upstreamPolicyBlock is the $cfm_upstream cfm.lua sets when the only reason
// for its refusal is an armed client policy deny: the decision answered
// policy_deny (Step 3), or the Step 2b /nginx/ippolicy check refused a
// cleared client. Every other refusal stays "cfm_block".
const upstreamPolicyBlock = "cfm_block_policy"

// isClientPolicyDeny403 reports whether rec is the edge's 403 for an armed
// client (ip / country / ASN) policy deny. The 403 counters skip it: the
// operator's deny already refuses the client at the edge and expires on its
// own, and counting its refusals would turn it into a 403_flood nft ban
// that outlives it. Keyed on the label alone, so a WAF block or an IP ban
// from the same client keeps counting. An edge on older Lua logs the deny
// as "cfm_block", which keeps counting until the edge is upgraded.
func isClientPolicyDeny403(rec LogRec) bool {
	return rec.Status == 403 && rec.UpstreamName == upstreamPolicyBlock
}
