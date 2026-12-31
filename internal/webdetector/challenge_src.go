package webdetector

// Challenge-solve provenance: "WHY was this client challenged?" on every
// solve, reject and would_v2 line (src=) and on the challenge_solved /
// challenge_v2_reject history rows (payload.src).
//
// Why it exists: the verify handler never knew what served the challenge it
// is verifying, so a would_v2 line could not say whether the client met an
// auto vhost challenge, a per-IP detector challenge, a WAF rule or a
// fingerprint/geo policy — exactly the split needed to size a v2 arm on any
// one of those sources before turning it on (e.g. arming the auto vhost
// challenge at v2).
//
// What it is: a SNAPSHOT, taken at verify, of every challenge source that
// covers (ip, host) at that moment. It is not a record of the one decision
// that served the page — several sources can cover the same client (all are
// listed), and the snapshot runs seconds to minutes after the serve:
//
//	waf:<id>        per-IP bridge entry written by a WAF rule's ip_push
//	ip:<reason>     per-IP bridge entry from a detector (ChallengeIPWithReason;
//	                "ip" alone when the writer gave no reason)
//	vhost:<reason>  vhost-wide entry: manual | vhost_config | suspicious_vhost |
//	                uniqpaths_short ("vhost" alone for an edge-pushed entry)
//	rule:<id>       a traffic rule answered challenge/challenge_v2 for this
//	                (ip, host) recently (noteRuleChallenge, below)
//	group:<id>      the group challenge covered this (ip, host) recently
//	                (challenge_group_gate.go)
//	crowd           the crowd challenge covered this (ip, host) recently
//	                (challenge_crowd_gate.go)
//	fp              the client's TLS fingerprint has a challenge-tier policy
//	geo             a country/ASN challenge-tier policy covers the client IP
//	list            a CHALLENGE feed of cfm.blocklists lists the client IP
//	                (Tor exits; LIST_CHALLENGE = enforce)
//
// src=- means the snapshot found none: a challenge that is purely edge-local
// by then (an entry that expired between serve and verify, or a stale page).
// The field is absent when provenance could not be read at all (no bridge
// wired). Its sources are log-only — none of them arms anything, the v2=
// grain stays the one answer to "did the teeth cover this solve" — with ONE
// reading that decides: a resolved, EMPTY snapshot on a web solve arms the
// unsolicited grain (challengeV2UnsolicitedArms, since 2026-11-18), the
// farms' pre-solve for a cookie. And an outcome whose only sources are the
// group and the crowd challenge is not booked in the ASN reputation
// (onlyTargetedSrc).

import (
	"slices"
	"strconv"
	"strings"
	"time"

	"cfm/internal/proxyipfilter"
)

// Source tokens (a grep surface — keep them short and stable).
const (
	srcWAF   = "waf"
	srcIP    = "ip"
	srcVhost = "vhost"
	srcRule  = "rule"
	srcGroup = "group"
	srcCrowd = "crowd"
	srcFP    = "fp"
	srcGeo   = "geo"
	srcList  = "list"
)

// srcTokenMax bounds one reason inside a token. Reasons are operator/config
// strings (rule ids, detector names); the bound only keeps a line sane.
const srcTokenMax = 64

// srcReasonToken makes a reason safe inside a comma-joined, space-free src=
// value (the abuse-shadow parser splits on spaces): anything outside
// [A-Za-z0-9._:/-] becomes '_', and it is truncated to srcTokenMax.
func srcReasonToken(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > srcTokenMax {
		s = s[:srcTokenMax]
	}
	b := []byte(s)
	for i, c := range b {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case c == '.', c == '-', c == '_', c == ':', c == '/':
		default:
			b[i] = '_'
		}
	}
	return string(b)
}

// ── Traffic-rule challenge notes ────────────────────────────────────────────
//
// A traffic rule's challenge is decided per request and leaves no bridge
// state behind (the edge acts on the decision answer), so without a note the
// verify could never see it. handleDecision records the rule id per
// (ip, host) whenever a rule answers challenge or challenge_v2 on the web
// scope. Same key, TTL and cap as the v2 marks — but a SEPARATE store: the
// marks are gate teeth, a note must never be able to arm anything. Besides
// src=, it counts a form arm's outcomes (noteFormArmVerify), and the challenge
// page keeps an exempt client that a rule holds (ruleHoldsNext) instead of
// bouncing it to next. Bounded and fail-open: over the cap a new
// note is dropped (the solve then simply lacks rule:<id>).
//
// A pairTTLStore (pair_ttl_store.go) holding the rule id. Unlike the marks it
// runs on EVERY decision a plain challenge rule matches, so it skips same-rule
// refreshes that still have most of their TTL (minRefresh — the common case
// takes only the RLock) and sweeps at most once a second under cap pressure
// (sweepEvery — a store full of LIVE notes frees nothing on a sweep, and an
// O(n) pass per new pair under the write lock would stall the decision path).
var challengeRuleNotes = pairTTLStore[string]{
	m:          map[string]time.Time{},
	vals:       map[string]string{},
	ttl:        challengeV2MarkTTL,
	maxKeys:    challengeV2MarkMaxKeys,
	minRefresh: time.Minute,
	sweepEvery: time.Second,
	fullMsg:    "[challenge] traffic-rule challenge note store full (%d) — new solves lose src=rule:<id> until pressure drops",
}

// noteRuleChallenge records that traffic rule ruleID challenged (ip, host).
func noteRuleChallenge(ip, host, ruleID string) {
	if strings.TrimSpace(ruleID) == "" {
		return
	}
	challengeRuleNotes.put(challengeV2MarkKey(ip, host), ruleID, time.Now())
}

// ruleChallengeNote returns the traffic rule that recently challenged
// (ip, host), or "".
func ruleChallengeNote(ip, host string) string {
	id, _ := challengeRuleNotes.get(challengeV2MarkKey(ip, host), time.Now())
	return id
}

// ── The snapshot ────────────────────────────────────────────────────────────

// challengeSources lists the challenge sources covering (ip, host) right now,
// in a fixed order (per-IP, vhost, rule, group, crowd, fp, geo, list) so equal situations always
// render the same string. See the file header for the vocabulary. Read-only:
// it takes the bridge's RLock once and never mutates any store.
//
// country/asn are the solve's network identity as ALREADY resolved at verify
// (ChallengeSolve.resolveGeo): the geo token is evaluated on them, so it costs
// no second mmdb read and can never disagree with the cc=/asn= fields on the
// same line across a database hot-swap. Only when neither was resolved does
// it fall back to its own lookup (GeoPolicyActionForIP).
func (b *NginxBridge) challengeSources(fpID, ip, host, country string, asn uint) []string {
	var out []string
	now := time.Now()
	if b != nil {
		b.mu.RLock()
		if e, ok := b.ipState[ip]; ok && e.Expires.After(now) && e.Action == "challenge" {
			switch {
			case e.WAFRuleID > 0:
				out = append(out, srcWAF+":"+strconv.Itoa(e.WAFRuleID))
			case strings.TrimSpace(e.Reason) != "":
				out = append(out, srcIP+":"+srcReasonToken(e.Reason))
			default:
				out = append(out, srcIP)
			}
		}
		if h, ok := b.vhostEntryLocked(host, now); ok && h.Action == "challenge" {
			if r := strings.TrimSpace(h.Reason); r != "" {
				out = append(out, srcVhost+":"+srcReasonToken(r))
			} else {
				out = append(out, srcVhost)
			}
		}
		b.mu.RUnlock()
	}
	if id, ok := siteModeNotes.get(challengeV2MarkKey(ip, host), now); ok && !slices.Contains(out, srcWAF+":"+id) {
		out = append(out, srcWAF+":"+id)
	}
	if id := ruleChallengeNote(ip, host); id != "" {
		out = append(out, srcRule+":"+srcReasonToken(id))
	}
	if id, ok := challengeGroupNotes.get(challengeV2MarkKey(ip, host), now); ok {
		out = append(out, srcGroup+":"+srcReasonToken(id))
	}
	if _, ok := challengeCrowdNotes.get(challengeV2MarkKey(ip, host), now); ok {
		out = append(out, srcCrowd)
	}
	if a := FingerprintPolicyForID(fpID); a == "challenge" || a == "challenge_v2" {
		out = append(out, srcFP)
	}
	// The geo token covers the ip kind too (an address or CIDR policy); a
	// deny is no challenge source.
	geo := ""
	if country != "" || asn != 0 {
		geo = ClientPolicy(ip, country, func() uint64 { return uint64(asn) }).Action
	} else {
		geo = GeoPolicyActionForIP(ip)
	}
	if geo == "challenge" || geo == "challenge_v2" {
		out = append(out, srcGeo)
	}
	// Only in enforce: in log mode the list challenged nobody, and a solve
	// it did not cause must keep reading as whatever did (or as unsolicited).
	if proxyipfilter.CheckChallenge(ip).Enforce {
		out = append(out, srcList)
	}
	return out
}

// SrcValue renders the provenance as the src= value: the comma-joined
// sources, "-" when resolved and none covered the client, "" when provenance
// was never resolved (the field is then omitted everywhere).
func (s ChallengeSolve) SrcValue() string {
	if !s.SrcResolved {
		return ""
	}
	if len(s.Src) == 0 {
		return "-"
	}
	return strings.Join(s.Src, ",")
}

// SrcSuffix renders " src=<value>" for a [challenge] / [abuse-shadow] line,
// or "" when unresolved. Every writer appends it after the fields existing
// parsers read (only v2_via=, scope= and the hook line's legacy tail follow
// it), so none of them moves.
func (s ChallengeSolve) SrcSuffix() string {
	v := s.SrcValue()
	if v == "" {
		return ""
	}
	return " src=" + v
}

// ShadowContextSuffix is the tail of the would_v2 [abuse-shadow] line: who
// the client is and what challenged it, so a would-reject can be judged
// (a Google fetcher, a self-declared AI crawler, a farm exit, an auto vhost
// challenge vs a WAF rule) without joining against cfm.challenges.log:
//
//	cc=GR asn=16509 provider=amazon-aws ptr=x.example ua_family=Chrome ua_bot=1 v2_rescued=input src=vhost:suspicious_vhost scope=web
//
// The abuse-shadow parser splits on spaces (abuseshadow.Parse, "every value
// is space-free"), so only space-free values ride here: no asn_name, no raw
// UA. provider is DatacenterClass (canonicalised space-free at the source);
// a PTR that is not a plain token renders as ptr=invalid rather than
// quoted. ua_bot=1 means the UA SELF-DECLARES a bot (isBotUA) — unverified,
// the same substring test the vhost bot_ratio uses. v2_rescued=input says an
// arm would NOT have rejected this failing score after all (real pointer
// input, no certain tell, a score of at most 100, not counting linux_sw's / mac_sw's
// share (so at most 120 for a desktop Linux or Mac solve) nor os_lie's — challengeV2InputRescue). Each key is emitted only
// when known (absent never zero, as on the solve line); src, then scope, are
// last.
func (s ChallengeSolve) ShadowContextSuffix() string {
	var b strings.Builder
	if s.CountryISO != "" {
		b.WriteString(" cc=")
		b.WriteString(shadowToken(s.CountryISO))
	}
	if s.ASN != 0 {
		b.WriteString(" asn=")
		b.WriteString(strconv.FormatUint(uint64(s.ASN), 10))
		if p := DatacenterClass(s.ASN, s.ASNName); p != "" {
			b.WriteString(" provider=")
			b.WriteString(shadowToken(p))
		}
	}
	if s.PTR != "" {
		b.WriteString(" ptr=")
		b.WriteString(shadowToken(s.PTR))
	}
	b.WriteString(" ua_family=")
	b.WriteString(s.UAFamilyOrDash())
	if isBotUA(s.UA) {
		b.WriteString(" ua_bot=1")
	}
	if s.V2Rescued != "" {
		b.WriteString(" v2_rescued=")
		b.WriteString(shadowToken(s.V2Rescued))
	}
	b.WriteString(s.SrcSuffix())
	if s.Scope != "" {
		b.WriteString(" scope=")
		b.WriteString(shadowToken(s.Scope))
	}
	return b.String()
}

// shadowToken returns s when it is a plain log token (the logToken charset),
// else "invalid": an [abuse-shadow] value must never carry a space or quote.
func shadowToken(s string) string {
	if logToken(s) != s {
		return "invalid"
	}
	return s
}
