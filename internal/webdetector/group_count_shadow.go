package webdetector

import (
	"strconv"
	"strings"
	"time"

	"cfm/internal/logging"
)

// uniq_no_group= (2026-12-25, SHADOW; docs/challenge-arming.md §4.4): the
// vhost's address count without the clients the group challenge (G3,
// challenge_group_gate.go) already holds there. G3 challenges such a client
// on any vhost, armed or not, yet the client still counts toward
// UNIQIP_ON / _MAX (uniqip_exempt.go leaves out only who a vhost challenge
// cannot reach or an operator's client policy holds), so a farm that is already challenged arms the whole site and
// its visitors meet the challenge too. Nothing decides from this count: the
// lines say what the arm and the lift would have done with it.
//
// A client is left out while every request it sent in the short window, the
// edge's own endpoints and the exempt requests aside, was held: the group challenge
// covered the client on this vhost in the last 15 minutes
// (challengeGroupNotes) and the request is one G3 or a block stopped, or a
// static file (groupHeldRequest). So a client that gets through (it solved, it
// was never covered) counts, and so does one that sends what G3 lets pass, a
// form POST or a cart XHR, whoever answered it: on an armed vhost the vhost's
// own challenge did. Every unknown counts too: a note the full store dropped,
// a log line without the upstream name.
//
// Two readings are too low. The log does not say which challenge answered a
// page, so on an armed vhost a covered client's pages outside its group's
// paths read as held, though only the vhost arm stopped them. And a client that
// solved and then asked only for static files stays held until its note
// expires. So would_lift_group can over-report. The
// unknowns err the other way, so its count is an estimate, not a bound.
//
// Like uniq_no_own it leaves out the own requests, so it is compared with
// that count and not reported with CHALLENGE_SUSPICIOUS_VHOST_COUNT_OWN = 1.
//
//	auto_on … uniq_no_group=<n>|- group_rule=<arm|skip|->      skip: without them this arm would not have opened (the others may be most of the count)
//	auto_off … uniq_no_group=<n>|-                             (would_lift reason=cooled too)
//	[challenge][vhost] action=would_lift_group host= …         past the hold, an arm that would lift without them; once per host and holddown
//
// "-" is not reported: G3 off, no reading for the vhost, COUNT_OWN = 1.
// The reading is first-order: it does not replay what the site would have
// seen after an arm that did not open.

// groupHeldRequest reports whether the group challenge holds this request's
// client on host and the request itself got nothing dynamic: a page the group
// challenge may answer that met a challenge, any request the edge refused, or a
// static file (served beside any challenge, the vhost's too).
func groupHeldRequest(rec LogRec, host string, now time.Time) bool {
	if rec.IP == "" || !groupArmOn.Load() {
		return false
	}
	if path, qs, _ := strings.Cut(rec.URI, "?"); !groupStaticFile(path) {
		if rec.UpstreamName == "" || rec.UpstreamName == "-" {
			return false // the edge's answer is not reported
		}
		switch tmOutcome(rec) {
		case tmOutChallenge:
			if !groupArmPage(strings.ToUpper(rec.Method), path, qs) {
				return false
			}
		case tmOutBlocked, tmOutRuleBlocked, tmOutRateLimited:
		default:
			return false
		}
	}
	return groupHoldsClient(rec.IP, host, now)
}

// groupStaticFile is isStaticAssetPath without the formats an app also answers
// itself (a sitemap, an API's JSON).
func groupStaticFile(path string) bool {
	for _, ext := range []string{".json", ".xml", ".txt"} {
		if strings.HasSuffix(path, ext) {
			return false
		}
	}
	return isStaticAssetPath(path)
}

// groupHoldsClient reports whether the group challenge covered (ip, host)
// within the note's TTL.
func groupHoldsClient(ip, host string, now time.Time) bool {
	if !groupArmOn.Load() {
		return false
	}
	_, ok := challengeGroupNotes.get(challengeV2MarkKey(ip, host), now)
	return ok
}

// noteHeld counts one held request (group_count_shadow.go).
func (b *bucketSW) noteHeld(ip string) {
	if b.ipsHeld == nil {
		b.ipsHeld = make(map[string]int)
	}
	b.ipsHeld[ip]++
}

// uniqNoGroup is countedUniqueIPs without the own requests and the held
// ones. held never holds an own or an exempt request, so the three do not
// overlap.
func uniqNoGroup(ips, exempt, held map[string]int, own *ownTally) int {
	if own == nil {
		own = &ownTally{}
	}
	left := make(map[string]int, len(ips))
	for ip, n := range ips {
		if n -= own.ips[ip] + held[ip]; n > 0 {
			left[ip] = n
		}
	}
	ex := make(map[string]int, len(exempt))
	for ip, n := range exempt {
		if n -= own.exIPs[ip]; n > 0 {
			ex[ip] = n
		}
	}
	return countedUniqueIPs(left, ex)
}

// noGroupReading is the row's count without the held clients, and whether
// there is one to compare with what the arm and the lift read.
func (e *Engine) noGroupReading(row SuspiciousRow) (int, bool) {
	return row.UniqNoGroup, row.NoOwnKnown && groupArmOn.Load() && !e.cfg.ChallengeSuspiciousCountOwn
}

func (e *Engine) uniqNoGroupField(row SuspiciousRow) string {
	n, ok := e.noGroupReading(row)
	if !ok {
		return " uniq_no_group=-"
	}
	return " uniq_no_group=" + strconv.Itoa(n)
}

// groupRuleField renders uniq_no_group= and group_rule= on an auto_on.
func (e *Engine) groupRuleField(row SuspiciousRow) string {
	field := e.uniqNoGroupField(row)
	n, ok := e.noGroupReading(row)
	rule := "-"
	if ok {
		rule = "arm"
		row.UniqNoOwn = n // a copy: the count armReadings hands the arm rule
		if e.tripReason(row) == "" {
			rule = "skip"
		}
	}
	return field + " group_rule=" + rule
}

// noteLiftGroup logs an arm past its hold that would lift without the held
// clients:
// its counts are over the bar, the count without them is not. The caller
// holds e.vhostMu and has decided to keep the arm.
func (e *Engine) noteLiftGroup(host string, row SuspiciousRow, now time.Time) {
	n, ok := e.noGroupReading(row)
	if !ok || !e.cfg.ChallengeLog {
		return
	}
	uniqMax := e.cfg.ChallengeSuspiciousUniqIPMax
	_, score := e.armReadings(row)
	if (e.cfg.ChallengeSuspiciousUniqIP && uniqMax > 0 && n >= uniqMax) || !e.cooledOn(n, score, e.scoreHolds()) ||
		!e.shouldLogVhostSuppressLocked("groupheld:"+host, now, 0) {
		return
	}
	logging.LogfCHALLENGES("[challenge][vhost] action=would_lift_group host=%s score=%.2f uniqIP=%d uniq_off=%d uniq_max=%d%s%s",
		host, row.Score, row.UniqueIPs, e.cfg.ChallengeSuspiciousUniqIPOff, uniqMax, ownShareField(row), e.uniqNoGroupField(row))
}
