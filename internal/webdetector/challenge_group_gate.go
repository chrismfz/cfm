package webdetector

import (
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"cfm/internal/ipkey"
)

// The group challenge (G3, 2026-12-23; docs/challenge-arming.md §4.4),
// CHALLENGE_GROUP_ARM, default on: a client is challenged on ANY vhost,
// armed or not, when
//   - it asks for a page matching a live reject group's pre-challenge key
//     (tls_fp, device, host, path family: challenge_groups_shadow.go),
//   - that group's own rejects carry a stack tell the client shows, and
//   - the client shows BOTH stack tells: a relayed connection (relay) and a
//     SYN that is not its UA's OS (SYN mismatch).
//
// Challenge only, never a block or a ban of its own: a group is a population.
//
// The read it rests on (2026-12-22, 6 nodes, the would_group_pre_stack
// matches): with both tells 10,048 farm clients and 2 people met a challenge,
// and 33,252 clients met none, 1 of them a browsing GR/CY visitor (a VPN).
// One tell alone holds the visitors: 95 of the 96. So one tell never
// challenges, and it is not a knob. People outside GR/CY who read one page
// are not known.
//
// Pages only (groupArmPage): a GET or HEAD that is no static file, no known
// background endpoint and no crawler file (robots.txt, a sitemap). A group's paths can
// start in the middle of a visit; a challenge there on a form POST or a cart
// XHR would break it with no page to solve. The POST a scraper sends goes
// through, as it did before; the WAF still reads it.
//
// It acts as a vhost challenge for that one client (the decision's
// vhost_action), so what lifts a vhost challenge lifts it: the host bypass, a
// solve, a machine endpoint, a verified crawler, an Access-Control entry, the
// exclude file; a lockdown withdraws the client ones, as it does for a vhost.
// The segment arm (CHALLENGE_VHOST_SEGMENT) never spares it: a clean ASN says
// nothing about a client that matches a farm twice.
//
// Left out, so not challenged by it (group_spared= why=):
//   - relay_net: a network that relays real visitors by design, so both tells
//     are its normal (groupRelayNets). By ASN and not by PTR, because the PTR
//     of a new address is not known at its first request.
//   - no_asn: no ASN known (no geo database). It could be one of those.
//   - vhost_excluded: a vhost in the Challenge excludes.
//
// It needs CHALLENGE_GROUP_SHADOW and the edge's fp= / rtt= / tcp=
// (FP_POLICY on, a cfm-edge that reports them); without them no reading is
// known and nothing is challenged. The rung is the solve's own (the all
// grain, CHALLENGE_V2_ALL) and G2 asks a pass under the group's key.
//
// Its rejects feed the group, so a group lives as long as its farm keeps
// coming; they add no client that lacks a tell. A solve or reject that only
// this challenge covers is not booked in the ASN reputation (onlyTargetedSrc):
// it samples only clients that look like a farm, and the clean rule would
// read an ISP's people against a farm count no whole-crowd challenge made.
//
// Lines, on the challenges log, each group once per client and vhost per
// 10 minutes, 600 a minute node-wide (the rest of both counted,
// group_challenge_suppressed=):
//
//	[challenge] group_challenge=<ids> ip= host= path= cc= asn=
//	[challenge] group_spared=<ids> ip= host= path= cc= asn= why=
//
// cc= is "-" when not known yet. A solved or blocked client writes neither,
// and one another exemption lifts no group_challenge=. The outcome is the
// solve / reject line's src=group:<id> (the first of the ids).

var groupArmOn atomic.Bool

// ConfigureChallengeGroupArm applies CHALLENGE_GROUP_ARM (every reload;
// the key's default is on, webdetector_register.go).
func ConfigureChallengeGroupArm(on bool) { groupArmOn.Store(on) }

// groupRelayNets relay real visitors by design. 2026-12-22, of 53,521
// both-tells clients on 6 nodes: 134 were Google's, 4 Cloudflare's, none of
// the other two's.
var groupRelayNets = map[uint32]bool{
	15169: true, // Google's own (not its cloud, AS396982): Chrome's prefetch proxy, *.fetch.tunnel.googlezip.net
	13335: true, // Cloudflare: WARP, an iCloud Private Relay egress
	36183: true, // Akamai: an iCloud Private Relay egress
	54113: true, // Fastly: an iCloud Private Relay egress
}

// groupArmPage reports whether a request is a page the group challenge may
// answer: by its method and target only (the decision carries no Sec-Fetch), so
// an endpoint of an app it does not name still reads as a page.
func groupArmPage(method, uri, qs string) bool {
	if (method != "GET" && method != "HEAD") || isCrawlerFileRequest(method, uri, qs) {
		return false
	}
	target := strings.ToLower(uri + "?" + qs)
	path, _, _ := strings.Cut(target, "?")
	return !tmHumanEvidence(method, target) && !strings.HasSuffix(path, ".avif") &&
		!strings.Contains(target, "ajax") && !strings.Contains(target, "common/cart/info") &&
		!groupArmAPIPath.MatchString(path)
}

// groupArmAPIPath: a script's endpoint or a feed, by a whole path segment.
var groupArmAPIPath = regexp.MustCompile(`/(api|graphql|wp-json|feed)(/|$)`)

var groupArmLog = newPreLogLimiter("group_challenge")

// groupArmSpares is why the group challenge leaves this client out, "" when
// it does not.
func (b *NginxBridge) groupArmSpares(host string, asn uint32) string {
	switch {
	case asn == 0:
		return "no_asn"
	case groupRelayNets[asn]:
		return "relay_net"
	case b.HostChallengeExcluded != nil && b.HostChallengeExcluded(host):
		return "vhost_excluded"
	}
	return ""
}

// noteGroupChallenge records that the group challenge covers this request:
// the line, and the note that names it in src= at verify. The note is not
// only telemetry: without it a failing solve on an unarmed vhost would read
// as unsolicited, which withholds with no backoff and no button.
func noteGroupChallenge(ids []string, ip, host, uri, qs, cc string, asn uint32, now time.Time) {
	challengeGroupNotes.put(challengeV2MarkKey(ip, host), ids[0], now)
	logTargetedArm(groupArmLog, "group_challenge", ids, ip, host, uri, qs, cc, asn, "", now)
}

// onlyTargetedSrc reports a web solve that only the group and the crowd
// challenge covered (their notes know no scope: a panel port's own challenge is
// never one of them).
func (s ChallengeSolve) onlyTargetedSrc() bool {
	for _, src := range s.Src {
		if !strings.HasPrefix(src, srcGroup+":") && src != srcCrowd {
			return false
		}
	}
	return s.Scope == "web" && len(s.Src) > 0
}

// logTargetedArm writes a line of a challenge aimed at some clients of a vhost
// (the group challenge, the crowd challenge), throttled by its own limiter.
func logTargetedArm(lim *preLogLimiter, field string, ids []string, ip, host, uri, qs, cc string, asn uint32, tail string, now time.Time) {
	// spared and challenged are throttled apart: a client can turn from one
	// to the other
	client := field + "|" + ipkey.Client(ip) + "|" + cutUTF8(host, groupMaxHost)
	if ids = lim.fresh(client, ids, now); len(ids) == 0 || !lim.budget(now) {
		return
	}
	lim.record(client, ids, now)
	preLogLine("[challenge] " + field + "=" + strings.Join(ids, "+") + " ip=" + logToken(ip) + " host=" + logToken(host) +
		" path=" + LogURI(familyOf(uri, qs)) + " cc=" + logToken(orDash(cc)) + " asn=" + strconv.FormatUint(uint64(asn), 10) + tail)
}

// challengeGroupNotes: the group that recently challenged (ip, host), read by
// challengeSources only. The knobs of challengeRuleNotes; a larger cap, because
// losing one costs the client its retry (noteGroupChallenge).
var challengeGroupNotes = pairTTLStore[string]{
	m:          map[string]time.Time{},
	vals:       map[string]string{},
	ttl:        challengeV2MarkTTL,
	maxKeys:    50000,
	minRefresh: time.Minute,
	sweepEvery: time.Second,
	fullMsg:    "[challenge] group challenge note store full (%d) — new solves lose src=group:<id> and read as unsolicited until pressure drops",
}

// sortedIDs orders the ids, so equal matches always name the same first one
// (the snapshot is built from a map).
func sortedIDs(ids []string) []string {
	slices.Sort(ids)
	return ids
}
