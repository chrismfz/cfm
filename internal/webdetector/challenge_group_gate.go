package webdetector

import (
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"cfm/internal/ipkey"
)

// The group challenge (G3, 2026-12-23; docs/challenge-arming.md §4.4),
// CHALLENGE_GROUP_ARM, default OFF: a client is challenged at its first
// request, on ANY vhost, armed or not, when
//   - it matches a live reject group's pre-challenge key (tls_fp, device,
//     host, path family: challenge_groups_shadow.go),
//   - that group's own rejects carry a stack tell the client shows, and
//   - the client shows BOTH stack tells: a relayed connection (relay) and a
//     SYN that is not its UA's OS (SYN mismatch).
//
// Challenge only, never a block or a ban: a group is a population.
//
// The read it rests on (2026-12-22, 6 nodes, the would_group_pre_stack
// matches): with both tells 10,048 farm clients and 2 people met a challenge,
// and 33,252 clients met none, 1 of them a browsing GR/CY visitor (a VPN).
// One tell alone holds the visitors: 95 of the 96. So one tell never
// challenges, and it is not a knob.
//
// It acts as a vhost challenge for that one client (the decision's
// vhost_action), so everything that lifts a vhost challenge lifts it: the
// host bypass, a solve, a machine endpoint, a verified crawler, an
// Access-Control entry, the exclude file. Two differ, on purpose: the segment
// arm (CHALLENGE_VHOST_SEGMENT) never spares it (a clean ASN says nothing
// about a client that matches a farm twice), and the crawler-file lift is for
// a vhost arm only. A vhost in the Challenge excludes is never challenged by
// it.
//
// Left out, so no challenge: Google's own network (AS15169). Chrome fetches a
// search result ahead through Google's prefetch proxy
// (*.fetch.tunnel.googlezip.net), a relay by design that shows both tells
// with a real searcher behind it. By ASN and not by PTR, because the PTR of a
// new address is not known at its first request. A client with no ASN (no geo
// database) is left out too: it could be that proxy.
//
// It needs CHALLENGE_GROUP_SHADOW and the edge's fp= / rtt= / tcp=
// (FP_POLICY on, a cfm-edge that reports them); without them no reading is
// known and nothing is challenged. The rung is the solve's own (the all
// grain, CHALLENGE_V2_ALL) and G2 asks a pass under the group's key.
//
// Lines, on the challenges log, each group once per client and vhost per
// 10 minutes,
// 600 a minute node-wide (the rest of both counted, group_challenge_suppressed=):
//
//	[challenge] group_challenge=<ids> ip= host= path= asn=
//	[challenge] group_spared=<ids> ip= host= path= asn= why=google|no_asn|vhost_excluded
//
// A client another exemption lifts writes neither. The outcome is the solve /
// reject line's src=group:<id> (the first of the ids).

var groupArmOn atomic.Bool

// ConfigureChallengeGroupArm applies CHALLENGE_GROUP_ARM (every reload;
// default off).
func ConfigureChallengeGroupArm(on bool) { groupArmOn.Store(on) }

// asnGoogle is Google's own network, not its cloud customers' (AS396982).
const asnGoogle = 15169

var groupArmLog = newPreLogLimiter("group_challenge")

// groupArmMatch is the ids the group challenge covers this client under, nil
// when it does not. ids are the groups noteGroupPreStack matched with both
// tells.
func (b *NginxBridge) groupArmMatch(ids []string, ip, host, uri, qs string, asn uint32, now time.Time) []string {
	why := ""
	switch {
	case asn == asnGoogle:
		why = "google"
	case asn == 0:
		why = "no_asn"
	case b.HostChallengeExcluded != nil && b.HostChallengeExcluded(host):
		why = "vhost_excluded"
	default:
		return ids
	}
	logGroupArm("group_spared", ids, ip, host, uri, qs, asn, " why="+why, now)
	return nil
}

// noteGroupChallenge records that the group challenge covers this request:
// the line, and the note that names it in src= at verify (without it the
// solve of an unarmed vhost would read as unsolicited).
func noteGroupChallenge(ids []string, ip, host, uri, qs string, asn uint32, now time.Time) {
	challengeGroupNotes.put(challengeV2MarkKey(ip, host), ids[0], now)
	logGroupArm("group_challenge", ids, ip, host, uri, qs, asn, "", now)
}

func logGroupArm(field string, ids []string, ip, host, uri, qs string, asn uint32, tail string, now time.Time) {
	// spared and challenged are throttled apart: a client can turn from one
	// to the other
	client := field + "|" + ipkey.Client(ip) + "|" + cutUTF8(host, groupMaxHost)
	if ids = groupArmLog.fresh(client, ids, now); len(ids) == 0 || !groupArmLog.budget(now) {
		return
	}
	groupArmLog.record(client, ids, now)
	preLogLine("[challenge] " + field + "=" + strings.Join(ids, "+") + " ip=" + logToken(ip) + " host=" + logToken(host) +
		" path=" + LogURI(familyOf(uri, qs)) + " asn=" + strconv.FormatUint(uint64(asn), 10) + tail)
}

// challengeGroupNotes: the group that recently challenged (ip, host), read by
// challengeSources only. The same knobs as challengeRuleNotes, its own cap.
var challengeGroupNotes = pairTTLStore[string]{
	m:          map[string]time.Time{},
	vals:       map[string]string{},
	ttl:        challengeV2MarkTTL,
	maxKeys:    challengeV2MarkMaxKeys,
	minRefresh: time.Minute,
	sweepEvery: time.Second,
	fullMsg:    "[challenge] group challenge note store full (%d) — new solves lose src=group:<id> until pressure drops",
}

// sortedIDs orders the ids, so equal matches always name the same first one
// (the snapshot is built from a map).
func sortedIDs(ids []string) []string {
	slices.Sort(ids)
	return ids
}
