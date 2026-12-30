package webdetector

import (
	"sync/atomic"
	"time"
)

// The segment arm (P10, 2026-12-19; docs/challenge-arming.md §6.6),
// CHALLENGE_VHOST_SEGMENT, default on since 2026-12-30.
// Under an AUTOMATIC vhost arm, the
// edge's vhost challenge is lifted only for the clients whose ASN the node's
// own outcomes read as clean (asn_rep.go: 5+ people, solved with strong
// input, and fewer farm than such people in the window); every other client (a suspect ASN,
// an ASN with no or thin counts, a mixed one, no ASN) is challenged as
// before. An unknown never spares, and the clients it challenges keep
// feeding the counts it reads. The
// per-IP challenges, the WAF, the traffic rules and every block are
// untouched: it only ever lifts the vhost-wide challenge (narrowing, never
// widening).
//
// The read it rests on (12-15 → 12-19, 8 nodes, the seg= shadow on the
// verifies under automatic vhost arms): the suspect segment held 13,302
// farm clients and 39 people (solved with input); outside it 3,072 farm and
// 4,116 people. So 81 % of the farm at 0.9 % of the people. Under the clean
// rule below the farm of ASNs with no or thin evidence is challenged too, so
// the leak is at most that 19 % and the people cost at least that 0.9 %; the
// seg=out_new read after the deploy gives the real split.
//
// Kept to the automatic arm (the entry's reason suspicious_vhost /
// uniqpaths_short, and the engine's state: no manual arm, no CHALLENGE_VHOST
// entry, not under attack: crawlerFileLiftOK), so an operator's arm always
// challenges everyone. The shadow's Greek-first carve-out
// (seg=out_el) is not applied here: the edge does not send Accept-Language
// on a decision, and the read found 3 people and no farm in it, so those
// clients are challenged as the whole-vhost arm would.
//
// A spared client is counted on the arm's outcome (seg_spared=, distinct
// clients), so the cost and the leak read on arm_outcome.

var armSegmentOn atomic.Bool

// ConfigureChallengeVhostSegment applies CHALLENGE_VHOST_SEGMENT (every
// reload; the key's default is on, webdetector_register.go).
func ConfigureChallengeVhostSegment(on bool) { armSegmentOn.Store(on) }

// segmentSpares reports whether the segment arm lifts the vhost challenge for
// a client of asn: the switch on and the ASN clean.
func segmentSpares(asn uint, now time.Time) bool {
	return armSegmentOn.Load() && asn != 0 && asnRep.clean(asn, now)
}
