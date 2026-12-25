package webdetector

import (
	"sync/atomic"
	"time"
)

// The fleet's clean ASNs (P10, 2026-12-25, SHADOW; docs/challenge-arming.md
// §6.6). The segment arm (vhost_segment.go) spares a client only when THIS
// node has seen enough people of its ASN, so a small Greek network, or a node
// with few challenges, still challenges people. cfm-web holds the counts of
// every node and serves the ASNs that read clean over all of them (`clean` in
// GET /api/asn-reputation/fetch: 10+ people, farm at most half as many, seen
// on 3+ nodes, no node with most of them). The agent pulls that list; here it
// only answers what it would have added:
//
//	fleet_clean=<1|0>  on the solved, reject and ask lines, next to seg=:
//	                   the client's ASN is on the list
//	seg_fleet=<n>[+]|- on arm_outcome: the distinct clients of the arm the
//	                   node challenged with no word of its own on their ASN
//	                   (seg=out_new) and the list would spare. "+" = the list
//	                   was there for part of the arm only
//
// Nothing decides from it. Absent / "-" is not reported: no list pulled yet,
// one built more than fleetCleanMaxAge ago, or a cfm-web that sends none; never "not
// clean". A list is replaced whole by the next good answer, a failed pull
// keeps the last one until it is too old. An ASN is a population: the list can
// only ever narrow a vhost-wide challenge.

// fleetCleanMaxAge is how long ago cfm-web may have built the list (it builds
// none while no node's evidence is current). fleetCleanMaxSkew: how far ahead
// of this clock the build time may be.
const (
	fleetCleanMaxAge  = 24 * time.Hour
	fleetCleanMaxSkew = time.Hour
)

type fleetCleanList struct {
	asns    map[uint]struct{}
	builtAt time.Time
}

var fleetClean atomic.Pointer[fleetCleanList]

// SetFleetCleanASNs replaces the list (the agent's pull, cmd/cfm).
func SetFleetCleanASNs(asns []uint, builtAt time.Time) {
	l := &fleetCleanList{asns: make(map[uint]struct{}, len(asns)), builtAt: builtAt}
	for _, a := range asns {
		if a != 0 {
			l.asns[a] = struct{}{}
		}
	}
	fleetClean.Store(l)
}

func (l *fleetCleanList) usable(now time.Time) bool {
	if l == nil {
		return false
	}
	age := now.Sub(l.builtAt)
	return age <= fleetCleanMaxAge && age >= -fleetCleanMaxSkew
}

// fleetListUsable reports a list this node can read now.
func fleetListUsable(now time.Time) bool { return fleetClean.Load().usable(now) }

// fleetReadsClean reports whether asn is on the fleet's clean list; known
// false with no ASN or no usable list.
func fleetReadsClean(asn uint, now time.Time) (clean, known bool) {
	l := fleetClean.Load()
	if asn == 0 || !l.usable(now) {
		return false, false
	}
	_, ok := l.asns[asn]
	return ok, true
}

// fleetWouldSpare reports a client of asn that the fleet's list would spare and
// this node has no word on (seg=out_new): its own clean reading spares already,
// and its own suspect reading stands against the list.
func fleetWouldSpare(asn uint, now time.Time) bool {
	clean, _ := fleetReadsClean(asn, now)
	if !clean || asnRep.clean(asn, now) {
		return false
	}
	suspect, known := asnRep.suspect(asn, now)
	return known && !suspect
}

// fleetCleanReading is fleet_clean= for a verify that carries seg=.
func (s *ChallengeSolve) fleetCleanReading(now time.Time) string {
	clean, known := fleetReadsClean(s.ASN, now)
	switch {
	case s.Seg == "" || !known:
		return ""
	case clean:
		return "1"
	}
	return "0"
}
