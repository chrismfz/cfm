package webdetector

import (
	"strings"
	"time"
)

// seg= (2026-12-15, SHADOW: scored by nothing; docs/challenge-arming.md P10).
//
// Under an automatic vhost arm (grain vhost, v2_via=auto:…) the whole vhost
// is challenged. The narrower arm P10 proposes challenges, while the vhost is
// armed anyway, only the clients of a suspect ASN that do not ask for Greek
// (narrowing, never widening: a segment is challenged only where the whole
// vhost would be). seg= on the solved, reject and v2_confirm (ask) lines
// says what that arm would have done with this client (on the ask line
// since 2026-12-21: an ask nobody clicks is farm the read must count):
//
//	seg=in       its ASN reads suspect (asn_rep.go: the node's own counts)
//	             and its browser does not put Greek first: challenged
//	seg=out_el   a suspect ASN, but Accept-Language starts with "el": spared
//	             (a reading of the browser, not of the country: GR/CY is
//	             never a criterion)
//	seg=out_asn  its ASN reads clean (asn_rep.go: 5+ people with strong
//	             input, fewer farm than such people): spared, as the segment arm spares it
//	seg=out_new  neither suspect nor clean (no count, a thin or a mixed
//	             one): the segment arm challenges it (an unknown never
//	             spares); since 2026-12-19, out_asn before
//
// Absent: not an automatic vhost arm, not web scope, or no ASN. The read
// joins it to the outcome: how many people (solved with input) an ASN arm
// would spare, how much farm (rejected) it would let through.

// segReading is seg= for a solve.
func (s *ChallengeSolve) segReading(now time.Time) string {
	if s.Scope != "web" || s.V2Grain != v2GrainVhost || !strings.HasPrefix(s.V2Via, "auto:") || s.ASN == 0 {
		return ""
	}
	sus, known := asnRep.suspect(s.ASN, now)
	if !known || !sus {
		if asnRep.clean(s.ASN, now) {
			return "out_asn"
		}
		return "out_new"
	}
	if s.acceptLang == "el" || strings.HasPrefix(s.acceptLang, "el-") {
		return "out_el"
	}
	return "in"
}

// readSeg sets seg= and, next to it, fleet_clean= (fleet_clean.go).
func (s *ChallengeSolve) readSeg(now time.Time) {
	s.Seg = s.segReading(now)
	s.FleetClean = s.fleetCleanReading(now)
}

// SegSuffix renders " seg=" and " fleet_clean=" when read.
func (s ChallengeSolve) SegSuffix() string {
	if s.Seg == "" {
		return ""
	}
	out := " seg=" + s.Seg
	if s.FleetClean != "" {
		out += " fleet_clean=" + s.FleetClean
	}
	return out
}
