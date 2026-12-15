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
// vhost would be). seg= on the solved and reject lines says what that arm
// would have done with this client:
//
//	seg=in       its ASN reads suspect (asn_rep.go: the node's own counts)
//	             and its browser does not put Greek first: challenged
//	seg=out_el   a suspect ASN, but Accept-Language starts with "el": spared
//	             (a reading of the browser, not of the country: GR/CY is
//	             never a criterion)
//	seg=out_asn  its ASN does not read suspect: spared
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
		return "out_asn"
	}
	if s.acceptLang == "el" || strings.HasPrefix(s.acceptLang, "el-") {
		return "out_el"
	}
	return "in"
}

// SegSuffix renders " seg=" when read.
func (s ChallengeSolve) SegSuffix() string {
	if s.Seg == "" {
		return ""
	}
	return " seg=" + s.Seg
}
