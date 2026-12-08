package webdetector

import (
	"math"
	"strconv"
	"strings"
)

// shift= on the vhost_features line (P6, 2026-12-08, SHADOW, scored by
// nothing): how far the window's crowd mix is from the vhost's own normal,
// per kind, the categorical part of docs/vhost-auto-arm.md §8.1 (cc_shift,
// asn_shift, and the same for the /24s and the UAs). It reads the S0 normal
// (segNormals, abuse_shadow_vhost_target.go) and the S0 segment table, so
// the offline replay gets what the lines cannot rebuild: the lines carry
// only top keys, and the normal lives in memory.
//
//	shift=asn:<d>,net:<d>,ua:<d>,cc:<d>
//
// <d> is the Jensen-Shannon DISTANCE (the square root of the JS divergence
// in bits, so 0..1) x100, an integer: 0 = the normal's mix, 100 = nothing in
// common. "-" for a kind not measured in the window (no geo databases: asn
// and cc; no ipsUniqUA: ua) or whose normal is not ready (the per-kind
// effective weight, segNormalSnap.ready). shift=- under segNormalMinFeed
// clients or with no kind readable.
//
// The distributions: per kind, the window's shares p of its sampled clients
// (the same table as would_target; an unknown attribute is never a key)
// against the normal's reader view q (its segNormalMaxKeys keys). Window
// keys the normal's reader keys do not hold are COLLAPSED into one "other"
// bin, compared with the normal's other mass 1 - Σq; both other bins hold
// the clients with an unknown attribute too. Why: a people's crowd's long
// tail of /24s and UA strings then matches the normal's tail instead of
// reading as a shift, while a farm on new keys still moves mass into
// "other", above the normal's. Its limit: a farm spread over keys that each
// sit in the normal's tail reads little shift; such keys are what
// would_target names (by share and lift), not what this reads.
//
// Doctrine: a shift is a population reading. It reads no datacenter list
// and no country by name (TestWouldTarget_DoctrineSource covers this file),
// and nothing scores, arms or lifts on it.

// jsDistance is the Jensen-Shannon distance (log base 2) of two aligned
// distributions, each summing to 1: 0 when equal, 1 when disjoint.
func jsDistance(p, q []float64) float64 {
	d := 0.0
	for i := range p {
		m := (p[i] + q[i]) / 2
		if p[i] > 0 {
			d += 0.5 * p[i] * math.Log2(p[i]/m)
		}
		if q[i] > 0 {
			d += 0.5 * q[i] * math.Log2(q[i]/m)
		}
	}
	d = math.Max(0, math.Min(1, d))
	return math.Sqrt(d)
}

// shiftKind is one kind's distance ×100, -1 when it cannot be read.
func shiftKind(t *segTable, norm segNormalSnap, k int) int {
	if t == nil || t.n <= 0 || !t.measured[k] || !norm.ready(k) {
		return -1
	}
	q := norm.Q[k]
	n := float64(t.n)
	ps := make([]float64, 0, len(q)+1)
	qs := make([]float64, 0, len(q)+1)
	sumP, sumQ := 0.0, 0.0
	for key, qv := range q {
		pv := float64(len(t.members[k][key])) / n
		ps = append(ps, pv)
		qs = append(qs, qv)
		sumP += pv
		sumQ += qv
	}
	// Space-Saving can overstate a reader key's sum (abuse_shadow_vhost_target.go):
	// a view over 1 is scaled back to 1, its other mass 0.
	if sumQ > 1 {
		for i := range qs {
			qs[i] /= sumQ
		}
		sumQ = 1
	}
	ps = append(ps, math.Max(0, 1-sumP))
	qs = append(qs, math.Max(0, 1-sumQ))
	d := jsDistance(ps, qs)
	if !finite(d) {
		return -1
	}
	return int(math.Round(d * 100))
}

// shiftField renders " shift=asn:<d>,net:<d>,ua:<d>,cc:<d>" (" shift=-"
// under segNormalMinFeed clients or with no kind readable). norm must be
// the normal BEFORE this window fed it.
func shiftField(t *segTable, norm segNormalSnap) string {
	if t == nil || t.n < segNormalMinFeed {
		return " shift=-"
	}
	parts := make([]string, segKinds)
	read := false
	for k := 0; k < segKinds; k++ {
		d := shiftKind(t, norm, k)
		v := "-"
		if d >= 0 {
			v, read = strconv.Itoa(d), true
		}
		parts[k] = segKindNames[k] + ":" + v
	}
	if !read {
		return " shift=-"
	}
	return " shift=" + strings.Join(parts, ",")
}
