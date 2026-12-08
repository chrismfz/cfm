package webdetector

import (
	"math"
	"sort"
	"strconv"
	"strings"
)

// A window key keeps its own bin when it holds at least this share of the
// window's clients and this many clients: a concentrated farm on one new
// /24 or UA then reads as a shift instead of vanishing into a long tail's
// "other". Measured (docs/challenge-arming.md §5.3; 2 000 keys, Zipf 1.0, 400
// clients): a farm of 30 % on one new /24 reads 47 (it read 29 with no own
// bins), 10 % reads 34, while the people's median / p95 stays 26 / 28; 1 %
// raised the people's p95 to 30, and 3 % or 5 clients changed nothing.
const (
	shiftOwnBinMinShare   = 0.02
	shiftOwnBinMinClients = 3
)

// shift= on the vhost_features line (P6, 2026-12-08, SHADOW, scored by
// nothing): how far the window's crowd mix is from the vhost's own normal,
// per kind, the categorical part of P6 (docs/challenge-arming.md §6.5; cc_shift,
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
// and cc; ABUSE_SHADOW off, so no shadow UA map: ua) or whose normal is not ready (the per-kind
// effective weight, segNormalSnap.ready). shift=- under segNormalMinFeed
// clients or with no kind readable.
//
// The distributions: per kind, the window's shares p of its sampled clients
// (the same table as would_target; an unknown attribute is never a key)
// against the normal's shares q. Each key of the normal's reader view (its
// segNormalMaxKeys keys) is a bin, and so is each CONCENTRATED window key
// (shiftOwnBinMinShare and shiftOwnBinMinClients), with q its share in the
// normal's whole working set, 0 when the normal does not hold it. Every
// other window key is COLLAPSED into one "other" bin, compared with the
// normal's other mass (1 minus the bins' q); both other bins hold the
// clients with an unknown attribute too. Why: a people's crowd's long tail
// of /24s and UA strings then matches the normal's tail instead of reading
// as a shift, while a farm concentrated on a new key reads as one (without
// its own bin a 30 % farm on one new /24 hid in a long tail's "other",
// about half of the mass on both sides). Its limit: a farm spread thin over
// many keys (each under the own-bin bar, or each in the normal's tail)
// reads little shift; would_target's share and lift do not see it either.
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
//
// The bins: every key of the normal's reader view (Q), and every window key
// concentrated enough to stand alone (shiftOwnBinMinShare of the window and
// shiftOwnBinMinClients clients), whose q is its normal share from the whole
// working set (All: a people's key just outside the 48 is not read as new)
// or 0 when the normal does not hold it. Everything else is one "other" bin
// on each side, 1 minus the bins' mass, so both sides sum to 1. Keys are
// summed in sorted order (bit-stable rounding).
func shiftKind(t *segTable, norm segNormalSnap, k int) int {
	if t == nil || t.n <= 0 || !t.measured[k] || !norm.ready(k) {
		return -1
	}
	q, all := norm.Q[k], norm.All[k]
	n := float64(t.n)
	bins := make(map[string]float64, len(q)+8) // key -> its normal share
	for key, qv := range q {
		bins[key] = qv
	}
	for key, m := range t.members[k] {
		if _, ok := bins[key]; ok {
			continue
		}
		if len(m) >= shiftOwnBinMinClients && float64(len(m)) >= shiftOwnBinMinShare*n {
			bins[key] = all[key] // 0 when the normal does not hold it
		}
	}
	keys := make([]string, 0, len(bins))
	for key := range bins {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	ps := make([]float64, 0, len(keys)+1)
	qs := make([]float64, 0, len(keys)+1)
	sumP, sumQ := 0.0, 0.0
	for _, key := range keys {
		pv := float64(len(t.members[k][key])) / n
		ps = append(ps, pv)
		qs = append(qs, bins[key])
		sumP += pv
		sumQ += bins[key]
	}
	// Space-Saving can overstate a key's sum (abuse_shadow_vhost_target.go):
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
