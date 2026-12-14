package webdetector

import (
	"fmt"
	"math"
	"math/rand"
	"sort"
	"strings"
	"testing"
	"time"
)

// The Jensen-Shannon distance: identical 0, disjoint 1, and a known small
// case: p = (1, 0) against q = (1/2, 1/2) has a divergence of
// 1.5 - 0.75*log2(3) (0.3113 bits), a distance of 0.5579.
func TestJSDistance(t *testing.T) {
	if d := jsDistance([]float64{0.2, 0.3, 0.5}, []float64{0.2, 0.3, 0.5}); d != 0 {
		t.Fatalf("identical: %v", d)
	}
	if d := jsDistance([]float64{1, 0}, []float64{0, 1}); math.Abs(d-1) > 1e-12 {
		t.Fatalf("disjoint: %v", d)
	}
	want := math.Sqrt(1.5 - 0.75*math.Log2(3))
	if d := jsDistance([]float64{1, 0}, []float64{0.5, 0.5}); math.Abs(d-want) > 1e-12 || int(math.Round(d*100)) != 56 {
		t.Fatalf("small case: %v, want %v", d, want)
	}
}

// shiftTable is one kind's table: count clients per key (keys "" are
// clients with an unknown attribute), the kind measured.
func shiftTable(kind int, counts map[string]int) *segTable {
	tb := &segTable{}
	for k := range tb.members {
		tb.members[k] = map[string][]int{}
	}
	tb.measured[kind] = true
	i := 0
	for key, c := range counts {
		for j := 0; j < c; j++ {
			if key != "" {
				tb.members[kind][key] = append(tb.members[kind][key], i)
			}
			i++
		}
	}
	tb.n, tb.all = i, i
	return tb
}

// Collapse to other: window keys the normal's reader keys do not hold go
// to one other bin, against the normal's other mass, unless they are
// concentrated (shiftOwnBinMinShare and shiftOwnBinMinClients): those keep
// their own bin.
func TestShiftKind_CollapseToOther(t *testing.T) {
	norm := mature(segNormalSnap{Runs: 100, Q: [segKinds]map[string]float64{segKindNet: {"a": 0.5, "b": 0.2}}})
	// The same mix, its 30 % tail on 60 keys the normal never kept: 0.
	tail := map[string]int{"a": 200, "b": 80}
	for i := 0; i < 60; i++ {
		tail[fmt.Sprintf("t%02d", i)] = 2
	}
	if d := shiftKind(shiftTable(segKindNet, tail), norm, segKindNet); d != 0 {
		t.Fatalf("a long tail like the normal's: %d", d)
	}
	// A new heavy key (80 %) pushing the known keys down: a high shift.
	if d := shiftKind(shiftTable(segKindNet, map[string]int{"new": 320, "a": 60, "b": 20}), norm, segKindNet); d < 60 {
		t.Fatalf("a new heavy key: %d", d)
	}
	// A new key taking only the tail's place (30 %, the known keys at their
	// share) keeps its own bin and reads too (it read 0 when collapsed).
	if d := shiftKind(shiftTable(segKindNet, map[string]int{"new": 120, "a": 200, "b": 80}), norm, segKindNet); d < 40 {
		t.Fatalf("a concentrated new key in the tail's place: %d", d)
	}
	// Under the own-bin bar (2 of 400 clients each): collapsed, no shift.
	spread := map[string]int{"a": 200, "b": 80}
	for i := 0; i < 60; i++ {
		spread[fmt.Sprintf("farm%02d", i)] = 2
	}
	if d := shiftKind(shiftTable(segKindNet, spread), norm, segKindNet); d != 0 {
		t.Fatalf("a farm spread thin: %d", d)
	}
	// Unknown attributes sit in the other bin on both sides.
	if d := shiftKind(shiftTable(segKindNet, map[string]int{"": 120, "a": 200, "b": 80}), norm, segKindNet); d != 0 {
		t.Fatalf("unknowns: %d", d)
	}
}

// A concentrated window key just outside the readers' 48 keys takes its
// normal share from the whole working set (All), so a people's key is not
// read as new; the bins sum to 1 on both sides. Bit-stable across map
// orders.
func TestShiftKind_OwnBinFromTheWorkingSet(t *testing.T) {
	norm := mature(segNormalSnap{Runs: 100, Q: [segKinds]map[string]float64{segKindNet: {"a": 0.5}}})
	norm.All[segKindNet] = map[string]float64{"a": 0.5, "b": 0.1}
	win := map[string]int{"a": 200, "b": 40}
	for i := 0; i < 80; i++ {
		win[fmt.Sprintf("t%02d", i)] = 2
	}
	tb := shiftTable(segKindNet, win)
	if d := shiftKind(tb, norm, segKindNet); d != 0 {
		t.Fatalf("a people's key outside the 48: %d", d)
	}
	norm.All[segKindNet] = map[string]float64{"a": 0.5}
	want := shiftKind(tb, norm, segKindNet)
	if want < 20 {
		t.Fatalf("the same key unknown to the normal: %d", want)
	}
	for i := 0; i < 50; i++ {
		if d := shiftKind(shiftTable(segKindNet, win), norm, segKindNet); d != want {
			t.Fatalf("not stable: %d then %d", want, d)
		}
	}
}

// zipfCum is the cumulative Zipf(s) distribution over k keys.
func zipfCum(k int, s float64) []float64 {
	w := make([]float64, k)
	tot := 0.0
	for i := range w {
		w[i] = 1 / math.Pow(float64(i+1), s)
		tot += w[i]
	}
	cum := make([]float64, k)
	acc := 0.0
	for i := range w {
		acc += w[i] / tot
		cum[i] = acc
	}
	return cum
}

// zipfTable draws n clients of one kind from cum (keys "k<i>"); the first
// farm clients go to farmKey, or one new key each when farmKey is "".
func zipfTable(r *rand.Rand, n int, cum []float64, kind, farm int, farmKey string) *segTable {
	tb := &segTable{n: n, all: n}
	for k := range tb.members {
		tb.members[k] = map[string][]int{}
	}
	tb.measured[kind] = true
	for i := 0; i < n; i++ {
		key := ""
		switch {
		case i < farm && farmKey != "":
			key = farmKey
		case i < farm:
			key = fmt.Sprintf("f%d", i)
		default:
			j := sort.SearchFloat64s(cum, r.Float64())
			if j >= len(cum) {
				j = len(cum) - 1
			}
			key = fmt.Sprintf("k%d", j)
		}
		tb.members[kind][key] = append(tb.members[kind][key], i)
	}
	return tb
}

// pctl is the q-th percentile of xs.
func pctl(xs []int, q int) int {
	ys := append([]int(nil), xs...)
	sort.Ints(ys)
	return ys[len(ys)*q/100]
}

// A long-tail kind (2 000 /24s, Zipf 1.0, the normal fed three days of
// 400-client runs): people read under a measured bound (median / p95 26 /
// 28 at 400 clients), a farm of 30 % on one new /24 reads clearly above
// their p95 (47), and 30 % spread over 120 new single keys stays low (the
// documented limit, 29 / 31).
func TestShift_LongTail(t *testing.T) {
	const kind = segKindNet
	cum := zipfCum(2000, 1.0)
	r := rand.New(rand.NewSource(7))
	s := newSegNormalStore()
	t0 := time.Unix(1_800_000_000, 0)
	for run := 0; run < 3*288; run++ {
		s.observe("v.gr", zipfTable(r, 400, cum, kind, 0, ""), t0.Add(time.Duration(run)*5*time.Minute))
	}
	sn := s.snapshot("v.gr")
	var people, one, spread []int
	for i := 0; i < 100; i++ {
		people = append(people, shiftKind(zipfTable(r, 400, cum, kind, 0, ""), sn, kind))
		one = append(one, shiftKind(zipfTable(r, 400, cum, kind, 120, "farm"), sn, kind))
		spread = append(spread, shiftKind(zipfTable(r, 400, cum, kind, 120, ""), sn, kind))
	}
	// Seeds 1-8 read the people's p95 at 27-31 and the farm's minimum at
	// 46-47 (review, 2026-12-08): the bound keeps that spread's margin.
	p95 := pctl(people, 95)
	if p95 > 33 {
		t.Fatalf("people's p95 %d (median %d)", p95, pctl(people, 50))
	}
	if lo := pctl(one, 0); lo < p95+10 {
		t.Fatalf("a 30 %% farm on one new /24: min %d against the people's p95 %d", lo, p95)
	}
	if m := pctl(spread, 50); m > 33 {
		t.Fatalf("30 %% over 120 new single keys: median %d", m)
	}
}

// Per kind "-": not measured in the window, or its normal not ready; and
// shift=- under segNormalMinFeed clients or with nothing readable.
func TestShiftField_DashAndFormat(t *testing.T) {
	norm := mature(segNormalSnap{Runs: 100, Q: [segKinds]map[string]float64{
		segKindASN: {"AS1": 1}, segKindNet: {"10.0.0.0/24": 1}, segKindUA: {"x": 1}}})
	norm.W[segKindUA] = segNormalReadyWeight - 1 // the UA kind not ready
	tb := shiftTable(segKindNet, map[string]int{"10.0.0.0/24": 30})
	tb.measured[segKindASN], tb.measured[segKindUA] = true, true
	for i := 0; i < 30; i++ {
		tb.members[segKindASN]["AS2"] = append(tb.members[segKindASN]["AS2"], i)
		tb.members[segKindUA]["x"] = append(tb.members[segKindUA]["x"], i)
	}
	// asn: disjoint, 100; net: identical, 0; ua: not ready; cc: not measured.
	if got := shiftField(tb, norm); got != " shift=asn:100,net:0,ua:-,cc:-" {
		t.Fatalf("field %q", got)
	}
	if got := shiftField(shiftTable(segKindNet, map[string]int{"10.0.0.0/24": segNormalMinFeed - 1}), norm); got != " shift=-" {
		t.Fatalf("under %d clients: %q", segNormalMinFeed, got)
	}
	if got := shiftField(tb, segNormalSnap{}); got != " shift=-" {
		t.Fatalf("no normal: %q", got)
	}
	if got := shiftField(nil, norm); got != " shift=-" {
		t.Fatalf("no table: %q", got)
	}
}

// The farm shape (www.ekalogeropoulos.gr: 96 % AS55967) reads a high ASN
// shift against a people's normal, and people drawn from their own normal
// a low one, falling with the sample (measured, 200 windows each, seed 7:
// asn median 18 / p95 33 at 20 clients, 8 / 14 at 100, 4 / 6 at 400).
func TestShift_FarmAgainstPeople(t *testing.T) {
	s := newSegNormalStore()
	r := rand.New(rand.NewSource(7))
	t0 := time.Unix(1_800_000_000, 0)
	for i := 0; i < 300; i++ {
		v, lk := segShort(peopleCrowd(r, 200))
		s.observe("p.gr", segTableFrom(v, lk), t0.Add(time.Duration(i)*5*time.Minute))
	}
	sn := s.snapshot("p.gr")
	worst := map[int]int{}
	for _, n := range []int{100, 400} {
		for trial := 0; trial < 50; trial++ {
			v, lk := segShort(peopleCrowd(r, n))
			if d := shiftKind(segTableFrom(v, lk), sn, segKindASN); d > worst[n] {
				worst[n] = d
			}
		}
	}
	if worst[100] > 20 || worst[400] > 10 {
		t.Fatalf("people's asn shift: %v", worst)
	}
	var cs []tClient
	for i := 0; i < 384; i++ {
		cs = append(cs, tClient{ip: ipN("180.76", i), asn: 55967, cc: "CN"})
	}
	cs = append(cs, peopleCrowd(r, 16)...)
	v, lk := segShort(cs)
	f := shiftField(segTableFrom(v, lk), sn)
	var asn, cc int
	if _, err := fmt.Sscanf(f, " shift=asn:%d,", &asn); err != nil || asn < 80 {
		t.Fatalf("farm: %s", f)
	}
	if i := strings.Index(f, ",cc:"); i < 0 {
		t.Fatalf("farm: %s", f)
	} else if _, err := fmt.Sscanf(f[i:], ",cc:%d", &cc); err != nil || cc < 80 {
		t.Fatalf("farm cc: %s", f)
	}
}

// On the line: shift= is appended after anomaly= (today the last field),
// read against the normal BEFORE the window feeds it. The normal holds
// another crowd (one /24, one UA); the window's crowd is disjoint, so it reads 100 on both kinds only when
// read first (once fed, its own keys are in the normal), and the run then
// feeds the normal.
func TestShift_OnTheLineBeforeObserve(t *testing.T) {
	resetVhostFeaturesForTest()
	t.Cleanup(resetVhostFeaturesForTest)
	segNormals.reset()
	t.Cleanup(segNormals.reset)
	var fl []string
	of := vhostFeaturesLog
	vhostFeaturesLog = func(l string) { fl = append(fl, l) }
	t.Cleanup(func() { vhostFeaturesLog = of })
	now := time.Now()
	const host = "shift.example.gr"
	ts := float64(now.Unix())
	ing := func(e *Engine, ip, ua string, i int) {
		e.ingest(LogRec{TS: ts + float64(i)*0.01, IP: ip, Host: host, Method: "get", URI: "/", Proto: "http/2.0", UA: ua, Status: 200}, "raw")
	}
	cfg := Config{Every: 5 * time.Second, Window: 2 * time.Minute, AbuseShadow: true}
	// The normal: another crowd, 13 runs (a ready weight once decayed).
	other := NewEngine(cfg)
	for i := 0; i < 30; i++ {
		ing(other, fmt.Sprintf("10.200.0.%d", i+1), "mozilla/5.0 people", i)
	}
	tbOther := segTableFrom(other.vhostProfileShortTarget(host), nil)
	for i := 0; i < 13; i++ {
		segNormals.observe(host, tbOther, now.Add(time.Duration(i-13)*5*time.Minute))
	}
	e := NewEngine(cfg)
	for i := 0; i < 30; i++ {
		ing(e, ipN("10.7", i*251), "mozilla/5.0 farm", i)
	}
	e.longwin.Tick(now, map[string]MiniMetrics{host: {RPSTotal: 1, UniqueIPs: 30}})
	e.emitAbuseShadowVhostFeatures(now)
	if len(fl) != 1 || !strings.HasSuffix(fl[0], " anomaly=- shift=asn:-,net:100,ua:100,cc:- vol_z=- vol_n=- vol_med=- vol_days=0 ref_ext=- conn_new=- tls_rs=- noreuse=- relay=- syn_mis=- ja4n_top=- ch_miss=- sf_miss=- ck_none=- px_ch_miss=- px_sf_miss=- px_ck_none=- rtt_cc=- rtt_odd=- ho_div=- ho_mix=-") {
		t.Fatalf("line: %v", fl)
	}
	if strings.Count(fl[0], " shift=") != 1 {
		t.Fatalf("shift= twice: %s", fl[0])
	}
	if got := segNormals.snapshot(host).Runs; got != 14 {
		t.Fatalf("the run did not feed the normal after the reading: runs %d", got)
	}
	// Read after the feed, the same window is no longer disjoint.
	if f := shiftField(segTableFrom(e.vhostProfileShortTarget(host), nil), segNormals.snapshot(host)); f == " shift=asn:-,net:100,ua:100,cc:-" {
		t.Fatalf("a normal holding the window still reads disjoint: %s", f)
	}
}

// The per-row cost of shift= without the geo reads (which an enricher adds,
// memoised per address): the table over 400 of 1000 clients, the snapshot
// and the field.
func BenchmarkShiftRow(b *testing.B) {
	s := newSegNormalStore()
	r := rand.New(rand.NewSource(7))
	t0 := time.Unix(1_800_000_000, 0)
	for i := 0; i < 50; i++ {
		v, lk := segShort(peopleCrowd(r, 400))
		s.observe("p.gr", segTableFrom(v, lk), t0.Add(time.Duration(i)*5*time.Minute))
	}
	v, lk := segShort(peopleCrowd(r, 1000))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		v.keys = nil
		_ = shiftField(segTableFrom(v, lk), s.snapshot("p.gr"))
	}
}
