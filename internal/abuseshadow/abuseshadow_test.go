package abuseshadow

import "testing"

// Verbatim shadow-log line shapes as emitted by logging.LogfABUSESHADOW
// (internal/webdetector/abuse_shadow.go), timestamp-prefixed.
const (
	lineOutlier1  = `2026-08-21 12:00:00 [abuse-shadow] signal=rate_outlier host=www.e-vafeiadis.gr ip=37.6.1.149 rps=0.517 median_rps=0.008 ratio=62.0 skew=62.0 reqs=62 asn=25472 cc=GR provider=- good_bot=- verdict=would_challenge`
	lineOutlier2  = `2026-08-21 12:00:30 [abuse-shadow] signal=rate_outlier host=www.e-vafeiadis.gr ip=37.6.1.149 rps=0.600 median_rps=0.008 ratio=72.0 skew=70.0 reqs=72 asn=25472 cc=GR provider=- good_bot=- verdict=would_challenge`
	lineDCOutlier = `2026-08-21 12:01:00 [abuse-shadow] signal=rate_outlier host=shop.example.gr ip=1.2.3.4 rps=2.0 median_rps=0.05 ratio=40.0 skew=30.0 reqs=240 asn=16509 cc=US provider=amazon-aws good_bot=- verdict=would_challenge`
	lineGoodbot   = `2026-08-21 12:02:00 [abuse-shadow] signal=rate_outlier host=shop.example.gr ip=66.249.73.237 rps=1.0 median_rps=0.05 ratio=20.0 skew=25.0 reqs=120 asn=15169 cc=US provider=google good_bot=googlebot verdict=exempt_goodbot`
	lineNoise     = `2026-08-21 12:03:00 [challenge][vhost] action=auto_on host=x`

	// Per-vhost signal lines (facet/cost/dc). Verbatim shapes from
	// abuse_shadow_facet.go / _cost.go / _dcfrac.go — no ip= field, verdict=would_shadow.
	lineFacet1 = `2026-08-21 12:04:00 [abuse-shadow] signal=facet_expansion host=shop.example.gr urls=805 paths=12 expansion=67.1 repeat=1.05 reqs=830 verdict=would_shadow`
	lineFacet2 = `2026-08-21 12:04:30 [abuse-shadow] signal=facet_expansion host=shop.example.gr urls=910 paths=13 expansion=70.5 repeat=1.08 reqs=940 verdict=would_shadow`
	lineCost1  = `2026-08-21 12:05:00 [abuse-shadow] signal=cost_pressure host=slow.example.gr rps5xx=1.200 frac5xx=0.450 rt_avg=2.100 reqs=300 fails=135 verdict=would_shadow`
	lineCost2  = `2026-08-21 12:05:30 [abuse-shadow] signal=cost_pressure host=slow.example.gr rps5xx=1.500 frac5xx=0.600 rt_avg=2.400 reqs=350 fails=210 verdict=would_shadow`
	lineDC1    = `2026-08-21 12:06:00 [abuse-shadow] signal=dc_fraction host=dc.example.gr dc_frac=0.900 dc_reqs=540 dc_ips=18 total_reqs=600 total_ips=20 verdict=would_shadow`
	lineDC2    = `2026-08-21 12:06:30 [abuse-shadow] signal=dc_fraction host=dc.example.gr dc_frac=0.950 dc_reqs=570 dc_ips=19 total_reqs=600 total_ips=20 verdict=would_shadow`

	// dc_fraction ALSO emits two verdict-less OPERATIONAL lines to the same log.
	// They must NOT be counted (they carry no decision): the verified_crawler note
	// even parses a malformed ip=…) with a trailing paren.
	lineDCVerified = `2026-08-21 12:07:00 [abuse-shadow] signal=dc_fraction verified_crawler="googlebot.com" excluded_from_datacenter_count (per-IP FCrDNS; e.g. ip=66.249.73.237)`
	lineDCDeferred = `2026-08-21 12:07:30 [abuse-shadow] signal=dc_fraction deferred_vhosts=4 reason=ip_enrich_budget`

	// Per-IP challenge_score lines. Verbatim shape from emitChallengeScoreShadow
	// (internal/webdetector/challenge_score.go): host-less, own verdict space
	// (would_harden/would_deny), fp="-" when no X-CFM-TLS stamp; plus the store-cap
	// NOTE line (note=store_cap_reached, dropped=N, verdict=would_shadow).
	lineCS_deny1 = `2026-08-21 12:08:00 [abuse-shadow] signal=challenge_score ip=203.0.113.10 fp=c28caa00 score=618.2 solves=40 fast=2 uaimp=0 farm=5 farmfp=30 verdict=would_deny`
	lineCS_deny2 = `2026-08-21 12:08:30 [abuse-shadow] signal=challenge_score ip=203.0.113.10 fp=c28caa00 score=120.0 solves=41 fast=2 uaimp=0 farm=5 farmfp=31 verdict=would_deny`
	lineCS_hard1 = `2026-08-21 12:09:00 [abuse-shadow] signal=challenge_score ip=203.0.113.11 fp=c28caa00 score=55.0 solves=3 fast=0 uaimp=0 farm=0 farmfp=1 verdict=would_harden`
	lineCS_hard2 = `2026-08-21 12:09:30 [abuse-shadow] signal=challenge_score ip=203.0.113.12 fp=- score=52.0 solves=2 fast=0 uaimp=1 farm=0 farmfp=0 verdict=would_harden`
	lineCS_note  = `2026-08-21 12:10:00 [abuse-shadow] signal=challenge_score note=store_cap_reached cap=10000 dropped=7 verdict=would_shadow`
)

func TestParse(t *testing.T) {
	e, ok := Parse(lineOutlier1)
	if !ok {
		t.Fatalf("expected a parsed entry")
	}
	if e.Host != "www.e-vafeiadis.gr" || e.IP != "37.6.1.149" || e.Reqs != 62 ||
		e.ASN != 25472 || e.Verdict != "would_challenge" || e.Ratio != 62.0 {
		t.Errorf("bad parse: %+v", e)
	}
	if e.Provider != "" || e.GoodBot != "" { // "-" normalizes to empty
		t.Errorf("dash should normalize to empty: provider=%q good_bot=%q", e.Provider, e.GoodBot)
	}
	if e.CC != "GR" {
		t.Errorf("cc = %q, want GR", e.CC)
	}

	dc, _ := Parse(lineDCOutlier)
	if dc.Provider != "amazon-aws" {
		t.Errorf("provider = %q, want amazon-aws", dc.Provider)
	}
	gb, _ := Parse(lineGoodbot)
	if gb.GoodBot != "googlebot" || gb.Verdict != "exempt_goodbot" {
		t.Errorf("good-bot parse: %+v", gb)
	}

	// A non-shadow line is rejected.
	if _, ok := Parse(lineNoise); ok {
		t.Errorf("non-shadow line must not parse")
	}
	if _, ok := Parse(""); ok {
		t.Errorf("empty line must not parse")
	}
}

func TestSummarize(t *testing.T) {
	s := Summarize([]string{lineOutlier1, lineOutlier2, lineDCOutlier, lineGoodbot, lineNoise})

	if s.Total != 4 { // noise line excluded
		t.Fatalf("total = %d, want 4", s.Total)
	}
	if s.WouldChallenge != 3 || s.ExemptGoodbot != 1 {
		t.Errorf("verdicts: would=%d exempt=%d, want 3/1", s.WouldChallenge, s.ExemptGoodbot)
	}
	if s.UniqueHosts != 2 { // e-vafeiadis + shop.example
		t.Errorf("unique_hosts = %d, want 2", s.UniqueHosts)
	}
	if s.UniqueIPs != 3 { // 37.6.1.149, 1.2.3.4, 66.249.73.237
		t.Errorf("unique_ips = %d, want 3", s.UniqueIPs)
	}

	// The strongest would_challenge outlier ranks first (ratio 72 from the two
	// e-vafeiadis lines collapsed into one entity with hits=2).
	if len(s.TopWouldBlock) == 0 {
		t.Fatalf("no top would_challenge entities")
	}
	top := s.TopWouldBlock[0]
	if top.IP != "37.6.1.149" || top.Hits != 2 || top.MaxRatio != 72.0 || top.MaxReqs != 72 {
		t.Errorf("top entity = %+v, want ip 37.6.1.149 hits2 ratio72 reqs72", top)
	}

	// Provider split counts the datacenter would_challenge (amazon-aws), NOT the
	// exempted googlebot (that's an exemption, not a would_challenge).
	if len(s.ByProvider) != 1 || s.ByProvider[0].Key != "amazon-aws" || s.ByProvider[0].Count != 1 {
		t.Errorf("by_provider = %+v, want [{amazon-aws,1}]", s.ByProvider)
	}
	if len(s.ByGoodbot) != 1 || s.ByGoodbot[0].Key != "googlebot" {
		t.Errorf("by_good_bot = %+v, want [{googlebot,1}]", s.ByGoodbot)
	}

	// Country split counts would_challenge only: GR twice (the two e-vafeiadis
	// lines) and US once (the amazon-aws DC). The exempted googlebot (US) is an
	// exemption, not a would_challenge, so it must NOT appear.
	if len(s.ByCountry) != 2 {
		t.Fatalf("by_country = %+v, want 2 entries (GR, US)", s.ByCountry)
	}
	if s.ByCountry[0].Key != "GR" || s.ByCountry[0].Count != 2 {
		t.Errorf("by_country[0] = %+v, want {GR,2}", s.ByCountry[0])
	}
	if s.ByCountry[1].Key != "US" || s.ByCountry[1].Count != 1 {
		t.Errorf("by_country[1] = %+v, want {US,1}", s.ByCountry[1])
	}
	if top.CC != "GR" {
		t.Errorf("top entity cc = %q, want GR", top.CC)
	}
}

// TestParsePerSignal locks the per-vhost signal line shapes: the facet/cost/dc
// keys parse and the ip/ratio/provider keys stay zero (these lines carry none).
func TestParsePerSignal(t *testing.T) {
	f, ok := Parse(lineFacet1)
	if !ok || f.Signal != "facet_expansion" {
		t.Fatalf("facet parse: %+v ok=%v", f, ok)
	}
	if f.Urls != 805 || f.Paths != 12 || f.Expansion != 67.1 || f.Reqs != 830 || f.Verdict != "would_shadow" {
		t.Errorf("facet fields = %+v, want urls805 paths12 expansion67.1 reqs830 would_shadow", f)
	}
	if f.IP != "" || f.Ratio != 0 || f.Provider != "" {
		t.Errorf("facet line must not carry ip/ratio/provider: %+v", f)
	}

	c, _ := Parse(lineCost1)
	if c.Signal != "cost_pressure" || c.Frac5xx != 0.450 || c.Reqs != 300 {
		t.Errorf("cost fields = %+v, want cost_pressure frac5xx0.45 reqs300", c)
	}

	d, _ := Parse(lineDC1)
	if d.Signal != "dc_fraction" || d.DCFrac != 0.900 || d.DCReqs != 540 || d.DCIPs != 18 {
		t.Errorf("dc fields = %+v, want dc_fraction dc_frac0.9 dc_reqs540 dc_ips18", d)
	}
}

// TestSummarizePerSignal locks the per-vhost top lists: each signal groups by
// host and keeps the PEAK metric across the window's firings (two lines each,
// the second stronger).
func TestSummarizePerSignal(t *testing.T) {
	s := Summarize([]string{
		lineFacet1, lineFacet2, lineCost1, lineCost2, lineDC1, lineDC2, lineNoise,
	})

	// would_shadow lines still parse (Total) but are neither would_challenge nor
	// exempt_goodbot, so those counters stay zero.
	if s.Total != 6 {
		t.Fatalf("total = %d, want 6", s.Total)
	}
	if s.WouldChallenge != 0 || s.ExemptGoodbot != 0 {
		t.Errorf("would_shadow lines must not count as challenge/exempt: would=%d exempt=%d", s.WouldChallenge, s.ExemptGoodbot)
	}
	if s.UniqueIPs != 0 {
		t.Errorf("per-signal lines carry no ip=, unique_ips = %d, want 0", s.UniqueIPs)
	}

	if len(s.TopFacet) != 1 {
		t.Fatalf("top_facet = %+v, want 1 host", s.TopFacet)
	}
	if f := s.TopFacet[0]; f.Host != "shop.example.gr" || f.Hits != 2 || f.Expansion != 70.5 || f.Urls != 910 {
		t.Errorf("top_facet[0] = %+v, want shop hits2 expansion70.5 urls910 (peak)", f)
	}

	if len(s.TopCost) != 1 || s.TopCost[0].Frac5xx != 0.600 || s.TopCost[0].Hits != 2 {
		t.Errorf("top_cost = %+v, want slow frac5xx0.6 hits2 (peak)", s.TopCost)
	}

	if len(s.TopDC) != 1 {
		t.Fatalf("top_dc = %+v, want 1 host", s.TopDC)
	}
	if d := s.TopDC[0]; d.DCFrac != 0.950 || d.DCReqs != 570 || d.DCIPs != 19 || d.Hits != 2 {
		t.Errorf("top_dc[0] = %+v, want dc_frac0.95 dc_reqs570 dc_ips19 hits2 (peak)", d)
	}
}

// TestParseChallengeScore locks the per-IP challenge_score line shape: the fp/score/
// tell keys parse, fp="-" normalizes to empty, and the store-cap note line yields
// note/dropped without a decision verdict.
func TestParseChallengeScore(t *testing.T) {
	e, ok := Parse(lineCS_deny1)
	if !ok || e.Signal != "challenge_score" {
		t.Fatalf("challenge_score parse: %+v ok=%v", e, ok)
	}
	if e.IP != "203.0.113.10" || e.FP != "c28caa00" || e.Score != 618.2 ||
		e.Solves != 40 || e.Fast != 2 || e.UAImp != 0 || e.Farm != 5 || e.FarmFP != 30 ||
		e.Verdict != "would_deny" {
		t.Errorf("challenge_score fields = %+v", e)
	}
	// challenge_score lines carry none of the rate-outlier / vhost keys.
	if e.Host != "" || e.Ratio != 0 || e.DCFrac != 0 {
		t.Errorf("challenge_score line must not carry host/ratio/dc keys: %+v", e)
	}
	// fp="-" normalizes to empty (no X-CFM-TLS stamp).
	if h, _ := Parse(lineCS_hard2); h.FP != "" {
		t.Errorf("fp=- must normalize to empty, got %q", h.FP)
	}
	// The store-cap note line carries note + dropped, no decision verdict.
	n, _ := Parse(lineCS_note)
	if n.Note != "store_cap_reached" || n.Dropped != 7 {
		t.Errorf("note line = %+v, want note=store_cap_reached dropped=7", n)
	}
}

// TestSummarizeChallengeScore locks the dedicated challenge_score section: the
// would_harden soft rung is counted (it is invisible to detection_history), the
// per-fp footprint carries the convicted flag + distinct IPs, top offenders keep the
// PEAK-score line per IP, and the store-cap note contributes only `dropped`.
func TestSummarizeChallengeScore(t *testing.T) {
	s := Summarize([]string{
		lineCS_deny1, lineCS_deny2, lineCS_hard1, lineCS_hard2, lineCS_note, lineNoise,
	})

	cs := s.ChallengeScore
	if cs == nil {
		t.Fatalf("challenge_score section missing")
	}
	if cs.Lines != 4 || cs.WouldHarden != 2 || cs.WouldDeny != 2 {
		t.Errorf("counts = lines%d harden%d deny%d, want 4/2/2", cs.Lines, cs.WouldHarden, cs.WouldDeny)
	}
	if cs.Dropped != 7 {
		t.Errorf("dropped = %d, want 7 (from the note line, not a decision)", cs.Dropped)
	}
	if cs.DistinctIPs != 3 { // .10, .11, .12
		t.Errorf("distinct_ips = %d, want 3", cs.DistinctIPs)
	}
	if cs.DistinctFPs != 1 { // c28caa00 only — the "-" fp is excluded
		t.Errorf("distinct_fps = %d, want 1", cs.DistinctFPs)
	}
	if cs.MaxScore != 618.2 {
		t.Errorf("max_score = %v, want 618.2", cs.MaxScore)
	}

	// by_fp: c28caa00 first (3 lines), then (none) (1 line).
	if len(cs.ByFP) != 2 {
		t.Fatalf("by_fp = %+v, want 2", cs.ByFP)
	}
	if f := cs.ByFP[0]; f.FP != "c28caa00" || f.Lines != 3 || f.DistinctIPs != 2 ||
		f.WouldHarden != 1 || f.WouldDeny != 2 || f.MaxScore != 618.2 || !f.Convicted {
		t.Errorf("by_fp[0] = %+v, want c28caa00 lines3 ips2 harden1 deny2 max618.2 convicted", f)
	}
	if f := cs.ByFP[1]; f.FP != "(none)" || f.Lines != 1 || f.WouldHarden != 1 || f.Convicted {
		t.Errorf("by_fp[1] = %+v, want (none) lines1 harden1 not-convicted", f)
	}

	// top offenders: peak score per IP, ranked desc — .10 keeps 618.2, not the 120.0 re-fire.
	if len(cs.Top) != 3 {
		t.Fatalf("top = %+v, want 3", cs.Top)
	}
	if o := cs.Top[0]; o.IP != "203.0.113.10" || o.Score != 618.2 || o.Verdict != "would_deny" ||
		o.FarmFP != 30 || o.Solves != 40 {
		t.Errorf("top[0] = %+v, want .10 score618.2 deny farmfp30 solves40 (peak line)", o)
	}

	// A window with no challenge_score line omits the section entirely, so a quiet
	// node is distinguishable from one that scored but stayed under would_deny.
	if q := Summarize([]string{lineOutlier1, lineNoise}); q.ChallengeScore != nil {
		t.Errorf("challenge_score must be nil when the signal never fired, got %+v", q.ChallengeScore)
	}
}

// A challenge_score store-cap NOTE line is operational: it contributes `dropped` to
// the challenge_score section but must NOT inflate the generic Total / by_signal /
// by_verdict — even though it carries verdict=would_shadow, which would otherwise
// slip past the verdict gate (the bug this locks against).
func TestSummarizeChallengeScoreNoteNotCounted(t *testing.T) {
	// One real decision + the store-cap note.
	s := Summarize([]string{lineCS_deny1, lineCS_note})
	if s.Total != 1 {
		t.Fatalf("total = %d, want 1 (the note is operational, not a decision)", s.Total)
	}
	if s.ChallengeScore == nil || s.ChallengeScore.Dropped != 7 {
		t.Errorf("the note's dropped=7 must still reach the cs section, got %+v", s.ChallengeScore)
	}

	// A note-ONLY window: Total 0 and NO by_verdict/by_signal rows (the would_shadow
	// note must not leak into the generic tally), yet the section still reports dropped.
	only := Summarize([]string{lineCS_note})
	if only.Total != 0 {
		t.Errorf("note-only total = %d, want 0", only.Total)
	}
	if len(only.ByVerdict) != 0 || len(only.BySignal) != 0 {
		t.Errorf("note-only must not create by_verdict/by_signal rows: verdict=%+v signal=%+v", only.ByVerdict, only.BySignal)
	}
	if only.ChallengeScore == nil || only.ChallengeScore.Dropped != 7 {
		t.Errorf("note-only should still surface dropped=7, got %+v", only.ChallengeScore)
	}
}

// TestSummarizeDropsOperationalLines locks the verdict gate: dc_fraction's
// verdict-less operational lines must not inflate Total/unique_ips/by_signal and
// must not leak an empty-key by_verdict row (and the malformed ip=…) must not
// count as a unique IP).
func TestSummarizeDropsOperationalLines(t *testing.T) {
	s := Summarize([]string{lineDCVerified, lineDCDeferred, lineDC1})

	if s.Total != 1 {
		t.Fatalf("total = %d, want 1 (only the real decision line)", s.Total)
	}
	if s.UniqueIPs != 0 {
		t.Errorf("unique_ips = %d, want 0 — the operational ip=…) must not count", s.UniqueIPs)
	}
	for _, kv := range s.ByVerdict {
		if kv.Key == "" {
			t.Errorf("by_verdict leaked an empty-key row: %+v", s.ByVerdict)
		}
	}
	// by_signal counts only the decision line, not the two operational ones.
	for _, kv := range s.BySignal {
		if kv.Key == "dc_fraction" && kv.Count != 1 {
			t.Errorf("by_signal dc_fraction = %d, want 1 (decision only)", kv.Count)
		}
	}
	// The real decision still populates the per-vhost breakdown.
	if len(s.TopDC) != 1 || s.TopDC[0].DCFrac != 0.900 {
		t.Errorf("top_dc = %+v, want the one real dc.example.gr firing", s.TopDC)
	}
}

// TestSummarizePerSignalRanking locks sort DIRECTION (descending by the ranking
// metric) and the tiebreaks — single-host cases can't, since a 1-element slice
// sorts identically under a reversed comparator.
func TestSummarizePerSignalRanking(t *testing.T) {
	const (
		// facet: bbb & ccc tie on expansion=90 (ccc higher urls → ranks first);
		// aaa is weaker (expansion=50) → last. A reversed comparator would flip this.
		fa = `t [abuse-shadow] signal=facet_expansion host=aaa.gr urls=999 paths=99 expansion=50.0 repeat=1.0 reqs=999 verdict=would_shadow`
		fb = `t [abuse-shadow] signal=facet_expansion host=bbb.gr urls=300 paths=3 expansion=90.0 repeat=1.0 reqs=300 verdict=would_shadow`
		fc = `t [abuse-shadow] signal=facet_expansion host=ccc.gr urls=800 paths=8 expansion=90.0 repeat=1.0 reqs=800 verdict=would_shadow`
		// cost: high frac must rank first.
		ca = `t [abuse-shadow] signal=cost_pressure host=slowA.gr rps5xx=1.0 frac5xx=0.300 rt_avg=1.0 reqs=100 fails=30 verdict=would_shadow`
		cb = `t [abuse-shadow] signal=cost_pressure host=slowB.gr rps5xx=1.0 frac5xx=0.700 rt_avg=1.0 reqs=100 fails=70 verdict=would_shadow`
		// dc: dcB & dcC tie on frac=0.60 (dcC higher reqs → first); dcA strongest (0.95).
		da = `t [abuse-shadow] signal=dc_fraction host=dcA.gr dc_frac=0.950 dc_reqs=100 dc_ips=5 total_reqs=105 total_ips=6 verdict=would_shadow`
		db = `t [abuse-shadow] signal=dc_fraction host=dcB.gr dc_frac=0.600 dc_reqs=100 dc_ips=5 total_reqs=166 total_ips=8 verdict=would_shadow`
		dc = `t [abuse-shadow] signal=dc_fraction host=dcC.gr dc_frac=0.600 dc_reqs=500 dc_ips=9 total_reqs=833 total_ips=15 verdict=would_shadow`
	)
	s := Summarize([]string{fa, fb, fc, ca, cb, da, db, dc})

	gotF := []string{s.TopFacet[0].Host, s.TopFacet[1].Host, s.TopFacet[2].Host}
	if gotF[0] != "ccc.gr" || gotF[1] != "bbb.gr" || gotF[2] != "aaa.gr" {
		t.Errorf("top_facet order = %v, want [ccc bbb aaa] (desc expansion, urls tiebreak)", gotF)
	}
	if s.TopCost[0].Host != "slowB.gr" {
		t.Errorf("top_cost[0] = %q, want slowB.gr (desc frac5xx)", s.TopCost[0].Host)
	}
	gotD := []string{s.TopDC[0].Host, s.TopDC[1].Host, s.TopDC[2].Host}
	if gotD[0] != "dcA.gr" || gotD[1] != "dcC.gr" || gotD[2] != "dcB.gr" {
		t.Errorf("top_dc order = %v, want [dcA dcC dcB] (desc frac, dc_reqs tiebreak)", gotD)
	}
}

// The humanity section sizes a v2 arm from the would_v2 shadow: which source
// challenged each would-reject (by_src_kind counts a kind once per line) and
// who the clients are. Lines from daemons that predate the context keys
// count as "(unknown)", never as "none covered".
func TestSummarizeHumanityWouldV2(t *testing.T) {
	lines := []string{
		"2026-09-23 06:01:23 [abuse-shadow] signal=humanity host=a.gr ip=66.102.9.230 hs=140 tells=sw_renderer,touch_lie,no_input fp=c41a0f3f verdict=would_v2 cc=US asn=15169 provider=google ptr=rate-limited-proxy-66-102-9-230.google.com ua_family=Chrome src=vhost:suspicious_vhost scope=web",
		"2026-09-23 06:02:00 [abuse-shadow] signal=humanity host=a.gr ip=216.73.217.117 hs=190 tells=webdriver,sw_renderer,no_input fp=c28caa00 verdict=would_v2 cc=US asn=16509 provider=amazon-aws ua_family=Chrome ua_bot=1 src=vhost:suspicious_vhost,ip:CHALLENGE_ERR_RATIO scope=web",
		"2026-09-23 06:03:00 [abuse-shadow] signal=humanity host=b.gr ip=48.47.30.107 hs=100 tells=sw_renderer,outer_zero fp=c28caa00 verdict=would_v2 ua_family=Chrome v2_rescued=input src=waf:302 scope=panel:2083",
		"2026-09-23 06:04:00 [abuse-shadow] signal=humanity host=b.gr ip=48.47.30.108 hs=130 tells=sw_renderer,outer_zero,no_input fp=- verdict=would_v2 ua_family=- src=-",
		// Pre-context line (older daemon): no src=.
		"2026-09-22 06:04:00 [abuse-shadow] signal=humanity host=c.gr ip=198.51.100.1 hs=100 tells=webdriver fp=95070673 verdict=would_v2",
		// A different signal must not leak into the section.
		"2026-09-23 06:05:00 [abuse-shadow] signal=rate_outlier host=a.gr ip=1.1.1.1 rps=9 ratio=12 reqs=100 cc=GR provider=- verdict=would_challenge",
	}
	s := Summarize(lines)
	h := s.Humanity
	if h == nil {
		t.Fatal("humanity section missing")
	}
	if h.Lines != 5 || h.DistinctIPs != 5 || h.DistinctHosts != 3 {
		t.Fatalf("counts: %+v", h)
	}
	if h.WithContext != 4 || h.UABot != 1 {
		t.Fatalf("with_context=%d ua_bot=%d", h.WithContext, h.UABot)
	}
	// The rescued line is still a would_v2 line (its SCORE failed) and counts
	// in every breakdown; rescued says an armed gate would have cleared it.
	if h.Rescued != 1 {
		t.Fatalf("rescued=%d, want 1", h.Rescued)
	}
	if e, ok := Parse(lines[2]); !ok || e.Rescued != "input" || e.Src != "waf:302" {
		t.Fatalf("v2_rescued parse: ok=%v %+v", ok, e)
	}
	get := func(list []kv, k string) int {
		for _, e := range list {
			if e.Key == k {
				return e.Count
			}
		}
		return 0
	}
	if get(h.BySrcKind, "vhost") != 2 || get(h.BySrcKind, "ip") != 1 || get(h.BySrcKind, "waf") != 1 ||
		get(h.BySrcKind, "-") != 1 || get(h.BySrcKind, "(unknown)") != 1 {
		t.Fatalf("by_src_kind: %+v", h.BySrcKind)
	}
	if get(h.BySrc, "vhost:suspicious_vhost") != 2 || get(h.BySrc, "waf:302") != 1 {
		t.Fatalf("by_src: %+v", h.BySrc)
	}
	if get(h.ByFP, "c28caa00") != 2 || get(h.ByFP, "(none)") != 1 {
		t.Fatalf("by_fp: %+v", h.ByFP)
	}
	if get(h.ByProvider, "amazon-aws") != 1 || get(h.ByProvider, "google") != 1 {
		t.Fatalf("by_provider: %+v", h.ByProvider)
	}
	// Two lines predate scope= (no key): "(unknown)", never a guessed "web".
	if get(h.ByScope, "web") != 2 || get(h.ByScope, "panel:2083") != 1 || get(h.ByScope, "(unknown)") != 2 {
		t.Fatalf("by_scope: %+v", h.ByScope)
	}
	// PTR grouping covers attributable lines only; no PTR → "(none)".
	if get(h.ByPTRDomain, "google.com") != 1 || get(h.ByPTRDomain, "(none)") != 3 {
		t.Fatalf("by_ptr_domain: %+v", h.ByPTRDomain)
	}
	// The rate_outlier line keeps its own section and does not count here.
	if s.WouldChallenge != 1 || get(s.ByProvider, "amazon-aws") != 0 {
		t.Fatalf("humanity lines leaked into would_challenge aggregates: %+v", s)
	}

	if Summarize(lines[5:]).Humanity != nil {
		t.Fatal("no would_v2 lines must omit the section")
	}
}

// The rate_outlier cost tier: its keys parse, tier=cost lines are counted and
// ranked by origin share, and a line from an older daemon (no such keys) or a
// tier=- line stays out of the tier.
func TestSummarizeRateOutlierCostTier(t *testing.T) {
	lines := []string{
		lineOutlier1, // older daemon: no cost keys
		"2026-11-24 08:00:00 [abuse-shadow] signal=rate_outlier host=a.gr ip=2.84.188.143 rps=0.5 median_rps=0.008 ratio=60.0 skew=60.0 reqs=60 asn=6799 cc=GR provider=- good_bot=- verdict=would_challenge static=0 origin=3.80 origin_busy=86.0 tier=cost",
		"2026-11-24 08:02:00 [abuse-shadow] signal=rate_outlier host=a.gr ip=2.84.188.143 rps=0.5 median_rps=0.008 ratio=60.0 skew=60.0 reqs=60 asn=6799 cc=GR provider=- good_bot=- verdict=would_challenge static=0 origin=4.20 origin_busy=92.0 tier=cost",
		"2026-11-24 08:03:00 [abuse-shadow] signal=rate_outlier host=b.gr ip=45.66.43.21 rps=0.4 median_rps=0.008 ratio=50.0 skew=50.0 reqs=48 asn=1 cc=GR provider=- good_bot=- verdict=would_challenge static=0 origin=0.90 origin_busy=92.0 tier=cost",
		"2026-11-24 08:04:00 [abuse-shadow] signal=rate_outlier host=b.gr ip=5.5.5.5 rps=0.4 median_rps=0.008 ratio=50.0 skew=50.0 reqs=48 asn=1 cc=GR provider=- good_bot=- verdict=would_challenge static=12 origin=2.00 origin_busy=92.0 tier=-",
	}
	e, ok := Parse(lines[1])
	if !ok || e.Static != 0 || e.Origin != 3.8 || e.OriginBusy != 86 || e.Tier != "cost" {
		t.Fatalf("parse = %+v", e)
	}
	if e, _ := Parse(lines[4]); e.Tier != "" || e.Static != 12 {
		t.Fatalf("tier=- must parse as no tier, got %+v", e)
	}
	s := Summarize(lines)
	if s.WouldChallenge != 5 || s.WouldChallengeCost != 3 {
		t.Fatalf("would_challenge=%d cost=%d, want 5/3", s.WouldChallenge, s.WouldChallengeCost)
	}
	if len(s.TopCostTier) != 2 {
		t.Fatalf("top_cost_tier = %+v, want 2 entities", s.TopCostTier)
	}
	top := s.TopCostTier[0]
	if top.IP != "2.84.188.143" || top.CostHits != 2 || top.MaxOrigin != 4.2 || top.MaxOriginBusy != 92 {
		t.Errorf("top cost entity = %+v", top)
	}
}

// The S3 under-attack entry shadow line (webdetector
// under_attack_farm_shadow.go) carries no verdict= key: the aggregate does not
// count it, as the abuse_shadow tool description says. It is read raw.
func TestSummarizeSkipsFarmEntryShadow(t *testing.T) {
	line := "2026-11-28 21:30:00 [abuse-shadow] signal=would_enter_under_attack host=mathematica.gr reason=solver_farm would_enter=1 out_aud=89 out=267 n=300 truncated=0 aud=CY,GR cluster=cross_host fp=c28caa00 under_attack=manual"
	s := Summarize([]string{line})
	if s.Total != 0 || len(s.BySignal) != 0 {
		t.Fatalf("S3 line counted: total=%d by_signal=%+v", s.Total, s.BySignal)
	}
}

// Signal P's post_solve line carries no verdict= key either: read raw.
func TestSummarizeSkipsPostSolve(t *testing.T) {
	line := "2026-11-28 22:30:00 [abuse-shadow] signal=post_solve host=www.mathematica.gr ip=79.196.35.46 fp=c28caa00 cc=DE v2=vhost hs=0 window=5m0s reqs=5 pages=2 distinct=1 assets=3 ref_same=0 ref_other=0 ref_none=2 s4xx=2 s5xx=0 rechallenged=0 first_s=1 last_s=4"
	if s := Summarize([]string{line}); s.Total != 0 || len(s.BySignal) != 0 {
		t.Fatalf("post_solve line counted: total=%d by_signal=%+v", s.Total, s.BySignal)
	}
}

// Signal O (origin_403_burst) was retired 2026-12-04: an old line in a rotated
// log counts in the totals only, never as an exemption or a would-challenge.
func TestSummarizeRetiredOrigin403(t *testing.T) {
	ban := `2026-11-20 10:00:00 [abuse-shadow] signal=origin_403_burst host=a.example.gr ip=203.0.113.7 post403=12 paths=3 verdict=would_ban`
	gb := `2026-11-20 10:01:00 [abuse-shadow] signal=origin_403_burst host=b.example.gr ip=66.249.73.1 post403=9 paths=2 good_bot=googlebot verdict=exempt_goodbot`
	s := Summarize([]string{ban, gb})
	if s.Total != 2 || len(s.BySignal) != 1 || s.BySignal[0].Key != "origin_403_burst" || s.BySignal[0].Count != 2 {
		t.Fatalf("total %d by_signal %v, want 2 and 2", s.Total, s.BySignal)
	}
	if s.ExemptGoodbot != 0 || s.WouldChallenge != 0 || s.UniqueHosts != 0 || s.UniqueIPs != 0 {
		t.Fatalf("a retired line counted beyond the totals: %+v", s)
	}
}

// form_abuse lines: verbatim from webdetector formLine (form_abuse.go, the
// incident test's scenario); lineForm1 and lineForm4 change only values.
const (
	lineForm1 = `2026-12-09 10:20:00 [abuse-shadow] signal=form_abuse verdict=would_shadow host=shop.example.gr path=/my-account kind=register posts10m=4 posts24h=12 ok24h=3 base=1 base_days=0 clients=11 nets=2 asns=2 fast_p50=-1 fast_site_p50=-1 timed=0 seq=100 ajax=0 json=0 non_browser=0 st=2xx:0,3xx:12,4xx:0,5xx:0,other:0,chal:0,edge:0 readers=12 lift_net=185.77.77.0/24:?:95 lift_asn=AS1077:?:95 would_arm=0 would_mark=1 rule=- why=readers_unknown,seq,base_young`
	lineForm2 = `2026-12-09 10:45:00 [abuse-shadow] signal=form_abuse verdict=would_arm host=shop.example.gr path=/my-account kind=register posts10m=4 posts24h=21 ok24h=21 base=1 base_days=0 clients=11 nets=2 asns=2 fast_p50=-1 fast_site_p50=-1 timed=0 seq=100 ajax=0 json=0 non_browser=0 st=2xx:0,3xx:21,4xx:0,5xx:0,other:0,chal:0,edge:0 readers=120 lift_net=185.77.77.0/24:228.6:95 lift_asn=AS1077:228.6:95 would_arm=1 would_mark=10 rule=relative why=lift_net,lift_asn,seq,base_young,x_base`
	lineForm3 = `2026-12-09 11:00:00 [abuse-shadow] signal=form_abuse verdict=would_arm host=shop.example.gr path=/my-account kind=register posts10m=0 posts24h=21 ok24h=21 base=1 base_days=0 clients=11 nets=2 asns=2 fast_p50=-1 fast_site_p50=-1 timed=0 seq=100 ajax=0 json=0 non_browser=0 st=2xx:0,3xx:21,4xx:0,5xx:0,other:0,chal:0,edge:0 readers=130 lift_net=185.77.77.0/24:247.6:95 lift_asn=AS1077:247.6:95 would_arm=1 would_mark=10 rule=relative why=lift_net,lift_asn,seq,base_young,x_base`
	lineForm4 = `2026-12-09 11:00:00 [abuse-shadow] signal=form_abuse verdict=would_shadow host=blog.example.gr path=/contact kind=contact posts10m=0 posts24h=10 ok24h=10 base=9 base_days=14 clients=10 nets=9 asns=8 fast_p50=10000 fast_site_p50=10000 timed=10 seq=10 ajax=0 json=0 non_browser=0 st=2xx:10,3xx:0,4xx:0,5xx:0,other:0,chal:0,edge:0 readers=900 lift_net=62.5.5.0/24:1.0:20 lift_asn=AS1005:1.0:20 would_arm=0 would_mark=0 rule=- why=-`
)

func TestSummarizeFormAbuse(t *testing.T) {
	e, ok := Parse(lineForm2)
	if !ok || e.Signal != "form_abuse" || e.Host != "shop.example.gr" || e.FormPath != "/my-account" ||
		e.FormKind != "register" || e.Posts24h != 21 || e.OK24h != 21 || !e.WouldArm || e.FormRule != "relative" {
		t.Fatalf("parse: ok=%v %+v", ok, e)
	}
	s := Summarize([]string{lineForm1, lineForm2, lineForm3, lineForm4, lineNoise})
	fa := s.FormAbuse
	if fa == nil || fa.Lines != 4 || fa.WouldArm != 2 || len(fa.Endpoints) != 2 {
		t.Fatalf("summary: %+v", fa)
	}
	top := fa.Endpoints[0]
	// the peak line's own reading (21 POSTs, 21 ok, relative), never stitched
	if top.Host != "shop.example.gr" || top.Path != "/my-account" || top.Lines != 3 || top.WouldArm != 2 ||
		top.Posts24h != 21 || top.OK24h != 21 || top.Rule != "relative" {
		t.Fatalf("top: %+v", top)
	}
	if fa.Endpoints[1].Path != "/contact" || fa.Endpoints[1].WouldArm != 0 {
		t.Fatalf("second: %+v", fa.Endpoints[1])
	}
	if len(s.BySignal) != 1 || s.BySignal[0].Key != "form_abuse" || s.BySignal[0].Count != 4 {
		t.Fatalf("by_signal: %+v", s.BySignal)
	}
	if q := Summarize([]string{lineOutlier1}); q.FormAbuse != nil {
		t.Fatalf("no form lines must omit the section: %+v", q.FormAbuse)
	}
}

// The solver-farm JA4N shadow lines (signal=farm_ja4n, farm_tlsfp,
// farm_ja4n_cov) carry no verdict and are raw-only: Summarize counts none.
func TestSummarize_SkipsSolverFarmJA4NShadowLines(t *testing.T) {
	lines := []string{
		"2026-12-12 14:00:00 [abuse-shadow] signal=farm_ja4n host=shop.example ja4n=t13d1516h2_x tracks=fp_concentration solves=12 ips=12 subnets=12 countries=12 hosts=0 share=- spi=1.00 tlsfp_flag=1 asn_top=AS?:12 asn_n=12 cluster=fp_concentration n=12 hs=0:12 input=0 input_grcy=0 input_none=12 cc_top=DE:12 truncated=0",
		"2026-12-12 14:00:00 [abuse-shadow] signal=farm_tlsfp host=shop.example tls_fp=c28caa00 tracks=fp_concentration solves=12 ips=12 subnets=12 countries=12 hosts=0 share=- spi=1.00 asn_top=- n=0",
		"2026-12-12 14:00:00 [abuse-shadow] signal=farm_ja4n_cov since=2026-12-12T13:00:00Z solves=40 ja4n=39 missing=1 no_tlsfp=0 geo=1",
	}
	s := Summarize(lines)
	if s.Total != 0 || len(s.BySignal) != 0 || s.UniqueHosts != 0 {
		t.Fatalf("summary counted shadow lines: total=%d by_signal=%v hosts=%d", s.Total, s.BySignal, s.UniqueHosts)
	}
}
