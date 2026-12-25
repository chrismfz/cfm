package webdetector

import (
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"cfm/internal/logging"
)

// signal=vhost_features (2026-12-05, SHADOW, cfm.abuse_shadow.log): P6's
// collection step (docs/challenge-arming.md §5.3, §6). Every vhostFeaturesInterval,
// one line per vhost whose long-window row counts at least vhostFeaturesMinIPs
// addresses, the busiest first, at most vhostFeaturesMaxLines a run: the
// numbers the offline replay builds each vhost's baseline and anomaly score
// from, labelled by the arm ledger's outcomes. It decides nothing.
//
// vhost_profile (every 10 minutes, 50+ addresses, 30 lines) reads the busy
// vhosts for a person; this line samples denser and lower, because the farms
// the fixed counts miss sit at 60–140 clients, and a baseline needs the
// quiet windows too. Fields:
//
//	chal uniq rps score bot           the arm state and the long-window row the
//	                                  automatic challenge reads (score, bot ratio)
//	exempt bot_nc score_nc            the P3 readings (vhostProfileNC)
//	ua_top … contra                   the short-window readings, as on vhost_profile
//	ref_int=<pct>/<n>                 of the n dynamic requests that carried a
//	                                  Referer, the share whose Referer is the site
//	                                  itself (its apex or www.): navigation. Over
//	                                  every client, bots included (a crawler
//	                                  sending an outside Referer lowers it): read
//	                                  it next to ips_botua
//	cc_n asn_n                        how many countries / ASNs the clients span:
//	                                  the busiest 200 addresses, one per client
//	                                  (firewall.CountKey), live mmdb reads
//	cc_top=<cc>:<pct>/<n>             the top country of the n clients with a
//	                                  known country, and its share. Per CLIENT,
//	                                  while asn_top / dc_all are shares of
//	                                  REQUESTS: two bases on one line
//
// The geo fields read the MaxMind databases only (no DNS), "-" without them.
// A country is a reading of a crowd here, never a verdict (doctrine: a
// country or a datacenter never convicts alone). Log only; gated on
// ABUSE_SHADOW like the other vhost signals. The lines are operator data:
// cfm.abuse_shadow.log is admin/MCP only.
//
// Last come vol_z= vol_n= vol_med= vol_days= ref_ext= (2026-12-12,
// vhost_volume.go): the crowd against the vhost's own hour, and the share
// of arrivals from search, social or an ad click.
//
// After anomaly= comes shift= (2026-12-08, abuse_shadow_vhost_shift.go;
// fields are appended, so a reader parses the line by key): per
// kind, the crowd mix's Jensen-Shannon distance from P8's per-vhost normal,
// read before this run feeds it. The same run then feeds that normal (a
// quiet unarmed crowd) and writes the would_target run lines of the
// automatically armed vhosts in cfm.challenges.log
// (abuse_shadow_vhost_target.go). The row's segment table is built once and
// read by both: up to 400 clients, each a memoised geo read (the render
// memoises at most 200 per crowd), so a run reads at most 60 x 400 more
// mmdb records; without them the table, the snapshot and the field cost
// about 0.55 ms a row (BenchmarkShiftRow), the field alone about 9 us.
const (
	vhostFeaturesInterval = 5 * time.Minute
	vhostFeaturesMinIPs   = 20
	vhostFeaturesMaxLines = 60
)

var (
	vhostFeaturesMu      sync.Mutex
	vhostFeaturesLastRun time.Time
)

func resetVhostFeaturesForTest() {
	vhostFeaturesMu.Lock()
	vhostFeaturesLastRun = time.Time{}
	vhostFeaturesMu.Unlock()
	contraFarmSeen.reset()
	oneshotCrowdSeen.reset()
	assetGates = newAssetGateMem()
	vhostVol = newVhostVolStore()
}

// vhostFeaturesLog writes a line (a variable so tests can read it).
var vhostFeaturesLog = func(line string) { logging.LogfABUSESHADOW("%s", line) }

func (e *Engine) emitAbuseShadowVhostFeatures(now time.Time) {
	if !e.cfg.AbuseShadow || e.longwin == nil {
		return
	}
	vhostFeaturesMu.Lock()
	if !vhostFeaturesLastRun.IsZero() && now.Sub(vhostFeaturesLastRun) < vhostFeaturesInterval {
		vhostFeaturesMu.Unlock()
		return
	}
	vhostFeaturesLastRun = now
	vhostFeaturesMu.Unlock()

	sums := e.longwin.SumAll()
	var rows []SuspiciousRow
	for host, b := range sums {
		// A Host with a space, '=' or a quote would forge fields on a
		// key=value line (the arm ledger's guard).
		if b.Uniq < vhostFeaturesMinIPs || !armHostOK(host) {
			continue
		}
		if row, ok := e.longwin.OneFromCache(sums, host); ok && row.UniqueIPs >= vhostFeaturesMinIPs {
			row.Host = host
			rows = append(rows, row)
		}
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].UniqueIPs != rows[j].UniqueIPs {
			return rows[i].UniqueIPs > rows[j].UniqueIPs
		}
		return rows[i].Host < rows[j].Host
	})
	if len(rows) > vhostFeaturesMaxLines {
		rows = rows[:vhostFeaturesMaxLines]
	}
	// One host at a time, as vhost_profile: its window is summed, rendered
	// and dropped before the next.
	rendered := make(map[string]struct{}, len(rows))
	defer anomalyMarks.keepOnly(rendered)
	targetLines := 0
	for _, row := range rows {
		rendered[row.Host] = struct{}{}
		chal := e.vhostChalState(row.Host, now)
		// The window with the would_target inputs (one pass, the same
		// readings): the segment table below reads it.
		v := e.vhostProfileShortTarget(row.Host)
		fields, r := e.vhostProfileShortRender(v, "-")
		tells := anomalyTells(r)
		anomalyMarks.set(row.Host, tells, now) // the anomaly badge (abuse_shadow_anomaly.go)
		// The segment table, built once per row: shift= reads it against
		// the normal BEFORE this window feeds it (targetRun), so a window is
		// never compared with a normal that already holds it.
		t := segTableFrom(v, e.segLookupFor(v))
		vhostFeaturesLog(e.vhostFeaturesHead(row, chal) + fields + vhostFeaturesTail(r) + browserFields(r) + vhostArms.soFarField(row.Host, now) + " anomaly=" + anomalyField(tells) +
			shiftField(t, segNormals.snapshot(row.Host)) + vhostVol.fields(row.Host, now) + v.connFields() + v.stackFields() + v.hdrFields() + v.cookieFields() + v.pxFields() + e.rttFields(v) + v.hoFields())
		// P1's contra_farm shadow (vhost_contra_farm.go, log only).
		e.contraFarmShadow(row, chal, r, fields, now)
		// P11's oneshot_crowd shadow (vhost_oneshot_crowd.go, log only).
		e.oneshotCrowdShadow(row, chal, v, r, fields, now)
		// The SYN-mismatch sample (diagnostic, stack_readings.go).
		if l := e.stackSampleLine(row.Host, v); l != "" {
			vhostFeaturesLog(l)
		}
		// The header-order sample (diagnostic, hdrorder_readings.go).
		if l := v.hoSampleLine(row.Host); l != "" {
			vhostFeaturesLog(l)
		}
		// P8 S0 (abuse_shadow_vhost_target.go): a quiet unarmed crowd feeds
		// the vhost's normal; an automatically armed one writes would_target.
		e.targetRun(row.Host, chal, tells, v, t, &targetLines, now)
	}
	segNormals.prune(now)
	assetGates.prune(now)
}

// vhostChalState is the vhost's arm state as vhost_profile reports it:
// manual | auto | attack (an under_attack tier only) | none.
func (e *Engine) vhostChalState(host string, now time.Time) string {
	tier := e.challengeV2VhostTier(host)
	if on, _, _ := e.manualChallengeCovering(host); on {
		return "manual"
	} else if auto, _ := e.vhostAutoChallengeActive(host, tier, now); auto {
		return "auto"
	} else if tier.Trigger == autoV2UnderAttack {
		return "attack"
	}
	return "none"
}

// vhostFeaturesHead renders the line's head; chal is vhostChalState, read
// once per row by the caller (the would_target run reads it too).
func (e *Engine) vhostFeaturesHead(row SuspiciousRow, chal string) string {
	f2 := func(f float64) string { return strconv.FormatFloat(f, 'f', 2, 64) }
	return "[abuse-shadow] signal=vhost_features host=" + row.Host +
		" chal=" + chal +
		" uniq=" + strconv.Itoa(row.UniqueIPs) +
		" rps=" + f2(row.RPS) +
		" score=" + f2(row.Score) +
		" bot=" + f2(row.BotRatio) +
		vhostProfileNC(row)
}

// vhostFeaturesTail renders the P6 tells the vhost_profile line does not
// carry: " ref_int=<pct>/<n> cc_n=<n> asn_n=<n> cc_top=<cc>:<pct>/<n>".
func vhostFeaturesTail(r vpReadings) string {
	refInt := "-"
	if r.refIntPct >= 0 && r.refIntN > 0 {
		refInt = strconv.Itoa(r.refIntPct) + "/" + strconv.Itoa(r.refIntN)
	}
	ccN, asnN, ccTop := "-", "-", "-"
	if r.geoCCKnown > 0 {
		ccN = strconv.Itoa(r.ccN)
		ccTop = r.ccTop + ":" + strconv.Itoa(vpPctInt(r.ccTopN, r.geoCCKnown)) + "/" + strconv.Itoa(r.geoCCKnown)
	}
	if r.asnN > 0 {
		asnN = strconv.Itoa(r.asnN)
	}
	return " ref_int=" + refInt + " cc_n=" + ccN + " asn_n=" + asnN + " cc_top=" + ccTop
}

// anomalyField renders the badge's tells for a key=value line: joined by
// "+", "-" when none.
func anomalyField(tells []string) string {
	if len(tells) == 0 {
		return "-"
	}
	return strings.Join(tells, "+")
}

// refSameSite reports whether a Referer names the request's own site: the
// same host, or its apex / www. twin (a reader moving between them). The
// Referer is the client's to write, so this is a reading of a crowd's
// share, never a check on one request.
func refSameSite(ref, host string) bool {
	if ref == "" || ref == "-" || host == "" {
		return false
	}
	r := ref
	if i := strings.Index(r, "://"); i >= 0 {
		r = r[i+3:]
	} else {
		return false // not an absolute URL
	}
	if i := strings.IndexAny(r, "/?#"); i >= 0 {
		r = r[:i]
	}
	if i := strings.LastIndexByte(r, '@'); i >= 0 { // userinfo
		r = r[i+1:]
	}
	r = normalizeHost(r)
	h := normalizeHost(host)
	if r == "" || h == "" {
		return false
	}
	return strings.TrimPrefix(r, "www.") == strings.TrimPrefix(h, "www.")
}
