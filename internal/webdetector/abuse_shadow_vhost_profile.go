package webdetector

import (
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"cfm/internal/logging"
)

// signal=vhost_profile (2026-12-04, SHADOW, cfm.abuse_shadow.log): every
// vhostProfileInterval, one line per vhost whose long-window row counts at
// least vhostProfileMinIPs addresses (the row's uniq: the busiest slot's
// distinct addresses), challenged or not, at most vhostProfileMaxLines
// vhosts a run (the busiest first, so at most 180 lines an hour), with what
// the node already measures about it side by side. It decides nothing.
//
// Why: the automatic vhost challenge (suspicious_vhost) arms at its score
// threshold; at 00:15 on 2026-12-04 the busiest unarmed vhosts sat at
// 0.4–0.6 with 90–120 addresses each (one at 63 % unverified datacenter),
// while the armed ones held a news site's readers (none now), AI crawlers
// (ventus.com.gr: CogBot, GPTBot, Baidu) and a DigitalOcean farm
// (vagoneto.gr). To tell legitimate traffic from farms and abusers, and to
// decide which unarmed vhosts an automatic challenge should reach, a read
// needs those vhosts' readings next to each other over a day. Fields:
//
//	uniq rps score reasons     the long window's row (the suspicious_vhost scorer)
//	chal                       manual | auto | attack (an under_attack tier only) | none
//	trigger                    the automatic source covering it, "-" if none
//	dc                         Signal H's badge: the unverified-datacenter percent WHILE the signal
//	                           fires (ABUSE_SHADOW_DCFRAC_MIN_FRAC, default 50 %, 5+ datacenter
//	                           addresses, 50+ requests), "-" otherwise (below it, or not measured)
//	bot uad pathd post err     the row's bot-UA ratio, UA / path diversity, POST and error ratios;
//	                           after bot, exempt / bot_nc / score_nc: the exempt clients' share of
//	                           the requests, the bot ratio of the rest and the score with it (P3 shadow,
//	                           docs/challenge-arming.md; vhostProfileNC), then own: the edge's own
//	                           endpoints' share of the requests, "-" when not read (ownShareField),
//	                           then score_no_own / uniq_no_own: the score and the address count
//	                           with them left out (scoreNoOwnField)
//	farm outl facet cost       the solver-farm mark (0/1), then the rate-outlier, facet and cost
//	                           badges while those signals fire, "-" otherwise
//	clients resolvers          distinct clients with a clearance now in the 10-minute window, and those with 3+
//	                           (what the re_solve ledger holds: low past its caps, 2 048 per vhost, 50 000 in all)
//	ask_clk                    the would_ask asks' clicked share (challenge_confirm_ask_clk.go)
//	ua_top … origin_s          the short-window readings, and origin_nh from the traffic
//	                           mix's last 10 to 15 minutes (abuse_shadow_vhost_profile_short.go)
//
// Log only; gated on ABUSE_SHADOW like the other vhost signals.
const (
	vhostProfileInterval = 10 * time.Minute
	vhostProfileMinIPs   = 50
	vhostProfileMaxLines = 30
)

var (
	vhostProfileMu      sync.Mutex
	vhostProfileLastRun time.Time
)

func resetVhostProfileForTest() {
	vhostProfileMu.Lock()
	vhostProfileLastRun = time.Time{}
	vhostProfileMu.Unlock()
}

// vhostProfileLog writes a line (a variable so tests can read it).
var vhostProfileLog = func(line string) { logging.LogfABUSESHADOW("%s", line) }

func (e *Engine) emitAbuseShadowVhostProfile(now time.Time) {
	if !e.cfg.AbuseShadow || e.longwin == nil {
		return
	}
	vhostProfileMu.Lock()
	if !vhostProfileLastRun.IsZero() && now.Sub(vhostProfileLastRun) < vhostProfileInterval {
		vhostProfileMu.Unlock()
		return
	}
	vhostProfileLastRun = now
	vhostProfileMu.Unlock()

	sums := e.longwin.SumAll()
	var rows []SuspiciousRow
	for host, b := range sums {
		// A Host with a space or '=' would forge fields on a key=value line.
		if b.Uniq < vhostProfileMinIPs || strings.ContainsAny(host, " =\t") {
			continue
		}
		if row, ok := e.longwin.OneFromCache(sums, host); ok && row.UniqueIPs >= vhostProfileMinIPs {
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
	if len(rows) > vhostProfileMaxLines {
		rows = rows[:vhostProfileMaxLines]
	}
	if len(rows) == 0 {
		return
	}
	// One host at a time: its window is summed, rendered and dropped before
	// the next (the read lock and the merged maps are per host).
	for _, row := range rows {
		vhostProfileLog(e.vhostProfileLine(row.Host, row, now) +
			e.vhostProfileShortFields(e.vhostProfileShort(row.Host), vhostProfileOriginNH(now, row.Host)))
	}
}

// vhostProfileNC renders the P3 shadow readings (SuspiciousRow.NCKnown):
// " exempt=<pct> bot_nc=<f> score_nc=<f>", "-" for the two NC readings when
// too few requests are not exempt.
func vhostProfileNC(row SuspiciousRow) string {
	out := " exempt=" + strconv.Itoa(int(row.ExemptFrac*100+0.5))
	if !row.NCKnown {
		return out + " bot_nc=- score_nc=-"
	}
	return out + " bot_nc=" + strconv.FormatFloat(row.BotRatioNC, 'f', 2, 64) +
		" score_nc=" + strconv.FormatFloat(row.ScoreNC, 'f', 2, 64)
}

// ownShareField renders SuspiciousRow.OwnFrac as " own=<pct>": the share
// of the horizon's requests that were the edge's own endpoints
// (isEdgeOwnEndpoint), which score= and uniqIP= still count
// (docs/challenge-arming.md §5.3). " own=-" when the row summed no request: not
// reported, never a zero. Followed by score_no_own= (scoreNoOwnField), the
// score without them, so every line that says how much of the traffic was
// the challenge flow also says what the score would be without it. The automatic
// arm and its lift read those (armReadings).
func ownShareField(row SuspiciousRow) string {
	if !row.OwnKnown {
		return " own=-" + scoreNoOwnField(row)
	}
	return " own=" + strconv.Itoa(int(row.OwnFrac*100+0.5)) + scoreNoOwnField(row)
}

func (e *Engine) vhostProfileLine(host string, row SuspiciousRow, now time.Time) string {
	chal := e.vhostChalState(host, now)
	trigger := e.challengeV2VhostTier(host).Trigger
	if trigger == "" {
		trigger = "-"
	}
	reasons := strings.Join(row.Reasons, "+")
	if reasons == "" {
		reasons = "-"
	}
	b2i := func(b bool) string {
		if b {
			return "1"
		}
		return "0"
	}
	f2 := func(f float64) string { return strconv.FormatFloat(f, 'f', 2, 64) }
	// A badge is set only while its signal fires; 0 is "not firing", which
	// is not a measured zero, so it reads "-".
	badge := func(n int) string {
		if n <= 0 {
			return "-"
		}
		return strconv.Itoa(n)
	}
	clients, resolvers := reSolves.hostStats(host, now)
	clk := "-"
	if pct, n := askClicks.share(host, now); n > 0 {
		clk = strconv.Itoa(pct) + "/" + strconv.Itoa(n)
	}
	return "[abuse-shadow] signal=vhost_profile host=" + host +
		" uniq=" + strconv.Itoa(row.UniqueIPs) +
		" rps=" + f2(row.RPS) +
		" score=" + f2(row.Score) +
		" reasons=" + reasons +
		" chal=" + chal +
		" trigger=" + trigger +
		" dc=" + badge(DCFracShadowPercent(host)) +
		" bot=" + f2(row.BotRatio) +
		vhostProfileNC(row) +
		ownShareField(row) +
		" uad=" + f2(row.UADiversity) +
		" pathd=" + f2(row.PathDiversity) +
		" post=" + f2(row.PostRatio) +
		" err=" + f2(row.ErrRatio) +
		" farm=" + b2i(IsSolverFarm(host)) +
		" outl=" + badge(AbuseShadowOutliers(host)) +
		" facet=" + badge(FacetShadowCardinality(host)) +
		" cost=" + badge(CostShadowPressure(host)) +
		" clients=" + strconv.Itoa(clients) +
		" resolvers=" + strconv.Itoa(resolvers) +
		" ask_clk=" + clk
}
