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
//	dc                         Signal H's unverified-datacenter share, percent
//	bot uad pathd post err     the row's bot-UA ratio, UA / path diversity, POST and error ratios
//	farm outl facet cost       the solver-farm mark, rate outliers, facet cardinality, cost pressure
//	clients resolvers          distinct clients with a clearance now in the 10-minute window, and those with 3+ (2 048 = at least)
//	ask_clk                    the would_ask asks' clicked share (challenge_confirm_ask_clk.go)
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
	for _, row := range rows {
		vhostProfileLog(e.vhostProfileLine(row.Host, row, now))
	}
}

func (e *Engine) vhostProfileLine(host string, row SuspiciousRow, now time.Time) string {
	chal := "none"
	tier := e.challengeV2VhostTier(host)
	if on, _, _ := e.manualChallengeCovering(host); on {
		chal = "manual"
	} else if auto, _ := e.vhostAutoChallengeActive(host, tier, now); auto {
		chal = "auto"
	} else if tier.Trigger == autoV2UnderAttack {
		chal = "attack"
	}
	trigger := tier.Trigger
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
		" dc=" + strconv.Itoa(DCFracShadowPercent(host)) +
		" bot=" + f2(row.BotRatio) +
		" uad=" + f2(row.UADiversity) +
		" pathd=" + f2(row.PathDiversity) +
		" post=" + f2(row.PostRatio) +
		" err=" + f2(row.ErrRatio) +
		" farm=" + b2i(IsSolverFarm(host)) +
		" outl=" + strconv.Itoa(AbuseShadowOutliers(host)) +
		" facet=" + strconv.Itoa(FacetShadowCardinality(host)) +
		" cost=" + strconv.Itoa(CostShadowPressure(host)) +
		" clients=" + strconv.Itoa(clients) +
		" resolvers=" + strconv.Itoa(resolvers) +
		" ask_clk=" + clk
}
