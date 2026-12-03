package webdetector

import (
	"strconv"
	"strings"
	"sync"
	"time"

	"cfm/internal/logging"
)

// signal=vhost_profile (2026-12-04, SHADOW, cfm.abuse_shadow.log): every
// vhostProfileInterval, one line per vhost with at least vhostProfileMinIPs
// distinct client addresses in the long window, challenged or not, with what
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
//	state                      manual | auto | none (a vhost challenge covering it)
//	trigger                    the automatic source covering it, "-" if none
//	dc                         Signal H's unverified-datacenter share, percent
//	bot uad pathd post err     the row's bot-UA ratio, UA / path diversity, POST and error ratios
//	farm outl facet cost       the solver-farm mark, rate outliers, facet cardinality, cost pressure
//	clients resolvers          distinct solving clients in 10 minutes, and those with 3+ solves (re_solve)
//	ask_clk                    the would_ask asks' clicked share (challenge_confirm_ask_clk.go)
//
// Log only; gated on ABUSE_SHADOW like the other vhost signals.
const (
	vhostProfileInterval = 10 * time.Minute
	vhostProfileMinIPs   = 50
)

var (
	vhostProfileMu      sync.Mutex
	vhostProfileLastRun time.Time
)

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
	for host := range sums {
		row, ok := e.longwin.OneFromCache(sums, host)
		if !ok || row.UniqueIPs < vhostProfileMinIPs {
			continue
		}
		vhostProfileLog(e.vhostProfileLine(host, row, now))
	}
}

func (e *Engine) vhostProfileLine(host string, row SuspiciousRow, now time.Time) string {
	state := "none"
	if on, _, _ := e.manualChallengeCovering(host); on {
		state = "manual"
	} else if e.chalAPI != nil {
		if v, ok := e.chalAPI.GetVhost(host); ok && v.Mode == "auto" && vhostEffectivelyActive(&v, now) {
			state = "auto"
		}
	}
	trigger := e.challengeV2VhostTier(host).Trigger
	if state == "none" && trigger != "" && trigger != autoV2UnderAttack {
		state = "auto" // an automatic challenge the store never records (uniqpaths_short)
	}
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
		" state=" + state +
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
