package webdetector

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"cfm/internal/ipkey"
	"cfm/internal/logging"
)

// Signal L (cluster_suspect), LOG-ONLY: a cluster of web solves that share
// one device shape on one vhost (host, TLS fingerprint, hc, dm, dpr), counted
// per window, and written when the cluster looks like one farm spread over
// many addresses. It decides nothing, scores nothing and is read by nothing.
//
// Why: the 2026-12-01 read (7 nodes, 2026-11-28 onwards, 179k solves) found
// the farms solving from tens to thousands of addresses with ONE device shape
// per vhost and no input on almost every solve, while a person's solve carries
// a shape shared by a handful of addresses at most. Volume and "no input"
// alone are not enough: an iPhone population is one shape too (no dm, hc 4,
// dpr 3) and a phone solve needs no touch, so it carried real people
// (mathematica, somabed, olicatessen); a shape with no dm is never counted.
// Nor is a solve whose UA does not claim a desktop (uaClaimsDesktop*, the
// would_confirm=hw claim): the read's "person" was a mouse user (ptr >= 5,
// mv >= 100), so it could not see a phone visitor at all, and an Android
// shape (dm reported) solving without a touch is as uniform as the iPhone
// one. Phone farms are not measured here.
// With dm required and a SECOND signal on top, the read put 146k solves in
// flagged clusters, 143k of them the known farms, the rest eranistis.net,
// anastasiadi.gr, inoxweb.gr, olicatessen.gr, tophair.gr (0 people with input
// in any). The 25 people with real input inside flagged clusters all shared
// the c28caa00 farm's coarse Chrome shape: a cluster is a population, so a
// flag on the cluster never names a solve that had input (cluster=suspect on
// the post_solve line is written only for a no-input solve).
//
// A cluster is suspect in its window when ALL of:
//   - >= clusterMinIPs distinct clients (ipkey.Client: an IPv6 client is its
//     /64);
//   - >= clusterNoInputShare of its solves reported no input at all (ptr, tch
//     and key all reported and all 0; an absent reading is never a zero);
//   - a second, independent signal (why=):
//   - hs_add: >= clusterHSAddShare of its solves carried a shadow-score
//     member other than px_load_nofetch (hs_add_by=; 0 people in any such
//     cluster in the read): a CDN that caches the pixel fires that member
//     for every proxied visitor of the vhost, and a proxied solve has no
//     fingerprint (fp=-), so every proxied visitor of one hardware shape
//     shares a cluster; or
//   - post_solve: >= clusterPSMin COMPLETE post_solve visits (Signal P;
//     a partial=1 visit, the log never reached its window's end, is not
//     folded) of solves in this window that requested pages, a mean
//     no-referer share over those pages >= clusterPSRefNone, and
//     >= clusterPSFastShare of the visits that made any request gone by
//     last_s <= clusterPSFastS (whole seconds, as the post_solve line
//     spells it). A visit with no page counts in ps= only. This leg needs
//     ABUSE_SHADOW_POST_SOLVE on; without it only hs_add can qualify a
//     cluster. A farm that banks the cookie and makes no request never
//     fires it (hs_add can).
//
// dev_nets (the same canvas from many networks) is reported (dev_nets_hi=)
// but is not a second signal on its own: mirego.gr read dev_nets 8-13 with a
// visit shape like people's (last_s 7-33, ref_none 0.2-0.3).
//
// Lines, at the shadow tick:
//
//	[abuse-shadow] signal=cluster_suspect state=suspect host=… fp=… hc=8 dm=32 dpr=1 window=1h0m0s age_s=1260 solves=412 ips=64+ no_input=0.98 input_known=0.99 with_input=1 hs_add=0.41 dev_nets_hi=0.62 ps=37 ps_ref_none=0.93 ps_fast=0.81 why=hs_add+post_solve
//
// once when a cluster first qualifies in its window, and once more with
// state=closed (its final counts, suspect=0|1 for whether it qualified then)
// when the window's visits are in: postSolveHardLimit after the window ends,
// since a solve's visit is folded 5 to 15 minutes after it. Windows are
// tumbling, clusterWindow from a cluster's first solve; a visit is folded
// into the window its SOLVE fell in (never the next one under the same key),
// and a cluster that qualifies only through those late visits writes its
// closed line alone (suspect=1). Web solves only (a panel port's solve has
// no post_solve visit to read), solved and withheld solves both (v2=unsolicited,
// or a would_ask ask; a withheld solve publishes no solve event, and the
// click after a would_ask ask is skipped, askEchoed, so none is counted
// twice).
//
// cluster=suspect on a post_solve line: the solve had no input and its
// window's cluster qualified once every visit due at that tick was folded
// (a visit written at an earlier tick, before the cluster qualified, is not
// tagged).
//
// Population: passed and withheld solves only. A solve ChallengeV2 rejects
// (CHALLENGE_V2_ALL) publishes no event, so a farm the gate already refuses
// is not counted; the 2026-12-01 read counted its v2_reject rows too.
//
// Bounds: clusterMaxClusters clusters open or closing, at most
// clusterMaxPerHost of them per host (the shape is client-reported: one
// client varying dpr must not fill the ledger for every vhost); a new one past
// either cap is not tracked (a "note=dropped" line counts them at the next
// tick); a host longer than clusterMaxHostLen is not counted; distinct
// clients are kept up to clusterIPCap per cluster (ips=64+ past it), so the
// whole ledger stays around 20-25 MB at worst (measured: 4096 clusters of 64
// IPv6 /64 keys and 253-character hosts). The ledger belongs to the Engine, so a
// config reload (every save of a config file, a tailed log's rotation) drops
// it, and a cluster already written state=suspect then gets no closed line.

const (
	clusterWindow       = time.Hour
	clusterMaxClusters  = 4096
	clusterMaxPerHost   = 64
	clusterMaxHostLen   = 253
	clusterIPCap        = 64
	clusterMinIPs       = 20
	clusterNoInputShare = 0.9
	clusterHSAddShare   = 0.3
	clusterPSMin        = 5
	clusterPSRefNone    = 0.8
	clusterPSFastS      = 6
	clusterPSFastShare  = 0.5
	clusterDevNetsHi    = 5
)

type clusterStats struct {
	host, fp, hc, dm, dpr string
	start                 time.Time
	ips                   map[string]struct{}
	ipsCapped             bool
	solves                int
	inputKnown, noInput   int
	withInput             int
	hsAdd                 int
	devNetsKnown, devHi   int
	ps                    int
	psFast                int
	psRefNone             float64
	psPages               int // visits that requested a page
	psReqs                int // visits that made any request
	reported              bool
}

type clusterLedger struct {
	mu sync.Mutex
	m  map[string]*clusterStats
	// closing holds clusters whose window has ended, until their solves'
	// visits are in (postSolveHardLimit), keyed like m.
	closing map[string]*clusterStats
	perHost map[string]int // clusters open or closing per host
	dropped int
}

func newClusterLedger() *clusterLedger {
	return &clusterLedger{m: make(map[string]*clusterStats), closing: make(map[string]*clusterStats),
		perHost: make(map[string]int)}
}

// forget drops a closing cluster for good.
func (l *clusterLedger) forget(key string, c *clusterStats) {
	delete(l.closing, key)
	if l.perHost[c.host]--; l.perHost[c.host] <= 0 {
		delete(l.perHost, c.host)
	}
}

// solveSig returns the rendered reading key of a solve's retained report.
func (s ChallengeSolve) solveSig(key string) (string, float64, bool) {
	for _, f := range s.sig {
		if f.key == key {
			return f.render(), f.val, true
		}
	}
	return "", 0, false
}

// solveInput reads a solve's ptr / tch / key: known when all three were
// reported, none when all three are 0 (reportedNoInput's condition, read
// from the retained sig instead of the payload), some when any is above 0.
func (s ChallengeSolve) solveInput() (known, none, some bool) {
	n := 0
	for _, k := range [...]string{"ptr", "tch", "key"} {
		_, v, ok := s.solveSig(k)
		if !ok {
			continue
		}
		n++
		if v > 0 {
			some = true
		}
	}
	known = n == 3
	return known, known && !some, some
}

// clusterKeyOf is a web solve's cluster key and its parts; ok=false for a
// solve that is never counted (not web, no host or address, a host over
// clusterMaxHostLen, no desktop UA claim, no dm).
func clusterKeyOf(s ChallengeSolve) (key string, parts [5]string, ok bool) {
	host := normalizeHost(s.Host)
	if s.IP == "" || host == "" || len(host) > clusterMaxHostLen || (s.Scope != "" && s.Scope != "web") {
		return "", parts, false
	}
	if !uaClaimsDesktopWindows(s.UA) && !uaClaimsDesktopMac(s.UA) && !uaClaimsDesktopLinux(s.UA) {
		return "", parts, false
	}
	if _, _, hasDM := s.solveSig("dm"); !hasDM {
		return "", parts, false
	}
	// The device part is dev_nets' own key (deviceKey): one spelling.
	dev := deviceKey(s.TLSFP, s.sig)
	d := strings.Split(dev, "|")
	if len(d) != 4 {
		return "", parts, false
	}
	parts = [5]string{host, d[0], d[1], d[2], d[3]}
	return host + "|" + dev, parts, true
}

// observeSolve counts one solve into its cluster.
func (l *clusterLedger) observeSolve(s ChallengeSolve, now time.Time) {
	if l == nil {
		return
	}
	key, p, ok := clusterKeyOf(s)
	if !ok {
		return
	}
	known, none, some := s.solveInput()
	l.mu.Lock()
	defer l.mu.Unlock()
	c := l.m[key]
	if c != nil && now.Sub(c.start) >= clusterWindow {
		l.retire(key, c)
		c = nil
	}
	if c == nil {
		if len(l.m)+len(l.closing) >= clusterMaxClusters || l.perHost[p[0]] >= clusterMaxPerHost {
			l.dropped++
			return
		}
		c = &clusterStats{host: p[0], fp: p[1], hc: p[2], dm: p[3], dpr: p[4], start: now, ips: map[string]struct{}{}}
		l.m[key] = c
		l.perHost[p[0]]++
	}
	c.solves++
	if ck := ipkey.Client(s.IP); ck != "" {
		if _, seen := c.ips[ck]; !seen {
			if len(c.ips) < clusterIPCap {
				c.ips[ck] = struct{}{}
			} else {
				c.ipsCapped = true
			}
		}
	}
	if known {
		c.inputKnown++
	}
	if none {
		c.noInput++
	}
	if some {
		c.withInput++
	}
	if hsAddCounts(s.HSAddBy) {
		c.hsAdd++
	}
	if s.DevNetsKnown {
		c.devNetsKnown++
		if s.DevNetsCapped || s.DevNets >= clusterDevNetsHi {
			c.devHi++
		}
	}
}

// hsAddCounts reports whether a solve's hs_add_by names a member other than
// px_load_nofetch (see the file header).
func hsAddCounts(by string) bool { return hsAddHasMemberExcept(by, hsAddPxNoFetch) }

// hsAddHasMemberExcept reports whether hs_add_by names a member not in skip
// (the member names are the hsAdd* consts of shadowAddMembers).
func hsAddHasMemberExcept(by string, skip ...string) bool {
next:
	for _, m := range strings.Split(by, "+") {
		if m == "" {
			continue
		}
		for _, k := range skip {
			if m == k {
				continue next
			}
		}
		return true
	}
	return false
}

// retire moves an open cluster whose window ended to closing. A closing
// cluster still under the same key (its window ended at least an hour ago,
// past every visit it waited for) is dropped silently.
//
// A cluster that cannot qualify any more (too few clients or too little
// no-input: no solve reaches it after its window, only visits, which feed
// the second leg alone) and was never reported is dropped at once instead:
// its closed line would be silent, and it must not hold a slot of the caps.
func (l *clusterLedger) retire(key string, c *clusterStats) {
	if old := l.closing[key]; old != nil {
		l.forget(key, old)
	}
	delete(l.m, key)
	l.closing[key] = c
	if !c.reported && (len(c.ips) < clusterMinIPs || share(c.noInput, c.solves) < clusterNoInputShare) {
		l.forget(key, c)
	}
}

// clusterVisitSlack lets a visit stamped just before its cluster's first
// solve fold into it: Signal P's entry is opened by an earlier subscriber of
// the same solve event, a moment before the ledger counts it. Windows of one
// key are an hour apart, so the slack reaches another window only when the
// visit's own window was already dropped (retire: it could not qualify): one
// ps count at a one-second edge.
const clusterVisitSlack = time.Second

// windowOf is the cluster of key whose window holds at, open or closing; the
// slack before a window's start applies only when no window holds at itself.
func (l *clusterLedger) windowOf(key string, at time.Time) *clusterStats {
	cands := [...]*clusterStats{l.m[key], l.closing[key]}
	for _, slack := range [...]time.Duration{0, clusterVisitSlack} {
		for _, c := range cands {
			if c != nil && !at.Before(c.start.Add(-slack)) && at.Before(c.start.Add(clusterWindow)) {
				return c
			}
		}
	}
	return nil
}

// suspect reports whether the cluster of key whose window holds at
// qualifies now.
func (l *clusterLedger) suspect(key string, at time.Time) bool {
	if l == nil || key == "" {
		return false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	c := l.windowOf(key, at)
	if c == nil {
		return false
	}
	_, s := c.eval()
	return s
}

// observeVisit folds a COMPLETE post_solve visit into the cluster of its
// solve's window and reports whether that cluster qualifies now. A partial
// visit (the log never reached its window's end) is never folded: its short
// count is the farm's shape.
func (l *clusterLedger) observeVisit(key string, e *postSolveEntry, complete bool) (suspect bool) {
	if l == nil || key == "" || !complete {
		return false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	c := l.windowOf(key, e.at)
	if c == nil {
		return false
	}
	c.ps++
	if e.pages > 0 {
		c.psPages++
		c.psRefNone += float64(e.refNone) / float64(e.pages)
	}
	if !e.first.IsZero() {
		c.psReqs++
		if int(e.last.Sub(e.at).Seconds()) <= clusterPSFastS {
			c.psFast++
		}
	}
	_, s := c.eval()
	return s
}

func share(n, of int) float64 {
	if of <= 0 {
		return 0
	}
	return float64(n) / float64(of)
}

// eval returns the second signals that fired (why) and whether the cluster
// is suspect.
func (c *clusterStats) eval() (why []string, suspect bool) {
	if len(c.ips) < clusterMinIPs || share(c.noInput, c.solves) < clusterNoInputShare {
		return nil, false
	}
	if share(c.hsAdd, c.solves) >= clusterHSAddShare {
		why = append(why, "hs_add")
	}
	if c.psPages >= clusterPSMin && c.psReqs >= clusterPSMin && c.psRefNone/float64(c.psPages) >= clusterPSRefNone &&
		share(c.psFast, c.psReqs) >= clusterPSFastShare {
		why = append(why, "post_solve")
	}
	return why, len(why) > 0
}

func (c *clusterStats) line(state string, now time.Time, why []string, suspect bool) string {
	ips := strconv.Itoa(len(c.ips))
	if c.ipsCapped {
		ips += "+"
	}
	f2 := func(v float64) string { return strconv.FormatFloat(v, 'f', 2, 64) }
	out := fmt.Sprintf("[abuse-shadow] signal=cluster_suspect state=%s host=%s fp=%s hc=%s dm=%s dpr=%s window=%s age_s=%d solves=%d ips=%s no_input=%s input_known=%s with_input=%d hs_add=%s",
		state, c.host, c.fp, c.hc, c.dm, c.dpr, clusterWindow, int(now.Sub(c.start).Seconds()),
		c.solves, ips, f2(share(c.noInput, c.solves)), f2(share(c.inputKnown, c.solves)), c.withInput, f2(share(c.hsAdd, c.solves)))
	if c.devNetsKnown > 0 {
		out += " dev_nets_hi=" + f2(share(c.devHi, c.devNetsKnown))
	}
	if c.ps > 0 {
		out += " ps=" + strconv.Itoa(c.ps)
		if c.psPages > 0 {
			out += " ps_ref_none=" + f2(c.psRefNone/float64(c.psPages))
		}
		if c.psReqs > 0 {
			out += " ps_fast=" + f2(share(c.psFast, c.psReqs))
		}
	}
	if state == "closed" {
		s := "0"
		if suspect {
			s = "1"
		}
		out += " suspect=" + s
	}
	if len(why) > 0 {
		out += " why=" + strings.Join(why, "+")
	}
	return out
}

// tick returns the lines due now: a cluster that qualifies for the first time
// in its window, and the closed line of a cluster whose window's visits are
// in (postSolveHardLimit after the window), when it was reported or
// qualifies then (one that never qualified closes silently). Sorted by key
// so a tick's lines read the same on every run.
func (l *clusterLedger) tick(now time.Time) (lines []string, dropped int) {
	if l == nil {
		return nil, 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	keys := make([]string, 0, len(l.m))
	for k := range l.m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		c := l.m[k]
		why, suspect := c.eval()
		if now.Sub(c.start) >= clusterWindow {
			l.retire(k, c)
			continue
		}
		if suspect && !c.reported {
			c.reported = true
			lines = append(lines, c.line("suspect", now, why, true))
		}
	}
	keys = keys[:0]
	for k := range l.closing {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		c := l.closing[k]
		if now.Sub(c.start) < clusterWindow+postSolveHardLimit {
			continue
		}
		if why, suspect := c.eval(); c.reported || suspect {
			lines = append(lines, c.line("closed", now, why, suspect))
		}
		l.forget(k, c)
	}
	dropped, l.dropped = l.dropped, 0
	return lines, dropped
}

// RecordClusterSolve counts a web solve into Signal L's ledger (a
// SubscribeChallengeSolveEvents / SubscribeChallengeWithheldEvents callback:
// one map update). Gated by ABUSE_SHADOW and ABUSE_SHADOW_CLUSTER.
func (e *Engine) RecordClusterSolve(s ChallengeSolve) {
	if e == nil || !e.cfg.AbuseShadow || !e.cfg.AbuseShadowCluster || s.askEchoed {
		return
	}
	e.clusters.observeSolve(s, time.Now())
}

// abuseShadowClusterLogf writes Signal L's lines (a var so a test can read
// them).
var abuseShadowClusterLogf = logging.LogfABUSESHADOW

// emitAbuseShadowCluster writes the lines due at this tick. Called from the
// per-tick shadow block, after Signal P (whose finished visits it reads).
func (e *Engine) emitAbuseShadowCluster(now time.Time) {
	if !e.cfg.AbuseShadow || !e.cfg.AbuseShadowCluster {
		return
	}
	lines, dropped := e.clusters.tick(now)
	for _, l := range lines {
		abuseShadowClusterLogf("%s", l)
	}
	if dropped > 0 {
		abuseShadowClusterLogf("[abuse-shadow] signal=cluster_suspect note=dropped dropped=%d max=%d max_per_host=%d", dropped, clusterMaxClusters, clusterMaxPerHost)
	}
}
