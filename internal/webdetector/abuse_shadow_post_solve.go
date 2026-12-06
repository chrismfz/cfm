package webdetector

import (
	"fmt"
	"hash/fnv"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"cfm/internal/logging"
)

// Signal P (post_solve), LOG-ONLY: what a client does on the vhost in the
// postSolveWindow after it solved a challenge there. It decides nothing.
//
// Why: on 2026-11-28 the farm that passed ChallengeV2 on www.mathematica.gr
// did the same thing on every address after its solve: one page (fetched
// twice about a second apart), all of its static at once, no referer, gone in
// seconds, the targets profile / member-list / search enumeration. Visitors
// read several pages, each with a referer from the last. Country does not
// separate the two (a farm runs from residential proxies at home, a person
// can read from abroad), so the shape of the visit is what the reads must
// measure before any tell is written from it.
//
// One line per web solve (a panel port's traffic is not in the web access
// log), written at the first shadow tick after the access log itself has
// reached the end of its window (so a lagging tailer never writes a short,
// farm-shaped count); one still waiting at postSolveHardLimit is written
// anyway with partial=1 (which also means no later log line arrived at all,
// on a quiet node):
//
//	[abuse-shadow] signal=post_solve host=www.mathematica.gr ip=79.196.35.46 fp=c28caa00 cc=DE v2=vhost hs=0 window=5m0s reqs=14 pages=2 distinct=1 assets=12 ref_same=1 ref_other=0 ref_none=1 s4xx=0 s5xx=0 rechallenged=0 first_s=0 last_s=4 dev_nets=31
//
//   - reqs: requests to the host after the solve; pages: those not a static
//     asset (isStaticAssetPath) and not the challenge's own pages; distinct:
//     distinct page paths (query dropped), capped at postSolveMaxPaths;
//     assets: static requests.
//   - ref_same / ref_other / ref_none: pages whose Referer named this host,
//     another host (the apex of a www. host counts as another), or none.
//     Behind a CDN the static is the CDN's, so assets reads near 0 for
//     everyone.
//   - s4xx / s5xx: pages answered with that class; rechallenged: requests the
//     edge sent to the challenge again (the clearance did not hold; always 0
//     on a log without the edge's upstream column, the Apache log).
//   - CFM's own paths (isCFMOwnPath: the challenge page and the verify POST
//     that made the solve, cfm-admin, cPanel's) are not counted at all.
//   - first_s / last_s: seconds from the solve to the first and the last
//     request ("-" when none came).
//   - dev_nets=: the solve line's corpus reading, when known (ua_lag= was
//     retired 2026-12-04 with the solve line's);
//     v2_confirm_shadow=: the solve's confirm shadow, when set.
//
// Bounds: postSolveMaxEntries open solves (a new one past the cap is not
// tracked and counted on a "signal=post_solve note=dropped" line of its own
// at the next tick; distinct paths are kept as up to 64 hashes in a fixed
// array, so an entry is under 1 KB whatever the URIs); a later solve
// by the same client on the same host replaces its open entry. The tracker
// belongs to the Engine, so a config reload drops the open entries. The
// entry is keyed on the solving address and the host: a client behind a
// trusted proxy (Cloudflare) solves and requests under the proxy-resolved
// address the access log carries, the same one the solve records.

const (
	postSolveWindow     = 5 * time.Minute
	postSolveMaxEntries = 20000
	postSolveMaxPaths   = 64
	// A line is written once the access log itself has reached the end of
	// the window (the tracker's high-water mark of request times), so a
	// tailer that lags never writes a short, farm-shaped count. Past
	// postSolveHardLimit it is written anyway, marked partial=1.
	postSolveHardLimit = 15 * time.Minute
	postSolveSlack     = time.Second
)

type postSolveEntry struct {
	at            time.Time
	fp, cc, grain string
	hs            int
	hsKnown       bool
	devNets       int
	devNetsKnown  bool
	devNetsCapped bool
	confirmShadow string
	// clKey is the solve's Signal L cluster ("" when not counted there);
	// noInput: ptr, tch and key all reported 0 (only such a solve's line
	// carries cluster=suspect).
	clKey                      string
	noInput                    bool
	reqs, pages, assets        int
	refSame, refOther, refNone int
	s4xx, s5xx, rechallenged   int
	// paths holds the FNV-64 of each distinct page path, npaths of them: a
	// hash, never the path (a URI can be tens of KB), in a fixed array.
	paths       [postSolveMaxPaths]uint64
	npaths      int
	first, last time.Time
}

type postSolveKeyT struct{ ip, host string }

type postSolveTracker struct {
	mu      sync.Mutex
	open    map[postSolveKeyT]*postSolveEntry
	dropped int
	// hw is the latest request time observe has seen, tracked or not.
	hw time.Time
}

func newPostSolveTracker() *postSolveTracker {
	return &postSolveTracker{open: make(map[postSolveKeyT]*postSolveEntry)}
}

func postSolveKey(ip, host string) postSolveKeyT { return postSolveKeyT{ip, host} }

// start opens (or replaces) the entry for a solve.
func (t *postSolveTracker) start(s ChallengeSolve, now time.Time) {
	host := normalizeHost(s.Host)
	// Web solves only: a panel port's traffic is not in the web access log,
	// so its line would read reqs=0, the farm's shape.
	if t == nil || s.IP == "" || host == "" || (s.Scope != "" && s.Scope != "web") {
		return
	}
	e := &postSolveEntry{
		at: now, fp: s.TLSFP, cc: s.CountryISO, grain: s.V2Grain,
		devNets: s.DevNets, devNetsKnown: s.DevNetsKnown, devNetsCapped: s.DevNetsCapped,
		confirmShadow: s.V2ConfirmShadow,
	}
	e.clKey, _, _ = clusterKeyOf(s)
	_, e.noInput, _ = s.solveInput()
	if s.HumanityScored && !s.HumanityNoPayload {
		e.hs, e.hsKnown = s.HumanityScore, true
	}
	k := postSolveKey(s.IP, host)
	t.mu.Lock()
	defer t.mu.Unlock()
	if _, ok := t.open[k]; !ok && len(t.open) >= postSolveMaxEntries {
		t.dropped++
		return
	}
	t.open[k] = e
}

// observe folds one access-log request into its client's open entry, if any.
func (t *postSolveTracker) observe(rec LogRec, host string, at time.Time) {
	if t == nil || rec.IP == "" {
		return
	}
	k := postSolveKey(rec.IP, host)
	t.mu.Lock()
	defer t.mu.Unlock()
	// Never past the wall clock: a request time ahead of it (a clock that
	// stepped back) must not complete entries early with a short count.
	if at.After(t.hw) && !at.After(time.Now().Add(postSolveSlack)) {
		t.hw = at
	}
	e := t.open[k]
	// postSolveSlack: a second-resolution log (the combined-format file
	// fallback) stamps a request in the solve's own second before it.
	if e == nil || at.Before(e.at.Add(-postSolveSlack)) || at.Sub(e.at) > postSolveWindow {
		return
	}
	path := rec.URI
	if i := strings.IndexByte(path, '?'); i >= 0 {
		path = path[:i]
	}
	rechallenged := strings.HasPrefix(rec.UpstreamName, "cfm_challenge")
	if rechallenged && at.Before(e.at) {
		return // the challenged request this solve answered, within the slack
	}
	if !rechallenged && isCFMOwnPath(path) {
		// CFM's own pages (the challenge page, the verify POST that made
		// this solve, cfm-admin) and cPanel's say nothing about the visit:
		// not counted at all.
		return
	}
	e.reqs++
	if e.first.IsZero() {
		e.first = at
	}
	e.last = at
	if rechallenged {
		e.rechallenged++
		return
	}
	if isStaticAssetPath(path) {
		e.assets++
		return
	}
	e.pages++
	if e.npaths < postSolveMaxPaths {
		h := fnv.New64a()
		h.Write([]byte(path))
		sum, seen := h.Sum64(), false
		for _, p := range e.paths[:e.npaths] {
			if p == sum {
				seen = true
				break
			}
		}
		if !seen {
			e.paths[e.npaths] = sum
			e.npaths++
		}
	}
	switch refHost(rec.Ref) {
	case "":
		e.refNone++
	case host:
		e.refSame++
	default:
		e.refOther++
	}
	switch {
	case rec.Status >= 500:
		e.s5xx++
	case rec.Status >= 400:
		e.s4xx++
	}
}

// refHost is the lower-cased host a Referer names ("" for none or "-").
func refHost(ref string) string {
	if ref == "" || ref == "-" {
		return ""
	}
	u, err := url.Parse(ref)
	if err != nil || u.Host == "" {
		return "?"
	}
	return normalizeHost(u.Host)
}

// due removes and returns the lines of every entry the access log has
// carried past its window (complete), or that reached postSolveHardLimit
// without that (partial=1), plus the dropped count since the last call.
// With a Signal L ledger, each finished visit is folded into its cluster and
// a no-input solve whose cluster is suspect gets cluster=suspect.
func (t *postSolveTracker) due(now time.Time, cl *clusterLedger) (lines []string, dropped int) {
	if t == nil {
		return nil, 0
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	type doneT struct {
		k        postSolveKeyT
		e        *postSolveEntry
		complete bool
	}
	var done []doneT
	for k, e := range t.open {
		end := e.at.Add(postSolveWindow)
		complete := !t.hw.Before(end)
		if !complete && now.Sub(e.at) < postSolveHardLimit {
			continue
		}
		delete(t.open, k)
		done = append(done, doneT{k, e, complete})
	}
	// Every visit due now is folded before any is tagged, so which of them
	// carry cluster=suspect does not depend on map order.
	for _, d := range done {
		cl.observeVisit(d.e.clKey, d.e, d.complete)
	}
	for _, d := range done {
		l := postSolveLine(d.k.host, d.k.ip, d.e)
		if !d.complete {
			l += " partial=1"
		}
		if d.e.noInput && cl.suspect(d.e.clKey, d.e.at) {
			l += " cluster=suspect"
		}
		lines = append(lines, l)
	}
	dropped, t.dropped = t.dropped, 0
	return lines, dropped
}

func postSolveLine(host, ip string, e *postSolveEntry) string {
	hs := "-"
	if e.hsKnown {
		hs = strconv.Itoa(e.hs)
	}
	firstS, lastS := "-", "-"
	if !e.first.IsZero() {
		firstS = strconv.Itoa(int(e.first.Sub(e.at).Seconds()))
		lastS = strconv.Itoa(int(e.last.Sub(e.at).Seconds()))
	}
	line := fmt.Sprintf("[abuse-shadow] signal=post_solve host=%s ip=%s fp=%s cc=%s v2=%s hs=%s window=%s reqs=%d pages=%d distinct=%d assets=%d ref_same=%d ref_other=%d ref_none=%d s4xx=%d s5xx=%d rechallenged=%d first_s=%s last_s=%s",
		host, ip, orDash(e.fp), orDash(e.cc), orDash(e.grain), hs, postSolveWindow,
		e.reqs, e.pages, e.npaths, e.assets, e.refSame, e.refOther, e.refNone, e.s4xx, e.s5xx, e.rechallenged, firstS, lastS)
	if e.devNetsKnown {
		if e.devNetsCapped {
			line += " dev_nets=" + strconv.Itoa(devRepeatMaxNets) + "+"
		} else {
			line += " dev_nets=" + strconv.Itoa(e.devNets)
		}
	}
	if e.confirmShadow != "" {
		line += " v2_confirm_shadow=" + e.confirmShadow
	}
	return line
}

// RecordPostSolve opens a solve's post_solve entry (a SubscribeChallengeSolveEvents
// callback: cheap, one map insert). Gated by ABUSE_SHADOW and
// ABUSE_SHADOW_POST_SOLVE.
func (e *Engine) RecordPostSolve(s ChallengeSolve) {
	if e == nil || !e.cfg.AbuseShadow || !e.cfg.AbuseShadowPostSolve {
		return
	}
	e.postSolve.start(s, time.Now())
}

// abuseShadowPostSolveLogf writes Signal P's lines (a var so a test can read
// them).
var abuseShadowPostSolveLogf = logging.LogfABUSESHADOW

// emitAbuseShadowPostSolve writes the lines of the entries whose window has
// passed. Called from the per-tick shadow block.
func (e *Engine) emitAbuseShadowPostSolve(now time.Time) {
	if !e.cfg.AbuseShadow || !e.cfg.AbuseShadowPostSolve {
		return
	}
	var cl *clusterLedger
	if e.cfg.AbuseShadowCluster {
		cl = e.clusters
	}
	lines, dropped := e.postSolve.due(now, cl)
	for _, l := range lines {
		abuseShadowPostSolveLogf("%s", l)
	}
	if dropped > 0 {
		abuseShadowPostSolveLogf("[abuse-shadow] signal=post_solve note=dropped dropped=%d max=%d", dropped, postSolveMaxEntries)
	}
}

// isCFMOwnPath reports whether a request path is CFM's own (the challenge
// page and verify, cfm-admin) or cPanel's (its webcall and session paths on
// the panel listeners), whose upstream is not the site: Signal P never counts
// it as part of a visit.
func isCFMOwnPath(p string) bool {
	return strings.HasPrefix(p, "/__cfm") || strings.HasPrefix(p, "/cfm-admin") ||
		strings.HasPrefix(p, "/cpanelwebcall") || strings.HasPrefix(p, "/cpsess")
}

// isEdgeOwnEndpoint reports whether a logged request URI (the raw
// request_uri, query included) is one of the edge's own exact-match
// locations: the challenge page, the verify, the admin auth check. The
// vhost's crowd readings (the per-address page / asset maps, the dynamic
// Referer and protocol counts, the static share's base: engine.go ingest)
// never count those as pages of the site. Exact paths only, never a prefix:
// the URI is the client's, and nginx routes the normalised path, so
// "/__cfm/../product/1" or "/__cfmx" reach the origin's page and must stay
// pages (a prefix match would let a farm hide its page views).
func isEdgeOwnEndpoint(uri string) bool {
	p, _, _ := strings.Cut(uri, "?")
	switch p {
	case verifyPath, challengePath, "/__cfm_admin_auth_check":
		return true
	}
	return false
}
