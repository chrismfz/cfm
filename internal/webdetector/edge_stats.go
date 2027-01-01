package webdetector

// edge_stats.go — what the edge and this daemon do right now, and did in the last 24 hours (docs/edge-stats.md): GET
// /api/v1/system/edge-stats, MCP edge_stats, the cfm-admin page "Live". It reads and counts; nothing is decided from it.
//
// Who says what: requests a second, their answers and the challenge come from the line the daemon has of every request
// (ingest), at no cost to the edge. The connections, the TLS that asked nothing, the workers and the requests being
// answered come from cfm-edge (edgenative.FetchLive, cfm_stats), asked once a sample. Every esEvery a point is kept.

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"os"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"cfm/internal/edgeban"
	"cfm/internal/edgenative"
	"cfm/internal/firewall"
)

const (
	esEvery  = 10 * time.Second
	esPoints = 24 * 3600 / 10
	// A line older than this is not "now" (what the edge kept while the daemon restarted, a file read from its start).
	esLineAge = 30 * time.Second
	// What a live figure is taken over.
	esNow = time.Minute
	// Below this many points there is no "usual" to compare with (an hour).
	esUsualPoints = 360
	// Points a series has at the most.
	esSeries = 180
	// Requests being answered that are told.
	esDoing = 60
)

// What is counted of a request's line.
const (
	esReq = iota
	es2xx
	es3xx
	es403
	es429
	es4xx // the others
	es5xx
	esOrigin   // the site answered
	esOriginMs // and took, together
	esCached
	esBlocked // by the WAF, a ban, a policy or a rule; 429s of the edge's own too
	esChallenge
	esChallengePage
	esVerifyPass
	esVerifyFail
	esLines
)

// esCounts is counted by every line, so without a lock.
var esCounts [esLines]atomic.Int64

// isEdgeStatsAsk: this daemon's own question. By the whole path and the address: nobody else's request is left out.
func isEdgeStatsAsk(rec *LogRec) bool {
	path, _, _ := strings.Cut(rec.URI, "?")
	return path == edgenative.LivePath && (rec.IP == "127.0.0.1" || rec.IP == "::1")
}

// isPanelFrontDoorAsk: nor its question to the panel ports (internal/dnat/panel_front_door.go): a dozen a minute.
func isPanelFrontDoorAsk(rec *LogRec) bool {
	if rec.IP != "127.0.0.1" || rec.Method != "GET" || !strings.HasPrefix(rec.UpstreamName, "cfm_panel_") || (rec.UA != firewall.PanelFrontDoorUA && rec.UA != firewall.PanelFrontDoorBrowserUA) {
		return false
	}
	path, _, _ := strings.Cut(rec.URI, "?")
	return path == "/" || path == challengePath
}

// edgeStatsLine counts one request, which ended at at.
func edgeStatsLine(rec *LogRec, at time.Time) {
	if rec.TS > 0 && time.Since(at) > esLineAge {
		return
	}
	add := func(what int, n int64) { esCounts[what].Add(n) }
	add(esReq, 1)
	switch s := rec.Status; {
	case s >= 500:
		add(es5xx, 1)
	case s == 403:
		add(es403, 1)
	case s == 429:
		add(es429, 1)
	case s >= 400:
		add(es4xx, 1)
	case s >= 300:
		add(es3xx, 1)
	case s >= 200:
		add(es2xx, 1)
	}
	switch tmOutcome(*rec) {
	case tmOutOrigin:
		add(esOrigin, 1)
		if ms := tmOriginMs(*rec); ms > 0 {
			add(esOriginMs, ms)
		}
	case tmOutCached:
		add(esCached, 1)
	case tmOutBlocked, tmOutRuleBlocked, tmOutRateLimited:
		add(esBlocked, 1)
	case tmOutChallenge:
		add(esChallenge, 1)
		switch tmVerifyOutcome(*rec) {
		case tmOutVerifyPass:
			add(esVerifyPass, 1)
		case tmOutVerifyFail:
			add(esVerifyFail, 1)
		default:
			if rec.Status == http.StatusOK && strings.HasPrefix(rec.URI, "/__cfm_challenge") {
				add(esChallengePage, 1)
			}
		}
	}
}

// What is counted of the daemon's own answers to the edge (NginxBridge.instrument).
type esBridge struct {
	asked, usec, now atomic.Int64
	most             atomic.Int64 // at once, since the last sample
}

var esAsked esBridge

func (b *esBridge) begin() {
	n := b.now.Add(1)
	for m := b.most.Load(); n > m && !b.most.CompareAndSwap(m, n); m = b.most.Load() {
	}
}

func (b *esBridge) end(took time.Duration) {
	b.now.Add(-1)
	b.asked.Add(1)
	b.usec.Add(took.Microseconds())
}

// esPoint is one sample: counts are of its own Sec seconds, the rest is as it was at its end.
type esPoint struct {
	At    int64
	Sec   float64
	Lines [esLines]int64

	Edge                             bool // cfm-edge answered: what follows is known
	Since                            bool // and the sample before it too, from the same counts: so are its counts
	Active, Reading, Writing, Wait   int64
	Accepted, TLSUsed, TLSIdle, TLSX int64
	TLS                              bool  // the TLS is counted (not with cfm_fp off)
	Served                           int64 // requests, by its own count
	Native, Lua                      int64
	LateMs, WorkerPct                int64
	EdgeCPU                          float64

	Asked, AskedUs, AskedMost, Shed int64
	CPU                             float64 // percent of one core
	RSSMB, Goroutines               int64
	IPs, Vhosts                     int64 // challenged, or blocked at the edge, by a decision of this daemon
}

type esStore struct {
	mu   sync.Mutex
	ring []esPoint // oldest first once full: from next
	next int
}

var esKept = &esStore{}

func (s *esStore) add(p esPoint) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.ring) < esPoints {
		s.ring = append(s.ring, p)
		return
	}
	s.ring[s.next] = p
	s.next = (s.next + 1) % esPoints
}

// since is the points after t, oldest first.
func (s *esStore) since(t int64) []esPoint {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]esPoint, 0, len(s.ring))
	for i := range s.ring {
		if p := s.ring[(s.next+i)%len(s.ring)]; p.At > t {
			out = append(out, p)
		}
	}
	return out
}

// esSampler holds what the counters were at the last sample.
type esSampler struct {
	at    time.Time
	lines [esLines]int64
	live  *edgenative.Live
	asked int64
	usec  int64
	shed  int64
	cpu   time.Duration
	edge  map[int]int64 // each worker's ticks
	// seams for tests
	fetch func(context.Context) (edgenative.Live, error)
	ticks func(pid int) (int64, bool)
}

func edgeStatsFetch(ctx context.Context, doing bool) (edgenative.Live, error) {
	return edgenative.FetchLive(ctx, nginxAdminHTTPPort(), doing)
}

func newESSampler(now time.Time) *esSampler {
	s := &esSampler{
		at:    now,
		fetch: func(ctx context.Context) (edgenative.Live, error) { return edgeStatsFetch(ctx, false) },
		ticks: procTicks,
	}
	for i := range esCounts {
		s.lines[i] = esCounts[i].Load()
	}
	s.asked, s.usec = esAsked.asked.Load(), esAsked.usec.Load()
	s.cpu = ownCPU()
	return s
}

// sample is the point between the last sample and now.
func (s *esSampler) sample(ctx context.Context, b *NginxBridge, now time.Time) esPoint {
	p := esPoint{At: now.Unix(), Sec: now.Sub(s.at).Seconds()}
	s.at = now
	for i := range esCounts {
		n := esCounts[i].Load()
		p.Lines[i], s.lines[i] = n-s.lines[i], n
	}
	asked, usec := esAsked.asked.Load(), esAsked.usec.Load()
	p.Asked, p.AskedUs = asked-s.asked, usec-s.usec
	s.asked, s.usec = asked, usec
	p.AskedMost = esAsked.most.Swap(esAsked.now.Load())
	cpu := ownCPU()
	if p.Sec > 0 {
		p.CPU = 100 * (cpu - s.cpu).Seconds() / p.Sec
	}
	s.cpu = cpu
	p.RSSMB, p.Goroutines = ownRSS()>>20, int64(runtime.NumGoroutine())
	if b != nil {
		ips, vhosts, shed := b.edgeStatsNow(now)
		p.IPs, p.Vhosts = ips, vhosts
		if p.Shed = shed - s.shed; p.Shed < 0 {
			p.Shed = shed
		}
		s.shed = shed
	}
	live, err := s.fetch(ctx)
	if err != nil {
		s.live, s.edge = nil, nil
		return p
	}
	p.Edge = true
	p.Active, p.Reading, p.Writing, p.Wait = live.Conn.Active, live.Conn.Reading, live.Conn.Writing, live.Conn.Waiting
	ticks, used := map[int]int64{}, int64(0)
	for _, w := range live.Workers {
		p.LateMs = max(p.LateMs, w.LateMs)
		if w.ConnMax > 0 {
			p.WorkerPct = max(p.WorkerPct, 100*w.Conn/w.ConnMax)
		}
		if t, ok := s.ticks(w.PID); ok {
			ticks[w.PID] = t
			if was, ok := s.edge[w.PID]; ok && t >= was {
				used += t - was
			}
		}
	}
	// A restarted edge counts from zero: this sample has no counts of it.
	if s.live != nil && s.live.Since == live.Since && live.Conn.Accepted >= s.live.Conn.Accepted {
		p.Since = true
		p.Accepted = live.Conn.Accepted - s.live.Conn.Accepted
		p.Served = max(live.Conn.Requests-s.live.Conn.Requests, 0)
		p.TLS = live.TLS.Counted && s.live.TLS.Counted
		p.TLSUsed, p.TLSIdle = live.TLS.Used-s.live.TLS.Used, live.TLS.Idle-s.live.TLS.Idle
		p.TLSX = live.TLS.Failed - s.live.TLS.Failed
		n, l := live.Flow.Share()
		n0, l0 := s.live.Flow.Share()
		p.Native, p.Lua = max(n-n0, 0), max(l-l0, 0)
		if p.Sec > 0 {
			p.EdgeCPU = float64(used) / p.Sec // a tick is 10 ms: 100 of them a second are one core
		}
	}
	s.live, s.edge = &live, ticks
	return p
}

// RunEdgeStats takes a sample every esEvery until ctx ends.
func (b *NginxBridge) RunEdgeStats(ctx context.Context) {
	if !b.cfg.Enabled {
		return
	}
	s := newESSampler(time.Now())
	_, _, s.shed = b.edgeStatsNow(time.Now())
	t := time.NewTicker(esEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			esKept.add(s.sample(ctx, b, time.Now()))
		}
	}
}

// edgeStatsNow is how many clients and sites this daemon holds a decision against, and how many questions it ever let pass
// because it had too many at once.
func (b *NginxBridge) edgeStatsNow(now time.Time) (ips, vhosts, shed int64) {
	b.mu.RLock()
	for _, e := range b.ipState {
		if e.Expires.After(now) {
			ips++
		}
	}
	for _, e := range b.vhState {
		if e.Expires.After(now) {
			vhosts++
		}
	}
	b.mu.RUnlock()
	b.stats.mu.Lock()
	shed = b.stats.shedCount
	b.stats.mu.Unlock()
	return ips, vhosts, shed
}

func ownCPU() time.Duration {
	var u syscall.Rusage
	if syscall.Getrusage(syscall.RUSAGE_SELF, &u) != nil {
		return 0
	}
	return time.Duration(u.Utime.Nano() + u.Stime.Nano())
}

func ownRSS() int64 {
	b, err := os.ReadFile("/proc/self/statm")
	if err != nil {
		return 0
	}
	f := strings.Fields(string(b))
	if len(f) < 2 {
		return 0
	}
	n, _ := strconv.ParseInt(f[1], 10, 64)
	return n * int64(os.Getpagesize())
}

// procTicks is the CPU time of a process, in the kernel's hundredths of a second.
func procTicks(pid int) (int64, bool) {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return 0, false
	}
	// its name, the second field, may hold anything: the rest is behind the last ")"
	_, rest, ok := strings.Cut(string(b[max(strings.LastIndexByte(string(b), ')'), 0):]), ") ")
	f := strings.Fields(rest)
	if !ok || len(f) < 13 {
		return 0, false
	}
	u, err1 := strconv.ParseInt(f[11], 10, 64)
	s, err2 := strconv.ParseInt(f[12], 10, 64)
	return u + s, err1 == nil && err2 == nil
}

// EdgeStatsPoint is some time's figures. A rate is per second; what is not known is absent.
type EdgeStatsPoint struct {
	At       int64   `json:"at"` // the end of it
	Requests float64 `json:"requests"`
	S2xx     float64 `json:"s2xx"`
	S3xx     float64 `json:"s3xx"`
	S403     float64 `json:"s403"`
	S429     float64 `json:"s429"`
	S4xx     float64 `json:"s4xx"` // without 403 and 429
	S5xx     float64 `json:"s5xx"`
	Origin   float64 `json:"origin"`    // the sites answered
	OriginMs float64 `json:"origin_ms"` // on average
	Cached   float64 `json:"cached"`
	Blocked  float64 `json:"blocked"`
	// The challenge, requests a second: all that it answered, its pages, the answers it took and refused.
	Challenge     float64 `json:"challenge"`
	ChallengePage float64 `json:"challenge_page"`
	ChallengePass float64 `json:"challenge_pass"`
	ChallengeFail float64 `json:"challenge_fail"`

	// The edge's connections, the most at any sample's end.
	Active  *int64 `json:"active,omitempty"`
	Reading *int64 `json:"reading,omitempty"`
	Writing *int64 `json:"writing,omitempty"`
	Waiting *int64 `json:"waiting,omitempty"`
	// Connections and TLS, a second.
	Accepted  *float64 `json:"accepted,omitempty"`
	Served    *float64 `json:"served,omitempty"` // requests, by the edge's own count
	TLSUsed   *float64 `json:"tls_used,omitempty"`
	TLSIdle   *float64 `json:"tls_idle,omitempty"`
	TLSFailed *float64 `json:"tls_failed,omitempty"`
	// Requests a second that cfm-edge answered or let pass itself, and those that went on to CFM's Lua.
	Native    *float64 `json:"native,omitempty"`
	Lua       *float64 `json:"lua,omitempty"`
	EdgeCPU   *float64 `json:"edge_cpu_pct,omitempty"` // all workers, percent of one core
	LateMs    *int64   `json:"late_ms,omitempty"`
	WorkerPct *int64   `json:"worker_conn_pct,omitempty"` // the fullest worker's connections, percent of its limit

	// This daemon.
	Asked      float64 `json:"asked"` // the edge's questions, a second
	AskedMs    float64 `json:"asked_ms"`
	AskedMost  int64   `json:"asked_at_once"`
	Shed       int64   `json:"shed"` // let pass unasked, for it had too many
	CPU        float64 `json:"daemon_cpu_pct"`
	RSSMB      int64   `json:"daemon_rss_mb"`
	Goroutines int64   `json:"daemon_goroutines"`
	IPs        int64   `json:"held_ips"`
	Vhosts     int64   `json:"held_vhosts"`
}

// esSum makes one point of several.
func esSum(ps []esPoint) EdgeStatsPoint {
	var o EdgeStatsPoint
	if len(ps) == 0 {
		return o
	}
	o.At = ps[len(ps)-1].At
	var lines [esLines]int64
	var sec, known, tls, cpu, edgeCPU float64
	var asked, usec, acc, served, used, idle, failed, native, lua int64
	var act, rd, wr, wt, late, pct int64
	edge := false
	for _, p := range ps {
		sec += p.Sec
		for i, n := range p.Lines {
			lines[i] += n
		}
		asked, usec, cpu = asked+p.Asked, usec+p.AskedUs, cpu+p.CPU*p.Sec
		o.AskedMost, o.RSSMB, o.Goroutines = max(o.AskedMost, p.AskedMost), max(o.RSSMB, p.RSSMB), max(o.Goroutines, p.Goroutines)
		o.IPs, o.Vhosts, o.Shed = max(o.IPs, p.IPs), max(o.Vhosts, p.Vhosts), o.Shed+p.Shed
		if p.Edge {
			edge = true
			act, rd, wr, wt = max(act, p.Active), max(rd, p.Reading), max(wr, p.Writing), max(wt, p.Wait)
			late, pct = max(late, p.LateMs), max(pct, p.WorkerPct)
		}
		if p.Since {
			known += p.Sec
			acc, served = acc+p.Accepted, served+p.Served
			if p.TLS {
				tls += p.Sec
				used, idle, failed = used+p.TLSUsed, idle+p.TLSIdle, failed+p.TLSX
			}
			native, lua, edgeCPU = native+p.Native, lua+p.Lua, edgeCPU+p.EdgeCPU*p.Sec
		}
	}
	round := func(f float64) float64 { return float64(int64(f*100+0.5)) / 100 }
	if sec > 0 {
		r := func(what int) float64 { return round(float64(lines[what]) / sec) }
		o.Requests, o.S2xx, o.S3xx, o.S403, o.S429, o.S4xx, o.S5xx = r(esReq), r(es2xx), r(es3xx), r(es403), r(es429), r(es4xx), r(es5xx)
		o.Origin, o.Cached, o.Blocked = r(esOrigin), r(esCached), r(esBlocked)
		o.Challenge, o.ChallengePage, o.ChallengePass, o.ChallengeFail = r(esChallenge), r(esChallengePage), r(esVerifyPass), r(esVerifyFail)
		o.Asked, o.CPU = round(float64(asked)/sec), round(cpu/sec)
	}
	if n := lines[esOrigin]; n > 0 {
		o.OriginMs = round(float64(lines[esOriginMs]) / float64(n))
	}
	if asked > 0 {
		o.AskedMs = round(float64(usec) / 1000 / float64(asked))
	}
	if edge {
		o.Active, o.Reading, o.Writing, o.Waiting, o.LateMs, o.WorkerPct = &act, &rd, &wr, &wt, &late, &pct
	}
	if known > 0 {
		r := func(n int64) *float64 { f := round(float64(n) / known); return &f }
		o.Accepted, o.Served, o.Native, o.Lua = r(acc), r(served), r(native), r(lua)
		f := round(edgeCPU / known)
		o.EdgeCPU = &f
	}
	if tls > 0 {
		r := func(n int64) *float64 { f := round(float64(n) / tls); return &f }
		o.TLSUsed, o.TLSIdle, o.TLSFailed = r(used), r(idle), r(failed)
	}
	return o
}

// EdgeStatsClient is an address whose TLS asked nothing, or broke off, in the last five to ten minutes.
type EdgeStatsClient struct {
	edgenative.LiveTLSClient
	// Proxy: a trusted proxy's own address (Cloudflare), or loopback: many visitors, never one.
	Proxy bool `json:"proxy,omitempty"`
}

// EdgeStatsSign is something out of the ordinary, in words. It is for whoever looks; nothing acts on it.
type EdgeStatsSign struct {
	Level string `json:"level"` // warn, critical
	What  string `json:"what"`
}

// EdgeStats is the whole answer.
type EdgeStats struct {
	OK     bool   `json:"ok"`
	Schema string `json:"schema"`
	At     int64  `json:"at"`
	// State: ok, warn, critical, the worst of Signs; unknown: no sign, and no sample of the last minute to read one in.
	State string          `json:"state"`
	Signs []EdgeStatsSign `json:"signs"`
	// Now is the last minute, absent without a sample of it; Usual the median of the kept samples, once there is an hour of them.
	Now   *EdgeStatsPoint `json:"now,omitempty"`
	Usual *EdgeStatsUsual `json:"usual,omitempty"`
	// Edge is what cfm-edge says this moment, with the esDoing oldest requests being answered; EdgeError why it does not.
	Edge       *edgenative.Live  `json:"edge,omitempty"`
	EdgeError  string            `json:"edge_error,omitempty"`
	TLSClients []EdgeStatsClient `json:"tls_clients"`
	// LuaWhy: on hosts where cfm-edge may take a GET to its end (cfm_middle on), why it left requests to the Lua, since its start.
	LuaWhy []EdgeStatsCount `json:"lua_why"`

	WindowSec int64            `json:"window_sec"`
	StepSec   int64            `json:"step_sec"`
	Series    []EdgeStatsPoint `json:"series"`
}

// EdgeStatsUsual is the median of a sample's requests a second and open connections.
type EdgeStatsUsual struct {
	Requests float64 `json:"requests"`
	Active   int64   `json:"active"`
	Hours    float64 `json:"hours"` // of samples
}

type EdgeStatsCount struct {
	Name string `json:"name"`
	N    int64  `json:"n"`
}

func esUsual(ps []esPoint) *EdgeStatsUsual {
	if len(ps) < esUsualPoints {
		return nil
	}
	var req []float64
	var act []int64
	for _, p := range ps {
		if p.Sec > 0 {
			req = append(req, float64(p.Lines[esReq])/p.Sec)
		}
		if p.Edge {
			act = append(act, p.Active)
		}
	}
	u := &EdgeStatsUsual{Hours: float64(int64(float64(len(ps))*esEvery.Hours()*10)) / 10}
	slices.Sort(req)
	slices.Sort(act)
	if len(req) > 0 {
		u.Requests = float64(int64(req[len(req)/2]*100)) / 100
	}
	if len(act) > 0 {
		u.Active = act[len(act)/2]
	}
	return u
}

// esSigns says what is out of the ordinary in the last minute.
func esSigns(now *EdgeStatsPoint, usual *EdgeStatsUsual, clients []EdgeStatsClient, edgeErr string) []EdgeStatsSign {
	out := []EdgeStatsSign{}
	say := func(level, f string, a ...any) { out = append(out, EdgeStatsSign{level, fmt.Sprintf(f, a...)}) }
	if edgeErr != "" {
		say("warn", "cfm-edge does not say how it is: %s", edgeErr)
	}
	for _, c := range clients {
		if n := c.Idle + c.Failed; !c.Proxy && n >= 500 && n >= 10*c.Used {
			say("warn", "%s opened %d TLS connections in the last ten minutes and asked nothing on them", c.IP, n)
		}
	}
	if now == nil {
		return out
	}
	if s := now.Served; s != nil && *s >= 5 && now.Requests < *s/2 {
		say("warn", "the edge served %.0f requests a second, and the daemon has the line of %.1f: the other numbers are too low", *s, now.Requests)
	}
	if p := now.WorkerPct; p != nil && *p >= 70 {
		level := "warn"
		if *p >= 90 {
			level = "critical"
		}
		say(level, "an edge worker uses %d %% of the connections it may have", *p)
	}
	if l := now.LateMs; l != nil && *l >= 500 {
		say("warn", "an edge worker was held up for %d ms: every visitor it had waited", *l)
	}
	if now.Shed > 0 {
		say("critical", "CFM's daemon let %d questions of the edge pass unchecked in the last minute, for it had too many at once", now.Shed)
	}
	if now.Asked >= 1 && now.AskedMs >= 50 {
		say("warn", "CFM's daemon takes %.0f ms for an answer to the edge", now.AskedMs)
	}
	if now.Requests >= 2 && now.S5xx >= now.Requests/10 {
		say("warn", "%.0f %% of the answers are errors of the server (5xx)", 100*now.S5xx/now.Requests)
	}
	if usual != nil {
		if now.Requests >= 20 && now.Requests >= 4*usual.Requests {
			say("warn", "%.0f requests a second, and %.1f are usual here", now.Requests, usual.Requests)
		}
		if a := now.Active; a != nil && *a >= 500 && *a >= 4*usual.Active {
			say("warn", "%d open connections, and %d are usual here", *a, usual.Active)
		}
	}
	return out
}

// EdgeStatsNow is the answer for a window of the last 24 hours, in at most points points (0: as many as it has). It asks
// cfm-edge, with the requests being answered.
func EdgeStatsNow(ctx context.Context, window time.Duration, points int) EdgeStats {
	live, err := edgeStatsFetch(ctx, true)
	return edgeStatsReport(time.Now(), window, points, esKept.since(0), live, err)
}

func edgeStatsReport(now time.Time, window time.Duration, points int, all []esPoint, live edgenative.Live, err error) EdgeStats {
	if points <= 0 || points > esSeries {
		points = esSeries
	}
	window = min(max(window, 5*time.Minute), 24*time.Hour)
	step := esEvery
	for window > step*time.Duration(points) {
		step += esEvery
	}
	o := EdgeStats{
		OK: true, Schema: "system.edge_stats.v1", At: now.Unix(), State: "ok",
		TLSClients: []EdgeStatsClient{}, LuaWhy: []EdgeStatsCount{}, Series: []EdgeStatsPoint{},
		WindowSec: int64(window.Seconds()), StepSec: int64(step.Seconds()), Usual: esUsual(all),
	}
	from := func(d time.Duration) []esPoint {
		i := sort.Search(len(all), func(i int) bool { return all[i].At > now.Add(-d).Unix() })
		return all[i:]
	}
	if ps := from(esNow); len(ps) > 0 {
		p := esSum(ps)
		o.Now = &p
	}
	ps := from(window)
	for len(ps) > 0 {
		id, n := ps[0].At/o.StepSec, 1
		for n < len(ps) && ps[n].At/o.StepSec == id {
			n++
		}
		o.Series = append(o.Series, esSum(ps[:n]))
		ps = ps[n:]
	}
	if err != nil {
		o.EdgeError = err.Error()
	} else {
		for _, c := range live.TLSClients {
			ip := net.ParseIP(strings.TrimSuffix(c.IP, "/64"))
			o.TLSClients = append(o.TLSClients, EdgeStatsClient{c, ip != nil && (ip.IsLoopback() || edgeban.IsTrustedProxy(ip))})
		}
		for name, n := range live.Flow.LuaWhy() {
			o.LuaWhy = append(o.LuaWhy, EdgeStatsCount{name, n})
		}
		sort.Slice(o.LuaWhy, func(i, j int) bool {
			a, b := o.LuaWhy[i], o.LuaWhy[j]
			return a.N > b.N || a.N == b.N && a.Name < b.Name
		})
		live.TLSClients = nil // they are in o.TLSClients
		// each worker wrote its own, the oldest first
		for i := range live.Doing {
			live.Doing[i].Secs = max(live.Now-live.Doing[i].Since, 0)
		}
		sort.SliceStable(live.Doing, func(i, j int) bool { return live.Doing[i].Since < live.Doing[j].Since })
		if len(live.Doing) > esDoing {
			live.Doing = live.Doing[:esDoing]
		}
		o.Edge = &live
	}
	if o.Now == nil {
		o.State = "unknown"
	}
	o.Signs = esSigns(o.Now, o.Usual, o.TLSClients, o.EdgeError)
	for _, s := range o.Signs {
		if s.Level == "critical" || o.State != "critical" {
			o.State = s.Level
		}
	}
	return o
}
