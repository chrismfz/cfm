package agent

import (
	//	"bytes"
	"context"
	"crypto/tls"
	"net/http"
	"net/url"
	"reflect"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"cfm/internal/alerts"
	"cfm/internal/edgeengine"
	"cfm/internal/firewall"
	"cfm/internal/locate"
	"cfm/internal/logging"
	"net"
)

type Config struct {
	BaseURL     string
	Token       string
	Version     string
	UserAgent   string
	Interval    time.Duration
	TLSInsecure bool
}

type Runner struct {
	client             *http.Client
	cfg                atomic.Value // holds Config
	stop               chan struct{}
	wg                 sync.WaitGroup
	once               sync.Once
	backend            firewall.Backend
	cfgDir             string
	heartbeatSuccesses uint64
	fpPull             fpPolicyPullState
	cleanPull          cleanASNPullState
	dnatProbe          dnatProbeState
	workBusySince      atomic.Int64  // unix nanos a work-loop tick started; 0 when idle
	workStuckLogAt     atomic.Int64  // unix nanos of the last "work loop busy" line
	files              fileSyncState // config-file sync state; touched only by the sync goroutine
	fileSyncRunning    atomic.Bool   // a startConfigSync goroutine is running
}

func New(cfg Config) *Runner {
	r := &Runner{
		client: &http.Client{
			Timeout: 15 * time.Second,
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{InsecureSkipVerify: cfg.TLSInsecure},
			},
		},
		stop: make(chan struct{}),
	}
	r.cfg.Store(normalize(cfg))
	return r
}

func (r *Runner) Start() {
	r.once.Do(func() {
		r.wg.Add(2)
		go r.heartbeatLoop()
		go r.loop()
	})
}
func (r *Runner) Stop() {
	select {
	case <-r.stop:
	default:
		close(r.stop)
	}
	r.wg.Wait()
}
func (r *Runner) Update(cfg Config) { r.cfg.Store(normalize(cfg)) }

// Setters so main can wire dependencies without exporting fields
func (r *Runner) SetBackend(b firewall.Backend) { r.backend = b }
func (r *Runner) SetConfigDir(dir string)       { r.cfgDir = dir }

var unblockMu sync.Mutex

func (r *Runner) fetchPendingUnblocks(ctx context.Context) {
	if !unblockMu.TryLock() {
		logging.LogfAPI("[unblock] previous run still in progress, skipping tick")
		return
	}
	defer unblockMu.Unlock()

	cfg := r.cur()
	if cfg.BaseURL == "" || cfg.Token == "" {
		return
	}

	api := &APIClient{BaseURL: cfg.BaseURL, Token: cfg.Token, HTTP: r.client}
	reqs, err := api.FetchPendingUnblocks()
	if err != nil {
		logging.LogfAPI("[unblock] fetch pending failed: %v", err)
		return
	}
	if len(reqs) == 0 {
		return
	}

	// Where-&-why search BEFORE any removal, so the nft state is still
	// intact when we capture it. Results ride back on unblock-confirm.
	found := locateUnblocks(ctx, reqs, locate.Options{BE: r.backend, ConfigDir: r.cfgDir})

	engine := "unknown"
	if m, ok := r.backend.(interface{ Engine() string }); ok {
		engine = m.Engine()
	}
	backendType := "<nil>"
	if t := reflect.TypeOf(r.backend); t != nil {
		backendType = t.String()
	}
	logging.LogfAPI("[unblock.exec] engine=%s backend_type=%s batch_size=%d", engine, backendType, len(reqs))
	api.ProcessUnblocks(ctx, r.backend, r.cfgDir, reqs, found)
}

// locateBatchTimeout bounds the where-&-why search of one batch of unblock
// requests. The search reads each source once for the whole batch, so it is
// one budget, not one per IP (it was 15s per IP, and every IP re-read every
// source: a mass unblock ran minutes of nft/fail2ban/imunify processes).
const locateBatchTimeout = 30 * time.Second

// locateUnblocks finds where each request's IP is blocked, keyed by request
// ID. Requests for an IP that doesn't parse are left out (the unblock itself
// rejects them); each request gets its own copy of the result, which the
// unblock goes on to append to.
func locateUnblocks(ctx context.Context, reqs []PendingUnblock, opts locate.Options) map[int]*locate.Result {
	var ips []string
	for _, it := range reqs {
		if net.ParseIP(strings.TrimSpace(it.IP)) != nil {
			ips = append(ips, it.IP)
		}
	}
	found := make(map[int]*locate.Result, len(reqs))
	if len(ips) == 0 {
		return found
	}
	lctx, cancel := context.WithTimeout(ctx, locateBatchTimeout)
	defer cancel()
	start := time.Now()
	res, err := locate.FindMany(lctx, ips, opts)
	if err != nil {
		logging.LogfAPI("[unblock] locate failed (%d IPs): %v", len(ips), err)
		return found
	}
	var took map[string]int64
	for _, r := range res {
		took = r.TookMS // one batch: every result carries the same times
		break
	}
	logging.LogfAPI("[unblock] located %d IPs in %s%s", len(ips), time.Since(start).Round(time.Millisecond), formatSourceTimes(took))
	for _, it := range reqs {
		r := res[it.IP]
		if r == nil {
			continue
		}
		c := *r
		c.Locations = append([]locate.Location(nil), r.Locations...)
		c.Skipped = make(map[string]string, len(r.Skipped))
		for k, v := range r.Skipped {
			c.Skipped[k] = v
		}
		found[it.ID] = &c
	}
	banReasons{store: alerts.Default(), left: banLeft(opts.BE)}.nameBans(ctx, reqs, found)
	for _, it := range reqs {
		r := found[it.ID]
		if r == nil {
			continue
		}
		for _, l := range r.Locations {
			logging.LogfAPI("[unblock.found] ip=%s source=%s list=%s action=%s match=%s reason=%q",
				it.IP, l.Source, l.List, l.Action, l.Match, l.Reason)
		}
	}
	return found
}

// workLoopStuckAfter is how long one work-loop tick may run before the
// heartbeat loop reports it. A normal tick is well under a second; each HTTP
// call is capped at 15s, so minutes means something is wedged (e.g. an unblock
// waiting on a stalled firewall backend).
const workLoopStuckAfter = 2 * time.Minute

// heartbeatLoop sends the heartbeat on its own ticker. Liveness must not wait
// on the work loop: unblocks, config sync and the policy pull make firewall
// and HTTP calls that can stall, and while they did, a shared loop sent no
// heartbeat and cfm-web reported the node offline. A work loop stuck for
// longer than workLoopStuckAfter is logged from here instead, since the loop
// itself can't report while it is stuck.
func (r *Runner) heartbeatLoop() {
	defer r.wg.Done()
	t := time.NewTicker(r.cur().Interval)
	defer t.Stop()

	r.doHeartbeat(context.Background())
	for {
		select {
		case <-r.stop:
			return
		case <-t.C:
			r.doHeartbeat(context.Background())
			r.checkWorkLoopStuck(time.Now())
		}
	}
}

// checkWorkLoopStuck logs (at most every 5 minutes) when the current work-loop
// tick has been running longer than workLoopStuckAfter.
func (r *Runner) checkWorkLoopStuck(now time.Time) {
	since := r.workBusySince.Load()
	if since == 0 {
		return
	}
	busy := now.Sub(time.Unix(0, since))
	if busy < workLoopStuckAfter {
		return
	}
	if last := r.workStuckLogAt.Load(); last != 0 && now.Sub(time.Unix(0, last)) < 5*time.Minute {
		return
	}
	r.workStuckLogAt.Store(now.UnixNano())
	logging.LogfAPI("[agent] work loop tick busy for %s (unblocks / policy pull); heartbeats continue",
		busy.Round(time.Second))
}

func (r *Runner) loop() {
	defer r.wg.Done()
	t := time.NewTicker(r.cur().Interval)
	defer t.Stop()

	// fire immediately: the enforcement store is empty on every daemon
	// restart, so waiting for the first 20s tick would open a window where an
	// armed deny silently stops biting.
	r.fetchFPPolicies(context.Background())
	r.startCleanASNPull()

	for {
		select {
		case <-r.stop:
			return
		case <-t.C:
			tickStart := time.Now()
			r.workBusySince.Store(tickStart.UnixNano())
			r.fetchPendingUnblocks(context.Background())
			r.startConfigSync()
			r.fetchFPPolicies(context.Background())
			r.startCleanASNPull()
			r.workBusySince.Store(0)
			// Close out a "work loop tick busy" report with how long it took.
			if took := time.Since(tickStart); took >= workLoopStuckAfter {
				logging.LogfAPI("[agent] work loop tick finished after %s", took.Round(time.Second))
			}
		}
		// (αν χρειαστεί dynamic interval, μπορούμε να αναδημιουργήσουμε ticker)
	}
}

func (r *Runner) cur() Config { return r.cfg.Load().(Config) }

func normalize(c Config) Config {
	if c.Interval <= 0 {
		c.Interval = 30 * time.Second
	}
	if c.UserAgent == "" {
		c.UserAgent = "cfm"
	}
	if c.BaseURL != "" && !strings.Contains(c.BaseURL, "://") {
		c.BaseURL = "https://" + c.BaseURL
	}
	return c
}

func (r *Runner) doHeartbeat(ctx context.Context) {
	cfg := r.cur()
	if cfg.BaseURL == "" || cfg.Token == "" {
		return
	}

	api := &APIClient{
		BaseURL: cfg.BaseURL,
		Token:   cfg.Token,
		HTTP:    r.client,
	}

	var hb HeartbeatRequest
	// Bounded: a stalled firewall read must never hold the heartbeat back
	// (see heartbeat_dnat.go).
	hb.DNATEnabled = r.heartbeatDNATStatus()
	if edge, edgeVer, ok := edgeengine.Detect(ctx); ok {
		hb.Edge = &edge
		hb.EdgeVersion = &edgeVer
	}
	hb.Vitals = collectVitals()

	heartbeatHost := hostForLog(cfg.BaseURL)
	if logging.DebugEnabled() {
		logging.LogfAPI("[agent] heartbeat attempt host=%s", heartbeatHost)
	}

	statusCode, duration, err := api.SendHeartbeat(ctx, cfg.Version, cfg.UserAgent, hb)
	if err != nil {
		logging.LogfAPI("[agent] heartbeat failed: %v", err)
		return
	}

	successes := atomic.AddUint64(&r.heartbeatSuccesses, 1)
	const heartbeatSuccessLogEvery = uint64(20)
	if logging.DebugEnabled() || successes%heartbeatSuccessLogEvery == 0 {
		logging.LogfAPI("[agent] heartbeat ok host=%s status=%d duration=%s successes=%d", heartbeatHost, statusCode, duration, successes)
	}
}

func hostForLog(baseURL string) string {
	u, err := url.Parse(baseURL)
	if err != nil || u.Host == "" {
		return baseURL
	}
	return u.Host
}

// formatSourceTimes is " (fail2ban 64ms, imunify360 8.9s, nft 12ms)": each
// locate source's time, sorted by name; "" without any.
func formatSourceTimes(took map[string]int64) string {
	if len(took) == 0 {
		return ""
	}
	names := make([]string, 0, len(took))
	for n := range took {
		names = append(names, n)
	}
	sort.Strings(names)
	parts := make([]string, 0, len(names))
	for _, n := range names {
		parts = append(parts, n+" "+(time.Duration(took[n])*time.Millisecond).String())
	}
	return " (" + strings.Join(parts, ", ") + ")"
}
