// internal/detectors/webdetector_register.go
package detectors

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"cfm/internal/detconf"
	"cfm/internal/edgeban"
	"cfm/internal/proxyipfilter"
	"cfm/internal/apiserver"
	"cfm/internal/clam"
	core "cfm/internal/detectors/core"
	"cfm/internal/detectors/health"
	"cfm/internal/detectors/meta"
	"cfm/internal/detectors/takeover"
	"cfm/internal/detectors/solverfarm"
	"cfm/internal/logging"
	"cfm/internal/mailtraffic"
	"cfm/internal/notify"
	"cfm/internal/persistaudit"
	webdet "cfm/internal/webdetector"
)

// webdetectorWrapped ensures that background servers (API + challenge)
// are tied to the manager's ctx, so they STOP on reload.
// Without this, hot-reload can leave orphan listeners serving a stale snapshot.
type webdetectorWrapped struct {
	eng       *webdet.Engine
	cfg       webdet.Config
	startOnce sync.Once

	// Global ignore (from [global] IGNORE_IPS/IGNORE_NETS)
	ipIgnore *IPIgnore

	// [webdetector] WAF_TEST_IPS (wafTestIPSet; nil = none): the bridge
	// keeps no state for them and their WAF hits only reach cfm.waf.log.
	wafTest func(string) bool

	// Track background servers so hot-reload waits for ports to be free.
	srvWG    sync.WaitGroup
	stopOnce sync.Once
	chalSrv  *webdet.ChallengeServer

	// External alerts coming from background components (e.g. challenge server
	// abuse self-protection). These are drained into the normal RunOnce(out)
	// channel so the section sink (API/firewall/notifier + our logs) handles them.
	extMu   sync.Mutex
	extQ    chan core.Alert
	extDrop uint64
}

var (
	webdetRoutesOnce    sync.Once
	webdetRoutesMounted bool // set inside the Once (tests: init mounted them)
	webdetRoutesMu      sync.RWMutex
	webdetRoutesH       http.Handler = webdetNotRunning
)

// webdetNotRunning answers the engine's prefixes until an engine has
// started (a node with the web detector off, such as a mail-only node): a
// JSON 503, never the dashboard HTML the catch-all would serve, and only to
// an authenticated caller, as the engine's own routes.
var webdetNotRunning = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
	if !webdet.RequireScopedOrAdmin(w, r) {
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusServiceUnavailable)
	_, _ = w.Write([]byte(`{"error":"the web detector is not running on this node ([webdetector] disabled or not started)","available":false}` + "\n"))
})

// registerWebdetRoutes mounts the engine's prefixes on the shared apiserver
// once, at package init: a node whose web detector never starts still
// answers them (webdetNotRunning) instead of falling through to the
// dashboard catch-all.
func registerWebdetRoutes() {
	webdetRoutesOnce.Do(func() {
		webdetRoutesMounted = true
		apiserver.Register(mountWebdetRoutes)
	})
}

// mountWebdetRoutes puts the engine's prefixes on m. The canonical prefix
// list lives NEXT TO the engine's route table (webdet.SharedAPIPrefixes) and
// a test pairs the two — a route group missing a proxied prefix falls
// through to the dashboard catch-all and callers get HTML instead of JSON
// (bit us with /api/v1/http3/ and again with /api/v1/clam/).
func mountWebdetRoutes(m *http.ServeMux) {
	for _, prefix := range webdet.SharedAPIPrefixes() {
		m.HandleFunc(prefix, webdetRoutesProxy)
	}
}

func setWebdetRoutesHandler(h http.Handler) {
	if h == nil {
		h = webdetNotRunning
	}
	webdetRoutesMu.Lock()
	webdetRoutesH = h
	webdetRoutesMu.Unlock()
}

// webdetRoutesProxy serves the engine's routes on the shared apiserver mux.
// The engine's route table checks the caller's identity itself
// (webdet.RegisterHTTP / requireIdentity).
func webdetRoutesProxy(w http.ResponseWriter, r *http.Request) {
	webdetRoutesMu.RLock()
	h := webdetRoutesH
	webdetRoutesMu.RUnlock()
	h.ServeHTTP(w, r)
}

func validateChallengeHostPatterns(key string, entries []string) error {
	for _, entry := range entries {
		if entry == "" {
			continue
		}
		if strings.Contains(entry, "*") && !strings.HasPrefix(entry, "*.") && !strings.HasSuffix(entry, ".*") {
			return fmt.Errorf("%s entry %q is invalid: supported wildcards are only leading \"*.example.com\" or trailing \"label.*\" patterns", key, entry)
		}
	}
	return nil
}

func parseIPScoreRules(raw string) []webdet.IPScoreRule {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	var rules []webdet.IPScoreRule
	parts := strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || r == ';' })
	for _, part := range parts {
		p := strings.TrimSpace(part)
		if p == "" {
			continue
		}
		kv := strings.SplitN(p, ":", 2)
		if len(kv) != 2 {
			continue
		}
		act := strings.ToLower(strings.TrimSpace(kv[0]))
		min, err := strconv.ParseFloat(strings.TrimSpace(kv[1]), 64)
		if err != nil {
			continue
		}
		rules = append(rules, webdet.IPScoreRule{Action: act, MinScore: min})
	}
	sort.SliceStable(rules, func(i, j int) bool { return rules[i].MinScore > rules[j].MinScore })
	return rules
}

func (w *webdetectorWrapped) enqueueExternal(a core.Alert) {
	if w == nil {
		return
	}
	w.extMu.Lock()
	q := w.extQ
	w.extMu.Unlock()
	if q == nil {
		return
	}
	select {
	case q <- a:
	default:
		// bounded queue: drop if overloaded (still log once in a while)
		w.extMu.Lock()
		w.extDrop++
		drops := w.extDrop
		w.extMu.Unlock()
		if drops == 1 || drops%1000 == 0 {
			ip := ""
			if a.Extra != nil {
				ip = a.Extra["ip"]
			}
			logging.Logf("[webdetector] external alert queue full: dropped=%d (kind=%s ip=%s)", drops, a.Kind, ip)
		}
	}
}

func (w *webdetectorWrapped) drainExternal(out chan<- core.Alert) {
	if out == nil {
		return
	}
	w.extMu.Lock()
	q := w.extQ
	w.extMu.Unlock()
	if q == nil {
		return
	}
	for {
		select {
		case a := <-q:
			out <- a
		default:
			return
		}
	}
}

// EdgeSockPaths are the sockets this detector serves the edge on: its
// bridge's (when the bridge is on) and its log ingest's, for the manager's
// RetainEdgeSockets.
func (w *webdetectorWrapped) EdgeSockPaths() []string {
	var p []string
	if b := w.eng.NginxBridge(); b != nil && b.Enabled() {
		p = append(p, b.SockPath())
	}
	if s := w.eng.IngestSocketRef(); s != nil {
		p = append(p, s.SockPath())
	}
	return p
}

func (w *webdetectorWrapped) Name() string         { return w.eng.Name() }
func (w *webdetectorWrapped) Every() time.Duration { return w.eng.Every() }

func (w *webdetectorWrapped) RunOnce(ctx context.Context, out chan<- core.Alert) error {
	w.startOnce.Do(func() {
		SetNginxBridge(nil) // reset; wired to the engine bridge below

		// IMPORTANT:
		// ctx here is a per-run watchdog ctx (timeout) from runOnceSafeTimed.
		// If we bind background servers to it, they will be shut down at the end
		// of every tick and ports will never stay open.
		pctx := parentCtxFrom(ctx)
		if pctx == nil {
			pctx = ctx
		}

		// Build per-engine mux and hot-swap it behind a stable proxy route.
		// This avoids duplicate ServeMux registrations on detector reload while
		// still exposing the newest engine state through the shared apiserver.
		localMux := http.NewServeMux()
		w.eng.RegisterHTTP(localMux)
		setWebdetRoutesHandler(localMux)

		registerWebdetRoutes() // normally already done at init
		logging.Logf("[webdetector] routes handler updated")

		if strings.TrimSpace(w.cfg.APIListen) != "" {
			logging.Logf("[webdetector] API_LISTEN is deprecated and ignored; using shared apiserver")
		}

		// Log ingest Unix socket (preferred source for cfm-edge via
		// log_by_lua_block). Runs unconditionally — if nothing connects, the
		// arbiter transparently falls back to the file tailer. Zero config.
		// The socket outlives this Engine (webdet ingest_listener.go): Serve
		// only makes this Engine the one its lines feed.
		if sock := w.eng.IngestSocketRef(); sock != nil {
			w.srvWG.Add(1)
			go func() {
				defer w.srvWG.Done()
				if err := sock.Serve(pctx, w.eng); err != nil {
					logging.Logf("[webdetector] ingest socket exited: %v", err)
				}
			}()
		}

		// NginxBridge decision socket — same lifecycle as API server. Edge mode
		// is the only mode: the bridge is always constructed and always serves.
		// (Stale legacy challenge-DNAT state is shed by EnsureBase's one-shot
		// cleanup in the firewall backends.)
		if b := w.eng.NginxBridge(); b != nil {

			// expose to sinks so challenge enforcement goes through the bridge
			ResetClamBridgeWireState()
			SetNginxBridge(b)

			// wire bypass so handleDecision respects IGNORE_IPS/IGNORE_NETS
			if w.ipIgnore != nil {
				b.SetBypassFunc(w.ipIgnore.ShouldIgnore)
			}
			// Set every time (nil included): a reload that empties
			// WAF_TEST_IPS must clear the previous list.
			b.SetWAFTestFunc(w.wafTest)
			// The v2-reject holds live outside the bridge: re-impose them on
			// this one, so a config reload cannot be used to wait one out.
			// After the bypass wiring, so an IP added to IGNORE_IPS is dropped.
			b.RestoreMalpathHolds()
			// Same for the unsolved-challenge holds (enforce mode only).
			b.RestoreUnsolvedHolds()
			_ = TryWireClamBridge()

			go b.RunExpireLoop(pctx)
			w.srvWG.Add(1)
			go func() {
				defer w.srvWG.Done()
				if err := b.ServeDecisions(pctx); err != nil {
					logging.Logf("[webdetector] nginx bridge exited: %v", err)
				}
			}()
		}

		// Challenge token: [webdetector] CHALLENGE_TOKEN, pinned by the manager
		// to the hostsecrets resolution (the per-host store, created once from
		// detectors.conf or generated). If unset ("" when even
		// generation failed), the challenge server logs a warning and uses an
		// ephemeral per-process key.
		webdet.SetChallengeToken(w.cfg.ChallengeToken)

		// Challenge server + nft redirect rules (ctx-bound)
		if w.cfg.ChallengeHTTPListen != "" {
			srv := webdet.NewChallengeServer(fwBackend)
			w.chalSrv = srv

			// Global ignore: [global] IGNORE_IPS / IGNORE_NETS
			if w.ipIgnore != nil {
				srv.SetIPIgnore(w.ipIgnore.ShouldIgnore, w.ipIgnore.LogIgnoredReports())
			}

			// Challenge abuse blocking knobs
			if w.cfg.ChallengeAbuseEnabled {
				srv.SetAbuseConfig(
					true,
					w.cfg.ChallengeAbuseWindow,
					w.cfg.ChallengeAbuseBadN,
					w.cfg.ChallengeAbuseBlockTTL,
					w.cfg.ChallengeAbuseCooldown,
				)
			}

			// Separate access log for [challenge_http] lines
			if w.cfg.ChallengeAccessLogPath != "" {
				srv.SetAccessLogPath(w.cfg.ChallengeAccessLogPath)
			}

			// Make cookie + OK TTL match configured cookie life
			if w.cfg.ChallengeCookieLife > 0 {
				srv.SetCookieLife(w.cfg.ChallengeCookieLife)
			}

			// Wire the bridge so solve → ClearIP (the edge release path).
			if b := w.eng.NginxBridge(); b != nil {
				srv.SetNginxBridge(b)
			}

			// Hook solved logging into detectors layer (adds enrichment + lets us emit "expired" elsewhere).
			webdet.SetChallengeSolvedHook(func(s webdet.ChallengeSolve) {
				// Look up WAF/detector reason + rule id BEFORE bridge.ClearIP()
				// deletes the entry. The hook is called before ClearIP in
				// challenge_server.go, so this is safe.
				reason := ""
				wafRuleID := 0
				if b := w.eng.NginxBridge(); b != nil {
					reason = b.GetReason(s.IP)
					wafRuleID = b.GetWAFRuleID(s.IP)
				}
				logChallengeSolved(s, reason, wafRuleID)

				// Record solve in challenge API store (best-effort)
				w.eng.RecordChallengeSolved(s)

			})

			// Rung-1 rejections (result=v2_reject) get their own durable row,
			// never the solved path above: a reject cleared nothing. The
			// reject's log line is written by the challenge server itself.
			webdet.SetChallengeV2RejectHook(func(s webdet.ChallengeSolve) {
				w.eng.RecordChallengeV2Reject(s)
				// A malpath-marked IP that fails the rung (webdet
				// CHALLENGE_V2_PATHS_REJECT_BAN): every reject holds the
				// malpath challenge for an hour, so it cannot be waited out;
				// a second failed visit is banned — the section sink applies
				// the BLOCK policy, the edge ban and the notification.
				rv := webdet.NoteChallengeV2PathsReject(s, time.Now())
				if rv.Hold() {
					if b := w.eng.NginxBridge(); b != nil && b.HoldChallengeIP(s.IP, webdet.ChallengeV2PathsRejectHold) && rv.NewVisit {
						logging.LogfCHALLENGES("[challenge_v2_malpath_hold] ip=%s host=%s visits=%d hold=%s", s.IP, webdet.LogToken(s.Host), rv.Visits, webdet.ChallengeV2PathsRejectHold)
					}
				}
				if rv.Ban {
					n := rv.Visits
					sample := fmt.Sprintf("[challenge_v2_malpath_reject] ip=%s host=%s uri=%s visits=%d hs=%d tells=%s", s.IP, webdet.LogToken(s.Host), webdet.LogURI(s.URI), n, s.HumanityScore, s.HumanityTells)
					logging.LogfCHALLENGES("%s", sample)
					w.enqueueExternal(core.Alert{
						Kind:    "WEB/CHALLENGE_V2_MALPATH_REJECT",
						Key:     s.IP,
						When:    time.Now(),
						Count:   n,
						Samples: []string{sample},
						Extra: map[string]string{
							"ip":      s.IP,
							"host":    s.Host,
							"uri":     s.URI,
							"visits":  fmt.Sprintf("%d", n),
							"hs":      fmt.Sprintf("%d", s.HumanityScore),
							"tells":   s.HumanityTells,
							"reason":  "challenge_v2_malpath_reject",
						},
					})
				}
			})

			// Hook WAF trigger events (from cfm_waf.lua via POST /nginx/ip)
			// into cfm.waf.log as one JSON record per trigger. The matching
			// "solved" entry lands in cfm.challenges.log with the same
			// reason + waf_rule_id so the two halves correlate.
			// action = "logonly", "challenge", "challenge_v2" or "block";
			// reason = "WAF_XSS", "WAF_TRAVERSAL", etc.
			if b := w.eng.NginxBridge(); b != nil {
				b.SetTriggerHook(func(ip, action, reason string, ttl time.Duration, host, uri, method string, wafRuleID int, ua, referer, contentType, fingerprint string, alsoRuleIDs []int, cfWorker string) {
					var asn uint
					var asnName, country, countryISO string
					if enr := w.eng.Enricher(); enr != nil {
						r := enr.LookupGeoFast(ip) // Country/ASN only; avoid blocking PTR rDNS
						asn = r.ASN
						asnName = r.ASNName
						country = r.Country
						countryISO = r.CountryISO
					}

					// One JSON object per trigger to cfm.waf.log. The
					// previous split (compact text in cfm.waf.log + a
					// sampled JSON in cfm.waf.sampled.log) is gone —
					// every record carries enrichment + per-request
					// forensic fields (UA / Referer / Content-Type).
					entry := map[string]any{
						"ip":          ip,
						"host":        host,
						"uri":         uri,
						"method":      method,
						"action":      action,
						"reason":      reason,
						"waf_rule_id": wafRuleID,
						"ttl_sec":     int(ttl / time.Second),
						"ua":          ua,
						"referer":     referer,
						"ct":          contentType,
						"asn":         asn,
						"asn_name":    asnName,
						"country":     country,
						"country_iso": countryISO,
					}
					if len(alsoRuleIDs) > 0 {
						entry["also_rule_ids"] = alsoRuleIDs
					}
					if cfWorker != "" {
						entry["cf_worker"] = cfWorker
					}
					// A WAF test address (WAF_TEST_IPS): logged, marked, and
					// nothing else: no history row, no autoblock event.
					wafTest := b.IsWAFTestIP(ip)
					if wafTest {
						entry["test"] = true
					}
					if buf, err := json.Marshal(entry); err == nil {
						logging.LogfWAF("%s", string(buf))
					}
					if wafTest {
						return
					}

					w.eng.RecordWAFTrigger(ip, host, uri, method, action, reason, ttl, asn, asnName, country, countryISO, wafRuleID, ua, referer, contentType, fingerprint, alsoRuleIDs, cfWorker)
				})

				// NEW: Hook per-request observations (e.g. the edge WAF returned 403)
				// into the webdetector engine so the existing "403 after X tries"
				// logic can escalate to firewall blocks normally (no double log parsing).
				b.SetObserveHook(func(ip, host, uri, method string, status int, reason string, wafRuleID int, ua string) {
					// Non-blocking: InjectObserved takes e.mu.Lock but returns fast.
					// Called from bridge's HTTP handler goroutine; must not block.
					w.eng.InjectObserved(ip, host, uri, method, status, reason, wafRuleID, ua)
				})

				// Hit-rate denominator persistence: Lua periodically flushes
				// the per-(hour,host) inspection counter snapshot. Each row is
				// an absolute count for the bucket; UPSERT-on-conflict is what
				// makes repeated pushes safe.
				b.SetWAFStatsHook(func(hourUnix int64, host string, count int) {
					w.eng.RecordWAFInspected(hourUnix, host, count)
				})

			}

			// Hook challenge-server abuse into the unified detector sink.
			// This produces a new alert kind: WEB/CHALLENGE_SERVER_ABUSE
			webdet.SetChallengeAbuseHook(func(ip, host, uri string, status int, badN int, window, blockTTL, cooldown time.Duration) {
				now := time.Now()
				a := core.Alert{
					Kind:    "WEB/CHALLENGE_SERVER_ABUSE",
					Key:     ip,
					When:    now,
					Count:   badN,
					Samples: []string{fmt.Sprintf("[challenge_abuse] ip=%s host=%s bad>=%d window=%s status=%d uri=%s block_ttl=%s cooldown=%s", ip, host, badN, window.String(), status, uri, blockTTL.String(), cooldown.String())},
					Extra: map[string]string{
						"ip":        ip,
						"host":      host,
						"uri":       uri,
						"status":    fmt.Sprintf("%d", status),
						"badN":      fmt.Sprintf("%d", badN),
						"window":    window.String(),
						"block_ttl": blockTTL.String(),
						"cooldown":  cooldown.String(),
						"reason":    "challenge_server_abuse",
					},
				}
				w.enqueueExternal(a)
			})

			// Start in goroutine so RunOnce never blocks. Also detect if Start()
			// stalls with a small timeout (best-effort watchdog).
			started := make(chan error, 1)
			w.srvWG.Add(1)
			go func() {
				defer w.srvWG.Done()
				started <- srv.Start(pctx, w.cfg.ChallengeHTTPListen)
			}()

			select {
			case err := <-started:
				if err != nil {
					logging.Logf("[webdetector] challenge server start failed: %v", err)
				}
			case <-time.After(5 * time.Second):
				logging.Logf("[webdetector] challenge server start timeout (still starting)")
			}

		}
	})

	// nft table reloads (e.g. autoblock/loadAll paths).

	// Flush any external alerts that were queued by background components
	// (e.g. challenge-server abuse), before we do the ingest pass.
	w.drainExternal(out)

	err := w.eng.RunOnce(ctx, out)

	// Drain again after ingest pass (in case abuse triggers during RunOnce()).
	w.drainExternal(out)

	// On shutdown (reload), wait for background servers to actually exit so
	// ports are free before the new instance starts.
	// Use the long-lived parent ctx, not the per-run ctx.
	pctx := parentCtxFrom(ctx)
	if pctx == nil {
		pctx = ctx
	}

	if pctx.Err() != nil {
		w.stopOnce.Do(func() {
			SetNginxBridge(nil) // avoid stale pointer after reload
			webdet.SetChallengeAbuseHook(nil)
			if b := w.eng.NginxBridge(); b != nil {
				b.SetTriggerHook(nil)
				b.SetObserveHook(nil)
			}
			waitCtx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
			defer cancel()

			if w.chalSrv != nil {
				_ = w.chalSrv.Wait(waitCtx)
			}

			done := make(chan struct{})
			go func() {
				w.srvWG.Wait()
				close(done)
			}()

			select {
			case <-done:
			case <-waitCtx.Done():
				logging.Logf("[webdetector] server shutdown wait timeout")
			}
		})
	}

	return err

}

type folderScanStats struct {
	DirsSeen      int
	FilesSeen     int
	MatchedFiles  int
	StateHits     int
	SampleMatched []string
}

func scanFolderSourceForDebug(dir, glob string, recursive bool, st *core.State, section string) folderScanStats {
	stats := folderScanStats{}
	if strings.TrimSpace(glob) == "" {
		glob = "*.log"
	}

	_ = filepath.WalkDir(dir, func(path string, de os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if de.IsDir() {
			stats.DirsSeen++
			if !recursive && path != dir {
				return filepath.SkipDir
			}
			return nil
		}
		stats.FilesSeen++

		base := filepath.Base(path)
		lb := strings.ToLower(base)
		if strings.HasSuffix(lb, ".gz") || strings.HasSuffix(lb, ".bz2") || strings.HasSuffix(lb, ".xz") ||
			strings.HasSuffix(lb, ".zst") || strings.HasSuffix(lb, ".zip") {
			return nil
		}
		if ok, _ := filepath.Match(glob, base); !ok {
			return nil
		}
		if info, e := os.Stat(path); e != nil || !info.Mode().IsRegular() {
			return nil
		}

		stats.MatchedFiles++
		if len(stats.SampleMatched) < 8 {
			stats.SampleMatched = append(stats.SampleMatched, path)
		}
		if st != nil {
			if _, ok := st.Get(core.FileStateKey(section, path)); ok {
				stats.StateHits++
			}
		}
		return nil
	})

	return stats
}

// defaultEdgeSock is the bridge socket the daemon listens on when
// detectors.conf names neither EDGE_SOCK nor its old name OPENRESTY_SOCK. It
// is the path the edge Lua dials (cfm_cfg.lua sock_path) and the stock
// EDGE_SOCK value; it used to be /var/run/cfm_nginx.sock, which no edge
// dials, so a conffile without the line left the edge with no bridge.
// TestReferenceConfigMatchesRuntimeDefaults pins all three equal.
const defaultEdgeSock = "/var/run/cfm/cfm_nginx.sock"

func init() {
	registerWebdetRoutes()
	meta.Register(meta.DetectorMeta{
		TypeKey:          "webdetector",
		Title:            "Web detector",
		Description:      "HTTP anomaly/challenge detector and bridge.",
		DefaultsTemplate: map[string]string{"ENABLED": "1", "EVERY": "2s", "WINDOW": "2m", "BLOCK": "dryrun"},
		ExamplePresets: []meta.Preset{
			{ID: "generic", Title: "Generic", Description: "Generic shared web stack defaults.", Template: map[string]string{"CHALLENGE_MODE": "on"}},
			{ID: "cpanel", Title: "cPanel", Description: "cPanel reverse-proxy style deployment.", Template: map[string]string{"CHALLENGE_MODE": "on", "TRUST_PROXY_HEADERS": "1"}},
		},
		LeniencySupported:   true,
		LeniencyRecommended: true,
	})
	Register("webdetector", func(section string, kv, global KV) (core.PeriodicDetector, error) {
		defEvery := kvDur(global, "DEFAULT_EVERY", 5*time.Second)
		defWindow := kvDur(global, "DEFAULT_WINDOW", 120*time.Second)
		defCooldown := kvDur(global, "DEFAULT_COOLDOWN", 10*time.Minute)
		// Global cooldown used by challenge logic (can be overridden in [webdetector]).
		defChalCooldown := kvDur(global, "CHALLENGE_COOLDOWN", 30*time.Minute)
		chalCooldown := kvDur(kv, "CHALLENGE_COOLDOWN", defChalCooldown)

		useEnrich := kvBool(kv, "ENRICH", kvBool(global, "ENRICH", true))
		usePTR := kvBool(kv, "PTR", kvBool(global, "PTR", true))
		rawDirs := kvStrClean(kv, "ENRICH_DIRS", kvStr(global, "ENRICH_DIRS", ""))

		var dirs []string
		if rawDirs != "" {
			for _, f := range strings.FieldsFunc(rawDirs, func(r rune) bool {
				return r == ',' || r == ':' || r == ' ' || r == '\t'
			}) {
				if f != "" {
					dirs = append(dirs, f)
				}
			}
		}

		cfg := webdet.Config{
			Mode:        strings.ToLower(kvStrClean(kv, "MODE", "file")),
			LogPath:     kvStrClean(kv, "LOG_PATH", "/var/log/apache2/access_cfm_tsv.log"),
			LogDir:      kvStrClean(kv, "LOG_DIR", ""),
			Recursive:   kvBool(kv, "RECURSIVE", false),
			Glob:        kvStrClean(kv, "GLOB", "*.log"),
			StartAtEnd:  kvBool(kv, "START_AT_END", true),
			Every:       kvDur(kv, "EVERY", defEvery),
			Window:      kvDur(kv, "WINDOW", defWindow),
			Cooldown:    kvDur(kv, "COOLDOWN", defCooldown),
			SampleLimit: kvInt(kv, "SAMPLE_LIMIT", 20),

			UseEnrich:  useEnrich,
			UsePTR:     usePTR,
			EnrichDirs: dirs,

			LongFactor: kvInt(kv, "LONG_FACTOR", 10),
			MinScore:   kvFlt(kv, "MIN_SCORE", webdet.DefaultMinScore),

			// Deprecated: webdetector routes are now served by the shared apiserver.
			APIListen: kvStrClean(kv, "API_LISTEN", ""),

			ChallengeHTTPListen: kvStrClean(kv, "CHALLENGE_HTTP_LISTEN", ""),

			// Separate per-request access log for the challenge server ([challenge_http] lines).
			ChallengeAccessLogPath: kvStrClean(kv, "CHALLENGE_ACCESS_LOG", "/var/log/cfm/challenge.access.log"),

			// Challenge abuse blocking (only if enabled)
			ChallengeAbuseEnabled:  kvBool(kv, "CHALLENGE_ABUSE_ENABLED", false),
			ChallengeAbuseWindow:   kvDur(kv, "CHALLENGE_ABUSE_WINDOW", 10*time.Second),
			ChallengeAbuseBadN:     kvInt(kv, "CHALLENGE_ABUSE_BAD_N", 15),
			ChallengeAbuseBlockTTL: kvDur(kv, "CHALLENGE_ABUSE_BLOCK_TTL", 1*time.Hour),
			ChallengeAbuseCooldown: kvDur(kv, "CHALLENGE_ABUSE_COOLDOWN", 30*time.Minute),

			ChallengeToken: kvStrClean(kv, "CHALLENGE_TOKEN", ""),

			// The in-path edge (cfm-edge) — always on. OPENRESTY_MODE is
			// deprecated and ignored (a warning is logged below when it is
			// explicitly set to 0). Each EDGE_* knob still reads its
			// OPENRESTY_* name when only that is set (detconf.EdgeKey).
			OpenRestySock:        kvStrClean(kv, detconf.EdgeKey(kv, "EDGE_SOCK"), defaultEdgeSock),
			OpenRestyToken:       kvStrClean(kv, detconf.EdgeKey(kv, "EDGE_TOKEN"), ""),
			OpenRestyBridgeTrace: edgeBridgeTrace(kv),

			OpenRestyOkIPTTL: edgeOkIPTTL(kv),

			// How long the solved cookie should live. If unset/0 => inherit CHALLENGE_COOLDOWN.
			ChallengeCookieLife: 0,
			ChallengeCooldown:   chalCooldown,

			// Sliding clearance: re-mint cfm_clearance on every accepted
			// request so active panel/webmail users don't get re-challenged
			// mid-session. Defaults to on; set CHALLENGE_COOKIE_REFRESH=0 to
			// keep the original fixed-exp behavior.
			ChallengeCookieRefresh: kvBool(kv, "CHALLENGE_COOKIE_REFRESH", true),

			// Challenge emit controls:
			// - CHALLENGE_LOG=0 disables [challenge] logs
			// - CHALLENGE_NOTIFY=0 disables Alert emissions (notifications)
			// (CHALLENGE_NOTIFICATION is accepted as an alias)
			ChallengeLog:    kvBool(kv, "CHALLENGE_LOG", true),
			ChallengeNotify: kvBool(kv, "CHALLENGE_NOTIFY", kvBool(kv, "CHALLENGE_NOTIFICATION", true)),

			IP404Count:    kvInt(kv, "IP404_COUNT", 0),
			IP403Count:    kvInt(kv, "IP403_COUNT", 0),
			IP403WAFCount: kvInt(kv, "IP403WAF_COUNT", 0),

			// 40x combo (403+404) detector
			IP40xComboCount:       kvInt(kv, "IP40X_COMBO", 0),
			IP40xComboUniquePaths: kvInt(kv, "IP40X_UNIQUE_PATHS", 0),
			IP40xFloodMinSharePct: kvInt(kv, "IP40X_MIN_SHARE_PCT", 0),

			AgentCount:   kvInt(kv, "AGENT_COUNT", 0),
			MalPathCount: kvInt(kv, "MALPATH_COUNT", 0),

			// Challenge-only paths (like MALPATH but for CHALLENGE action)
			ChallengePathsEnabled: kvBool(kv, "CHALLENGE_PATHS", false),
			ChallengePathsFile:    kvStrClean(kv, "CHALLENGE_PATHS_FILE", webdet.DefaultMalPathFile),
			ChallengePathsCount:   kvInt(kv, "CHALLENGE_PATHS_COUNT", 1),
			ChallengePathsTTL:     kvDur(kv, "CHALLENGE_PATHS_TTL", 30*time.Minute),

			// -------------------------------------------------------------------
			// NEW: Unique-based challenge filters (phase 1: challenge-only)
			// -------------------------------------------------------------------
			ChallengeIPUniqPathsEnabled: kvBool(kv, "CHALLENGE_IP_UNIQPATHS_ENABLED", false),
			ChallengeIPUniqPathsMin:     kvInt(kv, "CHALLENGE_IP_UNIQPATHS_MIN", 0),
			ChallengeIPUniqPathsTTL:     kvDur(kv, "CHALLENGE_IP_UNIQPATHS_TTL", 0),
			ChallengeIPUniqPathsCap:     kvInt(kv, "CHALLENGE_IP_UNIQPATHS_CAP", 0),

			ChallengeIPUniqHostsEnabled: kvBool(kv, "CHALLENGE_IP_UNIQHOSTS_ENABLED", false),
			ChallengeIPUniqHostsMin:     kvInt(kv, "CHALLENGE_IP_UNIQHOSTS_MIN", 0),
			ChallengeIPUniqHostsTTL:     kvDur(kv, "CHALLENGE_IP_UNIQHOSTS_TTL", 0),
			ChallengeIPUniqHostsCap:     kvInt(kv, "CHALLENGE_IP_UNIQHOSTS_CAP", 0),

			ChallengeVhostUniqPathsEnabled: kvBool(kv, "CHALLENGE_VHOST_UNIQPATHS_ENABLED", false),
			ChallengeVhostUniqPathsMin:     kvInt(kv, "CHALLENGE_VHOST_UNIQPATHS_MIN", 0),
			ChallengeVhostUniqPathsOff:     kvInt(kv, "CHALLENGE_VHOST_UNIQPATHS_OFF", 0),
			ChallengeVhostUniqPathsTTL:     kvDur(kv, "CHALLENGE_VHOST_UNIQPATHS_TTL", 0),
			ChallengeVhostUniqPathsCap:     kvInt(kv, "CHALLENGE_VHOST_UNIQPATHS_CAP", 0),

			ChallengeIPRPSMin:       kvFlt(kv, "CHALLENGE_RPS_TOTAL_MIN", 0),
			ChallengeIP4xxRPSMin:    kvFlt(kv, "CHALLENGE_RPS_4XX_MIN", 0),
			ChallengeIP5xxRPSMin:    kvFlt(kv, "CHALLENGE_RPS_5XX_MIN", 0),
			ChallengeIPErrRatioMin:  kvFlt(kv, "CHALLENGE_ERR_RATIO_MIN", 0),
			ChallengeIPPostRatioMin: kvFlt(kv, "CHALLENGE_POST_RATIO_MIN", 0),
			ChallengeIPNoUAMin:      kvInt(kv, "CHALLENGE_NO_UA_MIN", 0),
			// UA churn (2026-12-08: read for the first time, log-only by
			// default: one would_challenge line per client per TTL; 0 = off).
			ChallengeIPUniqUAMin:  kvInt(kv, "CHALLENGE_UNIQUA_MIN", 0),
			ChallengeIPUniqUATTL:  kvDur(kv, "CHALLENGE_UNIQUA_TTL", 20*time.Minute),
			ChallengeIPUniqUACap:  kvInt(kv, "CHALLENGE_UNIQUA_CAP", 64),
			ChallengeIPUniqUAMode: kvStrClean(kv, "CHALLENGE_UNIQUA_MODE", "log"),

			// VHOST-wide challenge knobs
			ChallengeSuspiciousVHost:     kvBool(kv, "CHALLENGE_SUSPICIOUS_VHOST", false),
			ChallengeSuspiciousScoreOn:   kvFlt(kv, "CHALLENGE_SUSPICIOUS_VHOST_SCORE_ON", 0),
			ChallengeSuspiciousScoreOff:  kvFlt(kv, "CHALLENGE_SUSPICIOUS_VHOST_SCORE_OFF", 0),
			ChallengeSuspiciousMinUniqIP: kvInt(kv, "CHALLENGE_SUSPICIOUS_VHOST_MIN_UNIQIP", 0),
			ChallengeSuspiciousHolddown:  kvDur(kv, "CHALLENGE_SUSPICIOUS_VHOST_HOLDDOWN", 0),

			// Volume floor (request-rate). 0 disables; enforce=false = log-only burn-in.
			ChallengeSuspiciousMinRPS:        kvFlt(kv, "CHALLENGE_SUSPICIOUS_VHOST_MIN_RPS", 0),
			ChallengeSuspiciousMinRPSEnforce: kvBool(kv, "CHALLENGE_SUSPICIOUS_VHOST_MIN_RPS_ENFORCE", false),
			// P2: the score alone arms nothing unless this is on (2026-12-11).
			ChallengeSuspiciousScoreArm: kvBool(kv, "CHALLENGE_SUSPICIOUS_VHOST_SCORE_ARM", false),
			// Neither CFM's own challenge requests nor the score hold an arm (2026-12-24).
			ChallengeSuspiciousCountOwn:  kvBool(kv, "CHALLENGE_SUSPICIOUS_VHOST_COUNT_OWN", false),
			ChallengeSuspiciousScoreHold: kvBool(kv, "CHALLENGE_SUSPICIOUS_VHOST_SCORE_HOLD", false),

			// Abuse-shadow (entity signals, log-only but for form_abuse and ref_join).
			AbuseShadow:              kvBool(kv, "ABUSE_SHADOW", true),
			AbuseShadowRateOutlier:   kvBool(kv, "ABUSE_SHADOW_RATE_OUTLIER", true),
			AbuseShadowDatacenter:    kvBool(kv, "ABUSE_SHADOW_DATACENTER", true),
			AbuseShadowGoodbotExempt: kvBool(kv, "ABUSE_SHADOW_GOODBOT_EXEMPT", true),
			AbuseShadowRateK:         kvFlt(kv, "ABUSE_SHADOW_RATE_K", 0),
			AbuseShadowRateFloor:     kvFlt(kv, "ABUSE_SHADOW_RATE_FLOOR", 0),
			AbuseShadowRateSkewMin:   kvFlt(kv, "ABUSE_SHADOW_RATE_SKEW_MIN", 0),
			AbuseShadowRateMinReq:    kvInt(kv, "ABUSE_SHADOW_RATE_MINREQ", 0),
			AbuseShadowRateCost:      kvFlt(kv, "ABUSE_SHADOW_RATE_COST", 0),

			// Signal F (facet / query-cardinality expansion). Default-on under the
			// AbuseShadow master, so an already-deployed ABUSE_SHADOW=1 starts
			// collecting on the next binary upgrade with no per-node config edit.
			// Thresholds resolve to safe defaults in facetShadowCfg() when 0.
			AbuseShadowFacet:             kvBool(kv, "ABUSE_SHADOW_FACET", true),
			AbuseShadowFacetMinURLs:      kvInt(kv, "ABUSE_SHADOW_FACET_MIN_URLS", 0),
			AbuseShadowFacetMinExpansion: kvFlt(kv, "ABUSE_SHADOW_FACET_MIN_EXPANSION", 0),
			AbuseShadowFacetCap:          kvInt(kv, "ABUSE_SHADOW_FACET_CAP", 0),

			// Signal G (origin cost pressure). Default-on under the master; thresholds
			// resolve to safe defaults in costShadowCfg() when 0.
			AbuseShadowCost:        kvBool(kv, "ABUSE_SHADOW_COST", true),
			AbuseShadowCostMinFrac: kvFlt(kv, "ABUSE_SHADOW_COST_MIN_FRAC", 0),
			AbuseShadowCostMinReq:  kvInt(kv, "ABUSE_SHADOW_COST_MIN_REQ", 0),
			AbuseShadowCostMinRPS:  kvFlt(kv, "ABUSE_SHADOW_COST_MIN_RPS5XX", 0),

			// Signal H (datacenter-ASN fraction, verified-gated). Default-on under the
			// master; thresholds resolve to safe defaults in dcFracShadowCfg() when 0.
			AbuseShadowDCFrac:        kvBool(kv, "ABUSE_SHADOW_DCFRAC", true),
			AbuseShadowDCFracMinFrac: kvFlt(kv, "ABUSE_SHADOW_DCFRAC_MIN_FRAC", 0),
			AbuseShadowDCFracMinReq:  kvInt(kv, "ABUSE_SHADOW_DCFRAC_MIN_REQ", 0),
			AbuseShadowDCFracMinIPs:  kvInt(kv, "ABUSE_SHADOW_DCFRAC_MIN_IPS", 0),

			AbuseShadowPostSolve: kvBool(kv, "ABUSE_SHADOW_POST_SOLVE", true),
			AbuseShadowCluster:   kvBool(kv, "ABUSE_SHADOW_CLUSTER", true),
			AbuseShadowRefJoin:   kvBool(kv, "ABUSE_SHADOW_REF_JOIN", true),

			// Optional uniqIP-based vhost auto mode
			ChallengeSuspiciousUniqIP:    kvBool(kv, "CHALLENGE_SUSPICIOUS_VHOST_UNIQIP", false),
			ChallengeSuspiciousUniqIPOn:  kvInt(kv, "CHALLENGE_SUSPICIOUS_VHOST_UNIQIP_ON", 0),
			ChallengeSuspiciousUniqIPOff: kvInt(kv, "CHALLENGE_SUSPICIOUS_VHOST_UNIQIP_OFF", 0),
			ChallengeSuspiciousUniqIPMax: kvInt(kv, "CHALLENGE_SUSPICIOUS_VHOST_UNIQIP_MAX", 0),

			ChallengeSuspiciousUniqIPExempt: kvBool(kv, "CHALLENGE_SUSPICIOUS_VHOST_UNIQIP_EXEMPT", true),

			ChallengeSubnetEnabled:       kvBool(kv, "CHALLENGE_SUBNET_ENABLED", false),
			ChallengeSubnetPrefixV4:      kvInt(kv, "CHALLENGE_SUBNET_PREFIX_V4", 24),
			ChallengeSubnetMinIPs:        kvInt(kv, "CHALLENGE_SUBNET_MIN_IPS", 4),
			ChallengeSubnetMinReq:        kvInt(kv, "CHALLENGE_SUBNET_MIN_REQ", 25),
			ChallengeSubnetMinUniqPath:   kvInt(kv, "CHALLENGE_SUBNET_MIN_UNIQPATH", 20),
			ChallengeSubnetMinUniqHost:   kvInt(kv, "CHALLENGE_SUBNET_MIN_UNIQHOST", 1),
			ChallengeSubnetTTL:           kvDur(kv, "CHALLENGE_SUBNET_TTL", 30*time.Minute),
			ChallengeSubnetCap:           kvInt(kv, "CHALLENGE_SUBNET_CAP", 2048),
			ChallengeSubnetSameHost:      kvBool(kv, "CHALLENGE_SUBNET_SAME_HOST", true),
			ChallengeSubnetGoodBotExempt: kvBool(kv, "CHALLENGE_SUBNET_GOODBOT_EXEMPT", true),
			ChallengeGoodBotExempt:       kvBool(kv, "CHALLENGE_GOODBOT_EXEMPT", true),
			ChallengeCrawlerFiles:        kvBool(kv, "CHALLENGE_CRAWLER_FILES", true),

			// Under-Attack Mode (I1): detect-only. Code default OFF so an existing
			// install is unchanged on upgrade; the shipped reference detectors.conf
			// turns it on with DRYRUN=1 for fresh installs. See docs/under-attack-mode.md.
			UnderAttack:             kvBool(kv, "UNDER_ATTACK", false),
			UnderAttackDryRun:       kvBool(kv, "UNDER_ATTACK_DRYRUN", true),
			UnderAttackSolvesMin:    kvInt(kv, "UNDER_ATTACK_SOLVES_MIN", 15),
			UnderAttackConfirmTicks: kvInt(kv, "UNDER_ATTACK_CONFIRM_TICKS", 3),
			UnderAttackHolddown:     kvDur(kv, "UNDER_ATTACK_HOLDDOWN", 30*time.Minute),
			UnderAttackRuleTTL:      kvDur(kv, "UNDER_ATTACK_RULE_TTL", 6*time.Hour),
			UnderAttackOverrideTTL:  kvDur(kv, "UNDER_ATTACK_OVERRIDE_TTL", 6*time.Hour),
			UnderAttackErrFloor:     kvFlt(kv, "UNDER_ATTACK_ERR_FLOOR", 0.5),
			UnderAttackBotCeil:      kvFlt(kv, "UNDER_ATTACK_BOT_CEIL", 0.05),

			UnderAttackFingerprint:    kvBool(kv, "UNDER_ATTACK_FINGERPRINT", true),
			UnderAttackFPCoverageMin:  kvFlt(kv, "UNDER_ATTACK_FP_COVERAGE_MIN", 0.60),
			UnderAttackFPCollisionMax: kvFlt(kv, "UNDER_ATTACK_FP_COLLISION_MAX", 0.005),

			// Store paths default to "" so webdetector.FillDefaults supplies
			// them: ONE copy of the defaults (not a second list here that can
			// drift), and one that a test binary can redirect away from the
			// live /var/lib/cfm (see webdetector.SetDefaultDirsForTest).
			ChallengeExcludeStorePath: kvStrClean(kv, "CHALLENGE_EXCLUDE_STORE_PATH", ""),
			WAFExcludeStorePath:       kvStrClean(kv, "WAF_EXCLUDE_STORE_PATH", ""),
			ChallengeManualStorePath:  kvStrClean(kv, "CHALLENGE_MANUAL_STORE_PATH", ""),
			ChallengeV2AutoVhost:      challengeV2AutoVhost(kv),
			ChallengeAccessStorePath:  kvStrClean(kv, "CHALLENGE_ACCESS_STORE_PATH", ""),
			SiteCacheStorePath:        kvStrClean(kv, "SITE_CACHE_STORE_PATH", ""),
			HistoryEnabled:            kvBool(kv, "HISTORY_ENABLED", true),
			HistoryDBPath:             kvStrClean(kv, "HISTORY_DB_PATH", ""),
			HistoryRetentionDays:      kvInt(kv, "HISTORY_RETENTION_DAYS", 30),
			HistoryMaxRows:            kvInt(kv, "HISTORY_MAX_ROWS", 1000000),
			HistoryPruneEvery:         kvDur(kv, "HISTORY_PRUNE_EVERY", time.Hour),
			IPScoreRules:              parseIPScoreRules(kvStrClean(kv, "IP_SCORE_RULES", "")),
		}

		// If CHALLENGE_COOKIE_LIFE not set, default to CHALLENGE_COOLDOWN.
		// Shared resolver: the same value is published to the edge Lua via
		// cfm_bridge_config.lua (manager.go), so keep exactly one derivation.
		cfg.ChallengeCookieLife = resolveChallengeCookieLife(global, kv)

		// OPENRESTY_MODE is deprecated: edge mode is the only mode
		// (docs/edge-unification-plan.md Phase 1). Warn once per reload when an
		// operator has it explicitly OFF so they learn the toggle no longer
		// does anything; any other value (unset or truthy) is silently fine.
		if _, ok := kv["OPENRESTY_MODE"]; ok && !kvBool(kv, "OPENRESTY_MODE", true) {
			logging.Logf("[webdetector] OPENRESTY_MODE=%s is deprecated and IGNORED — edge (in-path) mode is always on; remove the key from detectors.conf",
				kvStrClean(kv, "OPENRESTY_MODE", ""))
		}

		// CHALLENGE_VHOST (comma/space separated)
		rawVHosts := kvStrClean(kv, "CHALLENGE_VHOST", "")
		if rawVHosts != "" {
			for _, h := range strings.FieldsFunc(rawVHosts, func(r rune) bool {
				return r == ',' || r == ':' || r == ' ' || r == '\t'
			}) {
				h = strings.ToLower(strings.TrimSpace(h))
				if h != "" {
					cfg.ChallengeVHost = append(cfg.ChallengeVHost, h)
				}
			}
		}

		// CHALLENGE_VHOST_IGNORE (comma/space separated)
		rawIgnoreV := kvStrClean(kv, "CHALLENGE_VHOST_IGNORE", "")
		if rawIgnoreV != "" {
			for _, h := range strings.FieldsFunc(rawIgnoreV, func(r rune) bool {
				return r == ',' || r == ':' || r == ' ' || r == '\t'
			}) {
				h = strings.ToLower(strings.TrimSpace(h))
				if h != "" {
					cfg.ChallengeVHostIgnore = append(cfg.ChallengeVHostIgnore, h)
				}
			}
		}

		// CHALLENGE_HOST_BYPASS (comma/space separated)
		rawBypass := kvStrClean(kv, "CHALLENGE_HOST_BYPASS", "")
		if rawBypass != "" {
			for _, h := range strings.FieldsFunc(rawBypass, func(r rune) bool {
				return r == ',' || r == ':' || r == ' ' || r == '\t'
			}) {
				h = strings.ToLower(strings.TrimSpace(h))
				if h != "" {
					cfg.ChallengeHostBypass = append(cfg.ChallengeHostBypass, h)
				}
			}
		}
		if err := validateChallengeHostPatterns("CHALLENGE_VHOST", cfg.ChallengeVHost); err != nil {
			return nil, err
		}
		if err := validateChallengeHostPatterns("CHALLENGE_VHOST_IGNORE", cfg.ChallengeVHostIgnore); err != nil {
			return nil, err
		}
		if err := validateChallengeHostPatterns("CHALLENGE_HOST_BYPASS", cfg.ChallengeHostBypass); err != nil {
			return nil, err
		}

		// Startup visibility for the panic/bypass lists (§10 of detectors.conf).
		// Mirrors the "challenge exclude loaded" line so an operator gets an
		// explicit config-load confirmation. Without it the CHALLENGE_VHOST
		// forced-challenge list is invisible until a host matching it actually
		// receives traffic (the per-host bridge push is lazy) — which, on a
		// freshly-restarted, idle server, reads as "did I misconfigure it?".
		if len(cfg.ChallengeVHost) > 0 {
			logging.Logf("[detectors][webdetector] forced-challenge vhosts (CHALLENGE_VHOST) loaded: count=%d list=%s",
				len(cfg.ChallengeVHost), strings.Join(cfg.ChallengeVHost, ", "))
		} else {
			logging.Logf("[detectors][webdetector] forced-challenge vhosts (CHALLENGE_VHOST): none configured")
		}
		if len(cfg.ChallengeVHostIgnore) > 0 {
			logging.Logf("[detectors][webdetector] challenge vhost ignore (CHALLENGE_VHOST_IGNORE) loaded: count=%d list=%s",
				len(cfg.ChallengeVHostIgnore), strings.Join(cfg.ChallengeVHostIgnore, ", "))
		}
		if len(cfg.ChallengeHostBypass) > 0 {
			logging.Logf("[detectors][webdetector] challenge host bypass (CHALLENGE_HOST_BYPASS) loaded: count=%d list=%s",
				len(cfg.ChallengeHostBypass), strings.Join(cfg.ChallengeHostBypass, ", "))
		}

		rawAgents := kvStrClean(kv, "AGENT_LIST", "")
		if rawAgents != "" {
			for _, a := range strings.FieldsFunc(rawAgents, func(r rune) bool {
				return r == ',' || r == ':' || r == ' ' || r == '\t'
			}) {
				a = strings.ToLower(strings.TrimSpace(a))
				if a != "" {
					cfg.AgentList = append(cfg.AgentList, a)
				}
			}
		}

		// IGNORE40X_PREFIXES (comma/space separated)
		rawIgnore := kvStrClean(kv, "IGNORE40X_PREFIXES", "")
		if rawIgnore != "" {
			for _, p := range strings.FieldsFunc(rawIgnore, func(r rune) bool {
				return r == ',' || r == ':' || r == ' ' || r == '\t'
			}) {
				p = strings.ToLower(strings.TrimSpace(p))
				if p != "" {
					cfg.Ignore40xPrefixes = append(cfg.Ignore40xPrefixes, p)
				}
			}
		}

		// MALPATH_LIST (comma/space separated)
		rawMal := kvStrClean(kv, "MALPATH_LIST", "")
		if rawMal != "" {
			for _, a := range strings.FieldsFunc(rawMal, func(r rune) bool {
				return r == ',' || r == ':' || r == ' ' || r == '\t'
			}) {
				a = strings.ToLower(strings.TrimSpace(a))
				if a != "" {
					cfg.MalPathList = append(cfg.MalPathList, a)
				}
			}
		}

		// MALPATH_FILE (one entry per line; supports comments with #)
		cfg.MalPathFile = kvStrClean(kv, "MALPATH_FILE", "")
		var malFileList []string
		malFileRead := false
		if cfg.MalPathFile != "" {
			malFileList, malFileRead = readPathListFile("MALPATH_FILE", cfg.MalPathFile)
			cfg.MalPathList = append(cfg.MalPathList, malFileList...)
		}

		// CHALLENGE_PATHS_FILE (one entry per line; supports comments with #).
		// Always resolved, so a value that cleans to "" (`= "" ; note`) gets
		// the default here too, not only later in FillDefaults (after the list
		// would already have been skipped). A config that still names the
		// retired list reads the malpath list.
		if p, redirected := webdet.ResolveChallengePathsFile(cfg.ChallengePathsFile); p != cfg.ChallengePathsFile {
			if redirected && cfg.ChallengePathsEnabled {
				logging.Logf("[webdetector] CHALLENGE_PATHS_FILE %s is retired; reading %s instead (point the key there, or drop it)", cfg.ChallengePathsFile, p)
			}
			cfg.ChallengePathsFile = p
		}
		if cfg.ChallengePathsEnabled && cfg.ChallengePathsFile != "" {
			// Both keys name the malpath list by default: read it once.
			if malFileRead && filepath.Clean(cfg.ChallengePathsFile) == filepath.Clean(cfg.MalPathFile) {
				cfg.ChallengePathsList = append(cfg.ChallengePathsList, malFileList...)
			} else {
				l, _ := readPathListFile("CHALLENGE_PATHS_FILE", cfg.ChallengePathsFile)
				cfg.ChallengePathsList = append(cfg.ChallengePathsList, l...)
			}
		}

		if cfg.Mode == "dir" {
			cfg.Mode = "folder"
		}

		// Build ipIgnore FIRST — it's needed both by the engine (bypass predicate)
		// and by the wrapped struct (challenge server + bridge wiring in startOnce).
		ipIgnore := newIPIgnoreFromGlobal(global)

		// Mirror the parsed ignore-list to a Lua-readable file so cfm.lua's
		// is_self_origin() bypass honours the same allowlist as the engine.
		// Called unconditionally (nil receiver writes an empty table) so the
		// Lua side always has a valid cache to consult.
		if err := ipIgnore.WriteLuaCache(IgnoreNetsLuaPath); err != nil {
			logging.Logf("[webdetector] ignore-nets lua cache write failed: %v", err)
		}

		// Fingerprint-policy enforcement posture (docs/challenge.md, E3, node slice):
		// FP_POLICY (default ON — with nothing armed centrally the store is
		// empty and every lookup answers ""; arming is the operator's explicit,
		// permission-gated act in cfm-web) and FP_POLICY_ALLOW_FPS (per-id
		// exemptions, the ALLOW_FPS-style escape hatch). Package-level like the
		// solverfarm marks; re-applied on every reload.
		// EDGE_BAN (default ON): the edge enforces the web-related and manual
		// nft bans itself, for clients behind a trusted proxy (internal/edgeban).
		// 0 = the edge stops answering them at once (the store keeps its entries).
		edgeban.SetEnabled(kvBool(kv, "EDGE_BAN", true))
		// EDGE_BAN_MODE (default enforce since 2026-11-10, after the burn-in):
		// the edge's own check, before every exemption (cfm.lua Step 0e,
		// static files), 403s; "log" only counts and logs.
		edgeban.SetEdgeMode(cleanScalar(kv["EDGE_BAN_MODE"]))
		// PROXIED_IPFILTER_FEED / _LOCAL (defaults: both enforce since
		// 2026-11-26, proxyipfilter.DefaultMode*): the verdict CFM's nft
		// IP filter would give a client behind a trusted proxy, which nft never
		// sees (internal/proxyipfilter). FEED: the block feeds (cfm-web's
		// MYBLOCK); LOCAL: the node's own block sets (cfm.deny, TTL bans).
		// log = a line per client naming the lists, nothing changes; enforce =
		// the bridge answers block; off. Every allow set cancels a block.
		proxyipfilter.SetModes(cleanScalar(kv["PROXIED_IPFILTER_FEED"]), cleanScalar(kv["PROXIED_IPFILTER_LOCAL"]))
		// LIST_CHALLENGE (default enforce since 2026-11-28, proxyipfilter.DefaultModeChallenge):
		// the CHALLENGE feeds of cfm.blocklists (Tor exits), a challenge
		// floor for an uncleared listed web client in enforce.
		proxyipfilter.SetChallengeMode(cleanScalar(kv["LIST_CHALLENGE"]))

		webdet.ConfigureFingerprintPolicyEnforcement(
			kvBool(kv, "FP_POLICY", true),
			csvKV(kv, "FP_POLICY_ALLOW_FPS"),
		)
		// EDGE_CLIENT_DENY (default enforce): whether the edge decides a country /
		// ASN / ip deny itself (webdetector/client_deny_feed.go).
		webdet.SetEdgeClientDenyMode(cleanScalar(kv["EDGE_CLIENT_DENY"]))

		// ChallengeV2 Rung 1 posture (challenge_v2.go, guardrails D5 in
		// docs/challenge.md §1.2): passive humanity scoring on every solve; teeth only for
		// operator-armed challenge_v2 fingerprints. The would_v2 shadow lines
		// ride the ABUSE_SHADOW master like every other shadow signal.
		webdet.ConfigureChallengeV2(
			kvBool(kv, "CHALLENGE_V2_PASSIVE", true),
			kvInt(kv, "CHALLENGE_V2_FAIL_SCORE", 100),
			kvBool(kv, "CHALLENGE_V2_DEBUG", false),
			cfg.AbuseShadow,
		)
		// Kill switch for the corpus-measured device-claim tells
		// (mobile_hw_lie / mac_hw_lie / linux_sw / mac_sw); default on.
		webdet.ConfigureChallengeV2HWTells(kvBool(kv, "CHALLENGE_V2_HW_TELLS", true))
		// The os_lie tell: a Windows / Mac claim that four readings
		// contradict (challenge_v2_oslie.go); default on, 0 = os_lie=would.
		webdet.ConfigureChallengeV2OSLie(kvBool(kv, "CHALLENGE_V2_OS_LIE", true))
		// Kill switch for the real-input rescue of a failing armed solve;
		// default on.
		webdet.ConfigureChallengeV2InputRescue(kvBool(kv, "CHALLENGE_V2_INPUT_RESCUE", true))
		// The under-attack confirm step (docs/challenge.md §7.1):
		// off | manual (default: an operator's `attack on` only) | auto, and the
		// countries that never see it (default GR,CY; "none" = everyone).
		webdet.ConfigureChallengeV2Confirm(
			kvStrClean(kv, "CHALLENGE_V2_CONFIRM", "manual"),
			kvStrClean(kv, "CHALLENGE_V2_CONFIRM_AUDIENCE", "GR,CY"),
		)
		// The automatic confirm by the would_ask rule (a suspect vhost and
		// at least one would_ask member); default on (operator, 2026-12-03),
		// 0 per node turns it back to the would_ask line only.
		webdet.ConfigureChallengeV2ConfirmAsk(kvBool(kv, "CHALLENGE_V2_CONFIRM_ASK", true))
		// Its three widenings (2026-12-04, default on, each its own kill
		// switch): key-only solves asked (C2), re_solve as a member that asks
		// (C7), no ask where the asks are clicked (C6).
		webdet.ConfigureChallengeV2AskRules(
			kvBool(kv, "CHALLENGE_V2_ASK_KEY", true),
			kvBool(kv, "CHALLENGE_V2_ASK_RESOLVE", true),
			kvBool(kv, "CHALLENGE_V2_ASK_CLK_SKIP", true),
		)
		// A one-pointermove, no-movement solve (would_ask_in=ptr1) asked too:
		// shadow by default (2026-12-08), the line is written either way.
		webdet.ConfigureChallengeV2AskPtr1(kvBool(kv, "CHALLENGE_V2_ASK_PTR1", false))
		// The challenges log as JSON Lines (cfm.challenges.json.log, default
		// on) and as text (cfm.challenges.log, default OFF since 2026-12-09:
		// JSON everywhere, as cfm.waf.log; never off while the JSON log is off).
		// G1 shadow (challenge_groups_shadow.go): would_group= / would_group_pre=
		// lines, log only (default on).
		webdet.ConfigureChallengeGroupShadow(kvBool(kv, "CHALLENGE_GROUP_SHADOW", true))
		// G3 (2026-12-23): a client matching a live group and showing both
		// stack tells is challenged on any vhost. Default on; needs
		// CHALLENGE_GROUP_SHADOW.
		webdet.ConfigureChallengeGroupArm(kvBool(kv, "CHALLENGE_GROUP_ARM", true))
		// The client ledger (client_ledger.go, shadow): one JSON line per
		// (vhost, client) visit in cfm.clients.log, the replay's corpus.
		webdet.ConfigureClientLedger(kvBool(kv, "CLIENT_LEDGER", true))
		// distributed_vhost.go, shadow: the clients a challenge keyed on one
		// exact browser UA on one vhost would meet.
		webdet.ConfigureDistributedVhostShadow(kvBool(kv, "DISTRIBUTED_VHOST_SHADOW", true))
		// url_crawl.go, shadow: a crowd walking one part of a site (its
		// filters, a listing), a URL each.
		webdet.ConfigureURLCrawlShadow(kvBool(kv, "URL_CRAWL_SHADOW", true))
		logging.ConfigureChallengeLogs(kvBool(kv, "CHALLENGE_TEXT_LOG", false), kvBool(kv, "CHALLENGE_JSON_LOG", true))
		// Two would_ask members from the readings re-read on 2026-12-04
		// (default on, each its own kill switch): tz_off, dev_nets_desk.
		webdet.ConfigureChallengeV2AskMembers(
			kvBool(kv, "CHALLENGE_V2_ASK_TZ", true),
			kvBool(kv, "CHALLENGE_V2_ASK_DEVNETS", true),
		)
		// G2 (2026-12-11): a solve under a live challenge group's key (with
		// a tell) is asked on any vhost. Default on; needs
		// CHALLENGE_GROUP_SHADOW and CHALLENGE_V2_CONFIRM_ASK.
		webdet.ConfigureChallengeV2AskGroup(kvBool(kv, "CHALLENGE_V2_ASK_GROUP", true))
		// ua_stack (2026-12-11): a Safari / CriOS UA over a cipher list
		// Apple never sends, not via a known interceptor, asked on any vhost.
		// Default off (SHADOW: the member is a reading on the would_ask line).
		webdet.ConfigureChallengeV2AskUAStack(kvBool(kv, "CHALLENGE_V2_ASK_UA_STACK", false))
		// noctx (2026-12-12): members from two families, no ask_ctx, under
		// the unsolicited or all grain. Default off (SHADOW: ask_noctx=would
		// on the pass it would have asked).
		webdet.ConfigureChallengeV2AskNoCtx(kvBool(kv, "CHALLENGE_V2_ASK_NOCTX", false))
		// noctx_wide (2026-12-24): the same rule under every grain (a WAF or
		// traffic rule's mark, a manual vhost arm, a policy). Needs
		// CHALLENGE_V2_ASK_NOCTX. Default off (SHADOW: ask_noctx=would_wide).
		webdet.ConfigureChallengeV2AskNoCtxWide(kvBool(kv, "CHALLENGE_V2_ASK_NOCTX_WIDE", false))
		// P5b (2026-12-11): an open automatic vhost arm survives a config
		// save and a restart shorter than HOLDDOWN + 2 min. Default on.
		webdet.ConfigureChallengeVhostRehydrate(kvBool(kv, "CHALLENGE_VHOST_REHYDRATE", true))
		// P4 (2026-12-13): the humans lift (an arm people solve from one
		// audience is lifted at once, then the host rests one holddown) and
		// the two re-arm backoffs (would_hold; would_hold_farm after a farm
		// arm). All default off.
		webdet.ConfigureChallengeVhostHumansLift(kvBool(kv, "CHALLENGE_VHOST_HUMANS_LIFT", false))
		webdet.ConfigureChallengeVhostBackoff(kvBool(kv, "CHALLENGE_VHOST_BACKOFF", false))
		webdet.ConfigureChallengeVhostFarmBackoff(kvBool(kv, "CHALLENGE_VHOST_FARM_BACKOFF", false))
		// P10 (2026-12-19): the segment arm. Under an automatic vhost arm
		// the clients of a clean ASN (the node's asn_rep: 5+ people with
		// strong input, less farm) are spared; everyone else is challenged.
		// Default off.
		webdet.ConfigureChallengeVhostSegment(kvBool(kv, "CHALLENGE_VHOST_SEGMENT", false))
		// The confirm fallback for a Rung-1 reject with no certain tell:
		// off | audience (default: CHALLENGE_V2_CONFIRM_AUDIENCE, never a
		// datacenter ASN) | all.
		webdet.ConfigureChallengeV2Fallback(kvStrClean(kv, "CHALLENGE_V2_FALLBACK", "audience"))
		// Shadow login signals (login_spray / login_spray_net /
		// login_dirty_success history rows); default on, nothing enforced.
		webdet.ConfigureLoginSignals(kvBool(kv, "LOGIN_SIGNALS", true))
		// The shadow form_abuse signal (docs/form-abuse.md §4, P9 F0): a
		// line and a daily row per form endpoint; default on, nothing
		// enforced. Needs ABUSE_SHADOW too.
		webdet.ConfigureFormAbuseShadow(kvBool(kv, "FORM_ABUSE_SHADOW", true))
		// The automatic form arm (P9): a would_arm form endpoint gets a 24 h
		// POST challenge_v2 rule; 0 also removes the live ones. Default on.
		webdet.ConfigureChallengeV2AutoForm(kvBool(kv, "CHALLENGE_V2_AUTO_FORM", true))
		// The malpath (CHALLENGE_PATHS) challenge at the v2 tier; default on.
		webdet.ConfigureChallengeV2Paths(kvBool(kv, "CHALLENGE_V2_PATHS", true))
		// A web solve no challenge covered (src=-) is scored at v2; default on.
		webdet.ConfigureChallengeV2Unsolicited(kvBool(kv, "CHALLENGE_V2_UNSOLICITED", true))
		webdet.ConfigureChallengeV2All(kvBool(kv, "CHALLENGE_V2_ALL", true))
		// CHALLENGE_V2_MANUAL and CHALLENGE_TIER_PIN_STORE_PATH are retired
		// (2026-12-07: every vhost challenge is v2), CHALLENGE_MALFORMED_MIN /
		// _TTL too (2026-12-08): say so once per reload.
		for _, note := range append(retiredChallengeTierKeys(kv), retiredMalformedKeys(kv)...) {
			logging.Logf("[webdetector] %s", note)
		}
		// The malpath challenge also revokes the IP's clearance cookie; default on.
		webdet.ConfigureClearanceRevoke(kvBool(kv, "CHALLENGE_PATHS_REVOKE", true))
		// Failed v2 visits from a malpath-marked IP that ban it; 0 = off.
		webdet.ConfigureChallengeV2PathsRejectBan(kvInt(kv, "CHALLENGE_V2_PATHS_REJECT_BAN", 2))
		// A per-IP challenge loaded again and again and never solved is held,
		// not left to run out; default enforce (operator, 2026-12-07), with
		// the _LOG_REASONS families kept at would_hold lines.
		webdet.ConfigureChallengeUnsolvedHoldLogReasons(
			kvStrClean(kv, "CHALLENGE_UNSOLVED_HOLD_LOG_REASONS", webdet.UnsolvedHoldDefaultLogReasons))
		webdet.ConfigureChallengeUnsolvedHold(
			kvStrClean(kv, "CHALLENGE_UNSOLVED_HOLD", "enforce"),
			kvInt(kv, "CHALLENGE_UNSOLVED_HOLD_VIEWS", 20),
			kvDur(kv, "CHALLENGE_UNSOLVED_HOLD_WINDOW", 10*time.Minute),
			kvDur(kv, "CHALLENGE_UNSOLVED_HOLD_TTL", time.Hour),
			kvDur(kv, "CHALLENGE_UNSOLVED_HOLD_MAX", 24*time.Hour),
		)

		engine := webdet.NewEngine(cfg)

		// Under-Attack Mode (I1): feed the per-vhost solving-IP rate (entry leg 2
		// of the efficacy detector) from the challenge solve stream. Subscribed
		// only when the feature is on; the manager's ResetChallengeSolveSubscribers
		// drops and the factory re-adds this on each reload, so it never leaks
		// (same lifecycle as the solver-farm subscriber). The callback is cheap
		// (one map insert; self-declared bot UAs skipped) — safe on the verify path.
		if cfg.UnderAttack {
			webdet.SubscribeChallengeSolveEvents(engine.RecordUnderAttackSolve)
		}

		// Track-2 challenge-abuse score (Stage 1a, log-only): fold each solve into a
		// decaying per-IP score. Same lifecycle/cheap-callback contract as above;
		// gated on the ABUSE_SHADOW master, re-added per reload after the manager's
		// ResetChallengeSolveSubscribers.
		if cfg.AbuseShadow {
			webdet.SubscribeChallengeSolveEvents(engine.RecordChallengeScoreSolve)
			// The withheld solves too (v2=unsolicited, or a would_ask ask; its
			// click is skipped here, askEchoed): the farms' pre-solves
			// carry exactly the tells that open a score (UA-lie, a solver-farm
			// vhost), and it is evidence only — a withheld solve cleared
			// nothing, but it was still solved by that client.
			webdet.SubscribeChallengeWithheldEvents(engine.RecordChallengeScoreSolve)
			// Signal P (post_solve): what each solving client does next. Solved
			// events only: a withheld solve got no clearance to use.
			webdet.SubscribeChallengeSolveEvents(engine.RecordPostSolve)
			// Signal L (cluster_suspect): device-shape clusters, solved and
			// withheld solves both (a farm's pre-solves are its shape too; the
			// click after a would_ask ask is skipped, askEchoed).
			webdet.SubscribeChallengeSolveEvents(engine.RecordClusterSolve)
			webdet.SubscribeChallengeWithheldEvents(engine.RecordClusterSolve)
		}

		// Persist ClamAV scan events (infections) into the webdetector history
		// store so they are queryable, scoped, on the ClamAV insights page.
		// A settable sink (replace, not append) keeps this pointed at the
		// current engine across reloads without accumulating subscribers.
		clam.SetScanEventSink(engine.RecordClamScanEvent)
		// Persist memory-ECC events (corrected/uncorrected DRAM errors) into the
		// same durable history store so they survive a reboot (EDAC counters reset)
		// or a dmesg ring wrap and stay queryable via detection_history. Same
		// replace-not-append sink shape as the clam wiring above.
		health.SetECCEventSink(engine.RecordHardwareECCEvent)
		// Same for boolean STATE hard-faults (failed SMART device, degraded mdadm
		// array): edge-triggered, persisted durably, pinned/ack'd fleet-side.
		health.SetNodeFaultEventSinkChecked(engine.RecordNodeFaultEvent)
		// Mail abuse (hacked site / contact form, mailbox spike, hijacked
		// mailbox) rides the same node-fault path to cfm-web (docs/mail-abuse.md).
		mailtraffic.SetFaultSink(func(typ, severity, key, message string, when time.Time) bool {
			host, _ := os.Hostname()
			return engine.RecordNodeFaultEvent(health.NodeFaultEvent{Type: typ, Severity: severity, Host: host, Key: key, Message: message, When: when})
		})
		// Flagged persistence-audit changes (an SSH key or cron line) ride
		// the same path (docs/persistence-audit.md "Events and alerts").
		persistaudit.SetHistorySink(func(typ, severity, key, message string, when time.Time) bool {
			host, _ := os.Hostname()
			return engine.RecordNodeFaultEvent(health.NodeFaultEvent{Type: typ, Severity: severity, Host: host, Key: key, Message: message, When: when})
		})
		// Account takeover findings (shadow) ride the same path
		// (docs/account-takeover.md).
		takeover.SetHistorySink(func(typ, severity, key, message string, when time.Time) bool {
			host, _ := os.Hostname()
			return engine.RecordNodeFaultEvent(health.NodeFaultEvent{Type: typ, Severity: severity, Host: host, Key: key, Message: message, When: when})
		})
		// Persist emitted challenge_solver_farm findings (distributed-farm
		// convictions) into the same durable history store as event_type=solver_farm
		// so they are queryable via detection_history and can be PULLed into the
		// fleet fingerprint-reputation store (cfm-web). Same replace-not-append sink
		// shape; fires once per emitted alert regardless of the mail throttle.
		solverfarm.SetFindingSink(engine.RecordSolverFarmFinding)
		// Runtime per-signature/per-vhost excludes: the scanner consults the
		// engine's sig-ignore store on every infected verdict (after the
		// CLAM_SIG_IGNORE config baseline). Same replace-not-append shape.
		clam.SetSigIgnoreLookup(engine.ClamSigIgnoreMatch)
		// A site owner (scoped cPanel token) changed the WAF on its own site:
		// the switch, or a one-rule exclude. The operator hears about each one
		// (notifier + alert log). Same replace-not-append shape.
		webdet.SetTenantPolicySink(notifyTenantPolicy)

		// Wire the Unix ingest socket (log_by_lua_block path). Attached
		// unconditionally — the arbiter in Engine.RunOnce picks between
		// socket and file based purely on whether lines are arriving,
		// without any config change.
		engine.SetIngestSocket(webdet.NewIngestSocket())

		// Wire IGNORE_IPS / IGNORE_NETS to engine immediately (before RunOnce).
		// The bridge gets it inside startOnce.Do once edge mode starts.
		wafTest := wafTestIPSet(wafTestIPs(kv))
		engine.SetWAFTestFunc(wafTest)
		if ipIgnore != nil {
			engine.SetBypassFunc(ipIgnore.ShouldIgnore)
		}

		// MODE=file: attach tailer if file exists
		if cfg.Mode == "file" || cfg.Mode == "" {
			path := cfg.LogPath
			if st, err := os.Stat(path); err == nil && !st.IsDir() {
				logging.Logf("[webdetector] using log: %s", path)
				src := core.NewFileTailer(path)
				src.StartAtEnd = cfg.StartAtEnd
				engine.SetSource(src)
				noteResolvedSource(section, resolvedSource{Kind: srcKindFile, Target: path})
				if stt, _ := core.LoadState(""); stt != nil {
					key := core.FileStateKey(section, path)
					engine.SetState(stt, key)
				}
			} else {
				logging.Logf("[webdetector] log path not found: %s (set LOG_PATH)", path)
				noteResolvedSource(section, resolvedSource{Kind: srcKindNone, Note: "log path not found: " + path + " (set LOG_PATH)"})
			}
		}

		// MODE=folder: tail multiple files under a directory (DirectAdmin/cPanel domlogs)
		if cfg.Mode == "folder" {
			dir := cfg.LogDir
			if dir == "" {
				logging.Logf("[webdetector] folder mode requires LOG_DIR")
				noteResolvedSource(section, resolvedSource{Kind: srcKindNone, Note: "MODE = folder needs LOG_DIR"})
			} else if st, err := os.Stat(dir); err == nil && st.IsDir() {
				logging.Logf("[webdetector] using log dir: %s (recursive=%v glob=%s)", dir, cfg.Recursive, cfg.Glob)
				src := core.NewDirTailer(dir, cfg.Recursive, cfg.Glob)
				src.StartAtEnd = cfg.StartAtEnd

				var stt *core.State
				if stt, _ := core.LoadState(""); stt != nil {
					// persist per-file offsets: key = FileStateKey(section, fullpath)
					src.SetState(stt, section)
				}
				stats := scanFolderSourceForDebug(dir, cfg.Glob, cfg.Recursive, stt, section)
				logging.Logf("[webdetector][debug] folder scan: dirs=%d files=%d matched=%d state_hits=%d start_at_end=%v",
					stats.DirsSeen, stats.FilesSeen, stats.MatchedFiles, stats.StateHits, cfg.StartAtEnd)
				if len(stats.SampleMatched) > 0 {
					logging.Logf("[webdetector][debug] folder scan sample matched: %s", strings.Join(stats.SampleMatched, ", "))
				}
				engine.SetSource(src)
				noteResolvedSource(section, resolvedSource{Kind: srcKindDir, Target: dir})
			} else {
				logging.Logf("[webdetector] log dir not found: %s (set LOG_DIR)", dir)
				noteResolvedSource(section, resolvedSource{Kind: srcKindNone, Note: "log dir not found: " + dir + " (set LOG_DIR)"})
			}
		}

		// IMPORTANT: do NOT start background servers here.
		// Bind them to the manager ctx via webdetectorWrapped.RunOnce(ctx),
		// otherwise reload can leave orphan listeners serving stale stats.
		// Small bounded queue for background-triggered alerts (abuse, etc.).
		// Delivery is on next RunOnce tick (drained into out channel).
		return &webdetectorWrapped{
			eng:      engine,
			cfg:      cfg,
			ipIgnore: ipIgnore,
			wafTest:  wafTest,
			extQ:     make(chan core.Alert, 2048),
		}, nil

	})
}

// SetBypassFunc forwards to the engine and to the bridge (if already created).
// Called from manager.go via interface assertion.
func (w *webdetectorWrapped) SetBypassFunc(fn func(string) bool) {
	w.eng.SetBypassFunc(fn)
	// Bridge may not exist yet (the edge bridge not started), but if it does, wire it too.
	if b := w.eng.NginxBridge(); b != nil {
		b.SetBypassFunc(fn)
	}
}

// SetChalExcludeFunc forwards to the engine.
// Called from manager.go via interface assertion.
func (w *webdetectorWrapped) SetChalExcludeFunc(fn func(string, string, string, string, string, string) (string, bool)) {
	w.eng.SetChalExcludeFunc(fn)
}

// SetChalExcludeHotFunc forwards to the engine (the DNS-free challenge-exclude
// matcher for the edge decision hot path). A named engine method, not promoted
// through this wrapper — forwarded explicitly; the guard below fails the build
// if it is dropped. Called from manager.go via interface assertion.
func (w *webdetectorWrapped) SetChalExcludeHotFunc(fn func(ip, host, ua string, asn, ptr func() string, rule string) (action, matched string, ok bool)) {
	w.eng.SetChalExcludeHotFunc(fn)
}

var _ interface {
	SetChalExcludeHotFunc(func(ip, host, ua string, asn, ptr func() string, rule string) (action, matched string, ok bool))
} = (*webdetectorWrapped)(nil)

// SetChalGoodBotFunc forwards to the engine (the operator good-bot name resolver
// for solver-farm finding tags). Like SetChalExcludeFunc, it is a named engine
// field — NOT promoted through this wrapper — so it must be forwarded explicitly
// or the manager's interface assertion silently misses and the feature is dead.
// Called from manager.go via interface assertion.
func (w *webdetectorWrapped) SetChalGoodBotFunc(fn func(string, string, *int) (string, bool)) {
	w.eng.SetChalGoodBotFunc(fn)
}

// Compile-time guard: the manager wires the good-bot resolver via an interface
// assertion on this wrapper, so dropping the forwarder above would silently disable
// the feature (a named engine field is not method-promoted). This fails the build
// instead, mirroring the assertion's shape in manager.go.
var _ interface {
	SetChalGoodBotFunc(func(string, string, *int) (string, bool))
} = (*webdetectorWrapped)(nil)

// resolveChallengeCookieLife resolves the clearance-cookie lifetime exactly as
// the challenge server ends up using it: [webdetector] CHALLENGE_COOKIE_LIFE
// when the key is present (CHALLENGE_COOLDOWN as its parse fallback), else the
// CHALLENGE_COOLDOWN chain ([webdetector] override of [global], default 30m),
// floored to the server's 60m default when non-positive (mirrors
// ChallengeServer.cookieTTL). ONE derivation for both consumers — the register
// (SetCookieLife) and the cfm_bridge_config.lua publisher (manager.go) — so
// the value the daemon mints tokens with and the value the edge Lua re-mints
// with can never drift.
func resolveChallengeCookieLife(global, kv map[string]string) time.Duration {
	defChalCooldown := kvDur(global, "CHALLENGE_COOLDOWN", 30*time.Minute)
	chalCooldown := kvDur(kv, "CHALLENGE_COOLDOWN", defChalCooldown)
	life := chalCooldown
	if _, ok := kv["CHALLENGE_COOKIE_LIFE"]; ok {
		life = kvDur(kv, "CHALLENGE_COOKIE_LIFE", chalCooldown)
	}
	if life <= 0 {
		return 60 * time.Minute
	}
	return life
}

// challengeV2AutoVhost parses [webdetector] CHALLENGE_V2_AUTO_VHOST: the
// automatic vhost-challenge sources that run at the ChallengeV2 tier. Only an
// explicit `off` arms none: an absent, blank ("" / `; comment`) or
// all-unknown value (e.g. a typo) falls back to the shipped default and says
// so, because silently disarming the node is the dangerous direction.
// The effective set is logged on every read: the default changed under
// existing configs (vhost_config joined it on 2026-10-22), and a live
// detectors.conf can still carry the old commented default.
func challengeV2AutoVhost(kv KV) []string {
	armed := challengeV2AutoVhostArmed(kv)
	set := "none (off)"
	if len(armed) > 0 {
		set = strings.Join(armed, ",")
	}
	logging.Logf("[webdetector] CHALLENGE_V2_AUTO_VHOST: automatic vhost challenges at v2: %s", set)
	return armed
}

func challengeV2AutoVhostArmed(kv KV) []string {
	raw := kvStrClean(kv, "CHALLENGE_V2_AUTO_VHOST", webdet.DefaultChallengeV2AutoVhost)
	armed, unknown, off := webdet.ParseChallengeV2AutoVhost(raw)
	if len(unknown) > 0 {
		logging.Logf("[webdetector] CHALLENGE_V2_AUTO_VHOST: ignoring unknown source(s) %s (valid: %s, off)",
			strings.Join(unknown, ","), strings.Join(webdet.ChallengeV2AutoVhostSources(), ", "))
	}
	if off || len(armed) > 0 {
		return armed
	}
	if strings.TrimSpace(raw) != "" || len(unknown) > 0 {
		logging.Logf("[webdetector] CHALLENGE_V2_AUTO_VHOST=%q arms nothing — using the default %s (write `off` to disable)",
			raw, webdet.DefaultChallengeV2AutoVhost)
	}
	armed, _, _ = webdet.ParseChallengeV2AutoVhost(webdet.DefaultChallengeV2AutoVhost)
	return armed
}

// logChallengeSolved writes the hook's solved line: the text line with its
// legacy free-text geo tail, and the JSON twin of the line without it.
func logChallengeSolved(s webdet.ChallengeSolve, reason string, wafRuleID int) {
	logging.LogCHALLENGESTail(challengeSolvedLine(s, reason, wafRuleID), s.LegacyGeoTail())
}

// challengeSolvedLine renders the result=solved line the solved hook writes,
// given the bridge's reason / WAF rule id for the IP (read before the release
// clears them). A pure function so its field order is testable.
//
// Network identity was resolved ONCE at verify and rides on the solve. It
// renders twice here: as cc=/asn=/asn_name=/ptr= key=value fields
// (s.GeoSuffix), and as the free-text " - (AS…, Country)" tail this line has
// always ended with (s.LegacyGeoTail), kept byte-for-byte for tooling that
// reads it. Both come from the same fields as the history row, so none of the
// three can disagree — which a second lookup here, as this hook used to do,
// could not promise. src= (the challenge provenance snapshot), then scope=
// and ref= (the page's reference, challenge_ref.go) sit right after the geo
// fields, as on the challenge server's own fallback line
// (ChallengeSolve.SolvedLine); the legacy free-text tail stays last.
//
// ms= stays the server-side verify time it has always been, so existing log
// tooling keeps parsing. solve_ms= is the actually-meaningful number: issue →
// submit wall clock. It prints "-" rather than a number when unknown (clock
// step between issue and verify), so a reader never mistakes a sentinel for a
// measurement.
//
// tls_fp= is the id of the client's TLS ClientHello, the one signal on this
// line the client did not author. The full tuple behind it is written once per
// distinct fingerprint as a "first_seen" line, so `grep tls_fp=<id>` finds both
// the dictionary entry and every solve that used it. "-" means the edge
// supplied none (older edge config, plain HTTP, or the legacy DNAT path) —
// never a parse failure. Rendered through ChallengeSolve.TLSFingerprintOrDash
// so this and the challenge server's own fallback line cannot disagree.
func challengeSolvedLine(s webdet.ChallengeSolve, reason string, wafRuleID int) string {
	reasonPart := ""
	if reason != "" {
		reasonPart = " reason=" + webdet.LogToken(reason)
	}
	ridPart := ""
	if wafRuleID > 0 {
		ridPart = fmt.Sprintf(" waf_rule_id=%d", wafRuleID)
	}
	// A self-contradictory UA is worth grepping for on its own.
	uaBad := ""
	if s.UAImpossible {
		uaBad = " ua_impossible=" + s.UAReason
	}
	solveMS := "-"
	if ms, ok := s.SolveLatencyMS(); ok {
		solveMS = strconv.FormatInt(ms, 10)
	}
	// vh_anom= (the anomaly badge's reading, log only) goes before the
	// legacy geo tail, which readers take positionally as the line's end.
	// The caller appends s.LegacyGeoTail() to the text line only.
	return fmt.Sprintf("[challenge] ip=%s host=%s uri=%s result=solved ms=%d solve_ms=%s diff=%d tls_fp=%s ua_family=%s ua=%q%s%s%s%s%s%s%s%s%s%s",
		s.IP, webdet.LogToken(s.Host), webdet.LogURI(s.URI), s.VerifyMS, solveMS, s.Diff, s.TLSFingerprintOrDash(), s.UAFamilyOrDash(), s.UA,
		s.HumanitySuffix(), uaBad, reasonPart, ridPart, s.GeoSuffix(), s.SrcSuffix(), s.ScopeSuffix(), s.RefSuffix(), s.JA4Suffix(), s.VhAnom)
}

// retiredChallengeTierKeys returns one log note per retired ChallengeV2 tier
// key present in the [webdetector] section. Both went with the v1 tier on
// 2026-12-07: CHALLENGE_V2_MANUAL (the tier of a manual arm that named none;
// every manual arm is v2 now) and CHALLENGE_TIER_PIN_STORE_PATH (the per-host
// tier pins' file; nothing reads it any more). Either is ignored.
func retiredChallengeTierKeys(kv KV) []string {
	var notes []string
	if v, ok := kv["CHALLENGE_V2_MANUAL"]; ok {
		notes = append(notes, "CHALLENGE_V2_MANUAL = "+cleanScalar(v)+
			" is retired and IGNORED: every manual vhost challenge is ChallengeV2 (node-wide leniency: CHALLENGE_V2_FALLBACK = all; no challenge for one vhost: challenge remove / exclude); remove the key from detectors.conf")
	}
	if v, ok := kv["CHALLENGE_TIER_PIN_STORE_PATH"]; ok {
		notes = append(notes, "CHALLENGE_TIER_PIN_STORE_PATH = "+cleanScalar(v)+
			" is retired and IGNORED: the challenge tier pins were removed; remove the key from detectors.conf (and the file it names)")
	}
	return notes
}

// retiredMalformedKeys returns one log note per CHALLENGE_MALFORMED_* key
// present: the malformed-burst rule was retired on 2026-12-08 (it never ran,
// its keys were never read, and a replay of the fleet's edge logs showed it
// challenging real shoppers whose sites answer their own POSTs 400, while
// adding almost nothing on scanners). Either key is ignored.
func retiredMalformedKeys(kv KV) []string {
	var notes []string
	for _, k := range []string{"CHALLENGE_MALFORMED_MIN", "CHALLENGE_MALFORMED_TTL"} {
		if v, ok := kv[k]; ok {
			notes = append(notes, k+" = "+cleanScalar(v)+
				" is retired and IGNORED: the malformed-burst challenge rule was removed (2026-12-08); remove the key from detectors.conf")
		}
	}
	return notes
}

// readPathListFile reads a MALPATH_FILE / CHALLENGE_PATHS_FILE list: one entry
// per line, trimmed and lower-cased, blank and # lines skipped. ok is false
// when the file could not be read whole (logged under key); the entries read
// before a scan error are still returned, as the inline readers did.
func readPathListFile(key, path string) (list []string, ok bool) {
	f, err := os.Open(path)
	if err != nil {
		logging.Logf("[webdetector] %s open failed: %s: %v", key, path, err)
		return nil, false
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		list = append(list, strings.ToLower(line))
	}
	if err := sc.Err(); err != nil {
		logging.Logf("[webdetector] %s scan failed: %s: %v", key, path, err)
		return list, false
	}
	return list, true
}

// notifyTenantPolicy turns a site owner's change to its own site's protection
// into a notifier event. Switching protection off is a warning; switching it
// back on is information. One event per change: the reason names the site,
// the rule and the expiry, so two different changes never dedupe together.
func notifyTenantPolicy(ev webdet.TenantPolicyEvent) {
	severity := "warning"
	if ev.Action == "remove" {
		severity = "info"
	}
	extra := map[string]string{
		"action": ev.Action,
		"type":   ev.Type,
		"value":  ev.Value,
		"hosts":  strings.Join(ev.Hosts, ","),
		"actor":  "scoped",
	}
	if len(ev.RuleIDs) > 0 {
		ids := make([]string, len(ev.RuleIDs))
		for i, id := range ev.RuleIDs {
			ids[i] = strconv.Itoa(id)
		}
		extra["rule_ids"] = strings.Join(ids, ",")
	}
	if ev.ExpiresUnix > 0 {
		extra["expires"] = time.Unix(ev.ExpiresUnix, 0).UTC().Format(time.RFC3339)
	}
	if ev.Remote != "" {
		extra["remote"] = ev.Remote
	}
	notify.Enqueue(notify.Event{
		Kind:     "tenant_waf_exclude",
		Section:  "webdetector",
		When:     time.Now(),
		Reason:   ev.Summary(),
		Severity: severity,
		Extra:    extra,
	})
}

// edgeBridgeTrace and edgeOkIPTTL read an EDGE_* knob, or its OPENRESTY_*
// name when only that is set (detconf.EdgeKey). Each name has its own
// literal reader call so the key-type table (detconf.KeyTypes) types both.
func edgeBridgeTrace(kv KV) bool {
	if detconf.EdgeKey(kv, "EDGE_BRIDGE_TRACE") == "OPENRESTY_BRIDGE_TRACE" {
		return kvBool(kv, "OPENRESTY_BRIDGE_TRACE", false)
	}
	return kvBool(kv, "EDGE_BRIDGE_TRACE", false)
}

func edgeOkIPTTL(kv KV) time.Duration {
	if detconf.EdgeKey(kv, "EDGE_OK_IP_TTL") == "OPENRESTY_OK_IP_TTL" {
		return kvDur(kv, "OPENRESTY_OK_IP_TTL", 0)
	}
	return kvDur(kv, "EDGE_OK_IP_TTL", 0)
}

// The manager keeps the edge sockets of a started webdetector through this
// interface; a detector type that stopped satisfying it would have every
// reload close them (edge_sockets_wiring_test.go).
var _ edgeSockPather = (*webdetectorWrapped)(nil)
