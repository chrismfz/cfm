package detectors

import (
	"cfm/internal/detconf"
	core "cfm/internal/detectors/core"
	"cfm/internal/detectorstatus"
	"cfm/internal/enrich"
	"cfm/internal/firewall"
	"cfm/internal/hostsecrets"
	"cfm/internal/logging"
	"cfm/internal/sslcollector"
	webdet "cfm/internal/webdetector"
	"context"
	"encoding/binary"
	"hash/fnv"
	"maps"
	"os"
	"slices"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
)

type manager struct {
	opts      Options
	mu        sync.Mutex
	wg        sync.WaitGroup
	cancelAll context.CancelFunc
	//	lastStamp int64
	lastSig uint64

	// Debounce reloads: when we see a change, wait for it to be stable
	// for a short period before doing stopAll()+restart.
	pendingSig   uint64
	pendingSince time.Time
	hasPending   bool

	// Boot-race re-resolution: a mail section that resolved provisionally
	// while the docker CLI is present (mailcow container not up yet at boot)
	// leaves reprobeAt set, so maybeReload forces a rebuild on a slow cadence
	// even when cfgSig is unchanged — the container's later appearance moves
	// no config file, so nothing else would trigger re-resolution. Cleared
	// once resolution succeeds, or abandoned past bootRaceUntil. These fields
	// are touched only inside maybeReload (single poll goroutine).
	reprobeAt     time.Time
	bootRaceUntil time.Time

	// modsecProbes caches each [modsec] section's source probe for the config
	// signature it was taken under. Poll goroutine only.
	modsecProbes map[string]cachedProbe

	// readCache: the last detectors.conf read, reused while the files are
	// unchanged (reload_cache.go). Poll goroutine only.
	readCache reloadCache

	running bool
	state   *core.State

	ignore      *IPIgnore // New ignore IP and Subnets
	chalExclude *ChallengeExclude
}

type initDiagnosticsError interface {
	error
	Diagnostics() []string
}

// Boot-race re-resolution cadence: how often to retry a provisional mail
// source while its docker container may still be coming up, and how long to
// keep trying before accepting the provisional default. Each retry is a full
// detector rebuild, so the cadence is deliberately gentle: it recovers a real
// mailcow host within ~a minute of its container appearing, while a host whose
// container never comes (the irreducibly-ambiguous docker-but-no-mail case)
// pays only a handful of boot-time rebuilds before it stops for good.
const (
	bootRaceRetryEvery = 60 * time.Second
	bootRaceMaxWait    = 5 * time.Minute
)

// bootRaceRetryDue reports whether a scheduled boot-race re-resolution has come
// due (reprobeAt set and reached). Poll-goroutine only, like the debounce state.
func (m *manager) bootRaceRetryDue(now time.Time) bool {
	return !m.reprobeAt.IsZero() && !now.Before(m.reprobeAt)
}

// cachedProbe is one section's source probe and the signature it was taken under.
type cachedProbe struct {
	sig uint64
	ok  bool
	msg string
}

// modsecProbe returns the [modsec] source probe, reusing the last one while
// the config signature is the same. The signature folds in the section's
// stat-only resolution, so a change of file re-probes; a file that turns
// unreadable without moving is seen on the next signature change.
func (m *manager) modsecProbe(section string, kv KV, sig uint64) (bool, string) {
	if c, ok := m.modsecProbes[section]; ok && c.sig == sig {
		return c.ok, c.msg
	}
	ok, msg := probeModsecSource(kv)
	if m.modsecProbes == nil {
		m.modsecProbes = map[string]cachedProbe{}
	}
	m.modsecProbes[section] = cachedProbe{sig: sig, ok: ok, msg: msg}
	return ok, msg
}

// cfgSig changes when detectors.conf or an overlay changes (StampNS = the BASE
// file's mtime, so a base edit always moves it, never masked by a newer
// overlay; LayerSig = the overlay set's name+mtime+size hash, the independent
// signal for an overlay edited/removed/renamed/added-with-an-older-mtime) OR
// any watched LOG_PATH is rotated (inode/dev changes — prevents tailers
// sticking to a deleted FD). files is the config files' stamp
// (configFilesStamp: size, mtime and inode of the base file and of each
// overlay; 0 when they could not be stat'ed): without it, a file replaced
// with its mtime kept (rsync -a, cp -p) never reloaded.
func cfgSig(secs *Sections, files uint64) uint64 {
	h := fnv.New64a()
	var b [8]byte
	binary.LittleEndian.PutUint64(b[:], files)
	_, _ = h.Write(b[:])
	binary.LittleEndian.PutUint64(b[:], uint64(secs.StampNS))
	_, _ = h.Write(b[:])
	binary.LittleEndian.PutUint64(b[:], secs.LayerSig)
	_, _ = h.Write(b[:])

	// IMPORTANT: map iteration order is random -> must hash in stable order,
	// otherwise cfgSig changes every tick and forces reload loops.
	names := make([]string, 0, len(secs.ByName))
	for name := range secs.ByName {
		if name == "global" {
			continue
		}
		names = append(names, name)
	}
	sort.Strings(names)

	for _, name := range names {
		kv := secs.ByName[name]
		if typ, _ := splitTypeInstance(name); typ == "modsec" && kvBool(kv, "ENABLED", true) {
			// modsec resolves its own file (LOG_PATH = auto, or an explicit
			// path that is missing): fold in what it would tail, so a log that
			// appears later, or the first denials in another candidate,
			// rebuilds it (modsecSigPath).
			_, _ = h.Write([]byte("modsec="))
			_, _ = h.Write([]byte(modsecSigPath(kv, time.Now())))
			_, _ = h.Write([]byte{0})
		}
		p := strings.TrimSpace(kvStrClean(kv, "LOG_PATH", ""))
		if p == "" {
			continue
		}

		// Always incorporate the path so missing/present transitions change sig.
		_, _ = h.Write([]byte("logpath="))
		_, _ = h.Write([]byte(p))
		_, _ = h.Write([]byte{0})

		if st, err := os.Stat(p); err == nil {
			if sys, ok := st.Sys().(*syscall.Stat_t); ok {
				binary.LittleEndian.PutUint64(b[:], uint64(sys.Dev))
				_, _ = h.Write(b[:])
				binary.LittleEndian.PutUint64(b[:], uint64(sys.Ino))
				_, _ = h.Write(b[:])
			}
		} else {
			// Missing / unreadable marker
			_, _ = h.Write([]byte("missing"))
			_, _ = h.Write([]byte{0})
		}
	}
	return h.Sum64()
}

func Start(parent context.Context, opts Options) {
	if opts.Sink == nil {
		opts.Sink = LoggerSink{}
	}
	if opts.CfgPath == "" {
		logging.Logf("[detectors] disabled (no cfg path provided)")
		return
	}
	logging.Logf("[detectors] watching %s", opts.CfgPath)

	m := &manager{opts: opts}
	st, err := core.LoadState(core.DefaultStateDir)
	if err != nil {
		logging.Logf("[detectors] state load failed: %v", err)
	} else {

		m.state = st
	}

	// IMPORTANT:
	// Do an initial synchronous load so config-only sections (like [mysql_governor])
	// can populate "pending configs" before Start() returns and the daemon consumes them.
	m.maybeReload(parent)

	go m.loop(parent)

}

func (m *manager) loop(parent context.Context) {

	// Poll frequently, but reload only after debounce (stable signature).
	// A poll parses the config only when its files moved (readForReload);
	// the rest of it (the tailed logs' inodes, the source probes) is stats.
	t := time.NewTicker(2500 * time.Millisecond)

	defer t.Stop()
	for {
		select {
		case <-parent.Done():
			m.stopAll()
			// The daemon stops: close the edge sockets, which reloads keep.
			webdet.RetainEdgeSockets()
			return
		case <-t.C:
			m.maybeReload(parent)
		}
	}
}

func (m *manager) maybeReload(parent context.Context) {
	const debounceDur = 2000 * time.Millisecond

	path := m.opts.CfgPath
	if path == "" {
		return
	}

	secs, err, fallback := m.readForReload(path)
	readErr, firstLoad := err, !m.running // err is reused below; the governor sync needs this one
	if err != nil {
		switch {
		case os.IsNotExist(err):
			if m.running {
				logging.Logf("[detectors] config removed; retaining built-in control-plane protection")
			} else {
				logging.Logf("[detectors] no detectors.conf at %s; starting built-in control-plane protection", path)
			}
		case fallback:
			logging.Logf("[detectors] config read failed on first load (%s): %v — starting built-in control-plane protection in degraded mode; regular detectors retry automatically, restart after recovery to reapply start-once config consumers", path, err)
		default:
			// IMPORTANT: transient read/parse errors must NOT tear down running detectors.
			// Common during atomic writes/editors: file replaced while we read.
			logging.Logf("[detectors] config read failed (%s): %v — keeping current detectors", path, err)
			return
		}
	}
	applyBuiltinCFMEndpoints(&secs)
	if err == nil {
		// Only from a config that was read: the degraded start-up keeps to the
		// control-plane protection above.
		applyBuiltinLoginBruteforce(&secs)
		applyBuiltinAccountTakeover(&secs)
		applyBuiltinLeniency(&secs)
	}
	sig := cfgSig(&secs, m.readCache.files)
	configured := make([]detectorstatus.SectionConfig, 0, len(secs.ByName))
	configuredSections := make([]string, 0, len(secs.ByName))
	enabledCount := 0
	for secName, kv := range secs.ByName {
		if secName == "global" || strings.HasSuffix(secName, ".leniency") {
			continue
		}
		typ, _ := splitTypeInstance(secName)
		enabled := kvBool(kv, "ENABLED", true)
		sourceOK, sourceMsg := sectionSourceStatus(secName, typ, kv)
		if typ == "modsec" {
			// Its own MODE=auto resolution (LOG_PATH=auto, or an explicit
			// path that is missing): a stat-only resolution, so it names the
			// first existing candidate; the register scores them and may
			// tail a busier one (detectors_srcresolve shows that pick). The
			// result is reused while the config signature (which folds in
			// that resolution) is unchanged, not redone on every poll.
			sourceOK, sourceMsg = m.modsecProbe(secName, kv, sig)
		}
		configured = append(configured, detectorstatus.SectionConfig{
			Section:            secName,
			Type:               typ,
			Configured:         !kvBool(kv, cfmEndpointsSyntheticKey, false),
			Enabled:            enabled,
			SourceProbeOK:      sourceOK,
			SourceProbeMessage: sourceMsg,
		})
		configuredSections = append(configuredSections, secName)
		if enabled {
			enabledCount++
		}
	}
	availableTypes := RegisteredTypes()
	detectorstatus.UpsertConfiguredSections(configured)
	detectorstatus.SetLoadedTypes(len(availableTypes))
	// (what runs without a section is not missing one)
	inventory := make([]string, 0, len(availableTypes))
	for _, typ := range availableTypes {
		if _, there := secs.ByName[typ]; there || typ != wafType {
			inventory = append(inventory, typ)
		}
	}
	detectorstatus.SetInventory(inventory, configuredSections, enabledCount)
	now := time.Now()
	// No change from current running config: clear any pending reload — UNLESS
	// a boot-race re-resolution is due. A provisional mail section waiting for
	// its docker container (mailcow) sees no config-file change when the
	// container finally appears, so cfgSig stays equal; only this timer forces
	// the re-resolve.
	if sig == m.lastSig && m.running && !m.bootRaceRetryDue(now) {
		m.hasPending = false
		return
	}

	// Debounce: require the new signature to remain stable for debounceDur
	// before we actually reload (prevents flapping / transient states).

	// On first-ever load (nothing running yet), do NOT debounce.
	// We want config to be available immediately for consumers in main().
	if !m.running {
		// Pretend we already waited long enough.
		m.pendingSig = sig
		m.pendingSince = now.Add(-debounceDur)
		m.hasPending = true
	}

	if !m.hasPending || m.pendingSig != sig {
		m.pendingSig = sig
		m.pendingSince = now
		m.hasPending = true
		// First observation of this change: wait for stability.
		return
	}
	if now.Sub(m.pendingSince) < debounceDur {
		// Still within debounce window: wait.
		return
	}

	// Stable change confirmed: proceed with reload.
	m.hasPending = false

	// --- ΝΕΟ: build global ignore από [global] ---
	ig := newIPIgnoreFromGlobal(secs.Global)
	// An automatic IPv6 client /64 ban never drops an ignored address: it
	// bans the address instead (firewall/client_block.go). A nil ig (no
	// IGNORE_IPS / IGNORE_NETS) overlaps nothing.
	firewall.SetClientNetExempt("ignore", ig.OverlapsPrefix)
	if ig != nil {
		logging.Logf("[detectors] global ignore enabled: IGNORE_IPS=%q IGNORE_NETS=%q",
			kvStrClean(secs.Global, "IGNORE_IPS", ""),
			kvStrClean(secs.Global, "IGNORE_NETS", ""),
		)
	}
	ig.ShareWithEdge() // a nil ig too: an empty list is known, no list is not
	// --------------------------------------------

	// Build a shared enricher from [global], if enabled
	var enr *enrich.Enricher
	if kvBool(secs.Global, "ENRICH", true) {
		rawDirs := kvStrClean(secs.Global, "ENRICH_DIRS", strings.Join(enrich.DefaultDirs(), ":"))
		// split on comma/colon/space
		var dirs []string
		for _, p := range strings.FieldsFunc(rawDirs, func(r rune) bool { return r == ',' || r == ':' || r == ' ' || r == '\t' }) {
			p = strings.TrimSpace(p)
			if p != "" {
				dirs = append(dirs, p)
			}
		}
		if e, err := enrich.New(dirs...); err == nil {
			enr = e
		} else {
			logging.Logf("[detectors] enrich disabled (init failed): %v (dirs=%v)", err, dirs)
		}
	}

	// --- Challenge exclude rules (whitelist for verified crawlers etc.) ---
	// File-presence based: if CHALLENGE_EXCLUDE_FILE exists, its rules are
	// loaded; drop the file (or delete it) to turn the operator's rules off.
	// The package's AI rules below are separate: CHALLENGE_EXCLUDE_AI = 0.
	// [global]
	//   CHALLENGE_EXCLUDE_FILE=/etc/cfm/webdetector_challenge_exclude.txt   (optional override)
	var chalExclude *ChallengeExclude
	{
		p := kvStrClean(secs.Global, "CHALLENGE_EXCLUDE_FILE", "/etc/cfm/webdetector_challenge_exclude.txt")
		ce, err := LoadChallengeExclude(p)
		switch {
		case err != nil && os.IsNotExist(err):
			logging.Logf("[detectors] challenge exclude inactive: file not present: %q", p)
		case err != nil:
			logging.Logf("[detectors] challenge exclude load failed: file=%q err=%v", p, err)
		case ce == nil:
			logging.Logf("[detectors] challenge exclude file has no valid rules: %q", p)
		default:
			chalExclude = ce
			for i, r := range chalExclude.rules {
				logging.Logf("[detectors] challenge exclude rule[%d]: host=%q nets=%v ua=%q asn=%q ptr=%q verify_fcrdns=%t action=%q",
					i,
					strings.TrimSpace(r.host),
					r.nets,
					strings.TrimSpace(r.ua),
					strings.TrimSpace(r.asn),
					strings.TrimSpace(r.ptr),
					r.verifyFcrdns,
					strings.TrimSpace(r.action),
				)
			}
			logging.Logf("[detectors] challenge exclude loaded: file=%q rules=%d", p, len(chalExclude.rules))
		}
	}
	// The package's AI crawler / fetcher rules (scripts/build_ai_fetchers.py:
	// each operator's published ranges AND its UA, skip_vhost_only), loaded
	// after the operator's file. [global] CHALLENGE_EXCLUDE_AI = 0 turns them
	// off; CHALLENGE_EXCLUDE_AI_FILE moves them. Logged as a summary: the
	// ChatGPT-User rules alone hold hundreds of ranges.
	if kvBool(secs.Global, "CHALLENGE_EXCLUDE_AI", true) {
		p := kvStrClean(secs.Global, "CHALLENGE_EXCLUDE_AI_FILE", ChallengeExcludeAIPath)
		ai, err := LoadChallengeExclude(p)
		switch {
		case err != nil && os.IsNotExist(err):
			logging.Logf("[detectors] AI challenge exclude inactive: file not present: %q", p)
		case err != nil:
			logging.Logf("[detectors] AI challenge exclude load failed: file=%q err=%v", p, err)
		case ai == nil:
			logging.Logf("[detectors] AI challenge exclude file has no valid rules: %q", p)
		default:
			chalExclude = chalExclude.WithRules(ai)
			logging.Logf("[detectors] AI challenge exclude loaded: file=%q rules=%d (total rules=%d)", p, ai.Len(), chalExclude.Len())
		}
	} else {
		logging.Logf("[detectors] AI challenge exclude off (CHALLENGE_EXCLUDE_AI = 0)")
	}

	// stop all on any change (baby steps, clean & robust)
	if m.running {
		logging.Logf("[detectors] reloading config")
	}
	m.stopAll()

	// ── Per-host tokens for [webdetector] ──────────────────────────────────────
	// CHALLENGE_TOKEN signs browser challenge HMACs. EDGE_TOKEN (formerly
	// OPENRESTY_TOKEN) authenticates Lua→Go socket calls. Both live in /var/lib/cfm/secrets
	// (resolveHostTokens → hostsecrets): created once, from detectors.conf
	// when it still carries a usable token, else generated; never written
	// into detectors.conf, which is what kept the conffile "modified" on
	// every node, so upgrades could not update it and left a .rpmnew behind.
	// The runtime is pinned to the resolved value, which stays in lockstep
	// with the cfm_bridge_token.lua written below. Every OTHER [webdetector]
	// knob uses the merged wdKV. The block runs whenever the merged config
	// has [webdetector], so an overlay-only [webdetector] also gets its
	// tokens and cfm_bridge_config.lua.
	if wdKV, ok := secs.ByName["webdetector"]; ok {
		base, baseErr := ReadSectionsFile(m.opts.CfgPath)
		chalTok, newTok := resolveHostTokens(hostsecrets.ConfSection(base, baseErr, wdKV), baseErr == nil)
		// Pin the runtime to the resolved tokens. "" (not even generation
		// worked) must not leave the config value behind: a "placeholder"
		// would become the challenge HMAC key; "" selects the ephemeral key,
		// and an empty bridge token fails closed.
		// F2: CHALLENGE_TOKEN
		wdKV["CHALLENGE_TOKEN"] = chalTok

		// F4: EDGE_TOKEN — also writes cfm_bridge_token.lua for cfm.lua. The
		// legacy OPENRESTY_TOKEN line goes too: the runtime reads EDGE_TOKEN
		// first, and a config value must never stand beside the resolved one.
		wdKV["EDGE_TOKEN"] = newTok
		delete(wdKV, "OPENRESTY_TOKEN")
		if newTok != "" {
			cfmGID := sslcollector.CfmGroupID()
			const bridgeTokenPath = "/var/lib/cfm/lua/cfm_bridge_token.lua"
			if err := sslcollector.WriteLuaTokenWithMkdir(bridgeTokenPath, newTok, cfmGID); err != nil {
				logging.Logf("[detectors] cfm_bridge_token.lua write failed path=%s err=%v", bridgeTokenPath, err)
			} else {
				logging.Logf("[detectors] cfm_bridge_token.lua written path=%s", bridgeTokenPath)
			}

			// Webdetector → Lua runtime config (knobs that cfm.lua /
			// cfm_panel.lua need at request time). Sibling to the bridge
			// token so it inherits the same parent dir + permissions.
			const bridgeConfigPath = "/var/lib/cfm/lua/cfm_bridge_config.lua"
			bridgeCfg := webdetectorBridgeConfig(secs.Global, wdKV)
			// the same for cfm-edge itself, whatever becomes of the Lua's file
			wafOwn, wafRefused := webdet.ReadWAFSection(secs.ByName)
			for _, r := range wafRefused {
				logging.Logf("[detectors] [waf] %s ignored: %s", r.Key, r.Why)
			}
			webdet.PublishWAFSettingsRefused(wafRefused)
			webdet.PublishEdgeNodeSwitches(edgeNodeSwitches(bridgeCfg, wafOwn))
			if err := sslcollector.WriteWebdetectorBridgeConfig(bridgeConfigPath, bridgeCfg, cfmGID); err != nil {
				logging.Logf("[detectors] cfm_bridge_config.lua write failed path=%s err=%v", bridgeConfigPath, err)
			} else {
				// What the edge now runs, for /api/v1/site-cache/list (a
				// scoped page cannot read detectors.conf).
				webdet.PublishSiteCacheSwitches(webdet.SiteCacheSwitches{
					SiteCache:         bridgeCfg.SiteCache,
					MicroCacheEnforce: bridgeCfg.MicroCacheEnforce,
				})
				logging.Logf("[detectors] cfm_bridge_config.lua written path=%s clearance_refresh=%v panel_waf_mode=%s panel_decision_mode=%s panel_fp_policy_mode=%s post_clearance_cadence=%v fp_policy=%v site_cache=%v micro_cache_enforce=%v waf_test_ips=%d",
					bridgeConfigPath, bridgeCfg.ClearanceRefresh, bridgeCfg.PanelWAFMode, bridgeCfg.PanelDecisionMode, bridgeCfg.PanelFPPolicyMode, bridgeCfg.PostClearanceCadence, bridgeCfg.FPPolicy, bridgeCfg.SiteCache, bridgeCfg.MicroCacheEnforce, len(bridgeCfg.WAFTestIPs))
			}
		}
	} else {
		// No [webdetector] any more: no token runs (health must not report
		// the last one resolved).
		hostsecrets.ForgetRunning(hostsecrets.ChallengeToken, hostsecrets.BridgeToken)
	}
	// ─────────────────────────────────────────────────────────────────────────

	ctx, cancel := context.WithCancel(parent)

	m.mu.Lock()
	defer m.mu.Unlock()
	m.cancelAll = cancel
	//	m.lastStamp = secs.StampNS
	m.lastSig = sig
	m.running = true
	m.ignore = ig
	m.chalExclude = chalExclude

	// Summary: list sections & enabled/disabled
	var enabled, disabled []string
	for _, secName := range startOrder(secs.ByName) {
		kv := secs.ByName[secName]
		if secName == "global" {
			continue
		}
		if strings.HasSuffix(secName, ".leniency") {
			continue
		}
		if kvBool(kv, "ENABLED", true) {

			enabled = append(enabled, secName)
		} else {
			disabled = append(disabled, secName)
		}
	}
	if len(secs.ByName) == 1 { // μόνο global
		logging.Logf("[detectors] no sections found (only [global])")
	} else {
		logging.Logf("[detectors] sections: enabled=[%s] disabled=[%s]",
			strings.Join(enabled, ", "),
			strings.Join(disabled, ", "),
		)
	}

	// Fresh source-resolution probes for THIS sweep: sections share the memo
	// (no repeated docker ps / journal / canonicalization execs), but every
	// rebuild re-probes host state so a reload sees a daemon/container that
	// appeared since the last build (srcresolve register path).
	resetRegistrationProbes()
	resetBootRacePending()

	// The governor's pending config must follow ENABLED = 0, a removed section
	// and an unreadable first load, none of which reach its factory (the loop
	// below skips a disabled section). Here, in the same sweep as the
	// factories, so the two never disagree between reloads.
	syncPendingGovernor(secs.ByName, readErr, firstLoad)

	// The detectors' own allow guards (core.GuardAllows) are this sweep's:
	// a section disabled, removed or failing its build drops its own.
	core.BeginGuardSweep()
	defer core.EndGuardSweep()

	// Each build records the source it wires again (noteResolvedSource): a
	// record from an earlier build must not answer for a section whose new
	// build took another path, or none.
	resetResolvedSources()

	// instantiate + run all enabled sections
	var edgeSocks []string // the sockets the started web detectors serve on
	for _, secName := range startOrder(secs.ByName) {
		kv := secs.ByName[secName]
		if secName == "global" {
			continue
		}
		if strings.HasSuffix(secName, ".leniency") {
			continue
		}
		if !kvBool(kv, "ENABLED", true) {
			continue
		}

		typ, _ := splitTypeInstance(secName)

		fac, ok := getFactory(typ)
		if !ok {
			logging.Logf("[detectors] unknown section type: %s (section %q) — skipping", typ, secName)
			detectorstatus.MarkInitFailed(secName, "unknown detector type: "+typ)
			continue
		}

		det, err := fac(secName, kv, secs.Global) // det: core.PeriodicDetector
		// Some section types are config-only (no goroutine needed) and intentionally
		// return (nil, nil). Treat that as a successful no-op, not an init failure.
		if err != nil {
			logging.Logf("[detectors] failed to init %s: %v", secName, err)
			if de, ok := err.(initDiagnosticsError); ok {
				detectorstatus.MarkInitFailedWithDiagnostics(secName, err.Error(), de.Diagnostics())
			} else {
				detectorstatus.MarkInitFailed(secName, err.Error())
			}
			continue
		}
		if det == nil {
			logging.Logf("[detectors] %s: no detector instance (config-only) — skipping", secName)
			detectorstatus.MarkInitOK(secName)
			detectorstatus.MarkExit(secName, nil)
			continue
		}
		detectorstatus.MarkInitOK(secName)

		// If detector supports enrichment, inject the shared enricher
		if enr != nil {
			if ea, ok := det.(interface{ SetEnricher(*enrich.Enricher) }); ok {
				ea.SetEnricher(enr)
			}
		}

		// ── NEW: wire IGNORE_IPS/IGNORE_NETS bypass ──────────────────────────
		// (belt over the register-level wiring; also covers hot-reload)
		if ig != nil {
			type bypassSetter interface {
				SetBypassFunc(func(string) bool)
			}
			if bs, ok := det.(bypassSetter); ok {
				bs.SetBypassFunc(ig.ShouldIgnore)
			}
		}

		if pa, ok := det.(core.PositionAware); ok && m.state != nil {
			if p, ok2 := m.state.Get(pa.Name()); ok2 {
				pa.ApplyPosition(p)
			}
		}

		// Pretty print known config for exim_queues (baby steps)
		if typ == "exim_queues" {
			defEvery := kvDur(secs.Global, "DEFAULT_EVERY", 60*time.Second)
			defTimeout := kvDur(secs.Global, "DEFAULT_TIMEOUT", 8*time.Second)
			defCooldown := kvDur(secs.Global, "DEFAULT_COOLDOWN", 10*time.Minute)

			every := kvDur(kv, "EVERY", defEvery)
			timeout := kvDur(kv, "TIMEOUT", defTimeout)
			cooldown := kvDur(kv, "COOLDOWN", defCooldown)
			totalMax := kvInt(kv, "QUEUE_TOTAL_MAX", 500)
			frozenMax := kvInt(kv, "QUEUE_FROZEN_MAX", 200)
			totalCmd := kvStrClean(kv, "TOTAL_CMD", "exim -bpc")
			listCmd := kvStrClean(kv, "LIST_CMD", "exim -bp")

			logging.Logf("[detectors] start %s (every=%s timeout=%s cooldown=%s total>%d frozen>%d total_cmd=%q list_cmd=%q)",
				secName, every, timeout, cooldown, totalMax, frozenMax, totalCmd, listCmd)

		} else if typ == "exim_relays" {
			defEvery := kvDur(secs.Global, "DEFAULT_EVERY", 5*time.Second)
			defCooldown := kvDur(secs.Global, "DEFAULT_COOLDOWN", 10*time.Minute)
			every := kvDur(kv, "EVERY", defEvery)
			window := kvDur(kv, "WINDOW", 15*time.Minute)
			cooldown := kvDur(kv, "COOLDOWN", defCooldown)
			logPath := kvStrClean(kv, "LOG_PATH", "")
			logDisp := logPath
			if logDisp == "" {
				logDisp = "(autodetect)"
			}
			localUser := kvInt(kv, "LOCAL_USER_MAX", 40)
			authUser := kvInt(kv, "AUTH_USER_MAX", 50)
			authIP := kvInt(kv, "AUTH_IP_MAX", 80)
			authUserIP := kvInt(kv, "AUTH_USERIP_MAX", 40)
			unauthIP := kvInt(kv, "UNAUTH_IP_MAX", 10)

			enrichOn := kvBool(kv, "ENRICH", true)
			ptrOn := kvBool(kv, "PTR", true)
			dirsDisp := kvStrClean(kv, "ENRICH_DIRS", "(defaults)")

			logging.Logf("[detectors] start %s (every=%s window=%s cooldown=%s log=%s thresholds: local/user>%d auth/user>%d auth/ip>%d auth/userip>%d unauth/ip>%d enrich=%t ptr=%t dirs=%s)",
				secName, every, window, cooldown, logDisp,
				localUser, authUser, authIP, authUserIP, unauthIP,
				enrichOn, ptrOn, dirsDisp,
			)

		} else {
			logging.Logf("[detectors] start %s (every=%s)", secName, det.Every())
		}

		//go RunPeriodic(ctx, det, m.opts.Sink)
		//go RunPeriodicWithState(ctx, det, m.opts.Sink, m.state)

		// per-section blocking policy + wrapped sink
		pol := sectionBlockPolicy(secName, kv)

		// NEW: global/per-section challenge cooldown (suppresses re-challenge spam)
		// [global] CHALLENGE_COOLDOWN=30m
		// [webdetector] CHALLENGE_COOLDOWN=5m  (override)
		defChalCooldown := kvDur(secs.Global, "CHALLENGE_COOLDOWN", 30*time.Minute)
		chalCooldown := kvDur(kv, "CHALLENGE_COOLDOWN", defChalCooldown)

		// Challenge-exclude rules are global (file-presence based, loaded above).
		secExclude := m.chalExclude

		// Wire challenge-exclude func when rules are present.
		type chalExcludeSetter interface {
			SetChalExcludeFunc(func(string, string, string, string, string, string) (string, bool))
		}
		if ces, ok := det.(chalExcludeSetter); ok {
			if secExclude != nil {
				ce := secExclude // capture effective section/global rules
				ces.SetChalExcludeFunc(func(ip, host, ua, asn, ptr, rule string) (string, bool) {
					act, _, matched := ce.Match(ip, host, ua, asn, ptr, rule)
					return act, matched
				})
				logging.Logf("[detectors][%s] challenge exclude matcher wired (effective rules active)", secName)
			} else {
				// Explicitly clear matcher when section disables excludes or no rules loaded.
				ces.SetChalExcludeFunc(nil)
				logging.Logf("[detectors][%s] challenge exclude matcher not wired (effective rules inactive)", secName)
			}
		}

		// Same rules on the edge decision hot path (no DNS): without this a
		// vhost-wide challenge is served to an asn/ua-excluded crawler (Meta's
		// link-preview bots: no PTR, so the FCrDNS good-bot exemption can't
		// verify them) — the file rules were only consulted by the log-driven
		// per-IP emits.
		type chalExcludeHotSetter interface {
			SetChalExcludeHotFunc(func(ip, host, ua string, asn, ptr func() string, rule string) (action, matched string, ok bool))
		}
		if hs, ok := det.(chalExcludeHotSetter); ok {
			if secExclude != nil {
				hs.SetChalExcludeHotFunc(secExclude.MatchNoDNS)
			} else {
				hs.SetChalExcludeHotFunc(nil)
			}
		}

		// Wire the operator good-bot name resolver (forward-confirmed verify_fcrdns
		// PTR rules → a block-exemption tag on solver-farm finding IPs). Same rules,
		// same presence condition as the exclude matcher above.
		type chalGoodBotSetter interface {
			SetChalGoodBotFunc(func(string, string, *int) (string, bool))
		}
		if gbs, ok := det.(chalGoodBotSetter); ok {
			if secExclude != nil {
				ce := secExclude
				gbs.SetChalGoodBotFunc(func(ip, ptr string, budget *int) (string, bool) {
					return ce.VerifiedGoodBotName(ip, ptr, budget)
				})
			} else {
				gbs.SetChalGoodBotFunc(nil)
			}
		}

		// --- Leniency: optional [section.leniency] companion ---
		var leniency *leniencyPolicy
		if lenKV, ok := secs.ByName[secName+".leniency"]; ok {
			leniency = parseLeniencyPolicy(lenKV)
			if leniency != nil {
				mode := leniency.Pol.Mode
				if mode == "ttl" {
					mode = leniency.Pol.TTL.String()
				}
				logging.Logf("[detectors] %s: leniency enabled countries=%v asns=%v block=%s cooldown=%s send_to_api=%t",
					secName, leniency.Countries, leniency.ASNs,
					mode, leniency.Pol.Cooldown, leniency.SendToAPI)
			}
		}

		secSink := newSectionSink(secName, pol, m.opts.Sink, m.opts.FW, enr, m.ignore, chalCooldown, secExclude, leniency)

		if es, ok := det.(edgeSockPather); ok {
			edgeSocks = append(edgeSocks, es.EdgeSockPaths()...)
		}

		m.wg.Add(1)
		go func(sectionName string, detector core.PeriodicDetector) {
			defer m.wg.Done()
			hooks := &RunHooks{
				OnRunStart: func(name string) {
					detectorstatus.MarkRunStart(sectionName, time.Now())
				},
				OnRunComplete: func(name string, runErr error) {
					detectorstatus.MarkRunComplete(sectionName, time.Now(), runErr)
				},
				OnRunTimeout: func(name string) {
					detectorstatus.MarkRunTimeout(sectionName)
				},
			}

			// If a detector goroutine exits unexpectedly (ctx not canceled),
			// it will silently stop. Log exits so we can spot stuck/failed loops.
			if err := RunPeriodicWithStateAndHooks(ctx, detector, secSink, m.state, hooks); err != nil && err != context.Canceled {
				detectorstatus.MarkExit(sectionName, err)
				logging.Logf("[detectors][%s] exited: %v", sectionName, err)
			} else {
				detectorstatus.MarkExit(sectionName, nil)
				logging.Logf("[detectors][%s] exited", sectionName)
			}

		}(secName, det)
	}

	// The edge sockets (the bridge's and the log ingest's) outlive the Engine
	// (webdet bridge_listener.go, ingest_listener.go): the new Engine attaches
	// to the listeners the old one served on, so a reload never leaves a
	// socket absent. Close only a listener no detector started here wants:
	// the web detector turned off, or EDGE_SOCK moved.
	webdet.RetainEdgeSockets(edgeSocks...)

	// Boot-race re-resolution schedule. A mail register set the pending flag if
	// its section resolved provisionally while the docker CLI is present — the
	// mailcow container is expected but not up yet. Since the container later
	// appearing changes no config file (cfgSig stays equal), schedule a forced
	// re-resolution on a slow cadence until it resolves, bounded by
	// bootRaceMaxWait so a host whose container never comes stops churning.
	nowB := time.Now()
	switch {
	case !bootRacePending():
		m.reprobeAt, m.bootRaceUntil = time.Time{}, time.Time{} // resolved (or nothing pending)
	case m.bootRaceUntil.IsZero() || nowB.Before(m.bootRaceUntil):
		if m.bootRaceUntil.IsZero() {
			m.bootRaceUntil = nowB.Add(bootRaceMaxWait)
		}
		m.reprobeAt = nowB.Add(bootRaceRetryEvery)
		logging.Logf("[detectors] mail source resolved provisionally (docker container not up yet) — re-resolving in %s", bootRaceRetryEvery)
	default:
		// Gave up: the container never appeared within bootRaceMaxWait. Clear
		// reprobeAt (no more forced rebuilds) but deliberately KEEP the now-past
		// bootRaceUntil: it pins this host as "already tried", so a later
		// config-change rebuild that is still provisional re-hits this branch
		// (a one-line re-log) instead of re-arming a fresh 5-min retry episode
		// on every edit — important on a genuinely non-mail docker host that
		// carries the stock (enabled) mail sections. A real resolve zeroes both
		// via the first case, so a container that does appear still clears it.
		m.reprobeAt = time.Time{}
		logging.Logf("[detectors] mail source still provisional after %s; keeping provisional default (docker container never appeared)", bootRaceMaxWait)
	}
}

func readSectionsForReload(path string, running bool) (Sections, error, bool) {
	// Layered read: base conffile + /etc/cfm/detectors.d/*.conf overlays
	// (docs/detectors-config-unification.md §4). cfgSig sees base edits via
	// StampNS (the base mtime) and every overlay change via LayerSig.
	secs, _, err := readLayered(path, detconf.DefaultDropinDir(path))
	if err == nil {
		return secs, nil, false
	}
	// The BASE conffile missing keeps its historical meaning (deconfigured →
	// built-in control-plane protection only). Overlay errors never match
	// here: readLayered wraps them, and os.IsNotExist does not unwrap.
	if os.IsNotExist(err) {
		return emptyDetectorSections(), err, true
	}
	if !running {
		// First load with an unreadable overlay (or dropin dir) must not cost
		// the whole detector layer: if the base conffile reads on its own,
		// start base-only. Builtin-only degraded mode stays reserved for a
		// base file that itself cannot be read. Once the overlay is fixed its
		// LayerSig differs from the base-only sig, so hot reload applies it.
		if base, berr := ReadSectionsFile(path); berr == nil {
			logging.Logf("[detectors] overlay read failed on first load: %v — starting with the base config ONLY; fix the overlay and it hot-reloads", err)
			return base, nil, false
		}
		return emptyDetectorSections(), err, true
	}
	// Hot reload: never half-apply — keep the current detectors.
	return Sections{}, err, false
}

func emptyDetectorSections() Sections {
	return Sections{
		Global: make(KV),
		ByName: map[string]KV{
			"global": make(KV),
		},
		ByType: make(map[string][]string),
	}
}

// edgeSockPather is a detector that serves edge sockets (the bridge and the
// log ingest), and on which paths (webdetectorWrapped).
type edgeSockPather interface {
	EdgeSockPaths() []string
}

func (m *manager) stopAll() {
	// Cancel current run context and wait for detectors to fully exit.
	// This prevents hot-reload port races (e.g. webdetector API/challenge listeners).

	m.mu.Lock()
	defer m.mu.Unlock()
	if m.cancelAll != nil {
		m.cancelAll()
		m.cancelAll = nil
	}
	wasRunning := m.running
	m.running = false

	// Detector factories re-run on every reload, and challenge-solve subscribers
	// are registered from one. Drop them here so a retired detector's closure
	// stops feeding a buffer nothing drains any more; the new instance
	// re-subscribes as it is built.
	webdet.ResetChallengeSolveSubscribers()

	// Same reasoning for the solver-farm marks the WebUI badges from: they are
	// refreshed by a running detector and expire on their own. A reload that
	// disables or retunes challenge_solver_farm would otherwise leave the last
	// marks to age out with nothing left running to refresh or correct them.
	webdet.ResetSolverFarmMarks()
	// Same for the abuse_shadow rate-outlier marks the WebUI badges from.
	webdet.ResetAbuseShadowMarks()
	// …and the abuse_shadow facet (query-cardinality) marks.
	webdet.ResetFacetShadowMarks()
	webdet.ResetAnomalyMarks()
	// …and the abuse_shadow cost-pressure (5xx) marks.
	webdet.ResetCostShadowMarks()
	// …and the abuse_shadow datacenter-fraction marks.
	webdet.ResetDCFracShadowMarks()
	// …and the Track-2 per-IP challenge-abuse score store + emit throttle.
	webdet.ResetChallengeScoreMarks()

	// Wait outside the mutex.
	m.wg.Wait()

	if wasRunning {
		logging.Logf("[detectors] all stopped")
	}
}

// resolveHostTokens returns the CHALLENGE_TOKEN and EDGE_TOKEN the
// daemon runs with ("" only if one cannot even be generated), resolved by
// hostsecrets (the store; when it has none, the detectors.conf value in
// confWD, see hostsecrets.ConfSection, else a new token), and logs where each came
// from. confKnown is false when the base detectors.conf could not be read.
func resolveHostTokens(confWD KV, confKnown bool) (challenge, bridge string) {
	// confKey is the detectors.conf line a migrating node's token is copied
	// from. The store keeps its legacy name for the bridge token
	// (hostsecrets.BridgeToken, the file openresty_token): renaming it would
	// give every node a new token.
	resolve := func(key, confKey string) string {
		legacy := kvStrClean(confWD, confKey, "")
		var tok, src string
		var err error
		if confKnown {
			tok, src, err = hostsecrets.Resolve(key, legacy)
		} else {
			// The base detectors.conf could not be read (between the layered
			// read and this one): never store a generated token now, or the
			// node's own token could no longer be copied.
			tok, src, err = hostsecrets.ResolveConfUnknown(key)
		}
		if tok == "" {
			logging.Logf("[detectors] %s generation failed: %v", key, err)
			return ""
		}
		for _, line := range hostsecrets.Report(key, "detectors.conf", legacy, tok, src, err) {
			logging.Logf("[detectors] %s", line)
		}
		return tok
	}
	return resolve(hostsecrets.ChallengeToken, hostsecrets.ChallengeToken),
		resolve(hostsecrets.BridgeToken, bridgeTokenConfKey(confWD))
}

// bridgeTokenConfKey is the detectors.conf line a node's bridge token is
// migrated from when the store has none: EDGE_TOKEN, or OPENRESTY_TOKEN when
// only that one holds a usable token (a binary from before the store wrote
// the live token into OPENRESTY_TOKEN, and the new stock beside it carries
// EDGE_TOKEN = placeholder: taking the placeholder would change the token).
func bridgeTokenConfKey(confWD KV) string {
	key := detconf.EdgeKey(confWD, "EDGE_TOKEN")
	if key == "EDGE_TOKEN" &&
		!hostsecrets.UsableFor(hostsecrets.BridgeToken, kvStrClean(confWD, "EDGE_TOKEN", "")) &&
		hostsecrets.UsableFor(hostsecrets.BridgeToken, kvStrClean(confWD, "OPENRESTY_TOKEN", "")) {
		return "OPENRESTY_TOKEN"
	}
	return key
}

// helpers for autoblock
// internal/detectors/manager.go (top or new file section_sink.go)
type blockPolicy struct {
	Mode     string        // "no", "dryrun", "permanent", "ttl"
	TTL      time.Duration // valid only if Mode == "ttl"
	Cooldown time.Duration // optional
}

func parseBlockPolicy(kv KV) blockPolicy {
	raw := strings.TrimSpace(kvStrClean(kv, "BLOCK", "no"))
	p := blockPolicy{Mode: "no"}
	switch strings.ToLower(raw) {
	case "", "no", "off", "0":
		p.Mode = "no"
	case "dryrun", "alert":
		p.Mode = "dryrun"
	case "permanent", "perm":
		p.Mode = "permanent"
	default:
		if d, err := parseCfgDuration(raw); err == nil && d > 0 {
			p.Mode = "ttl"
			p.TTL = d
		} else {
			p.Mode = "no"
		}
	}
	if cd := kvDur(kv, "BLOCK_COOLDOWN", 15*time.Minute); cd > 0 {
		p.Cooldown = cd
	}
	return p
}

// sectionBlockDefaults is the BLOCK / BLOCK_COOLDOWN a detector TYPE runs with
// when its section omits the key. Types not listed keep the framework default
// (BLOCK = no, BLOCK_COOLDOWN = 15m). A listed value must equal the stock
// configs/detectors.conf: a node whose conffile predates the key runs this
// value, a node seeded later runs the stock one, and the two must not differ
// (reference_defaults_config_test.go pins it).
var sectionBlockDefaults = map[string]KV{
	"ssh_auth": {"BLOCK": "permanent", "BLOCK_COOLDOWN": "30m"},
	// A [login_bruteforce] the operator wrote without BLOCK still bans as
	// the built-in section does (applyBuiltinLoginBruteforce).
	"login_bruteforce": {"BLOCK": "3d", "BLOCK_COOLDOWN": "6h"},
}

// sectionBlockPolicy is parseBlockPolicy with the section type's defaults
// filled in for keys the section does not set. A key that is present wins,
// even when empty (BLOCK = "" still means no blocking).
func sectionBlockPolicy(section string, kv KV) blockPolicy {
	typ, _ := SplitTypeInstance(section)
	def, ok := sectionBlockDefaults[typ]
	if !ok {
		return parseBlockPolicy(kv)
	}
	merged := make(KV, len(kv)+len(def))
	for k, v := range kv {
		merged[k] = v
	}
	for k, v := range def {
		if _, set := merged[k]; !set {
			merged[k] = v
		}
	}
	return parseBlockPolicy(merged)
}

// startOrder is the order the sections are built and started in: the web detector last. It takes the edge's lines as soon as it
// runs, up to 2 minutes of them after a restart (cfm-edge NATIVE-LOG.md), and hands the logins in them to the sections that
// subscribed when they were built (login_bruteforce, account_takeover): one built later would never hear of those.
func startOrder[V any](byName map[string]V) []string {
	names := slices.Sorted(maps.Keys(byName))
	last := func(name string) int {
		if typ, _ := splitTypeInstance(name); typ == "webdetector" {
			return 1
		}
		return 0
	}
	slices.SortStableFunc(names, func(a, b string) int { return last(a) - last(b) })
	return names
}
