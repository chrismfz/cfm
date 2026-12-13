package sslcollector

import (
	"context"
	"fmt"
	"os"
	"os/user"
	"strconv"
	"strings"
	"sync"
	"time"

	cfgpkg "cfm/internal/config"
	"cfm/internal/hostsecrets"
	"cfm/internal/logging"
)

// SharedLuaTokenPath is the edge's copy of the socket token (cfm_token.lua),
// rewritten with the served token on every config apply.
const SharedLuaTokenPath = "/var/lib/cfm/lua/cfm_token.lua"
const sharedLuaConfigPath = "/var/lib/cfm/lua/cfm_sslcollector_config.lua"

// Respawn backoff bounds for a socket server that keeps exiting unexpectedly
// (a persistently unbindable path: stale socket, missing parent dir, EADDRINUSE).
// A single transient failure self-heals on the next tick (5s < the default 20s
// tick); sustained failure settles to one attempt per sockRetryCap.
const (
	sockRetryBase = 5 * time.Second
	sockRetryCap  = 5 * time.Minute
)

// sockBackoff returns the delay before the fail-th consecutive respawn attempt:
// 5s, 10s, 20s, … doubling, capped at sockRetryCap.
func sockBackoff(fail int) time.Duration {
	if fail < 1 {
		fail = 1
	}
	shift := fail - 1
	if shift > 20 { // guard against overflow before the cap clamps it
		shift = 20
	}
	d := sockRetryBase << uint(shift)
	if d <= 0 || d > sockRetryCap {
		d = sockRetryCap
	}
	return d
}

// SockLifecycle owns the start/stop/restart state of the SSLCollector
// unix socket server. Create once with NewSockLifecycle (passing the shared
// Collector), then call ApplyConfig when the parsed config changes and Tick on
// every daemon tick. ApplyConfig is a no-op when nothing relevant has changed;
// Tick is the cheap per-tick driver that autonomously respawns a server that
// exited unexpectedly (the daemon only re-invokes ApplyConfig on a cfm.conf
// change, so Tick — not ApplyConfig — is what makes the self-heal fire; F28).
//
// Concurrency: ApplyConfig, Tick, and Stop are called only from the daemon's
// single runDaemon goroutine, but the ServeSock goroutine spawned by
// ApplyConfig/Tick runs concurrently and writes `running`/`failCount`/
// `nextAttempt` when it exits. The
// mutex guards every field below so the state machine is race-free regardless of
// how many goroutines ever call in — audit F27/F28.
type SockLifecycle struct {
	col *Collector

	// Shared-Lua output paths. Default to the fixed sharedLua*Path consts in
	// NewSockLifecycle; overridable so tests never write the LIVE token file that
	// running edge workers read (which would break socket auth on a root host).
	luaTokenPath  string
	luaConfigPath string

	mu          sync.Mutex
	cancel      context.CancelFunc
	cfgKey      string
	sockPath    string    // last bound path; unlinked on disable/Stop (Close no longer unlinks — F27)
	gen         uint64    // monotonic generation; each spawn bumps it. Guards a stale goroutine's exit.
	running     bool      // true while the current-generation ServeSock goroutine is believed live
	failCount   int       // consecutive unexpected exits; drives sockBackoff
	nextAttempt time.Time // earliest wall-clock time to respawn after a failure
	stopped     bool      // Stop() called — ApplyConfig becomes a no-op (no respawn after shutdown)

	// Last-applied server parameters, captured by ApplyConfig so an autonomous
	// Tick respawn can restart ServeSock with the same token/ttl/max without
	// re-validating or rewriting the token (that I/O belongs to ApplyConfig).
	lastToken string
	lastTTL   time.Duration
	lastMax   int
}

// NewSockLifecycle returns a ready-to-use SockLifecycle.
// col is the shared Collector instance created once at daemon startup.
func NewSockLifecycle(col *Collector) *SockLifecycle {
	return &SockLifecycle{
		col:           col,
		luaTokenPath:  SharedLuaTokenPath,
		luaConfigPath: sharedLuaConfigPath,
	}
}

// CfmGroupID returns the numeric GID of the "cfm" OS group, or 0 if not found.
// Returns 0 without error when the group does not exist; callers that receive 0
// should skip chown and log a warning rather than treating it as fatal.
func CfmGroupID() int {
	g, err := user.LookupGroup("cfm")
	if err != nil {
		return 0
	}
	gid, _ := strconv.Atoi(g.Gid)
	return gid
}

// ApplyConfig starts, stops, or restarts the socket server based on cfg.
// Safe to call on every tick — it only acts when something relevant changed.
//
// On every call where the socket is enabled, the token is resolved by
// hostsecrets: the per-host store /var/lib/cfm/secrets/sslcollector_sock_token,
// created once from the cfm.conf SSLCOLLECTOR_SOCK_TOKEN value (the migration)
// or generated. cfm.conf is never written. The token is mirrored to
// /var/lib/cfm/lua/cfm_token.lua so both OpenResty and cfm-edge can read it.
func (l *SockLifecycle) ApplyConfig(ctx context.Context, cfg *cfgpkg.SSLCollectorSockConfig) {
	// Fast exit after Stop() — don't do token I/O or (re)spawn a shut-down server.
	l.mu.Lock()
	stopped := l.stopped
	l.mu.Unlock()
	if stopped {
		return
	}

	// apply defaults
	sp := cfg.SockPath
	if sp == "" {
		sp = "/var/run/sslcollector.sock"
	}
	ttl := cfg.PEMTTL
	if ttl <= 0 {
		ttl = 10 * time.Minute
	}
	max := cfg.PEMMax
	if max <= 0 {
		max = 50000
	}
	// Resolve the token before anything else (the store; when it has none,
	// the cfm.conf value, else a new one).
	enabled := cfg.Enabled
	if cfg.Enabled {
		// Trimmed as Resolve trims it, so Report judges the value copied.
		legacy := strings.TrimSpace(cfg.Token)
		tok, src, err := hostsecrets.Resolve(hostsecrets.SSLCollectorToken, legacy)
		if tok == "" {
			// No token could be generated: keep serving the one this
			// process runs, if any, rather than take the socket down.
			if run, ok := hostsecrets.Running(hostsecrets.SSLCollectorToken); ok {
				logging.Logf("[sslcollector] token generation failed: %v — keeping the running token", err)
				tok = run
			} else {
				logging.Logf("[sslcollector] token generation failed: %v", err)
			}
		} else {
			for _, line := range hostsecrets.Report(hostsecrets.SSLCollectorToken, "cfm.conf", legacy, tok, src, err) {
				logging.Logf("[sslcollector] %s", line)
			}
		}
		if tok == "" {
			// Never serve with the cfm.conf placeholder as the bearer: no
			// server until a later apply resolves a token (ServeSock would
			// refuse an empty one, and Tick would respawn it forever).
			cfg.Token = ""
			enabled = false
		} else {
			cfg.Token = tok
			// Write (or refresh) cfm_token.lua whenever the token is confirmed good.
			// WriteLuaToken is atomic (write-tmp + rename) so partial writes cannot
			// leave the Lua file in a broken state.
			gid := CfmGroupID()

			if cfg.LuaTokenPath != "" && cfg.LuaTokenPath != SharedLuaTokenPath {
				logging.Logf("[sslcollector] ignoring SSLCOLLECTOR_LUA_TOKEN_PATH=%s; using fixed shared path=%s", cfg.LuaTokenPath, SharedLuaTokenPath)
			}
			if werr := WriteLuaTokenWithMkdir(l.luaTokenPath, tok, gid); werr != nil {
				logging.Logf("[sslcollector] failed to write lua token path=%s: %v", l.luaTokenPath, werr)
			} else {
				logging.Logf("[sslcollector] wrote lua token path=%s", l.luaTokenPath)
			}
			// Write per-daemon runtime flags so Lua workers pick them up at init.
			offlineCache := cfg.OfflineCache == nil || *cfg.OfflineCache
			if werr := WriteLuaConfig(l.luaConfigPath, offlineCache, gid); werr != nil {
				logging.Logf("[sslcollector] failed to write lua config path=%s: %v", l.luaConfigPath, werr)
			}
		}
	}

	key := fmt.Sprintf("%t|%s|%s|%s|%d", enabled, sp, cfg.Token, ttl, max)

	l.mu.Lock()
	defer l.mu.Unlock()

	// Stop() may have raced in between the fast check above and here.
	if l.stopped {
		return
	}

	if !enabled {
		if l.cancel != nil {
			l.cancel()
			l.cancel = nil
			l.cfgKey = ""
			// Close() no longer unlinks (SetUnlinkOnClose(false), F27), so remove
			// the socket name ourselves — a disabled daemon must not leave a live-
			// looking socket file that yields ECONNREFUSED instead of ENOENT.
			_ = os.Remove(l.sockPath)
			logging.Logf("[sslcollector] sock server stopped (disabled)")
			// running is cleared by the cancelled goroutine's own exit (its gen
			// still matches — only a respawn bumps gen).
		}
		l.failCount = 0
		l.nextAttempt = time.Time{}
		return
	}

	// Same config and the server goroutine is still alive: nothing to do. A
	// healthy tick clears any accumulated backoff.
	if key == l.cfgKey && l.running {
		l.failCount = 0
		l.nextAttempt = time.Time{}
		return
	}

	if key == l.cfgKey && !l.running {
		// F28: the server exited unexpectedly — a mid-life Serve error OR (the
		// realistic case) a transient bind failure at startup: a stale socket,
		// a not-yet-ready parent dir, EADDRINUSE. Respawn it, but rate-bound so a
		// permanently unbindable path can't thrash os.Remove+net.Listen every tick.
		if time.Now().Before(l.nextAttempt) {
			return // cooling down; a later tick retries
		}
	} else {
		// Config changed, or first start: act immediately and reset backoff.
		l.failCount = 0
		l.nextAttempt = time.Time{}
	}

	// (Re)spawn from the freshly-applied parameters. The goroutine spawn lives
	// in spawnLocked so an autonomous Tick respawn reuses the exact same path.
	l.cfgKey = key
	l.sockPath = sp
	l.lastToken = cfg.Token
	l.lastTTL = ttl
	l.lastMax = max
	l.spawnLocked(ctx)
}

// spawnLocked cancels any prior generation and starts a fresh ServeSock
// goroutine from the last-applied parameters (l.sockPath/lastToken/lastTTL/
// lastMax). The caller MUST hold l.mu and MUST have populated those fields plus
// l.cfgKey. Shared by ApplyConfig (config change / first start) and Tick
// (autonomous respawn after an unexpected exit).
func (l *SockLifecycle) spawnLocked(ctx context.Context) {
	if l.cancel != nil {
		l.cancel()
		l.cancel = nil
	}
	c, cancel := context.WithCancel(ctx)
	l.cancel = cancel
	l.gen++
	myGen := l.gen
	l.running = true

	gid := CfmGroupID()
	if gid == 0 {
		logging.Logf("[sslcollector] WARNING: 'cfm' OS group not found — socket will be root:root 0660 and the edge workers will not be able to connect. Run install-edge.sh (or install the cfm package) to create the cfm user/group.")
	}
	// All inputs passed BY VALUE so the goroutine can never observe a later
	// mutation. The goroutine touches only lifecycle state under l.mu.
	go func(myGen uint64, sockPath, token string, gid int, ttl time.Duration, max int) {
		err := ServeSock(c, l.col, SockServerConfig{
			Enabled:  true,
			SockPath: sockPath,
			Token:    token,
			SockGID:  gid,
			PEMTTL:   ttl,
			PEMMax:   max,
		})
		unexpected := err != nil && c.Err() == nil
		l.mu.Lock()
		if l.gen == myGen { // still the current generation — we own the liveness flag
			l.running = false
			if unexpected {
				l.failCount++
				l.nextAttempt = time.Now().Add(sockBackoff(l.failCount))
			}
		}
		l.mu.Unlock()
		if unexpected {
			logging.Logf("[sslcollector] sock server stopped: %v", err)
		}
	}(myGen, l.sockPath, l.lastToken, gid, l.lastTTL, l.lastMax)

	logging.Logf("[sslcollector] sock server enabled path=%s ttl=%s max=%d", l.sockPath, l.lastTTL, l.lastMax)
}

// Tick drives the autonomous respawn state machine. Call it on EVERY daemon
// tick. The daemon only re-invokes ApplyConfig when cfm.conf changes, so
// without Tick a socket server that exited unexpectedly — a mid-life Serve
// error, or a transient boot-time bind failure (stale socket, parent dir not
// yet ready, EADDRINUSE) — would stay dead until an operator edited cfm.conf,
// which is the original F28 bug the ApplyConfig-only respawn never actually
// closed. Tick does NOT re-validate or rewrite the token (that I/O belongs to
// ApplyConfig); it restarts ServeSock with the last-applied parameters and
// honours the same backoff. It is a cheap, lock-guarded no-op when the server
// is healthy, disabled, stopped, or never started.
func (l *SockLifecycle) Tick(ctx context.Context) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.stopped || l.cfgKey == "" {
		// Stopped, disabled (cfgKey cleared), or never started — nothing to keep alive.
		return
	}
	if l.running {
		// Healthy — a good tick clears any accumulated backoff (mirrors ApplyConfig).
		l.failCount = 0
		l.nextAttempt = time.Time{}
		return
	}
	// Enabled config but the goroutine is not running: it exited unexpectedly.
	// Respawn once the backoff has elapsed.
	if time.Now().Before(l.nextAttempt) {
		return // cooling down; a later tick retries
	}
	l.spawnLocked(ctx)
}

// Stop cleanly shuts down the socket server. Call on daemon exit.
// After Stop, ApplyConfig is a no-op — the server is never respawned.
func (l *SockLifecycle) Stop() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.stopped = true
	if l.cancel != nil {
		l.cancel()
		l.cancel = nil
	}
	l.cfgKey = ""
	// Close() no longer unlinks (SetUnlinkOnClose(false), F27), so remove the
	// socket name here on clean shutdown.
	_ = os.Remove(l.sockPath)
	// running is cleared by the cancelled goroutine's own exit (its gen still
	// matches — only a respawn bumps gen); l.stopped already blocks any respawn.
}
