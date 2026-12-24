-- /var/lib/cfm/lua/sslcollector.lua
-- QUIC-safe SSL Collector (preload + refresh + disk snapshot):
-- - Background poll /stats (version change) and fetches /dumpall over unix socket
-- - Parses each PEM to DER cdata ONCE at ingest, stores the cdata in a worker-local
--   table (not shared dict — see note below); the PEM text is not retained
-- - Loads the daemon's disk snapshot on startup so restarts survive CFM downtime
-- - ssl_certificate_by_lua_block ONLY does dict lookup + set_cert on the cached cdata
--   (no PEM parse, no I/O, no yield)
--
-- Security model (see also docs/ssl-collector.md and internal/sslcollector/socketapi.go):
--   The bearer token is written to /var/lib/cfm/lua/cfm_token.lua at mode 0640 (root:cfm).
--   The only members of the cfm OS group are nginx (cfm-edge) worker processes.
--   Any cfm-group principal is therefore trusted at the same level as a running nginx worker.
--
--   Future hardening options (not yet implemented):
--     1. SO_PEERCRED — restrict socket callers to the exact nginx worker binary via kernel
--        credential verification rather than a group-readable file token.
--     2. Encrypted offline snapshot — encrypt dump.json so the on-disk artifact cannot be
--        used in isolation if exfiltrated.  (SSLCOLLECTOR_OFFLINE_CACHE = 0 does not
--        remove the file: it only stops workers reading it; the daemon still writes it.)
--
--
-- Health keys written to shared dict (all TTL=0, never expire):
--   meta:ready                  "1" once at least one cert was ingested
--   meta:version                last known upstream version string
--   meta:generated_at           upstream-reported generation timestamp
--   meta:last_dumpall_at        unix time of last SUCCESSFUL ingest
--   meta:last_dumpall_src       "dumpall" | "snapshot" | "native" (this
--                               store sleeps, phase 4b: ready and version are
--                               the native store's then) | ...
--   meta:last_dumpall_attempt_at unix time of last do_dumpall() call (success or fail)
--   meta:snapshot_written_at    unix time of last successful snapshot write
--   meta:last_stats_at          unix time of last successful /stats response
--   meta:poll_interval          current backoff interval in seconds
--   meta:last_error             last error message
--   meta:last_error_at          unix time of last error

local ssl  = require "ngx.ssl"
local http = require "resty.http"
local json = require "cjson.safe"

local dict = ngx.shared.sslcache

-- Worker-local cert store.
-- Keys: "e:<host>" (exact) or "w:<suffix>" (wildcard)
-- Values: { cert_der = <cdata>, key_der = <cdata> }  (parsed once at ingest by
--   store_pair; the hot path reuses this cdata, never re-parsing PEM — audit F19)
--
-- Intentionally NOT stored in ngx.shared dict: shared dicts are accessible to
-- any Lua code in the same nginx process via dict:get_keys() + dict:get().
-- A worker-local table is only reachable by code that holds a reference to this
-- module — significantly smaller attack surface for key material enumeration.
local _store = {}

-- F43: worker-local throttle for the per-handshake "cache miss" WARN. An attacker
-- opening TLS connections with random SNIs (none in _store) would otherwise force
-- one synchronous error_log write per connection on the handshake hot path
-- (disk-fill + I/O contention). Log at most once per MISS_LOG_INTERVAL seconds,
-- carrying a suppressed-since-last count. Cert selection always fails safe to the
-- static default cert, so the throttle drops only diagnostics, never protection.
local MISS_LOG_INTERVAL = 10 -- seconds
local _miss_log_at      = 0
local _miss_suppressed  = 0

-- Socket(s) + token
-- The path is fixed: the daemon ignores any other SSLCOLLECTOR_SOCK_PATH
-- (internal/config SSLCollectorSockPath), so this is the only one to know.
local SOCKS = {
  "/var/run/sslcollector.sock",
  -- "/var/run/sslcollector2.sock",  -- optional secondary for HA
}

-- Token is written by CFM at startup/reload (root:cfm 0640) and loaded from
-- a single canonical path to prevent stale legacy copies from being used.
-- The file returns a single string: return "deadbeef..."
local _TOKEN_FILE = "/var/lib/cfm/lua/cfm_token.lua"
local TOKEN
do
  local chunk, load_err = loadfile(_TOKEN_FILE)
  if not chunk then
    ngx.log(ngx.ERR, "[sslcollector] cannot load token file ", _TOKEN_FILE, ": ", tostring(load_err))
    error("[sslcollector] missing token file — cfm may not have started yet; path: "
          .. _TOKEN_FILE .. "; details: load: " .. tostring(load_err))
  end
  local ok, val = pcall(chunk)
  if not ok or type(val) ~= "string" or #val < 32 then
    ngx.log(ngx.ERR, "[sslcollector] token file invalid or too short: ", _TOKEN_FILE)
    error("[sslcollector] invalid token in " .. _TOKEN_FILE)
  end
  TOKEN = val
end

-- ---------------------------------------------------------------------------
-- Per-daemon runtime config (written by CFM at startup, optional)
-- ---------------------------------------------------------------------------
-- cfm_sslcollector_config.lua returns a table with boolean flags.
-- If the file is absent (e.g. older cfm build) all flags default to true.
-- cfm daemon reads SSLCOLLECTOR_OFFLINE_CACHE from /etc/cfm/cfm.conf (root-only)
-- and writes the resolved value here (0640 root:cfm) — same indirection as the
-- token file.  Nginx workers read this file, not cfm.conf directly.
local _CFG_FILE = "/var/lib/cfm/lua/cfm_sslcollector_config.lua"
local _cfg = {}
do
  local chunk = loadfile(_CFG_FILE)
  if chunk then
    local ok, result = pcall(chunk)
    if ok and type(result) == "table" then
      _cfg = result
    end
  end
end

-- OFFLINE_CACHE: when false, skip the snapshot READ at startup (workers never
-- write it; the daemon writes dump.json whatever this flag says).
-- Disable via SSLCOLLECTOR_OFFLINE_CACHE = 0 in cfm.conf.
-- Default true when config file is absent (older cfm build compatibility).
local OFFLINE_CACHE = (_cfg.offline_cache ~= false)

-- ---------------------------------------------------------------------------
-- Tunables
-- ---------------------------------------------------------------------------

-- Poll backoff: starts at POLL_SECS_MIN, doubles on each /stats failure
-- (but see _first_stats_ok below — a worker that has never seen a
-- successful /stats yet stays at SOFT_START_RETRY_SECS instead of
-- climbing exponentially, to handle the brief cfm-not-up-yet window
-- after a reboot).
-- Resets to POLL_SECS_MIN on any successful /stats response.
-- 10s baseline: a new cert added on the cfm host is visible to running
-- workers within ~10s of the daemon's Refresh() picking it up (fsnotify
-- watcher fires within ~2s). The /stats roundtrip is a few hundred bytes —
-- cost is trivial; the whole list is fetched only on a version change.
-- (60s until 2026-10-10, and with the shared dumpall lock a version change
-- reached one worker per poll: the sixth worker on earth took 4.5 min.)
local POLL_SECS_MIN = 10    -- 10s base (healthy)
local POLL_SECS_MAX = 600  -- 10m ceiling (sustained failures)

-- Lock TTL for do_dumpall(). High enough to cover large payloads + latency.
local LOCK_TTL = 180  -- 3m

-- Force a dumpall if the last SUCCESSFUL ingest is older than this.
-- Evaluated on every poll tick (success AND failure).
-- Set to 0 to disable.
local FORCE_DUMPALL_AFTER = 3600  -- 1h

-- A worker whose last ingest TOOK the whole payload (a replace, every pair
-- parsed) of the version /stats still reports skips the hourly forced fetch:
-- the version is a hash of every pair's fingerprint, mtimes and name mapping
-- (internal/sslcollector/stats.go), so the same version is the same store,
-- and re-parsing it hourly in every worker only churned memory (rigel,
-- 2026-11-23: a full replace every 10 min across six workers, ROADMAP §9d).
-- It still forces when the last ingest MERGED (an incomplete payload or a
-- held shrink: the same version can later come complete, and a lasting
-- shrink is taken that way), when /stats has not confirmed the version
-- lately, and at the latest after FORCE_DUMPALL_SAME_VERSION_AFTER.
local FORCE_DUMPALL_SAME_VERSION_AFTER = 86400  -- 24h safety net
-- /stats must have answered within this for its version to count.
local STATS_FRESH_SECS = 120
-- The status keys an ingest writes (meta:ready, version, generated_at,
-- last_dumpall_src) outlive the 24h safety net: with a TTL equal to it, a
-- node whose version stood still read "not ready" for the seconds between the
-- keys expiring and the first worker's forced ingest (review of 2026-12-16).
local META_TTL = 2 * FORCE_DUMPALL_SAME_VERSION_AFTER

-- [FIX-A] Minimum time between force-dumpall ATTEMPTS (success or fail).
-- Prevents hammering /dumpall on every poll tick during sustained outages.
-- The lock (LOCK_TTL) already prevents concurrent runs within a single worker,
-- but this cross-worker shared-dict key throttles across all workers.
-- Must be < FORCE_DUMPALL_AFTER to be useful; < POLL_SECS_MAX to allow retries.
local FORCE_DUMPALL_MIN_RETRY = 600  -- 10m; do not attempt more often than this

-- HTTP socket timeout
local HTTP_TIMEOUT_MS = 5000

-- Minimum valid /dumpall response byte length.
-- Guards against truncated/empty responses overwriting a good snapshot.
local SNAP_MIN_BYTES = 256

-- An ingest REPLACES this worker's store with the payload's names: a name the
-- daemon dropped (a cPanel self-signed placeholder's www.<dom> once AutoSSL's
-- *.<dom> + <dom> replaced it) must stop being served. Until 2026-11-17 ingest
-- only added, so the stale exact entry outranked the new wildcard in every
-- worker until a reload (spoolbox.gr on rigel: www. served the self-signed
-- cert for 9 h). A replace strips every name it does not carry, and a store
-- without a site's cert takes that site down, so it is taken only when:
--   * the payload says "complete": true. The daemon sets it when every
--     indexed name made it in (dumpall.go writePayload): a name whose PEM it
--     could not read (a file mid-rewrite) is left OUT, not sent empty, and
--     only the flag tells the edge. The snapshot and the per-version build
--     carry it; the last-resort stream (no room for a temp file) and an older
--     daemon never do, and merge (the old additive ingest) like any
--     incomplete payload;
--   * it is not a sudden shrink: under two thirds of the last payload taken
--     (the daemon's own snapshot guard, snapshot.go) is merged while the
--     shrink is younger than SHRINK_HOLD_SECS, so a scan that lost a mount
--     cannot strip the edge. A shrink that lasts (accounts moved away) is
--     taken after it: a merged worker next fetches at a version change or
--     the hourly forced refresh. The baseline is the last payload TAKEN, not
--     the store (a merge never shrinks the store, so measured against it
--     every later payload merged again) and not the last payload seen (a
--     second degraded payload would have stripped the store).
local SHRINK_GUARD_MIN  = 3     -- below this many names, no shrink guard
local SHRINK_HOLD_SECS  = 3600  -- a shrink this old is taken
local _last_payload_n   = 0     -- names in the last payload taken (0: none yet)
local _shrink_since     = 0     -- when the current held shrink was first seen

-- The hold is timed on the monotonic clock: an NTP step at boot (when a
-- degraded scan is likeliest) must not end it, nor a step back stretch it.
-- resty.core.time has it from lua-resty-core 0.1.22; without it the wall
-- clock is used, and a step back restarts the hold rather than stretching it.
local _mono_ok, _rtime = pcall(require, "resty.core.time")
local function hold_clock()
  if _mono_ok and type(_rtime) == "table" and _rtime.monotonic_msec then
    -- pcall: a resty.core that loads but cannot resolve the FFI symbol
    -- would otherwise throw here, after the store was built, on every
    -- ingest, and the worker would never take a payload again.
    local ok, ms = pcall(_rtime.monotonic_msec)
    if ok and type(ms) == "number" then
      return math.floor(ms / 1000)
    end
    _mono_ok = false
  end
  return ngx.time()
end

-- If true, a /dumpall payload without a Version field is a hard reject for
-- both RAM ingest AND snapshot write. Keep false unless upstream always provides
-- a version and you want strict enforcement.
-- Note: even with false, a version-less payload is still NEVER written to disk.
-- See [FIX-B] — REQUIRE_VERSION_FIELD only controls whether RAM ingest is allowed.
local REQUIRE_VERSION_FIELD = false

-- Disk snapshot paths (never used on the handshake path)
local SNAP_DIR  = "/var/lib/cfm/sslcollector"
local SNAP_FILE = SNAP_DIR .. "/dump.json"
-- SNAP_TMP intentionally removed: the worker no longer writes the
-- snapshot. The cfm daemon writes /var/lib/cfm/sslcollector/dump.json
-- via an atomic .tmp + rename inside internal/sslcollector/snapshot.go.

-- ---------------------------------------------------------------------------
-- Worker-local state
-- ---------------------------------------------------------------------------

local poll_interval       = POLL_SECS_MIN  -- per-worker mutable backoff level

-- Soft-start: until this worker has ever seen a successful /stats response,
-- we treat failures as "cfm not up yet, sock will appear any second" rather
-- than "sustained outage, back off hard". Without this, a worker that
-- bootstrapped from disk snapshot while cfm was still starting would jump
-- straight to 120s/240s/... backoff after one or two sock-not-ready
-- failures — and stay out of sync for ~2 minutes even though the sock
-- comes up within seconds. After the first /stats success the flag is
-- latched and the normal exponential backoff takes over for real outages.
local _first_stats_ok       = false
local SOFT_START_RETRY_SECS = 5    -- short interval while cfm sock not yet healthy
-- (snap_dir_ok removed with the worker-side write path)
-- Per-worker version and freshness tracking.
-- Must NOT use the shared dict for version comparison: when storage was
-- shared, one worker's fetch covered all workers so version-dedup was
-- correct. With worker-local _store, each worker must independently detect
-- version changes and fetch for itself. Using the shared dict's meta:version
-- would cause workers whose do_dumpall() was blocked (lock held) to see the
-- version already updated and never retry — leaving their _store stale until
-- the hourly force-refresh.
local _worker_version     = ""   -- last version this worker successfully ingested
local _worker_last_dumpall = 0   -- unix time of last successful ingest for this worker
-- true when the last ingest replaced the store with every pair of a complete
-- payload (no merge, no pair kept back): that version is held whole.
local _worker_clean = false
-- Phase 3a: the last ingest replaced the store (a complete payload), and the
-- names whose pair it could not take (kept from before, or absent): the
-- comparison skips only those, not the whole worker (cfm-edge ROADMAP §4).
-- _worker_clean stays as it was (false on any failure): the forced-refresh
-- logic reads it.
local _worker_replaced = false
local _worker_unclean = {}
-- unix time of this worker's last /stats answer that carried a version
local _last_stats_ok_at = 0

local M = {}

-- ---------------------------------------------------------------------------
-- Phase 3a: compare with cfm-edge's native store (cfm-edge ROADMAP §4)
-- ---------------------------------------------------------------------------
-- cfm-edge (>= the 3a build) exports cfm_certs_lookup_v1: its own shared-memory
-- copy of the daemon's certificates, answered for one SNI. On one handshake in
-- NATIVE_SAMPLE this worker asks it AFTER choosing its own certificate and logs
-- when the two disagree. It never changes what is served: the comparison runs
-- under pcall, after set_cert, and only reads. It runs only where the binary
-- has the symbol (an older cfm-edge: never) and the node carries the store's
-- drop-in (/etc/cfm-edge/cfm-certs.con[f]; without it the call answers -1 and
-- this worker stops asking). Turning it off on a node is removing the drop-in.
--
-- "The same pair" is a digest of the cert_pem string itself, on both sides:
-- this module takes it per name at ingest (ngx.md5, once per distinct PEM)
-- and of the certificate bytes the native lookup copies. Not the dump's
-- `fingerprint`: that is the leaf's sha256 from the daemon's scan, while
-- cert_pem (leaf and chain) is read again when the dump is written, so a
-- renewal between the two, or a chain-only change, would read wrong.
--
-- A disagreement counts only when both stores should hold the same: the
-- native answer is a hit or a miss, its version is this worker's
-- _worker_version, this worker's last ingest replaced its store with a
-- complete payload (_worker_replaced) and took every pair the SNI could
-- reach (none of its exact or wildcard candidates is in _worker_unclean: a
-- pair that did not parse, or one without a PEM, kept its old pair or none),
-- and the native answer's flags are 0. Everything else is counted as
-- skipped or not asked.
--
-- The key is compared too, by a digest, when resty.core's
-- ngx_http_lua_ffi_md5 is there (it is in every cfm-edge): the lookup is
-- asked to copy the key (opts 1), its digest is taken straight from the
-- buffer, so the key never becomes a Lua string, and the buffer is zeroed
-- after every call. This module's own digest is of the key_pem string the
-- payload already holds.
--
-- NATIVE: this module's certificate callback has moved into cfm-edge
-- (ngx_cfm, cfm-edge NATIVE-CERTS.md; docs/ssl-collector.md "Phase 4c, step
-- B"). CFM's configuration does not use this file any more: it is shipped only
-- for a live configuration from an older CFM (a deploy that was refused), and
-- goes whole to edge-native/ in step C. What follows is about such a
-- configuration.
-- With `own=on` (phase 4c step A, `cfm edge certs own on`, off by default) the
-- callback is cfm-edge's own: set_cert never runs and the store sleeps for good.
-- Stage 3 where the drop-in says `callback=on` (`cfm edge certs native on`,
-- off by default): the native store answers a handshake first and set_cert
-- below runs only for what it passes (a miss, 1 in 64 on purpose, a store
-- behind, its breaker). This worker's store stays loaded and polled as
-- before, it is the fallback, and two things of phase 4a are its part:
--   * at EVERY poll that finds this worker at the daemon's version it says so
--     (native_current): that is how a store whose file the daemon cannot write
--     is known to be old. A report counts for 60 s;
--   * every handshake it is passed is compared, not one in NATIVE_SAMPLE: they
--     are one in 64 already (all of them while the store is behind or empty:
--     then one per NATIVE_THIN_SECS and the usual sample).
-- Phase 4b, where the drop-in also says `alone=on` (`cfm edge certs alone on`,
-- off by default): this worker's store SLEEPS. Nothing is loaded, polled or
-- fetched; once a second start_background's timer asks cfm-edge whether the
-- store is needed (cfm_certs_alone_v1: the native callback's breaker, an empty
-- or damaged native store, no reader slot), and if so starts it as ever, until
-- the next reload. In 4c it goes, to edge-native/.
local NATIVE_SAMPLE        = 64      -- one handshake in this many is compared
local NATIVE_THIN_SECS     = 10      -- callback=on, the store not at our version
local NATIVE_LOG_INTERVAL  = 60      -- disagreement lines: at most one a minute
local NATIVE_SUMMARY_SECS  = 600     -- one summary line per worker this often
local NATIVE_BUF_START     = 16384   -- version + name + a certificate with its chain
local NATIVE_BUF_MAX       = 65536

local _native = {
  fn = nil,            -- ffi.C.cfm_certs_lookup_v1, or nil: not asked
  cache_max = 4096,    -- 3b: objects (pairs) per worker; over it the Lua serves
  shadow_off = nil,    -- 3b: true once the shadow failed in this worker
  md5 = nil,           -- ffi.C.ngx_http_lua_ffi_md5, or nil: the key is not compared
  off = "",            -- why not asked ("" while it is)
  buf = nil, cap = 0, out = nil,
  n = 0,               -- handshakes seen, for the sample
  log_at = 0, log_suppressed = 0,
  sum_at = 0,
  st = { compared = 0, agree = 0, disagree = 0, skipped = 0,
         busy = 0, empty = 0, short = 0, bad = 0 },
}

do
  local ok_ffi, ffi = pcall(require, "ffi")
  if ok_ffi then
    -- pcall: a second cdef of the same type in this VM throws
    pcall(ffi.cdef, [[
      typedef struct { uint64_t generation; uint32_t version_len, name_len,
                       cert_len, key_len, kind, flags; } cfm_certs_answer_v1_t;
      int cfm_certs_lookup_v1(const char *sni, size_t sni_len, unsigned char *buf,
                              size_t cap, int opts, cfm_certs_answer_v1_t *out);
    ]])
    -- an older cfm-edge has no such symbol: indexing ffi.C throws
    local ok_sym, fn = pcall(function() return ffi.C.cfm_certs_lookup_v1 end)
    local ok_out, out = pcall(ffi.new, "cfm_certs_answer_v1_t")
    if ok_sym and fn and ok_out and ffi.sizeof(out) == 32 then
      _native.fn = fn
      -- the symbol itself, never cleared: fn above is cleared when this
      -- worker stops comparing (-1, an error), and /__ssl_debug still asks
      -- the store (native_state)
      _native.lookup = fn
      _native.out = out
      _native.ffi = ffi
      _native.cap = NATIVE_BUF_START
      _native.buf = ffi.new("unsigned char[?]", NATIVE_BUF_START)
      -- resty.core.hash declares it too: a second cdef throws, hence pcall
      pcall(ffi.cdef, [[
        void ngx_http_lua_ffi_md5(const unsigned char *src, size_t len,
                                  unsigned char *dst);
      ]])
      local ok_md5, md5 = pcall(function() return ffi.C.ngx_http_lua_ffi_md5 end)
      if ok_md5 and md5 then
        _native.md5 = md5
        _native.md5_out = ffi.new("unsigned char[32]")
      end
      -- Phase 3b (cfm-edge ROADMAP §4): the switch, and the parsers that turn
      -- the copied PEMs into objects from the buffer itself (no Lua string of
      -- the key). resty.core declares the parsers too, hence pcall. Any of
      -- them missing: no 3b in this worker (the 3a comparison goes on).
      pcall(ffi.cdef, [[
        int cfm_certs_serve_v1(void);
        void *ngx_http_lua_ffi_parse_pem_cert(const unsigned char *pem,
                                              size_t pem_len, char **err);
        void *ngx_http_lua_ffi_parse_pem_priv_key(const unsigned char *pem,
                                                  size_t pem_len, char **err);
        void ngx_http_lua_ffi_free_cert(void *cdata);
        void ngx_http_lua_ffi_free_priv_key(void *cdata);
      ]])
      local ok3b, fns = pcall(function()
        return { serve = ffi.C.cfm_certs_serve_v1,
                 pcert = ffi.C.ngx_http_lua_ffi_parse_pem_cert,
                 pkey = ffi.C.ngx_http_lua_ffi_parse_pem_priv_key,
                 fcert = ffi.C.ngx_http_lua_ffi_free_cert,
                 fkey = ffi.C.ngx_http_lua_ffi_free_priv_key }
      end)
      if ok3b and _native.md5 then
        _native.b3 = fns
        _native.errp = ffi.new("char *[1]")
      end
      -- Phase 4a: the native callback's state (0 off, 1 on, 2 its breaker
      -- open) and the version report. An older cfm-edge has neither.
      pcall(ffi.cdef, [[
        int cfm_certs_callback_v1(void);
        int cfm_certs_callback_current_v1(const char *ver, size_t n);
      ]])
      local ok4a, cb = pcall(function()
        return { state = ffi.C.cfm_certs_callback_v1,
                 current = ffi.C.cfm_certs_callback_current_v1 }
      end)
      if ok4a then
        _native.cb = cb
      end
      -- Phase 4b: may this worker's store sleep, and how many names the
      -- native one holds. An older cfm-edge has neither: the store starts.
      pcall(ffi.cdef, [[
        int cfm_certs_alone_v1(void);
        int cfm_certs_counts_v1(uint64_t *exact, uint64_t *wild);
      ]])
      local ok4b, alone = pcall(function()
        return { ask = ffi.C.cfm_certs_alone_v1, counts = ffi.C.cfm_certs_counts_v1 }
      end)
      if ok4b then
        _native.alone = alone
      end
      -- Phase 4c: with own=on the certificate callback is cfm-edge's own:
      -- whether its store can serve this node, and how many pairs it set
      -- aside. Only /__ssl_debug asks (native_state).
      pcall(ffi.cdef, [[
        int cfm_certs_own_v1(void);
        int cfm_certs_aside_v1(void);
      ]])
      local ok4c, own = pcall(function()
        return { state = ffi.C.cfm_certs_own_v1, aside = ffi.C.cfm_certs_aside_v1 }
      end)
      if ok4c then
        _native.own = own
      end
      -- The clock for 3b's timings, under a name of our own (__asm__), as
      -- cfm_body_facts.lua has it: LuaJIT keeps the FIRST declaration of a
      -- name, so a plain clock_gettime declared another way by any module
      -- would make every call here throw, in set_cert, on every handshake.
      -- Probed once; any failure leaves no clock and no timings, never an
      -- error. 64-bit Linux only (struct timespec is two longs there).
      if ffi.abi and ffi.abi("64bit") and ffi.os == "Linux"
         and pcall(ffi.cdef, "int cfm_ssl_clock_gettime(int clk, long *ts) __asm__(\"clock_gettime\");") then
        local ts = ffi.new("long[2]")
        local C = ffi.C
        if pcall(function() return C.cfm_ssl_clock_gettime(1, ts) end) then  -- CLOCK_MONOTONIC
          _native.now_us = function()
            if C.cfm_ssl_clock_gettime(1, ts) ~= 0 then return nil end
            return tonumber(ts[0]) * 1000000 + math.floor(tonumber(ts[1]) / 1000)
          end
        end
      end
    else
      _native.off = "no cfm_certs_lookup_v1 in this cfm-edge"
    end
  else
    _native.off = "no ffi"
  end
end

-- Phase 4a: 0 off (or a cfm-edge without callback=), 1 on, 2 on with its
-- breaker open. Asked each time: the breaker opens at any moment. Never throws.
local function native_callback()
  local cb = _native.cb
  if not cb then return 0 end
  local ok, v = pcall(cb.state)
  if not ok then
    _native.cb = nil
    ngx.log(ngx.ERR, "[sslcollector] native callback state off after an error: ", tostring(v))
    return 0
  end
  return tonumber(v) or 0
end

-- Phase 4a: this worker holds ver, the daemon's current version (poll_stats).
-- With callback= off the call does nothing (0). Never throws: poll_stats would
-- end before it rescheduled itself.
local function native_current(ver)
  local cb = _native.cb
  if not cb then return end
  local ok, e = pcall(cb.current, ver, #ver)
  if not ok then
    _native.cb = nil
    ngx.log(ngx.ERR, "[sslcollector] native version report off after an error: ", tostring(e))
  end
end

-- Phase 4b: 0 this worker's store starts as ever (alone= off, an older
-- cfm-edge, an error), 1 it may sleep, 2 or more it is needed. Never throws.
local function native_alone()
  local al = _native.alone
  if not al then return 0 end
  local ok, v = pcall(al.ask)
  if not ok then
    _native.alone = nil
    ngx.log(ngx.ERR, "[sslcollector] native alone state off after an error: ", tostring(v))
    return 0
  end
  return tonumber(v) or 0
end

-- ---------------------------------------------------------------------------
-- Helpers
-- ---------------------------------------------------------------------------

local function normalize_name(s)
  if not s then return "" end
  s = tostring(s)
  s = s:lower()
  s = s:gsub("^%s+", ""):gsub("%s+$", "")
  s = s:gsub("%.$", "")
  return s
end

local function set_last_error(msg)
  if msg and msg ~= "" then
    dict:set("meta:last_error",    tostring(msg), 0)
    dict:set("meta:last_error_at", ngx.time(),    0)
  end
end

local function auth_headers()
  local h = { ["Host"] = "localhost" }
  if TOKEN and TOKEN ~= "" then
    h["X-SSLCollector-Token"] = TOKEN
  end
  return h
end

local function sock_get_one(sock, path)
  local httpc = http.new()
  httpc:set_timeout(HTTP_TIMEOUT_MS)

  local ok, err = httpc:connect("unix:" .. sock)
  if not ok then
    return nil, "connect(" .. sock .. "): " .. (err or "?")
  end

  local res, rerr = httpc:request({
    method  = "GET",
    path    = path,
    headers = auth_headers(),
  })

  if not res then
    httpc:close()
    return nil, "request: " .. (rerr or "?")
  end

  local body, berr = res:read_body()
  httpc:close()

  if not body then
    return nil, "read_body: " .. (berr or "?")
  end

  return { status = res.status, body = body }
end

local function sock_get(path)
  local lastErr
  for _, s in ipairs(SOCKS) do
    local r, e = sock_get_one(s, path)
    if r then return r end
    lastErr = e
  end
  return nil, lastErr or "no sockets configured"
end

-- ---------------------------------------------------------------------------
-- Shared dict: cert pair storage
-- ---------------------------------------------------------------------------

local function store_pair(store, prefix, name, cert_pem, key_pem)
  if not name or name == "" then
    return false, "empty name"
  end
  if not cert_pem or cert_pem == "" then
    return false, "empty cert_pem"
  end
  if not key_pem or key_pem == "" then
    return false, "empty key_pem"
  end

  -- F19: parse PEM -> DER cdata ONCE here at ingest, not on every TLS handshake.
  -- store_pair runs in the timer/init context (not ssl_certificate_by_lua), and
  -- ssl.parse_pem_cert / parse_pem_priv_key are phase-agnostic, so this is safe.
  -- The parsed cdata is cached on the entry and reused by set_cert, turning the
  -- most expensive per-handshake step (PEM->DER + key parse) into a per-refresh
  -- cost. A cert/key that won't parse is DROPPED here (the caller logs the
  -- failure) rather than stored and re-failing — with a WARN — on every handshake.
  local cert_der, cerr = ssl.parse_pem_cert(cert_pem)
  if not cert_der then
    return false, "parse cert: " .. (cerr or "?")
  end
  local key_der, kerr = ssl.parse_pem_priv_key(key_pem)
  if not key_der then
    return false, "parse key: " .. (kerr or "?")
  end

  -- Store only the parsed cdata: nothing after ingest reads the PEM text, so we
  -- don't retain it (no per-cert PEM+DER memory duplication).
  store[prefix .. name] = { cert_der = cert_der, key_der = key_der }
  return true
end

-- ---------------------------------------------------------------------------
-- Validation
-- ---------------------------------------------------------------------------

-- Validates a raw /dumpall JSON body.
-- Returns on success: true, parsed_table, has_version (bool)
-- Returns on failure: nil,  error_string, false
--
-- Hard checks (always enforced):
--   - minimum byte length
--   - valid JSON
--   - Exact/exact and Wild/wild are tables
--
-- Soft check:
--   - Version/version present and non-empty
--   - If REQUIRE_VERSION_FIELD=true: hard reject for both RAM + disk
--   - If REQUIRE_VERSION_FIELD=false (default): RAM ingest allowed with warning
--     but [FIX-B] disk snapshot is never written without a version field
local function validate_dumpall_body(body)
  if not body then
    return nil, "nil body", false
  end

  if #body < SNAP_MIN_BYTES then
    return nil, string.format("too small (%d bytes, min %d)", #body, SNAP_MIN_BYTES), false
  end

  local data = json.decode(body)
  if not data then
    return nil, "json.decode failed", false
  end

  local exact = data.Exact or data.exact
  local wild  = data.Wild  or data.wild
  if type(exact) ~= "table" or type(wild) ~= "table" then
    return nil, "Exact/exact or Wild/wild missing or not a table", false
  end

  local ver = data.Version or data.version
  local has_version = (ver and ver ~= "")

  if not has_version then
    if REQUIRE_VERSION_FIELD then
      return nil, "missing Version/version (REQUIRE_VERSION_FIELD=true)", false
    end
    ngx.log(ngx.WARN, "[sslcollector] dumpall payload has no Version field")
  end

  return true, data, has_version
end

-- ---------------------------------------------------------------------------
-- Disk snapshot: read (write is owned by the cfm daemon — see
-- internal/sslcollector/snapshot.go). The worker no longer writes
-- /var/lib/cfm/sslcollector/dump.json: doing so created a chicken-and-egg
-- where a worker calling /dumpall while cfm's first Refresh was still
-- mid-scan would persist a partial payload over a previously-good
-- snapshot, and the next reboot would only see the partial certs.
-- The daemon now writes the snapshot after every full Refresh swap, so
-- the file always reflects a complete cert index when present.
-- ---------------------------------------------------------------------------

-- read_snapshot returns (body, reason). On success body is the raw
-- bytes and reason is nil. On failure body is nil and reason is a
-- short human-readable string distinguishing the failure modes so the
-- caller can log accurately:
--   - "missing"       : file did not exist (genuine first boot)
--   - "open: <err>"   : file existed but io.open failed (eg perms)
--   - "empty"         : file existed and opened but had zero bytes
-- The original log line "no snapshot on disk (first boot?)" silently
-- conflated all three, which is exactly how the umask-0600 bug from
-- PR #883 escaped detection for so long — workers said "first boot"
-- when actually the file was right there but the worker (cfm user)
-- couldn't read it.
local function read_snapshot()
  local f, oerr = io.open(SNAP_FILE, "rb")
  if not f then
    -- io.open returns a Lua error string that typically embeds
    -- "ENOENT" or "permission denied". Surface it verbatim.
    if oerr and oerr:find("[Nn]o such file") then
      return nil, "missing"
    end
    return nil, "open: " .. tostring(oerr or "?")
  end
  local body = f:read("*a")
  f:close()
  if not body or body == "" then return nil, "empty" end
  return body, nil
end

-- ---------------------------------------------------------------------------
-- Core ingestion
-- ---------------------------------------------------------------------------
-- This worker's resident set in MB, for the gc line ("-" when unread):
-- what the OpenSSL side of the store costs, which the Lua heap does not show.
local function worker_rss_mb()
  local f = io.open("/proc/self/status", "r")
  if not f then return "-" end
  local s = f:read("*a") or ""
  f:close()
  local kb = s:match("VmRSS:%s*(%d+)")
  if not kb then return "-" end
  return string.format("%.0f", tonumber(kb) / 1024)
end

local function ingest_dumpall(data, src)
  local ver = data.version or data.Version or ""
  if ver ~= "" then
    dict:set("meta:version", ver, META_TTL)
  end
  if data.generated_at then
    dict:set("meta:generated_at", tostring(data.generated_at), META_TTL)
  end

  local exact_list = data.exact or data.Exact or {}
  local wild_list  = data.wild  or data.Wild  or {}

  local reported_exact = #exact_list
  local reported_wild  = #wild_list

  local okN, failN = 0, 0
  -- Phase 3a: a digest of each distinct cert_pem (see _native above), only
  -- while this worker may compare with the native store: on a 3a cfm-edge
  -- that is also a node without the drop-in until the first sampled
  -- handshake turns it off (earth: ~1050 distinct PEMs, ~8 MB of md5, some
  -- 15 ms per ingest, next to the 7.5k PEM parses store_pair does).
  local want_md5 = _native.fn ~= nil and ngx.md5 ~= nil
  local md5_of = {}
  local unclean = {}
  -- Built aside and swapped in whole below: set_cert reads _store, and this
  -- runs in a timer with no yield, so a handshake sees the old or the new
  -- store, never a mix.
  local next_store = {}
  local nextN = 0
  -- A name in the payload whose PEM is missing or will not parse keeps this
  -- worker's current pair for it (what the additive ingest did), rather than
  -- going to the fallback cert.
  local function keep_old(key)
    local old = _store[key]
    if old and not next_store[key] then
      next_store[key] = old
      nextN = nextN + 1
    end
  end

  -- One payload entry into next_store. kind is "exact"/"wild" (log words),
  -- name the normalized host or suffix, raw the payload's own field for the
  -- skip log line.
  local function ingest_one(prefix, kind, name, raw, cert_pem, key_pem)
    local key = prefix .. name
    if name ~= "" and cert_pem and key_pem then
      local had = next_store[key] ~= nil
      local ok, e = store_pair(next_store, prefix, name, cert_pem, key_pem)
      if ok then
        if want_md5 then
          local d = md5_of[cert_pem]
          if not d then
            d = ngx.md5(cert_pem)
            md5_of[cert_pem] = d
          end
          next_store[key].pem_md5 = d
          if _native.md5 then
            local k = md5_of[key_pem]
            if not k then
              k = ngx.md5(key_pem)
              md5_of[key_pem] = k
            end
            next_store[key].key_md5 = k
          end
        end
        okN = okN + 1
        if not had then nextN = nextN + 1 end
      else
        failN = failN + 1
        keep_old(key)
        unclean[key] = true
        ngx.log(ngx.WARN, "[sslcollector] store ", kind, " fail ",
          kind == "exact" and "host=" or "suffix=", name, " err=", e)
      end
    else
      failN = failN + 1
      if name ~= "" then
        keep_old(key)
        unclean[key] = true
      end
      ngx.log(ngx.WARN, "[sslcollector] skip ", kind, " ",
        kind == "exact" and "host=" or "suffix=",
        tostring(name ~= "" and name or (raw or "?")),
        kind == "exact" and " reason=missing_host_or_pem" or " reason=missing_suffix_or_pem")
    end
  end

  for _, it in ipairs(exact_list) do
    local raw = it.host or it.Host
    ingest_one("e:", "exact", normalize_name(raw), raw,
      it.cert_pem or it.cert or it.CertPEM, it.key_pem or it.key or it.KeyPEM)
  end
  for _, it in ipairs(wild_list) do
    local raw = it.suffix or it.Suffix
    ingest_one("w:", "wild", normalize_name(raw), raw,
      it.cert_pem or it.cert or it.CertPEM, it.key_pem or it.key or it.KeyPEM)
  end

  local mode = "none"
  if okN > 0 then
    -- The baseline is the last payload taken. A worker that has only merged
    -- so far (booted from an incomplete snapshot, fed by the streamed
    -- fallback) has none: its store stands in, or the first complete payload
    -- would replace it however small.
    local prevN = _last_payload_n
    if prevN == 0 then
      for _ in pairs(_store) do prevN = prevN + 1 end
    end
    local now = hold_clock()
    local shrunk = prevN >= SHRINK_GUARD_MIN and nextN * 3 < prevN * 2
    if not shrunk then _shrink_since = 0 end
    local hold = false
    if data.complete ~= true then
      mode = "merge_incomplete"
    elseif shrunk then
      if _shrink_since == 0 or now < _shrink_since then _shrink_since = now end
      hold = (now - _shrink_since) < SHRINK_HOLD_SECS
      mode = hold and "merge_shrink" or "replace"
    else
      mode = "replace"
    end
    if mode == "replace" then
      _store = next_store
      _last_payload_n = nextN
      _shrink_since = 0
    else
      -- Keep the additive behaviour for this payload.
      for k, v in pairs(next_store) do _store[k] = v end
      if hold then
        ngx.log(ngx.WARN, "[sslcollector] ingest src=", (src or "?"),
          " payload holds ", nextN, " names, the last taken ", prevN,
          ": merged, not replaced (taken if it lasts ", SHRINK_HOLD_SECS, "s)")
        set_last_error("ingest: payload shrank " .. prevN .. " -> " .. nextN .. ", merged")
      end
    end
    dict:set("meta:ready",            "1",         META_TTL)
    dict:set("meta:last_dumpall_at",   ngx.time(), 0)
    dict:set("meta:last_dumpall_src",  src or "?", META_TTL)
    -- Advance this worker's view of its version and freshness timestamp.
    -- Doing it here (inside ingest) covers all paths: version-triggered
    -- dumpall, force-refresh, and snapshot load on startup.
    if ver ~= "" then _worker_version = ver end
    _worker_last_dumpall = ngx.time()
    _worker_clean = (mode == "replace" and failN == 0 and ver ~= "")
    _worker_replaced = (mode == "replace" and ver ~= "")
    _worker_unclean = _worker_replaced and unclean or {}
  end

  local cached_exact, cached_wild = 0, 0
  for k in pairs(_store) do
    if k:sub(1, 2) == "e:" then
      cached_exact = cached_exact + 1
    elseif k:sub(1, 2) == "w:" then
      cached_wild = cached_wild + 1
    end
  end

  ngx.log(ngx.WARN, "[sslcollector] ingest src=", (src or "?"),
    " reported_exact=", reported_exact,
    " reported_wild=", reported_wild,
    " cached_exact=", cached_exact,
    " cached_wild=", cached_wild,
    " ok=", okN,
    " fail=", failN,
    " mode=", mode,
    " ver=", (ver ~= "" and ver or "-"))

  return okN, failN
end

-- A full collect once an ingest that changed the store has returned and its
-- caller has dropped the payload. The pairs the store let go of (the whole old
-- store on a replace, the overwritten names on a merge) hold OpenSSL memory
-- (X509 chains, EVP_PKEY) that LuaJIT's GC does not see: to it each pair is a
-- few bytes of cdata, so it ran rarely and the released stores piled up
-- (titan, 2026-11-23: 3513 names, workers at 410-530 MB PSS; in a container
-- 20 loads of 3000 pairs took a worker from 51 to 238 MB RSS, and a late
-- collect still left 215 MB, the heap having fragmented). Collecting before
-- the next ingest allocates on top of them keeps it flat. It runs from the
-- caller, not inside ingest_dumpall, because there the raw body (~20 MB on
-- titan) and the decoded payload are still referenced and would survive it.
-- It runs in a timer, but on the worker's own event loop: while it runs the
-- worker serves nothing (~50 ms for 3000 pairs in a container; 85-300 ms on
-- titan, 2026-11-24, on a ~500 MB heap, after an ingest that already blocks
-- for about a second).
--
-- What still stays: glibc's heap holds ~3 stores, not 1. A faithful container
-- repro (this module, a fake daemon, 3500 pairs, real TLS traffic; 2026-11-24)
-- read mallinfo after each ingest: in use ~160 MB for a ~53 MB store, steady
-- from the second ingest, even before any traffic (2 stores after boot), and a
-- second collect changed nothing. Nothing here keeps the old stores; the
-- references are outside this module (LuaJIT / lua-resty-core). malloc_trim was
-- tried after the collect and returned nothing (~30-40 ms per ingest), so it
-- was dropped. docs/ssl-collector.md and docs/ROADMAP.md hold the detail.
local function collect_released(src)
  if ngx.update_time then ngx.update_time() end
  local t0 = ngx.now()
  collectgarbage("collect")
  if ngx.update_time then ngx.update_time() end
  local t1 = ngx.now()
  ngx.log(ngx.WARN, "[sslcollector] gc src=", (src or "?"),
    " gc_ms=", string.format("%.0f", (t1 - t0) * 1000),
    " lua_kb=", string.format("%.0f", collectgarbage("count")),
    " rss_mb=", worker_rss_mb())
end

local function load_from_snapshot()
  if not OFFLINE_CACHE then
    ngx.log(ngx.INFO, "[sslcollector] offline cache disabled (SSLCOLLECTOR_OFFLINE_CACHE=0), skipping snapshot load")
    return
  end
  local body, rerr = read_snapshot()
  if not body then
    -- Distinguish "file genuinely missing" (legitimate first boot)
    -- from "file present but unreadable" (the permissions/umask
    -- failure mode that was the original bug). Both used to log
    -- the same misleading "first boot?" line.
    if rerr == "missing" then
      ngx.log(ngx.WARN, "[sslcollector] no snapshot on disk (first boot?)")
    elseif rerr == "empty" then
      ngx.log(ngx.WARN, "[sslcollector] snapshot exists but is empty; ignoring")
      set_last_error("startup: snapshot empty")
    else
      -- "open: <reason>" — almost always perms-related on a healthy host.
      ngx.log(ngx.ERR, "[sslcollector] snapshot present but unreadable: ", tostring(rerr),
        " — check ownership/mode on ", SNAP_FILE,
        " (expected mode 0640, owner root:cfm)")
      set_last_error("startup: snapshot " .. tostring(rerr))
    end
    return
  end

  local data = json.decode(body)
  if not data then
    ngx.log(ngx.ERR, "[sslcollector] snapshot bad json (ignored)")
    set_last_error("startup: snapshot bad json")
    return
  end

  -- true: the store changed (the caller collects once body/data are gone).
  return (ingest_dumpall(data, "snapshot")) > 0
end

-- load_from_snapshot under pcall. Both callers are timers whose later steps
-- (the fetch, the poll reschedule) must run: an error in the snapshot ingest
-- ended them, and the worker never fetched or polled again.
local function safe_load_snapshot()
  local ok, res = pcall(load_from_snapshot)
  if not ok then
    ngx.log(ngx.ERR, "[sslcollector] snapshot load error: ", tostring(res))
    set_last_error("snapshot load: " .. tostring(res))
  elseif res then
    collect_released("snapshot")
  end
end

-- ---------------------------------------------------------------------------
-- do_dumpall: fetch, validate, ingest, conditionally persist
-- ---------------------------------------------------------------------------

-- One fetch at a time in this worker (the version-triggered path).
local _dumpall_inflight = false
-- A version-triggered fetch waits worker_id * DUMPALL_STAGGER_SECS: decoding
-- the list (~110 MB on a 7 800-host node, about a second) blocks the worker's
-- event loop, and the workers must not all stall on the same second. The
-- step shrinks so the last worker starts within DUMPALL_STAGGER_WINDOW (six
-- workers: 0, 2, … 10 s; 32 workers: ~0.6 s apart).
local DUMPALL_STAGGER_SECS = 2
local DUMPALL_STAGGER_WINDOW = 20
local _dumpall_scheduled = false
-- At most one version-triggered fetch per DUMPALL_MIN_GAP_SECS in a worker.
-- AutoSSL renews certs in a burst, and the daemon publishes a version per
-- refresh: on earth (2026-10-11 01:03-01:06) every worker fetched the whole
-- 110 MB list every ~10 s, ~20 times each, and the daemon peaked at 1.2 GB
-- serving them. The first change of a burst still goes out at once (stagger
-- only); the later ones fold into one fetch per gap, which brings the newest.
local DUMPALL_MIN_GAP_SECS = 30
local _last_version_fetch_at = 0
-- The newest version /stats reported; a scheduled fetch is skipped when this
-- worker already holds it (another fetch got there first).
local _wanted_version = ""

-- shared_lock: true for the startup and the age-forced fetches, which every
-- worker would otherwise make at the same moment; they stay one at a time
-- across workers. A VERSION change does not take it: each worker must fetch
-- the new list anyway, and serialising them meant one worker per poll (the
-- others found the lock held and waited for their next poll), so the last
-- worker served a new cert minutes after the first. The daemon serves the
-- list from its snapshot file for the current version, and while that file
-- is still being written it builds the list once for all workers (a waiting
-- worker gets the same bytes), so concurrent fetches cost it no rebuild each.
local function do_dumpall(shared_lock)
  local lock_key = "lock:dumpall"
  -- One fetch at a time in this worker, on either path: a forced and a
  -- version-triggered fetch overlapping in one worker doubled its decode,
  -- and the older payload landing last rolled the worker back a version.
  if _dumpall_inflight then
    return
  end
  if shared_lock then
    if not dict:add(lock_key, true, LOCK_TTL) then
      return  -- another worker is already running; skip
    end
  end
  _dumpall_inflight = true

  -- [FIX-A] Record attempt time immediately, before any I/O.
  -- Written to shared dict so all workers see it and respect FORCE_DUMPALL_MIN_RETRY.
  -- This fires on every call to do_dumpall() — version-triggered or force — so the
  -- throttle correctly suppresses redundant force attempts after any dumpall type.
  dict:set("meta:last_dumpall_attempt_at", ngx.time(), 0)

  -- Set inside the pcall: the collect runs after it, once r.body and the
  -- decoded payload are out of reach.
  local changed = false
  local ok, err = pcall(function()
    local r, rerr = sock_get("/dumpall")
    if not r then
      ngx.log(ngx.ERR, "[sslcollector] dumpall socket error: ", rerr)
      set_last_error("dumpall socket: " .. tostring(rerr))
      return
    end
    if r.status ~= 200 then
      ngx.log(ngx.ERR, "[sslcollector] dumpall unexpected status: ", r.status)
      set_last_error("dumpall status: " .. tostring(r.status))
      return
    end

    local vok, vdata, has_version = validate_dumpall_body(r.body)
    if not vok then
      ngx.log(ngx.ERR, "[sslcollector] dumpall body invalid: ", vdata)
      set_last_error("dumpall invalid: " .. tostring(vdata))
      return
    end

    -- Always update RAM cache (soft: version optional)
    changed = (ingest_dumpall(vdata, "dumpall")) > 0

    -- Worker no longer writes the disk snapshot. The cfm daemon owns
    -- /var/lib/cfm/sslcollector/dump.json — it writes after every
    -- Refresh() with the full cert index. The previous worker-side
    -- write created a chicken-and-egg on reboot: if the edge called
    -- /dumpall while cfm's first Refresh was still mid-scan, the
    -- worker would persist a partial payload over a previously-good
    -- snapshot, and the next reboot would only see the partial certs.
    -- Daemon-owned writes use the atomically-swapped full index, so
    -- there is no partial-write window.
  end)

  -- Always release the lock
  if shared_lock then
    dict:delete(lock_key)
  end
  _dumpall_inflight = false

  if not ok then
    ngx.log(ngx.ERR, "[sslcollector] do_dumpall unhandled error (lock released): ", err)
    set_last_error("do_dumpall panic: " .. tostring(err))
  end
  -- After the lock is released: another worker's fetch need not wait on it.
  if changed then collect_released("dumpall") end
end

-- ---------------------------------------------------------------------------
-- Age-based force refresh with throttle
-- ---------------------------------------------------------------------------

-- Freshness check uses _worker_last_dumpall (worker-local) so each worker
-- independently detects its own stale store. The throttle key
-- (meta:last_dumpall_attempt_at) remains shared to prevent all workers from
-- hammering the socket simultaneously during a sustained outage.
--
-- Decision matrix per poll tick:
--   _worker_last_dumpall == 0               -> force (this worker never ingested)
--   age(_worker_last_dumpall) <= FORCE_AFTER -> no-op (this worker's store is fresh)
--   age(last_attempt_at) < MIN_RETRY        -> skip  (cross-worker throttle)
--   age(_worker_last_dumpall) > FORCE_AFTER
--     AND throttle clear                    -> force
local function maybe_force_dumpall()
  if not FORCE_DUMPALL_AFTER or FORCE_DUMPALL_AFTER <= 0 then
    return
  end

  if _worker_last_dumpall == 0 then
    -- This worker has never successfully ingested (startup blocked or failed).
    local last_attempt = dict:get("meta:last_dumpall_attempt_at") or 0
    local since_attempt = ngx.time() - last_attempt
    if last_attempt > 0 and since_attempt < FORCE_DUMPALL_MIN_RETRY then
      ngx.log(ngx.INFO,
        "[sslcollector] worker has no dumpall yet; next retry in ",
        FORCE_DUMPALL_MIN_RETRY - since_attempt, "s")
      return
    end
    ngx.log(ngx.WARN, "[sslcollector] worker has no dumpall record, forcing now")
    do_dumpall(true)
    return
  end

  local age = ngx.time() - _worker_last_dumpall
  if age <= FORCE_DUMPALL_AFTER then
    return  -- this worker's store is fresh enough
  end

  -- The daemon still reports the version this worker took whole: the same
  -- store, nothing to re-parse (see FORCE_DUMPALL_SAME_VERSION_AFTER).
  if _worker_clean and _worker_version ~= "" and _worker_version == _wanted_version
     and (ngx.time() - _last_stats_ok_at) <= STATS_FRESH_SECS
     and age <= FORCE_DUMPALL_SAME_VERSION_AFTER then
    return
  end

  -- This worker's store is stale; check cross-worker throttle before hitting socket
  local last_attempt = dict:get("meta:last_dumpall_attempt_at") or 0
  local since_attempt = ngx.time() - last_attempt
  if last_attempt > 0 and since_attempt < FORCE_DUMPALL_MIN_RETRY then
    ngx.log(ngx.INFO,
      "[sslcollector] worker store stale (", age, "s) but cross-worker throttle active; next in ",
      FORCE_DUMPALL_MIN_RETRY - since_attempt, "s")
    return
  end

  -- Name the limit that fired: the 1h one, or the 24h safety net for a worker
  -- that held the reported version whole.
  local held_whole = _worker_clean and _worker_version ~= "" and _worker_version == _wanted_version
  ngx.log(ngx.WARN,
    "[sslcollector] worker store ", age, "s old (limit ",
    held_whole and FORCE_DUMPALL_SAME_VERSION_AFTER or FORCE_DUMPALL_AFTER,
    "s", held_whole and ", same version: safety net" or "", "), forcing refresh")
  do_dumpall(true)
end

-- ---------------------------------------------------------------------------
-- Poll loop
-- ---------------------------------------------------------------------------

local function poll_stats(premature)
  if premature then return end

  dict:set("meta:poll_interval", poll_interval, 0)

  -- Retry the on-disk snapshot if this worker has never ingested anything.
  -- start_background() calls load_from_snapshot() once at boot, but that
  -- can legitimately fail when the worker raced cfm (snapshot not yet
  -- written, wrong perms from a pre-fix install, late mount, ...) — and
  -- without a retry the worker stays empty until /stats first succeeds.
  -- Cheap: io.open + JSON decode of a ~few-hundred-KB file. Idempotent.
  if _worker_last_dumpall == 0 then
    safe_load_snapshot()
  end

  local r, err = sock_get("/stats")

  if r and r.status == 200 then
    poll_interval = POLL_SECS_MIN
    _first_stats_ok = true
    dict:set("meta:last_stats_at", ngx.time(), 0)

    local st = json.decode(r.body)
    -- A table only: indexing a number or string decoded from a bad body threw
    -- here, ending the poll timer before it rescheduled.
    if type(st) == "table" then
      local newv = st.Version or st.version or ""
      if newv ~= "" then
        _last_stats_ok_at = ngx.time()
        -- Compare against _worker_version, not the shared dict. Each worker
        -- must independently detect version changes and fetch for itself.
        -- If the fetch fails or is still pending, _worker_version won't
        -- advance (ingest_dumpall never ran), so the next poll tick sees the
        -- mismatch again and retries once DUMPALL_MIN_GAP_SECS has passed
        -- (a scheduled or running fetch is not doubled).
        _wanted_version = newv
        -- Phase 4a: at every poll, not only for a new version (a report
        -- counts for 60 s in the native store)
        if newv == _worker_version then native_current(newv) end
        if newv ~= _worker_version then
          ngx.log(ngx.NOTICE,
            "[sslcollector] worker version change ", _worker_version, " -> ", newv,
            " (triggering worker refresh)")
          -- Not while a fetch runs either: the last worker's stagger equals
          -- the poll interval, so the poll that ran in the same second as its
          -- fetch, before the ingest, scheduled a second one (seen on every
          -- node, 2026-10-11: the last worker ingested each version twice,
          -- 10 s apart). A fetch that brings an older version is caught by
          -- the next poll.
          if not _dumpall_scheduled and not _dumpall_inflight then
            _dumpall_scheduled = true
            local n = (ngx.worker.count and ngx.worker.count()) or 1
            local step = math.min(DUMPALL_STAGGER_SECS, DUMPALL_STAGGER_WINDOW / math.max(n, 1))
            local delay = (ngx.worker.id() or 0) * step
            -- Capped at the gap: ngx.now() is wall-clock, and a clock stepped
            -- back would otherwise hold the fetch for as long as the step.
            local wait = math.min(_last_version_fetch_at + DUMPALL_MIN_GAP_SECS - ngx.now(),
                                  DUMPALL_MIN_GAP_SECS)
            if wait > delay then delay = wait end
            local function fetch()
              if _worker_version == _wanted_version then return end
              -- A forced fetch is running: it brings the newest version; and
              -- if not, the next poll retries without a gap stamped for
              -- nothing.
              if _dumpall_inflight then return end
              _last_version_fetch_at = ngx.now()
              do_dumpall(false)
            end
            local tok = ngx.timer.at(delay, function(premature)
              _dumpall_scheduled = false
              if premature then return end
              fetch()
            end)
            if not tok then
              _dumpall_scheduled = false
              -- No timer: fetch now, unless inside the gap (the next poll
              -- retries).
              if wait <= 0 then fetch() end
            end
          end
          -- Always update the shared monitoring key regardless of whether
          -- do_dumpall() was blocked — other workers and cfm_stats read it.
          dict:set("meta:version", newv, META_TTL)
        end
      end
    end

  else
    local prev = poll_interval
    if not _first_stats_ok then
      -- Bootstrap window: cfm sock probably just hasn't come up yet. Keep
      -- polling at a short interval instead of climbing into exponential
      -- backoff, so we reconnect within seconds once /var/run/sslcollector.sock
      -- appears. Exponential kicks in only after we've seen at least one OK.
      poll_interval = SOFT_START_RETRY_SECS
    else
      poll_interval = math.min(poll_interval * 2, POLL_SECS_MAX)
    end
    ngx.log(ngx.WARN,
      "[sslcollector] /stats failed (", (err or (r and r.status) or "?"), ")",
      " backoff ", prev, "s -> ", poll_interval, "s",
      _first_stats_ok and "" or " (soft-start)")
    set_last_error("stats: " .. tostring(err or (r and r.status) or "?"))
  end

  -- Always evaluate age-based force refresh, regardless of /stats health
  maybe_force_dumpall()

  local tok, te = ngx.timer.at(poll_interval, poll_stats)
  if not tok then
    ngx.log(ngx.ERR, "[sslcollector] poll reschedule error: ", te)
    set_last_error("poll reschedule: " .. tostring(te))
  end
end

-- ---------------------------------------------------------------------------
-- Phase 3a: the comparison (see _native above)
-- ---------------------------------------------------------------------------

local LOOKUP_HIT, LOOKUP_MISS, LOOKUP_NOT_CONFIGURED = 1, 0, -1
local LOOKUP_BUSY, LOOKUP_EMPTY, LOOKUP_SHORT = -2, -3, -4

-- An SNI on a log line: hostname-shaped and bounded (F43; any client picks it).
local function safe_sni(s)
  return (tostring(s):gsub("[^%w%.%-%*]", "?"):sub(1, 100))
end

-- Phase 3b's state (see "Phase 3b" below), declared here for the summary.
local _ncache = { gen = 0, ver = "", names = {}, objs = {}, nobj = 0 }
local _b3st = {
  served_native = 0, served_lua = 0, set_fail = 0,
  why = {},                    -- reason -> count (why the Lua served)
  shadow = {},                 -- shadow result -> count
  us_native = {}, us_lua = {}, -- sampled set_cert µs this window
}

local function pct(t)
  if #t == 0 then return "-" end
  table.sort(t)
  local p50 = t[math.max(1, math.floor(#t * 0.5 + 0.5))]
  local p99 = t[math.max(1, math.floor(#t * 0.99 + 0.5))]
  return p50 .. "/" .. p99
end

local function counts(t)
  local r = {}
  for k, v in pairs(t) do r[#r + 1] = k .. ":" .. v end
  table.sort(r)
  return #r > 0 and table.concat(r, ",") or "-"
end

local CALLBACK_WORD = { [0] = "off", [1] = "on", [2] = "open" }
local function native_summary(now)
  local cb = native_callback()
  local nat_all = cb == 1
  local st = _native.st
  local b3 = ""
  if _native.b3 then
    b3 = " | 3b serve=" .. (_native.serve and "on" or ("off" .. (_native.serve_off and ("(" .. _native.serve_off .. ")") or "")))
      .. " native=" .. _b3st.served_native .. " lua=" .. _b3st.served_lua
      .. " why=" .. counts(_b3st.why) .. " set_fail=" .. _b3st.set_fail
      .. " us_native=" .. pct(_b3st.us_native) .. " us_lua=" .. pct(_b3st.us_lua)
      .. " shadow=" .. counts(_b3st.shadow)
      .. " cache=" .. _ncache.nobj
    _b3st.us_native, _b3st.us_lua = {}, {}
  end
  ngx.log(ngx.WARN, "[sslcollector] native compare: compared=", st.compared,
    " agree=", st.agree, " disagree=", st.disagree, " skipped=", st.skipped,
    " busy=", st.busy, " empty=", st.empty, " short=", st.short, " bad=", st.bad,
    " sample=1/", nat_all and 1 or NATIVE_SAMPLE,
    " callback=", CALLBACK_WORD[cb] or tostring(cb), " ver=", (_worker_version ~= "" and _worker_version:sub(1, 12) or "-"),
    b3)
  _native.sum_at = now
end

-- Whether any name set_cert could reach for this SNI (its exact name, or a
-- wildcard suffix of two labels or more, as set_cert walks them) is one this
-- worker's last ingest could not take: there the two stores may differ by
-- design (a kept old pair, or none), not by a bug.
local function touches_unclean(raw)
  if next(_worker_unclean) == nil then return false end
  local sni = normalize_name(raw)
  if _worker_unclean["e:" .. sni] then return true end
  local tmp = sni
  while true do
    local dot = string.find(tmp, "%.")
    if not dot then break end
    tmp = string.sub(tmp, dot + 1)
    if string.find(tmp, "%.") and _worker_unclean["w:" .. tmp] then return true end
  end
  return false
end

-- raw: the SNI as the client sent it (the native lookup normalises it once;
-- normalising twice is not the same). lua_key / lua_entry: what set_cert chose
-- ("e:"/"w:" key and its store entry), or nil on a miss.
local function native_compare(raw, lua_key, lua_entry)
  local nat = _native
  local ffi = nat.ffi
  -- opts 1: the key is copied too, to be compared by its digest
  local opts = nat.md5 and 1 or 0
  local rc = nat.fn(raw, #raw, nat.buf, nat.cap, opts, nat.out)
  if rc == LOOKUP_SHORT then
    local need = tonumber(nat.out.version_len) + tonumber(nat.out.name_len)
      + tonumber(nat.out.cert_len) + tonumber(nat.out.key_len)
    if need <= NATIVE_BUF_MAX then
      local cap = math.max(need, nat.cap * 2)
      if cap > NATIVE_BUF_MAX then cap = NATIVE_BUF_MAX end
      -- the old buffer may hold an earlier key: zeroed before it is dropped
      ffi.fill(nat.buf, nat.cap, 0)
      nat.buf = ffi.new("unsigned char[?]", cap)
      nat.cap = cap
      rc = nat.fn(raw, #raw, nat.buf, nat.cap, opts, nat.out)
    end
  end
  local st = nat.st
  if rc == LOOKUP_NOT_CONFIGURED then
    -- no store on this node (no drop-in): this worker stops asking
    nat.fn = nil
    nat.off = "the native store is not configured (no cfm-certs drop-in)"
    ngx.log(ngx.INFO, "[sslcollector] native compare off: ", nat.off)
    local seen = 0
    for _, v in pairs(nat.st) do seen = seen + v end
    if seen > 0 then
      pcall(native_summary, ngx.now())
    end
    return
  elseif rc == LOOKUP_BUSY then st.busy = st.busy + 1; return
  elseif rc == LOOKUP_EMPTY then
    st.empty = st.empty + 1
    nat.thin_until = ngx.now() + NATIVE_THIN_SECS
    return
  elseif rc == LOOKUP_SHORT then st.short = st.short + 1; return
  elseif rc ~= LOOKUP_HIT and rc ~= LOOKUP_MISS then st.bad = st.bad + 1; return
  end
  local out = nat.out
  local vl, nl = tonumber(out.version_len), tonumber(out.name_len)
  local cl = tonumber(out.cert_len)
  local ver = ffi.string(nat.buf, vl)
  if ver ~= _worker_version then nat.thin_until = ngx.now() + NATIVE_THIN_SECS end
  -- both stores should hold the same only on these terms
  -- flags: any bit is a "do not compare" from the native side (1: its blob
  -- came from a merge; a later cfm-edge may add more, all honoured here)
  if ver ~= _worker_version or not _worker_replaced
     or tonumber(out.flags) ~= 0
     or (lua_entry and not lua_entry.pem_md5)
     or (lua_entry and opts == 1 and not lua_entry.key_md5)
     or touches_unclean(raw) then
    st.skipped = st.skipped + 1
    return
  end
  st.compared = st.compared + 1
  local nat_key, nat_md5, nat_key_md5
  if rc == LOOKUP_HIT then
    local kind = tonumber(out.kind)
    local name = ffi.string(nat.buf + vl, nl)
    nat_key = (kind == 2 and "w:" or "e:") .. name
    nat_md5 = ngx.md5(ffi.string(nat.buf + vl + nl, cl))
    if opts == 1 then
      -- the key's digest from the buffer itself: no Lua string of the key
      nat.md5(nat.buf + vl + nl + cl, tonumber(out.key_len), nat.md5_out)
      nat_key_md5 = ffi.string(nat.md5_out, 32)
    end
  end
  local lua_md5 = lua_entry and lua_entry.pem_md5 or nil
  local lua_key_md5 = opts == 1 and lua_entry and lua_entry.key_md5 or nil
  local key_same = nat_key_md5 == lua_key_md5
  if nat_key == lua_key and nat_md5 == lua_md5 and key_same then
    st.agree = st.agree + 1
    return
  end
  st.disagree = st.disagree + 1
  nat.log_suppressed = nat.log_suppressed + 1
  local now = ngx.now()
  if now - nat.log_at >= NATIVE_LOG_INTERVAL then
    -- "e:"/"w:" kept as is, the name after it sanitised
    local function show(k)
      if not k then return "miss" end
      return k:sub(1, 2) .. safe_sni(k:sub(3))
    end
    ngx.log(ngx.WARN, "[sslcollector] native disagrees sni=", safe_sni(raw),
      " lua=", show(lua_key), "/", lua_md5 and lua_md5:sub(1, 8) or "-",
      " native=", show(nat_key), "/", nat_md5 and nat_md5:sub(1, 8) or "-",
      " key=", (opts ~= 1 and "-" or key_same and "same" or "differs"),
      " ver=", safe_sni(ver:sub(1, 12)), " gen=", (tostring(out.generation):gsub("ULL$", "")),
      " (", nat.log_suppressed, " since last line)")
    nat.log_at = now
    nat.log_suppressed = 0
  end
end

-- ---------------------------------------------------------------------------
-- Phase 3b: the native store serves (cfm-edge ROADMAP §4, "3b design")
-- ---------------------------------------------------------------------------
-- Off unless cfm-edge's drop-in says `serve=on` (cfm_certs_serve_v1), asked
-- once per worker on its first handshake (a reload makes new workers). Even
-- then the native store serves only what this worker's own store would serve
-- (the same entry, the same certificate and key digests; the operator's
-- decision 2): this proves the native path (lookup, copy, parse, cache, set)
-- in live traffic, never another certificate. With the switch off the same
-- path runs in SHADOW on the 3a sample (objects built and checked, never
-- set), so the new paths run on the canaries before any node serves.
--
-- The cache holds ONE native generation (a scalar: a uint64_t cdata as a
-- table key never matches) and this worker's version: names (the Lua's
-- matched key) to the pair's digests, and digests to the parsed objects (a
-- pair covers ~7 names on earth). It is dropped whole when either moves,
-- detached in the handshake and freed in a timer (never a collect in the
-- handshake: a full one took 85-300 ms on titan). Over NATIVE_CACHE_MAX
-- objects the Lua serves (no eviction, which an SNI sweep would turn into a
-- parse per handshake).
local NATIVE_OPT_KEY, NATIVE_OPT_NO_PEM = 1, 2
local NATIVE_TIMING_KEEP = 256  -- timings kept per path per summary window

-- objects held by dropped caches, freed by a timer
local function free_objs(objs)
  local f = _native.b3
  if not f then return end
  for _, o in pairs(objs) do
    if o.c ~= nil then
      _native.ffi.gc(o.c, nil)
      f.fcert(o.c)
    end
    if o.k ~= nil then
      _native.ffi.gc(o.k, nil)
      f.fkey(o.k)
    end
  end
end

local function ncache_reset(gen, ver)
  local old = _ncache.objs
  _ncache = { gen = gen, ver = ver, names = {}, objs = {}, nobj = 0 }
  if next(old) ~= nil then
    -- a timer refused (pcall failing, or timer.at answering nil: a worker
    -- exiting, too many pending) needs nothing more: the objects' own
    -- finalizers (ffi.gc) free them when the GC collects the dropped table,
    -- and free_objs removes a finalizer before it frees, so never twice
    pcall(ngx.timer.at, 0, function()
      pcall(free_objs, old)
      collectgarbage("step")
    end)
  end
end

-- monotonic µs, or nil (no clock): never throws
local function now_us()
  local f = _native.now_us
  if not f then return nil end
  local ok, v = pcall(f)
  return ok and v or nil
end

local function bump(t, k)
  t[k] = (t[k] or 0) + 1
end

-- a reservoir over the window (not its first handshakes: right after a
-- reload those are mostly cache fills)
local function keep_us(t, us)
  if not us then return end
  t.n = (t.n or 0) + 1
  if #t < NATIVE_TIMING_KEEP then
    t[#t + 1] = us
  else
    local j = math.random(t.n)
    if j <= NATIVE_TIMING_KEEP then t[j] = us end
  end
end

-- The ask that may copy: grows the buffer once on SHORT, as native_compare.
local function nat_ask(raw, opts)
  local nat = _native
  local ffi = nat.ffi
  local rc = nat.fn(raw, #raw, nat.buf, nat.cap, opts, nat.out)
  if rc == -4 then
    local need = tonumber(nat.out.version_len) + tonumber(nat.out.name_len)
      + tonumber(nat.out.cert_len) + tonumber(nat.out.key_len)
    if need <= NATIVE_BUF_MAX then
      local cap = math.max(need, nat.cap * 2)
      if cap > NATIVE_BUF_MAX then cap = NATIVE_BUF_MAX end
      ffi.fill(nat.buf, nat.cap, 0)
      nat.buf = ffi.new("unsigned char[?]", cap)
      nat.cap = cap
      rc = nat.fn(raw, #raw, nat.buf, nat.cap, opts, nat.out)
    end
  end
  return rc
end

local RC_WHY = { [-1] = "notconf", [-2] = "busy", [-3] = "empty", [-4] = "short",
                 [-5] = "bad", [-6] = "args" }

-- The native objects for this handshake, or nil and why the Lua serves.
-- lua_key / lua_entry: what this worker's own store matched (never nil here:
-- on a Lua miss the native store is not asked to serve). Throws only on a bug
-- (the callers pcall it).
local function native_objects(raw, lua_key, lua_entry)
  local nat = _native
  local ffi = nat.ffi
  if not lua_entry.pem_md5 or not lua_entry.key_md5 then return nil, "nodigest" end
  if not _worker_replaced then return nil, "unclean" end
  if touches_unclean(raw) then return nil, "unclean" end
  -- the cache's names first: one ask without the PEMs
  local rc = nat.fn(raw, #raw, nat.buf, nat.cap, NATIVE_OPT_NO_PEM, nat.out)
  if rc == -6 then return nil, "args" end  -- a cfm-edge without opts 2
  if rc ~= 1 then return nil, (rc == 0 and "miss" or (RC_WHY[rc] or "bad")) end
  local out = nat.out
  local vl, nl = tonumber(out.version_len), tonumber(out.name_len)
  local ver = ffi.string(nat.buf, vl)
  if ver ~= _worker_version then return nil, "version" end
  if tonumber(out.flags) ~= 0 then return nil, "flags" end
  local nkey = (tonumber(out.kind) == 2 and "w:" or "e:") .. ffi.string(nat.buf + vl, nl)
  if nkey ~= lua_key then return nil, "disagree" end
  local gen = tonumber(out.generation)
  if gen ~= _ncache.gen or _worker_version ~= _ncache.ver then
    ncache_reset(gen, _worker_version)
  end
  local nm = _ncache.names[lua_key]
  if not nm then
    -- fill: the PEMs and the key, in one answer that must be the first's
    nat.dirty = true
    rc = nat_ask(raw, NATIVE_OPT_KEY)
    if rc ~= 1 then
      if rc == -4 and tonumber(out.version_len) + tonumber(out.name_len)
          + tonumber(out.cert_len) + tonumber(out.key_len) > NATIVE_BUF_MAX then
        -- a pair past NATIVE_BUF_MAX: the same answer for this name until
        -- the cache moves (a new generation or version drops it), so it is
        -- remembered as "cap" and "parse" are: one ask without PEMs per
        -- handshake, not a second locked lookup and the buffer's zeroing
        -- (nothing is copied on SHORT) every time
        _ncache.names[lua_key] = { short = true }
      end
      return nil, (rc == 0 and "miss" or (RC_WHY[rc] or "bad"))
    end
    vl, nl = tonumber(out.version_len), tonumber(out.name_len)
    local cl, kl = tonumber(out.cert_len), tonumber(out.key_len)
    if tonumber(out.generation) ~= gen or tonumber(out.flags) ~= 0
       or ffi.string(nat.buf, vl) ~= ver
       or (tonumber(out.kind) == 2 and "w:" or "e:") .. ffi.string(nat.buf + vl, nl) ~= nkey then
      return nil, "moved"
    end
    local cp, kp = nat.buf + vl + nl, nat.buf + vl + nl + cl
    local cm = ngx.md5(ffi.string(cp, cl))
    nat.md5(kp, kl, nat.md5_out)
    local km = ffi.string(nat.md5_out, 32)
    nm = { cm = cm, km = km }
    local dk = cm .. km
    -- decision 2 before any parse: a pair this worker would not serve is
    -- never parsed nor counted against the cap (the name keeps its digests,
    -- so it is not asked again until the cache moves)
    if not _ncache.objs[dk] and cm == lua_entry.pem_md5 and km == lua_entry.key_md5 then
      if _ncache.nobj >= nat.cache_max then
        -- remembered: the cache only grows within a generation, so this
        -- name stays over the cap until it moves; without it every
        -- handshake for the name would copy the key and take two digests
        -- before answering "cap" again
        nm.cap = true
        _ncache.names[lua_key] = nm
        return nil, "cap"
      end
      local f = nat.b3
      local c = f.pcert(cp, cl, nat.errp)
      local k = c ~= nil and f.pkey(kp, kl, nat.errp) or nil
      if c == nil or k == nil then
        if c ~= nil then f.fcert(c) end
        -- remembered: a pair that does not parse is not parsed again on
        -- every handshake for this name
        nm.bad = true
        _ncache.names[lua_key] = nm
        return nil, "parse"
      end
      _ncache.objs[dk] = { c = ffi.gc(c, f.fcert), k = ffi.gc(k, f.fkey) }
      _ncache.nobj = _ncache.nobj + 1
    end
    _ncache.names[lua_key] = nm
  end
  if nm.short then return nil, "short" end
  if nm.bad then return nil, "parse" end
  -- decision 2: only what this worker's own store would serve
  if nm.cm ~= lua_entry.pem_md5 or nm.km ~= lua_entry.key_md5 then
    return nil, "disagree"
  end
  if nm.cap then return nil, "cap" end
  local o = _ncache.objs[nm.cm .. nm.km]
  if not o then
    -- the name's digests now match this worker's entry, but no object was
    -- built for them: the fill met another pair (decision 2 skipped the
    -- parse), and this worker's store has since taken that pair at the same
    -- version (a re-ingest; a reset drops names and objects together).
    -- Forget the name: the next handshake fills again, instead of the Lua
    -- serving it until the generation moves
    _ncache.names[lua_key] = nil
    return nil, "refill"
  end
  return o.c, o.k
end

-- The switch, asked once per worker (cfm_certs_serve_v1 answers 0 before
-- ngx_cfm's init, which runs after init_worker_by_lua: hence not there).
local function serve_on()
  local nat = _native
  if nat.serve == nil then
    nat.serve = false
    if nat.fn and nat.b3 then
      local ok, v = pcall(nat.b3.serve)
      nat.serve = ok and v == 1
      if nat.serve then
        ngx.log(ngx.WARN, "[sslcollector] native serving on in this worker (serve=on)")
      end
    end
  end
  return nat.serve
end

-- Shadow on the 3a sample (switch off): the serving path without the set.
local function native_shadow(raw, lua_key, lua_entry)
  if not (_native.fn and _native.b3) or not lua_entry then return end
  local c, why = native_objects(raw, lua_key, lua_entry)
  bump(_b3st.shadow, c and "ok" or why)
end

-- From set_cert, once its own choice is made and set: one handshake in
-- NATIVE_SAMPLE asks the native store; with callback=on every one, as the
-- native store has passed only a few. It passes all of them with its breaker
-- open (one in NATIVE_SAMPLE again) and while it is empty or at another
-- version (thin_until: nothing can be compared then). force: serve=on just found the two
-- stores apart (why=disagree), which must say so in a line and not only in a
-- counter; asked at most as often as that line may be written. Never throws,
-- never changes the choice.
local function native_sample(raw, lua_key, lua_entry, force)
  if not _native.fn then return end
  _native.n = _native.n + 1
  if _native.n % NATIVE_SAMPLE ~= 0
     and not (force and ngx.now() - _native.log_at >= NATIVE_LOG_INTERVAL)
     and (ngx.now() < (_native.thin_until or 0) or native_callback() ~= 1) then return end
  local ok, err = pcall(native_compare, raw, lua_key, lua_entry)
  -- 3b's shadow while the switch is off: the serving path, never set
  if ok and _native.fn and _native.b3 and not _native.shadow_off and not serve_on() then
    local sok, serr = pcall(native_shadow, raw, lua_key, lua_entry)
    if not sok then
      -- the shadow alone stops (the 3a comparison goes on). _native.b3
      -- stays: the summary keeps its 3b part (shadow=error:1), and the
      -- objects the shadow built are released now, not held for the
      -- worker's life
      bump(_b3st.shadow, "error")
      _native.shadow_off = true
      pcall(ncache_reset, nil, nil)
      ngx.log(ngx.ERR, "[sslcollector] native 3b shadow off after an error: ", tostring(serr))
    end
  end
  -- the lookup may have copied a key: no key stays in this worker's buffer
  if _native.md5 and _native.buf then
    pcall(_native.ffi.fill, _native.buf, _native.cap, 0)
  end
  if not ok then
    _native.fn = nil
    _native.off = "error: " .. tostring(err)
    ngx.log(ngx.ERR, "[sslcollector] native compare off after an error: ", tostring(err))
    pcall(native_summary, ngx.now())
    return
  end
  local now = ngx.now()
  if _native.sum_at == 0 then
    _native.sum_at = now
  elseif now - _native.sum_at >= NATIVE_SUMMARY_SECS then
    pcall(native_summary, now)
  end
end

-- ---------------------------------------------------------------------------
-- Public API
-- ---------------------------------------------------------------------------

-- In a timer: loads this worker's store and keeps it fresh from then on.
local function start_store()
  -- 1) Warm RAM from disk snapshot.
  safe_load_snapshot()

  -- 2) Attempt live dumpall immediately.
  --    Sets meta:last_dumpall_attempt_at + meta:last_dumpall_at (on success)
  --    so the first maybe_force_dumpall() tick (~1s later) is correctly throttled.
  do_dumpall(true)

  -- 3) Start poll loop. Tried again when refused (too many pending timers):
  --    without it this worker would keep what it loaded just now for good.
  local tok, te = ngx.timer.at(1, poll_stats)
  while not tok do
    ngx.log(ngx.ERR, "[sslcollector] cannot start the poll loop, trying again: ", tostring(te))
    if ngx.worker.exiting() then return end
    ngx.sleep(5)
    tok, te = ngx.timer.at(1, poll_stats)
  end
end

-- Phase 4b: the sleep. `on` while this worker's store is not loaded because
-- the native store answers alone; `why` once it had to wake (for
-- /__ssl_debug). A woken store stays until the next reload.
local ALONE_WHY = { [0] = "off", [2] = "breaker", [3] = "empty", [4] = "damaged", [5] = "no_slot" }
local SLEEP_ASK_SECS = 1
local SLEEP_PUBLISH_SECS = 10
local _sleep = { on = false, why = nil, pub_at = 0, asked_at = 0 }
local native_version  -- below, with /__ssl_debug's report

-- The shared status keys follow the store that answers: they survive a
-- reload, and would show the last version a Lua store had. For /__ssl_debug
-- (edge_health check J) and cfm-admin's store panel.
local function sleep_publish()
  local now = ngx.now()
  if now - _sleep.pub_at < SLEEP_PUBLISH_SECS and now >= _sleep.pub_at then return end
  _sleep.pub_at = now
  local ver = native_version()
  if not ver then return end
  dict:set("meta:ready",            "1",      META_TTL)
  dict:set("meta:version",          ver,      META_TTL)
  dict:set("meta:last_dumpall_src", "native", META_TTL)
end

local function sleep_wake(why)
  if not _sleep.on then return end
  _sleep.on = false  -- first: start_store yields, and the next tick must not
  _sleep.why = why
  ngx.log(ngx.ERR, "[sslcollector] alone=on: this worker's store wakes (", why,
    "): loaded and kept until the next reload")
  start_store()
end

-- Runs from ngx.timer.every, never a chain of timer.at: a one-shot timer that
-- fires while the worker has lua_max_running_timers running is dropped, with
-- no call of its function, and a chain would end there for good. A worker
-- once awake leaves its tick running, doing nothing.
local function sleep_watch(premature)
  if premature or not _sleep.on then return end
  _sleep.asked_at = ngx.now()
  local a = native_alone()
  if a == 1 then
    pcall(sleep_publish)
    return
  end
  sleep_wake(ALONE_WHY[a] or tostring(a))
end

-- A handshake the native store passed on, while this store sleeps: the second
-- look, for a tick that is not running. Asks at most once a second.
local function sleep_handshake()
  local now = ngx.now()
  if now - _sleep.asked_at < SLEEP_ASK_SECS and now >= _sleep.asked_at then return end
  _sleep.asked_at = now
  if native_alone() ~= 1 then
    ngx.timer.at(0, sleep_watch)
  end
end

function M.start_background()
  -- From a timer, so after every module's process start: before the native
  -- store's own, cfm_certs_alone_v1 says 0.
  local ok, e = ngx.timer.at(0, function(premature)
    if premature then return end
    local a = native_alone()
    if a == 0 then
      start_store()
      return
    end
    _sleep.on = true
    local tok, te = ngx.timer.every(SLEEP_ASK_SECS, sleep_watch)
    if not tok then
      -- nobody would ask again: not asleep, then
      ngx.log(ngx.ERR, "[sslcollector] alone=on: cannot ask again: ", tostring(te))
      sleep_wake("timer")
      return
    end
    if a == 1 then
      ngx.log(ngx.WARN, "[sslcollector] alone=on: this worker's store sleeps, the native one answers alone")
    end
    sleep_watch(false)
  end)

  if not ok then
    ngx.log(ngx.ERR, "[sslcollector] start_background timer error: ", e)
    set_last_error("start_background: " .. tostring(e))
  end
end

-- QUIC-safe: no socket I/O, no yield points.
function M.set_cert()
  local raw = ssl.server_name()
  if _sleep.on then
    pcall(sleep_handshake)
  end
  if not raw or raw == "" then
    return
  end
  local sni = normalize_name(raw)

  -- 1) Exact match
  local key = "e:" .. sni
  local entry = _store[key]

  -- 2) Wildcard: longest-suffix match
  --    foo.bar.example.com -> bar.example.com -> example.com
  --
  -- Only zones with >=2 labels (tmp still contains a dot) are matched,
  -- mirroring the daemon's getEntryLocked guard (len(labels) >= 3 for the
  -- host) so the Go /cert path and this worker path can never select
  -- differently. A single-label zone (e.g. "com") is never a valid
  -- wildcard parent and is skipped on both sides.
  if not entry then
    local tmp = sni
    while true do
      local dot = string.find(tmp, "%.")
      if not dot then break end
      tmp = string.sub(tmp, dot + 1)
      if string.find(tmp, "%.") then
        key = "w:" .. tmp
        entry = _store[key]
        if entry then break end
      end
    end
  end

  if not entry then
    -- F43: rate-limited miss log. Count every miss; emit at most one line per
    -- MISS_LOG_INTERVAL with the suppressed count. Sanitize the attacker-supplied
    -- SNI (bound length + drop anything not hostname-shaped) only on the line we
    -- actually write, so the per-miss cost stays a counter bump + time compare.
    _miss_suppressed = _miss_suppressed + 1
    local now = ngx.now()
    if now - _miss_log_at >= MISS_LOG_INTERVAL then
      local safe = sni:gsub("[^%w%.%-%*]", "?"):sub(1, 100)
      ngx.log(ngx.WARN, "[sslcollector] cache miss sni=", safe,
              " (", _miss_suppressed, " miss(es) since last log) -> nginx fallback cert")
      _miss_log_at     = now
      _miss_suppressed = 0
    end
    native_sample(raw, nil, nil)
    return
  end

  local t0 = _native.b3 and now_us() or nil
  local tried, apart = false, false

  -- Phase 3b: the native store's objects for the SAME pair, when the switch
  -- is on (see "Phase 3b" above). Everything under pcall, and the objects
  -- ready before the clear; any failure after the clear clears again and the
  -- Lua's objects below are set in this same handshake.
  if _native.fn and serve_on() then
    tried = true
    _native.dirty = false
    local ok, c, k = pcall(native_objects, raw, key, entry)
    -- a fill copied a key: none stays in this worker's buffer
    if _native.dirty and _native.buf then pcall(_native.ffi.fill, _native.buf, _native.cap, 0) end
    if not ok then
      _native.serve = false
      _native.serve_off = "error"
      bump(_b3st.why, "error")
      ngx.log(ngx.ERR, "[sslcollector] native serving off in this worker after an error: ", tostring(c))
    elseif c then
      local sok = pcall(function()
        ssl.clear_certs()
        local a, e1 = ssl.set_cert(c)
        if not a then error("set_cert: " .. tostring(e1)) end
        local b, e2 = ssl.set_priv_key(k)
        if not b then error("set_priv_key: " .. tostring(e2)) end
      end)
      if sok then
        _b3st.served_native = _b3st.served_native + 1
        if t0 then
          local t1 = now_us()
          if t1 then keep_us(_b3st.us_native, t1 - t0) end
        end
        native_sample(raw, key, entry)
        return
      end
      -- a set that failed after the clear: the Lua's pair below, and no more
      -- native serving in this worker (a key OpenSSL refuses will not change)
      _b3st.set_fail = _b3st.set_fail + 1
      _native.serve = false
      _native.serve_off = "set_fail"
      ngx.log(ngx.ERR, "[sslcollector] native set failed sni=", safe_sni(raw),
        ": the Lua's pair served, native serving off in this worker")
    else
      bump(_b3st.why, k or "?")
      apart = k == "disagree"
    end
    _b3st.served_lua = _b3st.served_lua + 1
  end

  -- F19: cert+key were parsed to DER once at ingest (store_pair); reuse the
  -- cached cdata here instead of re-parsing the PEM on every handshake.
  ssl.clear_certs()

  local ok1, err1 = ssl.set_cert(entry.cert_der)
  if not ok1 then
    ngx.log(ngx.ERR, "[sslcollector] ssl.set_cert failed sni=", sni, " err=", (err1 or "?"))
    return
  end

  local ok2, err2 = ssl.set_priv_key(entry.key_der)
  if not ok2 then
    ngx.log(ngx.ERR, "[sslcollector] ssl.set_priv_key failed sni=", sni, " err=", (err2 or "?"))
    return
  end

  -- the Lua's own time only when no native attempt preceded it: with the
  -- switch off that is every handshake, the baseline to compare with
  if t0 and not tried then
    local t1 = now_us()
    if t1 then keep_us(_b3st.us_lua, t1 - t0) end
  end
  -- Phase 3a: after this worker's own certificate is set
  native_sample(raw, key, entry, apart)
end

-- Returns exact-host and wildcard counts from the worker-local store.
-- Used by cfm_stats.lua since cert keys are no longer in the shared dict.
-- While that store sleeps (phase 4b), the native store's.
function M.cert_counts()
  local exact, wild = 0, 0
  if _sleep.on and _native.alone then
    pcall(function()
      local c = _native.ffi.new("uint64_t[2]")
      if _native.alone.counts(c, c + 1) == 1 then
        exact, wild = tonumber(c[0]), tonumber(c[1])
      end
    end)
    return exact, wild
  end
  for k in pairs(_store) do
    if k:sub(1, 2) == "e:" then
      exact = exact + 1
    elseif k:sub(1, 2) == "w:" then
      wild = wild + 1
    end
  end
  return exact, wild
end

-- The native store's state for /__ssl_debug (edge_health's
-- certs-native-fresh, docs/edge-health.md): "native=<word>" and, when it
-- holds a version, "native_version=<v>" and "native_gen=<n>"; after them,
-- where this cfm-edge knows callback= (phase 4a), "native_callback=" off, on
-- or open (its breaker), and with alone=on (phase 4b) "lua_store=" asleep or
-- "woken:<why>", this worker's own store; with own=on (phase 4c)
-- "native_own=" on, breaker, empty or damaged, and "native_aside=<n>", the
-- pairs set aside because two workers died on them. The second value is true
-- when own=on and the store cannot serve this node: the endpoint then says
-- 503, and the DNAT failsafe takes the edge out of the path. Only for the
-- three answers cfm-edge defines for that; an error in asking is not one. One lookup
-- with no PEM and an empty SNI (a miss that still copies the version),
-- into a buffer of its own: the handshakes' buffer may hold a key. Never
-- throws: the endpoint is also the DNAT health probe.
local _dbg = { buf = nil, out = nil }
local OWN_WORD = { [1] = "on", [2] = "breaker", [3] = "empty", [4] = "damaged" }
local OWN_UNFIT = { [2] = true, [3] = true, [4] = true }
function M.native_state()
  local nat = _native
  local fn = nat.lookup or nat.fn
  if not fn then
    return "native=none"
  end
  local ok, line = pcall(function()
    local ffi = nat.ffi
    if not _dbg.buf then
      _dbg.buf = ffi.new("unsigned char[?]", 512)
      _dbg.out = ffi.new("cfm_certs_answer_v1_t")
    end
    local rc = fn("", 0, _dbg.buf, 512, NATIVE_OPT_NO_PEM, _dbg.out)
    if rc ~= LOOKUP_HIT and rc ~= LOOKUP_MISS then
      return "native=" .. (RC_WHY[rc] or tostring(rc))
    end
    local v = tonumber(_dbg.out.version_len)
    local ver = ffi.string(_dbg.buf, v)
    if not ver:match("^[%w%.:_%-]+$") then
      ver = "-"
    end
    return "native=ok\nnative_version=" .. ver ..
           "\nnative_gen=" .. tostring(tonumber(_dbg.out.generation))
  end)
  if not ok then
    line = "native=error"
  end
  if nat.cb then
    local cb = native_callback()
    line = line .. "\nnative_callback=" .. (CALLBACK_WORD[cb] or tostring(cb))
  end
  if _sleep.on then
    line = line .. "\nlua_store=asleep"
  elseif _sleep.why then
    line = line .. "\nlua_store=woken:" .. _sleep.why
  end
  local unfit = false
  if nat.own then
    local oko, own, aside = pcall(function()
      return tonumber(nat.own.state()), tonumber(nat.own.aside())
    end)
    if oko and own and own ~= 0 then
      unfit = OWN_UNFIT[own] or false
      line = line .. "\nnative_own=" .. (OWN_WORD[own] or tostring(own)) ..
             "\nnative_aside=" .. tostring(aside or 0)
    end
  end
  return line, unfit
end

-- The version the native store holds, nil when it answers none.
native_version = function()
  local v = (M.native_state()):match("^native=ok\nnative_version=([^\n]+)")
  return v ~= "-" and v or nil
end

return M
