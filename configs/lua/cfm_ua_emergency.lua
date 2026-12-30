-- /var/lib/cfm/lua/cfm_ua_emergency.lua (CFM-managed canonical location)
--
-- The counter behind a box-wide user-agent emergency rule with action "throttle"
-- (`cfm bots throttle`). Which rule covers a request is cfm-edge's answer
-- (cfm_tables.lua ua, from the daemon's file); cfm.lua Step 0b hands the user
-- agent's one form to throttle().

local _M = {}

local shd = require "cfm_shdict" -- counters: never dict:incr(key, n, init) (see cfm_shdict.lua)

-- Optional config file. Operators ship this to flip behavior knobs
-- without editing the module. Matches the cfm_bridge_config.lua pattern
-- (see cfm.lua). The file must return a table; missing file = defaults.
--
-- Supported keys:
--   fail_closed = true|false   when an inner error or lock-contention
--                              edge fires, fail-closed returns 429 with
--                              an integer Retry-After. Default false
--                              (fail-open) so transient cfm bugs can't
--                              black out legitimate traffic.
local _CFG_FILE = "/var/lib/cfm/lua/cfm_ua_emergency_config.lua"
local _cfg = { fail_closed = false }
do
  local chunk = loadfile(_CFG_FILE)
  if chunk then
    local ok, val = pcall(chunk)
    if ok and type(val) == "table" then
      if val.fail_closed ~= nil then
        _cfg.fail_closed = (val.fail_closed == true)
      end
    else
      ngx.log(ngx.WARN, "[cfm_ua_emergency] config file did not return a table: ", _CFG_FILE)
    end
  end
end
local FAIL_CLOSED = _cfg.fail_closed

-- ── Box-wide UA throttle ────────────────────────────────────────────────────
--
-- The throttle action caps request rate per normalized UA (no host, no IP) —
-- one budget per UA across the whole box, which is what the operator wants:
-- "FB hitting 100 vhosts at 5 r/s each = 500 r/s aggregate; cap it at 10 r/s
-- box-wide."
--
-- Implemented as a LOCK-FREE fixed-window counter (audit F22): each request does
-- ONE atomic shdict:incr (a window's first hit also an add, via cfm_shdict) —
-- no per-UA spin-lock, no read-modify-write, no get/set/delete. This matters precisely under the bot wave the throttle exists
-- for: thousands of req/s of the SAME UA previously thundered on one per-UA 50ms
-- lock (each loser spinning up to 10x ngx.sleep(1ms)) and did ~3-4 shdict writes
-- per request. One incr replaces all of it.
--
-- The counter lives in its OWN dict (cfm_ua_throttle), NOT cfm_decisions, so the
-- throttle's writes never contend with the decision cache and abuse counters
-- that share cfm_decisions — same isolation rationale as the geo cache (F25),
-- and it means this hot-under-attack path can't slow unrelated lookups.
--
-- Window/limit preserve the old token bucket's intent: LIMIT requests per WINDOW
-- seconds == BOX_RATE long-run (10/s) with a BOX_BURST head (20 in one window).
-- A fixed window can admit up to ~2x LIMIT across a window boundary; for a coarse
-- emergency cap that is acceptable. The key embeds the window index, so each
-- window is a fresh key that self-expires via the TTL it is created with (no scan/delete),
-- bounding live keys to ~2 per UA.
local BOX_RATE  = 10.0                              -- requests/sec, long-run
local BOX_BURST = 20                                -- requests allowed within one window
-- WINDOW/LIMIT are DERIVED so LIMIT/WINDOW == BOX_RATE. NB: that invariant only
-- holds while BOX_BURST is an integer multiple of BOX_RATE (true for 20/10 = 2s).
-- If these ever become tunable, compute WINDOW to preserve the long-run rate
-- rather than flooring the ratio (e.g. RATE=10,BURST=15 would floor to WINDOW=1
-- and silently cap at 15/s).
local WINDOW    = math.max(1, math.floor(BOX_BURST / BOX_RATE))  -- seconds (20/10 = 2)
local LIMIT     = BOX_BURST                         -- max requests per window

-- NATIVE: cfm-edge counts (cfm_throttle; cfm_tables.lua throttle). Stage 3, as in cfm_rules.lua: nil, it did
-- not, and the counter below does.
local tables_ok, edge_tables = pcall(require, "cfm_tables")
local native_wait = tables_ok and type(edge_tables) == "table" and edge_tables.throttle or function() end

local _SH = ngx.shared.cfm_ua_throttle
-- One-shot per-worker guard: a missing dict disables the throttle, so warn once
-- (see the _SH-nil branch in throttle). _SH is bound at module load and never
-- changes for the worker's life, so once is the right cadence.
local _dict_missing_warned = false

-- throttle returns (hit, retry_after_seconds). When hit==true the caller should
-- reject the request (typically with 429). When hit==false the request is within
-- the window budget and should proceed. retry_after is returned as an integer
-- (>=1) on a hit: the caller serialises it into an HTTP Retry-After header, which
-- is integer-seconds per RFC 7231 — a fractional value floors to 0 ("retry now")
-- and defeats the throttle.
function _M.throttle(normalized_ua)
  if normalized_ua and normalized_ua ~= "" and normalized_ua ~= "-" then
    local wait = native_wait("ua_emerg|" .. normalized_ua, "", LIMIT, WINDOW)
    if wait ~= nil then return wait and true or false, wait or 0 end
  end
  if not _SH then
    -- The dedicated dict is not declared — e.g. a hand-edited live /etc/cfm nginx
    -- conf that didn't pick up the new `lua_shared_dict cfm_ua_throttle` line on
    -- upgrade. Fail OPEN (a missing dict must never black out traffic), but this
    -- silently DISABLES the emergency throttle while `block` rules keep working,
    -- so surface it once per worker rather than no-op quietly.
    if not _dict_missing_warned then
      _dict_missing_warned = true
      ngx.log(ngx.ERR, "[cfm_ua_emergency] shared dict 'cfm_ua_throttle' is not declared — ",
        "UA emergency throttle is DISABLED; add `lua_shared_dict cfm_ua_throttle 4m;` to the nginx http block")
    end
    return false, 0
  end
  if not normalized_ua or normalized_ua == "" or normalized_ua == "-" then
    return false, 0
  end

  local now = ngx.now()
  local win = math.floor(now / WINDOW)
  local key = "ua_emerg|" .. normalized_ua .. "|" .. win

  -- Atomic increments: no lock, no read-modify-write. A fresh window key
  -- starts at 1; its TTL (2x the window) is applied only when the key is
  -- created, so the key ages out on its own once the window has passed — no
  -- scan, no delete, ~2 live keys per UA (current + previous).
  local count, err = shd.incr(_SH, key, 1, WINDOW * 2)
  if not count then
    -- incr failed (shdict full and forcible eviction failed): the counter can't
    -- be maintained. Mirror the internal-error policy — fail-open by default so
    -- a saturated dict can't black out legitimate traffic; operators who would
    -- rather 429 can set fail_closed=true in
    -- /var/lib/cfm/lua/cfm_ua_emergency_config.lua (see top of file). Rate-limit
    -- the log so a saturated dict can't turn into a logging outage.
    if _SH:add("ua_emerg|_incr_fail_logged", true, 60) then
      ngx.log(ngx.ERR, "[cfm_ua_emergency] shdict :incr failed (rate-limited 60s) key=", key,
        " err=", tostring(err), " — throttle may be ineffective")
    end
    if FAIL_CLOSED then
      return true, 1
    end
    return false, 0
  end

  if count > LIMIT then
    -- Over budget for this window. retry_after = whole seconds until the window
    -- rolls (floored to >=1 so the integer Retry-After header stays meaningful).
    local retry = WINDOW - (now - win * WINDOW)
    if retry < 1 then retry = 1 end
    return true, math.ceil(retry)
  end

  return false, 0
end

return _M
