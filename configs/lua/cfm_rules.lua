-- /var/lib/cfm/lua/cfm_rules.lua (CFM-managed canonical location)
-- Dynamic traffic-rules action executor for cfm.lua.
--
-- Current scope:
--   - normalize passthrough rule actions from bridge decision payload
--   - apply throttle side-effects when rule_action == "throttle"

local _M = {}

local shd = require "cfm_shdict" -- counters: never dict:incr(key, n, init) (see cfm_shdict.lua)

local ngx = ngx
local tonumber = tonumber
local tostring = tostring
local math = math
local string = string

local SH = nil
local SH_MISSING_LOGGED = false

local PROFILES = {
  soft_bot = { rate = 2.0, burst = 20 },
  medium_bot = { rate = 1.0, burst = 10 },
  hard_bot = { rate = 0.5, burst = 5 },
}

function _M.init(_cfg)
  SH = ngx.shared.cfm_decisions
  if not SH and not SH_MISSING_LOGGED then
    ngx.log(ngx.ERR, "[cfm_rules] ngx.shared.cfm_decisions is nil; throttling is disabled")
    SH_MISSING_LOGGED = true
  end
end

local function profile_for(name)
  local k = tostring(name or "")
  if k == "" then return PROFILES.soft_bot end
  return PROFILES[k] or PROFILES.soft_bot
end

-- client_key: the per-client counter key for ip (cfm_selfip.count_key: an
-- IPv6 client's /64, docs/edge-ipv6.md "IPv6 /64 grouping"); the address
-- itself when cfm_selfip cannot load (the client key then, cfm_ipkey).
local function client_key(ip)
  local ok, sip = pcall(require, "cfm_selfip")
  if ok and type(sip) == "table" and sip.count_key then return sip.count_key(ip) end
  local ok2, ik = pcall(require, "cfm_ipkey")
  if ok2 and type(ik) == "table" and ik.client then return ik.client(ip) end
  return ip
end


-- NATIVE: cfm-edge counts (cfm_throttle, cfm-edge NATIVE-TABLES.md "The throttles"; cfm_tables.lua throttle):
-- how many seconds to wait, or false. Stage 3: it decides; nil, it did not count (an older cfm-edge, its config
-- without `cfm_throttle on`), and the counters below do.
-- A window there opens with a client's first request, here at every tenth second. A forced unblock clears only
-- the counters below: one of cfm-edge's ends by itself within 10 s.
local tables_ok, edge_tables = pcall(require, "cfm_tables")
local native_wait = tables_ok and type(edge_tables) == "table" and edge_tables.throttle or function() end

-- throttle_hit returns (hit, retry_after). hit==true means reject (429).
--
-- Lock-free fixed-window counter (audit F21): ONE atomic SH:incr per request
-- (a window's first hit also an add, via cfm_shdict),
-- keyed on (profile, host, window, client: an IPv6 client's /64). The
-- previous implementation took a
-- per-(profile,host,ip) spin-lock (SH:add + up to 10x ngx.sleep(1ms)) around a
-- read-modify-write token bucket, and on lock-acquisition TIMEOUT returned a 429
-- regardless of token availability. Under carrier-grade NAT / a shared proxy,
-- many legit users behind one IP contend on that single lock, so lock losers
-- were 429'd with bucket capacity to spare — over-throttling legit bursts. A
-- lock-free counter has no contention to mis-handle: every request is counted
-- atomically, so the cap is exactly LIMIT/window with no false throttles (and no
-- spin-lock churn on the shared cfm_decisions dict).
--
-- LIMIT requests per WINDOW seconds preserves each profile's rate/burst intent:
-- WINDOW = burst/rate, LIMIT = burst (soft_bot 20/10s = 2/s burst 20; medium
-- 10/10s; hard 5/10s). A fixed window can admit up to ~2x LIMIT across a window
-- boundary — acceptable for a coarse bot throttle. (Deliberately NOT changed:
-- keying on the client, an address or an IPv6 /64, still shares one budget
-- across a NAT/proxy's or a /64's users; that is a deeper design question the
-- finding raises separately.)
local function throttle_hit(profileName, host, ip)
  local p = profile_for(profileName)
  -- WINDOW = burst/rate reproduces the profile's long-run rate ONLY while burst is
  -- an integer multiple of rate and rate <= burst (true for all 3 shipped
  -- profiles → 10s). A future profile with rate > burst would collapse to
  -- window=1 and enforce burst/s; compute WINDOW to preserve the rate if that
  -- ever changes.
  local window = math.max(1, math.floor(p.burst / p.rate))
  local limit  = p.burst
  local wait = native_wait("tr|" .. tostring(profileName or "soft_bot") .. "|" .. tostring(host or "-"),
    client_key(tostring(ip or "-")), limit, window)
  if wait ~= nil then return wait and true or false, wait or 0 end
  if not SH then
    -- Intentional degraded mode: fail open and allow requests when cfm_decisions SHM is unavailable.
    return false, 0
  end
  local now = ngx.now()
  local win = math.floor(now / window)
  -- The client is the LAST field on purpose: cfm_purge.purge_ip finds throttle
  -- keys by matching the trailing client on a force-unblock, so the window index
  -- goes BEFORE it. (Format: tr|<profile>|<host>|<window>|<client>; the client
  -- is an IPv6 client's /64, client_key, so rotating the address inside it
  -- does not refill the budget.)
  local key = "tr|" .. tostring(profileName or "soft_bot") .. "|" ..
              tostring(host or "-") .. "|" .. win .. "|" .. client_key(tostring(ip or "-"))

  -- A fresh window key starts at 1; its TTL (2x the window) is applied on
  -- CREATE only, so the key ages out on its own after the window.
  local count, err = shd.incr(SH, key, 1, window * 2)
  if not count then
    -- incr failed (shdict full and forcible eviction failed). Fail OPEN — a
    -- saturated dict must not black out legitimate traffic (matches the SH-missing
    -- policy above) — and rate-limit the log so it can't become a logging outage.
    if SH:add("tr|_incr_fail_logged", true, 60) then
      ngx.log(ngx.ERR, "[cfm_rules] shdict :incr failed (rate-limited 60s) key=", key,
        " err=", tostring(err), " — throttle may be ineffective")
    end
    return false, 0
  end

  if count > limit then
    -- Over budget for this window. retry_after = whole seconds until it rolls
    -- (>=1 so the integer Retry-After header the caller emits stays meaningful).
    local retry = window - (now - win * window)
    if retry < 1 then retry = 1 end
    return true, math.ceil(retry)
  end
  return false, 0
end

-- TOTAL_WINDOW is the fixed window of a throttle_total budget: the cap is
-- rate * TOTAL_WINDOW requests per window (at least 1), so a 0.5 r/s cap is 5
-- per 10 s and a 5 r/s cap 50.
local TOTAL_WINDOW = 10

-- total_hit is throttle_hit for a throttle_total rule: ONE budget for every
-- matching request, per vhost (per == "vhost") or across the node ("node"),
-- keyed on the rule id, never on the client (a bot spread over hundreds of
-- IPs must not get hundreds of budgets). The shared dict is node-wide, so all
-- workers count together. Same lock-free fixed window and fail-open as
-- throttle_hit. Key: trt|<rule id>|<host or *>|<window>; no client in it, so
-- cfm_purge.purge_ip (which matches a trailing client) never touches it.
local function total_hit(rule_id, rate, per, host)
  local limit = math.max(1, math.floor(rate * TOTAL_WINDOW + 0.5))
  local scope = (per == "vhost") and tostring(host or "-") or "*"
  local wait = native_wait("trt|" .. rule_id .. "|" .. scope, "", limit, TOTAL_WINDOW)
  if wait ~= nil then return wait and true or false, wait or 0 end
  if not SH then return false, 0 end
  local now = ngx.now()
  local win = math.floor(now / TOTAL_WINDOW)
  local key = "trt|" .. rule_id .. "|" .. scope .. "|" .. win
  local count, err = shd.incr(SH, key, 1, TOTAL_WINDOW * 2)
  if not count then
    if SH:add("tr|_incr_fail_logged", true, 60) then
      ngx.log(ngx.ERR, "[cfm_rules] shdict :incr failed (rate-limited 60s) key=", key,
        " err=", tostring(err), " — throttle may be ineffective")
    end
    return false, 0
  end
  if count > limit then
    local retry = TOTAL_WINDOW - (now - win * TOTAL_WINDOW)
    if retry < 1 then retry = 1 end
    return true, math.ceil(retry)
  end
  return false, 0
end

-- apply executes rule action side effects and returns normalized result:
--   { action = "allow" | "challenge" | "block" | "throttle", retry_after = number }
function _M.apply(decision, ctx)
  decision = decision or {}
  ctx = ctx or {}

  local action = tostring(decision.rule_action or "allow")
  if action == "allow" or action == "challenge" or action == "block" then
    return { action = action }
  end
  if action ~= "throttle" then
    return { action = "allow" }
  end

  local host = tostring(ctx.host or "-")
  local ip = tostring(ctx.ip or "-")

  -- throttle_total (the daemon sends throttle_rate + throttle_per + rule_id):
  -- one budget for every matching request, never per client. Anything
  -- malformed falls back to the per-client profile throttle below.
  local rate = tonumber(decision.throttle_rate)
  local per = decision.throttle_per
  local rule_id = decision.rule_id
  if rate and rate > 0 and (per == "vhost" or per == "node")
     and type(rule_id) == "string" and rule_id ~= "" then
    local hit, retry_after = total_hit(rule_id, rate, per, host)
    if hit then
      return { action = "throttle", retry_after = retry_after }
    end
    return { action = "allow" }
  end

  local profile = tostring(decision.throttle_profile or ctx.profile or "soft_bot")

  local hit, retry_after = throttle_hit(profile, host, ip)
  if hit then
    return { action = "throttle", retry_after = retry_after }
  end
  return { action = "allow" }
end

return _M
