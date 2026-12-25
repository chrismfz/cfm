-- Tests for sslcollector.lua's age-forced /dumpall (maybe_force_dumpall).
--
-- Every worker re-fetched and re-parsed the whole list once an hour even when
-- the daemon's version had not moved (rigel, 2026-11-23: a full replace every
-- ten minutes across six workers; cfm docs/ROADMAP.md §9d). The version is a
-- hash of every pair's fingerprint, mtimes and name mapping, so the same
-- version is the same store. Now a worker skips the hourly fetch only when:
--   * its last ingest REPLACED the store with every pair of a complete
--     payload (a merge, an incomplete payload or a held shrink still forces:
--     the same version can later come complete, and a lasting shrink is taken
--     that way);
--   * /stats confirmed that same version within STATS_FRESH_SECS;
--   * and the store is under 24 h old (the safety net).

-- ── Mocks ────────────────────────────────────────────────────────────────────
local requests = {}
local stats_version = "v1"
local stats_ok = true
-- The /dumpall answer: its version, whether it says complete, and a host
-- whose cert does not parse (a pair kept back).
local dump = { version = "v1", complete = true, bad_host = nil }

package.loaded["ngx.ssl"] = {
  server_name = function() return "" end,
  parse_pem_cert = function(pem)
    if pem == "BAD" then return nil, "bad cert" end
    return {}
  end,
  parse_pem_priv_key = function() return {} end,
  clear_certs = function() return true end,
  set_cert = function() return true end,
  set_priv_key = function() return true end,
}
package.loaded["resty.http"] = {
  new = function()
    local c = {}
    function c:set_timeout() end
    function c:connect() return true end
    function c:request(req)
      requests[#requests + 1] = req.path
      if req.path == "/stats" then
        if not stats_ok then return { status = 500, read_body = function() return "" end } end
        return { status = 200, read_body = function() return "STATS:" .. stats_version end }
      end
      return { status = 200, read_body = function() return ("DUMPALL:"):rep(40) end }
    end
    function c:close() end
    return c
  end,
}
package.loaded["cjson.safe"] = {
  encode = function() return "{}" end,
  decode = function(s)
    local v = type(s) == "string" and s:match("^STATS:(.*)$")
    if v then return { version = v } end
    if type(s) == "string" and s:match("^DUMPALL:") then
      local exact = {
        { host = "a.example", cert_pem = "C", key_pem = "K" },
        { host = "b.example", cert_pem = "C", key_pem = "K" },
        { host = "c.example", cert_pem = "C", key_pem = "K" },
      }
      if dump.bad_host then
        exact[#exact + 1] = { host = dump.bad_host, cert_pem = "BAD", key_pem = "K" }
      end
      return { version = dump.version, complete = dump.complete, wild = {}, exact = exact }
    end
    return nil
  end,
}

local dict_data = {}
local dict_ttl = {}
local dict = {
  get = function(_, k) return dict_data[k] end,
  set = function(_, k, v, ttl) dict_data[k] = v; dict_ttl[k] = ttl; return true end,
  add = function(_, k, v)
    if dict_data[k] ~= nil then return false, "exists" end
    dict_data[k] = v; return true
  end,
  delete = function(_, k) dict_data[k] = nil end,
}

local clock = 100000
local timers = {}
_G.ngx = {
  shared = { sslcache = dict },
  log = function() end,
  now = function() return clock end,
  time = function() return clock end,
  WARN = 1, ERR = 2, INFO = 3, DEBUG = 4, NOTICE = 5,
  timer = {
    at = function(delay, fn) timers[#timers + 1] = { delay = delay, fn = fn }; return true end,
    every = function() return true end,
  },
  worker = { id = function() return 0 end, count = function() return 6 end, pid = function() return 1 end, exiting = function() return false end },
  config = { subsystem = "http" },
  re = { match = function() return nil end },
}

local _real_loadfile = loadfile
_G.loadfile = function(path)
  if path == "/var/lib/cfm/lua/cfm_token.lua" then
    return function() return string.rep("a", 48) end
  end
  return _real_loadfile(path)
end
package.path = "configs/lua/?.lua;" .. package.path
local M = require("sslcollector")
_G.loadfile = _real_loadfile

local fails = 0
local function check(cond, msg)
  if cond then return end
  fails = fails + 1
  io.stderr:write("FAIL: " .. msg .. "\n")
end

local function upvalue(fn, want)
  local i = 1
  while true do
    local name, val = debug.getupvalue(fn, i)
    if not name then return nil end
    if name == want then return val end
    i = i + 1
  end
end

local poll_stats = upvalue(upvalue(M.start_background, "start_store"), "poll_stats")
local do_dumpall = upvalue(upvalue(M.start_background, "start_store"), "do_dumpall")
check(poll_stats ~= nil and do_dumpall ~= nil, "found poll_stats and do_dumpall")
if not (poll_stats and do_dumpall) then os.exit(1) end

local function count(path)
  local n = 0
  for _, p in ipairs(requests) do if p == path then n = n + 1 end end
  return n
end

-- Take a fresh payload (a startup-style forced fetch), then poll once so
-- /stats confirms its version. Clears the cross-worker throttle and any
-- version fetch the poll scheduled (this test is about the forced path).
local function take(d)
  dump.version, dump.complete, dump.bad_host = d.version, d.complete, d.bad_host
  stats_version, stats_ok = d.version, true
  dict_data["lock:dumpall"] = nil
  dict_data["meta:last_dumpall_attempt_at"] = nil
  do_dumpall(true)
  timers = {}
end

-- One poll at time t: returns how many /dumpall it made.
local function poll_at(t)
  clock = t
  dict_data["lock:dumpall"] = nil
  dict_data["meta:last_dumpall_attempt_at"] = nil -- the throttle is not under test
  local before = count("/dumpall")
  poll_stats(false)
  timers = {}
  return count("/dumpall") - before
end

local T0 = 100000

-- 1. A complete payload taken whole, /stats still reports its version: the
--    hourly fetch is skipped, up to the 24 h safety net.
clock = T0
take({ version = "v1", complete = true })
check(poll_at(T0 + 10) == 0, "fresh store: no forced fetch")
check(poll_at(T0 + 2 * 3600) == 0, "2 h, same version, taken whole: no forced fetch")
check(poll_at(T0 + 23 * 3600) == 0, "23 h, same version: still none")
check(poll_at(T0 + 24 * 3600 + 60) == 1, "past 24 h: the safety net forces a fetch")
-- That fetch refreshed the store: the hour starts again.
check(poll_at(T0 + 26 * 3600) == 0, "after the safety-net fetch: none again for the same version")

-- 2. The last ingest was a MERGE (an incomplete payload): the hourly fetch
--    stays (the same version can come complete later).
clock = T0 + 30 * 3600
take({ version = "v2", complete = false })
check(poll_at(clock + 3601) == 1, "incomplete payload merged: forced after 1 h")

-- 3. A complete payload with a pair that did not parse (kept back): not held
--    whole, so the hourly fetch stays.
clock = T0 + 40 * 3600
take({ version = "v3", complete = true, bad_host = "bad.example" })
check(poll_at(clock + 3601) == 1, "a pair kept back: forced after 1 h")

-- 4. /stats has not confirmed the version lately (failing): forced as before.
clock = T0 + 50 * 3600
take({ version = "v4", complete = true })
check(poll_at(clock + 10) == 0, "taken whole and confirmed: none")
stats_ok = false
check(poll_at(clock + 3601) == 1, "/stats failing past the fresh window: forced after 1 h")
stats_ok = true

-- 5. /stats reports another version: the forced path does not stand in for
--    the version path, it just does not skip (the store is not the current one).
clock = T0 + 60 * 3600
take({ version = "v5", complete = true })
stats_version = "v6"
-- Keep the version-triggered fetch out of the count: it is scheduled on a
-- timer, which poll_at drops; only an inline forced fetch counts.
check(poll_at(clock + 3601) == 1, "daemon on another version: forced after 1 h as before")

-- 6. The worker-local state is what decides: a shared meta:version that
--    matches does not make a merged worker skip.
clock = T0 + 70 * 3600
take({ version = "v7", complete = false })
dict_data["meta:version"] = "v7"
check(poll_at(clock + 3601) == 1, "merged worker with a matching shared version: still forced")

-- 7. The status keys an ingest writes outlive the 24 h safety net: with a TTL
--    equal to it, a node whose version stood still read "not ready" between
--    the keys expiring and the first worker's forced ingest.
for _, k in ipairs({ "meta:ready", "meta:version", "meta:last_dumpall_src" }) do
  local ttl = dict_ttl[k]
  check(ttl ~= nil and (ttl == 0 or ttl > 24 * 3600),
        k .. " TTL outlives the 24 h safety net (got " .. tostring(ttl) .. ")")
end

if fails > 0 then
  io.stderr:write(fails .. " failure(s)\n")
  os.exit(1)
end
print("sslcollector_force_refresh_test: ok")
