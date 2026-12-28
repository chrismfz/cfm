-- /var/lib/cfm/lua/cfm_client_deny.lua (CFM-managed canonical location)
--
-- An operator's country / ASN / ip deny (cfm-web's emergency arms), matched at
-- the edge with cfm-edge's own country and ASN (G4 of cfm-edge NATIVE-GEO.md)
-- instead of one question to the daemon per client.
--
--   deny(ip, country, asn)     true: this client is refused. nil: ask the
--                              daemon, as before this module.
--   compare(ip, country, asn, d)  after a decision d: this module's answer
--                              next to the daemon's, counted (the log mode).
--   stats()                    for cfm_native.stats().
--
-- [webdetector] EDGE_CLIENT_DENY says which: enforce (the default), log
-- (deny() is always nil), off. It comes with the list.
--
-- The daemon serves the live denies at GET /nginx/clientdeny
-- (internal/webdetector/client_deny_feed.go). Each worker keeps its own copy
-- and refreshes it out of band every REFRESH_SEC: on its own while a deny is
-- armed (a quiet worker must hear of a disarm too), else when a request comes.
-- An unchanged list is answered in a few bytes. Each entry carries its expiry.
--
-- Every doubt is nil: no list yet, one that was not refreshed (the operator
-- may have disarmed it since), a country or an ASN that is not known
-- while a deny asks for one, an entry within SOON seconds of its expiry. Only
-- a daemon that does not answer, or that restarted and has not read the
-- policies yet ("wait"), leaves the last list in use, up to KEEP_SEC: that is
-- no disarm, and it is when the deny is needed. The list is the worker's own
-- memory: a reload of the edge starts without one.

-- NATIVE: cfm-edge answers this from the daemon's file (cfm-edge NATIVE-TABLES.md, T2). `cfm edge
-- tables on`: shadow, the Lua here decides. `cfm edge tables native on`: cfm-edge decides, this
-- behind it. Off by default. cfm_tables.lua counts where the two differ (edge_health
-- `native-tables`).

local cjson = require "cjson.safe"
local ipkey = require "cfm_ipkey"
local ok_tables, tables = pcall(require, "cfm_tables") -- cfm-edge's own answer, compared (shadow)
if not ok_tables or type(tables) ~= "table" then tables = nil end
local shd   = require "cfm_shdict" -- counters: never dict:incr(key, n, init) (see cfm_shdict.lua)

local _M = {}

local SOCK_PATH     = "/var/run/cfm/cfm_nginx.sock"
local BRIDGE_PATH   = "/nginx/clientdeny"
local TOKEN_HEADER  = "X-CFM-Token"
local IO_TIMEOUT_MS = 500
local REFRESH_SEC   = 5
local OLD_SEC       = 60   -- between two questions to a daemon that has no such feed
local FRESH_SEC     = 15   -- a list confirmed this recently is the daemon's
local KEEP_SEC      = 600
local LOST_SEC      = 10   -- a refresh this late never ran (nginx drops a due timer when too many run)
local SOON          = 2
local SAY           = 30   -- seconds between two "differs" lines of a node
local PREFIX        = "ndeny:"
local COUNTS        = { "agree_deny", "agree_none", "edge_only", "daemon_only", "unsure" }

local _list                -- { mode =, set =, country =, asn =, v4 =, v6 =, n = }
local _ok_at               -- when the daemon last confirmed it
local _tried_at            -- when it was last asked
local _failed = false      -- it did not answer that time
local _wait = false         -- it answered that it has no policies yet
local _run = 0             -- the refresh that counts: the last one started
local _due                 -- a request starts another from here on

-- ── the list ─────────────────────────────────────────────────────────────────

local function v6_key(hex, bits)
  local whole = math.floor(bits / 4)
  local rem = bits % 4
  if rem == 0 then return hex:sub(1, whole) end
  local nib = tonumber(hex:sub(whole + 1, whole + 1), 16)
  return hex:sub(1, whole) .. string.format("%x", nib - nib % 2 ^ (4 - rem))
end

local function v4_key(n, bits) return n - n % 2 ^ (32 - bits) end

local function put(by_bits, bits, key, exp)
  local b
  for i = 1, #by_bits do if by_bits[i].bits == bits then b = by_bits[i] end end
  if not b then
    b = { bits = bits, keys = {} }
    by_bits[#by_bits + 1] = b
  end
  b.keys[key] = exp
end

-- build reads a decoded feed; an entry it cannot read is left out, never
-- widened (the daemon still has it).
local function build(o)
  local l = { mode = o.mode, set = type(o.set) == "string" and o.set or "",
    country = {}, asn = {}, v4 = {}, v6 = {}, n = 0 }
  if l.mode ~= "enforce" and l.mode ~= "log" then l.mode = "off" end
  local function each(t, f)
    if type(t) ~= "table" then return end
    for k, exp in pairs(t) do
      if type(k) == "string" and type(exp) == "number" and f(k, exp) then l.n = l.n + 1 end
    end
  end
  each(o.country, function(k, exp)
    if not k:find("^%u%u$") then return false end
    l.country[k] = exp
    l.has_country = true
    return true
  end)
  each(o.asn, function(k, exp)
    if not k:find("^[1-9]%d*$") then return false end
    l.asn[k] = exp
    l.has_asn = true
    return true
  end)
  each(o.net, function(k, exp)
    local addr, bits = k:match("^([^/]+)/(%d+)$")
    bits = tonumber(bits)
    if not bits then return false end
    local n = ipkey.ipv4_to_uint32(addr)
    if n then
      if bits < 8 or bits > 32 then return false end
      put(l.v4, bits, v4_key(n, bits), exp)
      return true
    end
    local h = ipkey.ipv6_to_hex32(addr)
    if not h or bits < 16 or bits > 128 then return false end
    put(l.v6, bits, v6_key(h, bits), exp)
    return true
  end)
  return l
end

-- ── the refresh ──────────────────────────────────────────────────────────────

local function fetch()
  local bc = require("cfm_bridge_cfg")
  local token = bc.token()
  if not token then return nil, "no bridge token yet" end
  local path = BRIDGE_PATH
  if _list then path = path .. "?set=" .. ngx.escape_uri(_list.set) .. "&mode=" .. _list.mode end
  local s, err = ngx.socket.tcp()
  if not s then return nil, "socket.tcp: " .. (err or "?") end
  s:settimeouts(IO_TIMEOUT_MS, IO_TIMEOUT_MS, IO_TIMEOUT_MS)
  local ok, cerr = s:connect("unix:" .. SOCK_PATH)
  if not ok then s:close(); return nil, "connect: " .. (cerr or "?") end
  local _, werr = s:send("GET " .. path .. " HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n" ..
    TOKEN_HEADER .. ": " .. token .. "\r\n\r\n")
  if werr then s:close(); return nil, "send: " .. werr end
  local status, rerr = s:receive("*l")
  if not status then s:close(); return nil, "recv: " .. (rerr or "?") end
  local code = tonumber(status:match("%s(%d%d%d)%s"))
  if code ~= 200 then s:close(); return nil, "http " .. tostring(code), code end
  local len
  while true do
    local line, lerr = s:receive("*l")
    if not line then s:close(); return nil, "recv: " .. (lerr or "?") end
    if line == "" then break end
    len = tonumber(line:lower():match("^content%-length:%s*(%d+)")) or len
  end
  if not len then s:close(); return nil, "no length" end
  local body, berr = s:receive(len) -- a cut list is no list
  s:close()
  if not body then return nil, "recv body: " .. (berr or "?") end
  return body
end

-- take puts a feed's body in use: true. false: not one. "wait", "none": the
-- daemon does not know yet, with a list to keep and without.
local function take(body)
  local o = cjson.decode(body)
  if type(o) ~= "table" then return false end
  -- a daemon that has not read the policies since its start: none of its
  -- answers is one, and nothing is wrong when there is no list to keep
  if o.wait == true then return _list and _list.n > 0 and "wait" or "none" end
  if o.same ~= true then
    if type(o.mode) ~= "string" then return false end
    _list = build(o)
  elseif not _list then
    return false
  end
  _ok_at = ngx.now()
  return true
end

local refresh

-- start arms a refresh in delay seconds; one armed before it no longer counts.
local function start(delay)
  _run = _run + 1
  local now = ngx.now()
  local ok = ngx.timer.at(delay, refresh, _run)
  _due = ok and now + delay + LOST_SEC or now + 1
end

function refresh(premature, run)
  if premature or run ~= _run then return end
  local ok, body, err, code = pcall(fetch)
  if run ~= _run then return end -- given up for lost meanwhile
  if not ok then body, err = nil, body end
  _tried_at = ngx.now()
  local got = body and take(body)
  _wait = got == "wait" or got == "none"
  if got == "wait" then
    got, err = false, "the daemon has no policies yet"
  elseif got == "none" then
    got, _list, _ok_at = true, nil, nil
  elseif body and not got then
    err = "not a list"
  end
  if not body and code == 404 then
    -- A daemon without the feed: it decides, and nothing is wrong.
    _wait, _list, _ok_at, _failed, _due = false, nil, nil, false, _tried_at + OLD_SEC
    return
  end
  if not got and not _failed then
    ngx.log(ngx.WARN, "[cfm_client_deny] refresh failed: ", tostring(err),
      _list and " (the last list stays, " .. KEEP_SEC .. "s at most)" or " (no list: the daemon decides)")
  end
  _failed = got ~= true
  -- too old to be used, or the clock went back: no list, and no timer for it
  if _failed and _ok_at and (_tried_at - _ok_at > KEEP_SEC or _tried_at < _ok_at - 1) then _list, _ok_at = nil, nil end
  if _list and _list.n > 0 then
    start(REFRESH_SEC)
  else
    _due = _tried_at + REFRESH_SEC
  end
end

-- The list, while it can be trusted; it asks for a new one when due.
local function current()
  local now = ngx.now()
  -- further away than any wait: the clock went back
  if not _due or now >= _due or _due - now > OLD_SEC + LOST_SEC then start(0) end
  if not _list or not _ok_at then return nil end
  local age = now - _ok_at
  if age < -1 then return nil end -- the clock went back
  if age <= FRESH_SEC then return _list end
  if _failed and now - _tried_at <= FRESH_SEC and age <= KEEP_SEC then return _list end
  return nil
end

-- ── the match ────────────────────────────────────────────────────────────────

-- true: live. nil: about to end or just ended. false: none, or over.
local function live(exp, now)
  if not exp then return false end
  if exp == 0 or exp > now + SOON then return true end
  if exp > now - SOON then return nil end
  return false
end

-- match says whether a deny of l covers the client: true, false, or nil when
-- it cannot tell. country: "" unknown; asn: digits, "0" no record, nil
-- unknown, or a function that says so, called only when it is needed.
local function match(l, ip, country, asn, now)
  if l.n == 0 then return false end
  local sure = true
  local function hit(exp)
    local a = live(exp, now)
    if a == nil then sure = false end
    return a
  end
  if type(ip) ~= "string" then return nil end
  if #l.v4 > 0 or #l.v6 > 0 then
    local n, h = ipkey.ipv4_to_uint32(ip), nil
    if not n then
      h = ipkey.ipv6_to_hex32(ip)
      if not h then return nil end
      -- a v4-mapped client is IPv4, as the daemon unmaps it
      if h:sub(1, 24) == "00000000000000000000ffff" then n, h = tonumber(h:sub(25), 16), nil end
    end
    local nets = n and l.v4 or l.v6
    for i = 1, #nets do
      local b = nets[i]
      if hit(b.keys[n and v4_key(n, b.bits) or v6_key(h, b.bits)]) then return true end
    end
  end
  if l.has_country then
    if type(country) == "string" and country ~= "" then
      if hit(l.country[country:upper()]) then return true end
    else
      sure = false -- the daemon has a database of its own to ask
    end
  end
  if l.has_asn then
    if type(asn) == "function" then asn = asn(ip) end
    if asn then
      if hit(l.asn[asn]) then return true end
    else
      sure = false
    end
  end
  if sure then return false end
  return nil
end

local function count(what)
  local d = ngx.shared.cfm_metrics
  if not d then return end
  d:add(PREFIX .. "since", ngx.time())
  shd.incr(d, PREFIX .. what, 1)
end

function _M.deny(ip, country, asn)
  local l = current()
  local v
  if l and l.mode == "enforce" then v = match(l, ip, country, asn, ngx.time()) end
  if tables and not (l and l.mode ~= "enforce") then
    -- (nil, nothing to compare: no list here, or one that cannot tell)
    local n = tables.seen("deny", ip, v and "enforce" or v, country, asn)
    if n ~= nil then -- cfm-edge decides; a no is the daemon's to say, as here
      if n ~= "enforce" then return nil end
      count("denied")
      return true
    end
  end
  if not l or l.mode ~= "enforce" or l.n == 0 then return nil end
  if v == nil then count("unsure") end
  if not v then return nil end
  count("denied")
  return true
end

function _M.compare(ip, country, asn, d)
  local l = current()
  if not l or l.mode ~= "log" or l.set == "" then return end
  -- an answer the edge had cached, or the daemon's of another list
  if type(d) ~= "table" or d._cache or d.policy_set ~= l.set then return end
  local mine = match(l, ip, country, asn, ngx.time())
  if mine == nil then return count("unsure") end
  if tables then tables.seen("deny", ip, mine and "log", country, asn) end
  local theirs = d.policy_deny == true
  if mine == theirs then return count(mine and "agree_deny" or "agree_none") end
  count(mine and "edge_only" or "daemon_only")
  local m = ngx.shared.cfm_metrics
  if m then m:set(PREFIX .. "differ_at", ngx.time()) end
  if m and m:add(PREFIX .. "said", 1, SAY) then
    ngx.log(ngx.WARN, "[cfm_client_deny] kind=client_deny differs ip=", ip, " country=", tostring(country),
      " edge=", mine and "deny" or "-", " daemon=", theirs and "deny" or "-", " set=", l.set,
      " (one line per ", SAY, "s; the daemon decides)")
  end
end

-- list: this worker's; the counters: the node's, since the edge's start.
function _M.stats()
  local out = { mode = _list and _list.mode or nil, set = _list and _list.set or nil, entries = _list and _list.n or 0,
    asn_entries = _list and _list.has_asn or false,
    country_entries = _list and _list.has_country or false, ok_at = _ok_at, failed = _failed, waiting = _wait }
  local d = ngx.shared.cfm_metrics
  if d then
    out.since = tonumber(d:get(PREFIX .. "since"))
    out.differ_at = tonumber(d:get(PREFIX .. "differ_at"))
    out.denied = tonumber(d:get(PREFIX .. "denied")) or 0
    for _, what in ipairs(COUNTS) do out[what] = tonumber(d:get(PREFIX .. what)) or 0 end
  end
  return out
end

_M._build, _M._match, _M._refresh = build, match, refresh -- tests

return _M
