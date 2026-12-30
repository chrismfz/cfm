-- cfm_selfip: the self-origin / IGNORE_NETS bypass predicate, shared by the web
-- edge (cfm.lua) and the panel edge (cfm_panel.lua) so the two can never drift.
--
-- is_self_origin(ip) answers "should CFM leave this client entirely alone?" and
-- is true for:
--   * loopback / IPv4 link-local (127/8, ::1, 169.254/16),
--   * the server's own public IPs — /var/lib/cfm/lua/cfm_self_ips.lua, written
--     by Go (firewall/selfip), and
--   * [global] IGNORE_IPS / IGNORE_NETS from cfm.cfg (IPv4 and IPv6 CIDRs) — /var/lib/cfm/lua/
--     cfm_ignore_nets.lua, written by Go (detectors.IPIgnore.WriteLuaCache),
--     so the Lua self-bypass honours the SAME allowlist as the challenge-engine
--     bypass predicate (an operator-ignored network bypasses the whole CFM
--     stack, not just the challenge step).
--
-- Both caches live in cfm_filecache (require'd module state) with a ~30s TTL so
-- config edits propagate without an nginx reload. The old in-file caches in
-- cfm.lua re-initialised their `expires_at = 0` on every request (the
-- access_by_lua_file re-execution PITFALL), so the intended TTL was a permanent
-- miss and both files were loadfile()'d + re-parsed on every single request;
-- routing through cfm_filecache fixes that here for both edges at once.

-- NATIVE: these questions (left alone, the counter's key, a trusted proxy) and cfm_ipkey.lua's go to cfm-edge,
-- which answers from the daemon's edge tables (cfm-edge NATIVE-TABLES.md, "The addresses left alone"; Go:
-- internal/edgealone). Stage 2: this Lua decides, and compares each answer with cfm-edge's (compare() below;
-- edge_health `native-tables`).

local fc = require("cfm_filecache")
local ipkey = require("cfm_ipkey")

local lower = string.lower

local _SELF_IPS_FILE = "/var/lib/cfm/lua/cfm_self_ips.lua"
local _SELF_IPS_TTL_SEC = tonumber(os.getenv("CFM_SELF_IPS_TTL_SEC") or "30")
local _IGNORE_NETS_FILE = "/var/lib/cfm/lua/cfm_ignore_nets.lua"

local function normalize_ip(raw)
  local ip = tostring(raw or "")
  if ip == "" then return "" end
  if ip:sub(1, 1) == "[" and ip:sub(-1) == "]" then
    ip = ip:sub(2, -2)
  end
  return lower(ip)
end

-- is_v6_linklocal: fe80::/10 (first hextet fe80..febf). NEVER self: once the
-- edge listens on IPv6 (docs/edge-ipv6.md), a host on the same L2 segment (a
-- provider VLAN) can connect to the node's global address from any fe80::
-- address it likes, and a self bypass (cfm.lua Step 0a) skips the WAF and the
-- challenge. The node's own requests come from ::1 or its global addresses.
-- (Go's self-IP set, cfm_self_ips.lua, can list the node's own fe80::
-- addresses: refused too, and so is an IGNORE_NETS entry covering fe80::/10,
-- by design: checked first.)
local function is_v6_linklocal(ip)
  return ip:match("^fe[89ab]%x:") ~= nil
end

-- is_loopback_or_linklocal: loopback (127/8, ::1) and IPv4 link-local
-- (169.254/16, not routable to the edge). IPv6 link-local is NOT included (see
-- is_v6_linklocal).
local function is_loopback_or_linklocal(ip)
  ip = normalize_ip(ip)
  if ip == "" then return false end
  local b2 = tonumber(ip:match("^169%.(%d+)%."))
  if ip == "::1" then return true end
  if ip:sub(1, 4) == "127." then return true end
  if b2 and b2 == 254 then return true end
  return false
end

local function load_self_ip_cache()
  local map = fc.get(_SELF_IPS_FILE, {
    ttl = _SELF_IPS_TTL_SEC,
    transform = function(val)
      if type(val) ~= "table" then error("non-table value") end
      if type(val.ips) ~= "table" then error("missing ips table") end
      local m = {}
      for k, v in pairs(val.ips) do
        if v then
          local nk = normalize_ip(k)
          if nk ~= "" then m[nk] = true end
        end
      end
      return m
    end,
  })
  return map or {}
end

-- Short TTL applied when the cache file is missing/broken on disk. The Go
-- side writes /var/lib/cfm/lua/cfm_ignore_nets.lua on engine startup and on
-- every config reload, but on a freshly-booted host there's a window
-- where the file doesn't exist yet. Falling all the way back to the
-- 30s SELF_IPS_TTL during that window means IGNORE_NETS is silently
-- ignored for the first half-minute. Re-poll every 2s instead.
local _IGNORE_NETS_MISSING_TTL_SEC = 2

local _EMPTY_IGNORE = { ips = {}, v4_ranges = {}, v6_ranges = {} }

local function load_ignore_cache()
  local cache = fc.get(_IGNORE_NETS_FILE, {
    ttl = _SELF_IPS_TTL_SEC,
    missing_ttl = _IGNORE_NETS_MISSING_TTL_SEC,
    transform = function(val)
      if type(val) ~= "table" then error("non-table value") end
      local ips, v4_ranges, v6_ranges = {}, {}, {}
      if type(val.ips) == "table" then
        for k, v in pairs(val.ips) do
          if v then
            local nk = normalize_ip(k)
            if nk ~= "" then ips[nk] = true end
          end
        end
      end
      if type(val.v4_ranges) == "table" then
        for i = 1, #val.v4_ranges do
          local r = val.v4_ranges[i]
          if type(r) == "table" and type(r[1]) == "number" and type(r[2]) == "number" then
            v4_ranges[#v4_ranges + 1] = { r[1], r[2] }
          end
        end
      end
      -- { "<32 hex digits>", prefix } per IPv6 CIDR (Go: IPIgnore.WriteLuaCache).
      -- An entry that is not exactly that shape is dropped, never widened.
      if type(val.v6_ranges) == "table" then
        for i = 1, #val.v6_ranges do
          local r = val.v6_ranges[i]
          if type(r) == "table" and type(r[1]) == "string" and type(r[2]) == "number"
             and #r[1] == 32 and not r[1]:find("[^0-9a-f]")
             and r[2] >= 0 and r[2] <= 128 and r[2] == math.floor(r[2]) then
            v6_ranges[#v6_ranges + 1] = { r[1], r[2] }
          end
        end
      end
      return { ips = ips, v4_ranges = v4_ranges, v6_ranges = v6_ranges }
    end,
  })
  return cache or _EMPTY_IGNORE
end

-- The address parsers live in cfm_ipkey (one copy, shared with the client key).
local ipv4_to_uint32 = ipkey.ipv4_to_uint32
local ipv6_to_hex32 = ipkey.ipv6_to_hex32

-- hex32_in_prefix: do the first `bits` bits of hex32 equal those of net_hex?
-- Whole nibbles compare as a string prefix; a trailing partial nibble compares
-- its top (bits % 4) bits numerically.
local function hex32_in_prefix(hex32, net_hex, bits)
  local whole = math.floor(bits / 4)
  if whole > 0 and hex32:sub(1, whole) ~= net_hex:sub(1, whole) then return false end
  local rem = bits % 4
  if rem == 0 then return true end
  local shift = 2 ^ (4 - rem)
  local a = tonumber(hex32:sub(whole + 1, whole + 1), 16)
  local b = tonumber(net_hex:sub(whole + 1, whole + 1), 16)
  return math.floor(a / shift) == math.floor(b / shift)
end

local function is_in_ignore_nets(ip)
  local cache = load_ignore_cache()
  if cache.ips[ip] then return true end
  local n = ipv4_to_uint32(ip)
  if n then
    local ranges = cache.v4_ranges
    for i = 1, #ranges do
      if n >= ranges[i][1] and n <= ranges[i][2] then return true end
    end
    return false
  end
  local ranges6 = cache.v6_ranges
  if ranges6 and #ranges6 > 0 then
    local h = ipv6_to_hex32(ip)
    -- A v4-mapped address (::ffff:a.b.c.d) is an IPv4 client to Go: its
    -- IPNet.Contains never matches it against an IPv6 network, so neither
    -- does the edge (a ::/0 entry must not swallow every IPv4-mapped client).
    if h and h:sub(1, 24) ~= "00000000000000000000ffff" then
      for i = 1, #ranges6 do
        if hex32_in_prefix(h, ranges6[i][1], ranges6[i][2]) then return true end
      end
    end
  end
  return false
end

local is_self_origin = function(ip)
  local nip = normalize_ip(ip)
  if nip == "" then return false end
  if is_v6_linklocal(nip) then return false end
  if is_loopback_or_linklocal(nip) then return true end
  local map = load_self_ip_cache()
  if map[nip] == true then return true end
  if is_in_ignore_nets(nip) then return true end
  return false
end

-- net64s: the /64s (first 16 hex digits) the IPv6 addresses keyed in tbl
-- (an address -> true map: the self IPs, IGNORE_IPS) fall in, worked out once
-- per table: cfm_filecache hands back the same table until it reloads the
-- file, so a reload makes a new entry and the old one is collected. fe80::/10
-- addresses are left out (they never fall in a grouped /64).
local _net64s = setmetatable({}, { __mode = "k" })
local function net64s(tbl)
  local s = _net64s[tbl]
  if s then return s end
  s = {}
  for a in pairs(tbl) do
    local h = ipv6_to_hex32(a)
    if h and not h:match("^fe[89ab]") then s[h:sub(1, 16)] = true end
  end
  _net64s[tbl] = s
  return s
end

-- slash64_guarded: does the IPv6 /64 whose first 16 hex digits are net64
-- hold this node's own address or an IGNORE_IPS / IGNORE_NETS entry?
local function slash64_guarded(net64)
  if net64s(load_self_ip_cache())[net64] then return true end
  local cache = load_ignore_cache()
  if net64s(cache.ips)[net64] then return true end
  local lo = net64 .. "0000000000000000"
  for i = 1, #cache.v6_ranges do
    local r = cache.v6_ranges[i]
    if r[2] <= 64 then
      if hex32_in_prefix(lo, r[1], r[2]) then return true end -- it covers the /64
    elseif r[1]:sub(1, 16) == net64 then
      return true -- it lies inside the /64
    end
  end
  return false
end

-- count_key is the key a per-client edge counter or rate limit uses for ip:
-- an IPv6 client's /64 (cfm_ipkey.client), except the address when the /64
-- holds this node's own address or an IGNORE_IPS / IGNORE_NETS entry: as the
-- daemon's firewall.CountKey does, a /64 an automatic ban would not take
-- counts per address. (The daemon's other guards, its gateway, the nft allow
-- sets and the trusted proxies, are not on the edge; the counters keyed here
-- end in a challenge, a 429 or a WAF hit, and the ban that may follow
-- applies the daemon's own.) Never an allow, an exact match, a clearance
-- binding or a log line: those take the address.
local count_key = function(ip)
  if type(ip) ~= "string" then return ip end
  local k = ipkey.client(ip)
  if not k:find("/", 1, true) then return k end
  local h = ipv6_to_hex32(ip)
  if h and slash64_guarded(h:sub(1, 16)) then return ip end
  return k
end

-- ── Trusted proxies (Cloudflare) ─────────────────────────────────────────
-- is_trusted_proxy(ip): is ip inside a range of the edge's own trusted-proxy
-- list, /etc/cfm-edge/trusted_proxies.conf (the `set_real_ip_from` lines the
-- realip module reads: Cloudflare's published ranges, written by `make
-- release`)? Read from that file, never a second list. true / false, or nil
-- when the file cannot be read or holds no range (unknown: a caller must not
-- read it as "not a proxy" for a decision; WAF rule 337 just stays silent).
-- The realip module tells only half of it: it rewrites the client only when
-- the peer sent CF-Connecting-IP, so a Cloudflare peer with no such header
-- (a Worker's subrequest) looks like a direct client; this answers the rest.
local _TRUSTED_PROXIES_FILE = "/etc/cfm-edge/trusted_proxies.conf"
local _TRUSTED_TTL_SEC = 60
local _TRUSTED_MISSING_TTL_SEC = 10
local _TRUSTED_MAX_LINES = 4096
local _trusted = { expires_at = 0, v4 = nil, v6 = nil, ip = nil, is = nil }

local function now_sec()
  if ngx and ngx.now then return ngx.now() end
  return os.time()
end

-- parse_trusted_proxies: the `set_real_ip_from <cidr>;` lines of the conf
-- text as { v4 = { {lo, hi}, … }, v6 = { {hex32, bits}, … } }. A line that is
-- not exactly that shape (a hostname, `unix:`, a bad prefix) is skipped,
-- never widened.
local function parse_trusted_proxies(text)
  local v4, v6 = {}, {}
  local n = 0
  for line in tostring(text or ""):gmatch("[^\n]+") do
    n = n + 1
    if n > _TRUSTED_MAX_LINES then break end
    local cidr = line:match("^%s*set_real_ip_from%s+([%x%.:/]+)%s*;")
    if cidr then
      local addr, bits = cidr:match("^([^/]+)/(%d+)$")
      if not addr then addr = cidr end
      bits = tonumber(bits)
      local a4 = ipv4_to_uint32(addr)
      if a4 then
        bits = bits or 32
        if bits >= 0 and bits <= 32 then
          local size = 2 ^ (32 - bits)
          local lo = a4 - (a4 % size)
          v4[#v4 + 1] = { lo, lo + size - 1 }
        end
      else
        local h = ipv6_to_hex32(lower(addr))
        bits = bits or 128
        if h and bits >= 0 and bits <= 128 then v6[#v6 + 1] = { h, bits } end
      end
    end
  end
  return v4, v6
end

local function load_trusted_proxies()
  local now = now_sec()
  if now < _trusted.expires_at then return _trusted.v4, _trusted.v6 end
  local v4, v6
  local f = io.open(_TRUSTED_PROXIES_FILE, "r")
  if f then
    local text = f:read(256 * 1024)
    f:close()
    v4, v6 = parse_trusted_proxies(text)
    if #v4 == 0 and #v6 == 0 then v4, v6 = nil, nil end
  end
  _trusted.v4, _trusted.v6, _trusted.ip = v4, v6, nil
  _trusted.expires_at = now + (v4 and _TRUSTED_TTL_SEC or _TRUSTED_MISSING_TTL_SEC)
  return v4, v6
end

local function in_trusted_proxies(ip, v4, v6)
  local nip = normalize_ip(ip)
  if nip == "" then return false end
  local n = ipv4_to_uint32(nip)
  if n then
    for i = 1, #v4 do
      if n >= v4[i][1] and n <= v4[i][2] then return true end
    end
    return false
  end
  local h = ipv6_to_hex32(nip)
  if not h then return false end
  -- A v4-mapped address is an IPv4 client (as is_in_ignore_nets).
  if h:sub(1, 24) == "00000000000000000000ffff" then return false end
  for i = 1, #v6 do
    if hex32_in_prefix(h, v6[i][1], v6[i][2]) then return true end
  end
  return false
end

-- The last address asked about keeps its answer: a request asks twice (rule 337 and what
-- the native WAF engine is told, cfm_waf_native_request.lua).
local is_trusted_proxy = function(ip)
  if normalize_ip(ip) == "" then return false end
  local v4, v6 = load_trusted_proxies()
  if not v4 then return nil end
  if _trusted.ip ~= ip then _trusted.ip, _trusted.is = ip, in_trusted_proxies(ip, v4, v6) end
  return _trusted.is
end

-- For tests: point the trusted-proxy reader at another file and drop its cache.
local function set_trusted_proxies_file_for_test(path)
  _TRUSTED_PROXIES_FILE = path
  _trusted.expires_at = 0
end

-- ── cfm-edge's answers next to these ─────────────────────────────────────
-- This worker reads the Lua files every 30 s and the trusted proxies every 60, cfm-edge its file every second (the
-- daemon the proxies every 2 minutes),
-- so for a while after a change the two may differ. Every difference is counted: as `differ` when this worker has had
-- one of its kind for LASTS seconds, with no GAP between two, whatever the addresses; as `once` before that. The
-- error log has an address of each, a line a minute.
-- An IPv4 client written as IPv6 is left out: to cfm-edge, as to the daemon, it is that IPv4 client.
local LASTS, GAP, BATCH, PREFIX = 180, 400, 64, "naddr:"
local _from, _last, _agree = {}, {}, 0 -- by kind: when its differences began, and the last one
local ok_t, tables = pcall(require, "cfm_tables")
if not ok_t or type(tables) ~= "table" or not tables.addr then tables = nil end
local shd = require "cfm_shdict" -- counters: never dict:incr(key, n, init) (see cfm_shdict.lua)

local function compared(kind, ip, mine, native)
  if native == nil or mine == nil or type(ip) ~= "string" or ip:find("^::[fF][fF][fF][fF]:") then return end
  local d = ngx and ngx.shared and ngx.shared.cfm_metrics
  if not d then return end
  if mine == native then
    _agree = _agree + 1
    if _agree >= BATCH then
      d:add(PREFIX .. "since", ngx.time())
      shd.incr(d, PREFIX .. "agree", _agree)
      _agree = 0
    end
    return
  end
  local now = ngx.time()
  if not _last[kind] or now - _last[kind] > GAP then _from[kind] = now end
  _last[kind] = now
  local what = now - _from[kind] >= LASTS and "differ" or "once"
  d:add(PREFIX .. "since", now)
  shd.incr(d, PREFIX .. what, 1)
  if what == "differ" then d:set(PREFIX .. "differ_at", now) end
  if d:add(PREFIX .. "said:" .. kind .. what, 1, 60) then
    ngx.log(ngx.WARN, "[cfm_selfip] cfm-edge answers otherwise (", what, "): ", kind, "ip=", ip, " lua=", tostring(mine),
      " native=", tostring(native), " (one line a minute)")
  end
end

local function with(kind, f, ask)
  if not tables then return f end
  return function(ip)
    local mine = f(ip)
    pcall(compared, kind, ip, mine, ask(ip)) -- (cfm_tables.lua never raises)
    return mine
  end
end
is_self_origin = with("alone ", is_self_origin, function(ip) return (tables.addr(ip)) end)
is_trusted_proxy = with("proxy ", is_trusted_proxy, function(ip) return select(2, tables.addr(ip)) end)
count_key = with("count ", count_key, function(ip) return tables.client(ip, true) end)

local function native_stats()
  local d = ngx.shared.cfm_metrics
  if not d then return nil end
  local out = {}
  for _, k in ipairs({ "since", "agree", "once", "differ", "differ_at" }) do out[k] = tonumber(d:get(PREFIX .. k)) or 0 end
  return out
end

return {
  native_stats           = native_stats, -- cfm_native.stats()
  count_key              = count_key,
  normalize_ip           = normalize_ip,
  is_loopback_or_linklocal = is_loopback_or_linklocal,
  is_self_origin         = is_self_origin,
  ipv6_to_hex32          = ipv6_to_hex32,
  is_trusted_proxy       = is_trusted_proxy,
  parse_trusted_proxies  = parse_trusted_proxies,
  set_trusted_proxies_file_for_test = set_trusted_proxies_file_for_test,
}
