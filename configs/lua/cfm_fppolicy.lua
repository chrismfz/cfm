-- cfm_fppolicy.lua — does an armed client deny cover a cleared client?
--
-- cfm.lua Step 2b asks here when the edge's own match (cfm_tables.lua deny) does
-- not refuse the client. The fingerprint policies this module looked up too are
-- cfm-edge's own answer now (cfm_tables.lua fp; edge-native/0007-edge-lists).

local cjson = require "cjson.safe"
local shd = require "cfm_shdict" -- counters: never dict:incr(key, n, init) (see cfm_shdict.lua)

local M = {}

-- Cache TTLs. The daemon sends its own; these are for its absence and for errors.
local DEFAULT_TTL = 30
local MISS_TTL    = 30  -- "no policy" answers — the common case, cache it too
local ERR_TTL     = 10  -- RPC failure — retry soon, but never per-request
-- ── Client deny at the clearance fast path (cfm.lua Step 2b) ──────────────
--
-- A deny armed on an address / CIDR, a country or an ASN (cfm-web's
-- emergency lever) is enforced by the daemon on the decision path, which a
-- client holding a clearance cookie never reaches: without this, a farm that
-- had already solved kept passing until its cookie expired. The daemon
-- answers GET /nginx/ippolicy?ip= with the client's action ("deny" or "")
-- and with whether ANY client deny is armed at all. While none is, that is
-- cached node-wide (ippn|) for the answer's ttl and no client is asked, so a
-- node with nothing armed pays one RPC per ttl. While one is, each cleared
-- client is asked once per ttl (ipp|<ip>), under its own per-second budget
-- (over it, fail open: the cookie is honoured, as before this step). A deny
-- answer is kept IP_DENY_TTL, longer than a no-action one, so a farm of
-- many cleared addresses is denied progressively and stays denied instead
-- of being re-asked against the budget every ttl; a disarm reaches an
-- already denied cleared client up to IP_DENY_TTL late (the decision path,
-- uncleared clients, follows at once).
-- Fail-open on every error, like the fingerprint lookup.
local IP_RPC_BUDGET = 200
local IP_DENY_TTL = 120

-- lookup_ip answers "deny" or "" for a cleared client.
--   deps.ip       the client address
--   deps.host     the request host (the daemon applies its host bypass)
--   deps.country  the edge's ISO-2 for the client, if any
--   deps.asn_arg  function(ip): "&asn=…&asnb=…&asnd=1" where cfm-edge's own ASN
--                 decides (cfm_native.asn_first), else ""; may be nil
--   deps.sh       the shared dict (nil degrades to per-request RPC)
--   deps.rpc  function(path) -> body|nil, err
function M.lookup_ip(deps)
  local ip = deps and deps.ip
  if type(ip) ~= "string" or ip == "" then return "" end
  local sh = deps.sh
  if sh then
    if sh:get("ippn|") then return "" end -- nothing armed node-wide
    local cached = sh:get("ipp|" .. ip .. "|" .. (deps.host or ""))
    if cached then return cached == "deny" and "deny" or "" end
    local n = shd.incr(sh, "ipp|rpc_budget", 1, 1)
    if n and n > IP_RPC_BUDGET then return "" end
  end
  local path = "/nginx/ippolicy?ip=" .. ngx.escape_uri(ip)
  if type(deps.host) == "string" and deps.host ~= "" then
    path = path .. "&host=" .. ngx.escape_uri(deps.host)
  end
  if type(deps.country) == "string" and deps.country ~= "" then
    path = path .. "&country=" .. ngx.escape_uri(deps.country)
  end
  if deps.asn_arg then
    local ok, arg = pcall(deps.asn_arg, ip)
    if ok and type(arg) == "string" then path = path .. arg end
  end
  local ck = "ipp|" .. ip .. "|" .. (deps.host or "")
  local body, rerr = deps.rpc(path)
  local obj = body and cjson.decode(body)
  if type(obj) ~= "table" then
    if sh then
      if type(rerr) == "string" and rerr:find("^http 404") then
        -- A daemon older than this Lua has no /nginx/ippolicy: it can arm no
        -- client deny, so "nothing armed" for the whole node, not one RPC
        -- per cleared client every ERR_TTL until it is upgraded.
        sh:set("ippn|", 1, MISS_TTL)
      else
        sh:set(ck, "-", ERR_TTL)
      end
    end
    return ""
  end
  local ttl = tonumber(obj.ttl) or DEFAULT_TTL
  if ttl <= 0 then ttl = DEFAULT_TTL end -- exptime 0 = never expire
  local action = obj.action == "deny" and "deny" or ""
  if sh then
    if obj.armed == false then
      sh:set("ippn|", 1, math.min(ttl, MISS_TTL))
    else
      if action == "deny" then
        sh:set(ck, "deny", math.max(ttl, IP_DENY_TTL))
      else
        sh:set(ck, "-", ttl)
      end
    end
  end
  return action
end

return M
