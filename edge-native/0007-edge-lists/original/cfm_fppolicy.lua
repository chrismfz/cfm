-- cfm_fppolicy.lua — edge-local lookup of fleet-armed fingerprint policies
-- (docs/challenge.md, E3, node slice; central store: cfm-web fingerprint_policies).
--
-- WHAT THIS DOES
--
-- cfm-web lets an operator arm a per-fingerprint action (deny / challenge /
-- challenge_v2); the daemon pulls the armed list and answers per-fingerprint
-- lookups on the bridge socket (GET /nginx/fppolicy). This module asks that
-- question ONCE per distinct fingerprint per cache window and caches the
-- answer in the shared dict, so the per-request cost on the hot path is one
-- dict get.
--
-- WHY THE DAEMON ANSWERS INSTEAD OF MATCHING HERE
--
-- The policy list is keyed by the 8-hex fingerprint id, which is a sha256 of
-- the normalised handshake tuple computed by internal/tlsfp — the ONLY home of
-- that hash (repo rule: never keep a second copy that can drift). Porting the
-- hash to Lua would create exactly that second copy, so the edge sends the RAW
-- tuple (cfm_tlsfp.value()) and the daemon maps it to id + action.
--
-- WHY THE CACHE KEY STRIPS GREASE
--
-- Chrome-class stacks insert a RANDOM GREASE value into the offered ciphers
-- and curves on every connection (RFC 8701), and nginx renders it as 0x?a?a.
-- Keying the cache on the raw tuple would therefore miss on nearly every
-- request from the busiest real browsers and pay the RPC each time. The key
-- built here mirrors the daemon's id INPUT (version|proto|ciphers|curves|alpn,
-- GREASE-stripped) — but it is ONLY a cache key: if this normalisation ever
-- drifted from Go's, the cost is extra cache misses (more RPCs), never a wrong
-- verdict, because the daemon always parses the raw tuple itself.
--
-- FAIL-OPEN BY CONSTRUCTION: no fingerprint (plain HTTP), RPC error, daemon
-- down, dict full — every failure path answers "" (no action). The one
-- exception is a spent RPC budget for a fingerprint that was ARMED when last
-- asked: it keeps that answer (the armed reserve, see STALE_TTL). A short
-- negative cache (ERR_TTL) bounds retry pressure during a daemon outage, and
-- the decision circuit breaker PROTECTS this kind too (a tripped breaker
-- fails the lookup fast instead of paying decision_timeout_ms per uncached
-- fingerprint on a hung daemon) while only decision outcomes trip/clear it —
-- see cfm_decision.lua breaker_should_skip/breaker_note.
-- Token-rotation note: unlike decision:get, this lookup has no 403-refresh
-- retry of its own; after a bridge-token rotation it fails open for at most
-- the decision path's ~10s token refresh plus ERR_TTL of cached negatives —
-- and the daemon's policy store is freshly-pulling at startup anyway.
--
-- ISOLATION: cache entries live in the DEDICATED cfm_fppolicy dict (falling
-- back to the caller-provided dict only on upgrade lag before the proxy
-- reloads the new conf). A client can mint a fresh cache key per connection
-- by offering rotating unknown cipher values (only GREASE is normalised
-- away), so fpp| keys must never share LRU space with the decision
-- clean-allow cache or the circuit-breaker state — the same churn lesson
-- that gave geo its own dict. The same minting also forces an RPC per new
-- key, so RPC_BUDGET caps lookups node-wide per second; over budget the
-- lookup writes nothing (bounded work, no dict churn) and fails open, unless the
-- fingerprint was armed when last asked (the armed reserve, see STALE_TTL).

local cjson = require "cjson.safe"
local shd = require "cfm_shdict" -- counters: never dict:incr(key, n, init) (see cfm_shdict.lua)

-- NATIVE: cfm-edge computes the id and has the armed policies in the daemon's file (cfm-edge
-- NATIVE-TABLES.md, T3). `cfm edge tables on`: shadow, the lookup here decides and the two are
-- compared, id included. `cfm edge tables native on`: cfm-edge decides and nobody is asked; this
-- lookup is behind it, where cfm-edge has no list. lookup_ip stays the daemon's.
local ok_tables, tables = pcall(require, "cfm_tables")
if not ok_tables or type(tables) ~= "table" then tables = nil end

local M = {}

-- Cache TTLs (seconds). The positive TTL is normally overridden by the ttl the
-- daemon returns (fpPolicyEdgeCacheTTL); the negative/error TTLs are local.
local DEFAULT_TTL = 30
local MISS_TTL    = 30  -- "no policy" answers — the common case, cache it too
local ERR_TTL     = 10  -- RPC failure — retry soon, but never per-request

-- RPC_BUDGET: max uncached lookups per second, node-wide. Real fleets see a
-- few hundred distinct fingerprints; steady state re-asks each once per TTL,
-- so a healthy node sits far under this. Sustained saturation means either a
-- key-minting client (which this bounds) or a much bigger fleet (raise it).
local RPC_BUDGET = 50

-- The armed reserve. RPC_BUDGET is node-wide, so a client that mints junk
-- fingerprints (50+ handshakes a second with rotating cipher values) used to
-- make every uncached lookup fail open, an armed farm's included once its
-- 30 s cache lapsed: the deny stopped answering for as long as the flood ran.
-- Now the last ARMED answer for a fingerprint (deny / challenge /
-- challenge_v2) is kept under its own key (fpps|, STALE_TTL), and over
-- budget such a fingerprint is asked anyway from a separate reserve
-- (STALE_RPC_BUDGET a second): only armed answers write fpps| keys, so a
-- flood cannot spend it. The fresh answer refreshes both keys, so a disarm,
-- an FP_POLICY_ALLOW_FPS entry or an expiry still lands within the normal
-- cache TTL. Only when the reserve is spent too is the stale answer served
-- (then those changes can reach this node up to STALE_TTL late; the edge
-- FP_POLICY = 0 kill switch is unaffected). A fingerprint not asked about in
-- the last STALE_TTL (never seen, idle that long, or a node restart / dict
-- reload since) has no answer on record and still fails open while the
-- budget is spent, as does an RPC error (no stale answer then: the daemon
-- is the only one who can correct it). While the daemon is down AND the
-- reserve is spent, though, the stale answer is served without an RPC.
local STALE_TTL = 600
local STALE_RPC_BUDGET = 10

-- is_grease mirrors internal/tlsfp.isGREASE: a 6-char 0x?a?a token whose two
-- hex bytes are identical with low nibble 'a' (how nginx renders the RFC 8701
-- GREASE code points OpenSSL does not know).
local function is_grease(tok)
  if #tok ~= 6 then return false end
  local hi1, hi2 = tok:match("^0[xX](%x)[aA](%x)[aA]$")
  if not hi1 then return false end
  return hi1:lower() == hi2:lower()
end

-- strip_grease drops GREASE tokens from a colon-separated list, preserving
-- the client's offered order (the order is part of the fingerprint).
function M.strip_grease(list)
  if not list or list == "" or not list:find("0", 1, true) then return list or "" end
  local kept, found = {}, false
  for tok in list:gmatch("[^:]+") do
    if is_grease(tok) then found = true else kept[#kept + 1] = tok end
  end
  if not found then return list end
  return table.concat(kept, ":")
end

-- key_input reduces a raw cfm_tlsfp tuple to the daemon's id input
-- ("1|proto|ciphers|curves|alpn", GREASE-stripped) for use as a stable cache
-- key. nil when the tuple is absent/unversioned (plain HTTP, older edge).
function M.key_input(raw)
  if not raw or raw == "" then return nil end
  local f = {}
  -- Split on "|" keeping EMPTY fields (gmatch("[^|]+") would collapse them
  -- and shift positions — the fields are positional).
  local start = 1
  while true do
    local sep = raw:find("|", start, true)
    if not sep then f[#f + 1] = raw:sub(start); break end
    f[#f + 1] = raw:sub(start, sep - 1)
    start = sep + 1
  end
  if f[1] ~= "1" or not f[2] or f[2] == "" then return nil end
  return table.concat({ "1", f[2], M.strip_grease(f[3]), M.strip_grease(f[4]), f[5] or "" }, "|")
end

-- lookup answers (action, id) for the current request's fingerprint.
--   deps.raw  the raw cfm_tlsfp.value() tuple (nil on plain HTTP)
--   deps.sh   the shared dict for caching (nil degrades to per-request RPC)
--   deps.rpc  function(path) -> body|nil, err  (the bridge client, best-effort kind)
-- action is "" when nothing is armed or on any failure. Never raises when
-- called under the caller's pcall; internally defensive anyway.
local lookup
function M.lookup(deps)
  if not tables or not tables.fp then return lookup(deps) end
  local act, id = tables.fp(deps and deps.raw)
  if act ~= nil then return act, id end
  act, id = lookup(deps)
  tables.fp_seen(deps and deps.raw, act, id)
  return act, id
end

function lookup(deps)
  local key_in = M.key_input(deps and deps.raw)
  if not key_in then return "", nil end

  local sh = deps.sh
  local kh = ngx.md5(key_in)
  local ck = "fpp|" .. kh

  if sh then
    local cached = sh:get(ck)
    if cached then
      -- "action|id" ("|" alone = cached no-policy answer)
      local sep = cached:find("|", 1, true)
      if sep then return cached:sub(1, sep - 1), cached:sub(sep + 1) end
      return "", nil
    end
  end

  -- Node-wide per-second budget on uncached lookups (see ISOLATION above).
  -- Over budget a churning attacker must not be able to write anything: a
  -- fingerprint with no armed answer on record fails open; one with an armed
  -- answer is asked from the armed reserve, and served that answer when the
  -- reserve is spent too (STALE_TTL above). Over budget a fingerprint with no
  -- armed answer on record writes nothing; the reserve's RPCs (10/s, armed
  -- fingerprints only) write as any lookup does.
  local sk = "fpps|" .. kh
  if sh then
    local n = shd.incr(sh, "fpp|rpc_budget", 1, 1)
    if n and n > RPC_BUDGET then
      local stale = sh:get(sk)
      if not stale then return "", nil end
      local r = shd.incr(sh, "fpp|stale_budget", 1, 1)
      if r and r > STALE_RPC_BUDGET then
        local sep = stale:find("|", 1, true)
        if sep then return stale:sub(1, sep - 1), stale:sub(sep + 1) end
        return "", nil
      end
    end
  end

  local body, err = deps.rpc("/nginx/fppolicy?fp=" .. ngx.escape_uri(deps.raw))
  if not body then
    if sh then sh:set(ck, "|", ERR_TTL) end
    return "", nil
  end

  local obj = cjson.decode(body)
  if type(obj) ~= "table" then
    if sh then sh:set(ck, "|", ERR_TTL) end
    return "", nil
  end

  local action = type(obj.action) == "string" and obj.action or ""
  local id     = type(obj.id) == "string" and obj.id or ""
  -- ttl <= 0 must never reach sh:set: exptime 0 means NEVER-expire in
  -- ngx.shared, which would pin a stale action until LRU/restart and swallow
  -- a central disarm.
  local ttl = tonumber(obj.ttl) or DEFAULT_TTL
  if ttl <= 0 then ttl = DEFAULT_TTL end
  if action == "" then ttl = math.min(ttl, MISS_TTL) end
  if sh then
    sh:set(ck, action .. "|" .. id, ttl)
    if action ~= "" then
      sh:set(sk, action .. "|" .. id, STALE_TTL)
    else
      sh:delete(sk)  -- disarmed: no stale answer to fall back on
    end
  end
  return action, id ~= "" and id or nil
end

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
