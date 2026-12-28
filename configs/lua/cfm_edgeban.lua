-- cfm_edgeban.lua — a banned client behind a trusted proxy is refused at the edge.
--
-- An nft ban never reaches a client that comes in through a trusted proxy
-- (Cloudflare): on the wire it is the proxy's address. The daemon keeps the
-- web-related and manual bans in its edge-ban store (internal/edgeban), and
-- cfm-edge answers from it (cfm_tables.lua). cfm.lua asks at its top (Step 0e),
-- before every path that never reaches the daemon's decision (a clearance
-- cookie, the panel hostnames, /.well-known/, a cached allow), and the static
-- locations call static_gate().
--
-- MODE ([webdetector] EDGE_BAN_MODE, in the daemon's file): "enforce" (the default)
-- answers 403; "log" logs what it would block. One line per ban per minute.
--
-- PROXIED ONLY: a direct client is nft's (an allow set there wins over a block), so
-- only a request whose address realip replaced is checked. The daemon's list
-- already leaves out allowed addresses, trusted proxies and IGNORE_IPS.
--
-- FAIL-OPEN: every failure answers "not banned".

local tables = require "cfm_tables"
-- An IPv6 client's automatic ban is its /64 (internal/ipkey; docs/edge-ipv6.md).
local ipkey = require "cfm_ipkey"

local M = {}

local LOG_SEC = 60 -- one log line per ban per LOG_SEC

-- proxied reports whether realip replaced the connection's address, i.e. the
-- request came through a trusted proxy (cfm_decision's px=1 test).
local function proxied(addr)
  local raw = ngx.var.realip_remote_addr
  return raw ~= nil and raw ~= "" and addr ~= nil and raw ~= addr
end

local function verdict(ip)
  if not proxied(ip) then return nil end
  local word, wide = tables.ban(ip)
  if not word then return nil end
  local mode = word == "enforce" and "block" or "log"
  -- One line per ban (the /64 for a client's /64 ban, so a client rotating
  -- inside it cannot flood the log).
  local k = wide and ipkey.client(ip) or ip
  local d = ngx.shared.cfm_metrics
  if d and d:add("eb:l|" .. k, 1, LOG_SEC) then
    ngx.log(ngx.WARN, "[cfm] ", (mode == "block") and "block" or "would_block",
      " edge_ban ip=", ip, (k ~= ip) and (" ban=" .. k) or "", " (one line per ban per ", LOG_SEC, "s)")
  end
  return mode
end

-- verdict: "block" (enforce), "log" (would block) or nil. ip is the request's
-- $remote_addr (the client, after realip). Never raises.
function M.verdict(ip)
  local ok, v = pcall(verdict, ip)
  return ok and v or nil
end

-- static_gate is for the static locations (they skip cfm.lua): in enforce mode
-- a banned proxied client gets 403 there too. It ends the request or returns; it
-- never raises.
function M.static_gate()
  local ok, addr = pcall(function() return ngx.var.remote_addr end)
  if not ok or M.verdict(addr) ~= "block" then return end
  -- A refusal of this client only: a CDN must never keep it for others. Set
  -- on its own, so a failed variable write below cannot skip it.
  pcall(function() ngx.header["Cache-Control"] = "private, no-store" end)
  pcall(function()
    ngx.var.cfm_upstream = "cfm_block"
    ngx.header["X-CFM-Action"] = "block"
    ngx.header["X-CFM-Edge-Ban"] = "1"
  end)
  return ngx.exit(403)
end

return M
