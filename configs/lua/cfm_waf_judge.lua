-- /var/lib/cfm/lua/cfm_waf_judge.lua
--
-- What CFM's check() (cfm_waf.lua) made of a request's hits, next to what cfm-edge's judge makes of them
-- (cfm_waf_judge_v1, engine 20; its NATIVE-WAF-DECIDE.md). NATIVE: stage 2. check() decides, bans and counts;
-- this only compares, after it, on the requests that had a hit: every hit's rule, action, time, reason and
-- place, the headline, what is logged of a rule, and whose count was asked for.
--
-- Counted per node (native_stats, edge_health `native-waf-judge`). A difference is one line a minute in the edge's
-- error log for each kind: which field, both sides as ids and actions, and the judge's input (the engine's tags,
-- the excludes): nothing the client sent. The request's id finds the request in the access log.
--
-- With [webdetector] WAF_JUDGE = native the engine decides alone (decide()), and check() does not run but where it gives
-- no verdict. Off with WAF_JUDGE = lua, or where the node has settings of its own (cfm_waf_config.lua): the
-- judge knows those that ship.

local _M = {}

local native_req = require("cfm_waf_native_request")
local shd = require("cfm_shdict")

local BATCH, DECIDED, KEY = 32, 256, "njudge:"
local agree = 0

_M.off = nil -- why this node compares nothing: cfm_waf.lua says "own_settings"
local METHODS = { GET = true, POST = true, HEAD = true, PUT = true, DELETE = true, OPTIONS = true, PATCH = true, PROPFIND = true }

local function switch()
  local ok, bridge = pcall(function() return require("cfm_bridge_cfg").get() end)
  return ok and bridge and bridge.waf_judge or "compare"
end
local function switched_off() return switch() == "lua" end

-- What the engine is told of the request's host: 2 a panel's proxy subdomain, 4 its web disk. The names
-- are few, and most requests are for none.
local function host_flags(host)
  local first = type(host) == "string" and host:match("^(%a+)%.")
  if not first then return 0 end
  local ph, name = require("cfm_panel_hosts"), first:lower()
  local known = false
  for _, p in ipairs(ph.PREFIXES) do known = known or p == name end
  if not known then return 0 end
  return (ph.is_proxy_panel_host(host) and 2 or 0) + (require("cfm_waf_detectors").is_webdav_target("", host) and 4 or 0)
end

local function count(d, what, n)
  d:add(KEY .. "since", ngx.time())
  shd.incr(d, KEY .. what, n)
  d:set(KEY .. "at", ngx.time())
end

-- Of two values, a client's bytes maybe: numbers as they are, of text how long each is and where they part.
local function apart(a, b)
  if type(a) ~= "string" or type(b) ~= "string" then
    return (type(a) == "number" and a or type(a)) .. "/" .. (type(b) == "number" and b or type(b))
  end
  local i = 1
  while i <= #a and a:byte(i) == b:byte(i) do i = i + 1 end
  return #a .. "/" .. #b .. "@" .. i
end

-- "301:block,404:challenge_v2"
local function short(hits, id, action)
  local t = {}
  for i = 1, math.min(#hits, 12) do t[i] = tostring(hits[i][id]) .. ":" .. tostring(hits[i][action]) end
  return t[1] and table.concat(t, ",") .. (#hits > 12 and ",+" .. #hits - 12 or "") or "-"
end

-- The first field in which they differ, the rule, and how where that is no id or action; nil: none.
local function difference(v, hits, head, notes)
  for i = 1, math.max(#hits, #v.hits) do
    local a, b = hits[i], v.hits[i]
    if not (a and b) then return "hits", (a and a.waf_rule_id or b[1]) end
    if a.waf_rule_id ~= b[1] then return "order", a.waf_rule_id end
    if a.action ~= b[2] then return "action", b[1] end
    if a.ttl ~= b[3] then return "ttl", b[1], apart(a.ttl, b[3]) end
    if a.reason ~= b[4] then return "reason", b[1], apart(a.reason, b[4]) end
  end
  local h = v.hits[v.head]
  if (h and h[1]) ~= head[1] or h and (h[2] ~= head[2] or h[3] ~= head[3] or h[4] ~= head[4]) then
    local i = h and h[1] == head[1] and (h[2] ~= head[2] and 2 or h[3] ~= head[3] and 3 or 4)
    return "head", head[1] or h[1], i and (i == 2 and tostring(head[2]) .. "/" .. h[2] or apart(head[i], h[i]))
  end
  for i = 1, math.max(#notes, #v.notes) do
    local a, b = notes[i], v.notes[i]
    if not (a and b) or a[1] ~= b[1] or a[2] ~= b[2] then return "evidence", (a or b)[1], apart(a and a[2], b and b[2]) end
  end
  if v.asked ~= v.counted then return "counts", v.asked .. "/" .. v.counted end
end

-- The hits as the engine gave them: ids and its own tags.
local function found(a, line)
  local t = {}
  for id, h in pairs(a and a.hits or {}) do t[#t + 1] = id .. ":" .. h[1] .. (h[3] ~= 0 and "/" .. h[3] or "") end
  for _, side in ipairs({ "hits", "past" }) do
    for id, h in pairs(line and line[side] or {}) do t[#t + 1] = id .. ":" .. h.tag .. (side == "past" and "/past" or "") end
  end
  table.sort(t)
  return table.concat(t, ",", 1, math.min(#t, 24))
end

local function said(d, what, ...)
  if d:add(KEY .. "said:" .. what, 1, 60) then ngx.log(ngx.WARN, "[cfm_waf] ", ...) end
end

local function clean(v) return (tostring(v):sub(1, 1000):gsub("[^\33-\91\93-\126]", "?")) end

-- One that was not made is not one that agreed, or that decided.
-- Counted apart for the two: what a comparison lacked says nothing of the engine's own verdicts.
local function failed(d, err, what)
  what = what or "failed"
  count(d, what, 1)
  d:set(KEY .. what .. "_at", ngx.time())
  said(d, "failed", "kind=waf_judge_failed request_id=", clean(ngx.var and ngx.var.request_id or "-"):sub(1, 64), " err=", clean((tostring(err):gsub(" ", "_"))))
end

-- hits, head: what check() gives back; st: what it noted on the way: native (the engine's answer), line (the
-- body's, parsed), text (that line itself), notes.
local function compare(d, ctx, st, hits, head, flags)
  local v, why = native_req.judge(ctx, st.text, ctx.skip_rule_ids, flags + (ctx.critical_only == true and 1 or 0))
  if not v then
    if why == "older" then return end
    error(why, 0)
  end
  local what, rule, how = difference(v, hits, head, st.notes)
  if not what then
    -- a rule that could not say, and no hit: nothing was decided
    if not (hits[1] or st.native and next(st.native.hits) or st.line and st.line.any) then return end
    agree = agree + 1
    if agree < BATCH then return end
    count(d, "agree", agree)
    agree = 0
    return
  end
  what = what .. ":" .. tostring(rule)
  count(d, "differ", 1)
  d:set(KEY .. "differ_at", ngx.time())
  d:set(KEY .. "what", what)
  local skip = {}
  for id in pairs(ctx.skip_rule_ids or {}) do skip[#skip + 1] = id end
  table.sort(skip)
  local skips = #skip
  if skips > 24 then skip = { table.concat(skip, ",", 1, 24), "+" .. skips - 24 } end
  local lua = {}
  for i, h in ipairs(hits) do lua[i] = { h.waf_rule_id, h.action } end
  said(d, what, "kind=waf_judge_differs in=", what, " request_id=", clean(ngx.var.request_id or "-"):sub(1, 64), " how=", how or "-", " lua=", short(lua, 1, 2), " head=", tostring(head[1] or "-"),
    " judge=", short(v.hits, 1, 2), " head=", tostring((v.hits[v.head] or {})[1] or "-"), " found=", clean(found(st.native, st.line)),
    " skip=", skip[1] and table.concat(skip, ",") or "-", " flags=", tostring(flags), ctx.critical_only == true and "+critical" or "",
    " method=", METHODS[ctx.method] and ctx.method or "other")
end

-- check() ended. Never raises, and changes nothing of what it said.
function _M.after(ctx, st, hits, head)
  local d = ngx.shared and ngx.shared.cfm_metrics
  if not d or not (st.native or st.line and (st.line.any or next(st.line.nr)) or hits[1]) then return end
  if switch() ~= "compare" then return end
  local ok, err = pcall(function()
    compare(d, ctx, st, hits, head, host_flags(ctx.host))
  end)
  if not ok then failed(d, err) end
end

-- The verdict by cfm-edge alone, where [webdetector] WAF_JUDGE = native says so: what native_req.decide gives.
-- nil: check() is to decide, by the Lua, for the switch says so, this cfm-edge cannot, or it gave none for this request.
local decided = 0
function _M.decide(ctx, line)
  if switch() ~= "native" then return nil end
  local d = ngx.shared and ngx.shared.cfm_metrics
  local ok, v, why = pcall(function()
    return native_req.decide(ctx, line, ctx.skip_rule_ids, host_flags(ctx.host) + (ctx.critical_only == true and 1 or 0),
      ctx.after_challenge, ctx.after_high_risk)
  end)
  if ok and v then
    decided = decided + 1
    if d and decided >= DECIDED then
      count(d, "decided", decided)
      decided = 0
    end
    if d and v.failed then failed(d, "the judge panicked: the strongest action of the hits", "undecided") end
    return v
  end
  if d and ok and why == "older" then
    -- the switch asks for what this cfm-edge does not have (a new one starts with an empty dict)
    if d:add(KEY .. "older", 1, 3600) then d:add(KEY .. "since", ngx.time()) end
  elseif d then
    failed(d, not ok and v or why, "undecided")
  end
  return nil
end

-- For cfm_native.stats(). nil: nothing compared yet. off: it is not now, whatever was counted before.
function _M.native_stats()
  local d = ngx.shared and ngx.shared.cfm_metrics
  pcall(require, "cfm_waf") -- which says _M.off, in a worker that has served nothing yet
  local off = switched_off() and "WAF_JUDGE" or _M.off
  if not d or not (off or d:get(KEY .. "since")) then return nil end
  local native = not off and switch() == "native"
  -- older: WAF_JUDGE = native, and in the last hour the Lua decided, for this cfm-edge cannot
  local older = native and d:get(KEY .. "older") ~= nil
  local out = { what = d:get(KEY .. "what"), off = off, by = native and not older and "native" or "lua", older = older or nil }
  for _, k in ipairs({ "since", "at", "decided", "agree", "differ", "differ_at", "failed", "failed_at", "undecided", "undecided_at" }) do out[k] = tonumber(d:get(KEY .. k)) or 0 end
  return out
end

return _M
