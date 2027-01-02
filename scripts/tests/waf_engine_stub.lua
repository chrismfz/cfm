-- Not a test: a stand-in for cfm-edge's WAF engine (cfm_waf_decide_v1), for the tests of what the Lua does with a
-- verdict. It is not the judge: a hit has its rule's shipped mode, a held block comes last, and a block that is not
-- held ends the list. What a rule finds and what becomes of the hits is cfm-edge's, and is tested there.
--   local engine = dofile("scripts/tests/waf_engine_stub.lua")     before or after require("cfm_waf")
--   engine.says({ { 104, "ENV" } })            every request is a hit of 104 from now on; its reason is
--                                              the rule's family and this tag
--   engine.says({ { 531, "X", "logonly" } })   in another mode than its own; with low = true, one that is logonly after a
--                                              challenge whatever its family, and comes last
--   engine.says(function(q) … end)             by q.uri, q.query, q.method, q.host, q.body, q.headers;
--                                              q.budget: how much of the body it was told to read;
--                                              q.unread / q.unmeasured: there was more of it / no length;
--                                              q.wide: how far a second look would read
--   engine.decides(function(how, out, q) … return 0 end)   the call itself, by its structs
--   engine.told                                what the Lua told it of the last request
--   engine.settings = { wide = 0 }             what the node sets for its WAF, by the struct's names (the rest as it ships); nil:
--                                              cfm-edge does not say
--   engine.version = 22; engine.back()         an older one, in a worker that starts anew
--   engine.gone()                              this cfm-edge has no engine
-- A login (501, 502, 512) is a hit from the engine.logins-th of a client on (3); engine.forget() starts anew.
local ffi = require("ffi")
local M = { logins = 3, version = 23 }
package.preload["resty.core.base"] = package.preload["resty.core.base"] or function() return { get_request = function() return nil end } end
local req = require("cfm_waf_native_request")
local MODES = require("cfm_waf_modes")
local ACTION = { logonly = 1, challenge = 2, challenge_v2 = 3, challenge_click = 4, block = 5 }
local KEPT = { WAF_CVE = true, WAF_WEBSHELL = true, WAF_UNREAD = true }
local HIGH = { WAF_RCE = true, WAF_CVE = true, WAF_WEBSHELL = true, WAF_BACKDOOR = true, WAF_CMD_PAYLOAD = true, WAF_B64_INJECT = true }
local LOGIN = { [501] = true, [502] = true, [512] = true }
local said, counts, own, keep = {}, {}, nil, nil
local given, contents = nil, 0

local function str(s) return s.data ~= nil and ffi.string(s.data, s.len) or nil end

local function decide(how, out, q)
  local list = said
  if type(list) == "function" then list = list(q) or {} end
  local first, last = {}, {}
  for _, h in ipairs(list) do
    local id, rule = h[1], MODES[h[1]]
    local by = rule.modes or {}
    local mode = h[3] or by[h[2]] or by[h[2]:match("^[^:]*")] or rule.mode
    local counted = true
    if LOGIN[id] and not h[3] then
      local key = id .. "|" .. (str(how.count_as) or "")
      if how.flags % 2 == 0 then counts[key] = (counts[key] or 0) + 1 end
      counted = (counts[key] or 0) >= M.logins
    end
    if counted and not M.told.skip[id] and mode ~= "disabled" and (how.flags % 2 == 0 or KEPT[rule.family]) then
      local r = { id = id, action = ACTION[mode], reason = rule.family .. (h[2] ~= "" and ":" .. h[2] or "") }
      r.low = h.low
      if h.low or mode == "block" and rule.hold then last[#last + 1] = r else first[#first + 1] = r end
      if mode == "block" and not (rule.hold or h.low) then break end
    end
  end
  for _, r in ipairs(last) do first[#first + 1] = r end
  local hits = ffi.new("cfm_waf_ruling_t[?]", #first + 1)
  keep = { hits, first }
  local head = 0
  for i, r in ipairs(first) do
    local o = hits[i - 1]
    o.id, o.action, o.ttl, o.reason.data, o.reason.len = r.id, r.action, r.action == 5 and 10 or 600, r.reason, #r.reason
    if head == 0 or r.action > first[head].action then head = i end
  end
  out.hits, out.hit, out.head, out.notes, out.silents, out.uncounted, out.failed = #first, hits, head, 0, 0, 0, 0
  out.cleared, out.cleared_head, out.turned = 0, 0, 0
  if head > 0 then
    local h = first[head]
    local turned = h.action > 1 and h.action < 5
    out.cleared = turned and (HIGH[h.reason:match("^[^:]+")] and not h.low and how.after_high_risk or how.after_challenge) or h.action
    out.cleared_head, out.turned = head, turned and 1 or 0
  end
  return 0
end

local C = {
  cfm_waf_v1 = function() return M.version end,
  cfm_waf_loaded_v1 = function(_, _, id) return MODES[id] and 1 or 0 end,
  cfm_waf_settings_v1 = function(s)
    if not M.settings then return 0 end
    if M.settings ~= given then given, contents = M.settings, contents + 1 end
    for k, v in pairs({ enabled = 1, max_headers = 1000, more_headers = 1, redirect = 1, push_secs = 60, login_secs = 20, other = 2048, form = 8192, json = 32768,
      xml = 16384, multipart = 16384, wide = 32768 }) do s[k] = M.settings[k] or v end
    return contents
  end,
  cfm_waf_decide_v1 = function(_, q, how, out)
    local skip = {}
    for i = 0, tonumber(how.skips) - 1 do skip[how.skip[i]] = true end
    M.told = { flags = how.flags, line = str(how.line), count_as = str(how.count_as), wide = tonumber(how.wide), skip = skip,
               after_challenge = how.after_challenge, after_high_risk = how.after_high_risk }
    local asked = { uri = str(q.uri) or "", raw_uri = str(q.raw_uri), query = str(q.query) or "", method = str(q.method), host = str(q.host) or "",
                    body = str(q.body) or "", budget = tonumber(q.body_budget), headers = M.headers or {}, wide = tonumber(how.wide),
                    facts = str(q.facts), client = str(q.client), peer = str(q.peer),
                    unread = math.floor(q.body_flags / 2) % 2 == 1, unmeasured = math.floor(q.body_flags / 4) % 2 == 1 }
    M.told.q = asked
    if own then return own(how, out, q) end
    return decide(how, out, asked)
  end,
}
-- the engine reads the headers from the request itself; there is none here, so what check() was given
local real = req.decide
function req.decide(ctx, line)
  M.headers = ctx.headers
  return real(ctx, line)
end

function M.says(list) said, own = list, nil end
function M.decides(f) own = f end
function M.forget() counts = {} end
function M.counted() local n = 0; for _, c in pairs(counts) do n = n + c end return n end
function M.gone() req._restart({}) end
function M.back() req._restart(C) end
req._restart(C)
return M
