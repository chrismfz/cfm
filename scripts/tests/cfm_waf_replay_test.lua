-- A POST that the edge kept during a challenge and puts back: cfm-edge's engine reads it in
-- one call (cfm_waf_body_v1), and its answer is the rule's, as $cfm_waf_hits is for a body
-- that came through nginx. Never the variables: they speak of the GET that carried it.
package.path = "configs/lua/?.lua;" .. package.path

local fails, n = 0, 0
local function check(ok, what)
  n = n + 1
  if not ok then fails = fails + 1; print("FAIL: " .. what) end
end

local SET = "0123456789ab"
_G.ngx = { log = function() end, WARN = 1, ERR = 2, INFO = 3, now = function() return 1000 end, time = os.time,
  var = {}, ctx = {}, re = { find = function() end, match = function() end }, null = {},
  decode_base64 = function() end }

local waf = require("cfm_waf")
local det = require("cfm_waf_detectors")
local ffi = require("ffi")
waf._native_set_loaded(function(set, len, id) return ffi.string(set, len) == SET and id == 416 and 1 or 0 end, function() return 16 end)

-- what cfm_waf_body_v1 answers, and what it was asked
local says, asked
require("cfm_waf_native_request").cdef(ffi)
pcall(ffi.cdef, "typedef struct { uint32_t size; cfm_waf_str_t hits, facts; } cfm_waf_lines_t;")
local keep = {}
local function engine(r, body, len, out)
  asked = { r = r, body = body, len = len, size = out.size }
  if says.raise then error("boom") end
  for _, k in ipairs({ "hits", "facts" }) do
    if says[k] then keep[k] = says[k]; out[k].data, out[k].len = says[k], #says[k] else out[k].data, out[k].len = nil, 0 end
  end
  return says.rc or 0
end
local function with(fn)
  local out = ffi.new("cfm_waf_lines_t")
  out.size = ffi.sizeof(out)
  waf._replay.tried, waf._replay.fn, waf._replay.ffi, waf._replay.out = true, fn, ffi, out
  waf._replay.request = function() return "the request" end
end

local PHP = "<?php system($_GET[1]);"
local HIT = "v=1 set=" .. SET .. " done=1 416:PHP_FILE;t=raw_head;o=0;past=0"
local CLEAN = "v=1 set=" .. SET .. " done=1"
-- a replayed POST as cfm.lua runs it; the variables hold another body's lines
local function post(body, answer)
  says = answer
  ngx.ctx = { cfm_resumed_post = true }
  ngx.var = { cfm_waf_hits = "v=1 set=" .. SET .. " done=1 416:DECOY;t=raw_head;o=0;past=0", cfm_body_facts = "decoy" }
  local facts = waf.native_replay(body)
  local ran = 0
  local was = det.detect_php_file_body
  det.detect_php_file_body = function(...) ran = ran + 1; return was(...) end
  local _, reason = waf.check({ uri = "/x", raw_uri = "/x", args = "", method = "POST", host = "t.example", ip = "192.0.2.1",
    cookie = "", body = body, headers = { ["content-type"] = "application/octet-stream", ["content-length"] = tostring(#body) } })
  det.detect_php_file_body = was
  return reason, ran, facts
end

with(engine)
local reason, ran, facts = post(PHP, { hits = HIT, facts = "o=full us=1" })
check(asked and asked.r == "the request" and asked.body == PHP and asked.len == #PHP and asked.size == 40, "the call")
check(facts == "o=full us=1", "its facts, not the variable's: " .. tostring(facts))
check(tostring(reason):find("BODY_IS_PHP_FILE"), "its hit: " .. tostring(reason))
reason, ran = post("a=1", { hits = CLEAN })
check(ran == 0 and not tostring(reason):find("BODY_IS_"), "its clean answer spares the Lua: " .. tostring(reason) .. " " .. ran)
reason, ran = post(PHP, { hits = CLEAN })
check(ran == 0 and not tostring(reason):find("BODY_IS_"), "and is the rule's: " .. tostring(reason))

-- not reported: the Lua, and never the variable
for what, answer in pairs({ ["refused"] = { rc = -2 }, ["nothing there"] = { rc = -1 }, ["a panic"] = { rc = -4, hits = CLEAN, facts = "x" },
                            ["no rule on a body"] = { facts = "o=full us=1" }, ["an error"] = { raise = true } }) do
  reason, ran, facts = post(PHP, answer)
  check(ran == 1 and tostring(reason):find("BODY_IS_PHP_FILE"), what .. ": the Lua: " .. tostring(reason) .. " " .. ran)
  check(facts == (answer.rc == nil and not answer.raise and "o=full us=1" or nil), what .. ": facts " .. tostring(facts))
end
with(nil)
reason, ran, facts = post(PHP, {})
check(ran == 1 and facts == nil and tostring(reason):find("BODY_IS_PHP_FILE"), "an older cfm-edge: the Lua")

-- one replay's lines are not the next request's
with(engine)
post(PHP, { hits = HIT })
check(ngx.ctx.cfm_waf_replay == HIT and (waf.native_replay("x") == nil) and says.hits == HIT, "kept with the request")
says = { rc = -1 }
waf.native_replay("x")
check(ngx.ctx.cfm_waf_replay == nil, "a call that failed leaves none")

-- a body longer than the Lua gets: the engine has all of it, and what it finds there is a hit
do
  waf._native_set_loaded(function(set, len, id) return (id == 426 or id == 416) and 1 or 0 end, function() return 16 end)
  waf.set_rule("rule_upload_content_whole", "logonly")
  waf.set_rule("rule_body_facts_past", "logonly")
  local big = "--b\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.png\"\r\n\r\n" .. ("x"):rep(40000) .. "<jsp:x>\r\n--b--\r\n"
  says = { hits = CLEAN .. " 426:WHOLE_JSP_TAG;t=file;k=f;o=40080;past=1",
    facts = "enc=mp bytes=40100 n=1 closed=1 past=1 F:f:.png:-:text:40007!php_tag+sg_get@40010 us=9" }
  ngx.ctx = { cfm_resumed_post = true }
  ngx.var = {}
  local line = waf.native_replay(big)
  check(asked.len == #big and asked.body == big, "all of it")
  local parsed = waf.parse_body_facts(line)
  check(parsed ~= nil, "its facts are read: " .. tostring(line))
  local _, _, _, _, hits = waf.check({ uri = "/x", raw_uri = "/x", args = "", method = "POST", host = "t.example", ip = "192.0.2.1",
    cookie = "", body = big:sub(1, 32768), headers = { ["content-type"] = "multipart/form-data; boundary=b" },
    body_facts = parsed, body_facts_line = line })
  local ids = {}
  for _, h in ipairs(hits or {}) do ids[h.waf_rule_id] = h.reason end
  check(ids[426] == "WAF_UPLOAD_CONTENT:WHOLE_JSP_TAG_PAST", "426 past the window: " .. tostring(ids[426]))
  check(ids[418] ~= nil, "418 by its facts")
end

-- cfm.lua: the facts of a replayed POST come from here alone, and the body is kept for it
local f = assert(io.open("configs/lua/cfm.lua"))
local src = f:read("*a")
f:close()
check(src:find("ngx.ctx.cfm_resumed_post = true\n  ngx.ctx.cfm_resumed_body = body", 1, true), "the body is kept")
check(src:find("if ngx.ctx.cfm_resumed_post then%s+%-%-[^\n]*\n%s+okf, line = pcall%(waf%.native_replay, ngx%.ctx%.cfm_resumed_body%)"
  .. "%s+ngx%.ctx%.cfm_resumed_body = nil%s+else%s+okf, line = pcall%(function%(%) return ngx%.var%.cfm_body_facts end%)"), "one or the other")

print(fails == 0 and ("ok: cfm_waf replay (" .. n .. ")") or (fails .. " failed"))
os.exit(fails == 0 and 0 or 1)
