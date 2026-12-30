-- A POST that the edge kept during a challenge and puts back: cfm-edge's engine reads it in
-- one call (cfm_waf_body_v1), and its answer goes into the verdict, as $cfm_waf_hits does for a
-- body that came through nginx. Never the variables: they speak of the GET that carried it.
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
local native_req = require("cfm_waf_native_request")
local ffi = require("ffi")

-- what cfm_waf_body_v1 answers, and what it was asked
local says, asked
native_req.cdef(ffi)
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
  local _, reason = waf.check({ uri = "/x", raw_uri = "/x", args = "", method = "POST", host = "t.example", ip = "192.0.2.1",
    cookie = "", body = body, headers = { ["content-type"] = "application/octet-stream", ["content-length"] = tostring(#body) } })
  return reason, facts
end

local stub = dofile("scripts/tests/waf_engine_stub.lua")
stub.says({})
with(engine)
local _, facts = post(PHP, { hits = HIT, facts = "o=full us=1" })
check(asked and asked.r == "the request" and asked.body == PHP and asked.len == #PHP and asked.size == 40, "the call")
check(facts == "o=full us=1", "its facts, not the variable's: " .. tostring(facts))
check(stub.told.line == HIT, "its hits go into the verdict: " .. tostring(stub.told.line))
post(PHP, { hits = CLEAN })
check(stub.told.line == CLEAN, "its clean answer too: " .. tostring(stub.told.line))

-- not reported: no line, and never the variable
for what, answer in pairs({ ["refused"] = { rc = -2 }, ["nothing there"] = { rc = -1 }, ["a panic"] = { rc = -4, hits = CLEAN, facts = "x" },
                            ["no rule on a body"] = { facts = "o=full us=1" }, ["an error"] = { raise = true } }) do
  _, facts = post(PHP, answer)
  check(stub.told.line == nil, what .. ": " .. tostring(stub.told.line))
  check(facts == (answer.rc == nil and not answer.raise and "o=full us=1" or nil), what .. ": facts " .. tostring(facts))
end
with(nil)
_, facts = post(PHP, {})
check(facts == nil and stub.told.line == nil, "an older cfm-edge")

-- one replay's lines are not the next request's
with(engine)
post(PHP, { hits = HIT })
check(ngx.ctx.cfm_waf_replay == HIT and (waf.native_replay("x") == nil) and says.hits == HIT, "kept with the request")
says = { rc = -1 }
waf.native_replay("x")
check(ngx.ctx.cfm_waf_replay == nil, "a call that failed leaves none")

-- cfm.lua: the facts of a replayed POST come from here alone, and the body is kept for it
local f = assert(io.open("configs/lua/cfm.lua"))
local src = f:read("*a")
f:close()
check(src:find("ngx.ctx.cfm_resumed_post = true\n  ngx.ctx.cfm_resumed_body = body", 1, true), "the body is kept")
check(src:find("if ngx.ctx.cfm_resumed_post then%s+%-%-[^\n]*\n%s+okf, line = pcall%(waf%.native_replay, ngx%.ctx%.cfm_resumed_body%)"
  .. "%s+ngx%.ctx%.cfm_resumed_body = nil%s+else%s+okf, line = pcall%(function%(%) return ngx%.var%.cfm_body_facts end%)"), "one or the other")

print(fails == 0 and ("ok: cfm_waf replay (" .. n .. ")") or (fails .. " failed"))
os.exit(fails == 0 and 0 or 1)
