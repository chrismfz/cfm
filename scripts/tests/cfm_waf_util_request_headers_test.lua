-- cfm_waf_util.waf_request_headers: ngx.req.get_headers() alone stops at 100
-- header lines ("truncated") while nginx forwards them all. The WAF reads up to
-- CFG.max_header_lines (default 1000) in one call and reports a request with
-- more as too_many, and as to-be-refused under max_header_lines_mode = block;
-- 0 turns the check off. Every value comes back trimmed (spaces and tabs).

_G.ngx = { log = function() end, ERR = 0, WARN = 1, INFO = 2 }
package.path = "configs/lua/?.lua;" .. package.path
local util = require("cfm_waf_util")

local fails = 0
local function check(c, m)
  if c then return end
  fails = fails + 1
  io.stderr:write("FAIL: " .. m .. "\n")
end

-- A fake request with `n` header lines: get_headers(max) (default 100)
-- returns the first `max` and "truncated" past it.
local function req(n)
  local calls = {}
  return {
    calls = calls,
    get_headers = function(max)
      max = max or 100
      calls[#calls + 1] = max
      local h = {}
      for i = 1, math.min(n, max) do h["x-h" .. i] = "v" end
      if n > max then return h, "truncated" end
      return h
    end,
  }
end

local cfg = { max_header_lines = 1000 }
util.init(cfg)

local r = req(150)
local h, too_many = util.waf_request_headers(r)
check(h["x-h150"] == "v", "150 lines: the header on line 150 is read")
check(not too_many, "150 lines: not too many")
check(#r.calls == 1 and r.calls[1] == 1000, "one read, capped at max_header_lines")

local blk
h, too_many, blk = util.waf_request_headers(req(1001))
check(too_many and not blk, "1001 lines: too_many, not refused under the default logonly mode")
cfg.max_header_lines_mode = "block"
h, too_many, blk = util.waf_request_headers(req(1001))
check(too_many and blk, "1001 lines under max_header_lines_mode = block: refused")
h, too_many, blk = util.waf_request_headers(req(999))
check(not too_many and not blk, "999 lines under block mode: passed")

cfg.max_header_lines = 0
h, too_many = util.waf_request_headers(req(5000))
check(not too_many and h["x-h1000"] == "v", "max_header_lines = 0: no refusal, the first 1000 lines read")

cfg.max_header_lines = 20
r = req(150)
h, too_many = util.waf_request_headers(r)
check(r.calls[1] == 100 and too_many, "a cap below 100 is raised to 100 (never fewer than before)")

-- Every value is trimmed as Apache trims it before PHP reads it: a tab hid
-- `X-HTTP-Method-Override: POST` from 10011 and a Referer host from 10026.
cfg.max_header_lines = 1000
local waf = require("cfm_waf")   -- after the util cases: check() re-inits CFG
_G.ngx.now = function() return 1000 end
local function trimmed(t)
  return (util.waf_request_headers({ get_headers = function() return t end }))
end
local t = trimmed({ a = "\tx y\t ", b = { " \t1", "2\t", "", "\t" }, c = "", d = "\t \t",
                    ["content-length"] = "12\t", ["transfer-encoding"] = "\tchunked", e = true })
check(t.a == "x y", "outer white space goes, the inner stays")
check(t.b[1] == "1" and t.b[2] == "2" and t.b[3] == "" and t.b[4] == "", "each repeated line")
check(t.c == "" and t.d == "" and t.e == true, "empty, blank only, not a string")
check(t["content-length"] == "12\t" and t["transfer-encoding"] == "\tchunked",
      "the smuggling headers stay as sent")
local long = ("\t"):rep(60000)
local t0 = os.clock()
for _ = 1, 20 do trimmed({ x = long, y = { long, long } }) end
check(os.clock() - t0 < 1, "60 KB of tabs is trimmed in linear time")

local WP2 = '{"requests":[{"path":"/wp/v2/users?orderby=1,(SELECT SLEEP(5))","method":"GET"}]}'
local function rule(headers, uri, method, body)
  local hit, reason = waf.check({ uri = uri, raw_uri = uri, args = "", method = method, host = "h",
    ip = "203.0.113.9", cookie = "", headers = trimmed(headers), body = body or "" })
  return hit and reason or nil
end
for _, pad in ipairs({ { "", "" }, { "", "\t" }, { "\t", "" }, { " \t", "\t " } }) do
  local ov = rule({ ["x-http-method-override"] = pad[1] .. "POST" .. pad[2],
                    ["content-type"] = "application/json", ["content-length"] = tostring(#WP2 + 70000) },
                  "/wp-json/batch/v1", "GET")
  check(ov and ov:find("BATCH", 1, true), "10011 / 10042: a padded method override (" .. tostring(ov) .. ")")
  local rf = rule({ referer = pad[1] .. "https://<script>alert(1)</script>/x" .. pad[2] }, "/", "GET")
  check(rf and rf:find("REFERER_HOST_MARKUP", 1, true), "10026: a padded Referer (" .. tostring(rf) .. ")")
end

if fails > 0 then
  io.stderr:write(("cfm_waf_util request headers tests: %d FAILED\n"):format(fails))
  os.exit(1)
end
print("ok: cfm_waf_util.waf_request_headers reads up to max_header_lines, refuses past it")
