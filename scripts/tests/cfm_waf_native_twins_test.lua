-- The Lua functions cfm-edge's native WAF engine has twins of, against the
-- engine's own answers (fixtures/waf_native_twins.tsv says where they are from).
-- cfm-edge's `make test-rust` compares the two on hundreds of thousands of
-- values; this is the same question in CFM's CI, so that a change to a twinned
-- function fails with the change, not when the edge's shadow disagrees later.
_G.ngx = {
  now = function() return 1000 end, log = function() end, decode_base64 = function() return nil end,
  ERR = 0, WARN = 1, INFO = 2, ctx = {}, var = {},
}
package.path = "configs/lua/?.lua;" .. package.path
require("cfm_waf") -- gives the detectors their config
local util = require("cfm_waf_util")
local det = require("cfm_waf_detectors")

-- a local function detect_upload_content calls
local function inner(name)
  for i = 1, 60 do
    local n, v = debug.getupvalue(det.detect_upload_content, i)
    if n == name then return v end
  end
  error("detect_upload_content has no " .. name .. ": renamed? cfm-edge's tests/lua_twins.lua looks for it too")
end
local short_echo, open_tag_loose = inner("has_php_short_echo"), inner("php_open_tag_loose")

local function hex(v)
  return v and (v:gsub(".", function(c) return ("%02x"):format(c:byte()) end)) or "nil"
end
local function bit(v) return v and "1" or "0" end
local ask = {
  php_short_echo = function(s) return bit(short_echo(s)) end,
  -- detect_upload_content's own condition (rule_402 runs all of it)
  php_opener_loose = function(s)
    return bit(open_tag_loose(s) or s:find("<script%s+language%s*=%s*['\"]?php"))
  end,
  lua_normalize = function(s) return hex(util.normalize(s)) end,
  json_unescape_ascii = function(s) return hex(util.json_unescape_ascii(s)) end,
  remove_sql_comments = function(s) return hex(util.strip_sql_comments(s)) end,
  rule_402 = function(s)
    return det.detect_upload_content(s, { ["content-type"] = "multipart/form-data; boundary=b" }) or "nil"
  end,
}

local function unhex(h)
  return (h:gsub("%x%x", function(b) return string.char(tonumber(b, 16)) end))
end
-- `<hex>.<n>.<hex>`: n dots between the halves
local function value(v)
  local a, n, b = v:match("^(%x*)%.(%d+)%.(%x*)$")
  if a then return unhex(a) .. ("."):rep(tonumber(n)) .. unhex(b) end
  return unhex(v)
end

local fails, seen = 0, {}
local f = assert(io.open("scripts/tests/fixtures/waf_native_twins.tsv", "rb"))
for l in f:lines() do
  if l:sub(1, 1) ~= "#" then
    local name, h, want = l:match("^(%S+)\t([%x.]*)\t(%S*)$")
    assert(name and ask[name], "a line this test cannot read: " .. l:sub(1, 80))
    local got = ask[name](value(h))
    seen[name] = seen[name] or { n = 0, answers = {}, kinds = 0 }
    local s = seen[name]
    s.n = s.n + 1
    if not s.answers[want] then s.answers[want] = true; s.kinds = s.kinds + 1 end
    if got ~= want then
      fails = fails + 1
      if fails <= 20 then
        io.stderr:write(("FAIL: %s(%s): the Lua says %s, the engine %s\n"):format(name, h:sub(1, 200), got, want))
      end
    end
  end
end
f:close()
-- positive evidence: every twin was asked, with every kind of answer
for name in pairs(ask) do
  local s = seen[name] or { n = 0, kinds = 0 }
  local kinds = name == "rule_402" and 5 or 2
  if s.n < 100 or s.kinds < kinds then
    fails = fails + 1
    io.stderr:write(("FAIL: %s: %d lines, %d answers in the fixture\n"):format(name, s.n, s.kinds))
  end
end
if fails > 0 then
  io.stderr:write(fails .. " failure(s)\n")
  os.exit(1)
end
print("cfm_waf_native_twins_test: ok")
