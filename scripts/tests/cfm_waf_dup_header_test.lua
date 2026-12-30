-- A repeated request header arrives from ngx.req.get_headers() as a Lua table.
-- Pins the places that took one as a string:
--   * a detector called :match on it, so two
--     Content-Type headers made check() raise; cfm.lua fails open, and every
--     rule after it (traversal 101/103, the 10xxx CVE legs, ...) went unrun;
--   * cfm.lua's /nginx/ip push carried UA / Referer / Content-Type as a table,
--     which cjson encodes as an array and the daemon's string field refuses:
--     the whole push (ban, cfm.waf.log, history, v2 mark) was dropped;
--   * the auth-burst detectors' key host (an undeclared global, now an
--     explicit nil): counters stay per IP across vhosts.

_G.ngx = {
  now           = function() return 1000 end,
  decode_base64 = function(_) return nil end,
  log           = function(_, _) end,
  ERR           = 0, WARN = 1, INFO = 2,
}

package.path = "configs/lua/?.lua;" .. package.path
local waf = require("cfm_waf")
local det = require("cfm_waf_detectors")

local fails = 0
local function check(cond, msg)
  if cond then return end
  fails = fails + 1
  io.stderr:write("FAIL: " .. msg .. "\n")
end

local CHROME = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 " ..
               "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"

-- ── check(): the late rules still run ──────────────────────────────────────
local body = "--XB\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.txt\"\r\n" ..
             "Content-Type: text/plain\r\n\r\nhello\r\n--XB--\r\n"
dofile("scripts/tests/waf_engine_stub.lua").says({ { 101, "TRAVERSAL" } }) -- it has no Lua
local ok2, hit, reason, _, action, _, rule_id = pcall(waf.check, {
  uri = "/index.php", args = "file=../../../../etc/passwd", method = "POST",
  ip = "203.0.113.9", body = body,
  headers = {
    ["content-type"]   = { "multipart/form-data; boundary=XB", "text/plain" },
    ["user-agent"]     = CHROME,
    ["content-length"] = tostring(#body),
  },
})
check(ok2, "check() must not raise on a repeated Content-Type (" .. tostring(hit) .. ")")
check(ok2 and hit == true and rule_id == 101 and action == "block",
      "traversal 101 still blocks behind a repeated Content-Type (got " ..
      tostring(reason) .. "/" .. tostring(action) .. "/" .. tostring(rule_id) .. ")")

-- ── cfm.lua: the push carries strings ───────────────────────────────────────
do
  local f = assert(io.open("configs/lua/cfm.lua", "r"))
  local src = f:read("*a"); f:close()
  for _, h in ipairs({ "user-agent", "referer", "content-type" }) do
    check(src:find('push_header(req_headers["' .. h .. '"])', 1, true) ~= nil,
          "cfm.lua push passes " .. h .. " through push_header")
    check(src:find('=%s*req_headers%["' .. h:gsub("%-", "%%-") .. '"%],') == nil,
          "cfm.lua push must not carry raw req_headers[\"" .. h .. "\"]")
  end
  -- Run the helper itself, against the real cfm_waf_util.
  local fn_src = src:match("\n(local function push_header%(v%).-\nend)\n")
  check(fn_src ~= nil, "push_header found in cfm.lua")
  if fn_src then
    local env = setmetatable({ wutil_ok = true, wutil = require("cfm_waf_util") }, { __index = _G })
    local chunk = assert(loadstring(fn_src .. "\nreturn push_header"))
    setfenv(chunk, env)
    local push_header = chunk()
    check(push_header("curl/8") == "curl/8", "a single header passes through")
    check(push_header(nil) == nil, "an absent header stays absent")
    check(push_header({ "", "b", "c" }) == "b", "a repeated header is its first non-empty value")
    check(push_header({}) == nil, "an empty table is absent")
    check(push_header({ "a", "b" }) == "a", "the first of two values")
    check(push_header({ 1, {} }) == nil, "non-string values are never sent")
  end
end

if fails > 0 then
  io.stderr:write(("cfm_waf dup-header tests: %d FAILED\n"):format(fails))
  os.exit(1)
end
print("ok: repeated request headers (push strings)")
