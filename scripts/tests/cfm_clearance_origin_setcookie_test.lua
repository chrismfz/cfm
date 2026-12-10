-- cfm_clearance.origin_setcookie_filter: an origin response may not set or
-- delete the challenge's own cookies (a cookie-consent plugin deleted
-- cfm_clearance on the first page after a solve: a challenge loop, earth
-- www.eydamth.gr 2026-12-10). The challenge server's own answers and the
-- edge's own lines are left alone; the site's other cookies too. The conf
-- half: both web servers run it at server level, before the micro filter.

package.path = "configs/lua/?.lua;" .. package.path
package.loaded["cjson.safe"] = package.loaded["cjson.safe"] or { encode = function() return "{}" end, decode = function() return nil end }
package.loaded["bit"] = package.loaded["bit"] or require("bit")

local fails = 0
local function check(cond, msg)
  if cond then return end
  fails = fails + 1
  io.stderr:write("FAIL: " .. msg .. "\n")
end

local logs = {}
local function mock(vars, sc, opts)
  opts = opts or {}
  local header = { ["Set-Cookie"] = sc }
  local N = {
    var = vars, header = header, WARN = "warn", ERR = "err",
    now = function() return opts.now or 1000 end,
    log = function(_, ...) logs[#logs + 1] = table.concat({ ... }) end,
  }
  if not opts.no_resp then
    N.resp = { get_headers = function(n)
      assert(n == 0, "reads every line (get_headers(0))")
      return { ["set-cookie"] = header["Set-Cookie"] }
    end }
  end
  _G.ngx = N
  return N
end

local clr = require "cfm_clearance"
local DEL = "cfm_clearance=deleted; expires=Thu, 01-Jan-1970 00:00:01 GMT; Max-Age=0"
local DEL_DOM = DEL .. "; domain=.eydamth.gr"
local SESS = "13c2cf4b00a5e835a6934e73ec1768da=82908b34; path=/; HttpOnly"

-- the incident: Joomla session + the consent plugin's two deletions
do
  local N = mock({ cfm_upstream = "cfm_apache", host = "www.eydamth.gr", cfm_edge_sc = "" },
    { SESS, DEL, DEL_DOM, "othertest=deleted; Max-Age=0" })
  local n = clr.origin_setcookie_filter()
  check(n == 2, "both cfm_clearance deletions removed: " .. tostring(n))
  local h = N.header["Set-Cookie"]
  check(type(h) == "table" and #h == 2 and h[1] == SESS and h[2] == "othertest=deleted; Max-Age=0",
    "the site's own lines stay, in order")
  check(#logs == 1 and logs[1]:find("host=www.eydamth.gr", 1, true) ~= nil, "one warning naming the host")
end

-- the warning is throttled per host
do
  mock({ cfm_upstream = "cfm_apache", host = "www.eydamth.gr" }, DEL, { now = 1100 })
  clr.origin_setcookie_filter()
  check(#logs == 1, "a second removal within the window logs nothing: " .. #logs)
  mock({ cfm_upstream = "cfm_apache", host = "other.gr" }, DEL, { now = 1100 })
  clr.origin_setcookie_filter()
  check(#logs == 2, "another host logs once")
  mock({ cfm_upstream = "cfm_apache", host = "www.eydamth.gr" }, DEL, { now = 1000 + 601 })
  clr.origin_setcookie_filter()
  check(#logs == 3, "the same host logs again after the window")
end

-- every challenge-owned name, every origin upstream; a single string header
for _, up in ipairs({ "cfm_apache", "cfm_apache_static", "cfm_apache_micro" }) do
  for _, line in ipairs({ "cfm_clearance=x; Path=/", "cfm_ok=x", "cfm_chal=x; Path=/",
                          "cfm_clearance_p2083=x", " cfm_clearance =x" }) do
    local N = mock({ cfm_upstream = up, host = "h" }, line)
    local n = clr.origin_setcookie_filter()
    check(n == 1 and N.header["Set-Cookie"] == nil, up .. ": removed '" .. line .. "'")
  end
  local N = mock({ cfm_upstream = up, host = "h" }, { "cfm_ok=1", SESS })
  clr.origin_setcookie_filter()
  check(N.header["Set-Cookie"] == SESS, up .. ": one line left is a plain string")
end

-- not challenge-owned: a site cookie that starts with cfm_, other cases,
-- a name only containing the word
for _, line in ipairs({ "cfm_mine=1", "CFM_CLEARANCE=1", "Cfm_ok=1", "cfm_clearance_px=1",
                        "cfm_clearance_p=1", "xcfm_clearance=1", "a=cfm_clearance=1", "nopair" }) do
  local N = mock({ cfm_upstream = "cfm_apache", host = "h" }, line)
  local n = clr.origin_setcookie_filter()
  check(n == 0 and N.header["Set-Cookie"] == line, "kept: '" .. line .. "'")
end

-- the challenge server's answers set and revoke these cookies themselves
for _, up in ipairs({ "cfm_own", "cfm_challenge", "cfm_challenge_resume", "cfm_block", "cfm_block_rule", "" }) do
  local N = mock({ cfm_upstream = up, host = "h" }, { "cfm_clearance=tok; Path=/", "cfm_ok=1" })
  local n = clr.origin_setcookie_filter()
  check(n == 0 and #N.header["Set-Cookie"] == 2, "upstream '" .. up .. "' untouched")
end

-- the edge's own refreshed clearance on an origin response stays; the
-- origin's deletion next to it goes
do
  local EDGE = "cfm_clearance=minted; Path=/; HttpOnly; Secure; SameSite=Lax"
  local N = mock({ cfm_upstream = "cfm_apache_micro", host = "h", cfm_edge_sc = "cfm_prev=1\n" .. EDGE },
    { DEL, SESS, EDGE })
  local n = clr.origin_setcookie_filter()
  local h = N.header["Set-Cookie"]
  check(n == 1 and type(h) == "table" and #h == 2 and h[1] == SESS and h[2] == EDGE,
    "edge line kept, origin deletion removed")
end

-- nothing to do
do
  local N = mock({ cfm_upstream = "cfm_apache", host = "h" }, nil)
  check(clr.origin_setcookie_filter() == 0 and N.header["Set-Cookie"] == nil, "no Set-Cookie: no-op")
  _G.ngx = nil
  check(clr.origin_setcookie_filter() == 0, "no ngx: no-op")
end

-- without ngx.resp, a list of 100+ lines may be truncated: left alone
do
  local big = {}
  for i = 1, 100 do big[i] = "c" .. i .. "=1" end
  big[1] = DEL
  local N = mock({ cfm_upstream = "cfm_apache", host = "h" }, big, { no_resp = true })
  check(clr.origin_setcookie_filter() == 0 and #N.header["Set-Cookie"] == 100, "truncated read left alone")
  local N2 = mock({ cfm_upstream = "cfm_apache", host = "h" }, { DEL, SESS }, { no_resp = true })
  check(clr.origin_setcookie_filter() == 1 and N2.header["Set-Cookie"] == SESS, "ngx.header fallback works")
end

clr._warn_reset()

-- conf: the HTTP (9080) and HTTPS (9043) servers each run the filter in their
-- server-level header_filter_by_lua_block, and on HTTPS before the micro filter
local function server_body(conf, listen)
  local i = conf:find(listen, 1, true)
  if not i then return nil end
  local j = conf:find("\n    server {", i, true) or #conf
  return conf:sub(i, j)
end
for _, f in ipairs({ "configs/openresty.conf", "configs/angie.conf", "configs/cfm-edge.conf" }) do
  local fh = io.open(f, "r")
  check(fh ~= nil, f .. " readable")
  if fh then
    local conf = fh:read("*a"); fh:close()
    for _, listen in ipairs({ "listen 9080;", "listen 9043 ssl;" }) do
      local body = server_body(conf, listen)
      check(body ~= nil, f .. ": " .. listen .. " server found")
      if body then
        local hf = body:find("\n        header_filter_by_lua_block {", 1, true)
        check(hf ~= nil, f .. " " .. listen .. ": server-level header_filter_by_lua_block")
        local call = body:find("clr.origin_setcookie_filter", 1, true)
        check(call ~= nil and hf ~= nil and call > hf, f .. " " .. listen .. ": calls origin_setcookie_filter in it")
        local micro = body:find("cache.micro_setcookie_filter", 1, true)
        if micro then
          check(call ~= nil and call < micro, f .. " " .. listen .. ": before micro_setcookie_filter")
        end
      end
    end
  end
end

if fails > 0 then
  io.stderr:write(fails .. " failure(s)\n")
  os.exit(1)
end
print("cfm_clearance_origin_setcookie_test: ok")
