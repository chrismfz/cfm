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

-- the global cap: random Host headers cannot make it a line per request
do
  clr._warn_reset()
  local before = #logs
  for k = 1, 80 do
    mock({ cfm_upstream = "cfm_apache", host = "spray" .. k .. ".x key=v" }, DEL, { now = 5000 })
    clr.origin_setcookie_filter()
  end
  check(#logs - before == 50, "at most 50 warnings per window: " .. (#logs - before))
  check(logs[#logs]:find("key=v", 1, true) == nil, "the host is sanitised: " .. logs[#logs])
  clr._warn_reset()
end

-- a tab-padded name and a comma-joined line read as the browser reads them
do
  local N = mock({ cfm_upstream = "cfm_apache", host = "h" }, { "\tcfm_clearance\t=x", "cfm_clearance=deleted, foo=bar", SESS })
  check(clr.origin_setcookie_filter() == 2 and N.header["Set-Cookie"] == SESS, "tab-trimmed and comma-joined lines removed")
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

-- any letter case: nginx's $cookie_cfm_clearance ignores case, so a
-- differently cased copy could shadow the real one
for _, line in ipairs({ "CFM_CLEARANCE=1; Domain=.x.gr", "Cfm_ok=1", "cfm_CHAL=1", "CFM_clearance_P2083=1" }) do
  local N = mock({ cfm_upstream = "cfm_apache", host = "h" }, line)
  check(clr.origin_setcookie_filter() == 1 and N.header["Set-Cookie"] == nil, "removed in any case: '" .. line .. "'")
end

-- not challenge-owned: a site cookie that starts with cfm_, a name only
-- containing the word
for _, line in ipairs({ "cfm_mine=1", "CFM_MINE=1", "cfm_clearance_px=1",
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

-- a cleared visitor's response: the only cfm_ line is the edge's own, so the
-- cheap read decides and the full read never runs
do
  local EDGE = "cfm_clearance=minted; Path=/; HttpOnly"
  local full = 0
  for _, sc in ipairs({ EDGE, { SESS, EDGE } }) do
    local N = mock({ cfm_upstream = "cfm_apache", host = "h", cfm_edge_sc = EDGE }, sc)
    local real = N.resp.get_headers
    N.resp.get_headers = function(n) full = full + 1; return real(n) end
    check(clr.origin_setcookie_filter() == 0, "edge-only cfm_ line: nothing removed")
  end
  check(full == 0, "edge-only cfm_ line: no full header read (" .. full .. ")")
end

-- a line only NEARLY equal to the edge's (another case, an extra attribute)
-- is the origin's and goes: the edge exemption is byte-exact
do
  local EDGE = "cfm_clearance=minted; Path=/; HttpOnly"
  for _, other in ipairs({ EDGE:upper(), EDGE .. "; Domain=.x.gr", "cfm_clearance=minted" }) do
    local N = mock({ cfm_upstream = "cfm_apache", host = "h", cfm_edge_sc = EDGE }, { EDGE, other })
    local n = clr.origin_setcookie_filter()
    check(n == 1 and N.header["Set-Cookie"] == EDGE, "near-copy of the edge line removed: '" .. other .. "'")
  end
end

-- an ngx.header read stops at 100 values: a deletion at position 101 must
-- still be found by the full read
do
  local all = {}
  for i = 1, 120 do all[i] = "c" .. i .. "=1" end
  all[110] = DEL
  local first100 = {}
  for i = 1, 100 do first100[i] = all[i] end
  local N = mock({ cfm_upstream = "cfm_apache", host = "h" }, first100)
  N.resp.get_headers = function() return { ["set-cookie"] = all } end
  local n = clr.origin_setcookie_filter()
  local h = N.header["Set-Cookie"]
  check(n == 1 and type(h) == "table" and #h == 119, "a deletion past the 100th value is removed: " .. tostring(n))
end

-- the lines cfm-edge has too (its modules/cfm_clear/tests/setcookies.txt, the same file)
do
  local n = 0
  for l in io.lines("scripts/tests/fixtures/clearance_setcookies.txt") do
    if l:sub(1, 1) ~= "#" then
      local want, edge, line = l:match("^(%w+)\t([^\t]*)\t(.*)$")
      edge, line = edge == "-" and "" or edge:gsub("\\n", "\n"), line:gsub("\\t", "\t")
      local N = mock({ cfm_upstream = "cfm_apache", host = "h", cfm_edge_sc = edge }, line)
      local removed = clr.origin_setcookie_filter()
      check(removed == (want == "remove" and 1 or 0) and (N.header["Set-Cookie"] == nil) == (want == "remove"), "shared: " .. l)
      n = n + 1
    end
  end
  check(n >= 40, "shared lines read: " .. n)
end

-- what it took out is counted: behind cfm-edge's guard, what that one missed
do
  local d = { store = {} }
  function d:get(k) return self.store[k] end
  function d:set(k, v) self.store[k] = v; return true end
  function d:add(k, v) if self.store[k] ~= nil then return false end self.store[k] = v; return true end
  function d:incr(k, by) if self.store[k] == nil then return nil, "not found" end self.store[k] = self.store[k] + by; return self.store[k] end
  local N = mock({ cfm_upstream = "cfm_apache", host = "h" }, { DEL, DEL_DOM, SESS })
  N.shared, N.time = { cfm_metrics = d }, function() return 77 end
  local st, asked = nil, 0
  package.loaded["cfm_native"] = { status = function() asked = asked + 1; return st end }
  -- no guard (an older cfm-edge, an older config): the Lua's own work, no miss
  for _, x in ipairs({ false, {}, { clear = {} }, { clear = { guard = false } } }) do
    st = x or nil
    N.header["Set-Cookie"] = { DEL, SESS }
    check(clr.origin_setcookie_filter() == 1 and next(d.store) == nil, "without the guard nothing is counted")
  end
  st = { clear = { guard = true } }
  N.header["Set-Cookie"] = { DEL, DEL_DOM, SESS }
  check(clr.origin_setcookie_filter() == 2 and d.store["clr:setcookie_missed"] == 2 and d.store["clr:setcookie_missed_at"] == 77, "two lines counted")
  N.header["Set-Cookie"], asked = SESS, 0
  check(clr.origin_setcookie_filter() == 0 and d.store["clr:setcookie_missed"] == 2 and asked == 0, "nothing removed, nothing asked or counted")
  package.loaded["cfm_native"] = { status = function() error("x") end }
  N.header["Set-Cookie"] = DEL
  check(clr.origin_setcookie_filter() == 1 and N.header["Set-Cookie"] == nil, "a fault in the count costs nothing")
  package.loaded["cfm_native"] = nil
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

-- conf: the HTTP (9080) and HTTPS (9043) servers each run the filter, first,
-- unconditionally, in their server-level header_filter_by_lua_block, and no
-- location in them has a header filter of its own (it would REPLACE the
-- server-level block for that location: the filter would silently stop).
local function server_body(conf, listen)
  local i = conf:find(listen, 1, true)
  if not i then return nil end
  local j = conf:find("\n    server {", i, true) or #conf
  return conf:sub(i, j)
end
local function strip_comments(block)
  local out = {}
  for line in block:gmatch("[^\n]*") do
    out[#out + 1] = (line:gsub("%-%-.*$", ""):gsub("#.*$", ""))
  end
  return table.concat(out, "\n")
end
for _, f in ipairs({ "configs/cfm-edge.conf" }) do
  local fh = io.open(f, "r")
  check(fh ~= nil, f .. " readable")
  if fh then
    local conf = fh:read("*a"); fh:close()
    for _, listen in ipairs({ "listen 9080;", "listen 9043 ssl;" }) do
      local body = server_body(conf, listen)
      check(body ~= nil, f .. ": " .. listen .. " server found")
      if body then
        local where = f .. " " .. listen .. ": "
        -- every header_filter_by_lua* line in this server, by indentation:
        -- exactly one, at server level (8 spaces)
        local n_server, n_other = 0, 0
        for line in body:gmatch("[^\n]+") do
          local ind, rest = line:match("^(%s*)(header_filter_by_lua[%w_]*)")
          if rest then
            if ind == "        " and rest == "header_filter_by_lua_block" then n_server = n_server + 1
            else n_other = n_other + 1 end
          end
        end
        check(body:find("\n        cfm_clear_guard on;\n", 1, true) ~= nil, where .. "cfm_clear_guard on, at server level")
        check(select(2, body:gsub("\n%s*cfm_clear_guard%s", "")) == 1, where .. "and nothing that turns it off")
        check(n_server == 1, where .. "one server-level header_filter_by_lua_block, got " .. n_server)
        check(n_other == 0, where .. "no other header_filter_by_lua* (a location-level one replaces the server's), got " .. n_other)
        -- the block itself, to its closing brace at server indentation
        local hs = body:find("\n        header_filter_by_lua_block {\n", 1, true)
        local he = hs and body:find("\n        }\n", hs + 1, true)
        check(hs ~= nil and he ~= nil, where .. "block found")
        if hs and he then
          local block = strip_comments(body:sub(hs, he))
          local req = block:find('local okk, clr = pcall(require, "cfm_clearance")', 1, true)
          local call = block:find("local okf, errf = pcall(clr.origin_setcookie_filter)", 1, true)
          check(req ~= nil and call ~= nil and req < call, where .. "requires cfm_clearance and calls origin_setcookie_filter (uncommented)")
          -- first: nothing in the block runs before it
          local before = req and block:sub(1, req - 1):gsub("header_filter_by_lua_block {", ""):gsub("%s", "") or "x"
          check(before == "", where .. "the filter is the first statement in the block: " .. before:sub(1, 60))
          local micro = block:find("cache.micro_setcookie_filter", 1, true)
          if micro then check(call ~= nil and call < micro, where .. "before micro_setcookie_filter") end
        end
      end
    end
  end
end

-- the names are exactly the ones the challenge sets: Go's literals and
-- clearanceCookieName, and the panel's scoped name
do
  local fh = io.open("internal/webdetector/challenge_server.go", "r")
  check(fh ~= nil, "challenge_server.go readable")
  if fh then
    local go = fh:read("*a"); fh:close()
    local seen = 0
    for name in go:gmatch('Name:%s+"(cfm_[%w_]+)"') do
      seen = seen + 1
      check(clr.is_challenge_cookie(name), "Go sets " .. name .. ": the filter must own it")
    end
    check(seen >= 2, "found Go's literal cookie names (cfm_ok, cfm_chal): " .. seen)
    check(go:find('return "cfm_clearance"', 1, true) ~= nil and go:find('return "cfm_clearance_p" + port', 1, true) ~= nil,
      "clearanceCookieName still returns cfm_clearance / cfm_clearance_p<port>")
  end
  local fp = io.open("configs/lua/cfm_panel.lua", "r")
  if fp then
    local p = fp:read("*a"); fp:close()
    check(p:find('return "cfm_clearance_p" .. port', 1, true) ~= nil, "cfm_panel.lua scoped name unchanged")
  end
  check(clr.is_challenge_cookie("cfm_clearance_p2083") and clr.is_challenge_cookie("cfm_clearance_p443"), "panel names owned")
end

if fails > 0 then
  io.stderr:write(fails .. " failure(s)\n")
  os.exit(1)
end
print("cfm_clearance_origin_setcookie_test: ok")
