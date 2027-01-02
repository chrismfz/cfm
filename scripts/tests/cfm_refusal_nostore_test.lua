-- Structural test: every refusal of one client the edge answers carries
-- Cache-Control: private, no-store. A shared cache in front (a CDN: the edge
-- ban answers only proxied clients)
-- that kept one would serve it to every other visitor of the URL.
-- every refusal of cfm.lua's (403, 429, 431) goes through exit_refused. cPanel's ports are cfm-edge's.
-- Static reading with "--" line comments dropped (a comment can neither satisfy
-- nor trip a check); any ngx.exit spelling is caught.

local fails = 0
local function check(c, m)
  if c then return end
  fails = fails + 1
  io.stderr:write("FAIL: " .. m .. "\n")
end

local function lines_of(path)
  local f = assert(io.open(path, "rb"))
  local out = {}
  for l in f:lines() do
    -- drop a "--" comment (not inside a string on the lines checked here)
    out[#out + 1] = (l:gsub("%-%-.*$", ""))
  end
  f:close()
  return out
end

local HDR = 'ngx.header["Cache-Control"] = "private, no-store"'
local REFUSE = { "ngx.exit(403)", "ngx.exit(ngx.HTTP_FORBIDDEN)" }

-- cfm.lua: every ngx.exit goes through exit_refused, except a 444 (no
-- response at all) and the fail-closed 500 (an error, not a decision about
-- the client). Any other spelling — a literal status, CFG.block_code, an
-- ngx.HTTP_* constant, a variable — fails, so a new refusal cannot skip it.
do
  local L = lines_of("configs/lua/cfm.lua")
  local ALLOW = { ["444"] = true, ["ngx.HTTP_INTERNAL_SERVER_ERROR"] = true }
  local helper_at, helper_hdr, exits = nil, false, 0
  for i, l in ipairs(L) do
    if l:find("local function exit_refused(code)", 1, true) then helper_at = i end
    -- a call split over lines, or an alias, would hide its status from the
    -- check below: refuse both spellings outright.
    check(not l:find("ngx%.exit%s*%(%s*$"), "cfm.lua:" .. i .. " ngx.exit( with its status on another line")
    check(not l:find("=%s*ngx%.exit%s*$") and not l:find("=%s*ngx%.exit%s*[,;]"),
      "cfm.lua:" .. i .. " ngx.exit aliased")
    for arg in l:gmatch("ngx%.exit%s*%(([^)]*)%)") do
      arg = arg:gsub("^%s+", ""):gsub("%s+$", "")
      exits = exits + 1
      if arg == "code" then
        check(helper_at and i - helper_at <= 3, "cfm.lua:" .. i .. " ngx.exit(code) outside exit_refused")
      else
        check(ALLOW[arg], "cfm.lua:" .. i .. " ngx.exit(" .. arg .. ") without exit_refused")
      end
    end
    if helper_at and i > helper_at and i <= helper_at + 3 and l:find(HDR, 1, true) then
      helper_hdr = true
    end
  end
  check(helper_at ~= nil, "cfm.lua: exit_refused not found")
  check(helper_hdr, "cfm.lua: exit_refused does not set " .. HDR)
  check(exits >= 3, "cfm.lua: no ngx.exit read (the test no longer reads it)")
  local uses = 0
  for _, l in ipairs(L) do
    if l:find("exit_refused%(") and not l:find("local function exit_refused", 1, true) then uses = uses + 1 end
  end
  check(uses >= 14, "cfm.lua: expected >= 14 exit_refused calls, found " .. uses)
end

if fails > 0 then
  io.stderr:write(fails .. " failure(s)\n")
  os.exit(1)
end
print("cfm_refusal_nostore_test: ok")
