-- scripts/waf_corpus/sqli_shape_candidates.lua: false-positive read of
-- candidate shapes for rule 334, over edge access-log lines on stdin.
--   zcat -f access.log* | LC_ALL=C grep -aiE "$PRE" | luajit <this> /var/lib/cfm/lua
--   PRE='select|concat|case(%20|\+| )when|order(%20|\+|%2520)+by|(=|%3d)[0-9]'
-- Each shape has a strict form (S, the proposal) and a broad one (B, what lies
-- around it). One TSV line per shape hit: shape, form, `old` when 301 / 309 /
-- 319 / 334 hit already or `new` (`?`: this checkout has none of them, whose Lua is gone; a
-- checkout of commit b4056124 or before has), O (origin answered) or E, status, UA class,
-- host, a per-run client number, and the text around the match with every word
-- outside a SQL list masked (w, 9). No value or address is printed.
package.path = arg[1] .. "/?.lua;" .. package.path
ngx = { now = os.time, log = function() end, decode_base64 = function() end, WARN = 4, ERR = 3 }
local util = require("cfm_waf_util"); require("cfm_waf") -- wires the detectors to util
local det = require("cfm_waf_detectors")
local KEEP = {}
for w in ([[select union all distinct order by from where and or case when then else end concat as null
 sleep char chr limit insert update delete group having not like in is user version database]]):gmatch("%S+") do KEEP[w] = true end
local function mask(s)
  s = s:gsub("[%c\128-\255]+", "~"):gsub("0x%x+", "0X"):gsub("%w+", function(w)
    if KEEP[w] or w == "0X" then return w end
    return w:match("^%d+$") and "9" or "w" end)
  return s
end
local function union(s, strict)
  local i = 1
  for _ = 1, 16 do
    local _, e = s:find("union", i, true); if not e then return end
    local p = s:match("^ ?all()", e + 1) or s:match("^ ?distinct()", e + 1) or e + 1
    local q = s:match("^ ?%(? ?select ?()", p)
    if q and not strict then return e - 4 end
    if q then
      local z = s:match("^'[^'&]*' ?()", q) or s:match('^"[^"&]*" ?()', q)
      if z and (s:sub(z, z + 1) == "||" or s:match("^cha?r%(", z) or s:match("^%(", z)) then return e - 4 end
      z = s:match("^[%a_][%w_]* ?%b() ?()", q)
      if z and (s:match("^[,)&#]", z) or s:sub(z, z + 1) == "--" or z > #s) then return e - 4 end
    end
    i = e + 1
  end
end
local function f(p) return function(s) return (s:find(p)) end end
local function semi(s)
  for _, k in ipairs { "and", "or" } do local b = s:find("; ?" .. k .. " (%d+) ?= ?%1%f[%D]"); if b then return b end end
end
local C = {
  { "UNION", function(s) return union(s, true) end, function(s) return union(s) end },
  { "ORDER_BY", function(s) return s:find("%f[%w]order by %d+ ?%-%- ?%w*%f[&%z]") end, f("%f[%w]order by %d") },
  { "CASE_WHEN", f("%( ?case when ?%(? ?%d+ ?= ?%d"), f("case when") },
  { "SELECT_MUL", f("%( ?select ?%(? ?%d+ ?%* ?%d+ ?%)"), f("%( ?select ") },
  { "CONCAT_HEX", f("%f[%w]concat ?%( ?0x%x%x"), f("concat ?%(") },
  { "SEMI_TAUT", semi, f("; ?[ao][nr]d? %d") },
}
local lines, ids, nid = 0, {}, 0
for l in io.lines() do
  lines = lines + 1
  local m = l:gsub('"([^"]*)"', function(x) return '"' .. (" "):rep(#x) .. '"' end)
  local function fld(k)
    local _, e = m:find(" " .. k .. "=", 1, true); if not e then return "" end
    if l:sub(e + 1, e + 1) == '"' then return l:match('^[^"]*', e + 2) end
    return l:match("^%S*", e + 1)
  end
  local path, q = fld("uri"):match("^([^?]*)%??(.*)$")
  local raw = util.scan_str(path or "", q or "")
  local sc = util.strip_sql_comments_query(raw)
  local s = sc:gsub("[+%s]+", " ")
  local old
  for _, c in ipairs(C) do
    for form = 2, 3 do
      local at = c[form](s)
      if at then
        if old == nil then
          old = not det.detect_sqli_shape and "?" or (det.detect_sqli(sc, s) or det.detect_sqli_probe(sc, s)
            or det.detect_sqli_blind_lexical(sc, s) or det.detect_sqli_union_variant(sc, s)
            or det.detect_sqli_shape(raw, s)) and "old" or "new"
        end
        local ip = fld("cf"); if ip == "" or ip == "-" then ip = fld("client") end
        if not ids[ip] then nid = nid + 1; ids[ip] = nid end
        local ua = fld("ua"):lower()
        local b = (ua:find("bot") or ua:find("crawl") or ua:find("spider") or ua:find("externalhit") or ua:find("python") or ua:find("curl")) and "b" or "u"
        io.write(table.concat({ c[1], form == 2 and "S" or "B", old, fld("ust"):match("^%d") and "O" or "E", fld("status"), b,
          fld("host"):sub(1, 60), "c" .. ids[ip], mask(s:sub(math.max(1, at - 24), at + 70)) }, "\t"), "\n")
        if form == 2 then break end
      end
    end
  end
end
io.stderr:write("lines=", lines, "\n")
