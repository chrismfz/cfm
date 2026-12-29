-- scripts/waf_corpus/replay_body_facts.lua — run the WAF's body-facts rules
-- (418, 419, 420) over cfm-edge's body_facts.log, to measure a rule change on
-- every body a node has seen instead of waiting days for live hits
-- (docs/waf.md "Replaying the body facts").
--
-- Reads body_facts.log lines on stdin (`<ts> <ip> <host> <METHOD> <uri> <facts>`)
-- and runs cfm_waf.check() on each line's parsed facts, with the line's method
-- and URI and a placeholder body, so every rule that reads the facts and the
-- request line decides as it would at the edge. Prints one TSV line per 418 /
-- 419 / 420 hit (rule, reason, method, path, timestamp, facts) on stdout and a
-- summary on stderr.
--
--   zcat -f /var/log/cfm-edge/body_facts.log* | \
--     luajit replay_body_facts.lua [--lua DIR] [--since TS] [--skip-ip IP]...
--
-- --lua     the cfm Lua modules (default /var/lib/cfm/lua, the node's own)
-- --since   only lines at or after this timestamp, compared as a string: write
--           it as the log does (ISO, the node's time zone), e.g.
--           2026-12-17T02:45 for the time the node got the parser measured
-- --skip-ip leave a client out (an operator's own test address)
--
-- Where it differs from the live WAF: it cannot see cfm.lua's gates before
-- the WAF (a body the edge did not read for it, waf_body_gate, still counts);
-- it skips /cpsess URIs on every host, not only the cPanel proxy subdomains
-- (Step 0d); it passes the logged URI as written, where the edge passes the
-- normalised one; and, as at the edge, a rule that blocks first ends the
-- check, so a body another rule already blocks is not among their hits.
-- Read-only: it writes nothing but its output.

local lua_dir, since, skip = "/var/lib/cfm/lua", nil, {}
local i = 1
while arg[i] do
  local a = arg[i]
  if a == "--lua" then lua_dir = arg[i + 1]; i = i + 2
  elseif a == "--since" then since = arg[i + 1]; i = i + 2
  elseif a == "--skip-ip" then skip[arg[i + 1] or ""] = true; i = i + 2
  else io.stderr:write("unknown argument: ", a, "\n"); os.exit(2) end
end

package.path = lua_dir .. "/?.lua;" .. package.path
_G.ngx = _G.ngx or {
  now = function() return os.time() end,
  decode_base64 = function() return nil end,
  log = function() end,
  ERR = 0, WARN = 1, INFO = 2, NOTICE = 3,
  var = {}, ctx = {}, shared = {},
}
local waf = require("cfm_waf")

local lines, read, hits, errors, malformed, unparsed = 0, 0, 0, 0, 0, 0
-- lines whose facts are incomplete: cut (an older cfm-edge) or with parts
-- with evidence the line could not list (hidden=, cfm-edge #68)
local cut_lines, hidden_lines = 0, 0
local by = {}
for line in io.lines() do
  lines = lines + 1
  local ts, ip, _, m, uri, facts = line:match("^(%S+) (%S+) (%S+) (%S+) (%S+) (.*)$")
  if not ts and line ~= "" then malformed = malformed + 1 end
  local hid = ts and facts:match(" hidden=(%d+)")
  if ts and (not since or ts >= since) and not skip[ip] and not uri:find("^/cpsess") then
    if facts:find(" cut=1", 1, true) then cut_lines = cut_lines + 1 end
    if hid and hid ~= "0" then hidden_lines = hidden_lines + 1 end
  end
  if ts and (not since or ts >= since) and not skip[ip] and not uri:find("^/cpsess")
     and (facts:find("!", 1, true) or facts:find("~mm", 1, true)
          or facts:find(" glued=1", 1, true) or (hid and hid ~= "0")) then
    read = read + 1
    local okp, f = pcall(waf.parse_body_facts, facts)
    if not (okp and f) then unparsed = unparsed + 1 end
    if okp and f then
      local path, args = uri:match("^([^?]*)%??(.*)$")
      local ok, _, _, _, _, list = pcall(waf.check, {
        uri = path, args = args, raw_uri = uri, method = m, ip = "192.0.2.1",
        headers = { ["Content-Type"] = "application/x-www-form-urlencoded" },
        body = "x=1", body_facts = f,
      })
      if not ok then
        errors = errors + 1
      elseif type(list) == "table" then
        for _, h in ipairs(list) do
          local rid = h.waf_rule_id
          if rid == 418 or rid == 419 or rid == 420 then
            hits = hits + 1
            local reason = tostring(h.reason)
            by[reason] = (by[reason] or 0) + 1
            io.write(rid, "\t", reason, "\t", m, "\t", path, "\t", ts, "\t", facts, "\n")
          end
        end
      end
    end
  end
end

-- A line or facts it could not read is counted, never dropped silently: a
-- changed log format must show here, not as a quiet hits=0.
io.stderr:write(("#replay lines=%d candidates=%d hits=%d errors=%d malformed=%d unparsed=%d cut=%d hidden=%d\n")
  :format(lines, read, hits, errors, malformed, unparsed, cut_lines, hidden_lines))
local keys = {}
for k in pairs(by) do keys[#keys + 1] = k end
table.sort(keys)
for _, k in ipairs(keys) do io.stderr:write(("#  %6d  %s\n"):format(by[k], k)) end
