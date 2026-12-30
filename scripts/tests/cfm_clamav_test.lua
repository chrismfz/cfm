-- cfm_clamav: cfm-edge hands an upload over (cfm_upload_v1) and the Lua is done with it, whatever became of it; only
-- where cfm-edge says that the site's visitors wait (inline mode) does it ask for the verdict: it obeys the block
-- flag alone, and every failure lets the upload pass.
-- Run from the repo root: luajit scripts/tests/cfm_clamav_test.lua
local fails = 0
local function check(c, m) if not c then fails = fails + 1; io.stderr:write("FAIL: " .. m .. "\n") end end

local S        -- the request: method, uri, path, file, data, view (the WAF's), bridge
local reads, sent, encoded, removed, logs
_G.ngx = {
  req = {
    get_method = function() return S.method or "POST" end,
    read_body = function() reads = reads + 1 if S.on_read then S.on_read() end end,
    get_body_file = function() return S.file end,
    get_body_data = function() return S.data end,
  },
  socket = { tcp = function()
    local b = S.bridge or {}
    return {
      settimeout = function(_, ms) S.waited = ms end, close = function() end,
      connect = function() if b.refused then return nil, "refused" end return true end,
      send = function(_, s) sent[#sent + 1] = s if b.unsent then return nil, "closed" end return #s end,
      receive = function() if b.timeout then return nil, "timeout" end
        return b.raw or "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n" .. (b.json or '{"block":false}') end,
    }
  end },
  now = function() return 1000 end, log = function(_, ...) logs[#logs + 1] = table.concat({ ... }) end,
  WARN = 1, ERR = 2, DEBUG = 4,
}
package.path = "configs/lua/?.lua;" .. package.path
package.loaded["cjson"] = {
  encode = function(t) encoded = t return "PAYLOAD" end,
  decode = function(s)
    if s:find("malformed") then error("bad json") end
    return { block = s:find('"block":true', 1, true) ~= nil, signature = s:match('"signature":"([^"]*)"') }
  end,
}
package.loaded["resty.core.base"] = { get_request = function() return "r" end }
local ffi = require("ffi")
local M = require("cfm_clamav")
M.init({ token = "t", enabled = true, sock_path = "/x", inline_timeout_ms = 1234 })
local open, remove = io.open, os.remove
io.open = function(p, m)
  if tostring(p):find("^/var/lib/cfm/scanner/pending/") then return { write = function() end, close = function() end } end
  return open(p, m)
end
os.remove = function(p) removed[#removed + 1] = p end

local function request(s)
  S, reads, sent, removed, logs, encoded = s, 0, {}, {}, {}, nil
  ngx.ctx = { waf_body = s.view }
  ngx.var = { host = s.host or "A.test", uri = s.path or s.uri or "/up", request_uri = s.uri or "/up", request_id = "abcd1234" }
end
local arg, said, asked
local function edge(...) -- what cfm_upload_v1 answers, one after the other
  local rcs = { ... }
  asked = 0
  M._native(function(r, a)
    asked = asked + 1
    local s = function(x) return ffi.string(x.data, x.len) end
    said = table.concat({ r, s(a.ip), s(a.tag), s(a.waf), s(a.rule) }, "|")
    return rcs[asked]
  end, arg)
end

-- without cfm_upload_v1 (this luajit): nothing is handed over, nothing raises
request({ file = "/spool/1" })
check(M.notify("192.0.2.1") == nil and #sent == 0 and #logs == 0, "an older cfm-edge")
arg = ffi.new("cfm_upload_t")

-- cfm-edge's word is the end of it
for _, c in ipairs({ { { 0 }, 0 }, { { 1 }, 0 }, { { 3, 1 }, 1 }, { { 3, 0 }, 1 }, { { -1 }, 0 }, { { -5 }, 0 }, { { 3, -5 }, 1 } }) do
  request({ file = "/spool/1" }); edge(unpack(c[1]))
  check(M.notify("192.0.2.1", "WAF_X", "logonly", 605) == nil and #sent == 0 and reads == c[2] and asked == #c[1],
    table.concat(c[1], ",") .. ": sent " .. #sent .. ", read " .. reads .. ", asked " .. asked)
end
check(said == "r|192.0.2.1|WAF_X|logonly|605", said)
request({ method = "GET" }); edge(1); M.notify("192.0.2.1"); check(asked == 0, "no upload in a GET")
request({ method = "PUT" }); edge(1); M.notify("192.0.2.1"); check(asked == 1, "a PUT may be one")
M.init({ enabled = false }); request({}); edge(1); M.notify("192.0.2.1"); check(asked == 0, "the hook is off"); M.init({ enabled = true })

-- two at once: what the second leaves in the struct while the first reads its body is not the first's
local seen, first = {}, true
request({ on_read = function() M.notify("198.51.100.2", "OTHER", "none") collectgarbage() end })
M._native(function(_, a)
  seen[#seen + 1] = ffi.string(a.ip.data, a.ip.len) .. "|" .. ffi.string(a.tag.data, a.tag.len)
  if first then first = false return 3 end
  return 1
end, arg)
M.notify("192.0.2.1", "FIRST", "none")
check(table.concat(seen, " ") == "192.0.2.1|FIRST 198.51.100.2|OTHER 192.0.2.1|FIRST", table.concat(seen, " "))

-- inline
local FILE = 'Content-Disposition: form-data; name="f"; filename="a.zip"\r\n'
local function inline(s, ...)
  s.file = s.file or not s.data and "/spool/1" or nil
  request(s); edge(2)
  return M.notify("192.0.2.1", ...)
end
local r = inline({ view = FILE, bridge = { json = '{"block":true,"signature":"Win.X"}' } }, "WAF_X:Y", "logonly", 402)
check(type(r) == "table" and r.block and r.signature == "Win.X", "infected: blocked")
check(#sent == 1 and sent[1]:find("^POST /nginx/upload/scan ") and S.waited == 1234, "asked once, and waits so long")
check(encoded.host == "a.test" and encoded.body_file == "/spool/1" and encoded.already_copied == false and encoded.filename == "a.zip"
  and encoded.waf == "logonly" and encoded.waf_rule_id == "402" and encoded.reason == "WAF_X:Y" and #removed == 0, "what it says of it")
check(inline({ view = FILE }) == nil and #sent == 1 and encoded.waf == nil and encoded.waf_rule_id == nil, "clean; the WAF's part not reported")
for what, b in pairs({ refused = { refused = true }, timeout = { timeout = true }, unsent = { unsent = true }, garbage = { raw = "no http" },
  ["an error"] = { raw = 'HTTP/1.1 500 X\r\n\r\n{"block":true}' }, malformed = { json = '{malformed "block":true' } }) do
  check(inline({ view = FILE, bridge = b }) == nil, what .. ": it passes")
end

-- a body in memory goes through a file of our own, which the daemon removes, or we where it never heard of it
inline({ data = FILE })
check(encoded.already_copied and encoded.body_file:find("^/var/lib/cfm/scanner/pending/upload_1000000_192_0_2_1_abcd1234$") and #removed == 0, "in memory: " .. tostring(encoded.body_file))
inline({ data = FILE, bridge = { refused = true } }); check(#removed == 1, "removed again")
inline({ data = FILE, bridge = { unsent = true } }); check(#removed == 1, "and where it was not sent")

-- is there a file in it? (audit F17: a file part past what the WAF looked at)
check(inline({ view = ("x"):rep(32768) }) == nil and #sent == 1, "nothing in the WAF's view, more on disk")
check(inline({}) == nil and #sent == 1 and reads == 1, "no view, a body on disk")
inline({ view = 'name="q"\r\n\r\nhello', data = 'name="q"\r\n\r\nhello' }); check(#sent == 0, "a small form without a file")
inline({ data = "just=text" }); check(#sent == 0, "no view, no file")
inline({ view = ("x"):rep(32768), data = ("x"):rep(40000) .. FILE }); check(#sent == 1, "past the view, in memory")
inline({ data = 'FileNAME="a.php"' }); check(#sent == 1, "in any case")

io.open, os.remove = open, remove
if fails > 0 then io.stderr:write(fails .. " failure(s)\n") os.exit(1) end
print("cfm_clamav_test: ok")
