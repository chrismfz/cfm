-- cfm_clamav hands an upload to cfm-edge (cfm_upload_v1), and does its own work only where that says it does not:
-- a site in inline mode, no policy, a failure, an older cfm-edge.
-- Run from the repo root: luajit scripts/tests/cfm_clamav_native_test.lua
local sent, reads = 0, 0
local spooled = "/spool/req"
_G.ngx = {
  req = {
    get_method = function() return "POST" end,
    read_body = function() reads = reads + 1 end,
    get_body_file = function() return spooled end,
    get_body_data = function() end,
  },
  ctx = {},
  var = { host = "a.test", uri = "/up", content_type = "multipart/form-data; boundary=b", request_uri = "/up" },
  socket = { tcp = function()
    return { settimeout = function() end, connect = function() return true end, close = function() end,
             send = function(_, s) if s:find("^POST") then sent = sent + 1 end return #s end,
             receive = function() return "HTTP/1.1 200 OK" end }
  end },
  timer = { at = function() return true end },
  now = function() return 1000 end, log = function(_, ...) error(table.concat({ ... })) end,
  WARN = 1, ERR = 2, DEBUG = 4,
}
package.path = "configs/lua/?.lua;" .. package.path
package.preload["cjson"] = function() return { encode = function() return "{}" end } end
package.preload["resty.core.base"] = function() return { get_request = function() return "r" end } end
local ffi = require("ffi")
local M = require("cfm_clamav")
M.init({ token = "t", enabled = true, scan_default = true, sock_path = "/x" })

-- this luajit has no cfm_upload_v1: the Lua does all of it
M.notify("192.0.2.1", nil, "none")
assert(sent == 1, "an older cfm-edge")

local arg = ffi.new("cfm_upload_t")
local said
local function with(...)
  local rcs, n = { ... }, 0
  M._native(function(r, a)
    n = n + 1
    local s = function(x) return ffi.string(x.data, x.len) end
    said = table.concat({ r, s(a.ip), s(a.tag), s(a.waf), s(a.rule) }, "|")
    return rcs[n]
  end, arg)
  sent, reads = 0, 0
  assert(M.notify("192.0.2.1", "WAF_X", "logonly", 605) == nil)
  assert(n == #rcs, "asked " .. n)
  return sent, reads
end
local function is(rcs, want_sent, want_reads)
  local s, r = with(unpack(rcs))
  assert(s == want_sent and r == want_reads, table.concat(rcs, ",") .. ": sent " .. s .. ", read " .. r)
end
is({ 0 }, 0, 0)
is({ 1 }, 0, 0)
assert(said == "r|192.0.2.1|WAF_X|logonly|605", said)
is({ 3, 1 }, 0, 1)
is({ 3, 0 }, 0, 1)
-- its own work, which reads the body again: nothing is read twice by nginx
is({ 2 }, 1, 1)
is({ -1 }, 1, 1)
is({ -5 }, 1, 1)
is({ 3, -5 }, 1, 2)
-- two at once: what the second leaves in the struct while the first reads its body is not the first's
local seen, first = {}, true
M._native(function(_, a)
  seen[#seen + 1] = ffi.string(a.ip.data, a.ip.len) .. "|" .. ffi.string(a.tag.data, a.tag.len)
  if first then first = false return 3 end
  return 1
end, arg)
local read_body = ngx.req.read_body
ngx.req.read_body = function() M.notify("198.51.100.2", "OTHER", "none") collectgarbage() end
M.notify("192.0.2.1", "FIRST", "none")
ngx.req.read_body = read_body
assert(table.concat(seen, " ") == "192.0.2.1|FIRST 198.51.100.2|OTHER 192.0.2.1|FIRST", table.concat(seen, " "))
M._native(false)
sent = 0
M.notify("192.0.2.1")
assert(sent == 1)
print("ok: cfm_clamav hands uploads to cfm-edge")
