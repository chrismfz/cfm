-- log-cfm.lua next to cfm-edge's own line of a request (cfm_log_compare_v1): what is asked, what is counted, and that
-- the line this Lua made is sent whatever the answer is.
package.path = "configs/lua/?.lua;" .. package.path
local fails = 0
local function eq(name, got, want)
  if got ~= want then
    fails = fails + 1
    print(("FAIL %s: got %s, want %s"):format(name, tostring(got), tostring(want)))
  end
end

local store, logged, sent, timers, ttls = {}, {}, {}, {}, {}
local dict = {
  get = function(_, k) return store[k] end,
  set = function(_, k, v) store[k] = v return true end,
  delete = function(_, k) store[k] = nil end,
  add = function(_, k, v, ttl) ttls[k] = ttl if store[k] ~= nil then return false, "exists" end store[k] = v return true end,
  incr = function(_, k, n) if store[k] == nil then return nil, "not found" end store[k] = store[k] + n return store[k] end,
}
_G.ngx = {
  now = function() return 1000 end, time = function() return 1000 end,
  log = function(_, ...) logged[#logged + 1] = table.concat({ ... }) end,
  WARN = 1, ERR = 0, INFO = 2, DEBUG = 3, header = {}, ctx = {}, shared = { cfm_metrics = dict },
  var = { msec = "1.0", remote_addr = "192.0.2.1", host = "a.test", request_method = "GET", request_uri = "/", status = "200" },
  timer = { at = function(_, cb, kind) timers[#timers + 1] = function() cb(false, kind) end return true end },
  socket = { tcp = function()
    return { settimeouts = function() end, connect = function() return true end, setkeepalive = function() return true end,
             close = function() end, send = function(_, p) sent[#sent + 1] = p return true end }
  end },
  req = { get_headers = function() return {} end, get_uri_args = function() return {} end, get_body_data = function() end },
  unescape_uri = function(s) return s end, crc32_long = function() return 0 end,
}

-- cfm-edge's function, as this test says it answers
local answer, asked = "", nil
package.loaded["resty.core.base"] = { get_request = function() return "r" end }
package.loaded.ffi = {
  cdef = function() end, new = function() return {} end,
  string = function(b) return b.s end,
  C = { cfm_log_compare_v1 = function(r, line, len, no, no_len, out)
    asked = { r = r, line = line, len = len, no = no, no_len = no_len }
    if answer == nil then error("broken") end
    if type(answer) == "number" then return answer end
    out.s = answer
    return #answer
  end },
}
local function fresh() package.loaded["log-cfm"] = nil return require "log-cfm" end
local function flush() for _, t in ipairs(timers) do t() end timers = {} end

local m = fresh()
eq("nothing yet", m.native_stats(), nil)
ngx.ctx.cfm_micro_unstorable = "setcookie:x"
ngx.var.cfm_upstream = "cfm_apache_micro"
m.log()
flush()
eq("asked for this request", asked.r, "r")
eq("the line that is sent", asked.line, sent[1])
eq("its length", asked.len, #sent[1])
eq("the cache's word", asked.no .. asked.no_len, "setcookie:x11")
ngx.var.cfm_upstream = "cfm_apache"
m.log()
eq("another way to the site: none, and ngx.ctx is not made", asked.no, nil)
ngx.ctx.cfm_micro_unstorable = nil
for _ = 3, 256 do m.log() end
eq("none", asked.no, nil)
flush()
local st = m.native_stats()
eq("the same, by 256", st.agree, 256)
eq("none differs", st.differ, 0)

answer = "ip,ext.ck"
m.log()
m.log()
flush()
st = m.native_stats()
eq("two differ", st.differ, 2)
eq("when", st.differ_at, 1000)
eq("in what", st.what, "ip,ext.ck")
eq("one line a minute", #logged, 1)
eq("a minute", ttls["nlog:said:ip,ext.ck"], 60)
eq("it names them, no value", logged[1]:find("differs in ip,ext.ck", 1, true) ~= nil and not logged[1]:find("192", 1, true), true)
eq("sent all the same", select(2, table.concat(sent):gsub("\n", "")), 258)

answer = -2
m.log()
eq("a call it does not know: no difference", m.native_stats().differ, 2)
eq("nor one that agreed", m.native_stats().failed, 1)
answer = nil
m.log()
flush()
eq("one that breaks", m.native_stats().failed, 2)
eq("when", m.native_stats().failed_at, 1000)
eq("said once a minute", #logged .. ttls["nlog:said:failed"], "260")
eq("the lines are sent all the same", select(2, table.concat(sent):gsub("\n", "")), 260)

package.loaded.ffi.C = setmetatable({}, { __index = function(_, k) error("undefined symbol: " .. k) end })
store, asked, sent = {}, nil, {}
m = fresh()
m.log()
flush()
eq("an older cfm-edge: not asked", asked, nil)
eq("nothing said of it", m.native_stats(), nil)
eq("sent", #sent, 1)

if fails > 0 then os.exit(1) end
print("cfm_log_compare_test: ok")
