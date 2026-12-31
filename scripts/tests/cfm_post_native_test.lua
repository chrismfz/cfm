-- cfm_post.lua and cfm.lua's part of it: who keeps a POST that meets a challenge and puts it back, by the host's $cfm_post_mode.
-- That cfm-edge puts back what was sent is its tests/t/cfm_post.t and tests/cfm-conf.sh ("a POST through a challenge").

local fails = 0
local function check(cond, msg)
  if cond then return end
  fails = fails + 1
  io.stderr:write("FAIL: " .. msg .. "\n")
end
local function read(p) local f = assert(io.open(p)); local s = f:read("*a"); f:close(); return s end

-- ── cfm.lua's two functions with it ─────────────────────────────────────────
local cfm = read("configs/lua/cfm.lua")
local ct = assert(cfm:match("(local function ct_allows_resume%(ct%).-\nend)"))
local store_src = assert(cfm:match("(local function store_post_resume%(.-\nend)"))
local apply_src = assert(cfm:match("(local function try_apply_post_resume%(.-\nend)"))

local dict, set, method, uri_set = {}, {}, "POST", nil
local SH = { get = function(_, k) return dict[k] end, set = function(_, k, v) dict[k] = v return true end, delete = function(_, k) dict[k] = nil end }
_G.ngx = {
  var = { content_type = "text/plain", content_length = "3", uri = "/a", args = "" }, ctx = {}, INFO = 1, HTTP_POST = 8,
  req = { read_body = function() end, get_body_data = function() return "abc" end, get_method = function() return method end,
    get_uri_args = function() return { cfm_rt = ngx.var.arg_cfm_rt } end, set_method = function(m) set.method = m end,
    set_header = function(_, v) set.ctype = v end, set_body_data = function(b) set.body = b end, set_uri = function(u) uri_set = u end,
    set_uri_args = function(a) set.args = a end },
  time = function() return 1 end, encode_base64 = function(s) return s end, decode_base64 = function(s) return s end,
}
local CFG = { post_resume_enable = true, post_resume_max_len = 524288, post_resume_ttl_sec = 90, post_resume_small_len = 65536 }
local cjson = { encode = function(t) return t end, decode = function(t) return t end }
local native = { kept = "n" .. string.rep("0", 35) }
function native.mode() return native.is end
function native.keep() native.asked = (native.asked or 0) + 1 return native.kept end
function native.back() return native.body, native.uri end
function native.same(...) native.said = { ... } end
local function build(post_ok)
  local src = "local CFG, SH, cjson, lower, has, build_resume_token, log_ev, log_route, post_ok, post_native = ...\n" .. ct .. "\n" .. store_src ..
    "\n" .. apply_src .. "\nreturn store_post_resume, try_apply_post_resume"
  return assert((loadstring or load)(src))(CFG, SH, cjson, string.lower, function(s, x) return s:find(x, 1, true) ~= nil end,
    function() return "luatoken" end, function() end, function() end, post_ok, native)
end
local store, apply = build(true)
local function post() dict, native.asked = {}, 0 return store("192.0.2.1", "a.gr", "/a?x=1", "POST") end

native.is = "on"
check(post() == native.kept and next(dict) == nil, "on: cfm-edge keeps it, and the Lua does not")
native.kept = nil
check(post() == "luatoken" and dict["pr|luatoken"], "on, but it could not: the Lua keeps it")
native.kept, native.is = "ntoken", "compare"
check(post() == "luatoken" and native.asked == 1 and dict["pr|luatoken"].nt == "ntoken", "compare: both keep it, and the Lua's token goes out")
local both = dict
native.is = nil
check(post() == "luatoken" and native.asked == 0 and dict["pr|luatoken"].nt == nil, "off: the Lua alone")

method, ngx.var.arg_cfm_rt, dict = "GET", "luatoken", both
check(apply("192.0.2.1", "a.gr") == true and set.body == "abc" and set.method == 8 and ngx.ctx.cfm_resumed_body == "abc", "the Lua puts it back")
local s = native.said or {}
check(s[1] == "ntoken" and s[2] == "/a?x=1" and s[3] == "/a" and s[4] == "text/plain" and s[5] == "abc", "and cfm-edge says whether it would have done the same")
set, ngx.ctx, native.body, native.uri, ngx.var.arg_cfm_rt = {}, {}, "abc", "/a?x=1", "ntoken"
check(apply("192.0.2.1", "a.gr") == true and next(set) == nil and ngx.ctx.cfm_resumed_post and ngx.ctx.cfm_resumed_body == "abc", "one that cfm-edge kept, it puts back")
native.body, ngx.ctx = nil, {}
check(apply("192.0.2.1", "a.gr") == false and not ngx.ctx.cfm_resumed_post, "nobody has it: the GET stays one")

-- without the module (an upgrade half done)
store, apply = build(false)
native.is, method = "on", "POST"
check(post() == "luatoken", "no cfm_post.lua: the Lua alone")

-- ── the module, on a runtime without cfm-edge's functions ───────────────────
package.loaded["resty.core.base"] = { get_request = function() end }
local mod = dofile("configs/lua/cfm_post.lua")
for _, m in ipairs { "on", "compare", "off" } do
  ngx.var.cfm_post_mode = m
  check(mod.mode() == nil, m .. ": an older cfm-edge: the Lua alone")
end
ngx.var.args = "cfm_rt=n0"
check(mod.keep() == nil and mod.back() == nil and mod.same("n0", "", "", "", "") == nil, "and it is asked nothing")

if fails > 0 then os.exit(1) end
print("cfm_post_native_test: all checks passed")
