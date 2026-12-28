-- Shared harness for the Lua tests that run the real configs/lua/cfm.lua (an
-- access-phase script, not a module) under a mocked ngx. Not a test itself:
-- `make test-lua` runs *_test.lua only. Usage:
--   local H = dofile("scripts/tests/cfm_lua_harness.lua")
--   local r = H.run{ headers = {...}, verdict = {...}, vars = {...}, ... }
-- The bridge, clearance, decision and selfip modules are fakes; cfm_waf is the
-- real module unless req.waf_fake replaces it. See H.run for every knob.

package.path = "configs/lua/?.lua;" .. package.path

local function newdict()
  local d = { store = {} }
  function d:get(k) return self.store[k] end
  function d:set(k, v) self.store[k] = v; return true end
  function d:add(k, v) if self.store[k] ~= nil then return false end self.store[k] = v; return true end
  function d:delete(k) self.store[k] = nil end
  function d:incr(k, n) if self.store[k] == nil then return nil, "not found" end self.store[k] = self.store[k] + n; return self.store[k] end
  function d:get_keys() local t = {} for k in pairs(self.store) do t[#t+1] = k end return t end
  return d
end

local H = {}


function H.run(req)
  -- fresh module state for things cfm.lua require()s each request
  local exited, redirected, execd
  local reads = 0  -- ngx.req.read_body calls
  local logs = {}
  local headers_out = {}
  local vars = {
    remote_addr = req.ip or "203.0.113.9",
    realip_remote_addr = req.peer or req.ip or "203.0.113.9",
    host = req.host or "example.com",
    uri = req.uri or "/",
    request_uri = req.request_uri or req.uri or "/",
    args = req.args or "",
    scheme = req.scheme or "https",
    server_addr = "198.51.100.1",
    http_user_agent = req.ua or "Mozilla/5.0",
    http_cookie = req.cookie or "",
    cfm_upstream = "", cfm_pass = "",
    request_id = "rid",
  }
  for k, v in pairs(req.vars or {}) do vars[k] = v end
  local SH = req.SH or newdict()
  local rpcs = {}
  _G.ngx = {
    var = vars,
    ctx = (function() local c = {}; if req.ctx_init then req.ctx_init(c) end; return c end)(),
    header = headers_out,
    shared = { cfm_decisions = SH },
    ERR = 0, WARN = 1, INFO = 2, DEBUG = 3,
    HTTP_SEE_OTHER = 303, HTTP_POST = 8, HTTP_INTERNAL_SERVER_ERROR = 500,
    log = function(lvl, ...) logs[#logs+1] = table.concat({...}) end,
    now = function() return 1000 end,
    time = function() return 1000 end,
    req = {
      get_method = function() return req.method or "GET" end,
      start_time = function() return 999 end,
      get_headers = function() return req.headers or {} end,
      read_body = function()
        reads = reads + 1
        if req.read_body_error then error(req.read_body_error) end
      end,
      get_body_data = function() return req.body end,
      get_body_file = function() return req.body_file end, -- a spooled body: req.body nil, req.body_file a path
      get_uri_args = function() return {} end,
      set_method = function() end, set_header = function() end,
      set_body_data = function() end, set_uri = function() end, set_uri_args = function() end,
    },
    exit = function(c) exited = c; return c end,
    redirect = function(u, c) redirected = u; return c end,
    exec = function(t) execd = t end,
    md5 = function(s) return ("%032x"):format(#s) end,
    escape_uri = function(s) return s end,
    encode_base64 = function(s) return s end,
    decode_base64 = function(s) return s end,
    worker = { pid = function() return 1 end },
    timer = { at = function() return true end },
    re = { find = function() return nil end, match = function() return nil end },
  }
  -- fakes
  -- req.cjson: a codec standing in for cjson.safe (default: encode "{}",
  -- decode nil); req.rpc_body(kind, method, path): the body a bridge RPC
  -- returns (default nil, as an unreachable bridge).
  package.loaded["cjson.safe"] = req.cjson or { encode = function() return "{}" end, decode = function() return nil end }
  package.loaded["cfm_bridge_cfg"] = {
    get = function() return { clearance_refresh = true, cookie_life_sec = 2700, fp_policy = req.fp_policy ~= false and (req.fp_action ~= nil or req.client_deny ~= nil), waf_test_ips = req.waf_test_ips } end,
    token = function() return "tok" end,
    refresh_token_throttled = function() end,
    TOKEN_PATH = "/x",
  }
  package.loaded["cfm_clearance"] = {
    validate = function(tok) if req.clearance and tok == "good" then return true, "ok" end return false, "missing" end,
    mint = function() return "minted" end,
    normalize_host = function(h) return h end,
    panel_scope = function() return "web" end,
  }
  local plain_seen = {}
  package.loaded["cfm_decision"] = {
    -- the REAL plainness test (one copy: cfm_decision.lua), not a fake
    plain_target = H.real_decision().plain_target,
    new = function() return {
      get = function(_, ip, host, uri, qs, method, scheme, ua, country, scope, plain)
        rpcs[#rpcs+1] = "decision"; plain_seen[#plain_seen+1] = plain
        return req.verdict or { ip_action = "allow", vhost_action = "allow" }
      end,
      rpc = function(_, kind, ...)
        rpcs[#rpcs+1] = kind
        if req.rpc_body then return req.rpc_body(kind, ...) end
        return nil
      end,
    } end,
  }
  package.loaded["cfm_selfip"] = req.selfip or {
    normalize_ip = function(s) return s end,
    is_self_origin = function() return false end,
    count_key = function(s) return require("cfm_ipkey").client(s) end,
  }
  package.loaded["cfm_clamav"] = nil
  -- req.clamav: a stand-in module ({ init =, notify = }); absent = none.
  package.preload["cfm_clamav"] = function()
    return req.clamav or error("no clamav in harness")
  end
  package.preload["cfm_rules"] = function() error("no") end
  package.preload["cfm_ua_emergency"] = function() error("no") end
  -- cfm_tables, what cfm-edge answers from the daemon's lists. req.lockdown: a
  -- host -> true table (Step 0's lockdown set), a function(host) -> bool, or
  -- "raise"; req.client_deny: function(ip, country, asn) -> true / nil;
  -- req.fp_action; req.ua_rule: { ua =, action = }; req.revoked: function(ip);
  -- req.tables = false: the module fails to load.
  package.loaded["cfm_tables"] = req.tables ~= false and {
    ban = function() return false end,
    lockdown = function(h)
      if req.lockdown == "raise" then error("boom") end
      if type(req.lockdown) == "function" then return req.lockdown(h) end
      return type(req.lockdown) == "table" and req.lockdown[h] == true
    end,
    deny = req.client_deny or function() return nil end,
    revoked = function(_, i) return req.revoked ~= nil and req.revoked(i) end,
    revoke_over = function(_, i) req.revoke_over = i end,
    fp = function() return req.fp_action or "", "fp1" end,
    ua = function() return req.ua_rule end,
  } or nil
  package.preload["cfm_tables"] = function() error("no") end
  package.preload["cfm_pcw"] = function() error("no") end
  package.loaded["cfm_cache"] = nil
  -- req.micro: true for a gate that always routes to @cfm_micro_5s, or a
  -- table { gate = function(class) ... end, skip = function(why) ... end }
  -- standing in for cfm_cache.micro_gate / note_skip.
  if type(req.micro) == "table" then
    package.preload["cfm_cache"] = function() return { micro_gate = req.micro.gate, note_skip = req.micro.skip } end
  elseif req.micro then
    package.preload["cfm_cache"] = function() return { micro_gate = function() return "@cfm_micro_5s" end } end
  else
    package.preload["cfm_cache"] = function() error("no") end
  end
  package.loaded["cfm_tlsfp"] = { value = function() return req.fp_action and "fpraw" or nil end }
  package.loaded["cfm_fppolicy"] = { lookup_ip = function() return "" end }
  package.loaded["cfm_cfg"] = nil
  local real_getenv = os.getenv
  os.getenv = function(k)
    if k == "CFM_FAIL_OPEN" and req.fail_open ~= nil then return req.fail_open and "1" or "0" end
    if req.env and req.env[k] ~= nil then return req.env[k] end
    if H.env and H.env[k] ~= nil then return H.env[k] end
    return real_getenv(k)
  end
  package.loaded["cfm_waf"] = req.waf_fake or H.real_waf()
  local chunk = assert(loadfile("configs/lua/cfm.lua"))
  local ok, err = pcall(chunk)
  os.getenv = real_getenv
  return {
    ok = ok, err = err, exited = exited, redirected = redirected, execd = execd,
    upstream = vars.cfm_upstream, pass = vars.cfm_pass, action = headers_out["X-CFM-Action"],
    rpcs = table.concat(rpcs, ","), logs = logs, SH = SH, reads = reads, vars = vars,
    headers = headers_out, plain = plain_seen[1],
  }
end

-- Run a file's cases twice: with buffered bodies (chunked, or over 1 MB, on
-- `location /`) enforced, the default, and in the body burn-in
-- (BURNIN_ENFORCE_IDS, the way back). H.mode names the running one.
function H.both_body_modes(cases)
  for _, mode in ipairs({ "enforced", "burn-in" }) do
    H.mode = mode
    H.env = { CFM_WAF_BODY_BUFFERED_ENFORCE = mode == "burn-in" and "0" or nil }
    cases()
  end
  H.env, H.mode = nil, nil
end

-- The real cfm_decision module, loaded once (its free names at load: cjson).
local REAL_DEC
function H.real_decision()
  if not REAL_DEC then
    local saved = package.loaded["cfm_decision"]
    package.loaded["cfm_decision"] = nil
    REAL_DEC = dofile("configs/lua/cfm_decision.lua")
    package.loaded["cfm_decision"] = saved
  end
  return REAL_DEC
end

-- The real WAF, loaded once (under a minimal ngx) and reused by every run.
local REAL
function H.real_waf()
  if not REAL then
    local saved = _G.ngx
    _G.ngx = { now = function() return 1000 end, decode_base64 = function() return nil end,
               log = function() end, ERR = 0, WARN = 1, INFO = 2 }
    REAL = require("cfm_waf")
    _G.ngx = saved
  end
  return REAL
end

return H
