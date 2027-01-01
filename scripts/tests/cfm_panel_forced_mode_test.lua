-- Tests for cfm_panel.lua forced-mode dispatch decisions.
--
-- The script issues redirects/exits via side effects on ngx.redirect/ngx.exit;
-- the chunk's top-level return value is intentionally discarded by the
-- xpcall fail-open wrapper added in 0715c4f. Capture the side effects via
-- ngx.actions[] in the fakes and assert on those instead of the chunk's
-- return value.

local panel_path = "configs/lua/cfm_panel.lua"

local function run_case(c)
  local uri_args = c.uri_args or {}
  local actions = {}
  local ngx = {
    INFO = 1, WARN = 2, DEBUG = 3, ERR = 0, NOTICE = 5,
    header = {},
    ctx    = {},
    HTTP_TEMPORARY_REDIRECT = 307,
    HTTP_FORBIDDEN = 403,
    HTTP_NOT_FOUND = 404,
    HTTP_INTERNAL_SERVER_ERROR = 500,
    var = {
      uri = c.uri or "/",
      request_uri = c.request_uri or c.uri or "/",
      host = c.host or "example.test",
      remote_addr = c.ip or "203.0.113.9",
      http_authorization = c.auth or "",
      http_user_agent = c.ua or "Mozilla/5.0",
      http_cookie = c.cookie or "",
      cookie_cfm_ok = "",
      cookie_cfm_clearance = "",
      cfm_panel_origin = "http://origin",
      cfm_panel_challenge_mode = "forced",
      cfm_panel_challenge_location = "/__cfm_challenge",
    },
    req = {
      get_method = function() return c.method or "GET" end,
      get_uri_args = function() return uri_args end,
      is_internal = function() return c.internal or false end,
    },
    shared = {
      cfm_decisions = { get=function() return nil end, set=function() end, add=function() return true end, delete=function() end },
      cfm_stats     = { get=function() return nil end, set=function() end },
    },
    now      = function() return 1000 end,
    time     = function() return 1000 end,
    log      = function(...) end,
    location = { capture = c.capture or function() return { status = 200, body = "challenge", header = { Location = "/__cfm_challenge" } } end },
    -- Capture side effects rather than return them. cfm_panel.lua's main()
    -- is called inside xpcall(); top-level return is discarded.
    redirect = function(loc, code) actions[#actions+1] = { action = "redirect", location = loc, code = code } end,
    exit     = function(code)      actions[#actions+1] = { action = "exit",     code = code } end,
    decode_base64 = function(s) return s end,
    unescape_uri  = function(v) return v end,
    escape_uri    = function(v) return tostring(v):gsub("/","%%2F") end,
  }
  ngx.actions = actions
  ngx.var.cookie_cfm_ok = ((";"..ngx.var.http_cookie):match(";%s*cfm_ok=([^;]+)")) or ""
  _G.ngx = ngx
  -- The api/sso passthrough list lives in cfm_panel_hosts (no inline copy in
  -- cfm_panel.lua). Load the real module; its absence fails closed.
  local real_hosts = (panel_path:gsub("cfm_panel%.lua$", "cfm_panel_hosts.lua"))
  if c.no_panel_hosts then
    package.loaded["cfm_panel_hosts"] = nil
    package.preload["cfm_panel_hosts"] = function() error("missing") end
  elseif c.stale_panel_hosts then
    -- An older module already in package.loaded (no is_panel_api_or_sso);
    -- the file "on disk" (preload) is the new one.
    package.loaded["cfm_panel_hosts"] = { has_panel_prefix = function() return false end }
    package.preload["cfm_panel_hosts"] = function() return dofile(real_hosts) end
  else
    package.loaded["cfm_panel_hosts"] = dofile((panel_path:gsub("cfm_panel%.lua$", "cfm_panel_hosts.lua")))
  end
  package.loaded["cfm_bridge_cfg"] = {
    get = function() return { clearance_refresh = true } end,
    token = function() if c.no_token then return nil, "no file" end return "test-bridge-secret" end,
    TOKEN_PATH = "-",
  }
  package.loaded["cfm_clearance"] = {
    validate = function() return false, "missing" end,
    normalize_host = function(h) return tostring(h or ""):lower() end,
    panel_scope = function() return "panel:2087" end,
  }
  assert(loadfile(panel_path))()
  package.loaded["cfm_bridge_cfg"], package.loaded["cfm_clearance"] = nil, nil
  package.preload["cfm_panel_hosts"] = nil
  -- last_action: most recent redirect/exit captured (nil if none).
  return ngx, actions[#actions]
end

local function assert_eq(a,b,m) if a~=b then error((m or "assert")..": got="..tostring(a).." expected="..tostring(b),2) end end

for _,u in ipairs({"/json-api/create_user_session","/json-api/listaccts","/json-api/batch","/execute/SomeModule/function","/xml-api/listaccts","/cpanelwebcall","/openid_connect/cpanelid","/cpsess1234567890/login/abc","/cpsess1234567890/json-api/listaccts","/api","/api/","/acctxfer","/acctxferstream","/acctxfer//home2/cpmove-foo/cpmove-foo.tar.gz.part00001","/acctxferrsync/foo","/cgi/transferinfo.cgi","/cgi/transferversion.cgi","/cgi/live_tail_log.cgi"}) do
  local ngx = run_case({uri=u, ua="-"})
  assert_eq(ngx.var.cfm_upstream, "cfm_panel_passthrough", "API/SSO should passthrough: "..u)
end

-- Deploy skew: an older cfm_panel_hosts in package.loaded is dropped and the
-- file on disk loaded, so the API keeps passing through.
do
  local ngxs = run_case({uri="/cpsess1/json-api/cpanel", ua="-", stale_panel_hosts=true})
  assert_eq(ngxs.var.cfm_upstream, "cfm_panel_passthrough", "stale module is re-loaded from disk")
end

-- cfm_panel_hosts missing: no inline copy of the list, so nothing is passed
-- through (fail closed); the request continues into the normal panel flow.
do
  local ngxm = run_case({uri="/json-api/listaccts", ua="-", no_panel_hosts=true})
  assert(ngxm.var.cfm_upstream ~= "cfm_panel_passthrough",
         "without cfm_panel_hosts the API path must not be passed through")
end

local _, r1 = run_case({uri="/", host="cpanel.example.com", ua="Mozilla/5.0"})
assert_eq(r1 and r1.action, "redirect", "cpanel / should challenge")
assert_eq(r1.code, 307, "challenge must be 307")

local _, r2 = run_case({uri="/login", host="whm.example.com", ua="Mozilla/5.0"})
assert_eq(r2 and r2.action, "redirect", "whm /login should challenge")

local _, r3 = run_case({uri="/", host="1.2.3.4", ua="Mozilla/5.0"})
assert_eq(r3 and r3.action, "redirect", "IP host / should challenge")

-- The edge cannot read the daemon's secret: no cookie could ever be good, so a browser is not sent
-- round and round through the challenge.
local ngxt, rt = run_case({uri="/", host="cpanel.example.com", ua="Mozilla/5.0", no_token=true})
assert_eq(rt, nil, "without the secret no challenge")
assert_eq(ngxt.var.cfm_upstream, "cfm_panel_origin", "without the secret a browser reaches the login")

local ngx4, r4 = run_case({uri="/", host="cpanel.example.com", ua="python-requests"})
assert_eq(r4, nil, "non-browser on entry should not be denied")
assert_eq(ngx4.var.cfm_upstream, "cfm_panel_origin", "non-browser should pass origin")

local ngx5 = run_case({uri="/some/unknown", host="example.com", ua="-"})
assert_eq(ngx5.var.cfm_upstream, "cfm_panel_origin", "default passthrough")

local _, out6 = run_case({uri="/__cfm_panel_decide", internal=false})
assert_eq(out6 and out6.action, "exit", "external internal endpoint denied")

print("ok: cfm_panel forced-mode dispatch tests")
