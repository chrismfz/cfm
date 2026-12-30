-- configs/lua/cfm_waf_detectors.lua

-- ─────────────────────────────────────────────────────────────────────────────
-- AUTH / BRUTE / XML-RPC HELPERS
-- ─────────────────────────────────────────────────────────────────────────────

-- log-cfm.lua's auth_field skips any POST whose URI holds neither "login"
-- nor "admin" before calling this: a new leg keyed on neither must change
-- that pre-check too (scripts/tests/cfm_log_auth_test.lua pins every leg).
local function auth_endpoint_tag(uri, method)
  uri = lower(uri or "")
  method = lower(method or "get")

  if has(uri, "/wp-login.php") then return "AUTH_WP_LOGIN" end
  -- phpMyAdmin's index.php serves every action, so not login-only: a POST
  -- there counts only with a password field (pma_password on its login
  -- form; none of its other forms posts one).
  if has(uri, "phpmyadmin") and method == "post" then return "AUTH_PHPMYADMIN" end
  if has(uri, "/xmlrpc.php")   then return "AUTH_WP_XMLRPC" end
  if has(uri, "/user/login") then return "AUTH_DRUPAL_LOGIN" end


if has(uri, "/administrator/index.php") then
  -- Treat Joomla admin as auth only for real login-ish flows,
  -- not every authenticated backend/template/ajax request.
  if method == "post" then
    return "AUTH_JOOMLA_ADMIN"
  end

  if has(uri, "option=com_login") then
    return "AUTH_JOOMLA_ADMIN"
  end

  if has(uri, "view=login") then
    return "AUTH_JOOMLA_ADMIN"
  end
end



  if has(uri, "/admin") and (has(uri, "login") or has(uri, "auth")) then
    return "AUTH_MAGENTO_ADMIN"
  end
  if has(uri, "/admin/") and (has(uri, "index.php") or has(uri, "login")) then
    return "AUTH_OPENCART_ADMIN"
  end

  if has(uri, "/admin/login") then return "AUTH_ADMIN_LOGIN" end
  if has(uri, "/login") and method == "post" then return "AUTH_LOGIN_POST" end

  return nil
end
_M.auth_endpoint_tag = auth_endpoint_tag

-- configs/lua/cfm_native.lua: the counts of connections with fingerprints

-- ── the fingerprints ─────────────────────────────────────────────────────────

-- Whether a TLS connection has cfm-edge's fingerprints, by its first request
-- (log-cfm.lua, never behind a trusted proxy):
--   seen, none               the web listeners
--   panel, panel_none        the panel ports
--   q_seen, q_none           qtp, over HTTP/3 only
--   *_run                    how many in a row had none (since the last batch
--                            seen): a loss shows at once, however many came before

local _fp            -- does this worker's cfm-edge compute them?
local _fp_tuple      -- and the tls_fp tuple?
local _seen = 0

local function fp_on()
  if _fp == nil then
    local st, why = _M.status()
    if not st and why == "nothing to report yet" then return false end
    _fp = type(st) == "table" and type(st.fp) == "table" and st.fp.state == "on"
    _fp_tuple = _fp and st.fp.tuple == true
  end
  return _fp
end

local function fp_one(d, k, none, has)
  if has then
    shd.incr(d, FP .. k, 1)
    d:set(FP .. none .. "_run", 0)
  else
    shd.incr(d, FP .. none, 1)
    shd.incr(d, FP .. none .. "_run", 1)
  end
end

function _M.fp_count(var, ja4, qtp)
  local d = ngx.shared.cfm_metrics
  if not d or not fp_on() then return end
  d:add(FP .. "since", ngx.time())
  if var.is_panel_listener_port == "1" then
    fp_one(d, "panel", "panel_none", ja4)
    return
  end
  if ja4 then
    _seen = _seen + 1
    if _seen >= BATCH then
      shd.incr(d, FP .. "seen", _seen)
      d:set(FP .. "none_run", 0)
      _seen = 0
    end
  else
    fp_one(d, "seen", "none", false)
  end
  if var.server_protocol == "HTTP/3.0" then fp_one(d, "q_seen", "q_none", qtp) end
end

-- configs/lua/cfm_tlsfp.lua

M.h2_field = function() local ok, v = pcall(h2_field) return ok and v or "" end

-- configs/cfm-edge.conf, first thing in the http-level log_by_lua_block

log_by_lua_block {
    local ok, m = pcall(require, "log-cfm")
    if ok and m and m.log then
        local okl, errl = pcall(m.log)
        if not okl then ngx.log(ngx.ERR, "[cfm] log-cfm failed: ", tostring(errl)) end
    end

-- configs/lua/cfm_waf_native_request.lua: in its cdef, and after wordpress_media

typedef struct { uint32_t size, reserved; uint64_t names; cfm_waf_str_t first; } cfm_waf_fields_t;
int cfm_waf_fields_v1(void *r, const unsigned char *body, size_t len,
                      const unsigned char *names, size_t names_len, cfm_waf_fields_t *out);

-- Which of `names` (lowercase, a `,` between two, 50 at most) the request's body carries as
-- fields, as PHP reads them: { [<n>] = true } by their place in the list, and the first one's value
-- if every one it was sent with is the same. nil: not reported. For log-cfm.lua, in any phase and
-- in a worker that has not asked about a request yet.
local forms = { tried = false }
function _M.fields(body, names)
  if not forms.tried then
    forms.tried = true
    local ok_f, f = pcall(require, "ffi")
    local ok_b, base = pcall(require, "resty.core.base")
    if ok_f and ok_b and type(base) == "table" and base.get_request then
      _M.cdef(f)
      local ok, fn = pcall(function() return f.C.cfm_waf_fields_v1 end)
      if ok and fn then
        forms.fn, forms.ffi, forms.request = fn, f, base.get_request
      end
    end
  end
  if not forms.fn then return nil end
  local o = forms.out or forms.ffi.new("cfm_waf_fields_t")
  forms.out, o.size = o, forms.ffi.sizeof(o)
  if forms.fn(forms.request(), body, #body, names, #names, o) ~= 0 then return nil end
  local has, bits, n = {}, tonumber(o.names), 1
  while bits > 0 do
    if bits % 2 == 1 then has[n] = true end
    bits, n = math.floor(bits / 2), n + 1
  end
  return has, o.first.data ~= nil and forms.ffi.string(o.first.data, o.first.len) or nil
end
_M._forms = forms -- for tests
