-- /var/lib/cfm/lua/cfm_post.lua (CFM-managed canonical location)
--
-- cfm-edge keeps a POST that meets a challenge, and puts it back when its visitor has solved it (`cfm_post`, its NATIVE-FLOW.md,
-- step 4): what store_post_resume and try_apply_post_resume in cfm.lua do. cfm.lua still says when, and what follows. By host,
-- $cfm_post_mode (cfm-edge.conf):
--   on        cfm-edge keeps it. One it cannot keep is cfm.lua's to keep.
--   compare   cfm.lua keeps it and puts it back; cfm-edge keeps it too, and says whether it would have put back the same.
--   (else)    cfm.lua alone: also an older cfm-edge or config.
-- What cfm-edge kept it puts back whatever the mode is by then: its tokens begin with "n", cfm.lua's are hex.

local _M = {}

local TOKEN = 38

local C, ffi, get_request -- C: false where this cfm-edge has none
local token, body, uri, theirs

local function start()
  C = false
  local ok_f, f = pcall(require, "ffi")
  local ok_b, b = pcall(require, "resty.core.base")
  if not (ok_f and ok_b) or type(b) ~= "table" or not b.get_request then return end
  -- declared twice in one worker is an error, and no harm
  pcall(f.cdef, [[
    typedef struct { const unsigned char *data; size_t len; } cfm_post_str_t;
    int cfm_post_keep_v1(void *r, unsigned char *token);
    int cfm_post_back_v1(void *r, cfm_post_str_t *body, cfm_post_str_t *uri);
    int cfm_post_same_v1(void *r, const cfm_post_str_t *token, const cfm_post_str_t *theirs, int n);
  ]])
  local found = pcall(function() return f.C.cfm_post_keep_v1, f.C.cfm_post_back_v1, f.C.cfm_post_same_v1 end)
  if not found then return end
  ffi, get_request = f, b.get_request
  token, body, uri = f.new("unsigned char[?]", TOKEN), f.new("cfm_post_str_t[1]"), f.new("cfm_post_str_t[1]")
  theirs = f.new("cfm_post_str_t[5]")
  C = f.C
end

local function native()
  if C == nil then start() end
  return C
end

-- What the node sets for it (cfm_cfg.lua: CFM_POST_RESUME_ENABLE, _MAX_LEN, _TTL_SEC), told once in a worker: cfm-edge keeps a form so long, also one that this Lua gives it,
-- and does no request with a body itself before it knows (its step 5.6). An hour is its longest.
local told
function _M.tell(cfg)
  if told then return end
  told = true
  if not native() then return end
  pcall(ffi.cdef, "void cfm_post_told_v1(int enabled, uint64_t longest, uint64_t secs);")
  local ok, f = pcall(function() return ffi.C.cfm_post_told_v1 end)
  local longest, secs = tonumber(cfg.post_resume_max_len), tonumber(cfg.post_resume_ttl_sec)
  if not ok or not longest or not secs then return end
  if secs > 3600 then ngx.log(ngx.WARN, "[cfm] CFM_POST_RESUME_TTL_SEC=", secs, ": cfm-edge keeps a form for an hour at the most") end
  f(cfg.post_resume_enable and 1 or 0, math.max(0, math.min(longest, 2 ^ 40)), math.max(1, math.min(secs, 3600)))
end

function _M.mode()
  local m = ngx.var.cfm_post_mode
  if (m == "on" or m == "compare") and native() then return m end
  return nil
end

-- This POST, its body read, is kept: its token. nil: it is not.
function _M.keep()
  if not native() or C.cfm_post_keep_v1(get_request(), token) ~= 1 then return nil end
  return ffi.string(token, TOKEN)
end

-- This GET (it has a cfm_rt) is the POST again that cfm-edge kept: its body and its address. nil: it kept none for this client.
function _M.back()
  if not native() or not (ngx.var.args or ""):find("cfm_rt=n", 1, true) then return nil end
  ngx.req.read_body() -- there is none; cfm-edge wants to know that
  if C.cfm_post_back_v1(get_request(), body, uri) ~= 1 then return nil end
  return ffi.string(body[0].data, body[0].len), ffi.string(uri[0].data, uri[0].len)
end

-- cfm.lua put this one back, and cfm-edge kept it as `t`.
function _M.same(t, their_uri, path, ctype, their_body)
  if type(t) ~= "string" or not native() then return end
  local all = { t, their_uri, path, ctype, their_body }
  for i = 1, 5 do
    local s = tostring(all[i] or "")
    all[i] = s -- held until the call is over
    theirs[i - 1].data, theirs[i - 1].len = ffi.cast("const unsigned char *", s), #s
  end
  C.cfm_post_same_v1(get_request(), theirs, theirs + 1, 4)
  return all[1] and true
end

return _M
