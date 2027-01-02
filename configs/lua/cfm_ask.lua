-- /var/lib/cfm/lua/cfm_ask.lua (CFM-managed canonical location)
--
-- cfm-edge asks the daemon for its decision on a request (`cfm_ask`, its NATIVE-FLOW.md, step 3), and keeps the answers: what
-- cfm_decision.lua's Client:get does. cfm.lua still says when, and what follows. By host, $cfm_ask_mode (cfm-edge.conf):
--   on        cfm-edge asks; get() has its answer.
--   compare   Client:get asks. compare() has cfm-edge say whether it would have asked the same, and kept the answer or not.
--   (else)    neither: also an older cfm-edge or config.
--
-- The panel ports (cfm_panel.lua) ask through Client:get alone. Where $cfm_panel_mode is "compare", panel_compare() has cfm-edge look at the question, and
-- panel_said() and panel_away() tell it what came of it (its NATIVE-PANEL.md, P2; modules/ngx_cfm/src/panel.rs).

local _M = {}

local cjson = require "cjson.safe"

local BUF  = 65536 -- the most cfm-edge takes of an answer
local WAIT = 11    -- seconds; cfm-edge wakes the request long before (`timeout=`, 10 s at the most)

local tells -- this cfm-edge can tell the daemon something without anybody waiting
local C, ffi, semaphore, get_request -- C: false where this cfm-edge has none
local buf, len, id
local spare -- a semaphore that nobody waits on and nobody posts

local function start()
  C = false
  local ok_f, f = pcall(require, "ffi")
  local ok_s, s = pcall(require, "ngx.semaphore")
  local ok_b, b = pcall(require, "resty.core.base")
  if not (ok_f and ok_s and ok_b) or type(b) ~= "table" or not b.get_request then return end
  -- declared twice in one worker is an error, and no harm
  pcall(f.cdef, [[
    int cfm_ask_start_v1(void *r, void *sem, uint64_t *id);
    int cfm_ask_take_v1(uint64_t id, unsigned char *out, size_t cap, size_t *len);
    int cfm_ask_open_v1(void);
    int cfm_ask_compare_v1(void *r, const unsigned char *target, size_t target_len,
      const unsigned char *body, size_t body_len, int kept);
  ]])
  local found = pcall(function()
    return f.C.cfm_ask_start_v1, f.C.cfm_ask_take_v1, f.C.cfm_ask_open_v1, f.C.cfm_ask_compare_v1
  end)
  if not found then return end
  ffi, semaphore, get_request = f, s, b.get_request
  buf, len, id = f.new("unsigned char[?]", BUF), f.new("size_t[1]"), f.new("uint64_t[1]")
  C = f.C
  pcall(f.cdef, "int cfm_ask_tell_v1(const unsigned char *path, size_t path_len, const unsigned char *body, size_t body_len);")
  tells = pcall(function() return f.C.cfm_ask_tell_v1 end)
end

local function native()
  if C == nil then start() end
  return C
end

local WHY = { [-1] = "timeout", [-2] = "connect", [-3] = "breaker_open", [-6] = "no_answer", [-7] = "no_answer" }

-- Never compiled. For its socket nginx may have to close a connection that lingers, and the end of that request runs the log
-- phase's Lua: from a compiled FFI call that is a crash (LuaJIT: no callback into Lua), from the interpreter it is none.
local function ask()
  if not native() then return nil end
  local sem = spare or semaphore.new()
  spare = nil
  if not sem or not sem.sem then return nil end
  local rc = C.cfm_ask_start_v1(get_request(), sem.sem, id)
  if rc < 0 then return nil end
  local n = ffi.new("uint64_t", id[0]) -- other requests come in between
  -- one that was not woken may be posted yet: it is not used again
  if rc ~= 0 or sem:wait(WAIT) then spare = sem end
  local v = C.cfm_ask_take_v1(n, buf, BUF, len)
  -- it has no token (Client:get reads the file its own way, and says it loudly), or no connection to spare: the Lua asks
  if v == -4 or v == -8 then return nil end
  if v == -5 then return false, "http " .. tonumber(len[0]) end
  if v < 0 then return false, WHY[v] or "unknown" end
  local obj = cjson.decode(ffi.string(buf, len[0]))
  if type(obj) ~= "table" then return false, "decode_failed" end
  if v == 1 then obj._cache = true end
  return obj
end
if jit and jit.off then jit.off(ask, true) end

-- The daemon's decision on this request. nil: cfm-edge was not asked, or could not. false and why: there is none.
function _M.get()
  if ngx.var.cfm_ask_mode ~= "on" then return nil end
  local ok, obj, why = pcall(ask)
  if not ok then
    ngx.log(ngx.ERR, "[cfm] cfm_ask: ", tostring(obj))
    return nil
  end
  return obj, why
end

-- As ask(): never compiled.
local function tell(path, body)
  return native() and tells and C.cfm_ask_tell_v1(path, #path, body, #body) == 0
end
if jit and jit.off then jit.off(tell, true) end

-- The daemon is told this (JSON), and the visitor does not wait for it. false: it was not, tell it another way.
function _M.tell(path, body)
  if ngx.var.cfm_ask_mode ~= "on" or type(body) ~= "string" then return false end
  local ok, done = pcall(tell, path, body)
  return ok and done == true
end

-- `target` was asked, `body` came, and was kept or not.
function _M.compare(target, body, kept)
  if ngx.var.cfm_ask_mode ~= "compare" or not native() then return end
  C.cfm_ask_compare_v1(get_request(), target, #target, body, #body, kept and 1 or 0)
end

local panel -- cfm-edge's functions for the panel ports; false: an older one

local function panel_native()
  if panel ~= nil or not native() then return panel end
  pcall(ffi.cdef, [[
    void cfm_panel_said_v1(void *r, int what, int ip, int vhost, int rule, int policy);
    void cfm_panel_away_v1(void *r, int away);
    void cfm_panel_gone_v1(void);
    int cfm_panel_solved_v1(void *r);
  ]])
  panel = pcall(function() return C.cfm_panel_said_v1, C.cfm_panel_away_v1, C.cfm_panel_gone_v1 end)
  return panel
end

local ACT = { throttle = 1, challenge = 2, block = 3 }

-- What became of a panel request's question: `d`, what Client:get gave.
function _M.panel_said(d)
  if ngx.var.cfm_panel_mode ~= "compare" or not panel_native() then return end
  local err, what = d.err, 0
  if type(err) == "string" and err ~= "" then
    -- an answer that is an error's is one (panel_daemon_away)
    what = (err:sub(1, 5) == "http " or err == "decode_failed") and 1 or 2
  end
  C.cfm_panel_said_v1(get_request(), what, ACT[d.ip_action] or 0, ACT[d.vhost_action] or 0, ACT[d.rule_action] or 0, d.policy_deny == true and 1 or 0)
end

-- And whether the daemon was taken for away; `own`: by the breaker of the Lua's client alone, which cfm-edge knows nothing of.
function _M.panel_away(away, own)
  if ngx.var.cfm_panel_mode ~= "compare" or not panel_native() then return end
  C.cfm_panel_away_v1(get_request(), away and (own and 2 or 1) or 0)
end

-- Did this browser solve this port's challenge a short while ago (`cfm_flow solved` in the listeners)? Then it has no good cookie, would meet the
-- challenge for ever, and goes to the panel's login; cfm-edge logs it. Whatever decides: also where nothing is compared.
local has_solved -- an older cfm-edge has it not
function _M.panel_solved()
  if not panel_native() then return false end
  if has_solved == nil then has_solved = pcall(function() return C.cfm_panel_solved_v1 end) end
  return has_solved and C.cfm_panel_solved_v1(get_request()) == 1
end

-- The challenge's page did not come, for the daemon took no connection: what cfm-edge itself goes by where it decides.
function _M.panel_gone()
  if panel_native() then C.cfm_panel_gone_v1() end
end

function _M.panel_compare(target, body, kept)
  if ngx.var.cfm_panel_mode ~= "compare" or not native() then return end
  C.cfm_ask_compare_v1(get_request(), target, #target, body, #body, kept and 1 or 0)
end

-- Is the daemon left alone just now, for it did not answer?
function _M.open()
  return native() and C.cfm_ask_open_v1() == 1 or false
end

return _M
