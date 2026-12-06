-- Behavioural test: storing a challenged POST for replay (store_post_resume),
-- the 512 KB cap and the rules a large body is held to.
--
-- WHY THIS EXISTS
--   The replay cap was 64 KB, so a WHMCS ticket reply with one screenshot
--   attached (334 KB, rigel 2026-12-07) fell back to no_replay: after the
--   solved challenge the browser came back with a GET and WHMCS answered
--   "invalid csrf token", the reply lost. The cap is 512 KB now. A body over
--   64 KB shares cfm_decisions with the ban and decision state, so it:
--     - is refused while the dict has less than min_free bytes free;
--     - is written with safe_set (never evicts another key);
--     - is one per client IP (the IP's previous large entry is dropped).
--   A small body keeps the old path (set, no per-IP limit).
--
--   cfm.lua is a top-to-bottom access script that is impractical to require
--   standalone, so this extracts the functions and runs them against stubs.

local function read(path)
  local f = assert(io.open(path, "r"), "cannot open " .. path)
  local s = f:read("*a")
  f:close()
  return s
end

local fails = 0
local function check(cond, msg)
  if not cond then
    io.stderr:write("FAIL: " .. msg .. "\n")
    fails = fails + 1
  end
end

local cfm = read("configs/lua/cfm.lua")
local ct_src = cfm:match("(local function ct_allows_resume%(ct%).-\nend)")
local st_src = cfm:match("(local function store_post_resume%(.-\nend)")
assert(ct_src and st_src, "ct_allows_resume / store_post_resume not found in cfm.lua")

local cfg_src = read("configs/lua/cfm_cfg.lua")
check(cfg_src:find('CFM_POST_RESUME_MAX_LEN") or "524288"', 1, true) ~= nil,
  "post_resume_max_len defaults to 512 KB")

local dict, free, safe_fail = {}, 64 * 1024 * 1024, false
local calls
local SH = {
  get = function(_, k) return dict[k] end,
  set = function(_, k, v) calls[#calls + 1] = "set " .. k; dict[k] = v; return true end,
  safe_set = function(_, k, v)
    calls[#calls + 1] = "safe_set " .. k
    if safe_fail then return nil, "no memory" end
    dict[k] = v; return true
  end,
  delete = function(_, k) dict[k] = nil end,
  free_space = function() return free end,
}
local CFG = { post_resume_enable = true, post_resume_max_len = 524288, post_resume_ttl_sec = 90,
              post_resume_small_len = 65536, post_resume_min_free = 16 * 1024 * 1024 }
local cjson = { encode = function(t) return t end }
local n = 0
local function has(s, sub) return s:find(sub, 1, true) ~= nil end

local warned = {}
local function log_ev(_, ...) warned[#warned + 1] = table.concat({ ... }) end
local chunk = "local CFG, SH, cjson, lower, has, build_resume_token, log_ev = ...\n" .. ct_src .. "\n" .. st_src ..
  "\nreturn store_post_resume"
local store = assert((loadstring or load)(chunk))(CFG, SH, cjson, string.lower, has,
  function() n = n + 1; return "tok" .. n end, log_ev)

local function post(len)
  calls = {}
  local body = string.rep("a", len)
  _G.ngx = {
    var = { content_type = "multipart/form-data; boundary=x", content_length = tostring(len) },
    req = { read_body = function() end, get_body_data = function() return body end },
    encode_base64 = function(s) return s end,
    WARN = 4,
    time = function() return 1000 end,
  }
  return store("198.51.100.7", "myip.gr", "/clients/sysadmin/supporttickets.php", "POST")
end

-- A small body: the old path.
local t, err = post(2000)
check(t ~= nil and err == nil, "a 2 KB body is stored")
check(calls[1] == "set pr|" .. tostring(t), "a small body uses set (got " .. tostring(calls[1]) .. ")")
check(dict["pri|198.51.100.7"] == nil, "a small body takes no per-IP slot")

-- The rigel reply: 334 KB.
local t1 = post(334302)
check(t1 ~= nil, "a 334 KB body is stored (was no_replay at the 64 KB cap)")
check(calls[1] == "safe_set pr|" .. tostring(t1), "a large body uses safe_set (got " .. tostring(calls[1]) .. ")")
check(dict["pri|198.51.100.7"] == t1, "a large body takes the IP's slot")
check(dict["pr|" .. tostring(t)] ~= nil, "the small entry is untouched")

-- A second large body from the same IP drops the first.
local t2 = post(400000)
check(t2 ~= nil and dict["pr|" .. tostring(t1)] == nil and dict["pr|" .. tostring(t2)] ~= nil,
  "one large entry per IP: the newer replaces the older")

-- Over the cap.
local t3, e3 = post(524289)
check(t3 == nil and e3 == "size_limit", "a body over 512 KB is not stored (got " .. tostring(e3) .. ")")

-- Dict pressure.
free = 16 * 1024 * 1024 - 1
local t4, e4 = post(100000)
check(t4 == nil and e4 == "dict_low", "a large body is refused below min_free (got " .. tostring(e4) .. ")")
check(calls[1] == nil, "below min_free nothing is written")
check(dict["pr|" .. tostring(t2)] ~= nil, "a refused store leaves the IP's entry alone")
local t5 = post(1000)
check(t5 ~= nil, "a small body is stored whatever the free space")
free = 64 * 1024 * 1024
safe_fail = true
warned = {}
local t6, e6 = post(100000)
check(t6 == nil and e6 == "dict_low", "a safe_set refusal is no_replay (got " .. tostring(e6) .. ")")
check(dict["pr|" .. tostring(t2)] ~= nil and dict["pri|198.51.100.7"] == t2,
  "a refused store keeps the IP's pending entry")
check(warned[1] and warned[1]:find("post_resume_dict_low", 1, true) ~= nil,
  "a dict_low refusal is logged (got " .. tostring(warned[1]) .. ")")
safe_fail = false

if fails > 0 then
  io.stderr:write(("cfm_post_resume_large_test: %d FAILED\n"):format(fails))
  os.exit(1)
end
print("ok: post resume stores up to 512 KB, large bodies held to dict-pressure rules")
