-- The first steps of a request move from cfm.lua into cfm-edge (`cfm_flow front`, its NATIVE-FLOW.md, step 2). That both come
-- to the same answer is cfm-edge's tests/cfm-conf.sh ("first steps"), which runs this cfm.lua and this config. This pins what
-- would let a request skip a step, or meet one where cfm.lua never ran:
--   * both web servers have it, and $cfm_flow is empty until cfm-edge says something;
--   * each location with an access block of its own, where cfm.lua does not run, has it off, and no other;
--   * cfm.lua takes each of its steps unless cfm-edge did, and says its word once for each way out.

local fails = 0
local function check(cond, msg)
  if cond then return end
  fails = fails + 1
  io.stderr:write("FAIL: " .. msg .. "\n")
end
local function read(p) local f = assert(io.open(p, "r")); local s = f:read("*a"); f:close(); return s end
local function count(s, plain) local n, at = 0, 1 while true do local a, b = s:find(plain, at, true) if not a then return n end n, at = n + 1, b + 1 end end

-- ── the config ──────────────────────────────────────────────────────────────
local conf = read("configs/cfm-edge.conf")
local servers = 0
for before in conf:gmatch("(.-)\n        access_by_lua_file /var/lib/cfm/lua/cfm%.lua;") do
  servers = servers + 1
  check(before:find('\n        set $cfm_flow "";\n        cfm_flow front $cfm_front;$'), "server " .. servers .. ": cfm_flow front in front of cfm.lua")
end
check(servers == 2 and count(conf, "cfm_flow front") == 2, "in both web servers, and nowhere else")
local prev, own, off = "", 0, 0
for line in conf:gmatch("[^\n]+") do
  local l = line:gsub("^%s+", "")
  if l == "cfm_flow off;" then off = off + 1 end
  if l:find("^access_by_lua_block") then
    own = own + 1
    check(prev == "cfm_flow off;", "an access_by_lua_block without cfm_flow off; before it: " .. l)
  end
  if l ~= "" and l:sub(1, 1) ~= "#" then prev = l end
end
-- and in the health probe of the DNAT failsafe, which is there to hear of a cfm.lua that does not run
local _, probes = conf:gsub("\n        location = /__ssl_debug {\n            cfm_flow off;\n            allow 127.0.0.1;", "")
check(probes == 2, "the probe goes through cfm.lua, on both listeners: " .. probes)
check(own > 10 and own == off - probes, "off exactly where cfm.lua does not run (" .. own .. " blocks, " .. off .. " off, " .. probes .. " of them the probe)")
local map = conf:match("\n    map %$host %$cfm_front {(.-)\n    }") or ""
check(map:find("\n%s+default compare;") and map:find("include /etc/cfm-edge/cfm-flow.con[f];", 1, true), "$cfm_front: compared, but for the hosts of the drop-in")

-- ── cfm.lua ─────────────────────────────────────────────────────────────────
local lua = read("configs/lua/cfm.lua")
for _, w in ipairs({ '(bp == "2" and "cdn" or "crawler")', '("ban")', '("alone")', '("own")', '("well-known")', '("ua-" .. emerg.action)', '("fp-deny")',
  '((lockdown_held and "held:" or "on:") .. fp_action)' }) do
  check(count(lua, "took" .. w) == 1, "took" .. w .. " once")
end
local steps = lua:match("\n%-%- ── Step 0: Static IP/CIDR bypass(.-)\n%-%- ── POST resume") or ""
check(count(steps, "\nif not flow_did then") == 3 and count(steps, "\nif tables_ok and not flow_did then") == 1
  and count(steps, "if flow_did then bp =") == 1 and count(steps, "if flow_did then return flow_floor") == 1, "each step asks whether cfm-edge took it")
local cases = { [""] = "nil,nil,nil", ["on:"] = "on,,nil", ["on:challenge_v2"] = "on,challenge_v2,nil", ["held:"] = "held,,nil", ["=on:challenge"] = "nil,nil,on:challenge", ["=ban"] = "nil,nil,ban" }
local read_it = assert(loadstring("local flow = ...\n" .. (lua:match("\n(local flow_did, flow_floor[^\n]+\nlocal flow_word[^\n]+)") or "error()") .. "\nreturn flow_did, flow_floor, flow_word"))
for said, want in pairs(cases) do
  local a, b, c = read_it(said)
  local got = tostring(a) .. "," .. tostring(b) .. "," .. tostring(c)
  check(got == want, ("$cfm_flow %q: %s, not %s"):format(said, got, want))
end

-- step 0c itself, with what cfm-edge says and with the Lua's own list
do
  local chunk = steps:match('\n(local fp_action = "".-)\n%-%- %(FP_POLICY') or "error()"
  local function run(did, floor, listed)
    local env = setmetatable({ flow_did = did, flow_floor = floor, CFG = { fp_policy = true }, tables_ok = true, ngx = { ctx = {}, var = {}, header = {}, WARN = 0 },
      tables = { fp = function() return listed, "id" end }, require = function() return { value = function() return "tuple" end } end }, { __index = _G })
    local f = setfenv(assert(loadstring(chunk .. "\nreturn fp_action, ngx.ctx.cfm_tlsfp_raw")), env)
    local act, raw = f()
    return act .. "," .. tostring(raw)
  end
  check(run("on", "challenge_v2", "") == "challenge_v2,tuple", "the challenge cfm-edge says reaches the later steps, with the tuple")
  check(run("held", "", "challenge") == ",tuple", "and the Lua does not ask again")
  check(run(nil, nil, "challenge") == "challenge,tuple", "the Lua's own answer, where cfm-edge took no step")
end

-- ── a private network is no exemption of its own ────────────────────────────
check(not steps:find("192.168.\"", 1, true) and not steps:find("172%.", 1, true), "no address range is written into the steps")

if fails > 0 then os.exit(1) end
print("cfm_flow_front_test: all checks passed")
