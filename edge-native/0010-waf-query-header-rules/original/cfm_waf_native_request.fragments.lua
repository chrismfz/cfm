-- Fragments of configs/lua/cfm_waf_native_request.lua at b4056124: the lines these rules stood in.

  -- the query's; 312 to 317 have one twin, which runs at any mode
local ANY_NAME = { [308] = true, [321] = true }
  if a == b or ANY_NAME[id] then return true end
local BY_LINE = { [101] = true, [103] = true, [302] = true, [306] = true, [320] = true, [332] = true, [335] = true,
                  [339] = true }
local BY_ARGS = { [306] = true, [310] = true, [312] = true, [313] = true, [314] = true, [315] = true, [316] = true,
                  [317] = true, [335] = true, [339] = true, [801] = true }
for _, id in ipairs({ 301, 303, 304, 305, 307, 309, 318, 319, 322, 323, 324, 325, 326, 327, 328, 330, 331, 334, 601, 605,
for _, id in ipairs({ 329, 333, 530, 10011, 10017, 10018, 10019, 10020, 10029, 10030, 10034, 10036, 10042,
                      10043, 10044, 10045, 531 }) do
local TOGETHER = { { 312, 313, 314, 315, 316, 317 }, { 329, 333 }, { 510, 511 }, { 10011, 10042 },
                   { 10018, 10020 }, { 10039, 10041 } }
local function ct(_, h) return "ct=" .. header(h, "content-type") end
  [103] = raw_path, [10026] = raw_path,
  [530] = function(_, h) return "ref=" .. header(h, "referer"):match("^[^?#]*"):sub(1, 80) .. " ua=" .. header(h, "user-agent") end,
  [201] = ua, [202] = ua, [502] = ua,
  [337] = function(_, _, ctx) return "ip=" .. tostring(ctx.ip) .. " peer=" .. tostring(ctx.peer) end,
  [411] = function(_, h) return "cl=" .. header(h, "content-length"):sub(1, 60) .. " ua=" .. header(h, "user-agent") end,
  [604] = ct, [613] = ct,
  [608] = function(_, h)
    return "cl=" .. header(h, "content-length"):sub(1, 60) .. " te=" .. header(h, "transfer-encoding")
  end,
      -- 604 switched off takes 613 with it, 329 takes 333 (cfm_waf.lua); 312 to 317 run at any mode
      if (id < 312 or id > 317) and not ON[CFG[MODE[id]]] or id == 613 and not ON[CFG[MODE[604]]]
        or id == 333 and not ON[CFG[MODE[329]]] then
