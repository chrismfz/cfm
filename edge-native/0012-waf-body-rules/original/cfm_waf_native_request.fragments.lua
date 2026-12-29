-- Fragments of configs/lua/cfm_waf_native_request.lua at a93a98f1 (the lines these rules stood in), in its
-- order: not a module, never loaded.

-- ===== why= of 418 to 420 (line 376)
-- without the parts that have nothing to say: the line may be 4 KB, and 200 bytes are written
local function facts(_, _, ctx)
  local out = {}
  for t in (ctx.body_facts_line or ""):gmatch("%S+") do
    if not t:find("^[Ff]:") or t:find("!", 1, true) or t:find("~mm", 1, true) then out[#out + 1] = t end
  end
  return table.concat(out, " ")
end

-- ===== 418 to 420 in WHY (line 397)
  [418] = facts, [419] = facts, [420] = facts,
