-- Fragments of configs/lua/cfm_waf_native_request.lua at abf00942: the lines these rules stood in.

-- ===== line 266
-- 328's twin walks the headers in no fixed order: of two that match either may be named
-- ("<kind>:HDR:<name>"), and they may differ in kind, but not in whether it is one of those
-- that never challenge: the Lua looks for the others in all of them first.
local WEAK_328 = { NESTED = true, ENV = true, SYS = true, MAIN = true, DATE = true, BASE64 = true }
local function same_hit(id, a, b)
  if a == b then return true end
  if id ~= 328 then return false end
  local ka, kb = a:match("^(.-):HDR:"), b:match("^(.-):HDR:")
  return ka ~= nil and kb ~= nil and WEAK_328[ka] == WEAK_328[kb]
end

-- ===== line 281
-- The query's and the body's read texts made to both. (The body's own length, by its type,
-- is given with each request: util.body_budget.)
for _, id in ipairs({ 301, 303, 304, 305, 307, 309, 318, 319, 322, 323, 324, 325, 326, 327, 328, 330, 331, 601, 605,
                      606, 701, 702 }) do
  BY_LINE[id], BY_ARGS[id] = true, true
end
-- Most of those on the request as a whole read the text made of all of it, the query to
-- uri_scan_len; the others the first max_scan_len of the query and of the body.
for _, id in ipairs({ 329, 333, 10011, 10017, 10018, 10019, 10020, 10029, 10030, 10034, 10036, 10042,
                      10043, 10044, 10045 }) do
  BY_LINE[id] = true
end
for _, id in ipairs({ 10001, 10002, 10003, 10005, 10006, 10008, 10009, 10014, 10016, 510, 511, 512 }) do BY_ARGS[id] = true end

-- ===== line 307
local TOGETHER = { { 329, 333 }, { 510, 511 }, { 10011, 10042 }, { 10018, 10020 }, { 10039, 10041 } }

-- ===== line 400
  [10021] = sent, [10022] = sent, [10028] = sent, [10033] = sent, [10038] = sent, [10039] = sent, [338] = sent,

-- ===== line 410
  [501] = sent, [510] = sent, [511] = sent, [512] = sent,

-- ===== line 757
      if tag and twin and same_hit(id, tag, twin) then tag = twin end
