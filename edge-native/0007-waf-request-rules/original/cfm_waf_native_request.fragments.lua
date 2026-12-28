-- Fragments of configs/lua/cfm_waf_native_request.lua at 1fb3a25a: WHY's rows, and TOGETHER's group.
  [336] = ua,
  [602] = function(_, h) return header(h, "host") end,
  [612] = function(_, h) return "accept=" .. header(h, "accept"):sub(1, 60) .. " ua=" .. header(h, "user-agent") end,
  { 410, 413 },
