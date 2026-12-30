-- /var/lib/cfm/lua/cfm_rules.lua (CFM-managed canonical location)
--
-- The throttles: a traffic rule's (rule_action "throttle", from the bridge's decision) and a user-agent
-- emergency rule's (`cfm bots throttle`). Which rule covers a request is said elsewhere; here its budget is named, and
-- cfm-edge counts (cfm_throttle, its NATIVE-TABLES.md "The throttles"; cfm_tables.lua throttle). The counters
-- that were here: edge-native/0020-throttle-counters.
--
--   wait(decision, host, ip)   the whole seconds a request over its rule's budget is to wait; nil: it may pass
--   ua_wait(ua)                the same for a user agent's one form
--
-- FAIL-OPEN: what cfm-edge does not count passes (edge_health `native-tables` says so).

local _M = {}

local tables = require "cfm_tables"

-- Per client: so many requests in 10 seconds. An unknown name is soft_bot (rules-model.js THROTTLE_PROFILES
-- has the same).
local PROFILES = { soft_bot = 20, medium_bot = 10, hard_bot = 5 }
local WINDOW = 10
-- A user agent's budget for the whole node: 20 in 2 seconds, over all its clients and sites.
local UA_LIMIT, UA_WINDOW = 20, 2

function _M.wait(d, host, ip)
  host = tostring(host or "-")
  -- throttle_total: one budget for every request the rule matches, of a site or of the whole node, never each
  -- client's (a bot of hundreds of addresses would have hundreds). Anything malformed is a profile's throttle.
  local rate, per, id = tonumber(d.throttle_rate), d.throttle_per, d.rule_id
  if rate and rate > 0 and (per == "vhost" or per == "node") and type(id) == "string" and id ~= "" then
    local limit = math.max(1, math.floor(rate * WINDOW + 0.5))
    return tables.throttle("trt|" .. id .. "|" .. (per == "vhost" and host or "*"), "", limit, WINDOW) or nil
  end
  local name = PROFILES[d.throttle_profile] and d.throttle_profile or "soft_bot"
  return tables.throttle("tr|" .. name .. "|" .. host, tables.count_key(tostring(ip or "-")), PROFILES[name], WINDOW) or nil
end

function _M.ua_wait(ua)
  if type(ua) ~= "string" or ua == "" or ua == "-" then return nil end
  return tables.throttle("ua_emerg|" .. ua, "", UA_LIMIT, UA_WINDOW) or nil
end

return _M
