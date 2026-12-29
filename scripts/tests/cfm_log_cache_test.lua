-- log-cfm.lua's Site Cache keys of the ingest line's object (cs, cy, cw; read by ingest_ext.go).
package.path = "configs/lua/?.lua;" .. package.path
_G.ngx = { shared = {}, var = {}, log = function() end, now = function() return 0 end, WARN = 1, ERR = 2 }
local ext = require("log-cfm")._cache_ext
local fails = 0
for _, x in ipairs({
  { { upstream_cache_status = "HIT", cfm_micro_why = "-" }, '"cs":"h"' },
  { { upstream_cache_status = "STALE" }, '"cs":"s"' },
  { { upstream_cache_status = "UPDATING", cfm_cache_wrote = "" }, '"cs":"u"' },
  { { upstream_cache_status = "SCARCE" }, "" },
  { { cfm_micro_why = "auth:wordpress_logged_in_0a" }, '"cy":"auth"' },
  { { cfm_micro_why = "uncacheable:setcookie:lang" }, '"cy":"uncacheable/setcookie"' },
  { { cfm_micro_why = "uncacheable" }, '"cy":"uncacheable"' },
  { { cfm_micro_why = "event-stream", cfm_cache_wrote = "1" }, '"cy":"event-stream","cw":1' },
  { { cfm_micro_why = '",x' }, "" },
  { { cfm_cache_wrote = "2" }, '"cw":2' },
  { { cfm_cache_wrote = "3" }, "" },
  { {}, "" },
}) do
  local parts = {}
  ext(x[1], parts)
  local got = table.concat(parts, ",")
  if got ~= x[2] then fails = fails + 1; io.stderr:write("FAIL: " .. got .. ", not " .. x[2] .. "\n") end
end
if fails > 0 then os.exit(1) end
print("cfm_log_cache_test: ok")
