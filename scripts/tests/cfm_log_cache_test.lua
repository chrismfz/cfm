-- log-cfm.lua's Site Cache keys of the ingest line's object (cs, cy, cn, cw; read by ingest_ext.go).
package.path = "configs/lua/?.lua;" .. package.path
_G.ngx = { shared = {}, var = {}, log = function() end, now = function() return 0 end, WARN = 1, ERR = 2 }
local ext = require("log-cfm")._cache_ext
local fails = 0
for _, x in ipairs({
  { { upstream_cache_status = "HIT", cfm_micro_why = "-" }, '"cs":"h"' },
  { { upstream_cache_status = "STALE" }, '"cs":"s"' },
  { { upstream_cache_status = "UPDATING", cfm_cache_wrote = "" }, '"cs":"u"' },
  { { upstream_cache_status = "SCARCE" }, "" },
  { { cfm_micro_why = "auth:wordpress_logged_in_0a" }, '"cy":"auth","cn":"wordpress_logged_in_0a"' },
  { { cfm_micro_why = "strict:connect.sid" }, '"cy":"strict","cn":"connect.sid"' },
  { { cfm_micro_why = "auth:a:b" }, '"cy":"auth","cn":"a_b"' },
  { { cfm_micro_why = "auth:" .. ("x"):rep(70) }, '"cy":"auth","cn":"' .. ("x"):rep(64) .. '"' },
  { { cfm_micro_why = "uncacheable:setcookie:_" }, '"cy":"uncacheable/setcookie"' },
  { { cfm_micro_why = "uncacheable:status:404" }, '"cy":"uncacheable/status"' },
  { { upstream_cache_status = "MISS", cfm_upstream = "cfm_apache_micro" }, '"cs":"m","cn":"lang"', "setcookie:lang" },
  { { upstream_cache_status = "EXPIRED", cfm_upstream = "cfm_apache_micro" }, '"cs":"e","cy":"uncacheable/cache-control"', "cache-control" },
  { { upstream_cache_status = "MISS", cfm_upstream = "cfm_apache_micro" }, '"cs":"m","cy":"uncacheable/status"', "status:404" },
  { { upstream_cache_status = "MISS", cfm_upstream = "cfm_apache_micro" }, '"cs":"m","cy":"uncacheable/setcookie"', "setcookie:_" },
  { { upstream_cache_status = "MISS", cfm_upstream = "cfm_apache_micro" }, '"cs":"m"', "not-reported" },
  { { upstream_cache_status = "MISS", cfm_upstream = "cfm_apache_micro" }, '"cs":"m","cy":"uncacheable/' .. ("x"):rep(28) .. '"', ("x"):rep(60) },
  { { upstream_cache_status = "MISS", cfm_upstream = "cfm_apache_micro", upstream_http_vary = "Accept-Encoding, Cookie, User-Agent" }, '"cs":"m","cy":"vary-cookie"', false },
  { { upstream_cache_status = "EXPIRED", cfm_upstream = "cfm_apache_micro", upstream_http_vary = "User-Agent" }, '"cs":"e","cy":"vary-user-agent"', false },
  { { upstream_cache_status = "MISS", cfm_upstream = "cfm_apache_micro", upstream_http_vary = "Accept-Encoding" }, '"cs":"m"', false },
  { { upstream_cache_status = "HIT", cfm_upstream = "cfm_apache_micro", upstream_http_vary = "Cookie" }, '"cs":"h"' },
  { { upstream_cache_status = "MISS", cfm_upstream = "cfm_apache_micro" }, '"cs":"m"', false }, -- stored
  { { upstream_cache_status = "HIT", cfm_upstream = "cfm_apache_micro" }, '"cs":"h"', "setcookie:lang" },
  { { upstream_cache_status = "MISS", cfm_upstream = "cfm_apache_static" }, '"cs":"m"', "setcookie:lang" },
  { { cfm_micro_why = "uncacheable:setcookie:lang" }, '"cy":"uncacheable/setcookie","cn":"lang"' },
  { { cfm_micro_why = "uncacheable" }, '"cy":"uncacheable"' },
  { { cfm_micro_why = "event-stream", cfm_cache_wrote = "1" }, '"cy":"event-stream","cw":1' },
  { { cfm_micro_why = '",x' }, "" },
  { { cfm_cache_wrote = "2" }, '"cw":2' },
  { { cfm_cache_wrote = "3" }, "" },
  { {}, "" },
}) do
  local parts = {}
  ngx.ctx = { cfm_micro_unstorable = x[3] }
  ext(x[1], parts)
  local got = table.concat(parts, ",")
  if got ~= x[2] then fails = fails + 1; io.stderr:write("FAIL: " .. got .. ", not " .. x[2] .. "\n") end
end
if fails > 0 then os.exit(1) end
print("cfm_log_cache_test: ok")
