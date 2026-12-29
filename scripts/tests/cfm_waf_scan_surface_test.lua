-- What of a body is decoded, and how much of one is read (edge Lua sweep 2026-10-09, PR 4b):
-- util.json_unescape_ascii and util.body_budget. The rules that read these texts are
-- cfm-edge's now, which is told the budget with each request (cfm_waf_body_budget_test.lua);
-- what this file asked of them: edge-native/0011-waf-query-body-rules. The CVE rules here still
-- read them (get_norm_ab).

_G.ngx = {
  now           = function() return 1000 end,
  decode_base64 = function(_) return nil end,
  log           = function(_, _) end,
  ERR           = 0, WARN = 1, INFO = 2,
}
package.path = "configs/lua/?.lua;" .. package.path
local waf  = require("cfm_waf")
local util = require("cfm_waf_util")

local fails = 0
local function check(cond, msg)
  if cond then return end
  fails = fails + 1
  io.stderr:write("FAIL: " .. msg .. "\n")
end

local UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 " ..
           "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
-- ── Helpers ─────────────────────────────────────────────────────────────────
do
  local j = util.json_unescape_ascii
  check(j('a\\u0027b') == "a'b", "\\u0027 → '")
  check(j('\\u003C\\u003e') == "<>", "either hex case")
  check(j('\\u00e9') == '\\u00e9', "non-ASCII escapes left as is")
  check(j('a\\/b') == "a/b", "\\/ → /")
  check(j("plain") == "plain", "no backslash: unchanged")
  local bb = util.body_budget
  local json = bb({ ["content-type"] = "application/json" })
  check(bb({ ["content-type"] = "application/vnd.api+json" }) == json, "+json gets the JSON budget")
  check(bb({ ["content-type"] = "text/json; charset=utf-8" }) == json, "text/json gets the JSON budget")
  local xml = bb({ ["content-type"] = "application/xml" })
  check(bb({ ["content-type"] = "application/soap+xml" }) == xml, "+xml gets the XML budget")
  -- A parameter naming another type never shrinks the budget (security
  -- review of this PR: the first cut matched the form types first).
  for _, ct in ipairs({ "application/json; x=application/x-www-form-urlencoded",
                        "application/json; boundary=multipart/form-data",
                        "application/x-www-form-urlencoded; x=application/json",
                        "multipart/form-data; boundary=application/json" }) do
    check(bb({ ["content-type"] = ct }) == json, ct .. ": the JSON budget (the largest named)")
  end
  check(bb({ ["content-type"] = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet" }) ==
        bb({ ["content-type"] = "application/octet-stream" }), "an office document keeps the 2 KB budget")
  check(j('a\\\\u0027b') == 'a\\\\u0027b', "an escaped backslash is one unit: \\\\u0027 stays text")
  check(j('a\\tb\\nc') == 'a\\tb\\nc', "\\t / \\n kept as written (a post's newlines)")
  check(j('a\\u000ab\\u0009c\\u007f') == 'a\\u000ab\\u0009c\\u007f', "control \\u escapes kept as written")
  check(j('a\\U0027b') == 'a\\U0027b', "only a lowercase \\u is an escape")
end

-- An operator's cfm_waf_config.lua setting uri_scan_len to a string must not
-- make check() raise (cfm.lua would fail open on every such request): loaded
-- the real way, through a fresh cfm_waf (last: it re-initialises the util).
do
  package.loaded["cfm_waf"] = nil
  package.loaded["cfm_waf_config"] = { uri_scan_len = "8192" }
  local waf2 = require("cfm_waf")
  check(waf2.get_config().uri_scan_len == "8192", "the override is in effect (fixture sanity)")
  local ok, hit = pcall(waf2.check, { uri = "/x", args = ("a"):rep(3000) .. "&f=php://filter/x", method = "GET",
                                ip = "203.0.113.7", headers = { ["user-agent"] = UA }, body = "" })
  check(ok, "a string uri_scan_len does not make check() raise (" .. tostring(hit) .. ")")
  package.loaded["cfm_waf_config"] = nil
end

if fails > 0 then
  io.stderr:write(("cfm_waf scan-surface tests: %d FAILED\n"):format(fails))
  os.exit(1)
end
print("ok: cfm_waf scan surfaces (JSON escapes, +json budget)")
