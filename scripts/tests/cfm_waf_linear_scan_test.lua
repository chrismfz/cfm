-- Linear rewrites of three quadratic scans in cfm_waf_detectors.lua (edge Lua
-- sweep 2026-10-09, C4). Each old form restarted a pattern at every byte of a
-- crafted run and ran it to the run's end, so one unauthenticated request cost
-- 20 ms to over a second of worker CPU:
--   * rule 10017's legacy multipart scan   (`-name=-name=…`, 0.5-1.3 s)
--   * rule 10010's gform_unique_id lookup  (name=… without a blank line, ~0.3 s)
--   * detect_crlf_injection's [\r\n]%W*kw   (newlines, 35-100 ms)
-- (Two more, of rules 312 to 317 and 801, went with their Lua: edge-native/0010-waf-query-header-rules.)
--
-- The two exact rewrites are fuzzed against the original pattern on seeded
-- random strings over the bytes that matter (any difference fails); 10017's
-- reads a bounded name head and is pinned by cases. Every rewrite must also
-- stay fast on 64 KB of its worst input, where the old forms took seconds.

_G.ngx = {
  now           = function() return 1000 end,
  decode_base64 = function(_) return nil end,
  log           = function(_, _) end,
  ERR           = 0, WARN = 1, INFO = 2,
}

package.path = "configs/lua/?.lua;" .. package.path
local waf = require("cfm_waf")
local det = require("cfm_waf_detectors")

local fails = 0
local function check(cond, msg)
  if cond then return end
  fails = fails + 1
  io.stderr:write("FAIL: " .. msg .. "\n")
end
local function show(s) return (s:gsub("[%c]", function(c) return ("\\x%02x"):format(c:byte()) end)) end

local function rand_str(alpha, maxn)
  local t = {}
  for i = 1, math.random(0, maxn) do t[i] = alpha[math.random(#alpha)] end
  return table.concat(t)
end

local function elapsed_ms(fn)
  local t0 = os.clock()
  fn()
  return (os.clock() - t0) * 1000
end

math.randomseed(20261009)
local N = 40000

-- ── crlf_then == s:find("[\r\n]%W*" .. kw) ─────────────────────────────────
do
  local alpha = { "\r", "\n", " ", "-", ":", "\t", "_", "%", "a", "Z", "0", "\128",
                  "location", "location:", "set-cookie", "content-type", " :" }
  local kws = { "content%-type%s*:", "content%-length%s*:", "set%-cookie%s*:", "location%s*:" }
  local bad = 0
  for _ = 1, N do
    local s = rand_str(alpha, 14)
    for _, kw in ipairs(kws) do
      local want = s:find("[\r\n]%W*" .. kw) ~= nil
      if det.crlf_then(s, kw) ~= want then
        bad = bad + 1
        if bad <= 5 then check(false, "crlf_then(" .. show(s) .. ", " .. kw .. ") ~= old pattern") end
      end
    end
  end
  check(bad == 0, "crlf_then differs from the old pattern in " .. bad .. " cases")
end

-- ── gform_unique_id_value == the old two-pattern lookup ────────────────────
do
  local alpha = { 'name="gform_unique_id"', 'Name="gform_unique_id"', "gform_unique_id=", "\r", "\n",
                  "\r\n\r\n", "\n\n", "&", "x", "../", ".phtml", '"', "=" }
  local bad = 0
  for _ = 1, N do
    local b = rand_str(alpha, 12)
    local want = b:match('[Nn]ame="gform_unique_id".-\r?\n\r?\n([^\r\n]*)')
              or b:match("gform_unique_id=([^&\r\n]*)")
    if det.gform_unique_id_value(b) ~= want then
      bad = bad + 1
      if bad <= 5 then check(false, "gform_unique_id_value(" .. show(b) .. ") ~= old lookup") end
    end
  end
  check(bad == 0, "gform_unique_id_value differs from the old lookup in " .. bad .. " cases")
  check(det.detect_cve_gf_multi_uploader("/", "post", "gf_page=upload",
          'Content-Disposition: form-data; name="gform_unique_id"\r\n\r\n../../../x/shell.phtml\r\n')
        == "TRAVERSAL_PHTML", "10010 still fires on the exploit body")
end

-- ── rule 10017's legacy multipart scan ─────────────────────────────────────
-- The boundary in the header is not in the body, so PHP's reader splits
-- nothing and only the legacy scan can answer.
do
  local h = { ["content-type"] = "multipart/form-data; boundary=zzzz" }
  local function scan(cd)
    return det.detect_cve_wp_pagename_traversal("/", "post", "",
      "--x\r\nContent-Disposition: form-data; " .. cd .. "\r\n\r\n../../../../wp-config\r\n--x--\r\n", h)
  end
  for _, cd in ipairs({
    'name="pagename"', "name=pagename", "name='pagename'", 'name="   pagename"', 'NAME="PageName"',
    'name="%70agename"', 'name="%2570agename"', 'name="%25%37%30agename"', 'name="pagename%00x"',
    'name="pagename\0x"', 'name="pagename[]"', 'name="pagename[a]"', 'name = "pagename"',
    'name="' .. ("%25%37%30"):rep(1) .. '%25%36%31%25%36%37%25%36%35%25%36%65%25%36%31%25%36%64%25%36%35%25%30%30"',
    'x=1; name="pagename"', 'filename="a"; name="pagename"',
    -- A decoy `-name=` in another parameter's quoted value is read from its
    -- closing quote; the real parameter after the `;` must still be seen.
    'x="a-name=";name="pagename"', "x='-name=';name=pagename", 'x="a-name=" ; name="pagename"',
    -- A name that goes on past a `;`/space or the head bound, settled early.
    'name="pagename%00 x"', 'name="pagename[a] b"', 'name="' .. (" "):rep(150) .. 'pagename"',
  }) do
    check(scan(cd) == "BODY", "legacy scan still reads " .. show(cd))
  end
  for _, cd in ipairs({
    'name="pagenames"', 'filename="pagename"', 'name="xpagename"', 'name="page name"',
    'name="pagename[x"', 'name="a-name=pagename"', "name=a-name=pagename",
    -- %-encoded spaces fill the head up to exactly `pagename`; the name goes
    -- on (`pagenamex`), so it is not `pagename`.
    'name="%20' .. ("%2520"):rep(17) .. 'pagenamex"',
    'name="pagename x"', 'name="pagename;x"', "name='pagename x'", 'name="%70agename x"',
    'name="' .. ("%2520"):rep(18) .. 'pagename"',
  }) do
    check(scan(cd) == nil, "legacy scan does not read " .. show(cd))
  end
  -- Many names before one blank line: the value is still checked.
  check(det.detect_cve_wp_pagename_traversal("/", "post", "",
          ("; name=x\n"):rep(500) .. "; name=pagename\r\n\r\n../../x", h) == "BODY",
        "a pagename name after many others is still read")
end

-- ── Scaling: 64 KB of each worst input ─────────────────────────────────────
do
  local K = 65536
  local LIMIT = 250  -- ms; the old forms take seconds on these (1-34 s measured)
  local mp = { ["content-type"] = "multipart/form-data; boundary=zzzz" }
  local cases = {
    { "10017 -name=",   function() det.detect_cve_wp_pagename_traversal("/", "post", "", ("-name="):rep(K / 6), mp) end },
    { "10017 %name=",   function() det.detect_cve_wp_pagename_traversal("/", "post", "", ("%name="):rep(K / 6), mp) end },
    { "10017 ;name=pagename\\n", function()
        det.detect_cve_wp_pagename_traversal("/", "post", "", (";name=pagename\n"):rep(K / 15) .. "\r\n\r\nok", mp) end },
    { "10010 name=",    function() det.gform_unique_id_value(('name="gform_unique_id"'):rep(K / 22)) end },
    { "crlf \\n",       function() det.crlf_then(("\n"):rep(K), "location%s*:") end },
    { "crlf \\n-",      function() det.crlf_then(("\n-"):rep(K / 2), "set%-cookie%s*:") end },
    { "10017 quoted spaces", function()
        det.detect_cve_wp_pagename_traversal("/", "post", "", ('-name="' .. (" "):rep(200)):rep(K / 207), mp) end },
  }
  for _, c in ipairs(cases) do
    local ms = elapsed_ms(c[2])
    check(ms < LIMIT, ("%s took %.1f ms on 64 KB (limit %d)"):format(c[1], ms, LIMIT))
  end
end

-- ── The detectors that use them still answer as before ─────────────────────
do
  check(det.detect_crlf_injection("x=%0d%0aSet-Cookie:%20a=b", "") == "CRLF_URL_ENCODED", "crlf: encoded set-cookie")
  check(det.detect_crlf_injection("x=\r\n Location: //e", "") == "CRLF_LOCATION", "crlf: raw location")
  check(det.detect_crlf_injection("", "a\r\nContent-Type: text/html") == nil, "crlf: a body content-type stays exempt")
end

if fails > 0 then
  io.stderr:write(("cfm_waf linear-scan tests: %d FAILED\n"):format(fails))
  os.exit(1)
end
print("ok: cfm_waf linear scans (10017, 10010, crlf)")
