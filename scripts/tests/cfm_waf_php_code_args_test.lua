-- Tests for rule 416 (rule_php_file_body, WAF_PHP_WEBSHELL_BODY): a PHP file posted as the raw
-- body under a Content-Type no body scanner reads. The positives are what a 7-day read of the
-- fleet's edge logs found (2026-11-13). (Rule 332, PHP in the query, is cfm-edge's engine's
-- alone: edge-native/0010-waf-query-header-rules.)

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

local function set_only(map)
  local snap = waf.get_config()
  for k, _ in pairs(snap) do
    if k:sub(1, 5) == "rule_" then waf.set_rule(k, "disabled") end
  end
  for k, m in pairs(map) do waf.set_rule(k, m) end
end

-- Percent-encode a query value the way a client does (`[`, `]`, `=` and `&`
-- inside a value would be encoded; the builder below joins pairs itself).
local function ue(s) return (s:gsub("[^%w%-%._~]", function(c) return string.format("%%%02X", c:byte()) end)) end

local function req(o)
  return { uri = o.uri or "/index.php", args = o.args or "", method = o.method or "GET",
           raw_uri = (o.uri or "/index.php") .. ((o.args and o.args ~= "") and ("?" .. o.args) or ""),
           host = "www.example.gr", ip = "194.36.27.8",
           headers = { host = "www.example.gr", ["content-type"] = o.ct,
                       ["user-agent"] = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0" },
           body = o.body or "", cookie = "" }
end
local function fires(c, label, want, rid)
  local hit, reason, _, action, _, got = waf.check(c)
  check(hit == true, label .. " — hit=true (got " .. tostring(hit) .. ")")
  check(reason == want, label .. " — reason=" .. want .. " (got " .. tostring(reason) .. ")")
  check(got == rid, label .. " — rule " .. rid .. " (got " .. tostring(got) .. ")")
  check(action == "logonly", label .. " — logonly (got " .. tostring(action) .. ")")
end
local function clean(c, label)
  local hit, reason = waf.check(c)
  check(hit ~= true, label .. " — must NOT fire (got " .. tostring(reason) .. ")")
end

-- Both promoted logonly→block 2026-11-17 after a clean 7-day fleet burn-in.
check(waf.get_config().rule_php_file_body == "block", "416 ships block")

-- ── Rule 416 ────────────────────────────────────────────────────────────────
set_only({ rule_php_file_body = "logonly" })
local B = "WAF_PHP_WEBSHELL_BODY:BODY_IS_"
local SHELL = "<?php\nsession_start();\n$server_info = [\n    'Disable Function:' => ini_get('disable_functions'),\n];\n"
local function upload(ct, body)
  return req({ method = "POST", uri = "/up.php", args = "f=yavuzshell.php", ct = ct, body = body })
end

fires(upload("application/octet-stream", SHELL), "yavuzshell.php as octet-stream", B .. "PHP_FILE_OCTET", 416)
fires(upload(nil, SHELL), "no Content-Type", B .. "PHP_FILE_NONE", 416)
fires(upload("text/plain", SHELL), "text/plain", B .. "PHP_FILE_TEXT", 416)
fires(upload("application/x-httpd-php", SHELL), "application/x-httpd-php", B .. "PHP_FILE_OTHER", 416)
fires(upload("application/octet-stream", "\239\187\191  \n<?= `id` ?>"), "BOM and blanks, then <?=", B .. "PHP_FILE_OCTET", 416)
fires(upload("image/gif", "GIF89a\n<?php system($_GET['c']); ?>"), "a GIF polyglot", B .. "GIF_POLYGLOT_OTHER", 416)
fires(upload("application/octet-stream", "<?PHP echo 1;"), "upper-case opener", B .. "PHP_FILE_OCTET", 416)
do
  local c = upload("application/octet-stream", SHELL); c.method = "PUT"
  fires(c, "PUT (php://input reads it too)", B .. "PHP_FILE_OCTET", 416)
  c = upload("application/octet-stream", SHELL); c.method = "PATCH"
  fires(c, "PATCH", B .. "PHP_FILE_OCTET", 416)
  c = upload("application/octet-stream", SHELL); c.method = "PUT"; c.uri = "/remote.php/dav/files/u/site/index.php"
  clean(c, "a Nextcloud WebDAV sync PUT of a .php file")
  c = upload("application/octet-stream", SHELL); c.uri = "/remote.php/dav/x.php"
  fires(c, "a POST to /remote.php is still read", B .. "PHP_FILE_OCTET", 416)
end

fires(upload("application/x-www-form-urlencoded", SHELL), "a PHP file relabelled as a form", B .. "PHP_FILE_FORM", 416)
fires(upload("application/json", SHELL), "a PHP file relabelled as JSON", B .. "PHP_FILE_JSON", 416)
clean(upload("application/x-www-form-urlencoded", "content=" .. ue(SHELL)), "a form field with PHP source (the File Manager editor)")
clean(upload("application/x-www-form-urlencoded", "content=" .. SHELL), "a form field, unencoded")
clean(upload("application/json", '{"code":"<?php echo 1;"}'), "JSON")
clean(upload("application/xml", "<?xml version=\"1.0\"?><a/>"), "XML")
clean(upload("multipart/form-data; boundary=b", "--b\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.txt\"\r\n\r\n<?php\r\n--b--\r\n"),
      "a real multipart body opens with its boundary (402's)")
-- A raw PHP file under a multipart label PHP does not parse: measured on virgo
-- (2026-12-21), each left the raw body in php://input.
fires(upload("multipart/mixed; boundary=x", SHELL), "multipart/mixed", B .. "PHP_FILE_MULTIPART", 416)
fires(upload("multipart/related; boundary=x", SHELL), "multipart/related", B .. "PHP_FILE_MULTIPART", 416)
fires(upload("multipart/form-data", SHELL), "multipart/form-data without a boundary", B .. "PHP_FILE_MULTIPART", 416)
do
  local c = upload("multipart/form-data; boundary=x", SHELL)
  c.headers["content-type"] = { "", "multipart/form-data; boundary=x" }
  fires(c, "an empty Content-Type line, then multipart (PHP sees \", multipart/…\")", B .. "PHP_FILE_MULTIPART", 416)
  -- a well-formed multipart label on a body that is a PHP file: PHP parses it
  -- as multipart and php://input is empty, but no client sends it: matched
  fires(upload("multipart/form-data; boundary=x", SHELL), "a PHP file under a real multipart label", B .. "PHP_FILE_MULTIPART", 416)
end
clean(upload("application/octet-stream", "\137PNG\r\n\26\n" .. string.rep("x", 100) .. "<?php"), "a PNG naming <?php past its header")
clean(upload("application/octet-stream", "hello <?php"), "a PHP tag not at the start")
clean(upload("image/gif", "GIF89a" .. string.rep("\0", 300) .. "<?php"), "a GIF tag past 256 bytes")
clean(req({ method = "GET", uri = "/up.php", body = "" }), "GET")

check(det.detect_php_file_body(nil, {}) == nil, "416 nil")
check(det.detect_php_file_body("", {}) == nil, "416 empty")

-- the multipart leg blocks like the rule (its shipped default since
-- 2026-12-22); a multipart PARAMETER on another media type is not the
-- multipart leg
set_only({ rule_php_file_body = "block" })
do
  local hit, reason, _, action = waf.check(upload("application/octet-stream; x=multipart/", SHELL))
  check(hit == true and reason == B .. "PHP_FILE_OCTET" and action == "block",
        "a multipart/ parameter on octet-stream blocks as OCTET (got " .. tostring(reason) .. " " .. tostring(action) .. ")")
  hit, reason = waf.check(upload("  Multipart/Related ; boundary=x", SHELL))
  check(reason == B .. "PHP_FILE_MULTIPART", "the media type, any case, blanks before it")
end
do
  check(waf.get_config().php_file_body_multipart_mode == "block", "the multipart leg ships at block")
  local hit, reason, ttl, action, _, rid = waf.check(upload("multipart/mixed; boundary=x", SHELL))
  check(hit == true and reason == B .. "PHP_FILE_MULTIPART" and rid == 416 and action == "block"
        and ttl == waf.get_config().block_ttl_sec,
        "416 block: the multipart leg blocks (got " .. tostring(reason) .. " " .. tostring(action) .. ")")
  hit, reason, _, action = waf.check(upload("application/octet-stream", SHELL))
  check(hit == true and reason == B .. "PHP_FILE_OCTET" and action == "block", "416 block: octet-stream blocks")
end

-- never above the rule's own mode (the leg's own switch:
-- cfm_waf_416_multipart_test.lua)
do
  for _, m in ipairs({ "challenge", "logonly" }) do
    set_only({ rule_php_file_body = m })
    local _, _, _, action = waf.check(upload("multipart/mixed; boundary=x", SHELL))
    check(action == m, "416 at " .. m .. ": the multipart leg never above it (got " .. tostring(action) .. ")")
  end
  set_only({ rule_php_file_body = "block" })
end
set_only({ rule_php_file_body = "disabled" })
clean(upload("application/octet-stream", SHELL), "416 disabled")
clean(upload("multipart/mixed; boundary=x", SHELL), "416 disabled: the multipart leg too")

if fails > 0 then
  io.stderr:write(("cfm_waf php code args / PHP file body tests: %d FAILED\n"):format(fails))
  os.exit(1)
end
print("ok: cfm_waf a PHP file as the body (rule 416)")
