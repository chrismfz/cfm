-- Cases of the reader that stood in tests which live on without them, verbatim at commit 7cafadb2. Not a test: pieces.

-- ── cfm_waf_dup_header_test.lua ──
-- ── white space around a Content-Type line ──────────────────────────────────
-- nginx keeps a tab around a header value (and in HTTP/2 / 3 a space); Apache
-- trims both before PHP reads it. Each form below is one PHP parses (Apache
-- 2.4 with mod_php and PHP-FPM, 2026-12-22): the readers must see the fields
-- and the files. (The 9000-tab pad is for length: Apache's own line limit is
-- 8190 by default.)
local FORM  = "application/x-www-form-urlencoded"
local MULTI = "--XB\r\nContent-Disposition: form-data; name=\"action\"\r\n\r\nx\r\n" ..
              "--XB\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.php\"\r\n\r\n" ..
              ("A"):rep(3000) .. "<?php system($_GET[1]);\r\n--XB--\r\n"
for _, pad in ipairs({ "\t", " ", " \t ", ("\t"):rep(9000) }) do
  for _, ct in ipairs({ FORM .. pad, pad .. FORM }) do
    local f = det.php_request_fields("post", "", "action=x", { ["content-type"] = ct })
    check(f.action and f.action[1] == "x", "a padded urlencoded type: the field is read")
  end
  for _, ct in ipairs({ "multipart/form-data; boundary=XB" .. pad, pad .. "multipart/form-data; boundary=XB",
                        { "multipart/form-data" .. pad, pad .. "boundary=XB" .. pad },
                        { "multipart/form-data", pad, "boundary=XB" } }) do
    local h = { ["content-type"] = ct }
    local f = det.php_request_fields("post", "", MULTI, h)
    check(f.action and f.action[1] == "x", "a padded multipart type: the field is read")
    check(det.upload_hit_words({ tag = "UPLOAD_FNAME_PHP" }, "x" .. MULTI:gsub("a%.php", "a.p\r\nhp"), h) == "UPLOAD_FNAME:php:a.php", "a padded multipart type: the file is read")
  end
end
-- Inside the value white space is the client's: PHP's media type is then
-- `multipart/form-data<TAB>`, and it parses nothing.
local inner = det.php_request_fields("post", "", MULTI, { ["content-type"] = "multipart/form-data\t; boundary=XB" })
check(inner.action == nil, "a tab inside the value is not trimmed")

-- ── cfm_waf_request_cost_test.lua ──
-- ── The rewritten matches answer as they did ────────────────────────────────
local function fname(cd) return { ct = MP, body = part(cd) } end
local det = require("cfm_waf_detectors")
for _, cd in ipairs({ "name=f; filename * = a.php", "name=f; filename = a.php" }) do
  local tag = det.upload_hit_words({ tag = "UPLOAD_FNAME_PHP" }, fname(cd).body, { ["content-type"] = MP })
  check(tag == "UPLOAD_FNAME:php:a.php", cd .. ": " .. tostring(tag))
end
