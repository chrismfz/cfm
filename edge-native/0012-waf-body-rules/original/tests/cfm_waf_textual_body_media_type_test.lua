-- Rule 404 (a raw PHP body) reads a body as text by its
-- MEDIA TYPE, as PHP picks its POST reader, not by a substring of the whole
-- Content-Type line. `application/x-www-form-urlencoded; x=multipart/form-data`
-- fills $_POST, and the substring test skipped it as multipart.

_G.ngx = {
  now           = function() return 1000 end,
  decode_base64 = function(_) return nil end,
  log           = function(_, _) end,
  ERR           = 0, WARN = 1, INFO = 2,
}
package.path = "configs/lua/?.lua;" .. package.path
require("cfm_waf") -- gives the detectors their config
local det = require("cfm_waf_detectors")

local fails = 0
local function check(cond, msg)
  if cond then return end
  fails = fails + 1
  io.stderr:write("FAIL: " .. msg .. "\n")
end
local function H(ct) return { ["content-type"] = ct } end

-- (601, control characters, reads a body so too: cfm-edge alone does that now.)
local SHELL = "c=<?php system($_GET['x']); ?>"
check(det.detect_php_webshell_body(SHELL, H("application/x-www-form-urlencoded; x=multipart/form-data")) ~= nil,
      "404 reads an urlencoded body with a multipart parameter")
check(det.detect_php_webshell_body(SHELL, H("multipart/form-data; boundary=z")) == nil,
      "404 head pass still skips a multipart body")

if fails > 0 then
  io.stderr:write(fails .. " failure(s)\n")
  os.exit(1)
end
print("cfm_waf_textual_body_media_type_test: OK")
