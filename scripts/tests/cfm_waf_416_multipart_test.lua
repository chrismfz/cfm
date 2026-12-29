-- Rule 416's multipart leg with an operator's cfm_waf_config.lua and every
-- other rule at its shipped default (one process, so the config is loaded
-- the way a worker loads it):
-- - php_file_body_multipart_mode is the leg's own way back: "logonly" and
--   "disabled" change the leg alone, the rest of 416 keeps blocking; a file
--   without the key leaves the shipped default, block (since 2026-12-22);
-- - 402 still owns the two multipart/form-data shapes PHP leaves in
--   php://input (an empty first Content-Type line, no boundary), and 416's
--   leg takes multipart/mixed and /related (measured on virgo, 2026-12-21);
-- - the word "lua" as native_source takes neither from the engine.
-- What the engine says of the bodies is cfm-edge's to test (modules/cfm_waf/tests).

_G.ngx = {
  now = function() return 1000 end, decode_base64 = function(_) return nil end,
  log = function(_, _) end, ERR = 0, WARN = 1, INFO = 2,
}
package.path = "configs/lua/?.lua;" .. package.path
-- a worker's load of cfm_waf with this operator file
local function load_waf(config)
  package.loaded["cfm_waf"] = nil
  package.loaded["cfm_waf_config"] = config
  return require("cfm_waf")
end
local waf = load_waf({ block_ttl_sec = 77 })
local PHP, UPLOAD = { 416, "PHP_FILE" }, { 402, "UPLOAD_PHP_TAG" }
dofile("scripts/tests/waf_engine_stub.lua").says(function(q)
  local ct = q.headers["content-type"]
  if type(ct) == "table" then ct = ct[2] end
  if q.method == "POST" and ct:find("multipart/form-data", 1, true) then return { PHP, UPLOAD } end
  return { PHP }
end)

local fails = 0
local function check(cond, msg)
  if cond then return end
  fails = fails + 1
  io.stderr:write("FAIL: " .. msg .. "\n")
end

local SHELL = "<?php system($_GET['c']); ?>"
local function upload(ct)
  return { uri = "/up.php", args = "", method = "POST", raw_uri = "/up.php", host = "www.example.gr",
           ip = "194.36.27.8", cookie = "", body = SHELL,
           headers = { host = "www.example.gr", ["content-type"] = ct,
                       ["user-agent"] = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0" } }
end

check(waf.get_config().block_ttl_sec == 77, "the operator's config is loaded")

local _, reason, _, action, _, rid = waf.check(upload("multipart/mixed; boundary=x"))
check(rid == 416 and reason == "WAF_PHP_WEBSHELL_BODY:BODY_IS_PHP_FILE_MULTIPART" and action == "block",
      "multipart/mixed: 416's leg blocks by default (got " .. tostring(reason) .. " " .. tostring(action) .. ")")
_, reason, _, action, _, rid = waf.check(upload("multipart/related; boundary=x"))
check(rid == 416 and action == "block", "multipart/related: 416's leg (got " .. tostring(reason) .. ")")
_, reason, _, _, _, rid = waf.check(upload({ "", "multipart/form-data; boundary=x" }))
check(rid == 402 and reason == "WAF_UPLOAD_CONTENT:UPLOAD_PHP_TAG",
      "an empty first Content-Type line is 402's (got " .. tostring(reason) .. ")")
_, reason, _, _, _, rid = waf.check(upload("multipart/form-data"))
check(rid == 402, "multipart/form-data without a boundary is 402's (got " .. tostring(reason) .. ")")
_, reason, _, action, _, rid = waf.check(upload("application/octet-stream"))
check(rid == 416 and reason == "WAF_PHP_WEBSHELL_BODY:BODY_IS_PHP_FILE_OCTET" and action == "block", "octet-stream: 416")
for _, m in ipairs({ "PUT", "PATCH" }) do
  local c = upload("multipart/form-data; boundary=x")
  c.method = m
  _, reason, _, action, _, rid = waf.check(c)
  check(rid == 416 and action == "block", m .. " multipart/form-data: 416's leg, 402 reads POST only (got "
        .. tostring(reason) .. ")")
end

waf = load_waf({ php_file_body_multipart_mode = "logonly" })
_, reason, _, action, _, rid = waf.check(upload("multipart/mixed; boundary=x"))
check(rid == 416 and action == "logonly", "the leg at logonly (got " .. tostring(reason) .. " " .. tostring(action) .. ")")
_, _, _, action, _, rid = waf.check(upload("application/octet-stream"))
check(rid == 416 and action == "block", "the leg at logonly: the rest of 416 blocks (got " .. tostring(action) .. ")")

waf = load_waf({ php_file_body_multipart_mode = "disabled" })
_, reason, _, _, _, rid = waf.check(upload("multipart/mixed; boundary=x"))
check(rid ~= 416, "the leg disabled (got " .. tostring(reason) .. ")")
_, _, _, action, _, rid = waf.check(upload("application/octet-stream"))
check(rid == 416 and action == "block", "the leg disabled: the rest of 416 blocks (got " .. tostring(action) .. ")")

waf = load_waf({ native_source = "lua" })
_, reason, _, action, _, rid = waf.check(upload("application/octet-stream"))
check(rid == 416 and action == "block", "native_source = lua: 416 has no Lua to go back to (got " .. tostring(reason) .. ")")

if fails > 0 then
  io.stderr:write(fails .. " failure(s)\n")
  os.exit(1)
end
print("ok: cfm_waf rule 416's multipart leg with an operator's config and the defaults")
