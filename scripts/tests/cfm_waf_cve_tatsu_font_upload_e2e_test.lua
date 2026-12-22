-- Rule 10044 (Tatsu font upload, CVE-2021-25094) through cfm.lua: refused with
-- a length, chunked and padded (BURNIN_ENFORCE_IDS); an editor's font pack is
-- not.

local H = dofile("scripts/tests/cfm_lua_harness.lua")
local fails = 0
local function check(cond, msg)
  if cond then return end
  fails = fails + 1
  io.stderr:write("FAIL: " .. msg .. "\n")
end
local function desc(r)
  return ("ok=%s action=%s up=%s exit=%s err=%s"):format(tostring(r.ok), tostring(r.action),
    tostring(r.upstream), tostring(r.exited), tostring(r.err))
end
local CT = "multipart/form-data; boundary=b1"
local function post(entry, chunked, pad, cookie, file_first)
  local action = "--b1\r\nContent-Disposition: form-data; name=\"action\"\r\n\r\nadd_custom_font\r\n"
  local file = "--b1\r\nContent-Disposition: form-data; name=\"file\"; filename=\"nzg.zip\"\r\n\r\n" ..
    "PK\3\4" .. string.rep("\0", 22) .. string.char(#entry) .. "\0\0\0" .. entry .. string.rep("x", pad or 40) .. "\r\n"
  local body = (file_first and file .. action or action .. file) .. "--b1--\r\n"
  return H.run{ method = "POST", uri = "/wp-admin/admin-ajax.php", args = "", body = body,
    headers = { ["content-type"] = CT, ["user-agent"] = "Mozilla/5.0", host = "shop.example", cookie = cookie },
    vars = { http_content_type = CT, http_cookie = cookie, http_content_length = (not chunked) and tostring(#body) or nil,
             cfm_body_buffered = chunked and "1" or "" } }
end
for _, chunked in ipairs({ false, true }) do
  local how = chunked and "chunked" or "with a length"
  for _, pad in ipairs({ 40, 60000, 1100000 }) do
    local r = post(".cjcht.php", chunked, pad)
    check(r.ok and r.exited == 403 and r.action == "block", pad .. " bytes, " .. how .. ": blocked (" .. desc(r) .. ")")
    r = post(".cjcht.php", chunked, pad, nil, true)
    check(r.ok and r.exited == 403 and r.action == "block", "the zip first, " .. pad .. " bytes, " .. how .. ": blocked (" .. desc(r) .. ")")
    r = post("fonts/a.woff", chunked, pad, "wordpress_logged_in_0a1b=editor")
    check(r.ok and r.exited ~= 403 and r.action ~= "block", "a font pack, " .. pad .. " bytes, " .. how .. ": served (" .. desc(r) .. ")")
  end
end

if fails > 0 then
  io.stderr:write(fails .. " failure(s)\n")
  os.exit(1)
end
print("cfm_waf_cve_tatsu_font_upload_e2e_test: ok")
