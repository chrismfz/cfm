-- Rules 10039 / 10040 (Magento SessionReaper, CVE-2025-54236) through
-- cfm.lua. The stage-1 upload of a `sess_` file blocks on the read path,
-- whatever the query (a `?wc-ajax=` argument, which Magento ignores, put an
-- allowlisted path's chunked body in burn-in until 2026-12-05), and 10040
-- blocks in the body burn-in too (a chunked upload off the read list), where
-- only BURNIN_ENFORCE_IDS blocks are enforced.

local H = dofile("scripts/tests/cfm_lua_harness.lua")

local function has_log(r, word)
  for _, l in ipairs(r.logs or {}) do
    if l:find(word, 1, true) then return true end
  end
  return false
end

local fails = 0
local function check(cond, msg)
  if cond then return end
  fails = fails + 1
  io.stderr:write("FAIL: " .. msg .. "\n")
end
local function desc(r)
  return ("mode=%s ok=%s action=%s up=%s exit=%s err=%s"):format(tostring(H.mode), tostring(r.ok), tostring(r.action),
    tostring(r.upstream), tostring(r.exited), tostring(r.err))
end

local BND = "----cfme2e7MA4YWxk"
local CT = "multipart/form-data; boundary=" .. BND
local function multipart(fname, content)
  return "--" .. BND .. "\r\n" ..
    'Content-Disposition: form-data; name="custom_attributes[country_id]"; filename="' .. fname .. '"\r\n' ..
    "Content-Type: application/octet-stream\r\n\r\n" .. content .. "\r\n--" .. BND .. "--\r\n"
end
local SESS = multipart("sess_e2e1", "_|s:1:\"x\";")

local function post(t)
  local headers = { ["content-type"] = CT, ["user-agent"] = "Mozilla/5.0", host = "shop.example" }
  local vars = { http_content_type = CT, http_content_length = t.cl,
                 cfm_body_buffered = t.buffered and "1" or "" }
  return H.run{ method = "POST", uri = t.uri or "/customer/address_file/upload", args = t.args or "",
                body = t.body or SESS, headers = headers, vars = vars }
end

-- Run twice (below): buffered bodies enforced, and in the body burn-in.
local function cases()
do
  local r = post{ cl = tostring(#SESS) }
  check(r.ok and r.exited == 403 and r.action == "block", "sess_ upload: blocked (" .. desc(r) .. ")")
  r = post{ buffered = true, args = "wc-ajax=1" }
  check(r.ok and r.exited == 403 and r.action == "block" and not has_log(r, "waf_body_burnin"),
    "sess_ upload, chunked, ?wc-ajax=: read and enforced, no burn-in (" .. desc(r) .. ")")
  -- 10040 (off the route, ban held) in the burn-in: a chunked POST to a
  -- clean URL off the read list
  local other = multipart("sess_e2e2", '_|O:8:"stdClass":0:{}')
  r = post{ buffered = true, uri = "/checkout/x", body = other }
  check(r.ok and r.exited == 403 and r.action == "block"
    and has_log(r, "waf_body_burnin") == (H.mode == "burn-in"),
    "sess_ + object off the route, chunked (burn-in): blocked (" .. desc(r) .. ")")
  r = post{ buffered = true, args = "wc-ajax=1", uri = "/media/upload", body = other }
  check(r.ok and r.exited == 403 and r.action == "block",
    "sess_ + object off the route, chunked, ?wc-ajax=: blocked (" .. desc(r) .. ")")
  local img = multipart("photo.png", "\137PNG\r\n\26\n....IHDR")
  r = post{ buffered = true, args = "wc-ajax=1", body = img }
  check(r.ok and r.exited == nil, "an image upload in burn-in: allowed (" .. desc(r) .. ")")
  r = post{ cl = tostring(#img), body = img }
  check(r.ok and r.exited == nil, "an image upload: allowed (" .. desc(r) .. ")")
end
end
H.both_body_modes(cases)

if fails > 0 then
  io.stderr:write(fails .. " failure(s)\n")
  os.exit(1)
end
print("cfm_waf_cve_magento_sessionreaper_e2e_test: OK")
