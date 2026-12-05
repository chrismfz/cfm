-- each_multipart_field (cfm_waf_detectors.lua) keeps the last body's reads
-- and replays them to every rule that walks the same body. A replay must
-- give each reader exactly what a fresh parse gives: bodies interleaved
-- (A, B, A), the same body under another Content-Type (boundary), a body
-- past MP_MAX_FILE_UPLOADS (read twice), a MAX_FILE_SIZE body (rescue read), and readers that take only fields
-- or only files.

_G.ngx = { now = function() return 1000 end, decode_base64 = function() return nil end,
  log = function() end, ERR = 0, WARN = 1, INFO = 2, var = {}, ctx = {} }
package.path = "configs/lua/?.lua;" .. package.path

local function fresh()
  for _, m in ipairs({ "cfm_waf", "cfm_waf_detectors", "cfm_waf_util" }) do package.loaded[m] = nil end
  require("cfm_waf")
  return require("cfm_waf_detectors")
end

local function part(bnd, name, fname, v)
  return "--" .. bnd .. '\r\nContent-Disposition: form-data; name="' .. name .. '"' ..
    (fname and ('; filename="' .. fname .. '"') or "") .. "\r\n\r\n" .. v .. "\r\n"
end
local function mp(bnd, parts) return table.concat(parts) .. "--" .. bnd .. "--\r\n" end

local A = mp("aa", { part("aa", "pagename", nil, "../x"), part("aa", "f", "a.png", "img"),
  part("aa", "list___el[eval]", nil, "1"), part("aa", "q[#post_render][]", nil, "passthru") })
local Bp = {}
for i = 1, 30 do Bp[#Bp + 1] = part("bb", "u" .. i, "f" .. i .. ".png", "x") end
Bp[#Bp + 1] = part("bb", "action", nil, "lostpassword")
local Bb = mp("bb", Bp)
-- MAX_FILE_SIZE then a larger file: the kept file may be cut short, so the
-- body is read again by multipart_rescue (php_multipart_joined = true)
local C = mp("cc", { part("cc", "MAX_FILE_SIZE", nil, "4"), part("cc", "f", "big.png", string.rep("z", 64)),
  part("cc", "action", nil, "lostpassword"), part("cc", "g", "shell.php", "x") })
-- the same bytes as A, under a boundary that splits nothing
local A2ct = "multipart/form-data; boundary=zz"

local function snap(det, body, ct)
  local h = { ["content-type"] = ct }
  local f = det.php_request_fields("post", "", body, h, det.PHP_FIELDS_WANT)
  local keys = {}
  for k, t in pairs(f) do keys[#keys + 1] = k .. "=" .. table.concat(t, "|") end
  table.sort(keys)
  return table.concat({
    table.concat(keys, ";"),
    table.concat(det.php_file_names(body, ct), ","),
    tostring(det.php_multipart_joined(body, ct)),
    tostring(det.detect_cve_drupal_render_callback("post", "", body, h)),
    tostring(det.detect_cve_fabrik_listfilter_eval("/index.php", "post", "option=com_fabrik", body, h, nil)),
    tostring(det.detect_upload_filename(body, h)),
  }, " / ")
end

local cases = {
  { A, "multipart/form-data; boundary=aa" },
  { Bb, "multipart/form-data; boundary=bb" },
  { A, "multipart/form-data; boundary=aa" },
  { A, A2ct },
  { Bb, "multipart/form-data; boundary=bb" },
  { A, "multipart/form-data; boundary=aa" },
  { C, "multipart/form-data; boundary=cc" },
  { Bb, "multipart/form-data; boundary=bb" },
  { C, "multipart/form-data; boundary=cc" },
}
local want = {}
for i, c in ipairs(cases) do want[i] = snap(fresh(), c[1], c[2]) end
local det = fresh()
local failed = 0
for round = 1, 2 do
  for i, c in ipairs(cases) do
    local got = snap(det, c[1], c[2])
    if got ~= want[i] then
      failed = failed + 1
      print(("FAIL round %d case %d:\n  want %s\n  got  %s"):format(round, i, want[i], got))
    end
  end
end
-- the cases differ from each other, or the test proves nothing
if not want[7]:find(" / true / ", 1, true) then failed = failed + 1; print("FAIL: case C took no rescue read") end
if want[1] == want[2] or want[1] == want[4] then failed = failed + 1; print("FAIL: cases not distinct") end
if failed > 0 then print(failed .. " failure(s)"); os.exit(1) end
print("cfm_waf_multipart_cache_test: ok")
