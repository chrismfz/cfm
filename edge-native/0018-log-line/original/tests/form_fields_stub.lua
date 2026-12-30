-- Not a test: cfm_waf_native_request.fields for the tests of log-cfm.lua's form column: the fields of
-- a well-formed body. cfm-edge reads the real ones, and is tested there on what PHP makes of odd
-- ones (modules/cfm_waf/tests/fields.rs). By the Content-Type in ngx._headers.
local util = require("cfm_waf_util")
return function(body, names)
  local h = ngx._headers or {}
  local ct = h["content-type"] or ""
  if type(ct) == "table" then ct = table.concat(ct, ", ") end
  local has, at, value, same = {}, {}, nil, true
  local n = 0
  for name in names:gmatch("[^,]+") do n = n + 1; at[name] = n end
  local function field(k, v)
    local i = at[k:gsub("%[.*", ""):gsub("[ %.]", "_"):lower()]
    if not i then return end
    has[i] = true
    if i == 1 then same = same and (value == nil or value == v); value = v end
  end
  local media = ct:match("^%s*([^;,%s]*)"):lower()
  if media == "application/x-www-form-urlencoded" then
    local function plain(s) return util.url_decode_once((s:gsub("%+", " "))) end
    for pair in body:gmatch("[^&]+") do
      local k, v = pair:match("^([^=]*)=?(.*)$")
      field(plain(k), plain(v))
    end
  elseif media == "multipart/form-data" then
    for part in body:gmatch("[Dd]isposition:([^\r\n]*\r?\n.-)\r?\n%-%-") do
      local head, v = part:match("^([^\n]*)\n.-\r?\n(.*)$")
      if head and not head:find("filename=", 1, true) then field(head:match('name="?([^";\r]*)') or "", v) end
    end
  end
  return has, same and value or nil
end
