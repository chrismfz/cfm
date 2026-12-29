-- Fragments of configs/lua/cfm_waf_util.lua at ec53ca20: helpers of the rules' Lua that nothing
-- called any more once 501, 502 and 512 were gone, in its order: not a module, never loaded.
-- cfm-edge's tests keep the whole file (modules/cfm_waf/tests/frozen_util.lua).

-- ===== line 71
local function count_occurs(s, pat)
  local n, start = 0, 1
  while true do
    local i = s:find(pat, start, true)
    if not i then break end
    n = n + 1
    start = i + #pat
  end
  return n
end

-- ===== line 186
local function begins(s, prefix)
  if not s or not prefix then return false end
  return string.sub(s, 1, #prefix) == prefix
end

-- ===== line 215
local function json_unescape_ascii(s)
  if not s or not s:find("\\", 1, true) then return s end
  local out, i = {}, 1
  while true do
    local j = s:find("\\", i, true)
    if not j then out[#out + 1] = s:sub(i); break end
    out[#out + 1] = s:sub(i, j - 1)
    local c = s:sub(j + 1, j + 1)
    local h = (c == "u") and s:match("^00([2-7]%x)", j + 2)
    if h and h ~= "7f" and h ~= "7F" then
      out[#out + 1] = string.char(tonumber(h, 16)); i = j + 6
    elseif c == "/" then
      out[#out + 1] = "/"; i = j + 2
    else
      out[#out + 1] = s:sub(j, j + 1); i = j + 2  -- `\\`, `\"`, \n, other \u: as written
    end
  end
  return table.concat(out)
end

-- ===== line 256
local function strip_sql_comments(s)
  if s:find("/*", 1, true) then
    local out, i = {}, 1
    local a = s:find("/*", i, true)
    while a do
      out[#out + 1] = s:sub(i, a - 1)      -- text before this /*
      local b = s:find("*/", a + 2, true)  -- shortest closing */ after it
      if not b then
        out[#out + 1] = s:sub(a)           -- unterminated /* : keep verbatim
        i = #s + 1
        break
      end
      i = b + 2                            -- resume past the closing */
      a = s:find("/*", i, true)
    end
    out[#out + 1] = s:sub(i)               -- tail after the last closing */
    s = table.concat(out)
  end
  return (s:gsub("%-%-[^\n]*", ""))
end

local function strip_sql_comment_part(s, glued)
  if s:find("/*", 1, true) then
    local out, i = {}, 1
    local a = s:find("/*", i, true)
    while a do
      out[#out + 1] = s:sub(i, a - 1)
      local b = s:find("*/", a + 2, true)
      if not b then
        out[#out + 1] = s:sub(a)
        i = #s + 1
        break
      end
      -- executable comment: keep what the server runs
      local run = s:sub(a + 2, b - 1):match("^[mM]?!%d*(.*)$")
      if run and run ~= "" then
        out[#out + 1] = glued and run or (" " .. run .. " ")
      end
      i = b + 2
      a = s:find("/*", i, true)
    end
    out[#out + 1] = s:sub(i)
    s = table.concat(out)
  end
  if s:find("--", 1, true) then
    -- each `--` drops the rest of its line; the line break stays. Only the
    -- comment that ends the text leaves its ` --` marker.
    local out, i, n = {}, 1, #s
    while i <= n do
      local a = s:find("--", i, true)
      if not a then out[#out + 1] = s:sub(i); break end
      out[#out + 1] = s:sub(i, a - 1)
      local nl = s:find("\n", a + 2, true)
      if not nl then out[#out + 1] = " --"; break end
      out[#out + 1] = "\n"                 -- keep the line break
      i = nl + 1
    end
    s = table.concat(out)
  end
  return s
end

local function strip_sql_query_reading(s, glued)
  if not s:find("[&?]") then return strip_sql_comment_part(s, glued) end
  local out = {}
  for part, d in s:gmatch("([^&?]*)([&?]?)") do
    out[#out + 1] = strip_sql_comment_part(part, glued) .. d
  end
  out[#out + 1] = "&" .. strip_sql_comment_part(s, glued)
  return table.concat(out)
end

local function strip_sql_comments_query(s)
  if not s:find("/*", 1, true) and not s:find("--", 1, true) then return s end
  local r = strip_sql_query_reading(s, false)
  if s:find("/%*[mM]?!") then              -- an executable comment
    r = r .. "&" .. strip_sql_query_reading(s, true)
  end
  return r
end

local function uri_scan_cap()
  local n = tonumber(CFG and (CFG.uri_scan_len or CFG.max_scan_len))
  if not n or n < 1 then n = 2048 end
  return n
end

local function scan_str(uri, args)
  local n = uri_scan_cap()
  return normalize(cap(uri or "", n) .. "?" .. cap(args or "", n))
end

local function strip_data_uri(uri)
  if not uri or uri == "" then return uri end
  -- data: scheme is conventionally lowercase; a plain find keeps this cheap and
  -- skips the whole scan for the overwhelming majority of requests.
  local p = uri:find("data:", 1, true)
  if not p then return uri end
  repeat
    local comma = uri:find(",", p + 5, true)
    -- `data:` + a short mediatype ([mime][;base64]) + `,` confirms a data: URI;
    -- base64/JS payloads never put a `,` inside the mediatype, and the 64-char
    -- window rules out a far-away comma in unrelated path text.
    if comma and comma - p <= 64 and uri:sub(p + 5, comma - 1):match("^[%w%-%+%./;= ]*$") then
      return uri:sub(1, p - 1)
    end
    p = uri:find("data:", p + 1, true)
  until not p
  return uri
end

-- ===== line 528
local function is_ipv4_literal(h)
  local a, b, c, d = h:match("^(%d+)%.(%d+)%.(%d+)%.(%d+)$")
  if not a then return false end
  a, b, c, d = tonumber(a), tonumber(b), tonumber(c), tonumber(d)
  if not a or not b or not c or not d then return false end
  return a <= 255 and b <= 255 and c <= 255 and d <= 255
end

local function is_ipv6_literal(h)
  if not h or h == "" then return false end
  if not h:find(":", 1, true) then return false end
  if h:match("^[0-9a-fA-F:]+$") then return true end
  return false
end

-- ===== line 611
_M.count_occurs                       = count_occurs

-- ===== line 614
_M.begins                             = begins

-- ===== line 619
_M.json_unescape_ascii                = json_unescape_ascii
_M.uri_scan_cap                       = uri_scan_cap

-- ===== line 622
_M.strip_sql_comments                 = strip_sql_comments
_M.strip_sql_comments_query           = strip_sql_comments_query
_M.scan_str                           = scan_str
_M.strip_data_uri                     = strip_data_uri

-- ===== line 628
_M.is_ipv4_literal                    = is_ipv4_literal
_M.is_ipv6_literal                    = is_ipv6_literal
