-- /var/lib/cfm/lua/cfm_waf_util.lua (CFM-managed canonical location)
--
-- What the edge's Lua reads of a request around the WAF: its headers, how much of a body the
-- engine is given to read, whether cfm.lua reads a body at all, a query without one of its
-- fields. Pure code: no CFG mutation, no global state besides the CFG reference captured by init().

local _M = {}

-- cfm_waf.lua's settings, via _M.init(cfg) at its load.
-- body_budget() (body_scan_budget, max_scan_len) and waf_request_headers() (max_header_lines) read it.
local CFG

function _M.init(cfg)
  CFG = cfg
end

-- ─────────────────────────────────────────────────────────────────────────────
-- GENERIC STRING HELPERS
-- ─────────────────────────────────────────────────────────────────────────────

local function has(s, pat)
  if not s or s == "" then return false end
  if type(s) ~= "string" then return false end
  return string.find(s, pat, 1, true) ~= nil
end

-- Coerce a header value to a single string. ngx.req.get_headers() returns
-- a table when a header appears multiple times; pick the first non-empty
-- string element so downstream string ops don't crash.
local function header_string(v)
  if v == nil then return "" end
  if type(v) == "string" then return v end
  if type(v) == "table" then
    for i = 1, #v do
      local item = v[i]
      if type(item) == "string" and item ~= "" then return item end
    end
    return ""
  end
  return ""
end

-- ngx.req.get_headers() can return a table for duplicate headers
-- (e.g. multiple "Referer" or "User-Agent"); collapse those to the
-- first non-empty string so callers can treat the result as a string.
local function lower(s)
  if s == nil then return "" end
  if type(s) == "table" then
    for i = 1, #s do
      local item = s[i]
      if type(item) == "string" and item ~= "" then
        return string.lower(item)
      end
    end
    return ""
  end
  if type(s) ~= "string" then return "" end
  return string.lower(s)
end

-- HEX_BYTE["2e"] = "." for every %XX pair, either hex case: a gsub with a
-- table replacement decodes without a Lua call per escape (the function form
-- did string.char(tonumber(h, 16)) for each). Every pair %x%x can match is a
-- key, so nothing falls through to the literal match.
-- scripts/tests/cfm_waf_hex_decode_test.lua pins it to the
-- function form over all byte pairs.
local HEX_BYTE = {}
do
  local hx = "0123456789abcdef"
  for i = 0, 255 do
    local a, b = math.floor(i / 16) + 1, i % 16 + 1
    for _, x in ipairs({ hx:sub(a, a), hx:sub(a, a):upper() }) do
      for _, y in ipairs({ hx:sub(b, b), hx:sub(b, b):upper() }) do
        HEX_BYTE[x .. y] = string.char(i)
      end
    end
  end
end

local function url_decode_once(s)
  return (s:gsub("%%(%x%x)", HEX_BYTE))
end
_M.url_decode_once = url_decode_once -- tests

-- of a request that has no body and names no type of one
local function no_body_budget()
  local n = CFG and CFG.max_scan_len
  return type(n) == "number" and n > 0 and n or 2048
end

-- Pick the body-scan byte budget for a request based on its Content-Type.
-- Falls back to body_scan_budget.other when the header is missing/empty/
-- unrecognised, and to CFG.max_scan_len when the table itself is absent
-- (preserves behaviour in environments running an older config layout).
-- Header parameters after ";" (e.g. "application/json; charset=utf-8")
-- are handled — substring match on the type/subtype prefix.
--
-- Defensive: every step type-checks its inputs. A misconfigured override
-- (body_scan_budget = nil / non-table / partial table / non-positive
-- numbers) must never bubble a nil or bad value to the caller, whose
-- numeric comparison would raise on every request.
local function body_budget(headers)
  local fallback = no_body_budget()
  local budget = CFG and CFG.body_scan_budget
  if type(budget) ~= "table" then
    return fallback
  end

  local function pick_or(key)
    local v = budget[key]
    if type(v) == "number" and v > 0 then return v end
    local o = budget.other
    if type(o) == "number" and o > 0 then return o end
    return fallback
  end

  if not headers then return pick_or("other") end
  local raw = headers["content-type"]
  if raw == nil then raw = headers["Content-Type"] end
  local ct = header_string(raw)
  if ct == "" then return pick_or("other") end
  ct = string.lower(ct)
  -- Every type the header names counts, and the largest budget wins: a
  -- parameter naming another type (`application/json; x=multipart/form-data`)
  -- must never shrink the surface below what the media type gets. A JSON /
  -- XML type by its subtype or suffix (application/vnd.api+json, text/json,
  -- application/soap+xml …; they used to get the 2 KB "other" budget). Not a
  -- bare substring: an office document (vnd.openxmlformats-…) is a zip.
  local best
  local function take(key)
    local v = pick_or(key)
    if not best or v > best then best = v end
  end
  if string.find(ct, "multipart/form-data", 1, true)            then take("multipart") end
  if string.find(ct, "application/x-www-form-urlencoded", 1, true) then take("urlencoded") end
  if ct:find("[/+]json") then take("json") end
  if ct:find("[/+]xml")  then take("xml") end
  return best or pick_or("other")
end

-- Content-Types whose request body the body-aware WAF rules can meaningfully
-- parse (structured text). Used by cfm.lua's body-read gate (audit F07): a
-- non-inspectable Content-Type — image/video/audio, application/octet-stream,
-- archives (zip/gzip/…) — returns false so the caller SKIPS reading it, which
-- (a) keeps large binary/media uploads STREAMING instead of buffered (esp. on
-- the proxy_request_buffering=off media location) and (b) avoids wasting a scan
-- on opaque bytes. An absent/blank Content-Type is treated as inspectable
-- (text-ish); the caller still size-gates it.
local function ct_is_inspectable(ct)
  ct = lower(ct or "")
  if ct == "" then return true end
  if has(ct, "urlencoded") then return true end   -- application/x-www-form-urlencoded
  if has(ct, "json")       then return true end   -- application/json, +json
  if has(ct, "multipart")  then return true end   -- multipart/form-data
  if has(ct, "xml")        then return true end    -- application/xml, text/xml, +xml
  if has(ct, "text/")      then return true end    -- text/plain, text/html, …
  return false
end

-- Pure body-read gate used by cfm.lua's clean-URL / REST body inspection (audit
-- F07). Given a request's Content-Type and *numeric* Content-Length (nil when
-- absent), decide whether the caller should read+buffer the body for WAF
-- scanning. Skips (returns false) when:
--   • the Content-Type is not inspectable (binary/media/archive) — keep it
--     streaming, don't waste a scan on opaque bytes; or
--   • the Content-Length is absent/unmeasurable (chunked / Transfer-Encoding:
--     chunked) and `buffered` is not true — we can't size-gate what we can't
--     measure, so don't force-buffer a potentially unbounded upload on a
--     proxy_request_buffering=off location; or
--   • the declared length exceeds `cap` and `buffered` is not true — reading
--     only buys us the first ~32 KB of scan (F08 truncates), so buffering
--     multi-MB/GB bodies there has no upside.
-- `buffered`: the location buffers request bodies anyway, so reading one
-- spools nothing nginx would not (it is spooled earlier: before the edge's
-- decision, where the proxy would spool it after), and both size rules are moot (the caller passes it for
-- POST on the confs' `location /` only).
-- Pure (no upvalues beyond ct_is_inspectable / a default cap) so it is unit-
-- tested directly; cfm.lua isn't loadable, this is where the read/skip truth
-- table lives.
local function waf_body_gate(ct, cl, max_cl, buffered)
  if not ct_is_inspectable(ct) then return false end
  -- Where nginx buffers the body anyway, read it whatever its size: only the
  -- first waf_body_max_len bytes are scanned, and skipping a large one let a
  -- body padded past max_cl carry a payload past the WAF on a clean route.
  if buffered == true then return true end
  if cl == nil then return false end -- chunked/unmeasurable → stream
  return cl <= (max_cl or 1048576)   -- too large → stream
end

-- ─────────────────────────────────────────────────────────────────────────────
-- EXPORTS
-- ─────────────────────────────────────────────────────────────────────────────

_M.ct_is_inspectable                  = ct_is_inspectable
_M.waf_body_gate                      = waf_body_gate
_M.header_string                      = header_string
_M.lower                              = lower
_M.body_budget                        = body_budget
_M.no_body_budget                     = no_body_budget

-- s without the spaces and tabs around it (HTTP's optional white space). Byte
-- loops, not a pattern: on tens of KB of tabs find() costs seven times more.
local function trim_ows(s)
  local i, j = 1, #s
  while i <= j do
    local c = s:byte(i)
    if c ~= 32 and c ~= 9 then break end
    i = i + 1
  end
  while j >= i do
    local c = s:byte(j)
    if c ~= 32 and c ~= 9 then break end
    j = j - 1
  end
  if i == 1 and j == #s then return s end
  return s:sub(i, j)
end
_M.trim_ows = trim_ows

-- Trims every value of a get_headers() table in place, as Apache does before
-- PHP reads a header (measured 2026-12-22: any header, mod_php and PHP-FPM),
-- while nginx hands Lua and the origin the tab, and in HTTP/2 / 3 the space.
-- Untrimmed, `X-HTTP-Method-Override: POST<TAB>` was POST to WordPress and
-- nothing to rules 10011 / 10042. Content-Length and Transfer-Encoding stay as
-- sent: the smuggling rules read their shape.
local function trim_headers(h)
  for k, v in pairs(h) do
    local lk = type(k) == "string" and k:lower()
    if lk ~= "content-length" and lk ~= "transfer-encoding" then
      if type(v) == "string" then
        h[k] = trim_ows(v)
      elseif type(v) == "table" then
        for i = 1, #v do
          if type(v[i]) == "string" then v[i] = trim_ows(v[i]) end
        end
      end
    end
  end
  return h
end

-- How many header lines the WAF reads, and whether a request with more is one to log
-- or refuse (max_header_lines = 0: not).
function _M.header_lines()
  local max = tonumber(CFG and CFG.max_header_lines) or 1000
  return max <= 0 and 1000 or max < 100 and 100 or max, max > 0
end

-- The request headers for the WAF, complete. ngx.req.get_headers() alone
-- returns the first 100 header lines (err "truncated"), while nginx forwards
-- every line to the origin: a request padded past line 100 hid every later
-- header from the WAF (a CVE marker header, a second Content-Type carrying the
-- boundary, the body headers the PHP field reader needs). So the headers are
-- read up to CFG.max_header_lines (cfm_waf CFG, default 1000, never fewer than
-- 100) in one call, and a request with more is reported as too_many; the
-- callers log or refuse it per CFG.max_header_lines_mode (reading them all
-- would let one request build a table of thousands). max_header_lines = 0:
-- 1000 lines are read and too_many is never reported. Every value is trimmed
-- (trim_headers). Returns headers, too_many, block (too_many under max_header_lines_mode = "block").
function _M.waf_request_headers(req)
  req = req or ngx.req
  local max, refuse = _M.header_lines()
  local h, err = req.get_headers(max)
  local too_many = refuse and err == "truncated"
  if type(h) == "table" then trim_headers(h) end
  return h, too_many, too_many and CFG ~= nil and CFG.max_header_lines_mode == "block"
end

-- The name PHP registers a decoded request variable under, as
-- php_register_variable_ex() (PHP 8) builds it: the name ends at a NUL,
-- leading SPACES (only) go, ` ` and `.` become `_`, and an array name ends at
-- its first `[`. A `[` with no `]` after it becomes `_` instead, and from there
-- on every ` `, `.` and `[` becomes `_` too. Callers that compare case-
-- insensitively lowercase first.
local function php_var_name(k)
  local z = k:find("\0", 1, true)
  if z then k = k:sub(1, z - 1) end
  k = k:gsub("^ +", "")
  local b = k:find("[", 1, true)
  if not b then return (k:gsub("[ %.]", "_")) end
  local base = k:sub(1, b - 1):gsub("[ %.]", "_")
  if k:find("]", b + 1, true) then return base end
  return base .. "_" .. k:sub(b + 1):gsub("[ %.%[]", "_")
end

-- application/x-www-form-urlencoded decode (php_url_decode): `+` is a space,
-- %XX a byte (cfm_waf_util's url_decode_once), a malformed % stays literal.
local function _form_unescape(s)
  return url_decode_once((s:gsub("%+", " ")))
end

-- The query string without every field PHP registers as `name` (decoded,
-- php_var_name: `add.to.cart` is not `add-to-cart`, `add-to-cart[]` is). The
-- kept pairs stay as the client sent them, in order. Returns the new query
-- and how many pairs were dropped. Rule 530's redirect (cfm.lua) strips
-- `add-to-cart` with it, through the same reader the rule detected it with.
function _M.query_without_field(args, name)
  if not args or args == "" then return "", 0 end
  local kept, dropped = {}, 0
  for part in args:gmatch("[^&]+") do
    local eq = part:find("=", 1, true)
    local k = eq and part:sub(1, eq - 1) or part
    if k:find("[%%+]") then k = _form_unescape(k) end
    if k:find("[%z %.%[]") then k = php_var_name(k) end
    if k == name then dropped = dropped + 1 else kept[#kept + 1] = part end
  end
  return table.concat(kept, "&"), dropped
end

-- A Magento SOAP call: a …/soap[/<store>] path (its SOAP front name, which can sit in a
-- subdirectory; the controller handles the body whatever follows the store) whose query names
-- its `services` (every SOAP client sends them there). A shop's own
-- page can be called soap, but Magento refuses a SOAP call without them. cfm.lua reads such a
-- body whatever its Content-Type, as SoapServer does, so that the engine has it for rules 10027
-- and 10028. The word anywhere in the query is enough: a body read for nothing costs little, and
-- which field it is in is the engine's to read.
function _M.magento_soap_call(uri, args)
  if not args or args == "" or not uri or not uri:find("[Ss][Oo][Aa][Pp]") then return false end
  local p = lower(uri):gsub("/+", "/")
  if not (p:find("/soap/?$") or p:find("/soap/", 1, true)) then return false end
  return has(lower(_form_unescape(args)), "services")
end

-- How much of a body cfm.lua reads (waf_body_max_len, cfm_cfg.lua): cfm-edge's engine is told,
-- for the rules that ask whether it saw the whole body.
_M.BODY_CUT = tonumber(os.getenv("CFM_WAF_BODY_MAX_LEN") or "") or 32768

return _M
