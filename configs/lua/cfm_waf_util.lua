-- /var/lib/cfm/lua/cfm_waf_util.lua (CFM-managed canonical location)
--
-- Generic helpers shared by cfm_waf.lua, cfm_waf_detectors.lua and
-- cfm_waf_native_request.lua. Pure code: no CFG mutation, no global state besides the CFG
-- reference captured by init().
--
-- Public surface: every function below is exported via _M.<name> at the
-- bottom of the file. Internal references between helpers stay as `local`s
-- for hot-path performance (every WAF request hits has/lower).

local _M = {}

-- CFG is set by the engine via _M.init(cfg) at module load.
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

local function cap(s, n)
  if not s then return "" end
  if #s <= n then return s end
  return string.sub(s, 1, n)
end

-- is_known_legit_php_upload_endpoint reports whether the request targets an
-- endpoint that legitimately receives PHP-bearing uploads, so the upload
-- malware / webshell-content scanners (which would otherwise flag the PHP
-- that is the upload's whole point) must stand down. Takes args because the
-- WordPress plugin/theme installer is keyed on the query action; the REST
-- code-editor endpoints (Code Snippets, String Locator) are keyed on a fixed
-- request path instead — the property that makes them safe to allowlist in
-- code, unlike a body-overridable admin-ajax action (see docs/waf.md FP 6/7).
local function is_known_legit_php_upload_endpoint(uri, args)
  local u = lower(uri or "")
  if u == "" then return false end

  -- Code Snippets plugin REST API import/parse flow.
  if u:match("^/wp%-json/code%-snippets/") then
    return true
  end

  -- String Locator plugin REST API — an in-browser theme/plugin FILE EDITOR.
  -- Its search + save flow POSTs the raw PHP file being edited (and lets you
  -- search *for* PHP tokens like `<?php` / `$_POST`), so rule 402's byte scan
  -- fires on exactly the content that is the tool's purpose. Same "code editor"
  -- class as Code Snippets above and safe to allowlist for the SAME reason:
  -- keyed on a fixed REST *path* (not a body-overridable admin-ajax action),
  -- and the endpoint carries its own capability check downstream. Like every
  -- entry here, returning true stands down the whole body-PHP scanner set
  -- (401/402/403 upload + the 431, 434, 436 and 439 WAF_BACKDOOR body rules) — the
  -- right call for a code editor, whose saved file is arbitrary PHP that trips
  -- more than a bare `<?php`; all URI-based rules (traversal, XSS, SQLi, CVE …)
  -- still run. See docs/waf.md FP case 7 (and case 6 for why the WMW migration
  -- endpoint, which IS action-keyed + pre-auth-reachable, stays
  -- operator-exclude-only).
  if u:match("^/wp%-json/string%-locator/") then
    return true
  end
  -- Not the `?rest_route=` form a site without pretty permalinks uses
  -- (`/index.php?rest_route=/code-snippets/...`): WP's front controller is
  -- also any other app's (`/index.php`), which can route on its own query or
  -- body fields, so keying on the field would let that app's upload skip the
  -- body-PHP rules (tried and removed 2026-11-24, docs/waf.md FP case 7).
  -- Such a site gets a rule-scoped exclude.

  -- WordPress plugin/theme installer. The uploaded .zip legitimately
  -- contains PHP source — a plugin/theme *is* PHP code, frequently
  -- obfuscated in commercial products — and the POST is behind WP's admin
  -- cookie-auth. update.php?action=upload-plugin / upload-theme is the only
  -- path where uploading a PHP-bearing archive is the intended function.
  -- (A plugin named e.g. "foo-block.php.zip" also trips the double-extension
  -- filename rule.) Media uploads (async-upload.php) are deliberately NOT
  -- exempted: a PHP opener inside a claimed image there is still a polyglot.
  if u == "/wp-admin/update.php" then
    local a = lower(args or "")
    -- Match action=upload-plugin / upload-theme as a *whole query parameter*
    -- (at the start or right after '&', value terminated by '&' or end), not
    -- as a loose substring of some other param's name or value (so
    -- `upload-plugins`, `xaction=...`, `foo=action=upload-plugin` don't slip
    -- through). The endpoint is already exempt to anyone who sends the exact
    -- canonical action, so this is precision/clarity, not a security gate.
    for _, act in ipairs({ "upload%-plugin", "upload%-theme" }) do
      if a:match("^action=" .. act .. "%f[%W]")
         or a:match("&action=" .. act .. "%f[%W]") then
        return true
      end
    end
  end

  return false
end

-- Upload endpoints whose declared purpose is a MEDIA ASSET (icon / image /
-- font) — a PHP-bearing archive is NEVER a legitimate payload here. Rule 414
-- (php-inside-an-uploaded-zip) fires ONLY on these. This is a deliberate
-- POSITIVE allowlist, not a global scan: the entire plugin / theme / extension
-- / backup / migration ecosystem ships `.zip` archives that legitimately
-- contain PHP, and those go to installer or plugin-specific endpoints — none of
-- which match here, so a legit plugin/backup upload is never touched. A webshell
-- zip is only unambiguously malicious when it lands on a media-asset endpoint.
--
-- SCOPED TO JOOMLA on purpose, and provably so: a match REQUIRES both
-- `option=com_<component>` AND `task=asset.upload*`, each anchored to a real
-- query-param boundary. `option=com_` is a Joomla-only routing param —
-- WordPress (`action=`), OpenCart (`route=`), Magento (path-based / `key=`),
-- PrestaShop (`controller=`) and Drupal (path / `q=`) never emit it — so this
-- rule cannot fire on those platforms, which is what lets it run at `block`
-- without risking cross-platform false positives. Extend (a second, separately
-- scoped clause) as new non-Joomla asset-upload vectors are confirmed.
local function is_php_hostile_asset_upload(uri, args)
  local a = lower(args or "")
  local u = lower(uri or "")
  -- Leading separator so the FIRST query param is also boundary-anchored.
  local hay = "&" .. a .. "&" .. u

  -- Joomla SP Page Builder asset.uploadCustomIcon / uploadImage / uploadFont
  -- (the confirmed 2026-07 ANTONKILL vector) and any Joomla component using the
  -- same media-asset upload task. Both params required + boundary-anchored so a
  -- coincidental substring in some other value can't trip it.
  if hay:match("[?&]option=com_[%w_]") and hay:match("[?&]task=asset%.upload") then
    return true
  end

  return false
end


-- HEX_BYTE["2e"] = "." for every %XX pair, either hex case: a gsub with a
-- table replacement decodes without a Lua call per escape (the function form
-- did string.char(tonumber(h, 16)) for each). Every pair %x%x can match is a
-- key, so nothing falls through to the literal match. The detectors (the PHP
-- form decoder, the filename*= check) call url_decode_once; the table itself
-- stays private. scripts/tests/cfm_waf_hex_decode_test.lua pins it to the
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

local function normalize(s)
  if not s or s == "" then return "" end
  -- Fast path: a string with no "%" cannot contain any %xx escape, so both
  -- url_decode_once gsubs would walk the whole string and return it
  -- unchanged. Skip them and just lowercase. JSON / multipart bodies are
  -- the common case here — they almost never carry %xx — and at the new
  -- 32K JSON budget the gsub passes were the dominant per-request cost.
  if not string.find(s, "%", 1, true) then
    return string.lower(s)
  end
  s = url_decode_once(s)
  s = url_decode_once(s)
  return string.lower(s)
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
-- numbers) must never bubble a nil or bad value into cap(), since cap's
-- numeric comparison would error and crash the worker on every request.
local function body_budget(headers)
  local fallback = 2048
  if CFG and type(CFG.max_scan_len) == "number" and CFG.max_scan_len > 0 then
    fallback = CFG.max_scan_len
  end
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

-- ─────────────────────────────────────────────────────────────────────────────
-- HOST HELPERS
-- ─────────────────────────────────────────────────────────────────────────────

local function strip_host_port(host)
  if not host or host == "" then return "" end
  host = (host:match("^%s*(%S.*)$") or ""):match("^.*%S") or ""

  -- Bracketed IPv6 with or without port
  local b = host:match("^%[([^%]]+)%]:%d+$") or host:match("^%[([^%]]+)%]$")
  if b then return b end

  -- Hostname / IPv4 with :port
  if host:match("^[^:]+:%d+$") then
    return host:match("^([^:]+):%d+$") or host
  end

  -- Bare hostname or bare IPv6
  return host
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
-- waf_body_gate_reason is the truth table: nil = read, else why not ("ct",
-- "nocl", "big"). waf_body_gate is its boolean; cfm_body_facts logs the
-- reason, so the measurement can never disagree with the gate.
local function waf_body_gate_reason(ct, cl, max_cl, buffered)
  if not ct_is_inspectable(ct) then return "ct" end
  -- Where nginx buffers the body anyway, read it whatever its size: only the
  -- first waf_body_max_len bytes are scanned, and skipping a large one let a
  -- body padded past max_cl carry a payload past the WAF on a clean route.
  if buffered == true then return nil end
  if cl == nil then return "nocl" end                   -- chunked/unmeasurable → stream
  if cl > (max_cl or 1048576) then return "big" end     -- too large → stream
  return nil
end

local function waf_body_gate(ct, cl, max_cl, buffered)
  return waf_body_gate_reason(ct, cl, max_cl, buffered) == nil
end

-- ─────────────────────────────────────────────────────────────────────────────
-- EXPORTS
-- ─────────────────────────────────────────────────────────────────────────────

_M.ct_is_inspectable                  = ct_is_inspectable
_M.waf_body_gate                      = waf_body_gate
_M.waf_body_gate_reason               = waf_body_gate_reason
_M.has                                = has
_M.header_string                      = header_string
_M.lower                              = lower
_M.cap                                = cap
_M.is_known_legit_php_upload_endpoint = is_known_legit_php_upload_endpoint
_M.is_php_hostile_asset_upload = is_php_hostile_asset_upload
_M.url_decode_once                    = url_decode_once
_M.normalize                          = normalize
_M.body_budget                        = body_budget
_M.strip_host_port                    = strip_host_port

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

return _M


