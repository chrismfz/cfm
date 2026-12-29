-- /var/lib/cfm/lua/cfm_waf_util.lua (CFM-managed canonical location)
--
-- Generic helpers shared by cfm_waf.lua (engine) and cfm_waf_detectors.lua
-- (detectors). Pure code: no CFG mutation, no global state besides the CFG
-- reference captured by init() so scan_str() can read max_scan_len.
--
-- Public surface: every function below is exported via _M.<name> at the
-- bottom of the file. Internal references between helpers stay as `local`s
-- for hot-path performance (every WAF request hits has/lower/scan_str).

local _M = {}

-- CFG is set by the engine via _M.init(cfg) at module load.
-- scan_str() (max_scan_len) and waf_request_headers() (max_header_lines) read it.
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

-- Count plain-string occurrences of pat inside s (no Lua pattern magic).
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

-- Returns true if s contains a contiguous base64-looking blob >= min_len chars.
local function has_long_b64_blob(s, min_len)
  min_len = min_len or 180
  -- Cheap length guard: if the whole string is shorter than the minimum blob
  -- size, no blob can possibly exist.  Avoids the gmatch loop entirely for
  -- most short args/bodies.
  if not s or #s < min_len then return false, 0 end
  for blob in s:gmatch("[A-Za-z0-9+/=]+") do
    if #blob >= min_len and blob:match("^[A-Za-z0-9+/]+=*$") then
      return true, #blob
    end
  end
  return false, 0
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
  -- (401/402/403 upload + the 431, 434, 436 and 439 WAF_BACKDOOR body detectors) — the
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


-- Scored obfuscation detector shared by detect_script_obfuscation and
-- detect_upload_obfuscation.  s must already be lowercased + capped by caller.
-- Returns a tag string on a hit, nil otherwise.
local function score_obfuscation_blob(s, min_score)
  if not s or s == "" then return nil end

  local score, tags = 0, {}

  -- Long base64 blob
  local longb64, bloblen = has_long_b64_blob(s, 180)
  if longb64 then
    score = score + 2
    tags[#tags+1] = "LONG_B64"
    if bloblen >= 600 then
      score = score + 1
      tags[#tags+1] = "B64_600"
    end
  end

  -- PHP-side decode helpers
  if has(s, "base64_decode(") then
    score = score + 2; tags[#tags+1] = "BASE64_DECODE"
  end
  if has(s, "gzinflate(") or has(s, "gzuncompress(") then
    score = score + 2; tags[#tags+1] = "GZ"
  end
  if has(s, "str_rot13(") then
    score = score + 1; tags[#tags+1] = "ROT13"
  end
  -- hex2bin($_POST['x']) is the canonical W3 webshell delivery shape:
  -- attacker pastes a hex-encoded blob, hex2bin() turns it back into bytes
  -- that get fed to eval/assert. Same weight as base64_decode — both sit
  -- one layer below the eval call in the obfuscation stack.
  if has(s, "hex2bin(") then
    score = score + 2; tags[#tags+1] = "HEX2BIN"
  end

  -- PHP eval-in-regex (deprecated /e modifier)
  if has(s, "preg_replace") and has(s, "/e") then
    score = score + 3; tags[#tags+1] = "PREG_EVAL"
  end

  -- chr() storm (obfuscated string construction)
  local chrn = count_occurs(s, "chr(")
  if chrn >= 6 then
    score = score + 2; tags[#tags+1] = "CHR_STORM"
  end

  -- JS-side decode helpers
  if has(s, "atob(") then
    score = score + 2; tags[#tags+1] = "ATOB"
  end
  if has(s, "new function(") then
    score = score + 3; tags[#tags+1] = "NEW_FUNCTION"
  end
  if has(s, "string.fromcharcode(") then
    score = score + 2; tags[#tags+1] = "FROMCHARCODE"
  end
  if has(s, "textdecoder") then
    score = score + 1; tags[#tags+1] = "TEXTDECODER"
  end
  if has(s, "uint8array(") then
    score = score + 1; tags[#tags+1] = "UINT8ARRAY"
  end

  -- XOR decode loop: charCodeAt present + bare XOR operator (e.g. r[i]^k, x^76)
  -- Match on operator shape, not variable name, to survive renaming.
  if has(s, "charcodeat(") and s:match("[%w%)%]]%^[%w%(]") then
    score = score + 3; tags[#tags+1] = "XOR_LOOP"
  end

  -- eval() – high weight, present in almost all execution-stage payloads
  if has(s, "eval(") then
    score = score + 3; tags[#tags+1] = "EVAL"
  end

  -- Hex escape storm: \x41\x42 style encoding (different obfuscation family)
  local hex_escapes = count_occurs(s, "\\x")
  if hex_escapes >= 8 then
    score = score + 2; tags[#tags+1] = "HEX_STORM"
  end

  if score >= (min_score or 6) then
    return "OBFUSCATED:" .. table.concat(tags, "+") .. ":score=" .. score
  end
  return nil
end

local function begins(s, prefix)
  if not s or not prefix then return false end
  return string.sub(s, 1, #prefix) == prefix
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

-- A JSON body's printable-ASCII escapes decoded, for the scan surface:
-- \u0020-\u007E and `\/`, as json_decode() turns them into the bytes the app
-- sees (`\u0027` is a quote). Not the control escapes (\n \t …, \u000a): the
-- block editor saves a post's newlines as `\n`, and a multi-line SQL example
-- in a code block would then read as an injection (301 block + autoblock).
-- Non-ASCII \u escapes stay as written, as do `\\` (one unit) and `\"`.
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

-- Strip SQL inline comments before SQLi scanning.
-- Catches keyword-splitting bypasses like UN/**/ION SE/**/LECT.
-- Applied only in the SQLi path; not in normalize() to avoid
-- altering the scan surface for other checks.
--
-- Block comments are removed with a manual single-pass scan, NOT a
-- `/%*.-%*/` gsub. That gsub's lazy `.-` was O(n^2) on crafted input with many
-- `/*` starts and no closing `*/` (e.g. `?x=/*a/*a/*a...`): every unmatched
-- `/*` re-scanned to end-of-string, and gsub then advanced one byte and did it
-- again. This runs on the attacker-controlled URI+args scan surface up to 3x
-- per request (rule_sqli + rule_sqli_blind_lexical + rule_sqli_union_variant),
-- so it was a CPU-DoS amplifier — measured ~5ms per call at the 2048 scan cap
-- and quadratic beyond it (~85ms at 8KB, ~5.4s at a 64KB request line). The
-- scan below is O(n): find the next `/*`, jump to its closing `*/`, repeat.
-- It is byte-for-byte equivalent to the old gsub — removes each `/* ... */`
-- (shortest close, exactly as the lazy `.-` did) and leaves an UNTERMINATED
-- `/*` verbatim (the lazy pattern couldn't match without a `*/`, so it left it
-- too). Parity is fuzz-verified against the original in
-- scripts/tests/cfm_waf_sqlcomment_strip_test.lua. The `find("/*")` guard keeps
-- the common no-comment case allocation-free (and skips a whole gsub pass).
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

-- strip_sql_comments_query: the strip for the PATH + QUERY surface only
-- (2026-11-18, docs/waf.md "SQLi gaps, 2026-11-18"). The args+body surface
-- keeps strip_sql_comments above, unchanged: a JSON or minified-code body is
-- one line, so its first `--` (`var(--wp--preset…)` in every Gutenberg save)
-- hides the rest of it, and reading that rest would put whole posts in front
-- of the block-tier SQLi rules with no way to measure it (bodies are not in
-- the access logs). The query side was replayed over the fleet's logs.
-- Three differences, all bypasses seen on the fleet or one step from it:
--   * A comment no longer hides what follows its part: a `--` used to strip to
--     the END of the scan string, so `?x=--&id=1'+union+select+…` hid the
--     injection in `id` from rules 301 / 309 / 319 (the same for a `/*` in one
--     parameter and its `*/` in a later one, or a `--` in the path,
--     `/index.php/--?id=…`). Each part between `&` and `?` is also stripped
--     alone, the delimiters kept. The scan string is DECODED, so such a
--     character is not always a boundary (`id=1'/*%26*/union select` is one
--     parameter, run by MySQL as `1'union select`): the result is the per-part
--     strip, then `&`, then the whole string stripped as one part. Each
--     reading catches what the other hides; the detectors only ask whether a
--     shape occurs anywhere.
--   * A MySQL / MariaDB executable comment, `/*!…*/` (`/*!50000select*/`,
--     `/*M!…*/`), is RUN by the server, so its content is kept (the version
--     number dropped) instead of removed with it: `catid=0' /*!11110procedure*/
--     /*!11110analyse*/ (/*!11110extractvalue*/(…` hid `extractvalue(` from
--     rule 309 (scanners on several sites per node in 8 days).
--   * A `--` comment that ends its part leaves ` --` (its text dropped), so a
--     detector can see that a comment closed the value (`' order by 1--`);
--     one the next line continues after is dropped whole, as above
--     (`1'--\nunion select` still reads `1'\nunion select`).
-- `glued` picks one of two readings of an executable comment's content: with
-- a space on both sides (`union/*!all*/select` is `union all select`) or with
-- none (`/*!11110extractvalue*/(` must still read `extractvalue(`). The query
-- strip returns both, since the detectors only ask whether a shape occurs.
-- Linear on every input: a `--` comment is cut with plain finds, never a
-- backtracking gsub (`%-%-[^\n]*\n` was O(n^2) on a run of dashes with no
-- newline: 8 KB of `-` cost ~0.5 s of worker CPU).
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

-- The URI+query scan surface shared by traversal/rce/xss/sqli. URI and query
-- are capped INDEPENDENTLY (not cap(uri.."?"..args, N)) so a long path can't
-- evict the query from the window and query padding can't evict the path —
-- each side always gets its own full budget. The old single combined cap let
-- an attacker prepend ~2KB of benign query bytes to push `../`, a jndi marker,
-- a UNION payload, etc. past the cap before any detector ran (audit F30);
-- capping each side is the split the engine's texts of args+body have too (F09).
-- The per-side budget is CFG.uri_scan_len (the request-line scan budget, = the
-- urlencoded POST-body budget), falling back to max_scan_len then 2048 for
-- older configs. This window is wider than the legacy 2048, which is safe only
-- because strip_sql_comments is now O(n) (F62) — a quadratic strip here would
-- turn the bigger window into a CPU-DoS.
-- The request-line scan budget (CFG.uri_scan_len). Defensive like
-- body_budget(): an operator-authored cfm_waf_config.lua could set it to a
-- string / 0 / negative. tonumber + positivity floor keeps cap()'s `#s <= n`
-- from erroring (nil/string) or silently disabling the scan (0), degrading to
-- the legacy 2048 instead.
local function uri_scan_cap()
  local n = tonumber(CFG and (CFG.uri_scan_len or CFG.max_scan_len))
  if not n or n < 1 then n = 2048 end
  return n
end

local function scan_str(uri, args)
  local n = uri_scan_cap()
  return normalize(cap(uri or "", n) .. "?" .. cap(args or "", n))
end

-- Truncate the request PATH at an embedded `data:` URI scheme. A data: URI in the
-- path (e.g. `/page/data:image/png;base64,AAAA…` or `/data:text/javascript,<code>`)
-- is a client-side artifact: a browser or link-preview crawler (facebookexternalhit)
-- resolved an inline `<img src="data:…">` / `<script src="data:…">` as a RELATIVE
-- link, so the origin receives the data: payload as a path. That payload — base64
-- image bytes or inline JS — is inert server-side (it 404s, is never executed or
-- reflected), but its content trips the content-injection detectors: XSS on the
-- inline `on…=`/`<script`, RCE on `base64,` plus a coincidental eval/exec/system
-- substring inside the base64. Feed the content rules the path BEFORE the data:
-- scheme so they don't scan the payload. STRUCTURAL rules (traversal, long-path)
-- keep the RAW uri, so a `data:`-prefixed `../` cannot bypass them. The data:
-- scheme is matched only in the URI path here — a data: URI in a query ARG (e.g.
-- an open-redirect `?next=data:text/html,<script>`) is a real attack and stays
-- fully scanned. Match is anchored on a short mediatype followed by `,` so an
-- unrelated path segment that merely contains "data:" is not truncated.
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
_M.count_occurs                       = count_occurs
_M.has_long_b64_blob                  = has_long_b64_blob
_M.is_known_legit_php_upload_endpoint = is_known_legit_php_upload_endpoint
_M.is_php_hostile_asset_upload = is_php_hostile_asset_upload
_M.score_obfuscation_blob             = score_obfuscation_blob
-- begins, is_ipv4_literal, is_ipv6_literal, scan_str, strip_data_uri, strip_sql_comments and
-- strip_sql_comments_query: no rule here uses them any more; cfm-edge's tests of the engine
-- against the detectors that did (modules/cfm_waf/tests) do.
_M.begins                             = begins
_M.url_decode_once                    = url_decode_once
_M.json_unescape_ascii                = json_unescape_ascii
_M.uri_scan_cap                       = uri_scan_cap
_M.normalize                          = normalize
_M.strip_sql_comments                 = strip_sql_comments
_M.strip_sql_comments_query           = strip_sql_comments_query
_M.scan_str                           = scan_str
_M.strip_data_uri                     = strip_data_uri
_M.body_budget                        = body_budget
_M.strip_host_port                    = strip_host_port
_M.is_ipv4_literal                    = is_ipv4_literal
_M.is_ipv6_literal                    = is_ipv6_literal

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
