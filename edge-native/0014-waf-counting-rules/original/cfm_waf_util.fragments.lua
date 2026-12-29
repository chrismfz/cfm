-- Fragments of configs/lua/cfm_waf_util.lua at ec53ca20: helpers of the rules' Lua that nothing
-- called any more once 501, 502 and 512 were gone, each with its comment, in its order, and their
-- exports: not a module, never loaded. cfm-edge's tests keep the whole file
-- (modules/cfm_waf/tests/frozen_util.lua).

-- ===== line 71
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

-- ===== line 186
local function begins(s, prefix)
  if not s or not prefix then return false end
  return string.sub(s, 1, #prefix) == prefix
end

-- ===== line 215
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

-- ===== line 256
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

-- ===== line 297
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

-- ===== line 373
local function strip_sql_query_reading(s, glued)
  if not s:find("[&?]") then return strip_sql_comment_part(s, glued) end
  local out = {}
  for part, d in s:gmatch("([^&?]*)([&?]?)") do
    out[#out + 1] = strip_sql_comment_part(part, glued) .. d
  end
  out[#out + 1] = "&" .. strip_sql_comment_part(s, glued)
  return table.concat(out)
end

-- ===== line 383
local function strip_sql_comments_query(s)
  if not s:find("/*", 1, true) and not s:find("--", 1, true) then return s end
  local r = strip_sql_query_reading(s, false)
  if s:find("/%*[mM]?!") then              -- an executable comment
    r = r .. "&" .. strip_sql_query_reading(s, true)
  end
  return r
end

-- ===== line 392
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

-- ===== line 415
local function scan_str(uri, args)
  local n = uri_scan_cap()
  return normalize(cap(uri or "", n) .. "?" .. cap(args or "", n))
end

-- ===== line 420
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

-- ===== line 528
local function is_ipv4_literal(h)
  local a, b, c, d = h:match("^(%d+)%.(%d+)%.(%d+)%.(%d+)$")
  if not a then return false end
  a, b, c, d = tonumber(a), tonumber(b), tonumber(c), tonumber(d)
  if not a or not b or not c or not d then return false end
  return a <= 255 and b <= 255 and c <= 255 and d <= 255
end

-- ===== line 536
local function is_ipv6_literal(h)
  if not h or h == "" then return false end
  if not h:find(":", 1, true) then return false end
  if h:match("^[0-9a-fA-F:]+$") then return true end
  return false
end

-- ===== line 611
_M.count_occurs                       = count_occurs
_M.begins                             = begins
_M.json_unescape_ascii                = json_unescape_ascii
_M.uri_scan_cap                       = uri_scan_cap
_M.strip_sql_comments                 = strip_sql_comments
_M.strip_sql_comments_query           = strip_sql_comments_query
_M.scan_str                           = scan_str
_M.strip_data_uri                     = strip_data_uri
_M.is_ipv4_literal                    = is_ipv4_literal
_M.is_ipv6_literal                    = is_ipv6_literal
