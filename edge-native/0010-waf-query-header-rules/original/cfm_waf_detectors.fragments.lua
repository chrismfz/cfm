-- Fragments of configs/lua/cfm_waf_detectors.lua at b4056124, in its order: not a module, never
-- loaded. Its init() also bound begins, is_ipv4_literal and is_ipv6_literal of cfm_waf_util for them.

-- ===== 101 and 103 (line 66)
-- Sensitive-sink keywords used by the single-`../` confirmation branch
-- below. Substring match against the scan buffer (already lowercased and
-- double-decoded by scan_str). Every real-attack traversal hit observed
-- across mars/virgo/orion (2026-05-05 → 2026-05-11, 23,352-event sample)
-- contains at least one of these tokens; legitimate `../` use in CMS-
-- generated URLs (e.g. phpThumb `?src=../images/...`) does not.
local TRAVERSAL_SENSITIVE_SINKS = {
  "/etc/passwd", "/etc/shadow", "/proc/self", "/boot.ini",
  "wp-config", "configuration.php", "config.inc.php", "settings.php",
  "pearcmd", "xmlrpc.php",
  "/.ssh/", "/.aws/", "/.git/config", "/.env",
  "win.ini", "system32",
}

function _M.detect_traversal(uri, args, _s)
  local s = _s or scan_str(uri, args)

  -- Strong, unconditional signals — never legitimate in any request.
  if has(s, "%00") or has(s, "\x00") then return true end

  -- Triple-URL-encoded path-separator variants survive scan_str's
  -- double-decode and are sometimes used to bypass single-decode WAFs.
  if has(s, "..%2f")   or has(s, "..%5c")   then return true end
  if has(s, "%2e%2e/") or has(s, "%2e%2e\\") then return true end

  -- Plain `../` or `..\` — must be exactly two dots. A run of three or
  -- more dots (FB share-debug bot URIs like `/.../<x>`, ellipsis-style
  -- CMS slugs like `/pro.../blouzaki-t-shirt-craft/`) is not traversal
  -- and must not match.  Lua patterns: a non-dot byte followed by two
  -- dots and a separator, OR `../` / `..\` at the start of scan.
  local has_dotdot =
       string.find(s, "[^.]%.%./",  1, false)
    or string.find(s, "^%.%./",     1, false)
    or string.find(s, "[^.]%.%.\\", 1, false)
    or string.find(s, "^%.%.\\",    1, false)
  if not has_dotdot then return false end

  -- Multi-hop traversal — `../../` or `..\..\` is always an attack.
  if string.find(s, "%.%./%.%./",   1, false) then return true end
  if string.find(s, "%.%.\\%.%.\\", 1, false) then return true end

  -- Single `../` only fires when paired with a sensitive sink. This
  -- preserves every real-attack hit (wp-config, /etc/passwd, pearcmd,
  -- xmlrpc.php LFI, RevSlider, etc.) while suppressing benign single
  -- `../` use such as phpThumb `?src=../images/products/foo.jpg`.
  for i = 1, #TRAVERSAL_SENSITIVE_SINKS do
    if has(s, TRAVERSAL_SENSITIVE_SINKS[i]) then return true end
  end

  return false
end

-- Rule 103 — a `..` segment in the RAW request path.
--
-- The WAF's `uri` is ngx.var.uri: nginx has already percent-decoded it and
-- RESOLVED its dot-segments, so `/a/%2e%2e/b` and `/a/../b` both reach
-- detect_traversal as `/b`. The origin, however, receives the raw
-- $request_uri (proxy_pass without a URI part forwards it verbatim), and an
-- application that routes on REQUEST_URI — WordPress pretty permalinks, whose
-- rewrite turns the path into the `pagename` query var (CVE-2026-87902) — sees
-- the traversal the WAF never did. This closes that blind spot for every
-- traversal, not just the one CVE.
--
-- Matches only a segment that is EXACTLY `..` (after the same double decode
-- scan_str applies, `\` folded to `/`), so `...` / `pro...` slugs and
-- `file..ext` names are not hits. Browsers and HTTP libraries remove dot
-- segments before sending (RFC 3986 §5.2.4); a raw `..` segment is a client
-- that deliberately kept it. The query string is out of scope here — rule 101
-- and rule 10017 already scan the raw args. `raw_uri` is nil for callers that
-- do not pass ctx.raw_uri (the panel gate), which keeps this rule inert there.
function _M.detect_raw_path_dotdot(raw_uri)
  if not raw_uri or raw_uri == "" then return nil end
  local q = raw_uri:find("?", 1, true)
  local p = q and raw_uri:sub(1, q - 1) or raw_uri
  -- Fast path: a dot-dot needs a literal `..` or an encoded dot (`%2e`, or
  -- `%252e` double-encoded). A bare `%` is NOT enough to pay for the decode —
  -- percent-encoded Greek/UTF-8 slugs are a large share of fleet paths.
  if not p:find("..", 1, true) and not p:find("%%2[eE]") and not p:find("%%252[eE]") then
    return nil
  end
  -- Same per-side request-line budget scan_str uses (audit F30).
  local n = tonumber(CFG.uri_scan_len or CFG.max_scan_len)
  if not n or n < 1 then n = 2048 end
  local s = normalize(cap(p, n)):gsub("\\", "/")
  if s:find("/%.%./") or s:find("/%.%.$") then return "RAW_PATH" end
  return nil
end


-- ===== 320 (uri_is_data_uri_path for 302 too) and 607 (line 1138)
-- A data: URI in the request PATH is a client-side artifact, not an attack: a
-- browser or link-preview crawler (e.g. facebookexternalhit) resolved an inline
-- `data:...` URI as a RELATIVE url, so the whole data: payload — a base64 image/
-- font, or inline JavaScript — arrives as the request path and 404s. Its content
-- is never reflected or executed by the origin, so the reflected-XSS / code-exec
-- URI heuristics must not scan it. Matches the `data:<type>/<subtype>` scheme
-- shape on the raw (still %-encoded) path; the mime prefix is literal there
-- (only the payload after the comma is %-encoded). Legit request paths do not
-- carry it. Scoped to the PATH only, so a real `?x=data:text/html,<script>`
-- attack in the QUERY STRING is unaffected.
local function uri_is_data_uri_path(uri)
  -- `%f[%a]` anchors `data:` at a scheme boundary (prev char not a letter), so a
  -- path segment like `/metadata:image/…` or `/userdata:foo` is NOT mistaken for
  -- a data: URI; `%a+/%a` requires the `<type>/<subtype>` mime shape.
  return lower(uri or ""):find("%f[%a]data:%a+/%a", 1, false) ~= nil
end
_M.uri_is_data_uri_path = uri_is_data_uri_path

function _M.detect_rce(uri, args, _s)
  local s = _s or scan_str(uri, args)

  if has(s, "${jndi:")   then return true end
  if has(s, "${j{n{d{i") then return true end
  if has(s, "$%7bjndi")  then return true end

  if has(s, ";wget ") then return true end
  if has(s, ";curl ") then return true end
  if has(s, "|bash")  then return true end
  if has(s, "|sh ")   then return true end
  if has(s, "`wget")  then return true end
  if has(s, "`curl")  then return true end

  -- Encoded-payload data URI paired with a code-exec CALL. Two FP guards, both
  -- targeting the same incident class (legit `data:*;base64,…` / inline-JS data
  -- URIs that a browser/crawler requested as a relative path — Facebook's
  -- link-preview crawler, a real Greek customer on epiplosou.gr — which
  -- false-positived this BLOCK-tier rule):
  --   1. The call markers are PAREN-ANCHORED (`eval(`/`exec(`/`system(`): `(` is
  --      not in the base64 alphabet, so it can never appear INSIDE a base64 blob,
  --      whereas the bare words "eval"/"exec"/"system" occur there by chance.
  --   2. Skipped entirely when the request PATH is a data: URI artifact — covers
  --      a legit inline script that both embeds a base64 asset AND calls `eval(`.
  -- The jndi/wget/curl/bash markers above stay FULL-surface (unguarded), so a
  -- real `/data:x,${jndi:…}` can't use the data: prefix to evade them.
  if not uri_is_data_uri_path(uri)
     and has(s, "base64,") and (has(s, "eval(") or has(s, "exec(") or has(s, "system(")) then
    return true
  end

  return false
end

-- Returns (action, tag) so the wire-up emits a sub-tag in the reason
-- string for log triage. Backwards-compatible at the rule-id level (607
-- is still the rule that fires) and at the family level (`WAF_EXPLOIT_METHOD`
-- is still the prefix); only the suffix is new (B2 extension).
function _M.detect_exploit_method(method)
  method = lower(method or "")

  if method == "trace"   then return "block",     "TRACE"   end
  if method == "track"   then return "block",     "TRACK"   end
  -- the CFM edge isn't a forward proxy, so any CONNECT we see is
  -- by definition out-of-place. Sub-tag captures that intent for log
  -- triage even though the action is unchanged.
  if method == "connect" then return "block",     "CONNECT_NOT_PROXY" end

  -- DAV methods (PROPFIND/SEARCH) are intentionally NOT flagged: ownCloud,
  -- Nextcloud, Outlook and other legit WebDAV clients depend on them and
  -- flagging them globally breaks login/sync for those vhosts.

  return nil, nil
end


-- ===== 302 (line 1751)
function _M.detect_xss(uri, args, _s)
  -- A data: URI in the request PATH is a client artifact (an inline data: URI a
  -- browser/crawler resolved as a relative url): it 404s and is never reflected,
  -- so its inline JavaScript (e.g. `el.onload = fn`, `.prototype`, a base64 font)
  -- must not read as reflected XSS. This false-positived rule 302 on
  -- facebookexternalhit crawling a `data:text/javascript,…` counter script on
  -- mobian.eu (breaking that site's Facebook link previews). Scoped to the PATH,
  -- so a real `?x=data:text/html,<script>` in the QUERY STRING still fires below.
  if uri_is_data_uri_path(uri) then return false end
  local s = _s or scan_str(uri, args)

  if has(s, "<script")      or has(s, "%3cscript") then return true end
  -- javascript: in attribute-value position only. Bots that follow
  -- <a href="javascript:void(0)"> anchor hrefs hit URIs that literally
  -- start with /javascript: — those are not XSS injections, skip them.
  if has(s, "=javascript:")   then return true end
  if has(s, "=\"javascript:") then return true end
  if has(s, "='javascript:")  then return true end

  -- Event-handler attributes, e.g. `<svg onload=alert(1)>`. One frontier
  -- gmatch pass captures each `on<word>` that is followed by optional
  -- whitespace and `=`, then checks it against XSS_EVENT_HANDLERS:
  --   * `%f[%w]` anchors on a non-word boundary, so an `on…=` embedded in a
  --     longer identifier is not flagged. WPML's `?ateJobCreationError=101`
  --     carries "onerror=" inside "creationError=" — mid-word, no frontier,
  --     so it never matches. Real reflected XSS always has a delimiter
  --     (space, quote, `<`, `=`, `&`, `;`, `/`) before the handler name.
  --   * `%s*=` tolerates whitespace before the `=` — HTML attribute parsers
  --     accept `onload =` / `onload\t=`, which the old `onload=` literal
  --     missed entirely (audit F33).
  --   * the set membership means only real handler names fire, so benign
  --     `on…=` params (onboarding=, online=) are captured but rejected.
  for handler in s:gmatch("%f[%w](on%a+)%s*=") do
    if XSS_EVENT_HANDLERS[handler] then return true end
  end

  return false
end


-- ===== 334 (line 2126)
do -- own scope: the main chunk is at LuaJIT's 200-local limit
-- detect_sqli_shape (rule 334, challenge_v2): sqlmap / scanner shapes that reached
-- the origin past 301 / 309 / 319, measured on the fleet's access logs
-- (2026-12-21, 8 nodes, every kept rotation, path + query): 9 597 matches,
-- 231 of them passed to the origin, and every one was an attack (sqlmap from
-- the Greek residential-proxy pool, PhpRegexScanner/1.0); no legitimate
-- request matched. docs/waf.md "SQLi shapes past the value-break guard".
-- Path + query only (the body carries SQL consoles and code snippets).
--   UNION_OPERAND   `<value> union [all|distinct] select <operand>` where the
--                   select list opens with a SQL operand (null, a quoted
--                   string, a number, 0x…, @@var or a call) closed by `,`,
--                   `)`, `&`, `#`, `--` or the end. 301 / 319 need a digit,
--                   quote or paren right before `union`, so sqlmap's
--                   `viewCat UNION ALL SELECT NULL,'x'-- ` (a value ending
--                   in a letter) and `xxl+union+all+select+exp(1),…` passed.
--                   The operand is what keeps prose out: "credit union all
--                   selected", "union select board" open no SQL operand.
--   CHR_CONCAT      `chr(113)||chr(106)` / `char(113)+char(118)`: sqlmap's
--                   PostgreSQL / Oracle / MSSQL marker concatenation.
--   EXEC_COMMENT    a MySQL executable comment `/*!50000…` in the query
--                   (`/*!50000extractvalue*/`): the query strip keeps its
--                   content, but the `/**4**/` comments around it still hid
--                   `extractvalue(` from 309.
--   NUM_TAUTOLOGY   `and (261465987=261465987` / `or 6520=6520`: the same
--                   number of 3+ digits on both sides.
--   ORDER_BY_DASH   `order by 1-- -`: sqlmap's column count with its `-- -`
--                   comment, after any value (301's probe needs a value break).
-- raw = the path + query scan string (decoded, lowercased, '+' kept);
-- scw = its comment-stripped, '+'/whitespace-collapsed SQLi copy.
local function sql_operand_closes(s, q)
  local e = s:match("^null()", q)
         or s:match("^'[^'&]*'()", q)
         or s:match('^"[^"&]*"()', q)
         or s:match("^%-?%d+()", q)
         or s:match("^0x%x+()", q)
         or s:match("^@@[%a_]+()", q)
         or s:match("^[%a_][%w_]* ?%([^()&]*%)()", q)
  if not e then return false end
  e = s:match("^ ?()", e)
  local c = s:sub(e, e)
  return c == "" or c == "," or c == ")" or c == "&" or c == "#"
      or s:sub(e, e + 1) == "--"
end

-- At most UNION_SHAPE_MAX `union`s are read: each reads ahead to its `&`, so
-- a query of thousands of `union select '` with no closing quote would
-- otherwise cost (count x length). sqlmap sends one or two.
local UNION_SHAPE_MAX = 16
local function union_operand(scw)
  local i, seen = 1, 0
  while seen < UNION_SHAPE_MAX do
    seen = seen + 1
    local _, e = scw:find("union", i, true)
    if not e then return false end
    local p = e + 1
    p = scw:match("^ ?all()", p) or scw:match("^ ?distinct()", p) or p
    local q = scw:match("^ ?%(? ?select ?()", p)
    if q and sql_operand_closes(scw, q) then return true end
    i = e + 1
  end
  return false
end

-- `and|or (N=N` closed like SQL: by a quote, paren, `&`, `#`, `-`, the end,
-- or a keyword glued on (`=908581170and extractvalue(`). A space and then a
-- word is prose ("and 100=100 percent").
local NUM_TAUT_KW = { "and", "or" }
local function num_tautology(scw)
  for _, kw in ipairs(NUM_TAUT_KW) do
    local i = 1
    while true do
      local _, e = scw:find("%f[%w]" .. kw .. " ?%(? ?(%d%d%d+) ?= ?%1%f[%D]", i)
      if not e then break end
      local c = scw:sub(e + 1, e + 1)
      if c == "" or c:match("^[%a%)'\"&#%-]$") then return true end
      if c == " " then
        local c2 = scw:sub(e + 2, e + 2)
        if c2 == "" or c2:match("^[%)'\"&#%-]$") then return true end
      end
      i = e + 1
    end
  end
  return false
end

-- `and|or|select [(] sleep (N)`: a time probe with a space before the
-- paren, which 309's `sleep(` tokens never see (`test' AND SLEEP (3) -- `,
-- `(SELECT SLEEP (3))x`). scw collapses runs of spaces to one.
local SLEEP_KW = { "and", "or", "select" }
local function sleep_spaced(scw)
  for _, kw in ipairs(SLEEP_KW) do
    if scw:find("%f[%w]" .. kw .. " ?%(? ?sleep %( ?%d+ ?%)") then return true end
  end
  return false
end

function _M.detect_sqli_shape(raw, scw)
  raw, scw = raw or "", scw or ""
  if has(scw, "union") and union_operand(scw) then return "UNION_OPERAND" end
  if (has(raw, "chr(") or has(raw, "char("))
     and (raw:find("%f[%w]cha?r%(%d%d?%d?%)[ +]*||[ +]*cha?r%(%d")
          or raw:find("%f[%w]cha?r%(%d%d?%d?%)[ +]*||[ +]*%([ +]*cha?r%(%d")
          or raw:find("%f[%w]cha?r%(%d%d?%d?%)[ ]*%+[ +]*cha?r%(%d")
          or raw:find("%f[%w]cha?r%(%d%d?%d?%)[ ]*%+[ +]*%([ ]*cha?r%(%d")) then
    return "CHR_CONCAT"
  end
  if has(raw, "/*") and raw:find("/%*m?!%d*%a") then return "EXEC_COMMENT" end
  if has(scw, "=") and num_tautology(scw) then return "NUM_TAUTOLOGY" end
  if has(raw, "order") and raw:find("order[ +]+by[ +]+%d+[ +]*%-%-[ +]*%-") then
    return "ORDER_BY_DASH"
  end
  if has(scw, "sleep (") and sleep_spaced(scw) then return "SLEEP_SPACE" end
  return nil
end
end


-- ===== 335 (line 2242)
do -- own scope: the main chunk is at LuaJIT's 200-local limit
-- detect_probe_marker (rule 335: VITE_FS and LFI_ABS challenge_v2, OAST and
-- SSTI_ARITH logonly): the markers a scanner leaves in a request to see
-- whether a hole answers, measured on the fleet's access logs (2026-12-21,
-- 8 nodes, every kept rotation): none of them matched a legitimate request,
-- and before this rule nothing caught them.
-- docs/waf.md "Probe markers (335) and scanner User-Agents (336)".
--   OAST        an out-of-band canary host (Acunetix bxss.me, interactsh,
--               Burp Collaborator, …) anywhere in the path or query: the
--               scanner waits for that host's DNS / HTTP callback. A host
--               whose label runs into the suffix ("notbxss.me") is not one.
--   SSTI_ARITH  a template / shell expression multiplying two numbers:
--               `{{27084*27084}}`, `${7*7}`, `#{7*7}`, `<%= 7*7 %>`,
--               `$((6*7))`, `{{7*'7'}}`. The scanner reads the product back.
--               A template tag that does not multiply two numbers
--               (`{{site_source_name}}`, a Facebook ad macro) is not one.
--   VITE_FS     a Vite dev-server path: `/@fs/…` (anywhere in the path:
--               `/app/@fs/proc/self/environ`), `/@fsC:/…`, `/@id/__vite…`
--               (CVE-2025-30208 / -31125 / -32395 probes). No site here
--               runs a Vite dev server behind the edge.
--   LFI_ABS     a query value that IS a sensitive absolute file:
--               `/etc/passwd`, `/etc/shadow`, `/proc/self/environ|cmdline`,
--               `c:\windows\win.ini` (optionally `file://`). 103 / 304 need
--               a `../`; `?file=C:\Windows\win.ini` and `?template=/etc/passwd`
--               carry none.
-- path = the request path (decoded); scan = the path + query scan string
-- (decoded twice, lowercased, '+' kept); args_n = the query alone, normalized
-- the same way.
local OAST_HOSTS = {
  "bxss.me", "oast.pro", "oast.live", "oast.site", "oast.online", "oast.fun",
  "oast.me", "interact.sh", "interactsh.com", "burpcollaborator.net",
  "oastify.com", "dnslog.cn", "ceye.io", "requestrepo.com", "pingb.in",
  "xss.ht",
}
-- At most OAST_SCAN_MAX occurrences of one suffix are looked at, so a query
-- of thousands of "xbxss.me" costs a bounded number of finds.
local OAST_SCAN_MAX = 16
local function oast_host(s)
  for _, h in ipairs(OAST_HOSTS) do
    local i, seen = 1, 0
    while seen < OAST_SCAN_MAX do
      seen = seen + 1
      local b, e = s:find(h, i, true)
      if not b then break end
      local before = b > 1 and s:sub(b - 1, b - 1) or ""
      local after = s:sub(e + 1, e + 1)
      if not before:match("^[%w_%-]$") and not after:match("^[%w_%-]$") then
        return true
      end
      i = e + 1
    end
  end
  return false
end

local N = "%d[%d.]*"
local SP = "[ +]*"
local SSTI_PATS = {
  "{{" .. SP .. N .. SP .. "%*" .. SP .. "['\"]?" .. N .. "['\"]?" .. SP .. "}}",
  "[$#]{" .. SP .. N .. SP .. "%*" .. SP .. N .. SP .. "}",
  "<%%=" .. SP .. N .. SP .. "%*" .. SP .. N .. SP .. "%%>",
  "%$%(%(" .. SP .. N .. SP .. "%*" .. SP .. N .. SP .. "%)%)",
}
local function ssti_arith(s)
  if not has(s, "*") then return false end
  for _, p in ipairs(SSTI_PATS) do
    if s:find(p) then return true end
  end
  return false
end

local LFI_FILES = {
  "/etc/passwd", "/etc/shadow", "/proc/self/environ", "/proc/self/cmdline",
}
-- The byte before the file: the start of the query or a value separator.
local function lfi_boundary(s, b)
  if b == 1 then return true end
  local c = s:sub(b - 1, b - 1)
  if c == "=" or c == "&" or c == "," or c == ";" or c == " " or c == "+" then return true end
  -- `file:///etc/passwd`: a short window, so a query of thousands of
  -- `//etc/passwd` copies no more than 16 bytes per occurrence.
  if c == "/" then return s:sub(b > 16 and b - 16 or 1, b - 1):find("file:/+$") ~= nil end
  return false
end
local function lfi_abs(a)
  for _, f in ipairs(LFI_FILES) do
    local i = 1
    while true do
      local b, e = a:find(f, i, true)
      if not b then break end
      local after = a:sub(e + 1, e + 1)
      if lfi_boundary(a, b) and (f:sub(1, 6) == "/proc/" or not after:match("^[%w_%-]$")) then
        return true
      end
      i = e + 1
    end
  end
  if has(a, "win.ini") then
    local b = a:find("[\\/]+windows[\\/]+win%.ini")
    if b then
      local c = (b > 2 and a:sub(b - 2, b - 1) == "c:") and b - 2 or b
      if lfi_boundary(a, c) then return true end
    end
  end
  return false
end

function _M.detect_probe_marker(path, scan, args_n)
  path, scan, args_n = lower(path or ""), scan or "", args_n or ""
  if has(path, "/@") and (has(path, "/@fs/") or path:find("/@fs%a:")
                          or path:sub(1, 11) == "/@id/__vite") then
    return "VITE_FS"
  end
  -- Before OAST / SSTI_ARITH, which the caller never enforces: one of those
  -- next to the file read would take its challenge away.
  if args_n ~= "" and lfi_abs(args_n) then return "LFI_ABS" end
  if oast_host(scan) then return "OAST" end
  if ssti_arith(scan) then return "SSTI_ARITH" end
  return nil
end

end


-- ===== 337 (line 2365)
-- detect_cf_noclient (rule 337, logonly): a request from Cloudflare that
-- names no real client. A site proxied by Cloudflare sends CF-Connecting-IP
-- with the visitor's address; a Cloudflare Worker's own subrequest (anyone's
-- Worker, fetching any host) sends none, or the Workers placeholder
-- 2a06:98c0:3600::103. Fleet read 2026-12-15..21 (8 nodes): ~94k such
-- requests with no header and ~14.6k with the placeholder, from up to ~6.3k
-- Cloudflare addresses per node, ~65% `/.git/HEAD` / `/.git/config`, ~4.2k
-- `/wp-admin/install.php?step=1`; mixed with real services hosted on
-- Workers (feed readers, monitors, mail image proxies). Nothing can ban the
-- source (a Cloudflare address), hence measured first.
--   ip, peer, cf_ip   the client (after realip), the TCP peer, the raw
--                     CF-Connecting-IP header;
--   is_trusted        cfm_selfip.is_trusted_proxy (injected for tests):
--                     true / false / nil (unknown: no hit).
-- Tags: NOCLIENT (Cloudflare peer, no header), WORKER (the placeholder),
-- CF_CLIENT (the header names another Cloudflare address); ":CFW" appended
-- when the request carries a CF-Worker header (its value is never in the
-- tag).
do
  local CF_WORKER_PLACEHOLDER = "2a06:98c0:3600::103"
  function _M.detect_cf_noclient(ip, peer, cf_ip, headers, is_trusted)
    if type(is_trusted) ~= "function" then return nil end
    ip, peer, cf_ip = ip or "", peer or "", cf_ip or ""
    if peer == "" or ip == "" then return nil end
    local tag
    if ip == peer then
      -- realip named no client: no header, or one it would not take. A
      -- Cloudflare peer is then a request nobody is behind; anything else is
      -- a direct client (its own CF-* headers are ignored).
      if is_trusted(peer) ~= true then return nil end
      tag = "NOCLIENT"
    else
      -- realip took the client from the header, so the peer is trusted.
      local lip = lower(ip)
      if lip == CF_WORKER_PLACEHOLDER then
        tag = "WORKER"
      elseif is_trusted(lip) == true then
        tag = "CF_CLIENT"
      else
        return nil
      end
    end
    headers = headers or {}
    if header_string(headers["cf-worker"] or headers["CF-Worker"]) ~= "" then
      tag = tag .. ":CFW"
    end
    return tag
  end
end


-- ===== 201: whose requests are no browser's (line 2797)
-- API-style endpoints should not be judged by browser-only heuristics
-- like Referer/Accept quality. Keep UA quality scoring, but suppress
-- browser-behavior penalties on narrow machine endpoints only.
local function is_machine_style_endpoint(uri)
  local u = lower(uri or "")
  if u == "" then return false end

  -- Magento token endpoints
  if has(u, "/rest/v1/integration/admin/token") then return true end
  if has(u, "/rest/v1/integration/customer/token") then return true end

  -- WooCommerce / WP API
  if has(u, "/wp-json/wc/") then return true end
  if has(u, "/wp-json/wc-") then return true end
  if has(u, "/wp-json/wc_") then return true end

  -- Known app-to-app/payment style routes seen in logs
  if has(u, "/shop-api/") then return true end
  if has(u, "/transaction-payment-created") then return true end
  if has(u, "/payments_methods_endpoint") then return true end

  -- Generic machine endpoints. `webhook` matches anywhere in the path, not only
  -- as a leading segment: gateway plugins name the receiver after themselves
  -- (`/includes/payments/viva/viva_webhook.php`, `stripe-webhook.php`), and the
  -- old `/webhook` prefix left Viva Wallet's webhooks challenged — which a
  -- server-to-server POST can never solve (FP 2026-09-22, rule 201).
  if has(u, "webhook")     then return true end
  if has(u, "/callback")   then return true end
  if has(u, "/oauth")      then return true end
  if has(u, "/auth/token") then return true end
  if has(u, "/api")    then return true end

  if has(u, "/auth/realms/") 			then return true end
  if has(u, "/realms/") 			then return true end
  if has(u, "/protocol/openid-connect/") 	then return true end
  if has(u, "/.well-known/openid-configuration") then return true end
  if has(u, "/.well-known/jwks.json")		then return true end
  if has(u, "/sso/") 				then return true end
  if has(u, "/paypal/ipn") 			then return true end
  if has(u, "/adyen/") 				then return true end
  if has(u, "/payment/callback")		then return true end
  if has(u, "/bitbucket-hook") 			then return true end
  if has(u, "/rest/") 				then return true end
  if has(u, "/graphql") 			then return true end
  if has(u, "/wp-json/") 			then return true end
  if has(u, "/wc-api/") 			then return true end
  -- (The query form `?wc-api=` is is_front_controller_machine_query's: this helper only sees
  -- the path.)
  if has(u, "/mobile-api/")			then return true end
  if has(u, "/client-api/")			then return true end
  if has(u, "/public-api/")			then return true end
  if has(u, "/upload")				then return true end
  if has(u, "/queue")				then return true end
  if has(u, "/jobs")				then return true end

  return false
end

-- WooCommerce's legacy API route: gateways build their server-to-server
-- callback URL from home_url() as `?wc-api=<Gateway>` — `/?wc-api=…`, a
-- subdirectory home `/shop/?wc-api=…`, or `/index.php?wc-api=…` (Viva Wallet,
-- PayPal Standard, …); the pretty form `/wc-api/<Gateway>/` is a path and sits
-- in the list above. The key is a QUERY arg, which is_machine_style_endpoint
-- can't see (it gets the decoded path only), so the `/?wc-api=` entry that used
-- to sit there never matched anything and every such webhook was scored like a
-- browser (FP 2026-09-22: Viva's no-UA webhooks challenged on rule 201).
-- Scoped to the paths WordPress routes it from, so `?wc-api=1` appended to an
-- arbitrary probe path does not relax that path's scoring.
--
-- The same holds for WordPress's REST API reached through the front
-- controller: `?rest_route=` is the plain-permalink form of `/wp-json/`
-- (listed above), and gateways build their callback from rest_url(), so on a
-- site without pretty permalinks it arrives as `/index.php?rest_route=/<ns>/…`
-- (FP 2026-11-12..30, earth: Viva's WooCommerce plugin,
-- `?rest_route=/wc_vivacom_smart/v1/payments_methods_endpoint`, ~120 no-UA
-- JSON webhooks challenged on rule 201). Same scoping, and the value must be
-- a route: WordPress routes start with `/` (raw or `%2F`), so `rest_route=1`
-- appended to another app's /index.php (Joomla, OpenCart, …) relaxes nothing.
-- (One function for both keys: the module is at LuaJIT's 200-local limit.)
local function is_front_controller_machine_query(ul, args)
  if not (ul == "" or ul:sub(-1) == "/" or ul:sub(-10) == "/index.php") then return false end
  local a = "&" .. lower(args or "")
  local v = a:match("&wc%-api=([^&]*)")
  if v ~= nil and v ~= "" then return true end
  v = a:match("&rest_route=([^&]*)")
  return v ~= nil and (v:sub(1, 1) == "/" or v:sub(1, 3) == "%2f")
end



-- ===== 310, 312 to 317, 801 and 306 (line 3082)
-- Shell-command word list for value-aware cmd_param checks.
-- These tokens, when they appear as a stand-alone word in a parameter value,
-- mark the value as "shelly" — i.e. a real RCE attempt — versus benign uses
-- of generic dispatcher keys like cmd=open / system=rewards / command=viewres
-- found in WP plugins (elFinder, LWS WooRewards) and themes (WooCommerce
-- mini-cart, auto-parts visualizers).
-- Shell-command / tool names whose appearance as a generic dispatcher VALUE
-- (system= / command= / cmd=) indicates an RCE probe. Kept deliberately NARROW
-- after audit F14: only names that are essentially never a legitimate
-- dispatcher verb or identifier fragment. The ubiquitous words that used to
-- live here — id, w, ps, pwd, ls, env, cat, head, tail, less, more, host,
-- fetch, route, ping, dig, arp — were REMOVED: they collide with real values
-- (record `id`, `host` fields, `env=prod`, JS `fetch`, OpenCart `route`,
-- pagination `more`, hostnames like `host-01`), and system=/command= have no
-- elFinder carve-out, so a bare legit value FP-challenged comment/XHR/JSON
-- traffic ("Data is not JSON"). Their *weaponized* forms still fire via the
-- metachar / path checks in value_looks_shelly (`cat /etc/passwd`, `id;`,
-- `env|nc …`); the accepted trade is that the bare, un-metachar'd recon probe
-- (`command=id`, `system=ls`, `cmd=ping evil.com`) is no longer flagged.
local CMD_PARAM_SHELL_WORDS = {
  -- recon (unambiguous only; id/pwd/ls/ps/w/env/cat/head/tail/less/more/host
  -- removed by F14 as legit-value collisions)
  whoami = true, uname = true, hostname = true,
  -- file system / privilege (mutation verbs — rarely a legit dispatcher value)
  rm = true, mv = true, cp = true, mkdir = true, touch = true, ln = true,
  chmod = true, chown = true,
  -- network (ambiguous fetch/dig/ping/host/arp/route removed by F14)
  wget = true, curl = true, nc = true, netcat = true,
  socat = true, telnet = true, ssh = true, scp = true,
  nslookup = true, ifconfig = true, netstat = true, iptables = true,
  -- shells / interpreters
  bash = true, sh = true, dash = true, zsh = true, ksh = true, csh = true,
  python = true, python2 = true, python3 = true, perl = true, ruby = true,
  php = true, lua = true, node = true,
  -- exec primitives (PHP function names used as command verbs)
  exec = true, system = true, passthru = true, eval = true,
  ["shell_exec"] = true,
}

-- Does the value of a generic dispatcher param (cmd=, system=, command=)
-- look like a real shell command? Two ways for it to count:
--   1) contains a shell metacharacter (;  |  `  &&  $(  ${  >  <),
--   2) contains a known shell-command token as a whole word.
-- The args string has already been normalize()d — fully URL-decoded twice
-- and lowercased — so we only check raw chars.
local function value_looks_shelly(v)
  if not v or v == "" then return false end

  -- Shell metacharacters that have no business in a benign verb value.
  if v:find(";", 1, true)  then return true end
  if v:find("|", 1, true)  then return true end
  if v:find("`", 1, true)  then return true end
  if v:find("&&", 1, true) then return true end
  if v:find("$(", 1, true) then return true end
  if v:find("${", 1, true) then return true end
  if v:find(">",  1, true) then return true end
  if v:find("<",  1, true) then return true end

  -- Path indicators that wouldn't appear in a benign dispatcher verb.
  if has(v, "/bin/") or has(v, "/tmp/") or has(v, "/dev/")
     or has(v, "/etc/") or has(v, "/usr/") or has(v, "/var/") then
    return true
  end

  -- Word-tokenise on whitespace / + (form-encoded space) — the separators a
  -- real command invocation uses between the verb and its args (`uname -a`,
  -- `wget http://…`). Hyphen is DELIBERATELY part of a token, NOT a separator
  -- (audit F14): legit compound identifiers use `-` (`host-01`, `item-id`,
  -- `us-east-1`), so splitting on it shattered them into bare tokens (`host`,
  -- `id`) that hit the word list and FP-challenged. A genuine `cmd - arg`
  -- separates with whitespace, so keeping `-` inside the token loses no real
  -- probe. If the whole value or any token matches a shell-command name, fire.
  if CMD_PARAM_SHELL_WORDS[v] then return true end
  for word in v:gmatch("[%w_%-]+") do
    if CMD_PARAM_SHELL_WORDS[word] then return true end
  end

  return false
end

-- Extract the value of a top-level query parameter named k from a
-- normalize()'d args string. Returns the substring from the byte after
-- "k=" up to the next "&" (or end-of-string). Returns nil if the key
-- is not present at position 1 or after an "&".
local function arg_value(a, k)
  local p
  local prefix = k .. "="
  if string.sub(a, 1, #prefix) == prefix then
    p = #prefix + 1
  else
    local s, e = a:find("&" .. prefix, 1, true)
    if s then p = e + 1 end
  end
  if not p then return nil end
  local rest = string.sub(a, p)
  local amp = rest:find("&", 1, true)
  if amp then rest = string.sub(rest, 1, amp - 1) end
  return rest
end

-- elFinder (the file-manager library behind Joomla's K2 media manager,
-- com_media, and similar `task=connector` endpoints) drives every operation
-- through `cmd=<verb>`. A few of its verbs — ls / rm / mkdir / chmod — are
-- also shell-command names, so a *bare* elFinder verb trips
-- value_looks_shelly's word match and gets the admin challenged mid-upload
-- ("Invalid backend response. Data is not JSON." because the elFinder XHR
-- receives the challenge redirect instead of JSON). Suppress that single
-- collision: only when the request is a Joomla elFinder connector call
-- (task=connector) AND the cmd value is a pristine, single elFinder verb.
-- A real injection through cmd= still carries a metacharacter, a path, or a
-- non-verb shell word, none of which match here, so it is still flagged.
--
-- The WordPress "File Manager" plugin (wp-file-manager) is elFinder too, driven
-- through its admin-ajax action instead of task=connector:
-- `/wp-admin/admin-ajax.php?action=mk_file_folder_manager&_wpnonce=…&cmd=rm`
-- (FP 2026-08/09: a site admin challenged on every delete / new folder). That
-- marker counts only on admin-ajax.php itself — the query `action` is not what
-- admin-ajax dispatches on when a body field overrides it (docs/waf.md FP case
-- 6), so it is no routing proof, but the carve-out needs none: it only ever
-- lets a PRISTINE single verb through, which carries no payload on any handler.
local function is_wp_file_manager_ajax(a, uri)
  return lower(uri or ""):sub(-24) == "/wp-admin/admin-ajax.php"
     and arg_value(a, "action") == "mk_file_folder_manager"
end

local ELFINDER_VERBS = {
  open = true, file = true, tree = true, parents = true, ls = true,
  tmb = true, size = true, dim = true, mkdir = true, mkfile = true,
  rm = true, rename = true, duplicate = true, paste = true, upload = true,
  get = true, put = true, archive = true, extract = true, search = true,
  info = true, resize = true, netmount = true, url = true, callback = true,
  chmod = true, zipdl = true, abort = true, editor = true,
}
local function is_elfinder_verb(a, v, uri)
  -- Require the verb to be exact AND `task` to be a real query parameter
  -- equal to "connector" (not the substring "task=connector" buried inside
  -- another param's value — a key-precise check, per review), or the
  -- WP File Manager admin-ajax action (same key-precise check).
  if not v or ELFINDER_VERBS[v] ~= true then return false end
  return arg_value(a, "task") == "connector" or is_wp_file_manager_ajax(a, uri)
end

-- `uri` (the decoded path) is optional; only the WP File Manager elFinder
-- carve-out reads it.
function _M.detect_cmd_param_key(args, _na, uri)
  local a = _na or normalize(cap(args or "", CFG.max_scan_len))
  if a == "" then return nil end

  local function key(k)
    if string.sub(a, 1, #k + 1) == (k .. "=") then return true end
    if has(a, "&" .. k .. "=") then return true end
    return false
  end

  -- PHP-dangerous function names: presence of the key alone is suspicious
  -- because no legitimate app names a query param after exec / passthru /
  -- shell_exec / eval / assert.
  if key("exec")       then return "CMD_EXEC" end
  if key("passthru")   then return "CMD_PASSTHRU" end
  if key("shell_exec") then return "CMD_SHELL_EXEC" end
  if key("eval")       then return "CMD_EVAL" end
  if key("assert")     then return "CMD_ASSERT" end

  -- Generic dispatcher keys (cmd=, system=, command=) are routinely used
  -- by legitimate WP plugins and themes as a verb selector, so a bare
  -- key match produces false positives (elFinder cmd=open, LWS WooRewards
  -- system=rewards, theme command=viewres). Require the value to look
  -- shelly — metachars or a known shell-command word — before firing.
  if key("system") then
    local v = arg_value(a, "system")
    if value_looks_shelly(v) then return "CMD_SYSTEM" end
  end
  if key("cmd") then
    local v = arg_value(a, "cmd")
    if value_looks_shelly(v) and not is_elfinder_verb(a, v, uri) then return "CMD_CMD" end
  end
  if key("command") then
    local v = arg_value(a, "command")
    if value_looks_shelly(v) then return "CMD_COMMAND" end
  end

  return nil
end

-- Shell commands that, as the FIRST token inside a `backtick` command
-- substitution, indicate RCE. Module-scope so it isn't rebuilt per request.
-- (Lua patterns have no `(a|b|c)` alternation — see has_backtick_cmd. [F05])
local BACKTICK_CMDS = {
  wget = true, curl = true, bash = true, sh = true, nc = true, ncat = true,
  perl = true, python = true, php = true, ruby = true, lua = true, id = true,
  uname = true, whoami = true, cat = true, ls = true, ping = true,
}

-- Linear forms of two gmatch loops over the 2 KB normalized query string.
-- `for k, v in s:gmatch("(K+)=(V)")`, with K a byte class and V `[^&]*`
-- (or `[^&]+` when nonempty), restarts at every byte of a long run of key
-- bytes with no `=` and runs to its end: quadratic (~30 ms on a 2 KB `aaa…`).
-- The key gmatch finds ending at an `=` is the run of key bytes right before
-- it, cut where the search resumed (the previous match's end, the byte after
-- a skipped `=`, or the string's start), so each_kv walks
-- back from each `=` over that run, and resumes at the value's end as
-- gmatch does. fn returning true stops the walk (and each_kv returns true).
local KV_DBG_KEY = {}     -- [^&=?]
for c = 0, 255 do KV_DBG_KEY[c] = true end
KV_DBG_KEY[38], KV_DBG_KEY[61], KV_DBG_KEY[63] = nil, nil, nil
local KV_CMD_KEY = { [95] = true, [45] = true }   -- [a-z0-9_%-]
for c = 48, 57 do KV_CMD_KEY[c] = true end
for c = 97, 122 do KV_CMD_KEY[c] = true end
local function each_kv(s, keyb, nonempty, fn)
  local pos, n = 1, #s
  while pos <= n do
    local eq = s:find("=", pos, true)
    if not eq then return false end
    local ks = eq
    while ks > pos and keyb[s:byte(ks - 1)] do ks = ks - 1 end
    -- No pair here (an empty key, or an empty value where one is required):
    -- move past this `=` without looking for the value's end, or a run of
    -- such `=` with no `&` would rescan to the end once per `=`.
    if ks == eq or (nonempty and (eq == n or s:byte(eq + 1) == 38)) then
      pos = eq + 1
    else
      local ve = s:find("&", eq + 1, true) or (n + 1)
      if fn(s:sub(ks, eq - 1), s:sub(eq + 1, ve - 1)) then return true end
      pos = ve
    end
  end
  return false
end
_M.each_kv, _M.KV_DBG_KEY, _M.KV_CMD_KEY = each_kv, KV_DBG_KEY, KV_CMD_KEY

-- The linear form of s:match("[%?&][^=]+=[^&]*&&[a-z0-9_%-]+="): some `?`/`&`
-- with at least one byte before the next `=`, then that `=`, its value up to
-- the first `&`, which must be `&&` followed by `key=`. Whether a given `=`
-- completes it depends only on the `=` (the first `&` after it), so test
-- each `=` once, when a `?`/`&` stood at least two bytes before it since the
-- previous `=`. The `&` lookup and its test are shared by every `=` before
-- the same `&`.
local function has_amp_amp_value(s)
  if not s:find("&&", 1, true) then return false end  -- the pattern needs one
  local sep, amp, amp_ok
  for p = 1, #s do
    local c = s:byte(p)
    if c == 61 then
      if sep and sep <= p - 2 then
        if amp == nil or (amp and amp <= p) then
          amp = s:find("&", p + 1, true) or false
          amp_ok = amp and s:byte(amp + 1) == 38 and s:find("^[a-z0-9_%-]+=", amp + 2) ~= nil
        end
        if amp_ok then return true end
      end
      sep = nil
    elseif (c == 63 or c == 38) and not sep then
      sep = p
    end
  end
  return false
end
_M.has_amp_amp_value = has_amp_amp_value

function _M.detect_cmd_payload(args, _na)
  local a = _na or normalize(cap(args or "", CFG.max_scan_len))
  if a == "" then return nil end

  local ignore_backtick_only = false

  if has(a, "data:") and has(a, ";base64,") then
    return nil
  end

  do
    local p = string.find(a, "base64,", 1, true)
    if p then
      local rest = string.sub(a, p + 7)
      if #rest >= 256 then return nil end
    end
  end

  do
    for val in string.gmatch(a, "=([^&]+)") do
      if #val >= 512 then return nil end
    end
  end

  do
    if begins(a, "filters=") then
      local v = string.sub(a, 9)
      if v ~= "" and string.match(v, "^[a-z0-9_%-%[%]%|]+$")
         and not has(v, "||") and not has(v, "%7c%7c")
         and not has(v, "`")  and not has(v, "%60")
         and not has(v, ";wget") and not has(v, ";curl")
         and not has(v, ";bash") and not has(v, ";sh ") then
        return nil
      end
    end
  end

  if has_amp_amp_value(a) then
    return nil
  end

  if string.match(a, "[%?&][a-z0-9_%-]+=([a-z0-9_%-]+%|%|[a-z0-9_%-]+)") then
    return nil
  end

  if has(a, "/xmlrpc.php?for=jetpack&token=") then
    return nil
  end

  if has(a, "fbclid=") or has(a, "ttclid=") or has(a, "gclid=")
     or has(a, "msclkid=") or has(a, "__bpgid=") then
    return nil
  end

  -- Search/autocomplete suppression:
  -- do not return nil for the whole request, only suppress final PAY_BACKTICK
  -- if the suspicious bit is limited to a search-like free-text field.
  -- Only enter this path when backtick characters are actually present —
  -- the gmatch loop is otherwise dead work on every non-backtick request.
  if a:find("`", 1, true) or a:find("%%60", 1, true) then
    each_kv(a, KV_CMD_KEY, true, function(key, val)
      if key == "q" or key == "s" or key == "term" or key == "search" or key == "query" then
        local cleaned = val:gsub("%%60", ""):gsub("`", "")
        if cleaned ~= val then
          if not has(cleaned, ";wget")
             and not has(cleaned, ";curl")
             and not has(cleaned, ";bash")
             and not has(cleaned, ";sh ")
             and not has(cleaned, "%3bwget")
             and not has(cleaned, "%3bcurl")
             and not has(cleaned, "%3bbash")
             and not has(cleaned, "%3bsh%20")
             and not has(cleaned, "|wget")
             and not has(cleaned, "|curl")
             and not has(cleaned, "|bash")
             and not has(cleaned, "|sh ")
             and not has(cleaned, "%7cwget")
             and not has(cleaned, "%7ccurl")
             and not has(cleaned, "%7cbash")
             and not has(cleaned, "%7csh%20")
             and not has(cleaned, "%7csh+") then
            ignore_backtick_only = true
          end
        end
      end
    end)
  end

  local function has_semi_cmd(s)
    if has(s, ";wget") or has(s, ";curl") or has(s, ";bash") or has(s, ";sh ") then return true end
    if has(s, "%3bwget") or has(s, "%3bcurl") or has(s, "%3bbash") or has(s, "%3bsh%20") then return true end
    return false
  end

  if has_semi_cmd(a) then return "PAY_SEMI_CMD" end

  if has(a, "|wget") or has(a, "%7cwget") then return "PAY_PIPE_WGET" end
  if has(a, "|curl") or has(a, "%7ccurl") then return "PAY_PIPE_CURL" end
  if has(a, "|bash") or has(a, "%7cbash") then return "PAY_PIPE_BASH" end
  if has(a, "|sh ")  or has(a, "%7csh%20") or has(a, "%7csh+") then return "PAY_PIPE_SH" end

  local function has_backtick_cmd(s)
    -- Require an actual backtick command-substitution shape to avoid
    -- flagging accidental trailing backticks in business app query params.
    -- Scan all backtick pairs so one benign pair cannot hide a later malicious one.
    for inner in s:gmatch("`([^`]+)`") do
      -- Leading token inside the backticks is a known shell command. Lua
      -- patterns have NO `(a|b|c)` alternation, so the old `(wget|curl|...)`
      -- was a dead literal match — capture the first word and test set
      -- membership instead. `a` is already lowercased by normalize(), and
      -- `%a+` stops at the first non-alpha, so the word must match a command
      -- exactly (e.g. `category` -> "category", never "cat"). [audit F05]
      local word = inner:match("^%s*(%a+)")
      if word and BACKTICK_CMDS[word] then
        return true
      end

      if inner:find(";", 1, true) or inner:find("|", 1, true) or inner:find("&&", 1, true) then
        return true
      end
    end

    return false
  end

  if has_backtick_cmd(a) then
    if not ignore_backtick_only then
      return "PAY_BACKTICK"
    end
    -- ignore_backtick_only was set because a SEARCH field (q/s/term/search/
    -- query) carried a benign backtick snippet. Honour that suppression ONLY
    -- if no backtick command survives once the search-field VALUES are
    -- stripped — otherwise a throwaway benign `q=\`x\`` would mask a real
    -- backtick command in another param (the flag used to be request-global).
    -- The leading "&" lets the fixed `(&key=)[^&]*` patterns also blank a
    -- search value that is the first arg. [review of audit F05]
    local ns = ("&" .. a)
      :gsub("(&q=)[^&]*", "%1"):gsub("(&s=)[^&]*", "%1")
      :gsub("(&term=)[^&]*", "%1"):gsub("(&search=)[^&]*", "%1")
      :gsub("(&query=)[^&]*", "%1")
    if has_backtick_cmd(ns) then
      return "PAY_BACKTICK"
    end
  end

  return nil
end

function _M.detect_debug_toggles(args, _na)
  local a = _na or normalize(cap(args or "", CFG.max_scan_len))
  if a == "" then return nil end

  -- One pass over the pairs; the tags keep their order of precedence (the
  -- first-listed toggle wins wherever it sits in the query string).
  local seen = {}
  each_kv(a, KV_DBG_KEY, false, function(key, val)
    if key == "xdebug_session_start" then seen[1] = true; return true end
    if key == "xdebug" then seen[2] = true
    elseif val == "1" or val == "true" then
      if key == "debug" then seen[3] = true
      elseif key == "trace" then seen[4] = true
      elseif key == "stacktrace" then seen[5] = true end
    end
  end)
  if seen[1] then return "DBG_XDEBUG" end
  if seen[2] then return "DBG_XDEBUG_KEY" end
  if seen[3] then return "DBG_DEBUG" end
  if seen[4] then return "DBG_TRACE" end
  if seen[5] then return "DBG_STACKTRACE" end
  return nil
end

function _M.detect_php_serialize(args, _na)
  local a = _na or normalize(cap(args or "", CFG.max_scan_len))
  if a == "" then return nil end

  -- PHP's serialize() emits objects as `O:<N>:"<ClassName>":<M>:{...}` where
  -- N is the decimal class-name length. The previous form (`o:` anywhere AND
  -- `:"` anywhere) produced FPs on any URL containing both substrings in
  -- unrelated positions — e.g. `<o:p class="">` (Microsoft Office HTML
  -- namespace pasted from Word) and Koha OPAC CCL search (`q=ccl=an:"167"
  -- and au: Haese`). Anchor on the digit-length marker between the colons
  -- so only real serialized payloads match. The URL-encoded branch catches
  -- triple-or-higher-encoded payloads that survive normalize()'s two
  -- url_decode_once passes.
  if string.find(a, "o:%d+:\"",                1, false) then return "SER_O_PLAIN" end
  if string.find(a, "c:%d+:\"",                1, false) then return "SER_C_PLAIN" end
  if string.find(a, "o%%3a%d+%%3a%%22",        1, false) then return "SER_O_URL"   end
  if string.find(a, "c%%3a%d+%%3a%%22",        1, false) then return "SER_C_URL"   end

  return nil
end


-- ===== 201, 202, 308, 603, 604, 613, 321, and the User-Agent lists of 530 and 531 (line 3789)
-- ─────────────────────────────────────────────────────────────────────────────
-- RESEARCH ADDITIONS – HEADER / PROTOCOL CHECKS
-- ─────────────────────────────────────────────────────────────────────────────

-- [top-6a] Bad UA scorer.
-- Sources: uusec scanner-detection (plugin), anti_ddos_challenge.lua UA list.
--
-- Returns: score (int), composite_tag (string) or 0, nil if nothing fires.
--
-- Two tiers:
--   INSTANT  - known scanner tool UAs fire regardless of score.
--              These have zero legitimate use on shared hosting.
--   SCORED   - weak signals that are innocent alone but suspicious in combination.
--              Each signal adds points; caller checks against CFG.bad_ua_min_score.
--
-- Scored signals and weights:
--   UA presence:  empty/whitespace=+2, generic HTTP lib=+2
--   Method:       HEAD=+1   (scanners probe existence cheaply)
--   Headers:      no Accept=+1, no Referer on non-root URI=+1
--   URI target:   sensitive file (.env/.git/wp-config)=+4,
--                 credential/backup artifact (*.sql, passwords.txt)=+3
--   The URI and header signals count only once the UA scored (empty or a
--   script library): a browser UA returns 0 before them. A secret file
--   asked for with any UA is rule 104's.
function _M.detect_bad_ua_scored(headers, uri, method, args)
  headers = headers or {}
  local ua  = header_string(headers["user-agent"] or headers["User-Agent"])
  local ual = lower(ua)

  -- INSTANT: named scanner / exploit tools - bypass scoring
  -- Slowloris self-identifies via Referer
  local ref = lower(headers["referer"] or headers["Referer"] or "")
  if has(ref, "code.google.com/p/slowhttptest") then return 99, "REF_SLOWLORIS" end

  if has(ual, "sqlmap")    then return 99, "UA_SQLMAP" end
  if has(ual, "nikto")     then return 99, "UA_NIKTO" end
  if has(ual, "nessus")    then return 99, "UA_NESSUS" end
  if has(ual, "masscan")   then return 99, "UA_MASSCAN" end
  if has(ual, "zgrab")     then return 99, "UA_ZGRAB" end
  if has(ual, "nuclei")    then return 99, "UA_NUCLEI" end
  if has(ual, "dirbuster") then return 99, "UA_DIRBUSTER" end
  if has(ual, "gobuster")  then return 99, "UA_GOBUSTER" end
  if has(ual, "wfuzz")     then return 99, "UA_WFUZZ" end
  if has(ual, "awvs")      then return 99, "UA_AWVS" end
  if has(ual, "appscan")   then return 99, "UA_APPSCAN" end

  -- Fake / impossible legacy browser families seen in bot traffic.
  -- Start as challenge via rule_bad_ua = "challenge".
  if ual:match("msie%s+[1-8]%.") and not ual:match("trident/[5-9]%.") then
    return 99, "UA_FAKE_LEGACY_MSIE"
  end

  if has(ual, "windows 95")
     or has(ual, "windows 98")
     or has(ual, "win 9x 4.90")
     or has(ual, "windows ce") then
    return 99, "UA_FAKE_LEGACY_WINDOWS"
  end

  if ual:match("trident/[1-4]%.") then
    return 99, "UA_FAKE_LEGACY_TRIDENT"
  end

  -- SCORED: accumulate weak signals
  local score = 0
  local tags  = {}
  local ul = lower(uri or "")
  local m = lower(method or "")

  -- Signal 1: UA quality (+2 for empty or known generic lib)
  if ua == "" or ual:match("^%s*$") then
    score = score + 2; tags[#tags+1] = "UA_EMPTY"
  elseif has(ual, "python-requests") then
    score = score + 2; tags[#tags+1] = "UA_PY_REQUESTS"
  elseif has(ual, "libwww-perl") then
    score = score + 2; tags[#tags+1] = "UA_LIBWWW"
  elseif has(ual, "winhttp") then
    score = score + 2; tags[#tags+1] = "UA_WINHTTP"
  elseif has(ual, "httrack") then
    score = score + 2; tags[#tags+1] = "UA_HTTRACK"
  end

  -- If UA is perfectly fine, no further scoring needed.
  -- machine_style (40+ has() calls) and ref are only needed when UA is suspicious,
  -- so defer them to after this early-exit to avoid wasting CPU on normal requests.
  if score == 0 then return 0, nil end

  local machine_style = is_machine_style_endpoint(ul) or is_front_controller_machine_query(ul, args)

  -- A JSON body (POST / PUT / PATCH; application/json or a `+json` suffix
  -- type) sent to a NAMED vhost is machine-style too. A browser form never
  -- posts JSON without script, and a page's script sends Accept and Referer;
  -- what posts JSON with neither is a server: a payment gateway's or bank's
  -- webhook whose receiver the site names itself (TBI Bank's
  -- `/tbi_status_update_<n>.php`, 2026-12-04, qualityweb), which no path list
  -- keeps up with. A 14-day read of all 8 edge nodes (2026-12-04): every
  -- score-4 hit of this shape (69) was such a webhook; the attacks at the same
  -- score were form posts (comment spam), XML (xmlrpc, EWS) or JSON to a
  -- BARE-IP Host (router / camera exploits on /cgi-bin/webapi), so an
  -- IP-literal or missing Host does not qualify. Only the two header
  -- penalties go: the empty-UA +2 and the URI targets below still score.
  if not machine_style and (m == "post" or m == "put" or m == "patch") then
    local mt = lower(header_string(headers["content-type"] or headers["Content-Type"])):match("^%s*([^;%s]+)") or ""
    if mt == "application/json" or mt:match("^application/[%w%.%-]+%+json$") then
      -- Any IP spelling stays unrelaxed: a trailing-dot IPv4 (`1.2.3.4.`)
      -- and an IPv6 literal with an embedded IPv4 (`::ffff:1.2.3.4`), which
      -- the util's literal checks (hex and colons only) do not read as IPs.
      local h = strip_host_port(header_string(headers["host"] or headers["Host"])):gsub("%.$", "")
      machine_style = h ~= "" and not is_ipv4_literal(h)
                      and not (h:find(":", 1, true) and h:match("^[%x:%.]+$"))
    end
  end
  local ref = lower(headers["referer"] or headers["Referer"] or "")

  -- Signal 2: HEAD method (+1) - cheap existence probe used by scanners
  if m == "head" then
    score = score + 1; tags[#tags+1] = "HEAD"
  end

  -- Pre-compute URI risk class used by header-quality scoring.
  local uri_sensitive = false
  local uri_backup = false

  if has(ul, "/.git/")             then uri_sensitive = true end
  if has(ul, "/.env")              then uri_sensitive = true end
  if has(ul, "/wp-config.php")     then uri_sensitive = true end
  if has(ul, "/.htaccess")         then uri_sensitive = true end
  if has(ul, "/.htpasswd")         then uri_sensitive = true end
  if has(ul, "/config.php")        then uri_sensitive = true end
  if has(ul, "/configuration.php") then uri_sensitive = true end
  if has(ul, "/settings.php")      then uri_sensitive = true end

  -- Exclude ordinary password/account/reset routes from credential-artifact scoring.
  local is_normal_password_route = false
  if has(ul, "/my-account/lost-password") then is_normal_password_route = true end
  if has(ul, "/lost-password")            then is_normal_password_route = true end
  if has(ul, "/reset-password")           then is_normal_password_route = true end
  if has(ul, "/wp-login.php?action=lostpassword") then is_normal_password_route = true end

  local cred_artifact = false

  if ul:match("%.sql$") or ul:match("%.sql%.gz$") or ul:match("%.sql%.zip$") then
    uri_backup = true
  end

  -- Match filename/artifact style targets, not every app route containing "password".
  if not is_normal_password_route then
    if ul == "passwd" or has(ul, "/passwd") then
      cred_artifact = true
    end
    if ul:match("passwords?%.txt$") or has(ul, "/passwords.txt") or has(ul, "/password.txt") then
      cred_artifact = true
    end
    if ul:match("credentials?%.txt$") or has(ul, "/credential.txt") or has(ul, "/credentials.txt") then
      cred_artifact = true
    end
    if ul:match("credentials?%.json$") or has(ul, "/credential.json") or has(ul, "/credentials.json") then
      cred_artifact = true
    end
    if ul:match("secrets?%.env$") or has(ul, "/secret.env") or has(ul, "/secrets.env") then
      cred_artifact = true
    end
  end


  if cred_artifact then
    uri_backup = true
  end
  local in_backup_path = has(ul, "/backup") or has(ul, "/bak/") or has(ul, "/old/")
                      or has(ul, "/restore") or has(ul, "/archive")
  if in_backup_path and (ul:match("%.zip$") or ul:match("%.tar$") or ul:match("%.gz$")
                      or ul:match("%.rar$") or ul:match("%.tgz$")) then
    uri_backup = true
  end

  local strict_header_scoring = (m ~= "get" and m ~= "head") or uri_sensitive or uri_backup

  -- Signal 3: no Accept header (+1)
  -- Applied only on higher-risk request context to avoid FP on benign crawlers.
  -- Suppress for machine-style endpoints where browser header expectations do not apply.
  local accept = header_string(headers["accept"] or headers["Accept"])
  if accept == "" and strict_header_scoring and not machine_style then
    score = score + 1; tags[#tags+1] = "NO_ACCEPT"
  end

  -- Signal 4: no Referer on a non-trivial URI (+1)
  -- Skip scoring on root, common entry points, and static assets
  -- Suppress for machine-style endpoints where Referer is often absent by design.
  local is_entry = (ul == "/" or ul == ""
    or ul:match("%.map$")
    or ul:match("%.json$")
    or ul:match("%.xml$")
    or ul:match("%.css$") or ul:match("%.js$")  or ul:match("%.ico$")
    or ul:match("%.png$") or ul:match("%.jpg$") or ul:match("%.gif$")
    or ul:match("%.svg$") or ul:match("%.woff"))
  if strict_header_scoring and not machine_style and not is_entry and ref == "" then
    score = score + 1; tags[#tags+1] = "NO_REFERER"
  end

  -- Signal 5: URI targets a high-value sensitive file (+4)
  if uri_sensitive then
    if has(ul, "/.git/")             then tags[#tags+1] = "URI_GIT" end
    if has(ul, "/.env")              then tags[#tags+1] = "URI_ENV" end
    if has(ul, "/wp-config.php")     then tags[#tags+1] = "URI_WPCONFIG" end
    if has(ul, "/.htaccess")         then tags[#tags+1] = "URI_HTACCESS" end
    if has(ul, "/.htpasswd")         then tags[#tags+1] = "URI_HTPASSWD" end
    if has(ul, "/config.php")        then tags[#tags+1] = "URI_CONFIG_PHP" end
    if has(ul, "/configuration.php") then tags[#tags+1] = "URI_JOOMLA_CFG" end
    if has(ul, "/settings.php")      then tags[#tags+1] = "URI_SETTINGS_PHP" end
    score = score + 4
  end

  -- Signal 6: URI targets a credential / backup artifact (+3)
  -- Archives only scored when inside a backup-like path to avoid
  -- flagging legitimate CDN or media ZIP downloads.
  if uri_backup then
    if ul:match("%.sql$") or ul:match("%.sql%.gz$") or ul:match("%.sql%.zip$") then
      tags[#tags+1] = "URI_SQL_DUMP"
    end
    if cred_artifact then
      tags[#tags+1] = "URI_CRED_FILE"
    end
    if in_backup_path and (ul:match("%.zip$") or ul:match("%.tar$") or ul:match("%.gz$")
                        or ul:match("%.rar$") or ul:match("%.tgz$")) then
      tags[#tags+1] = "URI_BACKUP_ARCHIVE"
    end
    score = score + 3
  end

  return score, table.concat(tags, "+")
end

-- Rule 202: a User-Agent whose first byte is a double quote. A form-spam tool
-- seen on every edge node (2026-11-26: ~7.3k requests in about a day of logs, ~93% from Tor
-- exits, the rest from VPN / datacenter ranges) sends its UA wrapped in
-- literal quotes ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) ...
-- Chrome/142..." and an iPhone iOS 18.3.2 one; nginx logs them as \x22). It
-- fills Contact Form 7, comment, WooCommerce / OpenCart / WHMCS registration
-- and ticket forms, so the site mails its text to third parties. No browser
-- sends a quote there: a quoted config value pasted into a headless tool does.
-- The tool can drop the quotes, so this is a cheap tell, not a defence.
function _M.detect_quoted_ua(headers)
  headers = headers or {}
  local ua = header_string(headers["user-agent"] or headers["User-Agent"])
  if ua:byte(1) == 34 then return "QUOTED" end
  return nil
end

-- [top-6b] Shellshock CVE-2014-6271 / CVE-2014-7169.
-- Source: uusec shellshock-vulnerability.lua.
-- Pattern: () { in any header value (CGI exposes headers as env vars).
-- The URI/path branch was removed after a 2026-05-08 production analysis
-- found the only URI hit was a JS code fragment "/function(t){...}" — JS
-- minifiers commonly produce "() {" in URL paths and that is not Shellshock.
-- Real Shellshock exploits arrive via CGI headers (User-Agent, Cookie,
-- Referer); the URI surface produced FPs without catching real attacks.
function _M.detect_shellshock(headers, _uri)
  local pat = "%(%)%s*{"

  headers = headers or {}
  for hname, hval in pairs(headers) do
    if type(hval) == "string" then
      -- Plain precheck before the allocating url_decode_once() call.
      -- Shellshock is "() {"; URL-encoded form starts with %28%29.
      -- Nearly all headers pass neither, so the decode is almost never reached.
      if hval:find("() {", 1, true) or hval:find("%28%29", 1, true) then
        local decoded = url_decode_once(hval)
        if decoded:find(pat) then
          return "SHELLSHOCK_HDR:" .. tostring(hname):sub(1, 32)
        end
      end
    end
  end

  return nil
end

-- [top-6c] Header presence vulnerability checks.
-- Sources: uusec header-vulnerability.lua + cve-2025-24813.lua.
--   * Proxy:     – httpoxy: CGI/FastCGI sees HTTP_PROXY env var, can redirect outbound traffic.
--   * PUT /…/session + Content-Range – CVE-2025-24813: Tomcat partial PUT RCE (March 2025).
-- No browser or WebDAV client sends `Proxy:`. The Tomcat check keys on method
-- + path + header, so it only fires for a partial PUT to a file named `session`.
--
-- `If:` / `Lock-Token:` (HEADER_IF_WEBDAV / HEADER_LOCK_TOKEN, CVE-2017-7269)
-- were REMOVED 2026-09-29. Both are ordinary RFC 4918 WebDAV headers: every
-- Nextcloud / ownCloud / Office / OS WebDAV client sends them on DELETE, PUT,
-- MOVE and UNLOCK, and a sync client cannot solve a challenge. The CVE is an
-- IIS 6.0 overflow, and no node runs IIS. Over 150 h the fleet's only hits
-- were one Nextcloud client's deletes (docs/waf.md FP case 12). Don't
-- re-add a presence check; a signature for that CVE would need its public PoC
-- (CLAUDE.md: never write a CVE signature from memory) and a target to guard.
function _M.detect_header_vulns(headers, uri, method)
  headers = headers or {}

  if headers["proxy"] or headers["Proxy"] then
    return "HEADER_HTTPOXY"
  end

  -- CVE-2025-24813: PUT request to a path ending in /session with Content-Range
  if lower(method or "") == "put" then
    local u = lower(uri or "")
    if u:match("/session$")
       and (headers["content-range"] or headers["Content-Range"]) then
      return "CVE_2025_24813"
    end
  end

  return nil
end

-- ─────────────────────────────────────────────────────────────────────────────
-- RESEARCH ADDITIONS – CONTENT-TYPE / PROTOCOL ANOMALY CHECKS
-- ─────────────────────────────────────────────────────────────────────────────

-- [top-7] Content-Type header anomaly detection.
-- Sources: uusec abnormal-character-encoding-requests.lua +
--          uusec boundary-exception-interception.lua.
--
-- Charset bypass: attackers set Content-Type: application/x-www-form-urlencoded;
--   charset=IBM037 (or IBM500, cp875 etc.) so the WAF can't decode the payload
--   while the backend still processes it using its own charset logic.
--   Only allow the small set of charsets that nginx/PHP legitimately uses.
--
-- Boundary bypass: PHP's non-RFC-compliant multipart boundary parsing can be
--   exploited by sending a malformed boundary= value to confuse content scanners.

-- Content-Type charset allowlist for detect_content_type_anomaly.
--
-- Threat: a charset the WAF cannot decode but the backend can (EBCDIC/IBM037,
-- UTF-7, UTF-16) lets an exploit's metacharacters (< > ' " ( ) ;) be smuggled
-- past the raw-byte scan and reconstituted server-side. A charset is SAFE here
-- iff it is an ASCII SUPERSET — the 0x00-0x7F range, which holds every exploit
-- metacharacter, maps to ASCII unchanged — so the WAF and the backend see the
-- same bytes and no evasion is possible. That covers UTF-8, every ISO-8859-*
-- and Windows-125x NATIONAL charset (incl. Greek `iso-8859-7`/`windows-1253`,
-- Cyrillic, Hebrew, Arabic, Turkish, Baltic, Vietnamese), KOI8, TIS-620, and
-- the ASCII-compatible CJK multibyte encodings. It excludes EBCDIC
-- (IBM0xx/cp5xx/cp875/cp1026 — a wholly different byte map), UTF-7 (`+ADw-`=`<`)
-- and UTF-16/UTF-32 (NUL-interleaved) — the real evasion vectors — which stay
-- flagged, as do unknown charsets (fail-safe allowlist).
--
-- Before this list only Latin + Chinese were allowed, so a legitimate Greek (or
-- any non-Latin) form/API POST declaring its charset was challenged (rule 604).
local CHARSET_SAFE = {
  ["utf-8"]=true, ["utf8"]=true, ["us-ascii"]=true, ["ascii"]=true,
  -- CJK multibyte (ASCII-compatible low range)
  ["gbk"]=true, ["gb2312"]=true, ["gb-2312"]=true, ["gb18030"]=true,
  ["big5"]=true, ["big5-hkscs"]=true,
  ["shift_jis"]=true, ["shift-jis"]=true, ["sjis"]=true, ["x-sjis"]=true,
  ["cp932"]=true, ["ms932"]=true, ["windows-31j"]=true,
  ["euc-jp"]=true, ["eucjp"]=true, ["euc-kr"]=true, ["euckr"]=true,
  ["ks_c_5601-1987"]=true, ["ksc5601"]=true, ["ksc_5601"]=true,
  ["windows-936"]=true, ["windows-949"]=true, ["windows-950"]=true,
  -- Thai / Cyrillic / national-charset aliases
  ["tis-620"]=true, ["windows-874"]=true, ["cp874"]=true,
  ["koi8-r"]=true, ["koi8-u"]=true,
  ["latin1"]=true, ["latin-1"]=true, ["latin2"]=true, ["latin5"]=true,
  ["greek"]=true, ["iso-ir-126"]=true, ["ecma-118"]=true,
  ["cyrillic"]=true, ["hebrew"]=true, ["arabic"]=true,
}

local function charset_is_safe(cs)
  if CHARSET_SAFE[cs] then return true end
  -- ISO-8859-N single-byte national charsets (Latin-1..Latin-10, Greek=7,
  -- Cyrillic=5, Hebrew=8, Arabic=6, Turkish=9, Baltic=13, ...) — all ASCII
  -- supersets. `iso8859-7` (no dash) and `iso-8859-7` both accepted.
  if cs:match("^iso%-?8859%-%d%d?$") then return true end
  -- Windows-125x (and the `cp125x` alias): 1250 Central-Euro, 1251 Cyrillic,
  -- 1252 Western, 1253 GREEK, 1254 Turkish, 1255 Hebrew, 1256 Arabic,
  -- 1257 Baltic, 1258 Vietnamese. NOT cp5xx/cp0xx/cp875/cp1026 (EBCDIC).
  if cs:match("^windows%-125%d$") then return true end
  if cs:match("^cp125%d$") then return true end
  return false
end

function _M.detect_content_type_anomaly(headers)
  headers = headers or {}
  local ct = headers["content-type"] or headers["Content-Type"] or ""
  if ct == "" then return nil end

  -- Non-string Content-Type indicates header injection
  if type(ct) ~= "string" then return "CT_NON_STRING" end

  local ctl = lower(ct)

  if has(ctl, "charset") then
    -- Accept a quoted value too (RFC 2045 quoted-string) so a dangerous charset
    -- can't dodge the check by quoting: `charset="ibm037"`. `_` is allowed so
    -- `shift_jis`/`ks_c_5601-1987` capture whole.
    local charset_val = ctl:match('charset%s*=%s*"([^"]+)"')
                     or ctl:match("charset%s*=%s*([%w%-_]+)")
    if charset_val and not charset_is_safe(charset_val) then
      return "CT_CHARSET_BYPASS:" .. charset_val:sub(1, 32)
    end
    -- Multiple charset= declarations in one Content-Type
    local _, n = ctl:gsub("charset", "charset")
    if n > 1 then return "CT_MULTI_CHARSET" end
  end

  if has(ctl, "boundary") then
    -- Count boundary= *declarations*, not bare substring occurrences.
    -- Browser-generated boundary strings (e.g. ----WebKitFormBoundaryXxx,
    -- ---------------------------1234567890) contain the word "boundary"
    -- inside the value itself, so counting the raw word gives n=2 on every
    -- normal file upload.  Counting "boundary=" is safe and correct.
    local _, n = ctl:gsub("boundary%s*=", "boundary=")
    if n > 1 then return "CT_MULTI_BOUNDARY" end
    -- Boundary value: allow leading dashes (RFC 2046 permits up to 70 chars
    -- of printable ASCII; browsers use long dash prefixes by convention).
    local bval = ctl:match("boundary%s*=%s*([^%s;,]+)")
    -- RFC 2045 allows the parameter value to be a quoted-string. cPanel
    -- webmail (and other server-internal multipart producers) emit
    -- `boundary="----WebKitFormBoundary..."` with literal surrounding
    -- quotes. Strip them before validating. (A coarser read than
    -- php_mp_boundary, which rules 412 and the field reader use: it only
    -- feeds this anomaly check.)
    if bval then
      bval = bval:gsub('^"', ''):gsub('"$', '')
    end
    -- Validate against RFC 2046 `bcharsnospace` — the exact legal boundary
    -- alphabet: DIGIT / ALPHA / ' ( ) + _ , - . / : = ?. (`,` is in the class
    -- for completeness but never actually reaches here: the extraction above,
    -- `[^%s;,]+`, truncates at any comma — `,` doubles as a Content-Type param
    -- separator — so the effective accepted set is bcharsnospace minus `,`.)
    -- The old class allowed
    -- only [A-Za-z0-9._-], so legit server-to-server MIME producers that use the
    -- RFC-legal `=` / `+` / `/` / `:` were flagged (audit F15): JavaMail
    -- (`----=_Part_0_…`), Python email (`===============…==`), SOAP/Axis. Those
    -- are non-browser clients that cannot solve a JS challenge, so rule 604 broke
    -- the POST outright. Chars OUTSIDE bcharsnospace (space, control bytes, `<`
    -- `>` `;` `"` `@` `$` `%` backtick …) — the ones that actually desync a
    -- WAF-vs-PHP multipart split — are still rejected, so the anti-evasion value
    -- is preserved; this only stops rejecting RFC-legal boundaries.
    if bval and bval ~= "" and not bval:match("^[0-9A-Za-z'()+_,./:=?%-]+$") then
      return "CT_BAD_BOUNDARY"
    end
  end

  return nil
end

-- Rule 613: more than one Content-Type line. ngx.req.get_headers() returns a
-- table only for a repeated header, so equal lines and an empty one count too.
function _M.detect_content_type_repeated(headers)
  local ct = headers and (headers["content-type"] or headers["Content-Type"])
  return type(ct) == "table" and #ct > 1
end

-- Crawlers by the names they give themselves, for rules 530 and 531 (their CRAWLER tag).
-- Rule 612, whose Lua is gone, holds a list of its own in configs/cfm-waf.rules: a crawler that sends a `Chrome/` token goes into both.
-- Named crawlers only — tokens that never appear in a REAL browser UA and that
-- unambiguously identify a specific known crawler / link-preview / AI bot. The
-- bare generic "bot" is deliberately NOT here: it collides with real device names
-- (e.g. CUBOT phones) and hands an attacker a one-token skip, while the named set
-- below already covers the crawlers we want to keep out of the measurement. The
-- generic "crawler"/"spider" ARE kept (no real browser or device carries them). An
-- unlisted "…bot" that isn't one of these is treated like any other header-poor
-- browser-claimer — measuring it in the logonly shadow is fine.
local CRAWLER_UA_TOKENS = {
  "googlebot", "bingbot", "slurp", "duckduckbot", "baiduspider", "yandex",
  "applebot", "petalbot", "bytespider", "facebookexternalhit", "facebot",
  "twitterbot", "linkedinbot", "pinterest", "telegrambot", "whatsapp",
  "discordbot", "redditbot", "embedly", "quora link preview",
  "ahrefsbot", "semrushbot", "mj12bot", "dotbot", "dataforseobot",
  "gptbot", "oai-searchbot", "chatgpt-user", "claudebot", "anthropic-ai",
  "claude-web", "ccbot", "google-extended", "perplexitybot", "amazonbot",
  "meta-externalagent", "crawler", "spider",
  -- Monitoring / SEO / product-search bots that carry a `Chrome/` token yet
  -- self-declare (so they would otherwise trip the fetch-metadata tell): named
  -- here, evasion-resistant. Add more by name as burn-in surfaces them —
  -- deliberately NOT a generic escape token (a bare "+http"/"bot" match would
  -- hand an attacker a one-token skip of the shadow, the same reason bare "bot"
  -- is excluded above).
  "sleepbot",
  -- GeedoShopProductFinder (geedo.com price/product search; PTR
  -- product-search-*.geedo.com): "(KHTML, like Gecko; GeedoShopProductFinder)
  -- Chrome/142…" — an honest, self-declared crawler that was ~2/3 of the 612
  -- shadow fleet-wide (2026-09-05: 10 208 of 15 349 hits/48 h on one host).
  -- Keeping it OUT of the measurement is hygiene only; whether Geedo may crawl
  -- a shop is a traffic-rule decision (the `block_geedo` recipe), not this
  -- rule's.
  "geedoshopproductfinder",
  -- 612 hygiene (2026-09-23): ad-ecosystem / security / search crawlers that
  -- carry a `Chrome/` token yet self-declare, and a site's own cache warmer.
  -- Named, evasion-resistant (a bare token would hand an attacker a skip).
  --   bitsightbot     — BitSight security-ratings crawler
  --   iaskbot         — iAsk.ai search crawler
  --   aranet-searchbot— Aranet search crawler
  --   wp rocket       — WP Rocket's preload fetcher (the site warming its own cache)
  "bitsightbot", "iaskbot", "aranet-searchbot", "wp rocket",
  -- 612 hygiene (2026-10-06, 7-day read on seven nodes): two more that
  -- self-declare yet carry a `Chrome/` token.
  --   wp-rocket — WP Rocket's SaaS fetcher ("compatible; WP-Rocket-SaaS/1.0";
  --               One.com, `?nowprocket=1` URLs): the hyphenated spelling the
  --               "wp rocket" token above never matched
  --   smtbot    — SimilarTech's crawler ("compatible; SMTBot/1.0")
  -- WordPress.com's mShots screenshot service was left OUT on purpose: its UA is
  -- a literal HeadlessChrome, the automation this tell measures, so a name skip
  -- would let any headless stack drop out by appending "WP.com mShots".
  "wp-rocket", "smtbot",
}
-- IN_APP_UA_TOKENS: in-app WebViews (social apps, ad SDKs) — a real person
-- tapping a link or an ad inside the app. These are genuine Chromium WebViews (they carry
-- the `Chrome/NNN` token) but the embedding app's network stack ships a page
-- navigation with neither Sec-Fetch-* nor Accept-Language, so they satisfy the
-- tell exactly like headless automation while being the opposite of it.
-- Observed 2026-09-05 (GR residential, product and article pages): TikTok's
-- in-app browser ("… Mobile Safari/537.36 musical_ly_46.7.3 … AppName/musical_ly
-- …"). Add others (Facebook/Instagram in-app, Android `; wv)` WebViews) by name
-- only once burn-in shows them firing — a plain Android WebView sends both
-- headers and never trips the tell.
--
-- Unlike the crawler list this is NOT a suppress: an in-app hit is still
-- recorded, under its own tag (NO_FETCH_META_IN_APP), so the pool stays
-- measurable and separable in waf_activity, and the future challenge-score
-- weight for it is decided on data. A token here is a more attractive spoof
-- than a crawler name (a stack appending "musical_ly" would pass as a person
-- everywhere else, not as a bot), which is exactly why it must not buy a
-- silent skip of the shadow. The edge log formats carry no X-Requested-With,
-- so an app-package header gate could not be verified from captures; add one
-- only from a capture that shows the header on these navigations, not from
-- memory of what Android WebViews "usually" send.
--
-- 2026-10-06 (7-day read on seven nodes): afma-sdk, Google Mobile Ads' WebView —
-- a person tapping a paid ad inside an app (`; wv)`, referer
-- googleads.g.doubleclick.net, gclid in the URL). Challenging it would cost the
-- customer the click.
local IN_APP_UA_TOKENS = {
  "musical_ly", "afma-sdk",
}
-- ua_has_token: plain-substring scan of a lowercased UA against one of the
-- named-token lists above (shared by the crawler and in-app checks so the two
-- can never drift).
local function ua_has_token(ua, list)
  for i = 1, #list do
    if has(ua, list[i]) then return true end
  end
  return false
end
local function ua_is_in_app_browser(ua)
  -- ua is already lowercased by the caller.
  return ua_has_token(ua, IN_APP_UA_TOKENS)
end
-- True when the UA names itself one of them. A name is anybody's to send, so it must never
-- let a request off what would stop it.
local function ua_is_declared_crawler(ua)
  -- ua is already lowercased by the caller.
  return ua_has_token(ua, CRAWLER_UA_TOKENS)
end

-- [top-8] Single-quote SQLi in proxy IP headers.
-- Source: uusec proxy-header-sql-injection.lua.
-- Why: some apps log or query-build using XFF/X-Real-IP without sanitization.
--
-- Note: the original detector also flagged "non-string (table) value" as
-- PROXY_HDR_INJECT — i.e. the same header sent more than once. A 2026-05
-- log review found that branch was an FP factory: carrier-grade NAT (Vodafone
-- TR) and chained edge proxies legitimately produce multiple XFF headers,
-- and real users browsing normal pages were getting challenged. The
-- duplicate-header signal is too weak to act on by itself, so we drop it
-- and keep only the single-quote SQLi check (which is unambiguous).
-- header_string() collapses any table value to the first non-empty string
-- so the quote scan still works on duplicated XFFs.
function _M.detect_proxy_header_sqli(headers)
  headers = headers or {}
  local suspects = {
    ["x-forwarded-for"] = headers["x-forwarded-for"] or headers["X-Forwarded-For"],
    ["x-real-ip"]       = headers["x-real-ip"]       or headers["X-Real-IP"],
    ["client-ip"]       = headers["client-ip"]        or headers["Client-IP"],
    ["x-client-ip"]     = headers["x-client-ip"]      or headers["X-Client-IP"],
  }
  for hname, hval in pairs(suspects) do
    if hval ~= nil then
      local s = header_string(hval)
      if has(s, "'") then
        return "PROXY_HDR_SQLI:" .. hname
      end
    end
  end
  return nil
end



-- ===== 411 (line 9059)
-- [B5] Webshell ping fingerprint — POST + empty/missing UA + Content-Length:0
-- + URI ending in .php / .phtml / .phar. The combination is what makes this
-- low-FP: any one signal alone is common (legit POST forms, monitoring HEAD
-- pings with empty UA, browser preflights with CL:0); all four together is
-- a pattern operators see in webshell C2 channels keeping their drop alive.
--
-- Returns "PING" on hit, nil otherwise. Single tag — there's no sub-pattern
-- to distinguish.
function _M.detect_webshell_ping(method, headers, uri)
  if lower(method or "") ~= "post" then return nil end

  headers = headers or {}

  -- Empty / missing UA — header_string normalises array headers (some
  -- bridges hand them over as tables) into a single string.
  local ua = header_string(headers["user-agent"] or headers["User-Agent"])
  if ua and ua ~= "" then
    -- Whitespace-only UA also counts as empty.
    if ua:find("%S") then return nil end
  end

  -- Content-Length: 0. Accept the literal "0"; reject anything else
  -- including missing CL (chunked POSTs are not the C2 fingerprint).
  local cl = header_string(headers["content-length"] or headers["Content-Length"])
  if cl ~= "0" then return nil end

  -- URI ends in .php / .phtml / .phar (path component, not query).
  local path = (uri or ""):match("^([^?#]+)") or uri or ""
  path = lower(path)
  if not (path:sub(-4) == ".php"
       or path:sub(-6) == ".phtml"
       or path:sub(-5) == ".phar") then
    return nil
  end

  return "PING"
end


-- ===== 608, 102 and 609 (line 9222)
-- ─────────────────────────────────────────────────────────────────────────────
-- PHASE 5 — BEHAVIOURAL / COMBINED-SIGNAL (B1, B3, B4)
-- ─────────────────────────────────────────────────────────────────────────────

-- [B1] HTTP smuggling header pairs. Operates on header presence/value
-- shape, NOT on body bytes — keeps the rule independent of the cfm body
-- cap (a body that's too large to buffer locally would trip false rules
-- if we tried to do byte-level CL/body-length comparison).
--
-- Returns:
--   "CL_AND_TE"     — both Content-Length and Transfer-Encoding present.
--                     RFC 7230 §3.3.3 forbids this combination; it's the
--                     classic CL.TE smuggling primitive.
--   "MULTI_CL"      — two Content-Length header lines. ngx.req.get_headers()
--                     returns duplicate headers as a Lua ARRAY (it does NOT
--                     comma-join them), so a table value trips this directly;
--                     a single value that itself contains a comma ("5, 10")
--                     also does. Two CL values means two parsers can disagree.
--   "MULTI_TE"      — two Transfer-Encoding header lines (array value), OR a
--                     single Transfer-Encoding value whose comma-list contains
--                     "chunked" but does not END in it (e.g. "chunked, identity"
--                     smuggles; "gzip, chunked" is a valid chained encoding).
--   "CL_MALFORMED"  — Content-Length value isn't a non-negative integer.
function _M.detect_smuggling_cl(headers)
  if not headers then return nil end

  -- Keep the RAW values: a DUPLICATE header line arrives from
  -- ngx.req.get_headers() as a Lua array (e.g. {"5","10"}), NOT a comma-joined
  -- string. header_string() collapses that to the first element, so the
  -- comma-based MULTI_* checks below can never see the second value — genuine
  -- duplicate CL/TE lines were silently missed. Guard on the table shape first,
  -- never read as one string (audit F37).
  local cl_raw = headers["content-length"] or headers["Content-Length"]
  local te_raw = headers["transfer-encoding"] or headers["Transfer-Encoding"]
  local cl = header_string(cl_raw)
  local te = header_string(te_raw)

  -- Both present → classic CL.TE smuggling primitive (RFC 7230 §3.3.3), the
  -- strongest signal — check before the per-header duplicate/value shapes.
  if cl ~= "" and te ~= "" then
    return "CL_AND_TE"
  end

  -- Two CL / two TE lines (array value) — a front/back-end parser disagreement
  -- primitive that header_string() would otherwise hide.
  if type(cl_raw) == "table" then return "MULTI_CL" end
  if type(te_raw) == "table" then return "MULTI_TE" end

  if cl ~= "" then
    if has(cl, ",") then
      return "MULTI_CL"
    end
    -- Strict integer parse: must be all digits, non-empty, non-negative.
    if not cl:match("^%d+$") then
      return "CL_MALFORMED"
    end
  end

  if te ~= "" then
    -- "gzip, chunked" / "chunked" / "identity" are valid. Multiple values
    -- with chunked NOT in the last position are a classic smuggling shape.
    local te_low = lower(te)
    if has(te_low, ",") then
      -- Allow "gzip, chunked" / "deflate, chunked" / "identity" — only
      -- flag when chunked appears but isn't the final element.
      local last = te_low:match("^.*%S") or ""
      last = last:match("^.*[,%s](.*)$") or last
      if last ~= "" and last ~= "chunked" and has(te_low, "chunked") then
        return "MULTI_TE"
      end
    end
  end

  return nil
end

-- [B3] Long URL path segment. "Path segment" = substring between two `/`
-- in the URI's path component (query/fragment stripped first). Threshold
-- is 800 bytes: WordPress / Joomla shops with UTF-8 (especially Greek /
-- Cyrillic / CJK) product slugs URL-encode each character to 6-9 bytes,
-- so a single legitimate Greek product title routinely lands in the
-- 300-700 byte range (e.g. SEG_603 on news1.gr, SEG_319 on nitromag.gr).
-- Real abuse on the same surface is base64-stuffed redirect paths well
-- past 1 KB. Threshold therefore sits above legitimate UTF-8 slugs and
-- below all observed scanner payloads. Returns "SEG_<len>".
local LONG_PATH_THRESHOLD = 800

-- A path that carries a data: URI artifact is a template bug, not an
-- attack. Three known sources from the 2026-05-13..16 FP audit:
--   * Bricks Builder (WP) injects `<script src="data:text/javascript,...">`
--     and Facebook's OG-preview crawler dereferences it as a relative URL
--     (52 hits on mobian.eu, 11 on www.ezbeauty.gr).
--   * SP Page Builder slick_carousel (Joomla) emits an unquoted
--     `url(data:image/svg+xml;base64,...)` in a CSS rule, so the browser
--     resolves it relative to the stylesheet (saneco.gr).
--   * `<img src="image/jpeg;base64,...">` (data: prefix omitted by a
--     broken template) — single Greek visitor on tehni.eu hit it 10x in
--     one session.
-- The check is path-wide (not per-segment) because base64 payloads
-- contain `/` and the URI parser splits them into many short segments
-- followed by one extremely long one — the trailing chunk has no
-- contextual marker of its own. Two markers cover every observed FP:
--   1. literal `data:<type>/<subtype>` followed by `,` or `;`
--   2. literal `;base64,` somewhere in the path
-- Neither token is needed by a real attacker to deliver a payload:
-- other detectors (RCE, traversal, SQLi, base64 obfuscation scorer)
-- still inspect the path content irrespective of LONG_PATH.
local function path_has_data_uri_artifact(path)
  -- Defensive case-fold: every real-world FP in 2026-05 logs was
  -- lowercase, but case-folding is cheap on the slow path (this rule
  -- only matters for paths approaching LONG_PATH_THRESHOLD) and
  -- future-proofs against templates that emit `Data:` or `DATA:`.
  local lp = string.lower(path)
  if string.find(lp, ";base64,", 1, true) then return true end
  if string.find(lp, "data:[%w][%w.+-]*/[%w][%w.+-]*[,;]", 1, false) then return true end
  return false
end

function _M.detect_long_path_segment(uri)
  if not uri or uri == "" then return nil end

  local path = uri:match("^([^?#]+)") or uri
  if path_has_data_uri_artifact(path) then return nil end

  local max_len = 0
  for seg in path:gmatch("[^/]+") do
    local n = #seg
    if n > max_len then max_len = n end
  end

  if max_len >= LONG_PATH_THRESHOLD then
    return "SEG_" .. max_len
  end
  return nil
end

-- [B4] Header bag flood. Sums header byte volume excluding Cookie /
-- Authorization (those are session-state, frequently legit-large on
-- shared hosting with WordPress / cPanel sessions). Anything > 16 KB
-- in the remainder is well above legit traffic — typical request headers
-- are 1-3 KB total.
--
-- Returns "FLOOD:<bytes>" — the value is the non-session header total.
local HEADER_FLOOD_THRESHOLD = 16 * 1024  -- 16 KB

function _M.detect_header_flood(headers)
  if not headers then return nil end

  local total = 0
  for k, v in pairs(headers) do
    local kl = lower(k)
    if kl ~= "cookie" and kl ~= "authorization" then
      local v_str = header_string(v)
      -- Approximate "Key: Value\r\n" wire size; close enough for a threshold.
      total = total + #k + #v_str + 4
    end
  end

  if total >= HEADER_FLOOD_THRESHOLD then
    return "FLOOD:" .. total
  end
  return nil
end


-- ===== 339 and 332 (line 10972)
-- Rule 339: a shell redirection in the query (`2>&1`, `2>/dev/null`). The
-- webshells of the same attack were driven by GET (`?c=id 2>&1`), and the
-- 312-317 markers know `;wget`, `;curl`, `;bash`, `;sh` only: 118 of its 299
-- commands carried one of these, and nothing else on virgo did in a day of
-- 1.74 M requests. a: the normalized query (lowercase, `+` kept).
function _M.detect_query_shell_redirect(a)
  if not a or not has(a, "2>") then return nil end
  if a:find("%f[%w]2>[%s+]*&[%s+]*1%f[%W]") then return "PAY_REDIR_STDOUT" end
  if a:find("%f[%w]2>[%s+]*/dev/null%f[%W]") then return "PAY_REDIR_NULL" end
  return nil
end


-- ─────────────────────────────────────────────────────────────────────────────
-- Rule 332 — PHP code in the query string (WAF_RCE:PHP_ARGS_<TAG>, logonly)
-- ─────────────────────────────────────────────────────────────────────────────
-- An eval-style RCE takes its PHP from a request parameter: the Fabrik
-- listfilter `<el>[value]=$h=fopen('up.php','w');fwrite($h,chr(60).…)&<el>[eval]=1`
-- that compromised dmkomotinis.gr (earth, 2026-11-12), ThinkPHP's
-- `?s=<?=file_put_contents(…,base64_decode(…))`, SPIP's `recherche=<?php …`,
-- Magento's `/paypal/transparent/response/?<?=eval(hex2bin(…))`, Drupal's
-- `name[#suffix]=eval($_POST[c])`. Rule 320 reads only shell / jndi markers and
-- the body scanners (404, 431-439) never read the query, so every one of these
-- reached the origin. A fleet read of 7 days of edge logs (8 nodes, 2026-11-13)
-- found ~150 such requests from 10+ exploit families, and no legitimate one.
--
-- The rule wants a call to a function that writes a file or runs code
-- (`name(`, not a method `->name(` / `::name(`, not part of a longer name)
-- AND something only PHP source carries. Neither alone is enough: a site
-- links `style.css?v=<?php echo rand(00000, 99999); ?>` from static HTML
-- (Googlebot fetches it, no writer in it), and a search for
-- `operating system (linux)` names a sink with no code around it. `chr(`
-- alone is not a sink (Oracle / Postgres SQLi builds strings with CHR()).
-- A name assembled from pieces (`$_f='file_put_'.'contents';$_f(…)`,
-- `('file_put_'.'contents')(…)`) is read after the `'.'` joins are dropped.
--
-- Input: the RAW query string. It is split on `&` first, as PHP splits it, so
-- an encoded `%26` (`&&` in the payload) stays in its parameter; each
-- parameter is then read with `+` as a space and url-decoded twice and
-- lowercased (normalize). Returns a tag or nil.
local PHP_ARG_SINKS = {
  "file_put_contents", "fopen", "fwrite", "fputs", "file_get_contents",
  "move_uploaded_file", "shell_exec", "passthru", "system", "exec",
  "proc_open", "popen", "pcntl_exec", "assert", "eval", "create_function",
  "call_user_func", "call_user_func_array", "include", "include_once",
  "require", "require_once", "curl_exec",
}
local PHP_ARG_DECODERS = {
  "base64_decode(", "hex2bin(", "gzinflate(", "gzuncompress(", "gzdecode(",
  "str_rot13(", "convert_uudecode(",
}
local PHP_ARG_SUPERGLOBALS = {
  "$_get", "$_post", "$_request", "$_server", "$_cookie", "$_files", "$_env", "$globals",
}

-- include / require are language constructs, mostly written without the
-- parens: `include $_GET['f'];`, `require 'http://…/x.txt';`.
local PHP_ARG_CONSTRUCTS = {
  include = true, include_once = true, require = true, require_once = true,
}

-- A call of `name` at a function-call position: not preceded by a name byte,
-- `$` (a variable), `->` / `?->` (a method) or `::` (a static method), and
-- followed by `(` after blanks or one /* */ comment, looked for in the next
-- 40 bytes only. A lone `>` before it is markup (`<php>file_put_contents(`).
-- A construct (include / require) also takes a quote or a `$` after blanks.
local function php_global_call(s, name)
  local init = 1
  while true do
    local a, b = s:find(name, init, true)
    if not a then return false end
    local prev2 = (a > 2) and s:sub(a - 2, a - 1) or ((a > 1) and s:sub(a - 1, a - 1) or "")
    local prev = prev2:sub(-1)
    if not (prev:find("^[%w_%$]$") or prev2 == "->" or prev2 == "::") then
      local after = s:sub(b + 1, b + 40)
      if after:find("^%s*%(") or after:find("^%s*/%*[^%*]*%*/%s*%(") then return true end
      if PHP_ARG_CONSTRUCTS[name] and after:find("^%s*['\"%$]") then return true end
    end
    init = b + 1
  end
end

local function php_code_context(s)
  if has(s, "<?php") or has(s, "<?=") then return "OPEN" end
  for i = 1, #PHP_ARG_SUPERGLOBALS do
    if has(s, PHP_ARG_SUPERGLOBALS[i]) then return "SUPERGLOBAL" end
  end
  for i = 1, #PHP_ARG_DECODERS do
    if has(s, PHP_ARG_DECODERS[i]) then return "DECODE" end
  end
  if s:find("[;=&%?%(%){}:]%s*return[%s%(\"'%$]") or s:find("^return[%s%(\"'%$]") then return "RETURN" end
  if s:find("%$[%a_][%w_]*%s*=[^=]") or s:find("%$[%a_][%w_]*%s*=$") then return "ASSIGN" end
  if s:find("%$[%a_][%w_]*%s*%(") then return "DYNAMIC_CALL" end
  if s:find("['\"]%s*%.%s*['\"]") then return "CONCAT" end
  if count_occurs(s, "chr(") >= 3 then return "CHR_CHAIN" end
  return nil
end

-- One parameter (name=value, or a bare key) of the decoded query.
local function php_code_param(p)
  -- The scanners' probe for PHP code evaluation in a string (`${@var_dump(
  -- md5(31337))};`): it prints a known hash when the value reaches eval or a
  -- double-quoted string. No sink call, so php_code_context never sees it.
  -- Only probes matched it on the fleet (2026-11-18, docs/waf.md "SQLi gaps").
  -- (5+ digits: the scanners' random number; `var_dump(md5(123))` in a PHP
  -- forum search is a person)
  if p:find("var_dump%s*%(%s*md5%s*%(%s*%d%d%d%d%d") then return "VAR_DUMP_MD5" end
  for i = 1, #PHP_ARG_SINKS do
    if php_global_call(p, PHP_ARG_SINKS[i]) then
      local ctx = php_code_context(p)
      if ctx then return ctx end
      break
    end
  end
  -- A sink named in a string built from pieces, then called through a
  -- variable or a parenthesised expression.
  if p:find("['\"]%s*%.%s*['\"]") then
    local j = p:gsub("['\"]%s*%.%s*['\"]", "")
    if j:find("%$[%a_][%w_]*%s*%(") or j:find("%)%s*%(") then
      for i = 1, #PHP_ARG_SINKS do
        local n = PHP_ARG_SINKS[i]
        if has(j, "'" .. n .. "'") or has(j, '"' .. n .. '"') then return "NAME_STRING" end
      end
    end
  end
  return nil
end

-- The sink and its context must sit in the same parameter: a search for
-- `system (linux)` next to an unrelated `tpl='a'.'b'` is not PHP.
function _M.detect_php_code_args(raw)
  if not raw or raw == "" then return nil end
  for rp in raw:gmatch("[^&]+") do
    -- A call needs `(`, a construct a quote or `$`: a parameter with none of
    -- them (raw or encoded) is skipped before it is decoded.
    if rp:find("[%(%%'\"%$]") then
      local p = normalize((rp:gsub("%+", " ")))
      if p:find("[%('\"%$]") then
        local tag = php_code_param(p)
        if tag then return tag end
      end
    end
  end
  return nil
end


-- ===== 530 and 531 (line 11193)
-- Rule 530 — WooCommerce add-to-cart by GET from a crawler (WAF_CART_CRAWL;
-- challenge_v2 since 2026-12-15 for the NO_REFERER tag only, cfm_waf.lua). WooCommerce adds a product to the cart for any request carrying
-- `add-to-cart=<id>` in $_REQUEST, and its listings print that link on every
-- product. Crawlers follow it: each request starts a session and writes a
-- cart to the shop's database, uncached, at 1-3 s of PHP each. Measured
-- 2026-11-17 on six nodes over one day: ~265 000 such GETs, ~85% from
-- self-declared crawlers (meta-externalagent alone 47 000 on mars and 65 000 on
-- titan in five hours; meta-webindexer, SERankingBacklinksBot, ClaudeBot,
-- Claude-SearchBot), the rest from rotating residential addresses with a plain
-- browser UA, one or two requests each (Imunify360's "GET add-to-cart flood
-- pattern", 7 082 addresses in two days on earth).
--
-- A shopper's GET add-to-cart is a click on the shop's own link: a same-site
-- Referer, or Sec-Fetch-Site same-origin / same-site under a no-referrer
-- policy. A shopper who already has a cart or is logged in carries the
-- WooCommerce session or login cookie. Any of those stands the rule down,
-- whatever the UA: an in-app browser can carry a crawler token (the Pinterest
-- app's UA names Pinterest), and a person's click must never be tagged a
-- crawler's. Everything else is tagged:
--   CRAWLER     — a self-declared bot UA (named crawler tokens, or a generic
--                 `...bot/`, crawl, spider, indexer or agent word);
--   NO_REFERER  — not a self-declared bot (a browser UA, an in-app browser,
--                 or no UA at all), no Referer, no Fetch Metadata naming a
--                 site (same-site or cross-site); its second return value
--                 says whether the UA is a named in-app browser;
--   XSITE       — a browser UA whose Referer is another site, or that sent
--                 no Referer but Sec-Fetch-Site cross-site (a link in an ad,
--                 a comparison site or a webmail under a no-referrer
--                 policy: possibly a person).
-- Only NO_REFERER outside an in-app browser is challenged (cfm_waf.lua's
-- clamp); the rest is measurement. Every input is client-authored and the
-- stand-downs can be forged (a crawler that sends a same-site Referer or a
-- cart cookie is not counted), so the rule never blocks or bans: acceptable
-- for what it is for (the cost of crawling), not a security boundary. Only GET / HEAD and the query string: a product page's own form
-- POSTs add-to-cart in the body.
--
-- The gate is the memoized normalize(args & body) surface the other field
-- rules share (`nab`, lowercased); past it the name is read as PHP reads it
-- (php_request_fields), case-sensitively: WooCommerce reads `add-to-cart`
-- and PHP keys are case-sensitive, so `ADD-TO-CART` adds nothing to a cart.
-- `field` is the query field read, "add-to-cart" by default. Rule 531 asks
-- for "add_to_wishlist" (the YITH WooCommerce Wishlist link: the same crawl,
-- the same stand-downs and tags; docs/waf.md "Rule 531").
-- The tables and helpers live inside the function: the main chunk is at
-- Lua's 200-local limit.
function _M.detect_wc_cart_get_crawl(method, args, headers, cookie, req_host, get_nab, field)
  field = field or "add-to-cart"
  if method ~= "get" and method ~= "head" then return nil end
  if not args or args == "" then return nil end
  headers = headers or {}
  -- get_nab is cfm_waf.check's memoized getter, called only now: a request
  -- that is no GET with a query never builds the surface for this rule.
  local nab = get_nab and get_nab() or nil
  if not field_gate_open(method, args, "", headers, nab, field) then return nil end
  -- Past the gate: only a request that names the field pays for the parse.
  local f = _M.php_request_fields(method, args, "", headers)[field]
  if not f then return nil end
  local any = false
  for i = 1, #f do
    if f[i]:find("%d") then any = true; break end
  end
  if not any then return nil end

  -- cfm_waf.check passes ctx.cookie ("" when absent); fall back to the header.
  local ck = cookie
  if ck == nil or ck == "" then ck = header_string(headers["cookie"] or headers["Cookie"]) or "" end
  ck = lower(ck)
  -- By cookie NAME (the start of the string or after a ';'), not anywhere:
  -- a value holding one of these words is no cart.
  for _, name in ipairs({ "wp_woocommerce_session_", "woocommerce_items_in_cart", "wordpress_logged_in_" }) do
    if ck:find("^%s*" .. name) or ck:find(";%s*" .. name) then return nil end
  end
  local site = lower(header_string(headers["sec-fetch-site"] or headers["Sec-Fetch-Site"]) or "")
  if site == "same-origin" or site == "same-site" then return nil end
  -- Same site for a Referer: after a leading "www." is dropped from both,
  -- the host itself or a name under it (www.shop.gr / shop.gr, m.shop.gr).
  -- Never the other way round (a bare "gr" or "com.gr" Referer would be the
  -- parent of every host under it), and not same_site's sibling rule: two
  -- tenants under one public suffix (a.com.gr, b.com.gr) are siblings.
  local ref = url_host(header_string(headers["referer"] or headers["Referer"]))
  local host = request_host(headers, req_host)
  if ref and host ~= "" then
    local r, h = ref:gsub("^www%.", ""), host:gsub("^www%.", "")
    if r == h or r:sub(-#h - 1) == "." .. h then return nil end
  end

  local ua = lower(header_string(headers["user-agent"] or headers["User-Agent"]) or "")
  -- An in-app browser is a person, though its app's name is also a crawler
  -- token: the Pinterest app appends "[Pinterest/iOS]" / "[Pinterest/Android]"
  -- (its crawler says Pinterestbot / "Pinterest/0.2"), and a link shared there
  -- opens with no Referer. ua_is_in_app_browser covers the named in-app
  -- tokens 612 already measures apart.
  local in_app = ua_is_in_app_browser(ua) or ua:find("[pinterest/", 1, true) ~= nil
  -- The generic word needs a version slash or the end after "bot"
  -- (SERankingBacklinksBot/1.0, ClaudeBot/1.0): a device name such as
  -- "CUBOT X50" is followed by a space.
  if ua ~= "" and not in_app and (ua_is_declared_crawler(ua) or ua:find("bot/") or ua:find("bot[;%)]") or ua:find("bot$")
                   or has(ua, "crawl") or has(ua, "spider") or has(ua, "indexer")
                   or has(ua, "externalagent") or has(ua, "fetcher")) then
    return "CRAWLER"
  end
  if ref or site == "cross-site" then return "XSITE" end
  -- in_app (the second value): the caller keeps a named in-app browser's
  -- NO_REFERER at logonly (a link in an app's post or ad opens with no
  -- Referer). Besides 612's list, the apps whose posts and ads open a
  -- shop's link in their own browser (530 only), read after the CRAWLER
  -- test so a crawler naming one (Snap's URL preview says "snapchat") keeps
  -- its tag and its 301. A farm can claim one: it is then only logged.
  if not in_app then
    for _, t in ipairs({ "fban/", "fbav/", "fb_iab", "instagram", "linkedinapp", "snapchat", " line/" }) do
      if ua:find(t, 1, true) then in_app = true; break end
    end
  end
  return "NO_REFERER", in_app
end


