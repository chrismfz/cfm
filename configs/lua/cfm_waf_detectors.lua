-- /var/lib/cfm/lua/cfm_waf_detectors.lua (CFM-managed canonical location)
--
-- The detect_* functions and a handful of detector-scoped helpers.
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
      is_known_legit_php_upload_endpoint, score_obfuscation_blob,
      normalize,
      strip_host_port, body_budget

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
  normalize                          = u.normalize
  strip_host_port                    = u.strip_host_port
  body_budget                        = u.body_budget
end

-- ─────────────────────────────────────────────────────────────────────────────
-- BLOCK-CLASS DETECTORS
-- ─────────────────────────────────────────────────────────────────────────────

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

-- ── PHP request-field reader (501, 333's gate, log-cfm.lua; uploads' file parts) ──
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

-- A Magento SOAP call: a …/soap[/<store>] path (its SOAP front name, which can sit in a
-- subdirectory; the controller handles the body whatever follows the store) whose query names
-- its `services` (every SOAP client sends them there), as PHP reads the query. A shop's own
-- page can be called soap, but Magento refuses a SOAP call without them. cfm.lua reads such a
-- body whatever its Content-Type, as SoapServer does, so that the engine has it for rules 10027
-- and 10028.
local MAGENTO_SOAP_WANT = { services = true }
function _M.magento_soap_call(uri, args)
  if not args or args == "" or not uri or not uri:find("[Ss][Oo][Aa][Pp]") then return false end
  local p = lower(uri):gsub("/+", "/")
  if not (p:find("/soap/?$") or p:find("/soap/", 1, true)) then return false end
  local f = _M.php_request_fields("get", args, "", nil, MAGENTO_SOAP_WANT)
  return f.services ~= nil and #f.services > 0
end

-- Whether a body is read as text by 601 / 404: decided by the MEDIA
-- TYPE, as PHP picks its POST reader (php_media_type), never by a substring
-- of the whole line. `application/x-www-form-urlencoded; x=multipart/form-data`
-- fills $_POST, and the substring test skipped it as multipart. Takes a raw
-- Content-Type or a media type (php_media_type is idempotent on one); 601
-- passes php_content_type(headers), every Content-Type line joined as Apache
-- hands them to PHP. (No wrapper local: the chunk is at Lua's
-- 200-local limit.)
-- The upload rules' `has(ct, "multipart/form-data")` gates stay substring
-- tests on purpose: they over-read (a body PHP reads as text is still
-- scanned), and every body PHP reads as multipart starts with that type.
local function is_textual_body_content_type(content_type)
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

-- ─────────────────────────────────────────────────────────────────────────────
-- CHALLENGE-CLASS DETECTORS
-- ─────────────────────────────────────────────────────────────────────────────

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
-- waf_body_max_len as cfm.lua reads it (cfm_cfg.lua).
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

-- A PHP serialized OBJECT marker: O:<N>:"…" (object) or C:<N>:"…" (custom
-- object). Deliberately NOT a:<N>:{ (arrays) — those are common and benign.
-- Same digit-length anchoring as rule 306 (avoids the `<o:p>` /
-- CCL-search FPs). `s` is expected already lowercased.
-- Each marker is found with a plain find and checked by an anchored match
-- there: the same answer as four unanchored pattern scans, which cost ~0.6 ms
-- on a 32 KB body.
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

-- What rules 329 and 333 look for: a PHP serialized object, as it is or in base64. The rules
-- are cfm-edge's engine's (edge-native/0011-waf-query-body-rules); here only
-- is_wp_all_import_upload below asks it, of what stands outside an uploaded file.
-- `nab`: the args and the body, normalized; `args` and `body` as they came, for the
-- case-sensitive base64 scan.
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
-- 402) and POLYGLOT_DEEP_* (rule 432, since removed) on innocent e-shop image uploads.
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
-- (a legitimate binary file never contains `<?php`).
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
-- Catches JS/PHP payload delivery that bypasses rule 304 by using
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
        -- rule 402 reads it): three bytes, a stray 3C 3F 3D turns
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
-- Backdoor / obfuscation family (rules 431, 434, 436-439)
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

-- For a waf_parity line of 401, 403 to 405, 412, 414, 417 or 439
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
  [417] = true, [437] = true, [438] = true,
}
end)()

return _M
