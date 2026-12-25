-- Tests for sslcollector.lua's phase-3a comparison with cfm-edge's native
-- certificate store (cfm_certs_lookup_v1, cfm-edge ROADMAP §4).
--
-- The native lookup is a C function exported by cfm-edge; plain LuaJIT has no
-- such symbol, so the module must load and serve without it, and the tests
-- inject a Lua stand-in with the same contract (writes into the buffer, fills
-- the answer struct, returns the result code). Pinned here:
--   * without the symbol: nothing asked, set_cert serves as before;
--   * one handshake in NATIVE_SAMPLE is compared, after set_cert served;
--   * the same pair (name and cert_pem digest) agrees; another name, another
--     PEM, or a miss on one side disagrees, on a rate-limited WARN line with
--     a sanitised SNI;
--   * a different version, a merged native blob, or a worker whose last
--     ingest was not clean is skipped, never a disagreement;
--   * busy / empty / short are counted, a short buffer grows once;
--   * -1 (no drop-in) and an error stop this worker asking, never the serve;
--   * the RAW SNI is passed (the native side normalises it once);
--   * ingest takes the digest once per distinct cert_pem;
--   * with resty.core's md5 (every cfm-edge), the key is compared too, by a
--     digest taken from the buffer, and the buffer is zeroed after each call;
--   * a pair the last ingest could not take skips only the names it can
--     reach, not the whole worker.
-- What this does not cover: the real FFI call (the cdef, a Lua string as
-- const char*, the C side's normalisation). The stand-in normalises as the Lua
-- does; the C side's parity is cfm-edge's (cfm_certs index.rs tests,
-- Test::Nginx 24-27), and the real call is exercised by cfm-edge's cfm-conf
-- with this module and on the canaries.

-- ── Mocks ────────────────────────────────────────────────────────────────────
local sslmock
sslmock = {
  _sni = "",
  server_name = function() return sslmock._sni end,
  -- "BAD..." does not parse (store_pair's failure branch)
  parse_pem_cert = function(p)
    if p:sub(1, 3) == "BAD" then return nil, "bad pem" end
    return { pem = p }
  end,
  parse_pem_priv_key = function(p) return { pem = p } end,
  clear_certs = function() return true end,
  set_cert = function(c) sslmock._served = c and c.pem; return true end,
  set_priv_key = function() return true end,
}
package.loaded["ngx.ssl"] = sslmock
package.loaded["resty.http"] = { new = function()
  return { set_timeout = function() end, connect = function() return nil, "refused" end, close = function() end }
end }
package.loaded["cjson.safe"] = { encode = function() return "{}" end, decode = function() return nil end }

local dict_data = {}
local dict = {
  get = function(_, k) return dict_data[k] end,
  set = function(_, k, v) dict_data[k] = v; return true end,
  add = function(_, k, v)
    if dict_data[k] ~= nil then return false, "exists" end
    dict_data[k] = v; return true
  end,
  delete = function(_, k) dict_data[k] = nil end,
}

local lines = { [1] = {}, [2] = {}, [3] = {} }
local md5_calls = 0
local _now = 1000
_G.ngx = {
  shared = { sslcache = dict },
  log = function(lvl, ...)
    if lines[lvl] then lines[lvl][#lines[lvl] + 1] = table.concat({ ... }) end
  end,
  now = function() return _now end,
  time = function() return _now end,
  -- a stand-in digest: equal for equal input, and countable
  -- 32 characters, as ngx.md5's hex (the key's digest is copied from a C
  -- buffer of 32)
  md5 = function(s) md5_calls = md5_calls + 1; return string.format("%08x%020d%4s", #s, #s, s:sub(-4)) end,
  WARN = 1, ERR = 2, INFO = 3, DEBUG = 4, NOTICE = 5,
  timer = { at = function() return true end, every = function() return true end },
  worker = { id = function() return 0 end, count = function() return 1 end, pid = function() return 1 end, exiting = function() return false end },
  config = { subsystem = "http" },
  re = { match = function() return nil end },
}

local _real_loadfile = loadfile
_G.loadfile = function(path)
  if path == "/var/lib/cfm/lua/cfm_token.lua" then
    return function() return string.rep("a", 48) end
  end
  return _real_loadfile(path)
end
package.path = "configs/lua/?.lua;" .. package.path
local M = require("sslcollector")
_G.loadfile = _real_loadfile

local fails = 0
local function check(cond, msg)
  if cond then return end
  fails = fails + 1
  io.stderr:write("FAIL: " .. msg .. "\n")
end

local function find_upvalue(fn, want, seen)
  seen = seen or {}
  if seen[fn] then return nil end
  seen[fn] = true
  local i = 1
  while true do
    local name, val = debug.getupvalue(fn, i)
    if not name then return nil end
    if name == want then return val end
    if type(val) == "function" then
      local r = find_upvalue(val, want, seen)
      if r then return r end
    end
    i = i + 1
  end
end

local ffi = require("ffi")
local nat = find_upvalue(M.set_cert, "_native")
local ingest = find_upvalue(M.start_background, "ingest_dumpall")
local SAMPLE = find_upvalue(M.set_cert, "NATIVE_SAMPLE")
check(nat ~= nil and ingest ~= nil and SAMPLE ~= nil, "found _native, ingest_dumpall, NATIVE_SAMPLE")
if not (nat and ingest and SAMPLE) then os.exit(1) end

-- ── 1. plain LuaJIT: no symbol, nothing asked, the serve unchanged ───────────
check(nat.fn == nil, "no cfm_certs_lookup_v1 in plain LuaJIT: fn is nil")
check(nat.off:find("no cfm_certs_lookup_v1", 1, true) ~= nil, "off says why: " .. tostring(nat.off))

local function payload(ver, complete, exact, wild)
  local e, w = {}, {}
  for _, x in ipairs(exact) do e[#e + 1] = { host = x[1], cert_pem = x[2], key_pem = "K" } end
  for _, x in ipairs(wild or {}) do w[#w + 1] = { suffix = x[1], cert_pem = x[2], key_pem = "K" } end
  return { version = ver, complete = complete, exact = e, wild = w }
end

ingest(payload("v1", true, { { "a.example", "PEM-A" } }), "test")
check(md5_calls == 0, "no native: no digest taken at ingest (got " .. md5_calls .. ")")
sslmock._sni = "a.example"
for _ = 1, SAMPLE do M.set_cert() end
check(sslmock._served == "PEM-A", "no native: served as before")

-- ── a stand-in for cfm_certs_lookup_v1 ───────────────────────────────────────
-- native: name -> { kind, name, cert }; rc_override forces a result code
local native = {}
local nat_ver, nat_flags, rc_override = "v1", 0, nil
local nat_gen = 7
local no_pem_supported = true
local asked = {}
local function stand_in(sni, sni_len, buf, cap, opts, out)
  asked[#asked + 1] = { sni = ffi.string(sni, sni_len), opts = opts, cap = tonumber(cap) }
  out.generation, out.version_len, out.name_len, out.cert_len, out.key_len, out.kind, out.flags = 0, 0, 0, 0, 0, 0, 0
  if rc_override then
    local rc = rc_override
    if rc ~= -4 then return rc end
  end
  if opts == 2 and not no_pem_supported then return -6 end
  out.generation = (opts == 1 and moved_on_fill) and (nat_gen + 1) or nat_gen
  out.flags = nat_flags
  local s = sni
  s = ffi.string(s, sni_len):lower():gsub("^%s+", ""):gsub("%s+$", ""):gsub("%.$", "")
  local hit = native[s]
  if not hit then
    local tmp = s
    while true do
      local dot = tmp:find("%.")
      if not dot then break end
      tmp = tmp:sub(dot + 1)
      if tmp:find("%.") and native["*." .. tmp] then hit = native["*." .. tmp]; break end
    end
  end
  local parts = { nat_ver, hit and hit.name or "",
                  (opts ~= 2 and hit) and hit.cert or "",
                  (opts == 1 and hit) and (hit.key or "K") or "" }
  local need = #parts[1] + #parts[2] + #parts[3] + #parts[4]
  out.version_len, out.name_len, out.cert_len, out.key_len = #parts[1], #parts[2], #parts[3], #parts[4]
  out.kind = hit and hit.kind or 0
  if need > tonumber(cap) or rc_override == -4 or (short_always and opts == 1) then
    rc_override = nil
    return -4
  end
  local at = 0
  for _, p in ipairs(parts) do
    ffi.copy(buf + at, p, #p)
    at = at + #p
  end
  return hit and 1 or 0
end

local function enable()
  nat.fn = stand_in
  nat.off = ""
  nat.ffi = ffi
  pcall(ffi.cdef, [[
    typedef struct { uint64_t generation; uint32_t version_len, name_len,
                     cert_len, key_len, kind, flags; } cfm_certs_answer_v1_t;
  ]])
  nat.out = ffi.new("cfm_certs_answer_v1_t")
  nat.cap = 64
  nat.buf = ffi.new("unsigned char[?]", 64)
  for k in pairs(nat.st) do nat.st[k] = 0 end
  nat.n, nat.log_at, nat.log_suppressed, nat.sum_at = 0, 0, 0, 0
end

-- serve `sni` exactly one sample's worth of times (the last one is compared)
local function sample(sni)
  sslmock._sni = sni
  local before = #asked
  for _ = 1, SAMPLE do M.set_cert() end
  return #asked - before
end

-- ── 2. ingest takes the digest once per distinct cert_pem ────────────────────
enable()
md5_calls = 0
ingest(payload("v1", true,
  { { "a.example", "PEM-A" }, { "www.a.example", "PEM-A" }, { "b.example", "PEM-B" } },
  { { "c.example", "PEM-C" } }), "test")
check(md5_calls == 3, "three distinct PEMs, three digests (got " .. md5_calls .. ")")
native["a.example"] = { kind = 1, name = "a.example", cert = "PEM-A" }
native["www.a.example"] = { kind = 1, name = "www.a.example", cert = "PEM-A" }
native["b.example"] = { kind = 1, name = "b.example", cert = "PEM-B" }
native["*.c.example"] = { kind = 2, name = "c.example", cert = "PEM-C" }

-- ── 3. the sample: one in NATIVE_SAMPLE, raw SNI, opts 0, after the serve ────
check(sample("a.example") == 1, "one lookup per NATIVE_SAMPLE handshakes")
check(sslmock._served == "PEM-A", "served by the Lua store")
check(nat.st.agree == 1 and nat.st.disagree == 0, "same name and PEM: agree")
check(asked[#asked].opts == 0, "no key asked (opts 0)")
sample(" WWW.A.example. ")
check(asked[#asked].sni == " WWW.A.example. ", "the RAW SNI is passed: " .. asked[#asked].sni)
check(nat.st.agree == 2, "normalised on the native side: agree")
sample("x.c.example")
check(nat.st.agree == 3, "wildcard on both sides: agree")
sample("nope.example")
check(nat.st.agree == 4, "a miss on both sides: agree")

-- ── 4. disagreements, rate-limited, sanitised ────────────────────────────────
lines[1] = {}
native["b.example"] = { kind = 1, name = "b.example", cert = "PEM-OTHER" }
sample("b.example")
check(nat.st.disagree == 1, "another PEM for the same name: disagree")
local warn = lines[1][#lines[1]] or ""
check(warn:find("native disagrees sni=b.example", 1, true) ~= nil, "a disagreement line: " .. warn)
native["b.example"] = nil
sample("b.example")
check(nat.st.disagree == 2, "a miss on the native side only: disagree")
check(#lines[1] == 1, "the second disagreement within a minute is not written (got " .. #lines[1] .. ")")
_now = _now + 61
-- a hostile SNI (a newline to forge a log line) that the native side
-- answers and the Lua does not: the disagreement line must stay one line
native["evil\nforged line"] = { kind = 1, name = "evil\nforged line", cert = "PEM-X" }
sample("evil\nforged line")
check(nat.st.disagree == 3, "a hit on the native side only: disagree")
local last = lines[1][#lines[1]] or ""
check(last:find("(2 since last line)", 1, true) ~= nil, "the line carries what it held back: " .. last)
check(not last:find("\n", 1, true), "no newline on a disagreement line: " .. last)
check(last:find("lua=miss/-", 1, true) ~= nil and last:find("native=e:evil?forged?line/", 1, true) ~= nil,
  "the entry's prefix kept, its name sanitised: " .. last)
check(last:find(" gen=7 ", 1, true) ~= nil, "the generation as an integer: " .. last)
native["evil\nforged line"] = nil
-- a junk SNI neither store has: a miss on both sides agrees
local agree_junk = nat.st.agree
sample("x\njunk.example")
check(nat.st.agree == agree_junk + 1, "a miss on both sides for a junk SNI agrees")
native["b.example"] = { kind = 1, name = "b.example", cert = "PEM-B" }

-- ── 5. skipped, never a disagreement ─────────────────────────────────────────
native["x.example"] = { kind = 1, name = "x.example", cert = "PEM-X" }
local dis = nat.st.disagree
nat_ver = "v0"
sample("x.example")
check(nat.st.disagree == dis and nat.st.skipped == 1, "another version: skipped")
nat_ver = "v1"
nat_flags = 1
sample("x.example")
check(nat.st.disagree == dis and nat.st.skipped == 2, "a merged native blob: skipped")
nat_flags = 2
sample("x.example")
check(nat.st.disagree == dis and nat.st.skipped == 3, "any other native flag (a later cfm-edge's): skipped")
nat_flags = 0
ingest(payload("v1", false, { { "a.example", "PEM-A" } }), "test") -- incomplete: a merge
sample("x.example")
check(nat.st.disagree == dis and nat.st.skipped == 4, "a worker whose last ingest merged: skipped")
ingest(payload("v1", true,
  { { "a.example", "PEM-A" }, { "www.a.example", "PEM-A" }, { "b.example", "PEM-B" } },
  { { "c.example", "PEM-C" } }), "test")
native["x.example"] = nil
sample("a.example")
check(nat.st.agree >= 5, "a clean ingest compares again")

-- ── 6. not asked: busy / empty / short (grown once), bad ─────────────────────
rc_override = -2; sample("a.example"); rc_override = nil
check(nat.st.busy == 1, "busy counted")
rc_override = -3; sample("a.example"); rc_override = nil
check(nat.st.empty == 1, "empty counted")
rc_override = -5; sample("a.example"); rc_override = nil
check(nat.st.bad == 1, "a damaged blob counted as bad")
native["long.example"] = { kind = 1, name = "long.example", cert = string.rep("P", 200) }
ingest(payload("v1", true,
  { { "a.example", "PEM-A" }, { "www.a.example", "PEM-A" }, { "b.example", "PEM-B" },
    { "long.example", string.rep("P", 200) } }, { { "c.example", "PEM-C" } }), "test")
local before_cap = nat.cap
local agree_before = nat.st.agree
sample("long.example")
check(nat.cap > before_cap, "a short buffer grew (" .. before_cap .. " -> " .. nat.cap .. ")")
check(nat.st.short == 0, "and the retry answered")
check(nat.st.agree == agree_before + 1, "and the long PEM compared equal")

-- ── 7. -1 and an error stop asking, never the serve ──────────────────────────
rc_override = -1
sample("a.example")
rc_override = nil
check(nat.fn == nil and nat.off:find("not configured", 1, true) ~= nil, "-1: this worker stops asking")
local n_asked = #asked
sample("a.example")
check(#asked == n_asked, "and asks nothing more")
check(sslmock._served == "PEM-A", "still served by the Lua store")

enable()
ingest(payload("v1", true, { { "a.example", "PEM-A" } }), "test")
nat.fn = function() error("boom") end
lines[2] = {}
sslmock._served = nil
sample("a.example")
check(sslmock._served == "PEM-A", "an error in the comparison: the serve stands")
check(nat.fn == nil, "an error: this worker stops asking")
check((lines[2][1] or ""):find("native compare off after an error", 1, true) ~= nil, "said at error: " .. tostring(lines[2][1]))

-- ── 8. the summary line, every NATIVE_SUMMARY_SECS ───────────────────────────
enable()
-- at least as many names as the last payload taken (4): no shrink hold
ingest(payload("v1", true,
  { { "a.example", "PEM-A" }, { "www.a.example", "PEM-A" }, { "b.example", "PEM-B" },
    { "long.example", string.rep("P", 200) } }, { { "c.example", "PEM-C" } }), "test")
native["a.example"] = { kind = 1, name = "a.example", cert = "PEM-A" }
lines[1] = {}
sample("a.example")
_now = _now + 601
sample("a.example")
local sum
for _, l in ipairs(lines[1]) do if l:find("native compare: compared=", 1, true) then sum = l end end
check(sum ~= nil and sum:find("agree=2", 1, true) ~= nil, "a summary line after 10 min: " .. tostring(sum))

-- ── 9. the key, by its digest; the buffer zeroed after each call ────────────
enable()
nat.md5_out = ffi.new("unsigned char[32]")
local md5_from_buf = 0
nat.md5 = function(src, len, dst)
  md5_from_buf = md5_from_buf + 1
  ffi.copy(dst, ngx.md5(ffi.string(src, len)), 32)
end
md5_calls = 0
ingest(payload("v1", true,
  { { "a.example", "PEM-A" }, { "www.a.example", "PEM-A" }, { "b.example", "PEM-B" },
    { "long.example", string.rep("P", 200) } }, { { "c.example", "PEM-C" } }), "test")
check(md5_calls == 5, "four distinct PEMs and one distinct key: five digests (got " .. md5_calls .. ")")
native["a.example"] = { kind = 1, name = "a.example", cert = "PEM-A" }
sample("a.example")
check(asked[#asked].opts == 1, "the key asked (opts 1)")
check(nat.st.agree == 1 and nat.st.disagree == 0, "the same key: agree")
check(md5_from_buf == 1, "the key's digest taken from the buffer")
local zero = true
for i = 0, nat.cap - 1 do if nat.buf[i] ~= 0 then zero = false; break end end
check(zero, "the buffer is zeroed after the call")
lines[1] = {}
_now = _now + 61
native["a.example"] = { kind = 1, name = "a.example", cert = "PEM-A", key = "K-OTHER" }
sample("a.example")
check(nat.st.disagree == 1, "another key for the same certificate: disagree")
check((lines[1][#lines[1]] or ""):find(" key=differs ", 1, true) ~= nil, "said: " .. tostring(lines[1][#lines[1]]))
native["a.example"] = { kind = 1, name = "a.example", cert = "PEM-A" }
-- a short buffer grows: the old one, which held a key, is zeroed first
native["long.example"] = { kind = 1, name = "long.example", cert = string.rep("P", 200) }
local old_buf, old_cap = nat.buf, nat.cap
for i = 0, old_cap - 1 do old_buf[i] = 0x41 end
sample("long.example")
check(nat.cap > old_cap, "the buffer grew")
local old_zero = true
for i = 0, old_cap - 1 do if old_buf[i] ~= 0 then old_zero = false; break end end
check(old_zero, "the old buffer is zeroed before it is replaced")

-- ── 10. a pair the ingest could not take skips only the names it reaches ─────
enable()
nat.md5, nat.md5_out = nil, nil
ingest(payload("v1", true,
  { { "a.example", "PEM-A" }, { "www.a.example", "PEM-A" }, { "b.example", "PEM-B" },
    { "long.example", string.rep("P", 200) }, { "bad.example", nil },
    { "noparse.example", "BAD-PEM" } },
  { { "c.example", "PEM-C" }, { "w.example", nil } }), "test")
sample("a.example")
check(nat.st.agree == 1 and nat.st.skipped == 0, "a name the failure does not reach: compared")
sample("bad.example")
check(nat.st.skipped == 1, "the exact name that failed: skipped")
sample("x.w.example")
check(nat.st.skipped == 2, "a name under a wildcard that failed: skipped")
sample("x.c.example")
check(nat.st.agree == 2 and nat.st.skipped == 2, "a name under a wildcard that was taken: compared")
sample("noparse.example")
check(nat.st.skipped == 3, "a pair that did not parse: skipped")

-- ── 11. 3b: the stand-ins for the switch, the parsers and the clock ──────────
local b3st = find_upvalue(M.set_cert, "_b3st")
check(b3st ~= nil, "found _b3st")
local reg, reg_n, freed = {}, 0, 0
local function pobj(p, len)
  reg_n = reg_n + 1
  reg[reg_n] = ffi.string(p, len)
  return ffi.cast("void *", reg_n)
end
local function pem_of(c)
  if type(c) == "table" then return c.pem end
  return reg[tonumber(ffi.cast("intptr_t", c))]
end
sslmock.set_cert = function(c) sslmock._served = pem_of(c); sslmock._served_type = type(c); return true end
local key_fail = false
sslmock.set_priv_key = function(k)
  sslmock._key = pem_of(k)
  if key_fail then return nil, "key does not match" end
  return true
end
local serve_val = 0
pcert_fail = false
freed_ids, free_twice = freed_ids or {}, free_twice or false
moved_on_fill = false  -- global: the stand-in above reads it
short_always = false   -- global for the same reason: a SHORT on every fill
local function enable3b()
  enable()
  nat.md5_out = ffi.new("unsigned char[32]")
  nat.md5 = function(src, len, dst) ffi.copy(dst, ngx.md5(ffi.string(src, len)), 32) end
  local clk = 0
  nat.now_us = function() clk = clk + 7; return clk end
  nat.errp = ffi.new("char *[1]")
  nat.cache_max = 4096
  nat.b3 = {
    serve = function() return serve_val end,
    pcert = function(p, len) if pcert_fail then return nil end return pobj(p, len) end,
    pkey = function(p, len) return pobj(p, len) end,
    fcert = function(c) freed = freed + 1; free_twice = free_twice or freed_ids[tostring(c)]; freed_ids[tostring(c)] = true end,
    fkey = function(k) freed = freed + 1; free_twice = free_twice or freed_ids[tostring(k)]; freed_ids[tostring(k)] = true end,
  }
  nat.serve = nil
  nat.shadow_off = nil
  nat.serve_off = nil
  b3st.us_native, b3st.us_lua = {}, {}
  for k in pairs(b3st.why) do b3st.why[k] = nil end
  for k in pairs(b3st.shadow) do b3st.shadow[k] = nil end
  b3st.served_native, b3st.served_lua, b3st.set_fail = 0, 0, 0
end
local P5 = { { "a.example", "PEM-A" }, { "www.a.example", "PEM-A" }, { "b.example", "PEM-B" },
             { "long.example", string.rep("P", 200) } }
native = {}
native["a.example"] = { kind = 1, name = "a.example", cert = "PEM-A" }
native["www.a.example"] = { kind = 1, name = "www.a.example", cert = "PEM-A" }
native["b.example"] = { kind = 1, name = "b.example", cert = "PEM-B" }
native["*.c.example"] = { kind = 2, name = "c.example", cert = "PEM-C" }

-- ── 12. 3b off: the shadow on the 3a sample, never a set from it ─────────────
enable3b()
serve_val = 0
ingest(payload("v1", true, P5, { { "c.example", "PEM-C" } }), "test")
sslmock._served = nil
sample("a.example")
check(b3st.shadow.ok == 1, "the shadow built the native objects: " .. tostring(b3st.shadow.ok))
check(sslmock._served == "PEM-A" and sslmock._served_type == "table",
  "served by the Lua's own objects (a table, not a native cdata): " .. tostring(sslmock._served_type))
check(nat.serve == false, "the switch read once: off")
check(asked[#asked].opts == 1 and asked[#asked - 1].opts == 2,
  "the shadow asked without the PEMs, then filled with the key")
sample("x.c.example")
check(b3st.shadow.ok == 2, "a wildcard in the shadow too")
local zero = true
for i = 0, nat.cap - 1 do if nat.buf[i] ~= 0 then zero = false; break end end
check(zero, "the buffer is zeroed after the shadow")

-- ── 13. 3b on: served natively, only what the Lua would serve ────────────────
enable3b()
serve_val = 1
ingest(payload("v1", true, P5, { { "c.example", "PEM-C" } }), "test")
sslmock._sni = "a.example"
M.set_cert()
check(nat.serve == true, "the switch read once: on")
check(b3st.served_native == 1 and sslmock._served == "PEM-A" and sslmock._key == "K",
  "served natively: the same certificate and key (" .. tostring(sslmock._served) .. ")")
local asked_before = #asked
M.set_cert()
check(#asked == asked_before + 1 and asked[#asked].opts == 2, "a cache hit asks once, without the PEMs")
check(b3st.served_native == 2, "served natively again from the cache")
sslmock._sni = "www.a.example"
local objs_before = reg_n
M.set_cert()
check(b3st.served_native == 3 and reg_n == objs_before, "another name of the same pair: no new parse")
-- the native pair differs from the Lua's: the Lua serves (decision 2)
native["b.example"] = { kind = 1, name = "b.example", cert = "PEM-OTHER" }
sslmock._sni = "b.example"
lines[1] = {}
nat.log_at = 0
M.set_cert()
check(sslmock._served == "PEM-B" and b3st.why.disagree == 1, "a different native pair: the Lua's served")
check(#lines[1] == 1 and lines[1][1]:find("native disagrees sni=b.example", 1, true) ~= nil,
  "and a line says so at once, not one handshake in 64 (got " .. #lines[1] .. ")")
do
  local compared = nat.st.compared
  M.set_cert()
  check(b3st.why.disagree == 2 and #lines[1] == 1 and nat.st.compared == compared,
    "within a minute of that line: counted, not compared again")
  b3st.why.disagree = 1
end
native["b.example"] = { kind = 1, name = "b.example", cert = "PEM-B" }
-- a Lua miss: never asked to serve
sslmock._sni = "nope.example"
asked_before = #asked
M.set_cert()
check(#asked <= asked_before + 1, "a Lua miss: the native store is not asked to serve")
-- another version on the native side: the Lua serves
nat_ver = "v0"
sslmock._sni = "a.example"
M.set_cert()
check(b3st.why.version == 1 and sslmock._served == "PEM-A", "another version: the Lua serves")
nat_ver = "v1"
-- flags: the Lua serves
nat_flags = 2
M.set_cert()
check(b3st.why.flags == 1, "a flag: the Lua serves")
nat_flags = 0
-- busy: the Lua serves
rc_override = -2
M.set_cert()
rc_override = nil
check(b3st.why.busy == 1 and sslmock._served == "PEM-A", "busy: the Lua serves")
-- a new generation: the cache is dropped and rebuilt
local gen_before = reg_n
nat_gen = 8
M.set_cert()
check(reg_n > gen_before and b3st.served_native >= 4, "a new generation: parsed again, served natively")
nat_gen = 7
-- a cfm-edge without opts 2: the Lua serves
no_pem_supported = false
M.set_cert()
check(b3st.why.args == 1, "no opts 2 (an older cfm-edge): the Lua serves")
no_pem_supported = true

-- ── 14. a set that fails after the clear: the Lua's pair, serving off ────────
key_fail = true
local cleared = 0
local real_clear = sslmock.clear_certs
sslmock.clear_certs = function() cleared = cleared + 1; return true end
sslmock._served = nil
M.set_cert()
key_fail = false
sslmock.clear_certs = real_clear
check(b3st.set_fail == 1, "set_fail counted")
check(cleared == 2, "cleared again before the Lua's pair (" .. cleared .. ")")
check(sslmock._served == "PEM-A", "the Lua's certificate served in the same handshake")
check(nat.serve == false, "native serving off in this worker after a failed set")

-- ── 15. an error in the native path: the Lua serves, serving off ─────────────
enable3b()
serve_val = 1
ingest(payload("v1", true, P5, { { "c.example", "PEM-C" } }), "test")
nat.fn = function() error("boom") end
sslmock._sni = "a.example"
sslmock._served = nil
M.set_cert()
check(sslmock._served == "PEM-A", "an error: the Lua's pair served")
check(nat.serve == false and b3st.why.error == 1, "an error: native serving off in this worker")

-- ── 16. the summary line carries 3b ──────────────────────────────────────────
enable3b()
serve_val = 1
nat.fn = stand_in
ingest(payload("v1", true, P5, { { "c.example", "PEM-C" } }), "test")
lines[1] = {}
sample("a.example")
_now = _now + 601
sample("a.example")
local sum3
for _, l in ipairs(lines[1]) do if l:find("native compare: compared=", 1, true) then sum3 = l end end
check(sum3 ~= nil and sum3:find(" | 3b serve=on native=", 1, true) ~= nil,
  "the summary carries 3b: " .. tostring(sum3))
local p50, p99 = (sum3 or ""):match(" us_native=(%d+)/(%d+)")
check(p50 and tonumber(p50) > 0 and tonumber(p99) >= tonumber(p50),
  "native µs p50/p99 from the clock: " .. tostring(p50) .. "/" .. tostring(p99))

-- ── 17. the paths each review mutation survived before ───────────────────────
-- each case on a new native generation: within one generation the cache
-- rightly keeps what it parsed (a changed pair always comes as a new one)
local function fresh(ver)
  nat_gen = nat_gen + 1
  enable3b()
  serve_val = 1
  ingest(payload(ver or "v1", true, P5, { { "c.example", "PEM-C" } }), "test")
  nat_ver = ver or "v1"
  sslmock._sni = "a.example"
end
-- decision 2, the key half: the same certificate, another key
fresh()
native["a.example"] = { kind = 1, name = "a.example", cert = "PEM-A", key = "K-OTHER" }
sslmock._served, sslmock._key = nil, nil
M.set_cert()
check(b3st.why.disagree == 1 and sslmock._key ~= "K-OTHER", "another key: the Lua's pair (decision 2, the key)")
native["a.example"] = { kind = 1, name = "a.example", cert = "PEM-A" }
-- the name: the native store matches a wildcard where the Lua has the exact name
-- (the Lua has the exact www.a.example; the native store only the wildcard
-- *.a.example, with the same certificate: a hit there, under another entry)
fresh()
native["www.a.example"] = nil
native["*.a.example"] = { kind = 2, name = "a.example", cert = "PEM-A" }
sslmock._sni = "www.a.example"
M.set_cert()
check(b3st.why.disagree == 1 and b3st.served_native == 0,
  "another entry on the native side (its wildcard, the Lua's exact name): the Lua serves")
native["*.a.example"] = nil
native["www.a.example"] = { kind = 1, name = "www.a.example", cert = "PEM-A" }
-- the cap: one object, a second pair is refused, the first still served
fresh()
nat.cache_max = 1
M.set_cert()
sslmock._sni = "b.example"
M.set_cert()
check(b3st.why.cap == 1 and sslmock._served == "PEM-B", "over the cap: the Lua serves")
sslmock._sni = "www.a.example"
M.set_cert()
check(b3st.served_native == 2, "another name of a cached pair is not refused by the cap")
-- the name over the cap is remembered: one ask without PEMs, no fill
sslmock._sni = "b.example"
local asked_cap, md5_cap = #asked, md5_calls
M.set_cert()
check(b3st.why.cap == 2 and #asked == asked_cap + 1 and asked[#asked].opts == 2 and md5_calls == md5_cap,
  "a name over the cap is remembered: one ask without PEMs, no fill nor digest")
-- the fill moved: the generation changed between the two asks
fresh()
moved_on_fill = true
M.set_cert()
moved_on_fill = false
check(b3st.why.moved == 1 and sslmock._served == "PEM-A", "the generation moved during the fill: the Lua serves")
-- a version change on this worker's side drops the cache
fresh()
M.set_cert()
local before = reg_n
ingest(payload("v2", true, P5, { { "c.example", "PEM-C" } }), "test")
nat_ver = "v2"
M.set_cert()
check(reg_n > before and b3st.served_native == 2, "a new version: the cache dropped, parsed again")
nat_ver = "v1"
-- dropped objects are freed in a timer
fresh()
M.set_cert()
local real_timer = ngx.timer.at
local ran = 0
ngx.timer.at = function(_, f) ran = ran + 1; f(false); return true end
-- what earlier cases dropped is finalised now, not inside the count (the
-- timer steps the GC, and those finalizers count in freed too)
collectgarbage()
collectgarbage()
freed = 0
nat_gen = nat_gen + 1
M.set_cert()
ngx.timer.at = real_timer
check(ran == 1 and freed == 2, "the old generation's objects freed in a timer (" .. ran .. ", " .. freed .. ")")
collectgarbage("collect")
collectgarbage("collect")
check(not free_twice, "and their finalizers removed first: no object freed twice, at GC either")
-- an unclean name: never served natively
fresh()
ingest(payload("v1", true, { { "a.example", "PEM-A" }, { "www.a.example", "PEM-A" },
  { "b.example", "PEM-B" }, { "long.example", string.rep("P", 200) }, { "bad.example", "BAD" } },
  { { "c.example", "PEM-C" } }), "test")
native["bad.example"] = { kind = 1, name = "bad.example", cert = "BAD" }
sslmock._sni = "a.example"
M.set_cert()
check(b3st.served_native == 1, "a clean name still served natively next to an unclean one")
-- a name this worker kept an old pair for (its new one did not parse):
-- unclean, never served natively (decision 2 would also refuse it; unclean
-- is said first)
fresh()
ingest(payload("v1b", true, { { "a.example", "BAD-NEW" }, { "www.a.example", "PEM-A" },
  { "b.example", "PEM-B" }, { "long.example", string.rep("P", 200) } },
  { { "c.example", "PEM-C" } }), "test")
nat_ver = "v1b"
native["a.example"] = { kind = 1, name = "a.example", cert = "BAD-NEW" }
sslmock._sni = "a.example"
M.set_cert()
check(b3st.why.unclean == 1 and b3st.served_native == 0, "a kept (unclean) name: the Lua serves, said unclean")
native["a.example"] = { kind = 1, name = "a.example", cert = "PEM-A" }
nat_ver = "v1"
-- a merged (not replaced) store: never served natively
fresh()
ingest(payload("v1", false, P5, { { "c.example", "PEM-C" } }), "test")
sslmock._sni = "a.example"
M.set_cert()
check(b3st.why.unclean == 1 and b3st.served_native == 0, "a merged store: the Lua serves")
-- the same pair under another entry (an exact name where the Lua matched a
-- wildcard): decision 2 is the same ENTRY too
fresh()
native["x.c.example"] = { kind = 1, name = "x.c.example", cert = "PEM-C" }
sslmock._sni = "x.c.example"
M.set_cert()
native["x.c.example"] = nil
check(b3st.why.disagree == 1 and b3st.served_native == 0, "the same pair under another entry: the Lua serves")
-- a native pair that does not parse: the Lua serves, and it is not parsed again
fresh()
pcert_fail = true
M.set_cert()
local asked_n = #asked
M.set_cert()
pcert_fail = false
check(b3st.why.parse == 2 and #asked == asked_n + 1 and asked[#asked].opts == 2,
  "a pair that does not parse: the Lua serves, remembered (one ask without PEMs after)")
-- the fill of a long pair: the short buffer grows, then the buffer is zeroed
fresh()
sslmock._sni = "long.example"
native["long.example"] = { kind = 1, name = "long.example", cert = string.rep("P", 200) }
local cap0 = nat.cap
M.set_cert()
check(nat.cap > cap0 and b3st.served_native == 1, "a fill past the buffer: grown and served natively")
local z = true
for i = 0, nat.cap - 1 do if nat.buf[i] ~= 0 then z = false; break end end
check(z, "the buffer zeroed after a fill in set_cert")
-- a Lua miss: no native ask to serve (no opts 2 for that SNI)
fresh()
sslmock._sni = "only-native.example"
native["only-native.example"] = { kind = 1, name = "only-native.example", cert = "PEM-N" }
asked_n = #asked
M.set_cert()
local served_ask = false
for i = asked_n + 1, #asked do if asked[i].opts == 2 then served_ask = true end end
check(not served_ask and b3st.served_native == 0, "a Lua miss: the native store is not asked to serve")
native["only-native.example"] = nil

-- ── 18. what the focused review's mutations survived ─────────────────────────
-- the clock throws (now_us without its pcall): set_cert serves, no timing
for _, sv in ipairs({ 0, 1 }) do
  fresh()
  serve_val = sv
  nat.now_us = function() error("clock") end
  sslmock._served = nil
  local ok = pcall(M.set_cert)
  check(ok and sslmock._served == "PEM-A", "a clock that throws: set_cert serves (serve=" .. sv .. ")")
  check(#b3st.us_lua == 0 and #b3st.us_native == 0, "a clock that throws: nothing timed")
end
-- us_lua only without a native attempt before it
fresh()
serve_val = 0
M.set_cert()
check(#b3st.us_lua == 1, "switch off: the Lua's handshake timed (" .. #b3st.us_lua .. ")")
fresh()
native["a.example"] = { kind = 1, name = "a.example", cert = "PEM-A", key = "K-OTHER" }
M.set_cert()
native["a.example"] = { kind = 1, name = "a.example", cert = "PEM-A" }
check(b3st.why.disagree == 1 and #b3st.us_lua == 0,
  "a native attempt then the Lua's pair: not in us_lua (" .. #b3st.us_lua .. ")")
-- the summary names a worker that turned serving off itself
local function summary_line()
  lines[1] = {}
  nat.sum_at = _now - 601  -- a window started and over
  nat.n = SAMPLE - 1
  M.set_cert()
  local l
  for _, x in ipairs(lines[1]) do if x:find("native compare: compared=", 1, true) then l = x end end
  return l or ""
end
fresh()
key_fail = true
M.set_cert()
key_fail = false
check(summary_line():find(" | 3b serve=off(set_fail) ", 1, true) ~= nil, "summary: serve=off(set_fail)")
fresh()
nat.fn = function() error("boom") end
M.set_cert()
nat.fn = stand_in
check(summary_line():find(" | 3b serve=off(error) ", 1, true) ~= nil, "summary: serve=off(error)")
-- the set_fail line carries the sanitised SNI, never the raw one
fresh()
key_fail = true
lines[2] = {}
sslmock._sni = " a.example\r\n"
M.set_cert()
key_fail = false
local sf
for _, l in ipairs(lines[2]) do if l:find("native set failed", 1, true) then sf = l end end
check(sf ~= nil and not sf:find("[\r\n ]a%.example") and sf:find("sni=?a.example??", 1, true) ~= nil,
  "the set_fail line: the SNI sanitised: " .. tostring(sf))
sslmock._sni = "a.example"
-- an error in the shadow: the shadow alone stops, its objects released, the
-- summary keeps its 3b part, the 3a comparison goes on
fresh()
serve_val = 0
sample("a.example")
check(b3st.shadow.ok == 1, "the shadow ran once")
local real_timer2 = ngx.timer.at
local ran2 = 0
ngx.timer.at = function(_, f) ran2 = ran2 + 1; f(false); return true end
freed = 0
nat.b3.pcert = function() error("shadow boom") end
sslmock._sni = "b.example"
sample("b.example")
ngx.timer.at = real_timer2
check(b3st.shadow.error == 1 and nat.shadow_off == true and nat.b3 ~= nil,
  "a shadow error: the shadow off, b3 kept")
check(ran2 == 1 and freed == 2, "a shadow error: its objects released (" .. ran2 .. ", " .. freed .. ")")
local cmp = nat.st.compared
sample("a.example")
check(nat.st.compared == cmp + 1 and b3st.shadow.ok == 1, "after a shadow error: 3a compares, the shadow does not run")
local sl = summary_line()
check(sl:find("shadow=error:1", 1, true) ~= nil and sl:find(" | 3b ", 1, true) ~= nil,
  "after a shadow error: the summary keeps 3b with shadow=error: " .. sl)
-- a refused timer (nil, or a throw): the dropped objects are freed by their
-- finalizers at GC, each once, and the handshake still serves
for _, refuse in ipairs({ function() return nil, "too many pending" end,
                          function() error("timer boom") end }) do
  fresh()
  M.set_cert()
  -- earlier sections' dropped objects first, so only this case is counted
  collectgarbage("collect")
  collectgarbage("collect")
  local real_t = ngx.timer.at
  ngx.timer.at = refuse
  freed, freed_ids, free_twice = 0, {}, false
  nat_gen = nat_gen + 1
  sslmock._served = nil
  local ok = pcall(M.set_cert)
  ngx.timer.at = real_t
  check(ok and sslmock._served == "PEM-A" and freed == 0,
    "a refused timer: served, nothing freed in the handshake (" .. freed .. ")")
  collectgarbage("collect")
  collectgarbage("collect")
  check(freed == 2 and not free_twice, "a refused timer: the finalizers free the old objects once (" .. freed .. ")")
end
-- -1 on a 3a sample in a serving worker (the drop-in gone): no more native
fresh()
M.set_cert()
check(b3st.served_native == 1, "served natively before the drop-in went")
rc_override = -1
nat.n = SAMPLE - 1
M.set_cert()
rc_override = nil
local sn = b3st.served_native
sslmock._served = nil
M.set_cert()
check(nat.fn == nil and b3st.served_native == sn and sslmock._served == "PEM-A",
  "-1 on a sample: this worker stops asking the native store, the Lua serves")
-- a pair past NATIVE_BUF_MAX (64 KB): "short", remembered for the cache's
-- life (one ask without PEMs after, no fill), and the Lua's pair served
fresh()
local HUGE = string.rep("H", 70000)
ingest(payload("v1", true, { { "a.example", "PEM-A" }, { "www.a.example", "PEM-A" },
  { "b.example", "PEM-B" }, { "long.example", string.rep("P", 200) }, { "huge.example", HUGE } },
  { { "c.example", "PEM-C" } }), "test")
native["huge.example"] = { kind = 1, name = "huge.example", cert = HUGE }
sslmock._sni = "huge.example"
sslmock._served = nil
M.set_cert()
check(b3st.why.short == 1 and sslmock._served == HUGE and b3st.served_native == 0,
  "a pair past 64 KB: short, the Lua's pair served")
local asked_h = #asked
M.set_cert()
check(b3st.why.short == 2 and #asked == asked_h + 1 and asked[#asked].opts == 2,
  "a pair past 64 KB is remembered: one ask without PEMs after (" .. (#asked - asked_h) .. " asks)")
-- a new generation drops the memory: the fill is tried again
nat_gen = nat_gen + 1
asked_h = #asked
M.set_cert()
check(b3st.why.short == 3 and #asked > asked_h + 1, "a new generation tries the fill again")
-- a new version of this worker's store drops it too
asked_h = #asked
ingest(payload("v2", true, { { "a.example", "PEM-A" }, { "www.a.example", "PEM-A" },
  { "b.example", "PEM-B" }, { "long.example", string.rep("P", 200) }, { "huge.example", HUGE } },
  { { "c.example", "PEM-C" } }), "test")
nat_ver = "v2"
M.set_cert()
check(b3st.why.short == 4 and #asked > asked_h + 1, "a new version tries the fill again")
nat_ver = "v1"
native["huge.example"] = nil
sslmock._sni = "a.example"
-- a short that is not past 64 KB (the answer changed between the two asks)
-- is not remembered: the next handshake fills again
fresh()
short_always = true
M.set_cert()
asked_h = #asked
M.set_cert()
short_always = false
check(b3st.why.short == 2 and #asked > asked_h + 1,
  "a short under 64 KB is not remembered: filled again (" .. (#asked - asked_h) .. " asks)")
-- the same version re-ingested with the native pair, after a fill that met
-- another pair: the name is not stuck at "moved", the next handshake fills
-- and serves natively (independent review of the 3b memos)
fresh()
native["a.example"] = { kind = 1, name = "a.example", cert = "PEM-A2" }
M.set_cert()
check(b3st.why.disagree == 1 and sslmock._served == "PEM-A", "the native pair differs: the Lua's pair")
ingest(payload("v1", true, { { "a.example", "PEM-A2" }, { "www.a.example", "PEM-A" },
  { "b.example", "PEM-B" }, { "long.example", string.rep("P", 200) } },
  { { "c.example", "PEM-C" } }), "test")
M.set_cert()
M.set_cert()
check(b3st.served_native >= 1 and sslmock._served == "PEM-A2" and b3st.why.refill == 1 and not b3st.why.moved,
  "after the Lua took the same pair at the same version: one refill, then served natively ("
    .. tostring(b3st.why.refill) .. ", moved " .. tostring(b3st.why.moved) .. ")")
native["a.example"] = { kind = 1, name = "a.example", cert = "PEM-A" }
-- the reservoir: past 256 a later value replaces a kept one
local keep_us = find_upvalue(M.set_cert, "keep_us")
check(keep_us ~= nil, "found keep_us")
if keep_us then
  local real_random = math.random
  math.random = function() return 1 end
  local t = {}
  for i = 1, 300 do keep_us(t, i) end
  math.random = real_random
  check(#t == 256 and t.n == 300 and t[1] == 300 and t[256] == 256,
    "the reservoir keeps 256 of 300 and replaces past them: #" .. #t .. " n=" .. tostring(t.n) .. " t[1]=" .. tostring(t[1]))
  keep_us(t, nil)
  check(t.n == 300, "keep_us(nil) changes nothing")
end

-- ── native_state: the native store's line for /__ssl_debug ──────────────────
do
  local saved_fn = nat.fn
  nat.fn = nil
  check(M.native_state() == "native=none", "no symbol: native=none, got " .. tostring(M.native_state()))
  enable()
  no_pem_supported, rc_override, short_always, moved_on_fill = true, nil, nil, nil
  nat_ver, nat_gen = "abc123", 12
  local before = #asked
  local s = M.native_state()
  check(s == "native=ok\nnative_version=abc123\nnative_gen=12", "a loaded store: " .. tostring(s))
  local q = asked[before + 1]
  check(q and q.sni == "" and q.opts == 2, "asked with an empty SNI and no PEM")
  check(q and q.cap == 512, "in a buffer of its own (512), not the handshakes'")
  rc_override = -3
  check(M.native_state() == "native=empty", "empty")
  rc_override = -1
  check(M.native_state() == "native=notconf", "not configured")
  rc_override = -2
  check(M.native_state() == "native=busy", "busy")
  rc_override = nil
  nat_ver = "v1 bad\nline"
  check(M.native_state() == "native=ok\nnative_version=-\nnative_gen=12", "a version that is not a token is '-'")
  nat.fn = function() error("boom") end
  check(M.native_state() == "native=error", "a throwing lookup is native=error, never an error")
  -- a worker that stopped comparing (fn cleared) still reports the store
  nat.fn, nat.lookup = nil, stand_in
  check(M.native_state() == "native=ok\nnative_version=-\nnative_gen=12", "fn cleared, lookup kept: still asked")
  nat.lookup = nil
  nat.fn = saved_fn
  nat_ver = "v1"
end

-- ── phase 4a: the native callback answers first, this module what it passes ──
do
  enable()
  nat.b3, nat.md5, nat.md5_out = nil, nil, nil
  nat_ver, nat_flags, rc_override = "v1", 0, nil
  no_pem_supported, short_always, moved_on_fill = true, nil, nil
  -- as many names as the last payload: a smaller one is merged (the shrink
  -- hold), and nothing is compared after a merge
  local names = { { "a.example", "PEM-A" }, { "b.example", "PEM-B" } }
  for i = 1, 10 do names[#names + 1] = { "fill" .. i .. ".example", "PEM-A" } end
  ingest(payload("v1", true, names), "test")
  native["a.example"] = { kind = 1, name = "a.example", cert = "PEM-A" }
  native["b.example"] = { kind = 1, name = "b.example", cert = "PEM-Z" }
  local state = 1
  nat.cb = { state = function() return state end, current = function() return 1 end }

  check(sample("a.example") == SAMPLE, "callback on: every handshake it is passed is compared")
  check(nat.st.agree == SAMPLE, "and they agree")
  sslmock._sni = "nope.example"
  local before = #asked
  M.set_cert()
  check(#asked == before + 1, "a miss is compared too")
  lines[1] = {}
  sslmock._sni = "b.example"
  M.set_cert()
  check(#lines[1] == 1 and lines[1][1]:find("native disagrees sni=b.example", 1, true) ~= nil,
    "one passed handshake that differs writes the line")
  check(sslmock._served == "PEM-B", "and the Lua's pair is served")

  -- a store at another version passes everything too: one comparison per
  -- NATIVE_THIN_SECS until one finds it at this worker's version
  nat_ver = "v0"
  _now = _now + 100
  sslmock._sni = "a.example"
  nat.n = 0
  before = #asked
  for _ = 1, 10 do M.set_cert() end
  check(#asked == before + 1, "another version: compared once (got " .. (#asked - before) .. ")")
  _now = _now + 11
  nat_ver = "v1"
  before = #asked
  for _ = 1, 10 do M.set_cert() end
  check(#asked == before + 10, "11 s later, the version is back: every one again (got " .. (#asked - before) .. ")")

  -- its breaker open passes everything: back to one in NATIVE_SAMPLE
  state = 2
  nat.n = 0
  check(sample("a.example") == 1, "breaker open: sampled again")
  state = 0
  nat.n = 0
  check(sample("a.example") == 1, "callback off: sampled")

  -- the state for /__ssl_debug
  nat_ver, nat_gen = "abc", 3
  for v, w in pairs({ [0] = "off", [1] = "on", [2] = "open" }) do
    state = v
    check(M.native_state() == "native=ok\nnative_version=abc\nnative_gen=3\nnative_callback=" .. w,
      "native_state says " .. w .. ": " .. M.native_state())
  end
  nat_ver, nat_gen = "v1", 7
  rc_override = -3
  check(M.native_state() == "native=empty\nnative_callback=open" or M.native_state():find("^native=empty\nnative_callback="),
    "with no version too")
  rc_override = nil

  -- phase 4c (own=on): its lines, and the second value the endpoint's 503
  -- comes from: only the three answers that mean the store cannot serve
  local own, aside = 0, 0
  nat.own = { state = function() return own end, aside = function() return aside end }
  local s0, u0 = M.native_state()
  check(not s0:find("native_own", 1, true) and u0 == false, "own= off: no line, no 503")
  for v, w in pairs({ [1] = "on", [2] = "breaker", [3] = "empty", [4] = "damaged", [5] = "5", [-1] = "-1" }) do
    own, aside = v, 2
    local s, unfit = M.native_state()
    check(s:find("\nnative_own=" .. w .. "\nnative_aside=2", 1, true) ~= nil, "own " .. v .. ": " .. s)
    check(unfit == (v >= 2 and v <= 4), "own " .. v .. ": unfit=" .. tostring(unfit))
  end
  nat.own.state = function() error("boom") end
  local s1, u1 = M.native_state()
  check(not s1:find("native_own", 1, true) and u1 == false, "an error in asking is no reason for a 503")
  nat.own = nil

  -- a throwing symbol turns itself off, never the serve
  nat.cb.state = function() error("boom") end
  sslmock._sni = "a.example"
  local ok = pcall(M.set_cert)
  check(ok and sslmock._served == "PEM-A" and nat.cb == nil, "a throwing state: served, not asked again")
  check(M.native_state() == "native=ok\nnative_version=v1\nnative_gen=7", "and no callback line")

  -- the summary says the sample and the state
  local summary = find_upvalue(M.set_cert, "native_summary")
  nat.cb = { state = function() return 1 end }
  lines[1] = {}
  summary(_now)
  check(lines[1][1] and lines[1][1]:find(" sample=1/1 callback=on ", 1, true) ~= nil, "summary: " .. tostring(lines[1][1]))
  nat.cb = nil
  lines[1] = {}
  summary(_now)
  check(lines[1][1]:find(" sample=1/" .. SAMPLE .. " callback=off ", 1, true) ~= nil, "summary without it: " .. lines[1][1])
end

-- ── Phase 4b: this worker's store sleeps while the native one answers alone ──
do
  local timers, answer = {}, 1
  local saved_at, saved_every = ngx.timer.at, ngx.timer.every
  local tick  -- the every(1) the sleep runs on
  -- a module of its own for each case: the sleep is a worker's whole life
  local function worker(ask)
    package.loaded["sslcollector"] = nil
    _G.loadfile = function(path)
      if path == "/var/lib/cfm/lua/cfm_token.lua" then
        return function() return string.rep("a", 48) end
      end
      return _real_loadfile(path)
    end
    local M2 = require("sslcollector")
    _G.loadfile = _real_loadfile
    local n = find_upvalue(M2.set_cert, "_native")
    n.ffi = ffi
    if ask then
      n.alone = { ask = ask, counts = function(e, w) e[0], w[0] = 12, 3; return 1 end }
    end
    n.lookup = function(_, _, buf, _, _, out)
      ffi.copy(buf, "held-v7", 7)
      out.version_len, out.generation = 7, 4
      return 0
    end
    timers, tick = {}, nil
    lines[1], lines[2] = {}, {}
    dict_data = {}
    M2.start_background()
    return M2, n
  end
  ngx.timer.at = function(d, fn) timers[#timers + 1] = { d = d, fn = fn }; return true end
  ngx.timer.every = function(d, fn) tick = { d = d, fn = fn }; return true end
  local function fire()
    if #timers == 0 then return tick.fn(false) end
    local t = table.remove(timers, 1)
    t.fn(false)
    return t
  end
  local function started()  -- the poll loop's first timer, and a fetch tried
    return dict_data["meta:last_dumpall_attempt_at"] ~= nil
  end

  -- no symbol, 0, an error, another answer: as ever
  for name, ask in pairs({ off = function() return 0 end, throws = function() error("boom") end, none = false }) do
    local M2 = worker(ask or nil)
    check(#timers == 1 and timers[1].d == 0, name .. ": asked from a timer, not at the process start")
    fire()
    check(started() and #timers == 1, name .. ": the store starts as ever")
    check(not M2.native_state():find("lua_store", 1, true), name .. ": nothing said of a sleep")
  end

  -- asleep: nothing loaded or fetched, asked again every second
  local M2, n2 = worker(function() return answer end)
  fire()
  check(not started(), "asleep: nothing fetched")
  check(#lines[1] == 1 and lines[1][1]:find("alone=on: this worker's store sleeps", 1, true) ~= nil, "it says so")
  for _ = 1, 5 do
    check(#timers == 0 and tick and tick.d == 1, "asked again every second, not by a chain of one-shots")
    fire()
  end
  check(not started() and #lines[1] == 1, "still asleep, nothing more said")
  check(dict_data["meta:ready"] == "1" and dict_data["meta:version"] == "held-v7" and dict_data["meta:last_dumpall_src"] == "native",
    "the status keys are the native store's")
  local e, w = M2.cert_counts()
  check(e == 12 and w == 3, "and so are the counts")
  check(M2.native_state():find("\nlua_store=asleep", 1, true) ~= nil, "native_state: " .. M2.native_state())
  sslmock._sni, sslmock._served = "a.example", nil
  M2.set_cert()
  check(sslmock._served == nil, "a passed handshake: nothing to serve")
  -- a native store that answers nothing leaves the keys alone
  n2.lookup = function() return -2 end
  _now = _now + 11
  dict_data["meta:version"] = "x"
  fire()
  check(dict_data["meta:version"] == "x", "busy: the keys stay")

  -- each reason wakes it, once, and it stays awake
  for code, why in pairs({ [2] = "breaker", [3] = "empty", [4] = "damaged", [5] = "no_slot", [9] = "9", [0] = "off" }) do
    answer = 1
    M2 = worker(function() return answer end)
    fire()
    answer = code
    fire()
    check(started(), why .. ": the store starts")
    check(#lines[2] >= 1 and lines[2][1]:find("store wakes (" .. why .. ")", 1, true) ~= nil, why .. ": said at error")
    check(M2.native_state():find("\nlua_store=woken:" .. why, 1, true) ~= nil, why .. ": " .. M2.native_state())
    answer = 1
    check(#timers == 1 and timers[1].fn == find_upvalue(M2.start_background, "poll_stats"),
      why .. ": only the poll loop's timer is left")
    fire()
    local slept = 0
    for _, l in ipairs(lines[1]) do if l:find("store sleeps", 1, true) then slept = slept + 1 end end
    check(slept == 1, why .. ": it does not go back to sleep")
  end
  -- needed from the start (the cold load failed)
  M2 = worker(function() return 3 end)
  fire()
  check(started() and M2.native_state():find("lua_store=woken:empty", 1, true) ~= nil, "needed at once: started at once")
  -- no timer to ask again with: awake; and a refused poll loop is tried again
  answer = 1
  M2 = worker(function() return answer end)
  local first, refused, slept_s = table.remove(timers, 1), 2, 0
  ngx.timer.every = function() return nil, "too many pending timers" end
  ngx.timer.at = function(d, fn)
    if refused > 0 then refused = refused - 1; return nil, "too many pending timers" end
    timers[#timers + 1] = { d = d, fn = fn }
    return true
  end
  local saved_sleep = ngx.sleep
  ngx.sleep = function(n) slept_s = slept_s + n end
  first.fn(false)
  ngx.sleep = saved_sleep
  check(started() and M2.native_state():find("lua_store=woken:timer", 1, true) ~= nil, "no timer: awake")
  check(#timers == 1 and slept_s == 10, "the poll loop started at the third try (" .. slept_s .. " s)")
  ngx.timer.at = function(d, fn) timers[#timers + 1] = { d = d, fn = fn }; return true end
  ngx.timer.every = function(d, fn) tick = { d = d, fn = fn }; return true end
  -- the tick lost: a handshake the native store passed on wakes it
  M2 = worker(function() return answer end)
  fire()
  M2.set_cert()
  check(#timers == 0, "asleep and not needed: a handshake wakes nothing")
  answer = 2
  M2.set_cert()
  check(#timers == 0, "asked at most once a second")
  _now = _now + 1
  M2.set_cert()
  M2.set_cert()
  check(#timers == 1, "needed: one wake scheduled")
  fire()
  check(started() and M2.native_state():find("lua_store=woken:breaker", 1, true) ~= nil, "woken by a handshake")
  -- awake: the tick left running does nothing
  local errs = #lines[2]
  tick.fn(false)
  check(#lines[2] == errs and #timers == 1, "the tick after a wake does nothing")
  -- a woken store takes the daemon's dump although the shared version is it
  local ing = find_upvalue(M2.start_background, "ingest_dumpall")
  dict_data["meta:version"] = "held-v7"
  ing(payload("held-v7", true, { { "w.example", "PEM-W" } }), "test")
  local ce = M2.cert_counts()
  check(ce == 1, "ingested with meta:version already there (got " .. tostring(ce) .. ")")
  -- a worker shutting down starts nothing
  answer = 1
  worker(function() return 1 end)
  fire()
  tick.fn(true)
  check(not started() and #timers == 0, "premature: nothing started")
  ngx.timer.at, ngx.timer.every = saved_at, saved_every
end

if fails > 0 then
  io.stderr:write(fails .. " failure(s)\n")
  os.exit(1)
end
print("sslcollector_native_test: ok")
